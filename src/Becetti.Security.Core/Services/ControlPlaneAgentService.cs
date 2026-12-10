using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Becetti.Security.Core.Services;

/// <summary>What one agent cycle actually did.</summary>
public sealed class AgentCycleReport
{
    public bool Reachable { get; init; }
    public int PolicyVersion { get; init; }
    public IReadOnlyList<string> PolicyChanges { get; init; } = Array.Empty<string>();
    public int CommandsExecuted { get; init; }
    public int TelemetryUploaded { get; init; }
    public bool PostureUploaded { get; init; }

    public bool InventoryUploaded { get; init; }

    /// <summary>Plugin versions imported or removed during this cycle.</summary>
    public int PluginsApplied { get; init; }
    public IReadOnlyList<string> Notes { get; init; } = Array.Empty<string>();
}

/// <summary>
/// The endpoint agent loop: heartbeat, central policy, signed remote commands, telemetry and
/// posture upload. Every step is a real call to the control plane; a failed call is reported,
/// never replaced by a made-up success.
/// </summary>
public sealed class ControlPlaneAgentService
{
    private readonly IControlPlaneClient _client;
    private readonly AgentCommandExecutor _executor;
    private readonly AgentTelemetryQueue _telemetry;
    private readonly AgentPolicyApplier _policies;
    private readonly IAgentPostureCollector _posture;
    private readonly IAgentInventoryCollector? _inventory;
    private readonly IAgentPluginService? _plugins;
    private readonly AgentBrandingState? _branding;
    private readonly ISettingsService? _settings;
    private readonly IAppUpdaterService? _updater;

    private AgentStatusReport? _status;

    private int _appliedPolicyVersion = -1;
    private int _heartbeatSeconds = 300;
    private bool _uploadTelemetry = true;
    private bool _uploadPosture = true;
    private int _cycles;

    public ControlPlaneAgentService(
        IControlPlaneClient client,
        AgentCommandExecutor executor,
        AgentTelemetryQueue telemetry,
        AgentPolicyApplier policies,
        IAgentPostureCollector posture,
        IAgentInventoryCollector? inventory = null,
        IAgentPluginService? plugins = null,
        AgentBrandingState? branding = null,
        ISettingsService? settings = null,
        IAppUpdaterService? updater = null)
    {
        _client = client;
        _executor = executor;
        _telemetry = telemetry;
        _policies = policies;
        _posture = posture;
        _inventory = inventory;
        _plugins = plugins;
        _branding = branding;
        _settings = settings;
        _updater = updater;
    }

    /// <summary>The endpoint status last sent with a heartbeat (null until something was measured).</summary>
    public AgentStatusReport? Status => _status;

    /// <summary>Alerts the control plane had open for this device at the last heartbeat.</summary>
    public int OpenAlerts { get; private set; }

    /// <summary>Endpoint events waiting to be uploaded (producers call <see cref="AgentTelemetryQueue.Enqueue"/>).</summary>
    public AgentTelemetryQueue Telemetry => _telemetry;

    public int HeartbeatSeconds => _heartbeatSeconds;

    public int AppliedPolicyVersion => _appliedPolicyVersion;

    public async Task<AgentCycleReport> RunCycleAsync(CancellationToken ct = default)
    {
        var notes = new List<string>();
        if (!_client.IsEnrolled || _client.Session is not { } session)
            return new AgentCycleReport { Notes = new[] { "This endpoint is not enrolled." } };

        var appVersion = typeof(ControlPlaneAgentService).Assembly.GetName().Version?.ToString(4) ?? "0.0.0.0";

        // Measure before the heartbeat, so the status it carries is this cycle's, not the last one's.
        _cycles++;
        var postureDue = _uploadPosture && (_cycles - 1) % 12 == 0;
        var inventoryDue = _inventory is not null && (_cycles - 1) % 24 == 0;

        // A collector that fails must not stop the endpoint from checking in.
        AgentPostureReport? posture = null;
        if (postureDue)
        {
            try
            {
                posture = await _posture.CollectAsync(ct).ConfigureAwait(false);
                posture.AppVersion ??= appVersion;
                RememberPosture(posture);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                notes.Add("The security posture could not be measured: " + ex.Message);
            }
        }

        AgentInventoryReport? inventory = null;
        if (inventoryDue)
        {
            try
            {
                inventory = await _inventory!.CollectAsync(ct).ConfigureAwait(false);
                RememberInventory(inventory);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                notes.Add("The software inventory could not be read: " + ex.Message);
            }
        }

        // The app update state is measured with the inventory: once every 24 cycles. A check that
        // fails leaves the last known state alone (LastUpdateCheckAt is the last SUCCESSFUL check).
        if (_updater is not null && (_cycles - 1) % 24 == 0)
        {
            try
            {
                var release = await _updater.CheckLatestGitHubReleaseAsync(ct).ConfigureAwait(false);
                if (release.Success && release.Value is { } info)
                {
                    _status ??= new AgentStatusReport();
                    _status.AppUpdateAvailable = info.IsUpdateAvailable;
                    _status.LatestAppVersion = info.LatestVersion;
                    _status.LastUpdateCheckAt = DateTimeOffset.UtcNow;
                }
                else
                {
                    notes.Add("The app update state could not be checked: " + release.Message);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                notes.Add("The app update state could not be checked: " + ex.Message);
            }
        }

        var heartbeat = await _client.HeartbeatAsync(Environment.MachineName, RuntimeInformation.OSDescription, appVersion, _status, ct).ConfigureAwait(false);
        if (!heartbeat.Success || heartbeat.Value is null)
            return new AgentCycleReport { Notes = new[] { heartbeat.Message } };
        OpenAlerts = heartbeat.Value.OpenAlerts;

        // ---- Central policy ----
        var policyChanges = Array.Empty<string>();
        var policyVersion = heartbeat.Value.PolicyVersion;
        if (policyVersion != _appliedPolicyVersion)
        {
            var policy = await _client.GetPolicyAsync(ct).ConfigureAwait(false);
            if (!policy.Success || policy.Value is null)
            {
                notes.Add("The policy could not be fetched: " + policy.Message);
            }
            else if (policy.Value is { PolicyId: { } policyId, Version: > 0 } effective)
            {
                var application = await _policies.ApplyAsync(effective.Settings ?? new AgentPolicySettings(), ct).ConfigureAwait(false);
                policyChanges = application.Changed.ToArray();
                if (application.HeartbeatSeconds is int seconds)
                    _heartbeatSeconds = seconds;
                if (application.UploadTelemetry is bool uploadTelemetry)
                    _uploadTelemetry = uploadTelemetry;
                if (application.UploadPosture is bool uploadPosture)
                    _uploadPosture = uploadPosture;

                var acknowledged = await _client.AcknowledgePolicyAsync(policyId, effective.Version, ct).ConfigureAwait(false);
                if (acknowledged.Success)
                {
                    _appliedPolicyVersion = effective.Version;
                }
                else
                {
                    notes.Add("The policy was applied but the server did not accept the acknowledgement: " + acknowledged.Message);
                }

                foreach (var skipped in application.Skipped)
                    notes.Add("Policy setting skipped: " + skipped);
            }
            else
            {
                // The tenant has no policy: remember that so it is not fetched on every cycle.
                _appliedPolicyVersion = policyVersion;
            }
        }

        // ---- Remote commands ----
        var executed = 0;
        var commands = await _client.PollCommandsAsync(ct).ConfigureAwait(false);
        if (!commands.Success || commands.Value is null)
        {
            notes.Add("Commands could not be polled: " + commands.Message);
        }
        else
        {
            foreach (var command in commands.Value)
            {
                var acknowledged = await _client.AcknowledgeCommandAsync(command.Id, ct).ConfigureAwait(false);
                if (!acknowledged.Success)
                {
                    notes.Add($"Command {command.Id} was not acknowledged: {acknowledged.Message}");
                    continue;
                }

                AgentScript? script = null;
                string? scriptError = null;
                if (command.Type == "RunScript")
                    (script, scriptError) = await FetchScriptAsync(command, ct).ConfigureAwait(false);

                var outcome = scriptError is not null
                    ? AgentActionOutcome.Fail(scriptError)
                    : await _executor.ExecuteAsync(command, session.CommandPublicKey, DateTimeOffset.UtcNow, ct, script).ConfigureAwait(false);
                await _client.CompleteCommandAsync(command.Id, outcome.Success, outcome.Result, outcome.ErrorMessage, ct).ConfigureAwait(false);
                executed++;

                if (!outcome.Success)
                    notes.Add($"Command {command.Type} failed: {outcome.ErrorMessage}");
                if (command.Type == "RefreshPolicy")
                    _appliedPolicyVersion = -1; // fetch the policy again on the next cycle
            }
        }

        // ---- Telemetry ----
        var uploaded = 0;
        if (_uploadTelemetry && _telemetry.Count > 0)
        {
            var batch = _telemetry.Drain(100);
            var result = await _client.UploadTelemetryAsync(batch, ct).ConfigureAwait(false);
            if (result.Success && result.Value is not null)
            {
                uploaded = result.Value.Accepted;
                foreach (var warning in result.Value.Warnings)
                    notes.Add(warning);
            }
            else
            {
                // Keep the events for the next cycle instead of losing them.
                foreach (var telemetryEvent in batch)
                    _telemetry.Enqueue(telemetryEvent);
                notes.Add("Telemetry was not accepted: " + result.Message);
            }
        }

        // ---- Posture (first cycle, then every twelfth) ----
        var postureUploaded = false;
        if (posture is not null)
        {
            var result = await _client.UploadPostureAsync(posture, ct).ConfigureAwait(false);
            postureUploaded = result.Success;
            if (!result.Success)
                notes.Add("Posture was not accepted: " + result.Message);
        }

        // ---- Software inventory (first cycle, then every 24th) ----
        var inventoryUploaded = false;
        if (inventory is not null)
        {
            var result = await _client.UploadInventoryAsync(inventory, ct).ConfigureAwait(false);
            inventoryUploaded = result.Success;
            if (!result.Success)
                notes.Add("The software inventory was not accepted: " + result.Message);
        }

        // ---- Signed plugins (first cycle, then every fourth) ----
        var pluginsApplied = 0;
        if (_plugins is not null && (_cycles - 1) % 4 == 0)
        {
            var fetched = await _client.GetPluginsAsync(ct).ConfigureAwait(false);
            if (!fetched.Success || fetched.Value is null)
            {
                notes.Add("Plugins could not be fetched: " + fetched.Message);
            }
            else
            {
                var application = await _plugins.ApplyAsync(fetched.Value, session.CommandPublicKey, ct).ConfigureAwait(false);
                pluginsApplied = application.Imported + application.Removed;
                foreach (var note in application.Notes)
                    notes.Add("Plugin: " + note);
            }
        }

        // ---- Branding of the endpoint's organization (first cycle, then every twelfth) ----
        if (_branding is not null && (_cycles - 1) % 12 == 0)
        {
            var branding = await _client.GetBrandingAsync(ct).ConfigureAwait(false);
            _branding.Update(branding.Success ? branding.Value : null);
        }

        return new AgentCycleReport
        {
            Reachable = true,
            PolicyVersion = policyVersion,
            PolicyChanges = policyChanges,
            CommandsExecuted = executed,
            TelemetryUploaded = uploaded,
            PostureUploaded = postureUploaded,
            InventoryUploaded = inventoryUploaded,
            PluginsApplied = pluginsApplied,
            Notes = notes
        };
    }

    private void RememberPosture(AgentPostureReport posture)
    {
        _status ??= new AgentStatusReport();
        _status.SecurityScore = posture.SecurityScore;
        _status.AntivirusEnabled = posture.AntivirusEnabled;
        _status.RealTimeProtection = posture.RealTimeProtection;
        _status.FirewallEnabled = posture.FirewallEnabled;
        _status.BitLockerEnabled = posture.BitLockerEnabled;
        _status.Isolated = posture.Isolated;
        _status.LastScanAt = posture.LastScanUtc;
        _status.LastVerifiedScanAt = _settings?.Current.LastVerifiedScan;
    }

    private void RememberInventory(AgentInventoryReport inventory)
    {
        _status ??= new AgentStatusReport();
        _status.PackageManagerAvailable = inventory.PackageManagerAvailable;
        _status.OutdatedPackages = inventory.PackageManagerAvailable ? inventory.Packages.Count : null;
    }

    /// <summary>
    /// Fetches the body of a script named by a signed RunScript command and checks it against the
    /// hash and version the signature pinned. A mismatch is reported, never executed.
    /// </summary>
    private async Task<(AgentScript? Script, string? Error)> FetchScriptAsync(AgentCommand command, CancellationToken ct)
    {
        string? scriptIdRaw = null, sha256 = null;
        int? version = null;
        try
        {
            using var document = JsonDocument.Parse(string.IsNullOrWhiteSpace(command.ParametersJson) ? "{}" : command.ParametersJson);
            var root = document.RootElement;
            if (root.TryGetProperty("scriptId", out var id)) scriptIdRaw = id.GetString();
            if (root.TryGetProperty("sha256", out var hash)) sha256 = hash.GetString();
            if (root.TryGetProperty("version", out var ver) && ver.TryGetInt32(out var parsed)) version = parsed;
        }
        catch (JsonException)
        {
            return (null, "The command parameters are not valid JSON.");
        }

        if (!Guid.TryParse(scriptIdRaw, out var scriptId) || string.IsNullOrWhiteSpace(sha256))
            return (null, "The command does not name a script and the hash it must match.");

        var fetched = await _client.GetScriptAsync(scriptId, ct).ConfigureAwait(false);
        if (!fetched.Success || fetched.Value is null)
            return (null, "The script could not be fetched: " + fetched.Message);

        var script = fetched.Value;
        var bodyHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(script.Body))).ToLowerInvariant();
        if (!string.Equals(script.Sha256, sha256, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(bodyHash, sha256, StringComparison.OrdinalIgnoreCase))
            return (null, "The fetched script does not match the hash in the signed command.");
        if (version is int expected && expected != script.Version)
            return (null, "The fetched script version does not match the signed command.");

        return (script, null);
    }

    /// <summary>Runs cycles until cancelled, waiting the policy's heartbeat interval between them.</summary>
    public async Task RunAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await RunCycleAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                Trace.WriteLine("BECETTI SECURITY agent cycle failed: " + ex.Message);
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(_heartbeatSeconds), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }
}
