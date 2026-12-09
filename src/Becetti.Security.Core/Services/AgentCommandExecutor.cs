using System.Text.Json;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>
/// The real endpoint actions a remote command can ask for. Each one is a genuine local
/// operation (host isolation, a Defender scan, a forensic bundle, a quarantine) - never a
/// simulated acknowledgement.
/// </summary>
public interface IAgentCommandActions
{
    Task<AgentActionOutcome> IsolateAsync(string? parametersJson, CancellationToken ct);
    Task<AgentActionOutcome> ReleaseAsync(string? parametersJson, CancellationToken ct);
    Task<AgentActionOutcome> ScanAsync(string? parametersJson, CancellationToken ct);
    Task<AgentActionOutcome> CollectEvidenceAsync(string? parametersJson, CancellationToken ct);
    Task<AgentActionOutcome> QuarantineAsync(string? parametersJson, CancellationToken ct);
    Task<AgentActionOutcome> RefreshPolicyAsync(string? parametersJson, CancellationToken ct);
}

/// <summary>
/// Runs a remote command only after its signature and validity window were verified, and only
/// once per command id.
/// </summary>
public sealed class AgentCommandExecutor
{
    private readonly IAgentCommandActions _actions;
    private readonly HashSet<Guid> _executed = new();
    private readonly object _gate = new();

    public AgentCommandExecutor(IAgentCommandActions actions)
    {
        _actions = actions;
    }

    public async Task<AgentActionOutcome> ExecuteAsync(
        AgentCommand command, string publicKeySpkiBase64, DateTimeOffset now, CancellationToken ct = default)
    {
        if (!CommandSignatureVerifier.Verify(command, publicKeySpkiBase64, now, out var reason))
            return AgentActionOutcome.Fail(reason);

        lock (_gate)
        {
            if (!_executed.Add(command.Id))
                return AgentActionOutcome.Fail("The command was already executed on this endpoint.");
        }

        try
        {
            return command.Type switch
            {
                "Isolate" => await _actions.IsolateAsync(command.ParametersJson, ct).ConfigureAwait(false),
                "Release" => await _actions.ReleaseAsync(command.ParametersJson, ct).ConfigureAwait(false),
                "Scan" => await _actions.ScanAsync(command.ParametersJson, ct).ConfigureAwait(false),
                "CollectEvidence" => await _actions.CollectEvidenceAsync(command.ParametersJson, ct).ConfigureAwait(false),
                "Quarantine" => await _actions.QuarantineAsync(command.ParametersJson, ct).ConfigureAwait(false),
                "RefreshPolicy" => await _actions.RefreshPolicyAsync(command.ParametersJson, ct).ConfigureAwait(false),
                _ => AgentActionOutcome.Fail($"Unsupported command type '{command.Type}'.")
            };
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return AgentActionOutcome.Fail(ex.Message);
        }
    }
}

/// <summary>Windows implementation: host isolation, Defender scans, forensic bundle, quarantine.</summary>
public sealed class WindowsAgentCommandActions : IAgentCommandActions
{
    private readonly INetworkKillSwitchService _network;
    private readonly IDefenderService _defender;
    private readonly IIncidentEvidenceService _evidence;
    private readonly IQuarantineService _quarantine;

    public WindowsAgentCommandActions(
        INetworkKillSwitchService network,
        IDefenderService defender,
        IIncidentEvidenceService evidence,
        IQuarantineService quarantine)
    {
        _network = network;
        _defender = defender;
        _evidence = evidence;
        _quarantine = quarantine;
    }

    public async Task<AgentActionOutcome> IsolateAsync(string? parametersJson, CancellationToken ct)
    {
        var result = await _network.IsolateHostAsync(ct).ConfigureAwait(false);
        if (!result.Success)
            return AgentActionOutcome.Fail(result.Message);
        if (result.Value is not { IsIsolated: true } status)
            return AgentActionOutcome.Fail("The host is not isolated after the command: " + (result.Value?.Summary ?? result.Message));
        return AgentActionOutcome.Ok(new { isolated = true, summary = status.Summary });
    }

    public async Task<AgentActionOutcome> ReleaseAsync(string? parametersJson, CancellationToken ct)
    {
        var result = await _network.RestoreNetworkAsync(ct).ConfigureAwait(false);
        if (!result.Success)
            return AgentActionOutcome.Fail(result.Message);
        if (result.Value is { IsIsolated: true } status)
            return AgentActionOutcome.Fail("The host is still isolated after the command: " + status.Summary);
        return AgentActionOutcome.Ok(new { isolated = false, summary = result.Value?.Summary ?? string.Empty });
    }

    public async Task<AgentActionOutcome> ScanAsync(string? parametersJson, CancellationToken ct)
    {
        var type = (Parameter(parametersJson, "type") ?? "Quick").ToLowerInvariant() switch
        {
            "full" => DefenderScanType.Full,
            "custom" => DefenderScanType.Custom,
            _ => DefenderScanType.Quick
        };
        var target = Parameter(parametersJson, "path");
        if (type == DefenderScanType.Custom && string.IsNullOrWhiteSpace(target))
            return AgentActionOutcome.Fail("A custom scan needs a path parameter.");

        var result = await _defender.RunScanAsync(type, target, ct).ConfigureAwait(false);
        if (!result.Success || result.Value is null)
            return AgentActionOutcome.Fail(result.Message);

        var outcome = result.Value;
        return AgentActionOutcome.Ok(new
        {
            scanType = type.ToString(),
            targetPath = target,
            startedAt = outcome.StartedAt,
            endedAt = outcome.EndedAt,
            threatFound = outcome.ThreatFound,
            completedWithoutThreat = outcome.CompletedWithoutThreat
        });
    }

    public async Task<AgentActionOutcome> CollectEvidenceAsync(string? parametersJson, CancellationToken ct)
    {
        var result = await _evidence.ExportForensicBundleAsync(Parameter(parametersJson, "outputDirectory"), ct).ConfigureAwait(false);
        if (!result.Success || result.Value is null)
            return AgentActionOutcome.Fail(result.Message);

        var bundle = result.Value;
        return AgentActionOutcome.Ok(new
        {
            bundlePath = bundle.BundleZipPath,
            sizeBytes = bundle.SizeBytes,
            sha256 = bundle.Sha256,
            artifacts = bundle.IncludedArtifacts.Count
        });
    }

    public async Task<AgentActionOutcome> QuarantineAsync(string? parametersJson, CancellationToken ct)
    {
        var path = Parameter(parametersJson, "path");
        if (string.IsNullOrWhiteSpace(path))
            return AgentActionOutcome.Fail("A quarantine command needs a path parameter.");

        var result = await _quarantine.QuarantineFileAsync(
            path,
            Parameter(parametersJson, "rule") ?? "RemoteCommand",
            Parameter(parametersJson, "reason") ?? "Quarantined by a remote command",
            "RemoteCommand",
            ct).ConfigureAwait(false);

        if (!result.Success || result.Value is null)
            return AgentActionOutcome.Fail(result.Message);

        return AgentActionOutcome.Ok(new
        {
            entryId = result.Value.Id,
            originalPath = result.Value.OriginalPath,
            sha256 = result.Value.Sha256
        });
    }

    public Task<AgentActionOutcome> RefreshPolicyAsync(string? parametersJson, CancellationToken ct) =>
        Task.FromResult(AgentActionOutcome.Ok(new { note = "The policy is fetched again on the next cycle." }));

    private static string? Parameter(string? parametersJson, string name)
    {
        if (string.IsNullOrWhiteSpace(parametersJson))
            return null;
        try
        {
            using var document = JsonDocument.Parse(parametersJson);
            if (document.RootElement.ValueKind == JsonValueKind.Object &&
                document.RootElement.TryGetProperty(name, out var value) &&
                value.ValueKind == JsonValueKind.String)
            {
                return value.GetString();
            }
        }
        catch (JsonException)
        {
            // A malformed parameter object means "no parameters".
        }

        return null;
    }
}
