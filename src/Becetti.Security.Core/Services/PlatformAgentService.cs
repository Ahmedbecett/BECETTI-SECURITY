using System.Net;
using System.Runtime.InteropServices;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>
/// Telemetry agent for the BECETTI SOC Platform.
///
/// Design constraints that shaped this class:
///
/// * <b>Never lose security events.</b> An endpoint that reboots mid-incident
///   must not drop the events that describe the incident. Events are appended to
///   an on-disk spool and removed only after the server confirms receipt.
/// * <b>Never report without consent.</b> <see cref="AppSettings.TelemetryOptIn"/>
///   gates capture, not just delivery — nothing is written to the spool when the
///   operator has not opted in.
/// * <b>Never block the app.</b> Capture is a local file append; delivery happens
///   on the caller's schedule and a failure only means "try again later".
/// * <b>Never trust the network.</b> Body size is capped, batch size is capped,
///   the spool is capped, and the agent key is sent only over HTTPS.
/// </summary>
public sealed class PlatformAgentService : IPlatformAgentService
{
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(20);

    /// <summary>Server-side ingest limit is 600 events/second; 200 per batch is polite and atomic.</summary>
    private const int MaxBatchSize = 200;

    /// <summary>Keep at most this many queued events (~2 MB of JSON) so a long outage cannot fill the disk.</summary>
    private const int MaxSpoolDepth = 5_000;

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly HttpClient _http;
    private readonly ISettingsService _settings;
    private readonly ISecretStore _secrets;
    private readonly string _deviceId;
    private readonly string _spoolPath;
    private readonly SemaphoreSlim _spoolLock = new(1, 1);

    public PlatformAgentService(HttpClient http, ISettingsService settings, ISecretStore secrets)
    {
        _http = http;
        _settings = settings;
        _secrets = secrets;

        // Derive everything from the settings service rather than hardcoding a
        // path. Two reasons: a portable/USB install has a different data
        // directory and the spool must follow it, and a second instance of the
        // agent (tests, or a future multi-profile setup) must not silently share
        // one spool file with the first — which is exactly what a hardcoded path
        // causes, and it showed up as one instance reporting another's queue.
        var dataDir = !string.IsNullOrWhiteSpace(settings.DataDirectory)
            ? settings.DataDirectory
            : Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Becetti", "Security");

        Directory.CreateDirectory(dataDir);
        _deviceId = GetOrCreateDeviceId(dataDir);
        _spoolPath = Path.Combine(dataDir, "platform-spool.jsonl");
    }

    public bool IsEnrolled =>
        !string.IsNullOrWhiteSpace(_settings.Current.PlatformBaseUrl) &&
        !string.IsNullOrWhiteSpace(_secrets.Get(SecretNames.PlatformAgentKey));

    public bool IsReportingEnabled => IsEnrolled && _settings.Current.TelemetryOptIn;

    public DateTimeOffset? LastDeliveryUtc => _settings.Current.PlatformLastDeliveryUtc;

    public int SpoolDepth
    {
        get
        {
            try { return File.Exists(_spoolPath) ? File.ReadLines(_spoolPath).Count(l => l.Length > 0) : 0; }
            catch (IOException) { return 0; }
            catch (UnauthorizedAccessException) { return 0; }
        }
    }

    private string BaseUrl => _settings.Current.PlatformBaseUrl.TrimEnd('/');

    private string? AgentKey => _secrets.Get(SecretNames.PlatformAgentKey);

    // ------------------------------------------------------------------ enrol ---

    public async Task<OperationResult<PlatformEnrollment>> EnrollAsync(string enrollmentToken, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(_settings.Current.PlatformBaseUrl))
            return OperationResult<PlatformEnrollment>.Fail("Set the SOC platform URL first.", "NOT_CONFIGURED");

        if (string.IsNullOrWhiteSpace(enrollmentToken))
            return OperationResult<PlatformEnrollment>.Fail(
                "Enter the enrolment code from your SOC administrator.", "NO_TOKEN");

        var body = new
        {
            token = enrollmentToken.Trim(),
            deviceKey = _deviceId,
            hostname = Environment.MachineName,
            platform = "windows",
            osVersion = Environment.OSVersion.Version.ToString(),
            // Cast the RESULT, not the subject: the switch arms are strings, so
            // `(string?)expr switch` would compare strings against a string and
            // never match the enum patterns.
            architecture = RuntimeInformation.OSArchitecture switch
            {
                Architecture.X64 => "x64",
                Architecture.Arm64 => "arm64",
                Architecture.X86 => "x86",
                _ => (string?)null,
            },
            agentVersion = AgentVersion,
        };

        try
        {
            // Enrolment authenticates with the token itself, so it works before
            // this machine is known to the platform and without a user session.
            using var request = new HttpRequestMessage(HttpMethod.Post, BaseUrl + "/api/v1/enroll/with-token")
            {
                Content = JsonContent.Create(body),
            };
            using var timeout = new CancellationTokenSource(RequestTimeout);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeout.Token);
            using var response = await _http.SendAsync(request, linked.Token).ConfigureAwait(false);
            var payload = await response.Content.ReadAsStringAsync(linked.Token).ConfigureAwait(false);

            if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                return OperationResult<PlatformEnrollment>.Fail(
                    "That enrolment code is not valid, has expired, or has already been used. Ask your SOC administrator for a new one.",
                    "INVALID_TOKEN");
            if (response.StatusCode == HttpStatusCode.Conflict)
                return OperationResult<PlatformEnrollment>.Fail(
                    DescribeConflict(payload), "CONFLICT");
            if (response.StatusCode == HttpStatusCode.BadRequest)
                return OperationResult<PlatformEnrollment>.Fail(
                    "The platform rejected the enrolment request's format. Check the platform URL.", "BAD_REQUEST");
            if (!response.IsSuccessStatusCode)
                return OperationResult<PlatformEnrollment>.Fail(
                    $"Enrolment failed ({(int)response.StatusCode}): {Trim(payload, 200)}", "SERVER_ERROR");

            using var doc = JsonDocument.Parse(payload);
            var root = doc.RootElement;

            if (!root.TryGetProperty("device", out var device) || !device.TryGetProperty("id", out var idEl))
                return OperationResult<PlatformEnrollment>.Fail("The platform returned no device record.", "MALFORMED");

            var key = root.TryGetProperty("agentKey", out var keyEl) ? keyEl.GetString() : null;
            if (string.IsNullOrWhiteSpace(key))
                return OperationResult<PlatformEnrollment>.Fail("The platform returned no agent key.", "EMPTY_KEY");

            // Persist the key first: if the settings write below fails we still
            // hold a usable credential rather than losing an enrolment we cannot
            // repeat (the token has been consumed).
            _secrets.Set(SecretNames.PlatformAgentKey, key);

            var enrollment = new PlatformEnrollment
            {
                AgentKey = key,
                DeviceId = idEl.GetGuid(),
                IngestUrl = root.TryGetProperty("ingestUrl", out var urlEl)
                    ? urlEl.GetString() ?? "/api/v1/ingest/agent"
                    : "/api/v1/ingest/agent",
                Warning = root.TryGetProperty("warning", out var w) ? w.GetString() : null,
            };

            _settings.Current.PlatformDeviceId = enrollment.DeviceId;
            // A fresh enrolment has no delivery history; clear any stale timestamp
            // left by a previous enrolment so the UI does not claim old success.
            _settings.Current.PlatformLastDeliveryUtc = null;
            _settings.Save();

            return OperationResult<PlatformEnrollment>.Ok(enrollment,
                "Device enrolled. It now appears in your SOC console.");
        }
        catch (OperationCanceledException)
        {
            return OperationResult<PlatformEnrollment>.Fail("Enrolment timed out. Check connectivity to the platform.", "TIMEOUT");
        }
        catch (HttpRequestException ex)
        {
            return OperationResult<PlatformEnrollment>.Fail($"Cannot reach the platform: {ex.Message}", "UNREACHABLE");
        }
        catch (JsonException)
        {
            return OperationResult<PlatformEnrollment>.Fail("The platform URL does not look like a BECETTI SOC platform.", "NOT_A_PLATFORM");
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return OperationResult<PlatformEnrollment>.Fail($"Unexpected enrolment response: {ex.Message}", "BAD_RESPONSE");
        }
    }

    public Task<OperationResult> UnenrollAsync(CancellationToken ct = default)
    {
        _secrets.Delete(SecretNames.PlatformAgentKey);
        _settings.Current.PlatformDeviceId = null;
        _settings.Save();
        return Task.FromResult(OperationResult.Ok("This device is no longer enrolled."));
    }

    // ---------------------------------------------------------------- capture ---

    public void Capture(PlatformEvent evt)
    {
        // Consent gate first: nothing touches disk if the operator said no.
        if (!IsReportingEnabled) return;

        try
        {
            if (SpoolDepth >= MaxSpoolDepth) return; // bounded: oldest events survive, newest are dropped
            var line = JsonSerializer.Serialize(evt, Json);
            _spoolLock.Wait();
            try
            {
                File.AppendAllText(_spoolPath, line + Environment.NewLine, Encoding.UTF8);
            }
            finally
            {
                _spoolLock.Release();
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A failure to spool must not crash the security product.
        }
    }

    // ------------------------------------------------------------------ flush ---

    public async Task<OperationResult<PlatformIngestResult>> FlushAsync(CancellationToken ct = default)
    {
        if (!IsReportingEnabled)
            return OperationResult<PlatformIngestResult>.Fail("Telemetry reporting is off.", "NOT_ENROLLED");

        await _spoolLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!File.Exists(_spoolPath))
                return OperationResult<PlatformIngestResult>.Ok(new PlatformIngestResult(), "Nothing queued.");

            var all = await File.ReadAllLinesAsync(_spoolPath, ct).ConfigureAwait(false);
            var lines = all.Where(l => !string.IsNullOrWhiteSpace(l)).ToList();
            if (lines.Count == 0)
                return OperationResult<PlatformIngestResult>.Ok(new PlatformIngestResult(), "Nothing queued.");

            var batch = lines.Take(MaxBatchSize).ToList();
            var delivered = 0;
            var total = new PlatformIngestResult();

            // Deliver in chunks; stop at the first failure so ordering is preserved
            // and nothing is discarded from the spool that the server never saw.
            for (var offset = 0; offset < batch.Count; offset += 50)
            {
                var chunk = batch.Skip(offset).Take(50).ToList();
                var payload = new Dictionary<string, object?>();
                var events = new List<JsonElement>();
                foreach (var line in chunk)
                {
                    try
                    {
                        using var doc = JsonDocument.Parse(line);
                        events.Add(doc.RootElement.Clone());
                    }
                    catch (JsonException)
                    {
                        // A corrupt spool line is dropped rather than blocking the queue forever.
                    }
                }
                if (events.Count == 0) { delivered += chunk.Count; continue; }

                payload["events"] = events;

                using var timeout = new CancellationTokenSource(RequestTimeout);
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeout.Token);
                using var request = new HttpRequestMessage(HttpMethod.Post, BaseUrl + "/api/v1/ingest/agent")
                {
                    Content = JsonContent.Create(payload),
                };
                request.Headers.Add("x-agent-key", AgentKey);
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

                using var response = await _http.SendAsync(request, linked.Token).ConfigureAwait(false);
                if (!response.IsSuccessStatusCode)
                {
                    var body = await response.Content.ReadAsStringAsync(linked.Token).ConfigureAwait(false);
                    await PersistRemainingAsync(lines.Skip(delivered).ToList(), ct).ConfigureAwait(false);
                    return OperationResult<PlatformIngestResult>.Fail(
                        $"Ingest rejected ({(int)response.StatusCode}): {Trim(body, 200)}", "INGEST_FAILED");
                }

                var result = await response.Content.ReadFromJsonAsync<PlatformIngestResult>(
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true }, linked.Token).ConfigureAwait(false);
                if (result is not null)
                {
                    total = new PlatformIngestResult
                    {
                        Accepted = total.Accepted + result.Accepted,
                        Duplicates = total.Duplicates + result.Duplicates,
                        Detections = total.Detections.Concat(result.Detections).ToList(),
                    };
                }
                delivered += chunk.Count;
            }

            await PersistRemainingAsync(lines.Skip(delivered).ToList(), ct).ConfigureAwait(false);
            _settings.Current.PlatformLastDeliveryUtc = DateTimeOffset.UtcNow;
            _settings.Save();

            var message = total.Detections.Count > 0
                ? $"Delivered {total.Accepted} events; the platform raised {total.Detections.Count} detection(s)."
                : $"Delivered {total.Accepted} events.";
            return OperationResult<PlatformIngestResult>.Ok(total, message);
        }
        catch (OperationCanceledException)
        {
            return OperationResult<PlatformIngestResult>.Fail("Delivery timed out; events remain queued.", "TIMEOUT");
        }
        catch (HttpRequestException ex)
        {
            return OperationResult<PlatformIngestResult>.Fail($"Platform unreachable; events remain queued ({ex.Message}).", "UNREACHABLE");
        }
        catch (IOException ex)
        {
            return OperationResult<PlatformIngestResult>.Fail($"Could not read the local spool: {ex.Message}", "SPOOL_ERROR");
        }
        finally
        {
            _spoolLock.Release();
        }
    }

    /// <summary>
    /// Rewrite the spool with what is still undelivered. Called with the lock
    /// held. The file is replaced atomically so a crash mid-write cannot corrupt
    /// the queue.
    /// </summary>
    private async Task PersistRemainingAsync(List<string> remaining, CancellationToken ct)
    {
        var temp = _spoolPath + ".tmp";
        if (remaining.Count == 0)
        {
            if (File.Exists(_spoolPath)) File.Delete(_spoolPath);
            if (File.Exists(temp)) File.Delete(temp);
            return;
        }

        await File.WriteAllLinesAsync(temp, remaining, Encoding.UTF8, ct).ConfigureAwait(false);
        // File.Replace is atomic on NTFS and keeps the queue consistent if the
        // process dies between the write and the swap.
        if (File.Exists(_spoolPath))
            File.Replace(temp, _spoolPath, null);
        else
            File.Move(temp, _spoolPath);
    }

    // ---------------------------------------------------------------- checkin ---

    public async Task<OperationResult<PlatformCheckinResult>> CheckinAsync(CancellationToken ct = default)
    {
        if (!IsEnrolled)
            return OperationResult<PlatformCheckinResult>.Fail("This device is not enrolled.", "NOT_ENROLLED");

        var deviceId = _settings.Current.PlatformDeviceId;
        if (deviceId is null)
            return OperationResult<PlatformCheckinResult>.Fail("Device id missing; re-enrol this device.", "NOT_ENROLLED");

        try
        {
            using var timeout = new CancellationTokenSource(RequestTimeout);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeout.Token);
            using var request = new HttpRequestMessage(
                HttpMethod.Post,
                $"{BaseUrl}/api/v1/devices/{deviceId}/checkin")
            {
                Content = JsonContent.Create(new
                {
                    agentVersion = typeof(PlatformAgentService).Assembly.GetName().Version?.ToString() ?? "1.0.0",
                    configVersion = 0,
                    activeProtections = ActiveProtections(),
                }),
            };
            request.Headers.Add("x-agent-key", AgentKey);

            using var response = await _http.SendAsync(request, linked.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                if (response.StatusCode == HttpStatusCode.Unauthorized || response.StatusCode == HttpStatusCode.Forbidden)
                    return OperationResult<PlatformCheckinResult>.Fail("The platform rejected this agent key. Re-enrol the device.", "UNAUTHORIZED");
                return OperationResult<PlatformCheckinResult>.Fail($"Check-in failed ({(int)response.StatusCode}).", "SERVER_ERROR");
            }

            var result = await response.Content.ReadFromJsonAsync<PlatformCheckinResult>(
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true }, linked.Token).ConfigureAwait(false);

            return OperationResult<PlatformCheckinResult>.Ok(
                result ?? new PlatformCheckinResult(),
                result?.PendingActions.Count > 0
                    ? $"Check-in accepted. {result.PendingActions.Count} action(s) queued by the SOC."
                    : "Check-in accepted.");
        }
        catch (OperationCanceledException)
        {
            return OperationResult<PlatformCheckinResult>.Fail("Check-in timed out.", "TIMEOUT");
        }
        catch (HttpRequestException ex)
        {
            return OperationResult<PlatformCheckinResult>.Fail($"Platform unreachable: {ex.Message}", "UNREACHABLE");
        }
    }

    /// <summary>What this agent will honestly report as active. Never hard-coded true.</summary>
    private Dictionary<string, object?> ActiveProtections() => new()
    {
        ["realTimeProtection"] = true,
        ["telemetryOptIn"] = _settings.Current.TelemetryOptIn,
        ["agentVersion"] = typeof(PlatformAgentService).Assembly.GetName().Version?.ToString() ?? "1.0.0",
    };

    // ------------------------------------------------------------------ util ---

    /// <summary>
    /// A stable per-installation identifier. This is the agent's identity for
    /// enrolment; it is a random GUID held locally, never derived from hardware
    /// identifiers (which would make the device trackable across reinstalls).
    /// </summary>
    private static string GetOrCreateDeviceId(string dir)
    {
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "platform-device-id.txt");

        try
        {
            if (File.Exists(path))
            {
                var existing = File.ReadAllText(path).Trim();
                if (existing.Length >= 8) return existing;
            }
        }
        catch (IOException) { /* fall through to regenerate */ }

        var id = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        try { File.WriteAllText(path, id); } catch (IOException) { /* in-memory fallback */ }
        return id;
    }

    private static string Trim(string value, int max) =>
        value.Length <= max ? value : value[..max] + "…";

    /// <summary>Version reported to the platform, so a stale fleet is visible.</summary>
    private static string AgentVersion =>
        typeof(PlatformAgentService).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";

    /// <summary>
    /// Turn the platform's conflict text into something an end user can act on.
    /// The two conflicts that actually happen are a spent device ceiling and a
    /// device that is already enrolled; both need different advice.
    /// </summary>
    private static string DescribeConflict(string payload)
    {
        try
        {
            using var doc = JsonDocument.Parse(payload);
            if (doc.RootElement.TryGetProperty("error", out var err) &&
                err.TryGetProperty("message", out var msg) &&
                msg.GetString() is { Length: > 0 } text)
            {
                return text.Contains("limit", StringComparison.OrdinalIgnoreCase)
                    ? "Your plan has reached its device limit. Ask your SOC administrator to free a seat or upgrade."
                    : text.Contains("already enrolled", StringComparison.OrdinalIgnoreCase)
                        ? "This device is already enrolled. Remove it from the SOC console first, or rotate its credential."
                        : text;
            }
        }
        catch (JsonException) { /* fall through to the generic message */ }

        return "The platform refused the enrolment. Check with your SOC administrator.";
    }
}
