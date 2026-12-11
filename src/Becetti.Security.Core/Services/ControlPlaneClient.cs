using System.Net;
using System.Text;
using System.Text.Json;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>
/// Endpoint side of the BECETTI SECURITY control plane. Every method performs a real HTTPS
/// request and returns the real server response; when the endpoint is not enrolled the methods
/// fail with NOT_ENROLLED instead of inventing a result.
/// </summary>
public interface IControlPlaneClient
{
    bool IsEnrolled { get; }
    AgentSession? Session { get; }

    Task<OperationResult<AgentSession>> EnrollAsync(AgentEnrollment enrollment, CancellationToken ct = default);
    Task<OperationResult<AgentHeartbeatResponse>> HeartbeatAsync(string deviceName, string platform, string appVersion, AgentStatusReport? status = null, CancellationToken ct = default);
    Task<OperationResult<AgentTelemetryBatchResponse>> UploadTelemetryAsync(IReadOnlyList<AgentTelemetryEvent> events, CancellationToken ct = default);
    Task<OperationResult> UploadPostureAsync(AgentPostureReport posture, CancellationToken ct = default);
    Task<OperationResult> UploadInventoryAsync(AgentInventoryReport inventory, CancellationToken ct = default);
    Task<OperationResult<AgentScript>> GetScriptAsync(Guid scriptId, CancellationToken ct = default);
    Task<OperationResult<IReadOnlyList<AgentPlugin>>> GetPluginsAsync(CancellationToken ct = default);
    Task<OperationResult<AgentBranding>> GetBrandingAsync(CancellationToken ct = default);
    Task<OperationResult<AgentPolicy>> GetPolicyAsync(CancellationToken ct = default);
    Task<OperationResult> AcknowledgePolicyAsync(Guid policyId, int version, CancellationToken ct = default);
    Task<OperationResult<IReadOnlyList<AgentCommand>>> PollCommandsAsync(CancellationToken ct = default);
    Task<OperationResult> AcknowledgeCommandAsync(Guid commandId, CancellationToken ct = default);
    Task<OperationResult> CompleteCommandAsync(Guid commandId, bool success, object? result, string? errorMessage, CancellationToken ct = default);
    Task<OperationResult<IReadOnlyList<ThreatIndicator>>> LookupThreatIntelAsync(IReadOnlyList<string> sha256, CancellationToken ct = default);
    Task<OperationResult<AgentHashReputation>> HashReputationAsync(string hash, CancellationToken ct = default);
    Task ClearSessionAsync(CancellationToken ct = default);
}

public sealed class ControlPlaneClient : IControlPlaneClient
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly HttpClient _http;
    private readonly IAgentSessionStore _store;
    private AgentSession? _session;

    public ControlPlaneClient(HttpClient http, IAgentSessionStore store)
    {
        _http = http;
        _store = store;
    }

    public bool IsEnrolled => _session is not null;

    public AgentSession? Session => _session;

    /// <summary>Restores a credential saved by an earlier run.</summary>
    public async Task LoadAsync(CancellationToken ct = default)
    {
        _session = await _store.LoadAsync(ct).ConfigureAwait(false);
    }

    public async Task<OperationResult<AgentSession>> EnrollAsync(AgentEnrollment enrollment, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(enrollment.BaseUrl) || string.IsNullOrWhiteSpace(enrollment.EnrollmentToken))
            return OperationResult<AgentSession>.Fail("The server URL and the enrollment token are required.", "NOT_CONFIGURED");

        var baseUrl = enrollment.BaseUrl.Trim().TrimEnd('/');
        if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
            return OperationResult<AgentSession>.Fail("The server URL must be an absolute HTTP(S) URL.", "BAD_URL");

        object body = new
        {
            enrollmentToken = enrollment.EnrollmentToken.Trim(),
            deviceId = enrollment.DeviceId,
            deviceName = enrollment.DeviceName,
            platform = enrollment.Platform,
            appVersion = enrollment.AppVersion
        };

        HttpResponseMessage response;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, baseUrl + "/api/v1/agent/enroll")
            {
                Content = new StringContent(JsonSerializer.Serialize(body, Json), Encoding.UTF8, "application/json")
            };
            response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return OperationResult<AgentSession>.Fail("The control plane could not be reached: " + ex.Message, "NETWORK");
        }

        using (response)
        {
            var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return OperationResult<AgentSession>.Fail(Describe(response.StatusCode, text), "HTTP_" + (int)response.StatusCode);

            AgentEnrollResponse? enrolled;
            try
            {
                enrolled = JsonSerializer.Deserialize<AgentEnrollResponse>(text, Json);
            }
            catch (JsonException)
            {
                enrolled = null;
            }

            if (enrolled is null || string.IsNullOrWhiteSpace(enrolled.DeviceToken))
                return OperationResult<AgentSession>.Fail("The server returned an unexpected enrollment response.", "BAD_RESPONSE");

            var session = new AgentSession
            {
                BaseUrl = baseUrl,
                DeviceToken = enrolled.DeviceToken,
                DeviceRecordId = enrolled.DeviceRecordId,
                OrganizationId = enrolled.OrganizationId,
                OrganizationName = enrolled.OrganizationName,
                CommandKeyId = enrolled.CommandKeyId,
                CommandPublicKey = enrolled.CommandPublicKey,
                HeartbeatSeconds = enrolled.HeartbeatSeconds > 0 ? enrolled.HeartbeatSeconds : 300
            };
            await _store.SaveAsync(session, ct).ConfigureAwait(false);
            _session = session;
            return OperationResult<AgentSession>.Ok(session, "Enrolled.");
        }
    }

    public Task<OperationResult<AgentHeartbeatResponse>> HeartbeatAsync(string deviceName, string platform, string appVersion, AgentStatusReport? status = null, CancellationToken ct = default) =>
        SendAsync<AgentHeartbeatResponse>(HttpMethod.Post, "/api/v1/agent/heartbeat", new { deviceName, platform, appVersion, status }, ct);

    public Task<OperationResult<AgentTelemetryBatchResponse>> UploadTelemetryAsync(IReadOnlyList<AgentTelemetryEvent> events, CancellationToken ct = default) =>
        SendAsync<AgentTelemetryBatchResponse>(HttpMethod.Post, "/api/v1/agent/telemetry", new { events }, ct);

    public Task<OperationResult> UploadPostureAsync(AgentPostureReport posture, CancellationToken ct = default) =>
        SendAsync(HttpMethod.Post, "/api/v1/agent/posture", posture, ct);

    public Task<OperationResult> UploadInventoryAsync(AgentInventoryReport inventory, CancellationToken ct = default) =>
        SendAsync(HttpMethod.Post, "/api/v1/agent/inventory", inventory, ct);

    public Task<OperationResult<AgentScript>> GetScriptAsync(Guid scriptId, CancellationToken ct = default) =>
        SendAsync<AgentScript>(HttpMethod.Get, $"/api/v1/agent/scripts/{scriptId}", null, ct);

    public Task<OperationResult<IReadOnlyList<AgentPlugin>>> GetPluginsAsync(CancellationToken ct = default) =>
        SendAsync<IReadOnlyList<AgentPlugin>>(HttpMethod.Get, "/api/v1/agent/plugins", null, ct);

    public Task<OperationResult<AgentBranding>> GetBrandingAsync(CancellationToken ct = default) =>
        SendAsync<AgentBranding>(HttpMethod.Get, "/api/v1/agent/branding", null, ct);

    public Task<OperationResult<AgentPolicy>> GetPolicyAsync(CancellationToken ct = default) =>
        SendAsync<AgentPolicy>(HttpMethod.Get, "/api/v1/agent/policy", null, ct);

    public Task<OperationResult> AcknowledgePolicyAsync(Guid policyId, int version, CancellationToken ct = default) =>
        SendAsync(HttpMethod.Post, "/api/v1/agent/policy/ack", new { policyId, version }, ct);

    public async Task<OperationResult<IReadOnlyList<AgentCommand>>> PollCommandsAsync(CancellationToken ct = default)
    {
        var result = await SendAsync<List<AgentCommand>>(HttpMethod.Get, "/api/v1/agent/commands", null, ct).ConfigureAwait(false);
        return result.Success
            ? OperationResult<IReadOnlyList<AgentCommand>>.Ok(result.Value ?? new List<AgentCommand>(), result.Message)
            : OperationResult<IReadOnlyList<AgentCommand>>.Fail(result.Message, result.ErrorCode);
    }

    public Task<OperationResult> AcknowledgeCommandAsync(Guid commandId, CancellationToken ct = default) =>
        SendAsync(HttpMethod.Post, $"/api/v1/agent/commands/{commandId}/ack", null, ct);

    public Task<OperationResult> CompleteCommandAsync(Guid commandId, bool success, object? result, string? errorMessage, CancellationToken ct = default) =>
        SendAsync(HttpMethod.Post, $"/api/v1/agent/commands/{commandId}/complete", new { success, result, errorMessage }, ct);

    public async Task<OperationResult<IReadOnlyList<ThreatIndicator>>> LookupThreatIntelAsync(IReadOnlyList<string> sha256, CancellationToken ct = default)
    {
        var result = await SendAsync<List<ThreatIndicator>>(HttpMethod.Post, "/api/v1/agent/threat-intel/lookup", new { sha256 }, ct).ConfigureAwait(false);
        return result.Success
            ? OperationResult<IReadOnlyList<ThreatIndicator>>.Ok(result.Value ?? new List<ThreatIndicator>(), result.Message)
            : OperationResult<IReadOnlyList<ThreatIndicator>>.Fail(result.Message, result.ErrorCode);
    }

    /// <summary>
    /// Live hash reputation through the secure intermediary (MalwareBazaar +
    /// optional VirusTotal). The API keys stay on the server by design.
    /// </summary>
    public Task<OperationResult<AgentHashReputation>> HashReputationAsync(string hash, CancellationToken ct = default) =>
        SendAsync<AgentHashReputation>(HttpMethod.Post, "/api/v1/agent/threat-intel/hash", new { hash }, ct);

    public async Task ClearSessionAsync(CancellationToken ct = default)
    {
        _session = null;
        await _store.ClearAsync(ct).ConfigureAwait(false);
    }

    // ------------------------------- transport -------------------------------

    private async Task<OperationResult> SendAsync(HttpMethod method, string path, object? body, CancellationToken ct)
    {
        var (result, _) = await SendCoreAsync(method, path, body, ct).ConfigureAwait(false);
        return result;
    }

    private async Task<OperationResult<T>> SendAsync<T>(HttpMethod method, string path, object? body, CancellationToken ct)
    {
        var (result, text) = await SendCoreAsync(method, path, body, ct).ConfigureAwait(false);
        if (!result.Success)
            return OperationResult<T>.Fail(result.Message, result.ErrorCode);

        try
        {
            var value = JsonSerializer.Deserialize<T>(text, Json);
            return value is null
                ? OperationResult<T>.Fail("The server returned an empty response.", "BAD_RESPONSE")
                : OperationResult<T>.Ok(value);
        }
        catch (JsonException)
        {
            return OperationResult<T>.Fail("The server returned an unexpected response.", "BAD_RESPONSE");
        }
    }

    private async Task<(OperationResult Result, string Body)> SendCoreAsync(HttpMethod method, string path, object? body, CancellationToken ct)
    {
        var session = _session;
        if (session is null)
            return (OperationResult.Fail("This endpoint is not enrolled.", "NOT_ENROLLED"), string.Empty);

        HttpResponseMessage response;
        try
        {
            using var request = new HttpRequestMessage(method, session.BaseUrl + path);
            request.Headers.TryAddWithoutValidation("Authorization", "Device " + session.DeviceToken);
            if (body is not null)
                request.Content = new StringContent(JsonSerializer.Serialize(body, Json), Encoding.UTF8, "application/json");
            response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return (OperationResult.Fail("The control plane could not be reached: " + ex.Message, "NETWORK"), string.Empty);
        }

        using (response)
        {
            var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

            if (response.StatusCode == HttpStatusCode.Unauthorized)
            {
                // The credential was revoked or the device was removed: forget it so the
                // endpoint can be enrolled again instead of retrying forever.
                _session = null;
                await _store.ClearAsync(ct).ConfigureAwait(false);
                return (OperationResult.Fail("The device credential was rejected by the server.", "UNAUTHORIZED"), string.Empty);
            }

            if (!response.IsSuccessStatusCode)
                return (OperationResult.Fail(Describe(response.StatusCode, text), "HTTP_" + (int)response.StatusCode), text);

            return (OperationResult.Ok(), text);
        }
    }

    private static string Describe(HttpStatusCode status, string body)
    {
        var detail = body;
        try
        {
            using var document = JsonDocument.Parse(body);
            if (document.RootElement.ValueKind == JsonValueKind.Object &&
                document.RootElement.TryGetProperty("error", out var error) &&
                error.ValueKind == JsonValueKind.String)
            {
                detail = error.GetString() ?? body;
            }
        }
        catch (JsonException)
        {
            // Keep the raw body.
        }

        if (detail.Length > 500)
            detail = detail[..500];
        return $"The server answered {(int)status} {status}: {detail}";
    }
}
