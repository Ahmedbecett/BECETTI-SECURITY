using System.Net;
using System.Text;
using System.Text.Json;
using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;
using Xunit;

namespace Becetti.Security.Core.Tests;

/// <summary>
/// Desktop threat-intel lookup routing: the BECETTI secure intermediary is the
/// preferred path (API keys live on the server — never inside the Windows app).
/// The tests assert the routing and the honest not-enrolled guidance, with a
/// stubbed HTTP layer so no external service is contacted.
/// </summary>
public sealed class ThreatIntelProxyTests
{
    private sealed class FakeSettings : ISettingsService
    {
        public AppSettings Current { get; set; } = new();
        public Task LoadAsync(CancellationToken ct = default) => Task.CompletedTask;
        public Task SaveAsync(CancellationToken ct = default) => Task.CompletedTask;
        public void Save() { }
        public string DataDirectory => Path.GetTempPath();
    }

    private sealed class FakePlane : IControlPlaneClient
    {
        public bool IsEnrolled { get; set; }
        public AgentSession? Session { get; set; }
        public AgentHashReputation? NextResult { get; set; }

        public Task<OperationResult<AgentHashReputation>> HashReputationAsync(string hash, CancellationToken ct = default) =>
            Task.FromResult(NextResult is null
                ? OperationResult<AgentHashReputation>.Fail("The control plane could not be reached.", "NETWORK")
                : OperationResult<AgentHashReputation>.Ok(NextResult));

        public Task<OperationResult<AgentSession>> EnrollAsync(AgentEnrollment enrollment, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<OperationResult<AgentHeartbeatResponse>> HeartbeatAsync(string deviceName, string platform, string appVersion, AgentStatusReport? status = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<OperationResult<AgentTelemetryBatchResponse>> UploadTelemetryAsync(IReadOnlyList<AgentTelemetryEvent> events, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<OperationResult> UploadPostureAsync(AgentPostureReport posture, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<OperationResult> UploadInventoryAsync(AgentInventoryReport inventory, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<OperationResult<AgentScript>> GetScriptAsync(Guid scriptId, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<OperationResult<IReadOnlyList<AgentPlugin>>> GetPluginsAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<OperationResult<AgentBranding>> GetBrandingAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<OperationResult<AgentPolicy>> GetPolicyAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<OperationResult> AcknowledgePolicyAsync(Guid policyId, int version, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<OperationResult<IReadOnlyList<AgentCommand>>> PollCommandsAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<OperationResult> AcknowledgeCommandAsync(Guid commandId, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<OperationResult> CompleteCommandAsync(Guid commandId, bool success, object? result, string? errorMessage, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<OperationResult<IReadOnlyList<ThreatIndicator>>> LookupThreatIntelAsync(IReadOnlyList<string> sha256, CancellationToken ct = default) => throw new NotSupportedException();
        public Task ClearSessionAsync(CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class RejectingHandler : HttpMessageHandler
    {
        public int Requests;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        }
    }

    private const string SampleHash = "75078e67cd2cd881c68ba86ce32b1f091ceda68d01b2fa75a7676aa1b0381216";

    private static (ThreatIntelLookupService Service, FakePlane Plane, RejectingHandler Http) Build(bool enrolled)
    {
        var plane = new FakePlane { IsEnrolled = enrolled };
        var http = new RejectingHandler();
        var service = new ThreatIntelLookupService(new HttpClient(http), new FakeSettings(), plane);
        return (service, plane, http);
    }

    [Fact]
    public async Task EnrolledDevice_UsesTheIntermediary_NotDirectCalls()
    {
        var (service, plane, http) = Build(enrolled: true);
        plane.NextResult = new AgentHashReputation
        {
            Hash = SampleHash,
            Source = "MalwareBazaar (abuse.ch) via BECETTI secure intermediary",
            FetchedAt = DateTimeOffset.UtcNow,
            MalwareBazaar = new AgentHashReputationProvider
            {
                State = "known",
                Signature = "AgentTesla",
                FileName = "invoice.pdf.exe",
                Tags = "AgentTesla, exe"
            },
            VirusTotal = new AgentHashReputationProvider { State = "malicious", Detail = "42 engines" }
        };

        var result = await service.LookupHashAsync(SampleHash);

        Assert.True(result.Success);
        Assert.NotNull(result.Value!.MalwareBazaar);
        Assert.True(result.Value.MalwareBazaar!.Found);
        Assert.Equal("AgentTesla", result.Value.MalwareBazaar.Signature);
        Assert.NotNull(result.Value.VirusTotal);
        Assert.Equal(0, http.Requests); // the API keys live on the server — no direct service calls
    }

    [Fact]
    public async Task UnknownViaIntermediary_NeverClaimsClean()
    {
        var (service, plane, http) = Build(enrolled: true);
        plane.NextResult = new AgentHashReputation
        {
            Hash = SampleHash,
            Source = "proxy",
            MalwareBazaar = new AgentHashReputationProvider
            {
                State = "unknown",
                Detail = "The hash is not in the MalwareBazaar database. Unknown does NOT mean clean — combine with local engine verdicts."
            }
        };

        var result = await service.LookupHashAsync(SampleHash);

        Assert.False(result.Value!.MalwareBazaar!.Found);
        Assert.Contains("NOT mean clean", result.Value.MalwareBazaar.RawSummary);
        Assert.Equal(0, http.Requests);
    }

    [Fact]
    public async Task NotEnrolled_HonestGuidanceWhenApiDemandsAKey()
    {
        // Without the intermediary the direct keyless call reports no_api_key —
        // the service must surface the guidance to enroll instead of pretending.
        var handler = new KeylessApiHandler();
        var service = new ThreatIntelLookupService(new HttpClient(handler), new FakeSettings(), new FakePlane { IsEnrolled = false });

        var result = await service.LookupHashAsync(SampleHash);

        Assert.False(result.Value!.MalwareBazaar!.Found);
        Assert.NotNull(result.Value.ErrorMessage);
        Assert.Contains("BECETTI SOC", result.Value.ErrorMessage);
    }

    private sealed class KeylessApiHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            // The real MalwareBazaar contract when no Auth-Key is presented.
            var payload = JsonSerializer.Serialize(new { query_status = "no_api_key" });
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(payload, Encoding.UTF8, "application/json")
            });
        }
    }
}
