using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

/// <summary>
/// Endpoint side of the control plane: signature verification, command execution, policy
/// application, telemetry buffering, the HTTP client and the agent cycle.
/// </summary>
public sealed class ControlPlaneAgentTests
{
    // Throw-away ECDSA P-256 key pair generated for this test suite only.
    private const string PublicKey =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECRi5cvay2tULfnXY5OZ5lZxCSjJOIa8VQ4ZK7jf/IXhhVGZMgRonRl3j2TpQEpfosPUWnATIPazdwnD23NAQyA==";
    private const string PrivateKey =
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg8KOuLWTozyUQoNwpU2hzSPctYxN+jLHbeqWNyyenmU+hRANCAAQJGLly9rLa1Qt+ddjk5nmVnEJKMk4hrxVDhkruN/8heGFUZkyBGidGXePZOlASl+iw9RacBMg9rN3CcPbc0BDI";
    private const string KeyId = "4f48527adb6b97a9";

    // Signature produced by an independent implementation (Node.js crypto) over the payload below.
    private const string ReferenceSignature =
        "SfWnIzb/Hvfhh7/Puchz17J1E9pYcbK9ezVKoj3g++te2ZYk5zimZrw5yPjzwtLDQXbjW+L6a6m47janN8u/+g==";

    private static AgentCommand ReferenceCommand() => new()
    {
        Id = Guid.Parse("11111111-1111-1111-1111-111111111111"),
        OrganizationId = Guid.Parse("22222222-2222-2222-2222-222222222222"),
        DeviceRecordId = Guid.Parse("33333333-3333-3333-3333-333333333333"),
        Type = "Isolate",
        ParametersJson = "{\"reason\":\"test\"}",
        CreatedAt = DateTimeOffset.FromUnixTimeMilliseconds(1794220800000),
        ExpiresAt = DateTimeOffset.FromUnixTimeMilliseconds(1794221700000),
        KeyId = KeyId,
        Signature = ReferenceSignature
    };

    /// <summary>Signs a command with the test private key, exactly as the server would.</summary>
    private static AgentCommand Signed(AgentCommand command)
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportPkcs8PrivateKey(Convert.FromBase64String(PrivateKey), out _);
        command.Signature = Convert.ToBase64String(ecdsa.SignData(
            Encoding.UTF8.GetBytes(CommandSignatureVerifier.CanonicalPayload(command)), HashAlgorithmName.SHA256));
        return command;
    }

    private sealed class FakeSettings : ISettingsService
    {
        public AppSettings Current { get; } = new();
        public string DataDirectory { get; } = Path.GetTempPath();
        public int Saves { get; private set; }
        public Task LoadAsync(CancellationToken ct = default) => Task.CompletedTask;
        public Task SaveAsync(CancellationToken ct = default)
        {
            Saves++;
            return Task.CompletedTask;
        }
        public void Save() => Saves++;
    }

    private sealed class RecordingActions : IAgentCommandActions
    {
        public List<string> Calls { get; } = new();
        public Func<string, AgentActionOutcome>? Responder { get; set; }

        private Task<AgentActionOutcome> Record(string name, string? parametersJson)
        {
            Calls.Add(name);
            return Task.FromResult(Responder?.Invoke(name) ?? AgentActionOutcome.Ok(new { name }));
        }

        public Task<AgentActionOutcome> IsolateAsync(string? parametersJson, CancellationToken ct) => Record("Isolate", parametersJson);
        public Task<AgentActionOutcome> ReleaseAsync(string? parametersJson, CancellationToken ct) => Record("Release", parametersJson);
        public Task<AgentActionOutcome> ScanAsync(string? parametersJson, CancellationToken ct) => Record("Scan", parametersJson);
        public Task<AgentActionOutcome> CollectEvidenceAsync(string? parametersJson, CancellationToken ct) => Record("CollectEvidence", parametersJson);
        public Task<AgentActionOutcome> QuarantineAsync(string? parametersJson, CancellationToken ct) => Record("Quarantine", parametersJson);
        public Task<AgentActionOutcome> RefreshPolicyAsync(string? parametersJson, CancellationToken ct) => Record("RefreshPolicy", parametersJson);
        public Task<AgentActionOutcome> InstallPatchAsync(string? parametersJson, CancellationToken ct) => Record("InstallPatch", parametersJson);
        public Task<AgentActionOutcome> RunScriptAsync(string? parametersJson, AgentScript? script, CancellationToken ct) => Record("RunScript", parametersJson);
    }

    private sealed class FakeInventory : IAgentInventoryCollector
    {
        public int Collections { get; private set; }
        public AgentInventoryReport? Report { get; set; }

        public Task<AgentInventoryReport> CollectAsync(CancellationToken ct = default)
        {
            Collections++;
            return Task.FromResult(Report ?? new AgentInventoryReport
            {
                PackageManagerAvailable = true,
                Packages = new List<AgentInventoryPackage>
                {
                    new() { Id = "Mozilla.Firefox", Name = "Firefox", InstalledVersion = "120.0", AvailableVersion = "121.0" }
                }
            });
        }
    }

    private sealed class FakeUpdater : IAppUpdaterService
    {
        public int Checks { get; private set; }
        public OperationResult<AppReleaseInfo> Result { get; set; } =
            OperationResult<AppReleaseInfo>.Ok(new AppReleaseInfo
            {
                CurrentVersion = "1.3.0.0",
                LatestVersion = "1.3.1.0",
                LatestTag = "v1.3.1.0",
                IsUpdateAvailable = true
            }, "Update available.");

        public string GetCurrentVersion() => "1.3.0.0";
        public bool IsRunningPackaged() => false;
        public Task<OperationResult<string>> DownloadAndVerifyMsixAsync(string msixUrl, string sha256Url, CancellationToken ct = default)
            => throw new NotSupportedException("Downloading is not used by this test.");

        public Task<OperationResult<AppReleaseInfo>> CheckLatestGitHubReleaseAsync(CancellationToken ct = default)
        {
            Checks++;
            return Task.FromResult(Result);
        }
    }

    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, string, HttpResponseMessage> _responder;
        public List<(string Method, string Uri, string? Authorization, string Body)> Requests { get; } = new();

        public StubHandler(Func<HttpRequestMessage, string, HttpResponseMessage> responder)
        {
            _responder = responder;
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
            Requests.Add((request.Method.Method, request.RequestUri?.ToString() ?? string.Empty, request.Headers.Authorization?.ToString(), body));
            return _responder(request, body);
        }
    }

    private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    // ------------------------------- signature verification -------------------------------

    [Fact]
    public void Signature_AcceptsAnIndependentImplementation_AndRejectsEveryTampering()
    {
        var command = ReferenceCommand();
        var now = command.CreatedAt.AddMinutes(1);

        Assert.Equal("4f48527adb6b97a9", CommandSignatureVerifier.KeyIdFor(PublicKey));
        Assert.True(CommandSignatureVerifier.Verify(command, PublicKey, now, out _));

        var wrongType = ReferenceCommand();
        wrongType.Type = "Release";
        Assert.False(CommandSignatureVerifier.Verify(wrongType, PublicKey, now, out var reason));
        Assert.Contains("signature", reason, StringComparison.OrdinalIgnoreCase);

        var wrongParameters = ReferenceCommand();
        wrongParameters.ParametersJson = "{\"reason\":\"attacker\"}";
        Assert.False(CommandSignatureVerifier.Verify(wrongParameters, PublicKey, now, out _));

        var wrongTarget = ReferenceCommand();
        wrongTarget.DeviceRecordId = Guid.NewGuid();
        Assert.False(CommandSignatureVerifier.Verify(wrongTarget, PublicKey, now, out _));

        var extended = ReferenceCommand();
        extended.ExpiresAt = extended.ExpiresAt.AddDays(30);
        Assert.False(CommandSignatureVerifier.Verify(extended, PublicKey, now, out _));

        var wrongKey = ReferenceCommand();
        wrongKey.KeyId = "0000000000000000";
        Assert.False(CommandSignatureVerifier.Verify(wrongKey, PublicKey, now, out var keyReason));
        Assert.Contains("unknown key", keyReason, StringComparison.OrdinalIgnoreCase);

        var unsigned = ReferenceCommand();
        unsigned.Signature = string.Empty;
        Assert.False(CommandSignatureVerifier.Verify(unsigned, PublicKey, now, out var unsignedReason));
        Assert.Contains("not signed", unsignedReason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Signature_RejectsExpiredAndFutureCommands()
    {
        var command = ReferenceCommand();
        Assert.False(CommandSignatureVerifier.Verify(command, PublicKey, command.ExpiresAt.AddSeconds(1), out var expired));
        Assert.Contains("expired", expired, StringComparison.OrdinalIgnoreCase);

        Assert.False(CommandSignatureVerifier.Verify(command, PublicKey, command.CreatedAt.AddMinutes(-10), out var future));
        Assert.Contains("future", future, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Signature_MatchesWhatTheServerSigns()
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportPkcs8PrivateKey(Convert.FromBase64String(PrivateKey), out _);
        var command = ReferenceCommand();
        command.Signature = Convert.ToBase64String(ecdsa.SignData(
            Encoding.UTF8.GetBytes(CommandSignatureVerifier.CanonicalPayload(command)), HashAlgorithmName.SHA256));

        Assert.Equal(
            "BECETTI-COMMAND-V1\n11111111-1111-1111-1111-111111111111\n22222222-2222-2222-2222-222222222222\n" +
            "33333333-3333-3333-3333-333333333333\nIsolate\n{\"reason\":\"test\"}\n1794220800000\n1794221700000\n4f48527adb6b97a9",
            CommandSignatureVerifier.CanonicalPayload(command));
        Assert.True(CommandSignatureVerifier.Verify(command, PublicKey, command.CreatedAt.AddMinutes(1), out _));
    }

    // ------------------------------- command execution -------------------------------

    [Fact]
    public async Task Executor_RunsASignedCommandOnce_AndRefusesAnythingElse()
    {
        var actions = new RecordingActions();
        var executor = new AgentCommandExecutor(actions);
        var now = ReferenceCommand().CreatedAt.AddMinutes(1);

        var first = await executor.ExecuteAsync(ReferenceCommand(), PublicKey, now);
        Assert.True(first.Success);
        Assert.Equal(new[] { "Isolate" }, actions.Calls);

        // The same command is never executed twice, even if the server offers it again.
        var again = await executor.ExecuteAsync(ReferenceCommand(), PublicKey, now);
        Assert.False(again.Success);
        Assert.Single(actions.Calls);

        var tampered = ReferenceCommand();
        tampered.Type = "Quarantine";
        var rejected = await executor.ExecuteAsync(tampered, PublicKey, now);
        Assert.False(rejected.Success);
        Assert.Single(actions.Calls);

        var unsupported = ReferenceCommand();
        unsupported.Id = Guid.NewGuid();
        unsupported.Type = "FormatDisk";
        var unknown = await executor.ExecuteAsync(Signed(unsupported), PublicKey, now);
        Assert.False(unknown.Success);
        Assert.Contains("Unsupported", unknown.ErrorMessage);

        actions.Responder = _ => AgentActionOutcome.Fail("The host is not isolated after the command.");
        var failing = ReferenceCommand();
        failing.Id = Guid.NewGuid();
        var failed = await executor.ExecuteAsync(Signed(failing), PublicKey, now);
        Assert.False(failed.Success);
        Assert.Equal("The host is not isolated after the command.", failed.ErrorMessage);
    }

    // ------------------------------- policy application -------------------------------

    [Fact]
    public async Task Policy_AppliesOnlyManagedSettings_AndSkipsUnsafeOnes()
    {
        var settings = new FakeSettings();
        settings.Current.UsbAutoScanEnabled = true;
        settings.Current.HostsGuardEnabled = true;
        var applier = new AgentPolicyApplier(settings);

        var result = await applier.ApplyAsync(new AgentPolicySettings
        {
            RealTimeYaraGuard = true,
            UsbAutoScan = true,            // already true: no change
            HostsGuard = false,
            ScheduledScanIntervalHours = 500, // clamped to 168
            AppLock = true,                // no PIN: skipped
            CriticalAlertWebhookUrl = "http://insecure.example.test/hook", // not HTTPS: skipped
            HeartbeatSeconds = 60,
            UploadTelemetry = false,
            UploadPosture = true
        });

        Assert.True(settings.Current.RealTimeYaraGuardEnabled);
        Assert.True(settings.Current.UsbAutoScanEnabled);
        Assert.False(settings.Current.HostsGuardEnabled);
        Assert.Equal(168, settings.Current.ScheduledScanIntervalHours);
        Assert.False(settings.Current.AppLockEnabled);
        Assert.Equal(string.Empty, settings.Current.CriticalAlertWebhookUrl);
        Assert.Equal(1, settings.Saves);

        Assert.Contains("RealTimeYaraGuard", result.Changed);
        Assert.Contains("HostsGuard", result.Changed);
        Assert.DoesNotContain("UsbAutoScan", result.Changed);
        Assert.Equal(2, result.Skipped.Count);
        Assert.Equal(60, result.HeartbeatSeconds);
        Assert.False(result.UploadTelemetry);
        Assert.True(result.UploadPosture);

        // Nothing managed, nothing saved.
        var before = settings.Saves;
        var empty = await applier.ApplyAsync(new AgentPolicySettings());
        Assert.Empty(empty.Changed);
        Assert.Equal(before, settings.Saves);
    }

    // ------------------------------- telemetry buffer -------------------------------

    [Fact]
    public void TelemetryQueue_IsBoundedAndDrainsOldestFirst()
    {
        var queue = new AgentTelemetryQueue(capacity: 3);
        for (var i = 1; i <= 5; i++)
            queue.Enqueue(new AgentTelemetryEvent { EventType = "scan.completed", Title = $"event-{i}" });

        Assert.Equal(3, queue.Count);
        Assert.Equal(2, queue.Dropped);

        var drained = queue.Drain(10);
        Assert.Equal(new[] { "event-3", "event-4", "event-5" }, drained.Select(e => e.Title));
        Assert.Equal(0, queue.Count);
        Assert.Empty(queue.Drain(10));
    }

    [Fact]
    public void TelemetryQueue_NormalizesEventsToTheServerLimits()
    {
        var queue = new AgentTelemetryQueue();
        queue.Enqueue(new AgentTelemetryEvent
        {
            EventType = new string('a', 100),
            Severity = "Critical",
            Title = new string('b', 400),
            Detail = new string('c', 5000),
            Sha256 = "not-a-hash",
            OccurredAt = default
        });

        var queued = Assert.Single(queue.Drain(1));
        Assert.Equal(64, queued.EventType.Length);
        Assert.Equal(256, queued.Title.Length);
        Assert.Equal(4000, queued.Detail!.Length);
        Assert.Null(queued.Sha256);
        Assert.True(queued.OccurredAt > DateTimeOffset.UtcNow.AddMinutes(-1));
    }

    // ------------------------------- HTTP client -------------------------------

    [Fact]
    public async Task Client_Enrolls_StoresTheCredential_AndForgetsItWhenTheServerRejectsIt()
    {
        var store = new InMemoryAgentSessionStore();
        var handler = new StubHandler((request, _) =>
        {
            var path = request.RequestUri!.AbsolutePath;
            if (path == "/api/v1/agent/enroll")
            {
                return Json(HttpStatusCode.OK, """
                    {"deviceRecordId":"33333333-3333-3333-3333-333333333333","organizationId":"22222222-2222-2222-2222-222222222222",
                     "organizationName":"Northwind","deviceToken":"bcd_token","commandKeyId":"4f48527adb6b97a9",
                     "commandPublicKey":"MFkw","heartbeatSeconds":120}
                    """);
            }

            if (path == "/api/v1/agent/heartbeat")
                return Json(HttpStatusCode.OK, """{"serverTime":"2026-12-09T08:00:00+00:00","isolated":false,"policyVersion":3,"pendingCommands":1}""");

            if (path == "/api/v1/agent/commands")
                return Json(HttpStatusCode.OK, """[{"id":"11111111-1111-1111-1111-111111111111","type":"Scan","keyId":"k","signature":"s"}]""");

            return Json(HttpStatusCode.Unauthorized, """{"error":"The device credential is invalid or revoked."}""");
        });

        var client = new ControlPlaneClient(new HttpClient(handler), store);

        var notEnrolled = await client.HeartbeatAsync("PC", "Windows", "1.3.0.0");
        Assert.False(notEnrolled.Success);
        Assert.Equal("NOT_ENROLLED", notEnrolled.ErrorCode);

        var enrolled = await client.EnrollAsync(new AgentEnrollment
        {
            BaseUrl = "https://api.example.test/",
            EnrollmentToken = "bse_token",
            DeviceId = "WIN-001",
            DeviceName = "WIN-001",
            Platform = "Windows 11",
            AppVersion = "1.3.0.0"
        });
        Assert.True(enrolled.Success);
        Assert.Equal("bcd_token", enrolled.Value!.DeviceToken);
        Assert.Equal(120, enrolled.Value.HeartbeatSeconds);
        Assert.True(client.IsEnrolled);

        // The credential is persisted so the endpoint stays enrolled across restarts.
        var restored = new ControlPlaneClient(new HttpClient(handler), store);
        await restored.LoadAsync();
        Assert.True(restored.IsEnrolled);
        Assert.Equal("Northwind", restored.Session!.OrganizationName);

        var heartbeat = await client.HeartbeatAsync("PC", "Windows", "1.3.0.0");
        Assert.True(heartbeat.Success);
        Assert.Equal(3, heartbeat.Value!.PolicyVersion);
        Assert.Equal("Device bcd_token", handler.Requests.Last().Authorization);

        var commands = await client.PollCommandsAsync();
        Assert.True(commands.Success);
        Assert.Equal("Scan", commands.Value![0].Type);

        // A revoked credential ends the session instead of retrying forever.
        var rejected = await client.AcknowledgeCommandAsync(Guid.NewGuid());
        Assert.False(rejected.Success);
        Assert.Equal("UNAUTHORIZED", rejected.ErrorCode);
        Assert.False(client.IsEnrolled);
        Assert.Null(await store.LoadAsync());
    }

    // ------------------------------- agent cycle -------------------------------

    private sealed class FakeClient : IControlPlaneClient
    {
        public FakeClient(AgentSession session)
        {
            Session = session;
        }

        public bool IsEnrolled => Session is not null;
        public AgentSession? Session { get; private set; }
        public int HeartbeatPolicyVersion { get; set; }
        public AgentPolicy Policy { get; set; } = new() { Version = 0 };
        public List<AgentCommand> Commands { get; } = new();
        public List<(Guid Id, bool Success, object? Result, string? Error)> Completed { get; } = new();
        public List<(Guid PolicyId, int Version)> AcknowledgedPolicies { get; } = new();
        public int TelemetryUploads { get; private set; }
        public int PostureUploads { get; private set; }
        public bool FailTelemetry { get; set; }

        public Task<OperationResult<AgentSession>> EnrollAsync(AgentEnrollment enrollment, CancellationToken ct = default) =>
            Task.FromResult(OperationResult<AgentSession>.Ok(Session!));

        public AgentStatusReport? LastStatus { get; private set; }
        public int Heartbeats { get; private set; }

        public Task<OperationResult<AgentHeartbeatResponse>> HeartbeatAsync(string deviceName, string platform, string appVersion, AgentStatusReport? status = null, CancellationToken ct = default)
        {
            LastStatus = status;
            Heartbeats++;
            return Task.FromResult(OperationResult<AgentHeartbeatResponse>.Ok(new AgentHeartbeatResponse
            {
                ServerTime = DateTimeOffset.UtcNow,
                PolicyVersion = HeartbeatPolicyVersion,
                PendingCommands = Commands.Count,
                OpenAlerts = 2
            }));
        }

        public Task<OperationResult<AgentTelemetryBatchResponse>> UploadTelemetryAsync(IReadOnlyList<AgentTelemetryEvent> events, CancellationToken ct = default)
        {
            if (FailTelemetry)
                return Task.FromResult(OperationResult<AgentTelemetryBatchResponse>.Fail("The server is unreachable.", "NETWORK"));

            TelemetryUploads++;
            return Task.FromResult(OperationResult<AgentTelemetryBatchResponse>.Ok(new AgentTelemetryBatchResponse { Accepted = events.Count }));
        }

        public Task<OperationResult> UploadPostureAsync(AgentPostureReport posture, CancellationToken ct = default)
        {
            PostureUploads++;
            return Task.FromResult(OperationResult.Ok());
        }

        public int InventoryUploads { get; private set; }

        public Task<OperationResult> UploadInventoryAsync(AgentInventoryReport inventory, CancellationToken ct = default)
        {
            InventoryUploads++;
            return Task.FromResult(OperationResult.Ok());
        }

        public List<AgentPlugin> Plugins { get; } = new();
        public AgentBranding Branding { get; set; } = new();
        public int BrandingRequests { get; private set; }

        public Task<OperationResult<IReadOnlyList<AgentPlugin>>> GetPluginsAsync(CancellationToken ct = default) =>
            Task.FromResult(OperationResult<IReadOnlyList<AgentPlugin>>.Ok(Plugins.ToList()));

        public Task<OperationResult<AgentBranding>> GetBrandingAsync(CancellationToken ct = default)
        {
            BrandingRequests++;
            return Task.FromResult(OperationResult<AgentBranding>.Ok(Branding));
        }

        public AgentScript? Script { get; set; }

        public Task<OperationResult<AgentScript>> GetScriptAsync(Guid scriptId, CancellationToken ct = default) =>
            Task.FromResult(Script is null
                ? OperationResult<AgentScript>.Fail("The script is not available.", "HTTP_404")
                : OperationResult<AgentScript>.Ok(Script));

        public Task<OperationResult<AgentPolicy>> GetPolicyAsync(CancellationToken ct = default) =>
            Task.FromResult(OperationResult<AgentPolicy>.Ok(Policy));

        public Task<OperationResult> AcknowledgePolicyAsync(Guid policyId, int version, CancellationToken ct = default)
        {
            AcknowledgedPolicies.Add((policyId, version));
            return Task.FromResult(OperationResult.Ok());
        }

        public Task<OperationResult<IReadOnlyList<AgentCommand>>> PollCommandsAsync(CancellationToken ct = default)
        {
            var commands = Commands.ToList();
            Commands.Clear();
            return Task.FromResult(OperationResult<IReadOnlyList<AgentCommand>>.Ok(commands));
        }

        public Task<OperationResult> AcknowledgeCommandAsync(Guid commandId, CancellationToken ct = default) =>
            Task.FromResult(OperationResult.Ok());

        public Task<OperationResult> CompleteCommandAsync(Guid commandId, bool success, object? result, string? errorMessage, CancellationToken ct = default)
        {
            Completed.Add((commandId, success, result, errorMessage));
            return Task.FromResult(OperationResult.Ok());
        }

        public Task<OperationResult<IReadOnlyList<ThreatIndicator>>> LookupThreatIntelAsync(IReadOnlyList<string> sha256, CancellationToken ct = default) =>
            Task.FromResult(OperationResult<IReadOnlyList<ThreatIndicator>>.Ok(Array.Empty<ThreatIndicator>()));

        public Task ClearSessionAsync(CancellationToken ct = default)
        {
            Session = null;
            return Task.CompletedTask;
        }

        public Task<OperationResult<AgentHashReputation>> HashReputationAsync(string hash, CancellationToken ct = default) =>
            Task.FromResult(OperationResult<AgentHashReputation>.Fail("Not exercised in these tests.", "NOT_IMPLEMENTED"));
    }

    private sealed class FakePosture : IAgentPostureCollector
    {
        public int Collections { get; private set; }
        public AgentPostureReport? Report { get; set; }

        public Task<AgentPostureReport> CollectAsync(CancellationToken ct = default)
        {
            Collections++;
            return Task.FromResult(Report ?? new AgentPostureReport { SecurityScore = 91, AntivirusEnabled = true });
        }
    }

    [Fact]
    public async Task AgentCycle_AppliesPolicy_ExecutesSignedCommand_UploadsTelemetryAndPosture()
    {
        var settings = new FakeSettings();
        var actions = new RecordingActions();
        var queue = new AgentTelemetryQueue();
        var posture = new FakePosture();
        var client = new FakeClient(new AgentSession
        {
            BaseUrl = "https://api.example.test",
            DeviceToken = "bcd_token",
            CommandKeyId = KeyId,
            CommandPublicKey = PublicKey
        })
        {
            HeartbeatPolicyVersion = 2,
            Policy = new AgentPolicy
            {
                PolicyId = Guid.NewGuid(),
                Name = "Standard",
                Version = 2,
                Settings = new AgentPolicySettings { RealTimeYaraGuard = true, HeartbeatSeconds = 60, UploadTelemetry = true, UploadPosture = true }
            }
        };

        var command = ReferenceCommand();
        command.Id = Guid.NewGuid();
        command.CreatedAt = DateTimeOffset.UtcNow.AddSeconds(-30);
        command.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10);
        using (var ecdsa = ECDsa.Create())
        {
            ecdsa.ImportPkcs8PrivateKey(Convert.FromBase64String(PrivateKey), out _);
            command.Signature = Convert.ToBase64String(ecdsa.SignData(
                Encoding.UTF8.GetBytes(CommandSignatureVerifier.CanonicalPayload(command)), HashAlgorithmName.SHA256));
        }

        client.Commands.Add(command);
        queue.Enqueue(new AgentTelemetryEvent { EventType = "malware.detected", Severity = "Critical", Title = "Trojan" });

        var agent = new ControlPlaneAgentService(client, new AgentCommandExecutor(actions), queue, new AgentPolicyApplier(settings), posture);
        var report = await agent.RunCycleAsync();

        Assert.True(report.Reachable);
        Assert.Equal(2, report.PolicyVersion);
        Assert.Equal(new[] { "RealTimeYaraGuard" }, report.PolicyChanges);
        Assert.True(settings.Current.RealTimeYaraGuardEnabled);
        Assert.Equal(60, agent.HeartbeatSeconds);
        Assert.Equal(2, agent.AppliedPolicyVersion);
        Assert.Single(client.AcknowledgedPolicies);
        Assert.Equal(2, client.AcknowledgedPolicies[0].Version);

        Assert.Equal(1, report.CommandsExecuted);
        Assert.Equal(new[] { "Isolate" }, actions.Calls);
        var completed = Assert.Single(client.Completed);
        Assert.True(completed.Success);

        Assert.Equal(1, report.TelemetryUploaded);
        Assert.Equal(1, client.TelemetryUploads);
        Assert.Equal(0, queue.Count);
        Assert.True(report.PostureUploaded);
        Assert.Equal(1, posture.Collections);

        // A failed upload keeps the events for the next cycle.
        client.FailTelemetry = true;
        queue.Enqueue(new AgentTelemetryEvent { EventType = "scan.completed", Title = "Scan" });
        var second = await agent.RunCycleAsync();
        Assert.Equal(0, second.TelemetryUploaded);
        Assert.Equal(1, queue.Count);
        Assert.Contains(second.Notes, n => n.Contains("Telemetry was not accepted", StringComparison.Ordinal));

        // The policy is not fetched again while the version is unchanged.
        Assert.Single(client.AcknowledgedPolicies);
    }

    [Fact]
    public async Task AgentCycle_ReportsAnUnsignedCommandAsFailed_WithoutRunningIt()
    {
        var client = new FakeClient(new AgentSession { CommandPublicKey = PublicKey, CommandKeyId = KeyId })
        {
            HeartbeatPolicyVersion = 0
        };
        var actions = new RecordingActions();
        var agent = new ControlPlaneAgentService(
            client, new AgentCommandExecutor(actions), new AgentTelemetryQueue(), new AgentPolicyApplier(new FakeSettings()), new FakePosture());

        client.Commands.Add(new AgentCommand
        {
            Id = Guid.NewGuid(),
            Type = "Isolate",
            CreatedAt = DateTimeOffset.UtcNow.AddMinutes(-1),
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5),
            KeyId = KeyId,
            Signature = "not-a-signature"
        });

        var report = await agent.RunCycleAsync();
        Assert.Equal(1, report.CommandsExecuted);
        Assert.Empty(actions.Calls);
        var completed = Assert.Single(client.Completed);
        Assert.False(completed.Success);
        Assert.Contains("signature", completed.Error!, StringComparison.OrdinalIgnoreCase);
    }

    // ------------------------------- scripts, inventory, DLP -------------------------------

    [Theory]
    [InlineData("Get-Process -Name chrome | Stop-Process -Force", true)]
    [InlineData("$p = Get-Process -Name chrome; $p.Count", true)]
    [InlineData("Get-Service | Where-Object { $_.Status -eq 'Stopped' } | Start-Service", true)]
    [InlineData("if ($true) { Get-Process } else { Write-Output 'none' }", true)]
    [InlineData("foreach ($i in 1..3) { Write-Output $i }", true)]
    [InlineData("Remove-Item -Path 'C:\\temp\\x'", false)]
    [InlineData("& calc.exe", false)]
    [InlineData("$c = 'Remove-Item'; $c -Recurse", false)]
    [InlineData("Invoke-Expression 'Get-Process'", false)]
    [InlineData("Get-Process | Invoke-Expression", false)]
    [InlineData("$(Get-Process)", false)]
    [InlineData("cmd /c dir", false)]
    [InlineData(". .\\evil.ps1", false)]
    [InlineData("Get-Process `; Stop-Process", false)]
    public void ScriptScanner_AllowsOnlyCmdletsOnTheAllowList(string body, bool expected)
    {
        var allowed = new[] { "Get-Process", "Stop-Process", "Get-Service", "Where-Object", "Start-Service", "Write-Output", "Invoke-Expression" };
        var review = AgentScriptSafetyScanner.Review(body, allowed, AgentScriptSafetyScanner.DefaultDenyList);

        if (expected)
            Assert.Null(review);
        else
            Assert.NotNull(review);
    }

    [Fact]
    public void ScriptScanner_RejectsADeniedCmdletEvenWhenTheScriptAllowsIt()
    {
        var review = AgentScriptSafetyScanner.Review(
            "Start-Process -FilePath calc.exe", new[] { "Start-Process" }, AgentScriptSafetyScanner.DefaultDenyList);
        Assert.Contains("deny-list", review);
    }

    [Fact]
    public void DlpDetectors_FindCardsIbansAndSecrets_AndIgnoreOrdinaryText()
    {
        string[] enabled = { "CreditCard", "Iban", "Secret" };

        Assert.Equal(new[] { "CreditCard" }, DlpDetectors.Detect("card 4111 1111 1111 1111 expires soon", enabled));
        Assert.Empty(DlpDetectors.Detect("card 4111 1111 1111 1112", enabled));           // Luhn fails
        Assert.Empty(DlpDetectors.Detect("order 1234567890123456", enabled));             // Luhn fails
        Assert.Equal(new[] { "Iban" }, DlpDetectors.Detect("pay to GB82 WEST 1234 5698 7654 32 please", enabled));
        Assert.Empty(DlpDetectors.Detect("GB82 WEST 1234 5698 7654 33", enabled));         // checksum fails
        Assert.Equal(new[] { "Secret" }, DlpDetectors.Detect("token ghp_" + new string('a', 36), enabled));
        Assert.Equal(new[] { "Secret" }, DlpDetectors.Detect("AKIAIOSFODNN7EXAMPLE", enabled));
        Assert.Empty(DlpDetectors.Detect("nothing sensitive here", enabled));
        Assert.Empty(DlpDetectors.Detect("4111 1111 1111 1111", new[] { "Iban" }));       // detector not enabled
    }

    [Fact]
    public void DlpClipboardInspector_FollowsThePolicy_AndItsExceptions()
    {
        var state = new DlpPolicyState();
        var inspector = new DlpClipboardInspector(state);
        const string card = "4111 1111 1111 1111";

        Assert.False(inspector.Inspect(card, "chrome.exe").Sensitive); // not enabled yet

        state.Apply(new AgentPolicySettings
        {
            DlpClipboardInspection = true,
            DlpClipboardAction = "Block",
            DlpDetectors = new List<string> { "CreditCard" },
            DlpNoticeText = "Copies of payment cards are blocked.",
            DlpExceptionProcesses = new List<string> { "keepass.exe" }
        });

        var blocked = inspector.Inspect(card, "chrome.exe");
        Assert.True(blocked.Sensitive);
        Assert.Equal("Block", blocked.Action);
        Assert.Equal(new[] { "CreditCard" }, blocked.Detectors);
        Assert.Equal("Copies of payment cards are blocked.", blocked.Notice);

        Assert.False(inspector.Inspect(card, "keepass.exe").Sensitive);   // exception
        Assert.False(inspector.Inspect("hello", "chrome.exe").Sensitive);  // nothing detected

        state.Apply(new AgentPolicySettings { DlpClipboardAction = "Audit" });
        Assert.Equal("Audit", inspector.Inspect(card, "chrome.exe").Action);
        Assert.False(DlpClipboardDecision.None.Sensitive);
    }

    [Fact]
    public async Task AgentCycle_FetchesTheScriptOfASignedCommand_AndRefusesAHashMismatch()
    {
        var settings = new FakeSettings();
        var actions = new RecordingActions();
        var queue = new AgentTelemetryQueue();
        var posture = new FakePosture();
        var scriptId = Guid.NewGuid();
        const string body = "Get-Process -Name chrome";
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(body))).ToLowerInvariant();
        var client = new FakeClient(new AgentSession
        {
            BaseUrl = "https://api.example.test",
            DeviceToken = "bcd_token",
            CommandKeyId = KeyId,
            CommandPublicKey = PublicKey
        })
        {
            Script = new AgentScript
            {
                Id = scriptId,
                Version = 2,
                Sha256 = hash,
                Body = body,
                AllowedCommands = new List<string> { "Get-Process" }
            }
        };

        var agent = new ControlPlaneAgentService(client, new AgentCommandExecutor(actions), queue, new AgentPolicyApplier(settings), posture);
        client.Commands.Add(RunScriptCommand(scriptId, hash));
        await agent.RunCycleAsync();

        Assert.Equal(new[] { "RunScript" }, actions.Calls);
        var completed = Assert.Single(client.Completed);
        Assert.True(completed.Success);

        // The server now returns a body that does not match the signed hash: nothing may run.
        actions.Calls.Clear();
        client.Completed.Clear();
        client.Script = new AgentScript
        {
            Id = scriptId,
            Version = 2,
            Sha256 = hash,
            Body = "Remove-Item -Recurse C:\\",
            AllowedCommands = new List<string> { "Remove-Item" }
        };
        client.Commands.Add(RunScriptCommand(scriptId, hash));
        await agent.RunCycleAsync();

        Assert.Empty(actions.Calls);
        completed = Assert.Single(client.Completed);
        Assert.False(completed.Success);
        Assert.Contains("hash", completed.Error!, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>A validly signed RunScript command naming the script and the hash it must match.</summary>
    private static AgentCommand RunScriptCommand(Guid scriptId, string sha256) => Signed(new AgentCommand
    {
        Id = Guid.NewGuid(),
        OrganizationId = Guid.NewGuid(),
        DeviceRecordId = Guid.NewGuid(),
        Type = "RunScript",
        ParametersJson = JsonSerializer.Serialize(new { scriptId, version = 2, sha256 }),
        CreatedAt = DateTimeOffset.UtcNow.AddSeconds(-30),
        ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10),
        KeyId = KeyId
    });

    [Fact]
    public async Task AgentCycle_UploadsTheSoftwareInventory_OnTheFirstCycle()
    {
        var client = new FakeClient(new AgentSession
        {
            BaseUrl = "https://api.example.test",
            DeviceToken = "bcd_token",
            CommandKeyId = KeyId,
            CommandPublicKey = PublicKey
        });
        var inventory = new FakeInventory();
        var agent = new ControlPlaneAgentService(
            client, new AgentCommandExecutor(new RecordingActions()), new AgentTelemetryQueue(),
            new AgentPolicyApplier(new FakeSettings()), new FakePosture(), inventory);

        var first = await agent.RunCycleAsync();
        Assert.True(first.InventoryUploaded);
        Assert.Equal(1, inventory.Collections);
        Assert.Equal(1, client.InventoryUploads);

        await agent.RunCycleAsync();
        Assert.Equal(1, client.InventoryUploads); // not again on the second cycle
    }

    // ------------------------------- signed plugins and branding -------------------------------

    /// <summary>Stands in for the native YARA engine: records imports and removals, nothing else.</summary>
    private class YaraProxy : DispatchProxy
    {
        public List<string> Imported { get; } = new();
        public List<string> Removed { get; } = new();
        public bool AcceptImports { get; set; } = true;

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            switch (targetMethod?.Name)
            {
                case "ImportRuleFileAsync":
                {
                    var path = (string)args![0]!;
                    if (!AcceptImports)
                        return Task.FromResult(OperationResult<YaraRuleFileInfo>.Fail("yarac64.exe rejected the rules.", "INVALID_RULE"));
                    Imported.Add(path);
                    var info = new YaraRuleFileInfo { Id = "user:" + Path.GetFileName(path), FileName = Path.GetFileName(path) };
                    return Task.FromResult(OperationResult<YaraRuleFileInfo>.Ok(info));
                }
                case "RemoveRuleFileAsync":
                {
                    var ruleId = (string)args![0]!;
                    Removed.Add(ruleId);
                    return Task.FromResult(OperationResult<YaraEngineInfo>.Ok(new YaraEngineInfo()));
                }
                default:
                    throw new NotSupportedException(targetMethod?.Name ?? "unknown");
            }
        }
    }

    private sealed class PluginSettings : ISettingsService
    {
        public PluginSettings(string directory) => DataDirectory = directory;
        public AppSettings Current { get; } = new();
        public string DataDirectory { get; }
        public Task LoadAsync(CancellationToken ct = default) => Task.CompletedTask;
        public Task SaveAsync(CancellationToken ct = default) => Task.CompletedTask;
        public void Save() { }
    }

    private static AgentPlugin SignedPlugin(Guid pluginId, int version, string content)
    {
        var plugin = new AgentPlugin
        {
            PluginId = pluginId,
            Name = "Test pack",
            Category = "Yara",
            Version = version,
            Content = content,
            Sha256 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content))).ToLowerInvariant(),
            SizeBytes = Encoding.UTF8.GetByteCount(content)
        };
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportPkcs8PrivateKey(Convert.FromBase64String(PrivateKey), out _);
        plugin.Signature = Convert.ToBase64String(ecdsa.SignData(
            Encoding.UTF8.GetBytes(AgentPluginService.CanonicalPayload(plugin)), HashAlgorithmName.SHA256));
        plugin.KeyId = KeyId;
        return plugin;
    }

    [Fact]
    public async Task PluginService_ImportsOnlySignedContent_AndRemovesWhatIsNoLongerEnabled()
    {
        var directory = Path.Combine(Path.GetTempPath(), "becetti-plugin-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var proxy = DispatchProxy.Create<IYaraEngineService, YaraProxy>();
            var recorder = (YaraProxy)(object)proxy;
            var service = new AgentPluginService(proxy, new PluginSettings(directory));
            var pluginId = Guid.NewGuid();
            const string content = "rule becetti_test { strings: $a = \"test\" condition: $a }";

            // Tampered content: the hash no longer matches the signature.
            var tampered = SignedPlugin(pluginId, 1, content);
            tampered.Content = content.Replace("test", "tset");
            var refused = await service.ApplyAsync(new[] { tampered }, PublicKey);
            Assert.Equal(0, refused.Imported);
            Assert.Empty(recorder.Imported);
            Assert.Contains(refused.Notes, note => note.Contains("hash"));

            // A signature made by another key is refused.
            var foreign = SignedPlugin(pluginId, 1, content);
            using (var other = ECDsa.Create())
            {
                foreign.Signature = Convert.ToBase64String(other.SignData(
                    Encoding.UTF8.GetBytes(AgentPluginService.CanonicalPayload(foreign)), HashAlgorithmName.SHA256));
            }

            var foreignResult = await service.ApplyAsync(new[] { foreign }, PublicKey);
            Assert.Equal(0, foreignResult.Imported);
            Assert.Empty(recorder.Imported);

            // The authentic version is imported once.
            var authentic = SignedPlugin(pluginId, 1, content);
            var applied = await service.ApplyAsync(new[] { authentic }, PublicKey);
            Assert.Equal(1, applied.Imported);
            Assert.Single(recorder.Imported);
            var fileName = "becetti-plugin-" + pluginId.ToString("N") + "-v1.yar";
            Assert.EndsWith(fileName, recorder.Imported[0]);
            var ruleId = "user:" + fileName;

            var again = await service.ApplyAsync(new[] { authentic }, PublicKey);
            Assert.Equal(0, again.Imported);
            Assert.Single(recorder.Imported); // not imported twice

            // A new version replaces the old rule file.
            var v2 = SignedPlugin(pluginId, 2, content + "\nrule becetti_test2 { condition: true }");
            var upgraded = await service.ApplyAsync(new[] { v2 }, PublicKey);
            Assert.Equal(1, upgraded.Imported);
            Assert.Equal(new[] { ruleId }, recorder.Removed);

            // Disabling removes it again.
            var disabled = await service.ApplyAsync(Array.Empty<AgentPlugin>(), PublicKey);
            Assert.Equal(1, disabled.Removed);
            Assert.Equal(2, recorder.Removed.Count);

            // Content the native compiler rejects is reported and not recorded as applied.
            recorder.AcceptImports = false;
            var rejected = await service.ApplyAsync(new[] { SignedPlugin(pluginId, 3, content) }, PublicKey);
            Assert.Equal(0, rejected.Imported);
            Assert.Contains(rejected.Notes, note => note.Contains("YARA compiler"));
            var afterRejection = await service.ApplyAsync(new[] { SignedPlugin(pluginId, 3, content) }, PublicKey);
            Assert.Equal(0, afterRejection.Imported); // tried again, because nothing was recorded
        }
        finally
        {
            try { Directory.Delete(directory, recursive: true); } catch { }
        }
    }

    [Fact]
    public void BrandingState_AcceptsOnlyPrintableNamesAndHexColors()
    {
        var state = new AgentBrandingState();
        var changes = 0;
        state.Changed += _ => changes++;

        state.Update(new AgentBranding { BrandName = "Acme Managed Security", PrimaryColor = "#0a84ff" });
        Assert.Equal("Acme Managed Security", state.Current!.BrandName);
        Assert.Equal("#0A84FF", state.Current.PrimaryColor);
        Assert.Equal(1, changes);

        state.Update(new AgentBranding { BrandName = "Acme Managed Security", PrimaryColor = "#0A84FF" });
        Assert.Equal(1, changes); // nothing changed

        state.Update(new AgentBranding { BrandName = "Evil\u0007Name", PrimaryColor = "red; background:url(x)" });
        Assert.Null(state.Current!.BrandName);
        Assert.Null(state.Current.PrimaryColor);
        Assert.Equal(2, changes);

        state.Update(null);
        Assert.Null(state.Current);
        Assert.Equal(2, changes); // clearing does not raise a change
    }

    [Fact]
    public async Task AgentCycle_AppliesPluginsAndBranding_OnTheFirstCycle()
    {
        var client = new FakeClient(new AgentSession
        {
            BaseUrl = "https://api.example.test",
            DeviceToken = "bcd_token",
            CommandKeyId = KeyId,
            CommandPublicKey = PublicKey
        })
        {
            Branding = new AgentBranding { BrandName = "Acme", PrimaryColor = "#123456" }
        };
        client.Plugins.Add(new AgentPlugin { PluginId = Guid.NewGuid(), Name = "Pack", Version = 1 });
        var branding = new AgentBrandingState();
        var agent = new ControlPlaneAgentService(
            client, new AgentCommandExecutor(new RecordingActions()), new AgentTelemetryQueue(),
            new AgentPolicyApplier(new FakeSettings()), new FakePosture(), null, new NoopPluginService(), branding);

        var first = await agent.RunCycleAsync();
        Assert.Equal(1, first.PluginsApplied);
        Assert.Equal("Acme", branding.Current!.BrandName);
        Assert.Equal("#123456", branding.Current.PrimaryColor);
        Assert.Equal(1, client.BrandingRequests);

        await agent.RunCycleAsync();
        Assert.Equal(1, client.BrandingRequests); // not on every cycle
    }

    [Fact]
    public async Task AgentCycle_SendsMeasuredStatusWithEveryHeartbeat()
    {
        var client = new FakeClient(new AgentSession
        {
            BaseUrl = "https://api.example.test",
            DeviceToken = "bcd_token",
            CommandKeyId = KeyId,
            CommandPublicKey = PublicKey
        });
        var lastScan = DateTimeOffset.UtcNow.AddHours(-4);
        var verified = DateTimeOffset.UtcNow.AddDays(-1);
        var posture = new FakePosture
        {
            Report = new AgentPostureReport
            {
                SecurityScore = 71,
                AntivirusEnabled = true,
                RealTimeProtection = true,
                FirewallEnabled = false,
                BitLockerEnabled = true,
                LastScanUtc = lastScan
            }
        };
        var inventory = new FakeInventory
        {
            Report = new AgentInventoryReport
            {
                PackageManagerAvailable = true,
                Packages = new List<AgentInventoryPackage>
                {
                    new() { Id = "Mozilla.Firefox", AvailableVersion = "121.0" },
                    new() { Id = "7zip.7zip" }
                }
            }
        };
        var settings = new PluginSettings(Path.Combine(Path.GetTempPath(), "becetti-status-" + Guid.NewGuid().ToString("N")));
        settings.Current.LastVerifiedScan = verified;
        var agent = new ControlPlaneAgentService(
            client, new AgentCommandExecutor(new RecordingActions()), new AgentTelemetryQueue(),
            new AgentPolicyApplier(new FakeSettings()), posture, inventory, null, null, settings);

        await agent.RunCycleAsync();

        var status = client.LastStatus;
        Assert.NotNull(status);
        Assert.Equal(71, status!.SecurityScore);
        Assert.True(status.AntivirusEnabled);
        Assert.True(status.RealTimeProtection);
        Assert.False(status.FirewallEnabled);
        Assert.True(status.BitLockerEnabled);
        Assert.Equal(lastScan, status.LastScanAt);
        Assert.Equal(verified, status.LastVerifiedScanAt);
        Assert.True(status.PackageManagerAvailable);
        Assert.Equal(2, status.OutdatedPackages);
        Assert.Equal(2, agent.OpenAlerts); // what the control plane has open for this device

        // The next heartbeat carries the same measured status without measuring again.
        await agent.RunCycleAsync();
        Assert.Equal(2, client.Heartbeats);
        Assert.Equal(1, posture.Collections);
        Assert.Equal(1, inventory.Collections);
        Assert.Same(status, client.LastStatus);
    }

    [Fact]
    public async Task AgentCycle_CarriesTheAppUpdateState_WithTheInventory()
    {
        var client = new FakeClient(new AgentSession
        {
            BaseUrl = "https://api.example.test",
            DeviceToken = "bcd_token",
            CommandKeyId = KeyId,
            CommandPublicKey = PublicKey
        });
        var updater = new FakeUpdater();
        var agent = new ControlPlaneAgentService(
            client, new AgentCommandExecutor(new RecordingActions()), new AgentTelemetryQueue(),
            new AgentPolicyApplier(new FakeSettings()), new FakePosture(), null, null, null, null, updater);

        await agent.RunCycleAsync();

        var status = client.LastStatus;
        Assert.NotNull(status);
        Assert.True(status!.AppUpdateAvailable);
        Assert.Equal("1.3.1.0", status.LatestAppVersion);
        Assert.NotNull(status.LastUpdateCheckAt);
        Assert.Equal(1, updater.Checks);

        await agent.RunCycleAsync();
        Assert.Equal(1, updater.Checks); // not on every cycle
    }

    [Fact]
    public async Task AgentCycle_KeepsTheLastKnownUpdateState_WhenTheCheckFails()
    {
        var client = new FakeClient(new AgentSession
        {
            BaseUrl = "https://api.example.test",
            DeviceToken = "bcd_token",
            CommandKeyId = KeyId,
            CommandPublicKey = PublicKey
        });
        var updater = new FakeUpdater
        {
            Result = OperationResult<AppReleaseInfo>.Fail("GitHub Releases API returned HTTP 404.", "GITHUB_HTTP_ERROR")
        };
        var agent = new ControlPlaneAgentService(
            client, new AgentCommandExecutor(new RecordingActions()), new AgentTelemetryQueue(),
            new AgentPolicyApplier(new FakeSettings()), new FakePosture(), null, null, null, null, updater);

        var report = await agent.RunCycleAsync();

        // Nothing was measured, so nothing is claimed.
        Assert.True(client.LastStatus is null || client.LastStatus.AppUpdateAvailable is null);
        Assert.Null(client.LastStatus?.LastUpdateCheckAt);
        Assert.Contains(report.Notes, note => note.Contains("app update state", StringComparison.OrdinalIgnoreCase));
    }

    private sealed class NoopPluginService : IAgentPluginService
    {
        public Task<AgentPluginApplication> ApplyAsync(
            IReadOnlyList<AgentPlugin> plugins, string publicKeySpkiBase64, CancellationToken ct = default) =>
            Task.FromResult(new AgentPluginApplication { Imported = plugins.Count });
    }
}
