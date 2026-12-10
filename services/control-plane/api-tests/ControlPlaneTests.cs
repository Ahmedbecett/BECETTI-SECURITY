using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Becetti.Security.Api.Tests;

/// <summary>
/// End-to-end checks of the control plane through the real API pipeline (routing, authentication,
/// authorization, rate limiting, EF Core) on an in-memory SQLite database. Every assertion is on
/// what the server actually returned or stored; nothing is mocked except the outbound HTTP
/// transport of the connectors, which is replaced by a recording handler.
/// </summary>
public sealed class ControlPlaneTests : IClassFixture<BecettiApiFactory>
{
    private const string Sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    private readonly BecettiApiFactory _factory;

    public ControlPlaneTests(BecettiApiFactory factory)
    {
        _factory = factory;
    }

    private sealed record Tenant(string Token, Guid OrganizationId, string Email);

    // ------------------------------- helpers -------------------------------

    private static async Task<Tenant> RegisterAsync(HttpClient client, string organizationName = "Control Plane Test")
    {
        var email = $"owner-{Guid.NewGuid():N}@example.test";
        var register = await client.PostAsJsonAsync("/api/v1/auth/register", new
        {
            email,
            password = "correct-horse-123",
            organizationName
        });
        Assert.Equal(HttpStatusCode.OK, register.StatusCode);
        var tokens = await register.Content.ReadFromJsonAsync<JsonElement>();
        var token = tokens.GetProperty("accessToken").GetString()!;

        var organizations = await ReadAsync(client, "/api/v1/organizations", token);
        return new Tenant(token, organizations[0].GetProperty("id").GetGuid(), email);
    }

    /// <summary>Authenticated console call with a user JWT.</summary>
    private static async Task<HttpResponseMessage> UserAsync(
        HttpClient client, HttpMethod method, string url, string token, object? body = null, Guid? organizationId = null)
    {
        using var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (organizationId is Guid organization)
            request.Headers.Add("X-Organization-Id", organization.ToString());
        if (body is not null)
            request.Content = JsonContent.Create(body);
        return await client.SendAsync(request);
    }

    private static async Task<JsonElement> ReadAsync(HttpClient client, string url, string token)
    {
        using var response = await UserAsync(client, HttpMethod.Get, url, token);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    /// <summary>Authenticated agent call with a device credential.</summary>
    private static async Task<HttpResponseMessage> DeviceAsync(
        HttpClient client, HttpMethod method, string url, string deviceToken, object? body = null)
    {
        using var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Device", deviceToken);
        if (body is not null)
            request.Content = JsonContent.Create(body);
        return await client.SendAsync(request);
    }

    private static async Task<JsonElement> CreateEnrollmentTokenAsync(HttpClient client, Tenant tenant, object? body = null)
    {
        using var response = await UserAsync(client, HttpMethod.Post, "/api/v1/enrollment-tokens", tenant.Token,
            body ?? new { label = "deployment", maxUses = 10, expiresInHours = 24 });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private static async Task<JsonElement> EnrollAsync(HttpClient client, string enrollmentToken, string deviceId)
    {
        var response = await client.PostAsJsonAsync("/api/v1/agent/enroll", new
        {
            enrollmentToken,
            deviceId,
            deviceName = deviceId,
            platform = "Windows 11",
            appVersion = "1.3.0.0"
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private static async Task<(string DeviceToken, Guid DeviceRecordId)> EnrollDeviceAsync(HttpClient client, Tenant tenant, string deviceId)
    {
        var enrollment = await CreateEnrollmentTokenAsync(client, tenant);
        var enrolled = await EnrollAsync(client, enrollment.GetProperty("token").GetString()!, deviceId);
        return (enrolled.GetProperty("deviceToken").GetString()!, enrolled.GetProperty("deviceRecordId").GetGuid());
    }

    private static object CriticalEvent(string dedupeKey, string sha = Sha, string eventType = "malware.detected") => new
    {
        eventType,
        severity = "Critical",
        title = "Trojan.Win32.Example",
        detail = @"C:\Temp\evil.exe",
        mitreTechnique = "T1059.001",
        sha256 = sha,
        dedupeKey,
        occurredAt = DateTimeOffset.UtcNow
    };

    private async Task<(AppDbContext Db, IServiceScope Scope)> OpenDatabaseAsync()
    {
        var scope = _factory.Services.CreateScope();
        await Task.CompletedTask;
        return (scope.ServiceProvider.GetRequiredService<AppDbContext>(), scope);
    }

    // ------------------------------- enrollment -> isolation -------------------------------

    [Fact]
    public async Task Agent_Enrolls_UploadsTelemetry_RaisesAlert_AndExecutesSignedIsolation()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);

        // --- Enrollment (the only unauthenticated write) ---
        var enrollment = await CreateEnrollmentTokenAsync(client, tenant);
        var enrolled = await EnrollAsync(client, enrollment.GetProperty("token").GetString()!, "WIN-FLOW-001");
        var deviceToken = enrolled.GetProperty("deviceToken").GetString()!;
        var deviceRecordId = enrolled.GetProperty("deviceRecordId").GetGuid();
        var publicKey = enrolled.GetProperty("commandPublicKey").GetString()!;
        var keyId = enrolled.GetProperty("commandKeyId").GetString()!;
        Assert.Equal(tenant.OrganizationId, enrolled.GetProperty("organizationId").GetGuid());
        Assert.Equal(16, keyId.Length);

        var keys = await client.GetFromJsonAsync<JsonElement>("/api/v1/agent/keys");
        Assert.Equal(keyId, keys.GetProperty("keyId").GetString());
        Assert.Equal(publicKey, keys.GetProperty("publicKey").GetString());

        // A wrong credential is refused.
        var badHeartbeat = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", new string('x', 48), new { });
        Assert.Equal(HttpStatusCode.Unauthorized, badHeartbeat.StatusCode);

        // --- Heartbeat ---
        using var heartbeat = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", deviceToken,
            new { deviceName = "WIN-FLOW-001", platform = "Windows 11", appVersion = "1.3.0.0" });
        Assert.Equal(HttpStatusCode.OK, heartbeat.StatusCode);
        var beat = await heartbeat.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(beat.GetProperty("isolated").GetBoolean());
        Assert.Equal(0, beat.GetProperty("policyVersion").GetInt32());
        Assert.Equal(0, beat.GetProperty("pendingCommands").GetInt32());

        // --- Telemetry -> alert ---
        using var upload = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/telemetry", deviceToken,
            new { events = new[] { CriticalEvent("flow-1") } });
        Assert.Equal(HttpStatusCode.OK, upload.StatusCode);
        var batch = await upload.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, batch.GetProperty("accepted").GetInt32());
        Assert.Equal(1, batch.GetProperty("alertsCreated").GetInt32());
        var alertId = batch.GetProperty("alertIds")[0].GetGuid();

        // Re-uploading the same event is deduplicated and raises nothing.
        using var replay = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/telemetry", deviceToken,
            new { events = new[] { CriticalEvent("flow-1") } });
        var replayed = await replay.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(0, replayed.GetProperty("accepted").GetInt32());
        Assert.Equal(1, replayed.GetProperty("duplicates").GetInt32());
        Assert.Equal(0, replayed.GetProperty("alertsCreated").GetInt32());

        var alerts = await ReadAsync(client, "/api/v1/alerts", tenant.Token);
        Assert.Equal(1, alerts.GetArrayLength());
        Assert.Equal("New", alerts[0].GetProperty("status").GetString());
        Assert.Equal("Critical", alerts[0].GetProperty("severity").GetString());
        Assert.Equal("WIN-FLOW-001", alerts[0].GetProperty("deviceName").GetString());

        var timeline = await ReadAsync(client, "/api/v1/telemetry", tenant.Token);
        Assert.Equal(1, timeline.GetArrayLength());
        Assert.Equal(Sha, timeline[0].GetProperty("sha256").GetString());
        Assert.Equal("T1059.001", timeline[0].GetProperty("mitreTechnique").GetString());

        using var acknowledge = await UserAsync(client, HttpMethod.Post, $"/api/v1/alerts/{alertId}/ack", tenant.Token);
        Assert.Equal(HttpStatusCode.OK, acknowledge.StatusCode);
        Assert.Equal("Acknowledged", (await acknowledge.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("status").GetString());

        using var comment = await UserAsync(client, HttpMethod.Post, $"/api/v1/alerts/{alertId}/comments", tenant.Token,
            new { body = "Investigating the host." });
        Assert.Equal(HttpStatusCode.OK, comment.StatusCode);

        var detail = await ReadAsync(client, $"/api/v1/alerts/{alertId}", tenant.Token);
        Assert.Equal(1, detail.GetProperty("comments").GetArrayLength());
        Assert.Equal(tenant.Email, detail.GetProperty("comments")[0].GetProperty("authorEmail").GetString());

        // --- Remote command: confirmation, idempotency, signature ---
        using var unconfirmed = await UserAsync(client, HttpMethod.Post, $"/api/v1/devices/{deviceRecordId}/commands", tenant.Token,
            new { type = "Isolate", idempotencyKey = "flow-isolate-1", confirm = false });
        Assert.Equal(HttpStatusCode.BadRequest, unconfirmed.StatusCode);

        using var created = await UserAsync(client, HttpMethod.Post, $"/api/v1/devices/{deviceRecordId}/commands", tenant.Token,
            new { type = "Isolate", parameters = new { reason = "compromised" }, idempotencyKey = "flow-isolate-1", confirm = true, ttlSeconds = 600 });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var commandCreated = await created.Content.ReadFromJsonAsync<JsonElement>();
        var commandId = commandCreated.GetProperty("id").GetGuid();
        Assert.Equal("Pending", commandCreated.GetProperty("status").GetString());
        Assert.Equal(keyId, commandCreated.GetProperty("keyId").GetString());

        using var sameAgain = await UserAsync(client, HttpMethod.Post, $"/api/v1/devices/{deviceRecordId}/commands", tenant.Token,
            new { type = "Isolate", parameters = new { reason = "compromised" }, idempotencyKey = "flow-isolate-1", confirm = true });
        Assert.Equal(HttpStatusCode.OK, sameAgain.StatusCode);
        Assert.Equal(commandId, (await sameAgain.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid());

        using var polled = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/commands", deviceToken);
        Assert.Equal(HttpStatusCode.OK, polled.StatusCode);
        var offered = await polled.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, offered.GetArrayLength());
        var command = offered[0];
        Assert.Equal(commandId, command.GetProperty("id").GetGuid());
        Assert.Equal("Isolate", command.GetProperty("type").GetString());
        Assert.Equal("{\"reason\":\"compromised\"}", command.GetProperty("parametersJson").GetString());
        Assert.Equal(deviceRecordId, command.GetProperty("deviceRecordId").GetGuid());
        Assert.Equal(tenant.OrganizationId, command.GetProperty("organizationId").GetGuid());

        // The endpoint rebuilds the canonical payload from what it received and verifies it.
        var payload = CommandSigner.CanonicalPayload(
            command.GetProperty("id").GetGuid(),
            command.GetProperty("organizationId").GetGuid(),
            command.GetProperty("deviceRecordId").GetGuid(),
            command.GetProperty("type").GetString()!,
            command.GetProperty("parametersJson").GetString(),
            command.GetProperty("createdAt").GetDateTimeOffset(),
            command.GetProperty("expiresAt").GetDateTimeOffset(),
            command.GetProperty("keyId").GetString()!);
        var signature = command.GetProperty("signature").GetString()!;
        Assert.True(CommandSigner.Verify(payload, signature, publicKey));
        Assert.False(CommandSigner.Verify(payload.Replace("Isolate", "Release"), signature, publicKey));
        var tampered = signature[0] == 'A' ? 'B' + signature[1..] : 'A' + signature[1..];
        Assert.False(CommandSigner.Verify(payload, tampered, publicKey));

        // --- Acknowledge, execute, complete ---
        using var ack = await DeviceAsync(client, HttpMethod.Post, $"/api/v1/agent/commands/{commandId}/ack", deviceToken);
        Assert.Equal(HttpStatusCode.NoContent, ack.StatusCode);

        using var afterAck = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/commands", deviceToken);
        Assert.Equal(0, (await afterAck.Content.ReadFromJsonAsync<JsonElement>()).GetArrayLength());

        using var complete = await DeviceAsync(client, HttpMethod.Post, $"/api/v1/agent/commands/{commandId}/complete", deviceToken,
            new { success = true, result = new { isolated = true, interfaces = 2 } });
        Assert.Equal(HttpStatusCode.NoContent, complete.StatusCode);

        var history = await ReadAsync(client, "/api/v1/commands", tenant.Token);
        Assert.Equal(1, history.GetArrayLength());
        Assert.Equal("Completed", history[0].GetProperty("status").GetString());
        Assert.Contains("interfaces", history[0].GetProperty("resultJson").GetString());

        using var isolatedBeat = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", deviceToken, new { });
        Assert.True((await isolatedBeat.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("isolated").GetBoolean());

        var fleet = await ReadAsync(client, "/api/v1/fleet", tenant.Token);
        Assert.Equal(1, fleet.GetArrayLength());
        Assert.True(fleet[0].GetProperty("enrolled").GetBoolean());
        Assert.True(fleet[0].GetProperty("isolated").GetBoolean());
        Assert.Equal(1, fleet[0].GetProperty("openAlerts").GetInt32());

        // --- Release ---
        using var release = await UserAsync(client, HttpMethod.Post, $"/api/v1/devices/{deviceRecordId}/commands", tenant.Token,
            new { type = "Release", idempotencyKey = "flow-release-1" });
        Assert.Equal(HttpStatusCode.Created, release.StatusCode);
        var releaseId = (await release.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        using var released = await DeviceAsync(client, HttpMethod.Post, $"/api/v1/agent/commands/{releaseId}/complete", deviceToken,
            new { success = true });
        Assert.Equal(HttpStatusCode.NoContent, released.StatusCode);

        using var releasedBeat = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", deviceToken, new { });
        Assert.False((await releasedBeat.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("isolated").GetBoolean());
    }

    // ------------------------------- policies -------------------------------

    [Fact]
    public async Task Policy_IsPushedToEndpoint_Versioned_Acknowledged_AndPrecedenceIsRespected()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        var (deviceToken, deviceRecordId) = await EnrollDeviceAsync(client, tenant, "WIN-POL-001");

        // No policy yet.
        using var none = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/policy", deviceToken);
        Assert.Equal(0, (await none.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("version").GetInt32());

        using var invalid = await UserAsync(client, HttpMethod.Post, "/api/v1/policies", tenant.Token, new
        {
            name = "Invalid",
            settings = new { scheduledScanIntervalHours = 0 }
        });
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);

        using var created = await UserAsync(client, HttpMethod.Post, "/api/v1/policies", tenant.Token, new
        {
            name = "Standard",
            isDefault = true,
            settings = new
            {
                realTimeYaraGuard = true,
                scheduledScanIntervalHours = 24,
                criticalAlertWebhookUrl = "https://hooks.example.test/alerts",
                heartbeatSeconds = 300
            }
        });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var standard = await created.Content.ReadFromJsonAsync<JsonElement>();
        var standardId = standard.GetProperty("id").GetGuid();
        Assert.Equal(1, standard.GetProperty("version").GetInt32());

        using var fetched = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/policy", deviceToken);
        var policy = await fetched.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(standardId, policy.GetProperty("policyId").GetGuid());
        Assert.Equal(1, policy.GetProperty("version").GetInt32());
        Assert.True(policy.GetProperty("settings").GetProperty("realTimeYaraGuard").GetBoolean());
        Assert.Equal(24, policy.GetProperty("settings").GetProperty("scheduledScanIntervalHours").GetInt32());
        // Not managed by the policy means null, never false.
        Assert.Equal(JsonValueKind.Null, policy.GetProperty("settings").GetProperty("usbAutoScan").ValueKind);

        using var ack1 = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/policy/ack", deviceToken,
            new { policyId = standardId, version = 1 });
        Assert.Equal(HttpStatusCode.NoContent, ack1.StatusCode);

        var fleet = await ReadAsync(client, "/api/v1/fleet", tenant.Token);
        Assert.Equal(1, fleet[0].GetProperty("effectivePolicyVersion").GetInt32());
        Assert.Equal(1, fleet[0].GetProperty("appliedPolicyVersion").GetInt32());

        // An edit bumps the version; the endpoint notices through the heartbeat.
        using var updated = await UserAsync(client, HttpMethod.Put, $"/api/v1/policies/{standardId}", tenant.Token, new
        {
            name = "Standard",
            isDefault = true,
            settings = new { realTimeYaraGuard = false, scheduledScanIntervalHours = 12 }
        });
        Assert.Equal(HttpStatusCode.OK, updated.StatusCode);
        Assert.Equal(2, (await updated.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("version").GetInt32());

        using var beat = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", deviceToken, new { });
        Assert.Equal(2, (await beat.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("policyVersion").GetInt32());

        using var staleAck = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/policy/ack", deviceToken,
            new { policyId = standardId, version = 1 });
        Assert.Equal(HttpStatusCode.Conflict, staleAck.StatusCode);

        using var ack2 = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/policy/ack", deviceToken,
            new { policyId = standardId, version = 2 });
        Assert.Equal(HttpStatusCode.NoContent, ack2.StatusCode);

        // Group policy, then a direct device assignment that overrides it.
        using var groupResponse = await UserAsync(client, HttpMethod.Post, "/api/v1/device-groups", tenant.Token,
            new { name = "Servers", description = "Server fleet" });
        Assert.Equal(HttpStatusCode.OK, groupResponse.StatusCode);
        var groupId = (await groupResponse.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        using var member = await UserAsync(client, HttpMethod.Post, $"/api/v1/device-groups/{groupId}/members", tenant.Token,
            new { deviceRecordId });
        Assert.Equal(HttpStatusCode.NoContent, member.StatusCode);

        using var groupPolicyResponse = await UserAsync(client, HttpMethod.Post, "/api/v1/policies", tenant.Token, new
        {
            name = "Servers policy",
            settings = new { realTimeYaraGuard = true, selfHeal = true }
        });
        var groupPolicyId = (await groupPolicyResponse.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        using var assignGroup = await UserAsync(client, HttpMethod.Post, $"/api/v1/policies/{groupPolicyId}/assign", tenant.Token,
            new { groupId });
        Assert.Equal(HttpStatusCode.NoContent, assignGroup.StatusCode);

        using var viaGroup = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/policy", deviceToken);
        Assert.Equal("Servers policy", (await viaGroup.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("name").GetString());

        using var assignDevice = await UserAsync(client, HttpMethod.Post, $"/api/v1/policies/{standardId}/assign", tenant.Token,
            new { deviceRecordId });
        Assert.Equal(HttpStatusCode.NoContent, assignDevice.StatusCode);

        using var viaDevice = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/policy", deviceToken);
        var direct = await viaDevice.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("Standard", direct.GetProperty("name").GetString());
        Assert.Equal(2, direct.GetProperty("version").GetInt32());

        using var unassign = await UserAsync(client, HttpMethod.Delete,
            $"/api/v1/policies/{standardId}/assign?deviceRecordId={deviceRecordId}", tenant.Token);
        Assert.Equal(HttpStatusCode.NoContent, unassign.StatusCode);

        using var backToGroup = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/policy", deviceToken);
        Assert.Equal("Servers policy", (await backToGroup.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("name").GetString());

        // Deleting the group policy falls back to the tenant default.
        using var deleted = await UserAsync(client, HttpMethod.Delete, $"/api/v1/policies/{groupPolicyId}", tenant.Token);
        Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);

        using var viaDefault = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/policy", deviceToken);
        Assert.Equal("Standard", (await viaDefault.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("name").GetString());
    }

    // ------------------------------- connectors -------------------------------

    [Fact]
    public async Task Connector_QueuesDeliversRetries_ProtectsSecret_AndRejectsUnsafeEndpoints()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        var (deviceToken, _) = await EnrollDeviceAsync(client, tenant, "WIN-CON-001");
        _factory.ConnectorHandler.Clear();

        // --- Validation ---
        using var insecure = await UserAsync(client, HttpMethod.Post, "/api/v1/connectors", tenant.Token,
            new { name = "Insecure", type = "WebhookJson", endpoint = "http://siem.example.test/ingest" });
        Assert.Equal(HttpStatusCode.BadRequest, insecure.StatusCode);

        using var loopback = await UserAsync(client, HttpMethod.Post, "/api/v1/connectors", tenant.Token,
            new { name = "Loopback", type = "WebhookJson", endpoint = "https://127.0.0.1/ingest" });
        Assert.Equal(HttpStatusCode.BadRequest, loopback.StatusCode);

        using var unknownType = await UserAsync(client, HttpMethod.Post, "/api/v1/connectors", tenant.Token,
            new { name = "Unknown", type = "Fax", endpoint = "https://siem.example.test/ingest" });
        Assert.Equal(HttpStatusCode.BadRequest, unknownType.StatusCode);

        using var syslogLoopback = await UserAsync(client, HttpMethod.Post, "/api/v1/connectors", tenant.Token,
            new { name = "Syslog loopback", type = "SyslogCef", endpoint = "127.0.0.1:514" });
        Assert.Equal(HttpStatusCode.BadRequest, syslogLoopback.StatusCode);

        using var syslogV6Loopback = await UserAsync(client, HttpMethod.Post, "/api/v1/connectors", tenant.Token,
            new { name = "Syslog v6 loopback", type = "SyslogCef", endpoint = "[::1]:514" });
        Assert.Equal(HttpStatusCode.BadRequest, syslogV6Loopback.StatusCode);

        using var badSentinel = await UserAsync(client, HttpMethod.Post, "/api/v1/connectors", tenant.Token,
            new { name = "Sentinel", type = "Sentinel", endpoint = "not-a-guid", authSecret = "a2V5" });
        Assert.Equal(HttpStatusCode.BadRequest, badSentinel.StatusCode);

        // --- Creation: the secret is write-only and encrypted at rest ---
        const string secret = "Splunk super-secret-token";
        using var created = await UserAsync(client, HttpMethod.Post, "/api/v1/connectors", tenant.Token, new
        {
            name = "SIEM",
            type = "WebhookJson",
            endpoint = "https://siem.example.test/ingest",
            authHeaderName = "Authorization",
            authSecret = secret,
            enabled = true,
            minSeverity = "High"
        });
        Assert.Equal(HttpStatusCode.OK, created.StatusCode);
        var connectorJson = await created.Content.ReadFromJsonAsync<JsonElement>();
        var connectorId = connectorJson.GetProperty("id").GetGuid();
        Assert.True(connectorJson.GetProperty("hasSecret").GetBoolean());
        Assert.False(connectorJson.TryGetProperty("authSecret", out _));
        Assert.False(connectorJson.TryGetProperty("authSecretCipher", out _));

        var (db, scope) = await OpenDatabaseAsync();
        using (scope)
        {
            var stored = await db.OutboundConnectors.SingleAsync(c => c.Id == connectorId);
            Assert.NotNull(stored.AuthSecretCipher);
            Assert.DoesNotContain(secret, stored.AuthSecretCipher);
            var protector = _factory.Services.GetRequiredService<SecretProtector>();
            Assert.Equal(secret, protector.Unprotect(stored.AuthSecretCipher!));
        }

        // --- A Low event is below the connector's threshold: nothing is queued ---
        using var low = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/telemetry", deviceToken, new
        {
            events = new[]
            {
                new { eventType = "scan.completed", severity = "Low", title = "Scan finished", dedupeKey = "con-low", occurredAt = DateTimeOffset.UtcNow }
            }
        });
        Assert.Equal(1, (await low.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("accepted").GetInt32());

        // --- A Critical event is queued and delivered ---
        using var critical = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/telemetry", deviceToken,
            new { events = new[] { CriticalEvent("con-critical") } });
        Assert.Equal(1, (await critical.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("alertsCreated").GetInt32());

        var deliveries = await ReadAsync(client, $"/api/v1/connectors/{connectorId}/deliveries", tenant.Token);
        Assert.Equal(1, deliveries.GetArrayLength());
        Assert.Equal("Pending", deliveries[0].GetProperty("status").GetString());

        using (var processing = _factory.Services.CreateScope())
        {
            var connectors = processing.ServiceProvider.GetRequiredService<ConnectorService>();
            Assert.Equal(1, await connectors.ProcessPendingAsync(CancellationToken.None));
        }

        var captured = Assert.Single(_factory.ConnectorHandler.Requests);
        Assert.Equal("POST", captured.Method);
        Assert.Equal("https://siem.example.test/ingest", captured.Uri);
        Assert.Equal(secret, captured.Headers["Authorization"]);
        Assert.Contains("\"kind\":\"alert\"", captured.Body);
        Assert.Contains("Trojan.Win32.Example", captured.Body);
        Assert.Contains(Sha, captured.Body);

        var delivered = await ReadAsync(client, $"/api/v1/connectors/{connectorId}/deliveries", tenant.Token);
        Assert.Equal("Delivered", delivered[0].GetProperty("status").GetString());

        // --- Failure path: retry with backoff, then dead-letter ---
        _factory.ConnectorHandler.Responder = _ => new HttpResponseMessage(HttpStatusCode.InternalServerError)
        {
            Content = new StringContent("collector unavailable")
        };
        using var second = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/telemetry", deviceToken,
            new { events = new[] { CriticalEvent("con-critical-2") } });

        for (var attempt = 1; attempt <= ConnectorService.MaxAttempts; attempt++)
        {
            using (var processing = _factory.Services.CreateScope())
            {
                var database = processing.ServiceProvider.GetRequiredService<AppDbContext>();
                foreach (var pending in await database.ConnectorDeliveries.Where(d => d.Status == "Pending").ToListAsync())
                    pending.NextAttemptAt = DateTimeOffset.UtcNow.AddSeconds(-1);
                await database.SaveChangesAsync();

                var connectors = processing.ServiceProvider.GetRequiredService<ConnectorService>();
                Assert.Equal(1, await connectors.ProcessPendingAsync(CancellationToken.None));
            }

            var state = await ReadAsync(client, $"/api/v1/connectors/{connectorId}/deliveries", tenant.Token);
            var newest = state[0];
            Assert.Equal(attempt, newest.GetProperty("attempts").GetInt32());
            Assert.Contains("500", newest.GetProperty("lastError").GetString());
            Assert.Equal(attempt >= ConnectorService.MaxAttempts ? "DeadLetter" : "Pending", newest.GetProperty("status").GetString());
        }

        var afterFailure = await ReadAsync(client, $"/api/v1/connectors/{connectorId}", tenant.Token);
        Assert.Equal(ConnectorService.MaxAttempts, afterFailure.GetProperty("failureCount").GetInt32());
        _factory.ConnectorHandler.Responder = _ => new HttpResponseMessage(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Sentinel_And_Template_Connectors_ProduceSignedAndRenderedBodies()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        _factory.ConnectorHandler.Clear();

        // Independent implementation (Node.js crypto) of the Log Analytics signature for this vector.
        var key = Convert.FromBase64String("c2VjcmV0LWtleS0zMi1ieXRlcy1sb25nLWV4YW1wbGUh");
        Assert.Equal(
            "294cXlDjDc97RoLhuQzwXco5R5WrswO5szBaCtPbTyw=",
            ConnectorService.BuildSentinelSignature(key, "Fri, 09 Dec 2026 00:00:00 GMT", 123));

        var workspaceId = Guid.NewGuid().ToString();
        var sharedKey = Convert.ToBase64String(key);
        using var sentinelResponse = await UserAsync(client, HttpMethod.Post, "/api/v1/connectors", tenant.Token, new
        {
            name = "Sentinel",
            type = "Sentinel",
            endpoint = workspaceId,
            authSecret = sharedKey,
            minSeverity = "Info"
        });
        Assert.Equal(HttpStatusCode.OK, sentinelResponse.StatusCode);
        var sentinelId = (await sentinelResponse.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        using var templateResponse = await UserAsync(client, HttpMethod.Post, "/api/v1/connectors", tenant.Token, new
        {
            name = "PSA",
            type = "ConnectWise",
            endpoint = "https://psa.example.test/api/tickets",
            authSecret = "Bearer psa-token",
            minSeverity = "Info",
            optionsJson = "{\"template\":\"{\\\"summary\\\":\\\"[{{severity}}] {{title}}\\\",\\\"device\\\":\\\"{{deviceName}}\\\",\\\"hash\\\":\\\"{{sha256}}\\\"}\"}"
        });
        Assert.Equal(HttpStatusCode.OK, templateResponse.StatusCode);
        var templateId = (await templateResponse.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        using var test1 = await UserAsync(client, HttpMethod.Post, $"/api/v1/connectors/{sentinelId}/test", tenant.Token);
        Assert.Equal(HttpStatusCode.Accepted, test1.StatusCode);
        using var test2 = await UserAsync(client, HttpMethod.Post, $"/api/v1/connectors/{templateId}/test", tenant.Token);
        Assert.Equal(HttpStatusCode.Accepted, test2.StatusCode);

        using (var processing = _factory.Services.CreateScope())
        {
            var connectors = processing.ServiceProvider.GetRequiredService<ConnectorService>();
            Assert.Equal(2, await connectors.ProcessPendingAsync(CancellationToken.None));
        }

        var requests = _factory.ConnectorHandler.Requests;
        Assert.Equal(2, requests.Count);

        var sentinel = requests.Single(r => r.Uri.Contains("opinsights.azure.com"));
        Assert.Equal($"https://{workspaceId}.ods.opinsights.azure.com/api/logs?api-version=2016-04-01", sentinel.Uri);
        var date = sentinel.Headers["x-ms-date"];
        var expected = ConnectorService.BuildSentinelSignature(key, date, Encoding.UTF8.GetByteCount(sentinel.Body));
        Assert.Equal($"SharedKey {workspaceId}:{expected}", sentinel.Headers["Authorization"]);
        Assert.Equal("BecettiAlert", sentinel.Headers["Log-Type"]);
        using (var document = JsonDocument.Parse(sentinel.Body))
        {
            Assert.Equal(JsonValueKind.Array, document.RootElement.ValueKind);
            Assert.Equal("BECETTI SECURITY connector test", document.RootElement[0].GetProperty("Title").GetString());
        }

        var template = requests.Single(r => r.Uri == "https://psa.example.test/api/tickets");
        Assert.Equal("Bearer psa-token", template.Headers["Authorization"]);
        using (var document = JsonDocument.Parse(template.Body))
        {
            Assert.Equal("[Info] BECETTI SECURITY connector test", document.RootElement.GetProperty("summary").GetString());
            Assert.Equal("connector-test", document.RootElement.GetProperty("device").GetString());
        }
    }

    [Fact]
    public async Task SyslogConnector_SendsRfc5424CefOverUdpAndTcp()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);

        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var udpPort = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        var tcpListener = new TcpListener(IPAddress.Loopback, 0);
        tcpListener.Start();
        var tcpPort = ((IPEndPoint)tcpListener.LocalEndpoint).Port;

        // Inserted directly: the API deliberately refuses loopback collector endpoints.
        var (db, scope) = await OpenDatabaseAsync();
        using (scope)
        {
            var udpConnector = new OutboundConnector
            {
                OrganizationId = tenant.OrganizationId,
                Name = "Syslog UDP",
                Type = "SyslogCef",
                Endpoint = $"127.0.0.1:{udpPort}",
                Enabled = true,
                MinSeverity = "Info",
                OptionsJson = "{\"transport\":\"udp\"}"
            };
            var tcpConnector = new OutboundConnector
            {
                OrganizationId = tenant.OrganizationId,
                Name = "Syslog TCP",
                Type = "SyslogCef",
                Endpoint = $"127.0.0.1:{tcpPort}",
                Enabled = true,
                MinSeverity = "Info",
                OptionsJson = "{\"transport\":\"tcp\"}"
            };
            db.OutboundConnectors.AddRange(udpConnector, tcpConnector);
            await db.SaveChangesAsync();

            var connectors = scope.ServiceProvider.GetRequiredService<ConnectorService>();
            Assert.Equal(1, await connectors.EnqueueTestAsync(udpConnector, CancellationToken.None));
            Assert.Equal(1, await connectors.EnqueueTestAsync(tcpConnector, CancellationToken.None));
        }

        using (var processing = _factory.Services.CreateScope())
        {
            var connectors = processing.ServiceProvider.GetRequiredService<ConnectorService>();
            Assert.Equal(2, await connectors.ProcessPendingAsync(CancellationToken.None));
        }

        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var datagram = await udp.ReceiveAsync(cancellation.Token);
        var udpMessage = Encoding.UTF8.GetString(datagram.Buffer);
        Assert.StartsWith("<134>1 ", udpMessage); // facility local0 (16), severity informational (6)
        Assert.Contains("BECETTI-SECURITY - BECETTI-ALERT - CEF:0|BECETTI|BECETTI SECURITY|1.3|connector.test|", udpMessage);
        Assert.Contains("cs3Label=Tenant", udpMessage);

        using var accepted = await tcpListener.AcceptTcpClientAsync(cancellation.Token);
        await using var stream = accepted.GetStream();
        var buffer = new byte[4096];
        var read = await stream.ReadAsync(buffer, cancellation.Token);
        var tcpMessage = Encoding.UTF8.GetString(buffer, 0, read);
        Assert.Contains("CEF:0|BECETTI|BECETTI SECURITY|1.3|connector.test|", tcpMessage);
        tcpListener.Stop();

        var deliveries = await ReadAsync(client, "/api/v1/connectors", tenant.Token);
        Assert.Equal(2, deliveries.GetArrayLength());
    }

    // ------------------------------- API keys and tenant isolation -------------------------------

    [Fact]
    public async Task ApiKey_ScopesAreEnforced_AndTenantsCannotSeeEachOther()
    {
        using var client = _factory.CreateClient();
        var tenantA = await RegisterAsync(client, "Tenant A");
        var tenantB = await RegisterAsync(client, "Tenant B");

        var (tokenA, deviceA) = await EnrollDeviceAsync(client, tenantA, "WIN-A-001");
        var (tokenB, deviceB) = await EnrollDeviceAsync(client, tenantB, "WIN-B-001");

        using var alertA = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/telemetry", tokenA,
            new { events = new[] { CriticalEvent("a-1") } });
        var alertAId = (await alertA.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("alertIds")[0].GetGuid();
        using var alertB = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/telemetry", tokenB,
            new { events = new[] { CriticalEvent("b-1") } });
        var alertBId = (await alertB.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("alertIds")[0].GetGuid();

        using var badScopes = await UserAsync(client, HttpMethod.Post, "/api/v1/api-keys", tenantA.Token,
            new { name = "Bad", scopes = "read,root" });
        Assert.Equal(HttpStatusCode.BadRequest, badScopes.StatusCode);

        async Task<string> CreateKeyAsync(string scopes)
        {
            using var response = await UserAsync(client, HttpMethod.Post, "/api/v1/api-keys", tenantA.Token,
                new { name = $"key-{scopes}", scopes });
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("key").GetString()!;
        }

        async Task<HttpResponseMessage> KeyAsync(HttpMethod method, string url, string key, object? body = null)
        {
            using var request = new HttpRequestMessage(method, url);
            request.Headers.Add("X-Api-Key", key);
            if (body is not null)
                request.Content = JsonContent.Create(body);
            return await client.SendAsync(request);
        }

        var readKey = await CreateKeyAsync("read");
        var writeKey = await CreateKeyAsync("write");
        var adminKey = await CreateKeyAsync("admin");

        // read -> Viewer
        using var readList = await KeyAsync(HttpMethod.Get, "/api/v1/alerts", readKey);
        Assert.Equal(HttpStatusCode.OK, readList.StatusCode);
        var readAlerts = await readList.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, readAlerts.GetArrayLength());
        Assert.Equal(alertAId, readAlerts[0].GetProperty("id").GetGuid());

        using var readWrite = await KeyAsync(HttpMethod.Post, $"/api/v1/alerts/{alertAId}/ack", readKey);
        Assert.Equal(HttpStatusCode.Forbidden, readWrite.StatusCode);

        // write -> Analyst
        using var writeAck = await KeyAsync(HttpMethod.Post, $"/api/v1/alerts/{alertAId}/ack", writeKey);
        Assert.Equal(HttpStatusCode.OK, writeAck.StatusCode);

        using var writeAdmin = await KeyAsync(HttpMethod.Post, $"/api/v1/devices/{deviceA}/commands", writeKey,
            new { type = "Scan", idempotencyKey = "key-scan-1" });
        Assert.Equal(HttpStatusCode.Forbidden, writeAdmin.StatusCode);

        // admin -> Admin
        using var adminCommand = await KeyAsync(HttpMethod.Post, $"/api/v1/devices/{deviceA}/commands", adminKey,
            new { type = "Scan", idempotencyKey = "key-scan-1" });
        Assert.Equal(HttpStatusCode.Created, adminCommand.StatusCode);

        // --- Tenant isolation ---
        using var crossAck = await KeyAsync(HttpMethod.Post, $"/api/v1/alerts/{alertBId}/ack", adminKey);
        Assert.Equal(HttpStatusCode.NotFound, crossAck.StatusCode);

        using var crossCommand = await KeyAsync(HttpMethod.Post, $"/api/v1/devices/{deviceB}/commands", adminKey,
            new { type = "Scan", idempotencyKey = "key-scan-2" });
        Assert.Equal(HttpStatusCode.NotFound, crossCommand.StatusCode);

        using var fleetA = await KeyAsync(HttpMethod.Get, "/api/v1/fleet", adminKey);
        var fleetJson = await fleetA.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, fleetJson.GetArrayLength());
        Assert.Equal(deviceA, fleetJson[0].GetProperty("deviceRecordId").GetGuid());

        var alertsB = await ReadAsync(client, "/api/v1/alerts", tenantB.Token);
        Assert.Equal(1, alertsB.GetArrayLength());
        Assert.Equal(alertBId, alertsB[0].GetProperty("id").GetGuid());

        // A user of tenant A naming tenant B is not a member there.
        using var crossTenant = await UserAsync(client, HttpMethod.Get, "/api/v1/alerts", tenantA.Token,
            organizationId: tenantB.OrganizationId);
        Assert.Equal(HttpStatusCode.NotFound, crossTenant.StatusCode);

        // --- Revocation ---
        using var keys = await UserAsync(client, HttpMethod.Get, "/api/v1/api-keys", tenantA.Token);
        var keyList = await keys.Content.ReadFromJsonAsync<JsonElement>();
        var adminKeyId = keyList.EnumerateArray().Single(k => k.GetProperty("scopes").GetString() == "admin").GetProperty("id").GetGuid();

        using var revoked = await UserAsync(client, HttpMethod.Delete, $"/api/v1/api-keys/{adminKeyId}", tenantA.Token);
        Assert.Equal(HttpStatusCode.NoContent, revoked.StatusCode);

        using var afterRevoke = await KeyAsync(HttpMethod.Get, "/api/v1/alerts", adminKey);
        Assert.Equal(HttpStatusCode.Unauthorized, afterRevoke.StatusCode);
    }

    // ------------------------------- enrollment token rules -------------------------------

    [Fact]
    public async Task EnrollmentToken_EnforcesUsesExpiryRevocation_AndReEnrollmentReplacesCredential()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);

        // Single use.
        var single = await CreateEnrollmentTokenAsync(client, tenant, new { label = "single", maxUses = 1, expiresInHours = 24 });
        var singleToken = single.GetProperty("token").GetString()!;
        await EnrollAsync(client, singleToken, "WIN-TOK-001");
        var exhausted = await client.PostAsJsonAsync("/api/v1/agent/enroll", new
        {
            enrollmentToken = singleToken,
            deviceId = "WIN-TOK-002",
            deviceName = "WIN-TOK-002",
            platform = "Windows 11",
            appVersion = "1.3.0.0"
        });
        Assert.Equal(HttpStatusCode.Unauthorized, exhausted.StatusCode);

        // Expired.
        var expired = await CreateEnrollmentTokenAsync(client, tenant, new { label = "expired", maxUses = 5, expiresInHours = 1 });
        var expiredToken = expired.GetProperty("token").GetString()!;
        var (db, scope) = await OpenDatabaseAsync();
        using (scope)
        {
            var entity = await db.EnrollmentTokens.SingleAsync(t => t.TokenHash == TokenService.HashToken(expiredToken));
            entity.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1);
            await db.SaveChangesAsync();
        }
        var afterExpiry = await client.PostAsJsonAsync("/api/v1/agent/enroll", new
        {
            enrollmentToken = expiredToken,
            deviceId = "WIN-TOK-003",
            deviceName = "WIN-TOK-003",
            platform = "Windows 11",
            appVersion = "1.3.0.0"
        });
        Assert.Equal(HttpStatusCode.Unauthorized, afterExpiry.StatusCode);

        // Revoked.
        var revocable = await CreateEnrollmentTokenAsync(client, tenant);
        var revocableToken = revocable.GetProperty("token").GetString()!;
        using var revoke = await UserAsync(client, HttpMethod.Delete, $"/api/v1/enrollment-tokens/{revocable.GetProperty("id").GetGuid()}", tenant.Token);
        Assert.Equal(HttpStatusCode.NoContent, revoke.StatusCode);
        var afterRevoke = await client.PostAsJsonAsync("/api/v1/agent/enroll", new
        {
            enrollmentToken = revocableToken,
            deviceId = "WIN-TOK-004",
            deviceName = "WIN-TOK-004",
            platform = "Windows 11",
            appVersion = "1.3.0.0"
        });
        Assert.Equal(HttpStatusCode.Unauthorized, afterRevoke.StatusCode);

        // Group membership + re-enrollment replaces the credential.
        using var groupResponse = await UserAsync(client, HttpMethod.Post, "/api/v1/device-groups", tenant.Token, new { name = "Workstations" });
        var groupId = (await groupResponse.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();
        var grouped = await CreateEnrollmentTokenAsync(client, tenant, new { label = "grouped", maxUses = 5, expiresInHours = 24, groupId });
        var groupedToken = grouped.GetProperty("token").GetString()!;

        var first = await EnrollAsync(client, groupedToken, "WIN-TOK-005");
        var firstCredential = first.GetProperty("deviceToken").GetString()!;
        var second = await EnrollAsync(client, groupedToken, "WIN-TOK-005");
        var secondCredential = second.GetProperty("deviceToken").GetString()!;
        Assert.NotEqual(firstCredential, secondCredential);
        Assert.Equal(first.GetProperty("deviceRecordId").GetGuid(), second.GetProperty("deviceRecordId").GetGuid());

        using var oldCredential = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", firstCredential, new { });
        Assert.Equal(HttpStatusCode.Unauthorized, oldCredential.StatusCode);

        using var newCredential = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", secondCredential, new { });
        Assert.Equal(HttpStatusCode.OK, newCredential.StatusCode);

        var fleet = await ReadAsync(client, "/api/v1/fleet", tenant.Token);
        var device = fleet.EnumerateArray().Single(d => d.GetProperty("deviceId").GetString() == "WIN-TOK-005");
        Assert.Equal(groupId, device.GetProperty("groups")[0].GetGuid());

        // Removing the device invalidates its credential.
        using var removed = await UserAsync(client, HttpMethod.Delete, "/api/v1/devices/WIN-TOK-005", tenant.Token);
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        using var afterRemoval = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", secondCredential, new { });
        Assert.Equal(HttpStatusCode.Unauthorized, afterRemoval.StatusCode);
    }

    // ------------------------------- command lifecycle -------------------------------

    [Fact]
    public async Task Commands_AreIdempotent_Cancellable_Expiring_AndRedelivered()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        var (deviceToken, deviceRecordId) = await EnrollDeviceAsync(client, tenant, "WIN-CMD-001");

        using var unknown = await UserAsync(client, HttpMethod.Post, $"/api/v1/devices/{deviceRecordId}/commands", tenant.Token,
            new { type = "FormatDisk", idempotencyKey = "cmd-unknown" });
        Assert.Equal(HttpStatusCode.BadRequest, unknown.StatusCode);

        using var shortTtl = await UserAsync(client, HttpMethod.Post, $"/api/v1/devices/{deviceRecordId}/commands", tenant.Token,
            new { type = "Scan", idempotencyKey = "cmd-short", ttlSeconds = 5 });
        Assert.Equal(HttpStatusCode.BadRequest, shortTtl.StatusCode);

        using var created = await UserAsync(client, HttpMethod.Post, $"/api/v1/devices/{deviceRecordId}/commands", tenant.Token,
            new { type = "Scan", idempotencyKey = "cmd-scan-1" });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var commandId = (await created.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        // The same key with a different command is a conflict, not a silent replay.
        using var conflict = await UserAsync(client, HttpMethod.Post, $"/api/v1/devices/{deviceRecordId}/commands", tenant.Token,
            new { type = "Release", idempotencyKey = "cmd-scan-1" });
        Assert.Equal(HttpStatusCode.Conflict, conflict.StatusCode);

        using var cancelled = await UserAsync(client, HttpMethod.Post, $"/api/v1/commands/{commandId}/cancel", tenant.Token);
        Assert.Equal(HttpStatusCode.OK, cancelled.StatusCode);
        Assert.Equal("Cancelled", (await cancelled.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("status").GetString());

        using var polled = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/commands", deviceToken);
        Assert.Equal(0, (await polled.Content.ReadFromJsonAsync<JsonElement>()).GetArrayLength());

        using var lateComplete = await DeviceAsync(client, HttpMethod.Post, $"/api/v1/agent/commands/{commandId}/complete", deviceToken,
            new { success = true });
        Assert.Equal(HttpStatusCode.Conflict, lateComplete.StatusCode);

        using var cancelAgain = await UserAsync(client, HttpMethod.Post, $"/api/v1/commands/{commandId}/cancel", tenant.Token);
        Assert.Equal(HttpStatusCode.Conflict, cancelAgain.StatusCode);

        // An expired command is never offered and an old delivery is offered again.
        var (db, scope) = await OpenDatabaseAsync();
        using (scope)
        {
            var now = DateTimeOffset.UtcNow;
            db.RemoteCommands.AddRange(
                new RemoteCommand
                {
                    OrganizationId = tenant.OrganizationId,
                    DeviceRecordId = deviceRecordId,
                    Type = "Scan",
                    Status = "Pending",
                    IdempotencyKey = "cmd-expired",
                    CreatedAt = now.AddMinutes(-10),
                    ExpiresAt = now.AddMinutes(-1),
                    KeyId = "k",
                    Signature = "s"
                },
                new RemoteCommand
                {
                    OrganizationId = tenant.OrganizationId,
                    DeviceRecordId = deviceRecordId,
                    Type = "RefreshPolicy",
                    Status = "Delivered",
                    IdempotencyKey = "cmd-redeliver",
                    CreatedAt = now.AddMinutes(-10),
                    ExpiresAt = now.AddMinutes(10),
                    DeliveredAt = now.AddMinutes(-6),
                    KeyId = "k",
                    Signature = "s"
                });
            await db.SaveChangesAsync();
        }

        using var poll2 = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/commands", deviceToken);
        var offered = await poll2.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, offered.GetArrayLength());
        Assert.Equal("RefreshPolicy", offered[0].GetProperty("type").GetString());

        var history = await ReadAsync(client, "/api/v1/commands", tenant.Token);
        Assert.Single(history.EnumerateArray().Where(c => c.GetProperty("status").GetString() == "Expired"));
        Assert.Equal(3, history.GetArrayLength());
    }

    // ------------------------------- telemetry rules, threat cloud, posture, retention, settings -------------------------------

    [Fact]
    public async Task Telemetry_Validates_SharesThreatCloud_StoresPosture_AndRetentionDeletesExpiredEvents()
    {
        using var client = _factory.CreateClient();
        var tenantA = await RegisterAsync(client, "Sharing A");
        var tenantB = await RegisterAsync(client, "Sharing B");
        var (tokenA, deviceA) = await EnrollDeviceAsync(client, tenantA, "WIN-TEL-A");
        var (tokenB, _) = await EnrollDeviceAsync(client, tenantB, "WIN-TEL-B");

        // --- Validation: the batch is accepted, the bad events are reported one by one ---
        using var invalid = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/telemetry", tokenA, new
        {
            events = new object[]
            {
                new { eventType = "bad type!", severity = "Low", title = "x", occurredAt = DateTimeOffset.UtcNow },
                new { eventType = "scan.completed", severity = "Extreme", title = "x", occurredAt = DateTimeOffset.UtcNow },
                new { eventType = "scan.completed", severity = "Low", title = "x", sha256 = "not-a-hash", occurredAt = DateTimeOffset.UtcNow },
                new { eventType = "scan.completed", severity = "Low", title = "x", occurredAt = DateTimeOffset.UtcNow.AddHours(1) },
                new { eventType = "scan.completed", severity = "Low", title = "x", occurredAt = DateTimeOffset.UtcNow.AddDays(-40) },
                new { eventType = "scan.completed", severity = "low", title = "Valid event", occurredAt = DateTimeOffset.UtcNow }
            }
        });
        Assert.Equal(HttpStatusCode.OK, invalid.StatusCode);
        var validated = await invalid.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, validated.GetProperty("accepted").GetInt32());
        Assert.Equal(5, validated.GetProperty("rejected").GetInt32());
        Assert.Equal(5, validated.GetProperty("errors").GetArrayLength());
        Assert.Contains("events[0]", validated.GetProperty("errors")[0].GetString());

        // --- Threat Cloud: anonymous counts only, opt-in per tenant ---
        using var optIn = await UserAsync(client, HttpMethod.Put, $"/api/v1/organizations/{tenantA.OrganizationId}/settings", tenantA.Token,
            new { threatSharingOptIn = true });
        Assert.Equal(HttpStatusCode.OK, optIn.StatusCode);

        using var sharedA = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/telemetry", tokenA,
            new { events = new[] { CriticalEvent("share-a") } });
        Assert.Equal(1, (await sharedA.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("alertsCreated").GetInt32());

        using var lookup = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/threat-intel/lookup", tokenA,
            new { sha256 = new[] { Sha } });
        Assert.Equal(HttpStatusCode.OK, lookup.StatusCode);
        var found = await lookup.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, found.GetArrayLength());
        Assert.Equal(1, found[0].GetProperty("sightings").GetInt64());
        Assert.Equal(1, found[0].GetProperty("sourceCount").GetInt32());

        // Tenant B has not opted in: its upload contributes nothing.
        using var notShared = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/telemetry", tokenB,
            new { events = new[] { CriticalEvent("share-b-off") } });
        Assert.Equal(HttpStatusCode.OK, notShared.StatusCode);

        var unchanged = await ReadAsync(client, $"/api/v1/threat-intel?sha256={Sha}", tenantA.Token);
        Assert.Equal(1, unchanged[0].GetProperty("sightings").GetInt64());
        Assert.Equal(1, unchanged[0].GetProperty("sourceCount").GetInt32());

        using var optInB = await UserAsync(client, HttpMethod.Put, $"/api/v1/organizations/{tenantB.OrganizationId}/settings", tenantB.Token,
            new { threatSharingOptIn = true });
        Assert.Equal(HttpStatusCode.OK, optInB.StatusCode);
        using var sharedB = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/telemetry", tokenB,
            new { events = new[] { CriticalEvent("share-b") } });
        Assert.Equal(HttpStatusCode.OK, sharedB.StatusCode);

        var both = await ReadAsync(client, $"/api/v1/threat-intel?sha256={Sha}", tenantA.Token);
        Assert.Equal(2, both[0].GetProperty("sightings").GetInt64());
        Assert.Equal(2, both[0].GetProperty("sourceCount").GetInt32());

        // Withdrawing from the Threat Cloud stops the tenant's sightings from counting at once.
        using var optOutB = await UserAsync(client, HttpMethod.Put, $"/api/v1/organizations/{tenantB.OrganizationId}/settings", tenantB.Token,
            new { threatSharingOptIn = false });
        Assert.Equal(HttpStatusCode.OK, optOutB.StatusCode);

        var afterOptOut = await ReadAsync(client, $"/api/v1/threat-intel?sha256={Sha}", tenantA.Token);
        Assert.Equal(1, afterOptOut[0].GetProperty("sourceCount").GetInt32());

        // --- Posture ---
        using var posture = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/posture", tokenA, new
        {
            osVersion = "Windows 11 23H2",
            appVersion = "1.3.0.0",
            antivirusEnabled = true,
            realTimeProtection = true,
            firewallEnabled = true,
            bitLockerEnabled = false,
            secureBootEnabled = true,
            tpmReady = true,
            autoUpdateEnabled = true,
            securityScore = 87,
            hardeningScore = 72,
            complianceScore = 65,
            privacyScore = 90,
            yaraVersion = "4.5.2",
            yaraRuleCount = 483,
            isolated = false,
            details = new { pendingReboot = true }
        });
        Assert.Equal(HttpStatusCode.OK, posture.StatusCode);
        var postureJson = await posture.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(87, postureJson.GetProperty("securityScore").GetInt32());
        Assert.Equal(1, postureJson.GetProperty("openAlertCount").GetInt32());

        var fleet = await ReadAsync(client, "/api/v1/fleet", tenantA.Token);
        var device = fleet.EnumerateArray().Single(d => d.GetProperty("deviceRecordId").GetGuid() == deviceA);
        Assert.Equal(87, device.GetProperty("posture").GetProperty("securityScore").GetInt32());
        Assert.False(device.GetProperty("posture").GetProperty("bitLockerEnabled").GetBoolean());

        // --- Settings validation ---
        using var badUrl = await UserAsync(client, HttpMethod.Put, $"/api/v1/organizations/{tenantA.OrganizationId}/settings", tenantA.Token,
            new { supportUrl = "http://insecure.example.test" });
        Assert.Equal(HttpStatusCode.BadRequest, badUrl.StatusCode);

        using var badRetention = await UserAsync(client, HttpMethod.Put, $"/api/v1/organizations/{tenantA.OrganizationId}/settings", tenantA.Token,
            new { retentionDays = 3 });
        Assert.Equal(HttpStatusCode.BadRequest, badRetention.StatusCode);

        // The test host has a stub identity provider configured, so the owner can require single
        // sign-on here; a server without one refuses it (SsoUnconfiguredTests).
        using var sso = await UserAsync(client, HttpMethod.Put, $"/api/v1/organizations/{tenantA.OrganizationId}/settings", tenantA.Token,
            new { ssoRequired = true });
        Assert.Equal(HttpStatusCode.OK, sso.StatusCode);
        using var ssoOff = await UserAsync(client, HttpMethod.Put, $"/api/v1/organizations/{tenantA.OrganizationId}/settings", tenantA.Token,
            new { ssoRequired = false });
        Assert.Equal(HttpStatusCode.OK, ssoOff.StatusCode);

        using var settings = await UserAsync(client, HttpMethod.Put, $"/api/v1/organizations/{tenantA.OrganizationId}/settings", tenantA.Token,
            new { retentionDays = 7, supportEmail = "soc@example.test", supportUrl = "https://support.example.test" });
        Assert.Equal(HttpStatusCode.OK, settings.StatusCode);
        var settingsJson = await settings.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(7, settingsJson.GetProperty("retentionDays").GetInt32());
        Assert.Equal("soc@example.test", settingsJson.GetProperty("supportEmail").GetString());

        // --- Retention ---
        var (db, scope) = await OpenDatabaseAsync();
        using (scope)
        {
            var old = new TelemetryEvent
            {
                OrganizationId = tenantA.OrganizationId,
                DeviceRecordId = deviceA,
                EventType = "scan.completed",
                Severity = "Info",
                Title = "Old event",
                OccurredAt = DateTimeOffset.UtcNow.AddDays(-40),
                ReceivedAt = DateTimeOffset.UtcNow.AddDays(-40)
            };
            db.TelemetryEvents.Add(old);
            await db.SaveChangesAsync();
            var oldId = old.Id;
            var before = await db.TelemetryEvents.CountAsync(e => e.OrganizationId == tenantA.OrganizationId);

            var retention = _factory.Services.GetRequiredService<TelemetryRetentionService>();
            var deleted = await retention.RunOnceAsync(CancellationToken.None);

            Assert.Equal(1, deleted);
            Assert.Equal(before - 1, await db.TelemetryEvents.CountAsync(e => e.OrganizationId == tenantA.OrganizationId));
            Assert.False(await db.TelemetryEvents.AnyAsync(e => e.Id == oldId));
        }
    }

    // ------------------------------- heartbeat status -------------------------------

    [Fact]
    public async Task Heartbeat_CarriesTheMeasuredStatus_AndTheFleetShowsIt()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        var (deviceToken, deviceRecordId) = await EnrollDeviceAsync(client, tenant, "WIN-STATUS-001");

        var lastScan = DateTimeOffset.UtcNow.AddHours(-3);
        var verified = DateTimeOffset.UtcNow.AddDays(-1);
        var checkedAt = DateTimeOffset.UtcNow.AddMinutes(-20);
        using var beat = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", deviceToken, new
        {
            deviceName = "WIN-STATUS-001",
            platform = "Windows 11",
            appVersion = "1.3.0.0",
            status = new
            {
                securityScore = 82,
                antivirusEnabled = true,
                realTimeProtection = true,
                firewallEnabled = true,
                bitLockerEnabled = false,
                isolated = false,
                lastScanAt = lastScan,
                lastVerifiedScanAt = verified,
                packageManagerAvailable = true,
                outdatedPackages = 3,
                diskEncryptionEnabled = true,
                appUpdateAvailable = true,
                latestAppVersion = "1.3.1.0",
                lastUpdateCheckAt = checkedAt
            }
        });
        Assert.Equal(HttpStatusCode.OK, beat.StatusCode);
        Assert.Equal(0, (await beat.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("openAlerts").GetInt32());

        var fleet = await ReadAsync(client, "/api/v1/fleet", tenant.Token);
        var device = fleet.EnumerateArray().Single(d => d.GetProperty("deviceRecordId").GetGuid() == deviceRecordId);
        var status = device.GetProperty("status");
        Assert.Equal(82, status.GetProperty("securityScore").GetInt32());
        Assert.True(status.GetProperty("antivirusEnabled").GetBoolean());
        Assert.True(status.GetProperty("realTimeProtection").GetBoolean());
        Assert.False(status.GetProperty("bitLockerEnabled").GetBoolean());
        Assert.Equal(3, status.GetProperty("outdatedPackages").GetInt32());
        Assert.True(status.GetProperty("diskEncryptionEnabled").GetBoolean());
        Assert.True(status.GetProperty("appUpdateAvailable").GetBoolean());
        Assert.Equal("1.3.1.0", status.GetProperty("latestAppVersion").GetString());
        Assert.True(status.GetProperty("lastUpdateCheckAt").GetDateTimeOffset() > DateTimeOffset.UtcNow.AddHours(-1));
        Assert.True(status.GetProperty("lastScanAt").GetDateTimeOffset() > DateTimeOffset.UtcNow.AddHours(-4));
        Assert.True(status.GetProperty("lastVerifiedScanAt").GetDateTimeOffset() > DateTimeOffset.UtcNow.AddDays(-2));
        Assert.False(device.GetProperty("updateAvailable").GetBoolean()); // nothing is published yet

        // A newer published release makes the device out of date.
        var (db, scope) = await OpenDatabaseAsync();
        using (scope)
        {
            db.ReleaseVersions.Add(new ReleaseVersion { Version = "1.4.0.0", Channel = "stable" });
            await db.SaveChangesAsync();
        }

        fleet = await ReadAsync(client, "/api/v1/fleet", tenant.Token);
        device = fleet.EnumerateArray().Single(d => d.GetProperty("deviceRecordId").GetGuid() == deviceRecordId);
        Assert.True(device.GetProperty("updateAvailable").GetBoolean());

        // An alert the device raised is counted back to it at the next heartbeat.
        using var upload = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/telemetry", deviceToken, new
        {
            events = new[] { CriticalEvent("status-alert-1") }
        });
        Assert.Equal(HttpStatusCode.OK, upload.StatusCode);
        using var second = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", deviceToken, new { });
        Assert.Equal(1, (await second.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("openAlerts").GetInt32());

        // A heartbeat without a status clears what was shown: the endpoint reported none.
        fleet = await ReadAsync(client, "/api/v1/fleet", tenant.Token);
        device = fleet.EnumerateArray().Single(d => d.GetProperty("deviceRecordId").GetGuid() == deviceRecordId);
        Assert.Equal(JsonValueKind.Null, device.GetProperty("status").ValueKind);

        // Values outside what a measurement can be are refused.
        using var invalid = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", deviceToken,
            new { status = new { securityScore = 500 } });
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
    }

    // ------------------------------- platform endpoints -------------------------------

    [Fact]
    public async Task OpenApiDocument_AndReadinessProbe_AreServed()
    {
        using var client = _factory.CreateClient();

        var ready = await client.GetAsync("/health/ready");
        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Equal("ready", (await ready.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("status").GetString());

        var document = await client.GetAsync("/swagger/v1/swagger.json");
        Assert.Equal(HttpStatusCode.OK, document.StatusCode);
        var openApi = await document.Content.ReadFromJsonAsync<JsonElement>();
        var paths = openApi.GetProperty("paths");
        Assert.True(paths.TryGetProperty("/api/v1/agent/enroll", out _));
        Assert.True(paths.TryGetProperty("/api/v1/agent/commands", out _));
        Assert.True(paths.TryGetProperty("/api/v1/policies", out _));
        Assert.True(paths.TryGetProperty("/api/v1/connectors", out _));
        Assert.True(openApi.GetProperty("components").GetProperty("securitySchemes").TryGetProperty("Device", out _));
    }
}
