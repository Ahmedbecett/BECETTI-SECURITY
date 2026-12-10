using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace Becetti.Security.Api.Tests;

/// <summary>
/// End-to-end checks of patch orchestration, the reviewed script catalog, compliance evidence,
/// cloud posture, single sign-on, account security and the DLP part of a central policy - through
/// the real API pipeline on an in-memory database. The only things replaced are the outbound HTTP
/// transports (cloud providers, the identity provider) and the account e-mail sender.
/// </summary>
public sealed class OrchestrationTests : IClassFixture<BecettiApiFactory>
{
    private readonly BecettiApiFactory _factory;

    public OrchestrationTests(BecettiApiFactory factory)
    {
        _factory = factory;
    }

    private sealed record Tenant(string Token, Guid OrganizationId, string Email);

    // ------------------------------- helpers -------------------------------

    private static async Task<Tenant> RegisterAsync(HttpClient client, string organizationName = "Orchestration Test")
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

    private static async Task<HttpResponseMessage> UserAsync(
        HttpClient client, HttpMethod method, string url, string token, object? body = null)
    {
        using var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (body is not null)
            request.Content = JsonContent.Create(body);
        return await client.SendAsync(request);
    }

    private static string QueryValue(string url, string name) => url[(url.IndexOf('?') + 1)..].Split('&')
        .Select(pair => pair.Split('=', 2))
        .ToDictionary(p => Uri.UnescapeDataString(p[0]), p => Uri.UnescapeDataString(p[1]))[name];

    /// <summary>Fails with the response body when the status is not 200, so a server error explains itself.</summary>
    private static async Task AssertOkAsync(HttpResponseMessage response)
    {
        if (response.StatusCode == HttpStatusCode.OK)
            return;
        var body = await response.Content.ReadAsStringAsync();
        Assert.Fail($"Expected OK, got {response.StatusCode}: {body[..Math.Min(3000, body.Length)]}");
    }

    private static async Task<JsonElement> ReadAsync(HttpClient client, string url, string token)
    {
        using var response = await UserAsync(client, HttpMethod.Get, url, token);
        await AssertOkAsync(response);
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private static async Task<HttpResponseMessage> DeviceAsync(
        HttpClient client, HttpMethod method, string url, string deviceToken, object? body = null)
    {
        using var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Device", deviceToken);
        if (body is not null)
            request.Content = JsonContent.Create(body);
        return await client.SendAsync(request);
    }

    private static async Task<(string DeviceToken, Guid DeviceRecordId)> EnrollDeviceAsync(HttpClient client, Tenant tenant, string deviceId)
    {
        using var created = await UserAsync(client, HttpMethod.Post, "/api/v1/enrollment-tokens", tenant.Token,
            new { label = "deployment", maxUses = 10, expiresInHours = 24 });
        Assert.Equal(HttpStatusCode.OK, created.StatusCode);
        var enrollment = await created.Content.ReadFromJsonAsync<JsonElement>();

        var response = await client.PostAsJsonAsync("/api/v1/agent/enroll", new
        {
            enrollmentToken = enrollment.GetProperty("token").GetString(),
            deviceId,
            deviceName = deviceId,
            platform = "Windows 11",
            appVersion = "1.3.0.0"
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var enrolled = await response.Content.ReadFromJsonAsync<JsonElement>();
        return (enrolled.GetProperty("deviceToken").GetString()!, enrolled.GetProperty("deviceRecordId").GetGuid());
    }

    private static async Task<List<JsonElement>> PollAsync(HttpClient client, string deviceToken)
    {
        using var polled = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/commands", deviceToken);
        await AssertOkAsync(polled);
        var commands = await polled.Content.ReadFromJsonAsync<JsonElement>();
        return commands.EnumerateArray().ToList();
    }

    private static async Task CompleteAsync(HttpClient client, string deviceToken, JsonElement command, bool success, string? errorMessage = null)
    {
        using var complete = await DeviceAsync(client, HttpMethod.Post,
            $"/api/v1/agent/commands/{command.GetProperty("id").GetGuid()}/complete", deviceToken,
            new { success, errorMessage });
        Assert.Equal(HttpStatusCode.NoContent, complete.StatusCode);
    }

    /// <summary>The endpoint rebuilds the canonical payload from what it received and checks the signature.</summary>
    private static void AssertSigned(JsonElement command, string publicKey)
    {
        var payload = CommandSigner.CanonicalPayload(
            command.GetProperty("id").GetGuid(),
            command.GetProperty("organizationId").GetGuid(),
            command.GetProperty("deviceRecordId").GetGuid(),
            command.GetProperty("type").GetString()!,
            command.GetProperty("parametersJson").GetString(),
            command.GetProperty("createdAt").GetDateTimeOffset(),
            command.GetProperty("expiresAt").GetDateTimeOffset(),
            command.GetProperty("keyId").GetString()!);
        Assert.True(CommandSigner.Verify(payload, command.GetProperty("signature").GetString()!, publicKey));
    }

    private static string? FindStatus(JsonElement findings, string id) =>
        findings.EnumerateArray().FirstOrDefault(f => f.GetProperty("id").GetString() == id).ValueKind == JsonValueKind.Undefined
            ? null
            : findings.EnumerateArray().First(f => f.GetProperty("id").GetString() == id).GetProperty("status").GetString();

    private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private async Task<(AppDbContext Db, IServiceScope Scope)> OpenDatabaseAsync()
    {
        var scope = _factory.Services.CreateScope();
        await Task.CompletedTask;
        return (scope.ServiceProvider.GetRequiredService<AppDbContext>(), scope);
    }

    // ------------------------------- patch orchestration -------------------------------

    [Fact]
    public async Task PatchRing_Validates_DispatchesSignedCommands_RecordsResults_AndLimitsAttempts()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        var (deviceToken, _) = await EnrollDeviceAsync(client, tenant, "WIN-PATCH-001");
        var publicKey = (await client.GetFromJsonAsync<JsonElement>("/api/v1/agent/keys")).GetProperty("publicKey").GetString()!;

        // App-version rings are refused: nothing on the endpoint can report an outcome across a restart.
        using var agentRing = await UserAsync(client, HttpMethod.Post, "/api/v1/patch-rings", tenant.Token,
            new { name = "App update", order = 0, kind = "Agent", packageIds = Array.Empty<string>(), targetVersion = "1.3.0.0" });
        Assert.Equal(HttpStatusCode.BadRequest, agentRing.StatusCode);

        // Only identifiers are accepted - never a command line.
        using var badPackage = await UserAsync(client, HttpMethod.Post, "/api/v1/patch-rings", tenant.Token,
            new { name = "Bad", order = 0, kind = "Winget", packageIds = new[] { "Mozilla.Firefox; calc.exe" } });
        Assert.Equal(HttpStatusCode.BadRequest, badPackage.StatusCode);

        // A time zone this server cannot resolve is refused when the window is created.
        using var unknownZone = await UserAsync(client, HttpMethod.Post, "/api/v1/maintenance-windows", tenant.Token,
            new { name = "Unknown zone", daysMask = 127, startTime = "00:00:00", endTime = "23:59:59", timeZoneId = "Nowhere/Unknown", active = true });
        Assert.Equal(HttpStatusCode.BadRequest, unknownZone.StatusCode);

        using var windowResponse = await UserAsync(client, HttpMethod.Post, "/api/v1/maintenance-windows", tenant.Token,
            new { name = "Always", daysMask = 127, startTime = "00:00:00", endTime = "23:59:59", timeZoneId = "UTC", active = true });
        await AssertOkAsync(windowResponse);
        var windowId = (await windowResponse.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        using var gated = await UserAsync(client, HttpMethod.Post, "/api/v1/patch-rings", tenant.Token,
            new { name = "Gated", order = 0, kind = "Winget", packageIds = new[] { "Mozilla.Firefox" }, maintenanceWindowId = windowId });
        await AssertOkAsync(gated);
        var gatedRing = await gated.Content.ReadFromJsonAsync<JsonElement>();
        var gatedId = gatedRing.GetProperty("id").GetGuid();
        Assert.Equal("Draft", gatedRing.GetProperty("status").GetString());

        using var early = await UserAsync(client, HttpMethod.Post, $"/api/v1/patch-rings/{gatedId}/dispatch", tenant.Token, new { confirm = true });
        Assert.Equal(HttpStatusCode.Conflict, early.StatusCode); // not activated

        using var activatedGated = await UserAsync(client, HttpMethod.Post, $"/api/v1/patch-rings/{gatedId}/activate", tenant.Token);
        Assert.Equal("Active", (await activatedGated.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("status").GetString());

        // A window whose time zone this server can no longer resolve is closed, never open.
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var window = await db.MaintenanceWindows.SingleAsync(w => w.Id == windowId);
            window.TimeZoneId = "Nowhere/Unknown";
            await db.SaveChangesAsync();
        }

        using var closed = await UserAsync(client, HttpMethod.Post, $"/api/v1/patch-rings/{gatedId}/dispatch", tenant.Token, new { confirm = true });
        Assert.Equal(HttpStatusCode.Conflict, closed.StatusCode);
        Assert.Contains("time zone", (await closed.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());

        // An open ring.
        using var created = await UserAsync(client, HttpMethod.Post, "/api/v1/patch-rings", tenant.Token,
            new { name = "Browsers", order = 1, kind = "Winget", packageIds = new[] { "Mozilla.Firefox", "7zip.7zip" } });
        await AssertOkAsync(created);
        var ring = await created.Content.ReadFromJsonAsync<JsonElement>();
        var ringId = ring.GetProperty("id").GetGuid();
        Assert.Equal(new[] { "Mozilla.Firefox", "7zip.7zip" }, ring.GetProperty("packageIds").EnumerateArray().Select(p => p.GetString()));

        using var unconfirmed = await UserAsync(client, HttpMethod.Post, $"/api/v1/patch-rings/{ringId}/dispatch", tenant.Token, new { confirm = false });
        Assert.Equal(HttpStatusCode.BadRequest, unconfirmed.StatusCode);

        using var activated = await UserAsync(client, HttpMethod.Post, $"/api/v1/patch-rings/{ringId}/activate", tenant.Token);
        Assert.Equal("Active", (await activated.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("status").GetString());

        using var dispatched = await UserAsync(client, HttpMethod.Post, $"/api/v1/patch-rings/{ringId}/dispatch", tenant.Token, new { confirm = true });
        await AssertOkAsync(dispatched);
        var dispatch = await dispatched.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(2, dispatch.GetProperty("commandsIssued").GetInt32());

        // Nothing is issued twice while a command is still in flight.
        using var again = await UserAsync(client, HttpMethod.Post, $"/api/v1/patch-rings/{ringId}/dispatch", tenant.Token, new { confirm = true });
        var second = await again.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(0, second.GetProperty("commandsIssued").GetInt32());
        Assert.Equal(2, second.GetProperty("inFlight").GetInt32());

        // The endpoint receives two signed InstallPatch commands that name the ring and the package.
        var commands = await PollAsync(client, deviceToken);
        Assert.Equal(2, commands.Count);
        foreach (var command in commands)
        {
            Assert.Equal("InstallPatch", command.GetProperty("type").GetString());
            AssertSigned(command, publicKey);
            var parameters = JsonDocument.Parse(command.GetProperty("parametersJson").GetString()!).RootElement;
            Assert.Equal(ringId, parameters.GetProperty("ringId").GetGuid());
            Assert.Equal("Winget", parameters.GetProperty("kind").GetString());
            Assert.False(parameters.TryGetProperty("rollback", out _));
        }

        var firefox = commands.Single(c => c.GetProperty("parametersJson").GetString()!.Contains("Mozilla.Firefox"));
        var sevenZip = commands.Single(c => c.GetProperty("parametersJson").GetString()!.Contains("7zip.7zip"));
        await CompleteAsync(client, deviceToken, firefox, true);
        await CompleteAsync(client, deviceToken, sevenZip, false, "winget reported an error");

        var results = await ReadAsync(client, $"/api/v1/patch-rings/{ringId}/results", tenant.Token);
        Assert.Equal(2, results.GetArrayLength());
        Assert.Equal("7zip.7zip", results[0].GetProperty("packageId").GetString()); // ordered by package id
        Assert.Equal("Failed", results[0].GetProperty("status").GetString());
        Assert.Equal("winget reported an error", results[0].GetProperty("detail").GetString());
        Assert.Equal("WIN-PATCH-001", results[0].GetProperty("deviceName").GetString());
        Assert.Equal("Mozilla.Firefox", results[1].GetProperty("packageId").GetString());
        Assert.Equal("Installed", results[1].GetProperty("status").GetString());

        var afterResults = await ReadAsync(client, $"/api/v1/patch-rings/{ringId}", tenant.Token);
        Assert.Equal(1, afterResults.GetProperty("installedCount").GetInt32());
        Assert.Equal(1, afterResults.GetProperty("failedCount").GetInt32());

        // A failed package gets at most three attempts in total, and only it is retried.
        for (var attempt = 2; attempt <= PatchOrchestrationService.MaxAttempts; attempt++)
        {
            using var retry = await UserAsync(client, HttpMethod.Post, $"/api/v1/patch-rings/{ringId}/retry", tenant.Token);
            await AssertOkAsync(retry);
            Assert.Equal(1, (await retry.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("commandsIssued").GetInt32());

            var retried = Assert.Single(await PollAsync(client, deviceToken));
            Assert.Contains("7zip.7zip", retried.GetProperty("parametersJson").GetString());
            await CompleteAsync(client, deviceToken, retried, false, "still failing");
        }

        using var exhausted = await UserAsync(client, HttpMethod.Post, $"/api/v1/patch-rings/{ringId}/retry", tenant.Token);
        var limited = await exhausted.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(0, limited.GetProperty("commandsIssued").GetInt32());
        Assert.Equal(1, limited.GetProperty("attemptLimitReached").GetInt32());
        Assert.Empty(await PollAsync(client, deviceToken));

        // The inventory the endpoint reports is visible to the console.
        using var inventory = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/inventory", deviceToken, new
        {
            packageManagerAvailable = true,
            packages = new[]
            {
                new { id = "Mozilla.Firefox", name = "Firefox", installedVersion = "120.0", availableVersion = "121.0" },
                new { id = "7zip.7zip", name = "7-Zip", installedVersion = "23.01", availableVersion = "" }
            }
        });
        await AssertOkAsync(inventory);

        var fleet = await ReadAsync(client, "/api/v1/inventory", tenant.Token);
        Assert.Equal(1, fleet.GetArrayLength());
        Assert.Equal(2, fleet[0].GetProperty("packageCount").GetInt32());
        Assert.Equal(1, fleet[0].GetProperty("outdatedCount").GetInt32());
        Assert.Equal("WIN-PATCH-001", fleet[0].GetProperty("deviceName").GetString());
    }

    // ------------------------------- reviewed scripts -------------------------------

    [Fact]
    public async Task Script_IsReviewed_ApprovedPerVersion_FetchedByHash_AndCanBeStopped()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        var (deviceToken, deviceRecordId) = await EnrollDeviceAsync(client, tenant, "WIN-SCRIPT-001");
        var publicKey = (await client.GetFromJsonAsync<JsonElement>("/api/v1/agent/keys")).GetProperty("publicKey").GetString()!;

        using var unsafeScript = await UserAsync(client, HttpMethod.Post, "/api/v1/scripts", tenant.Token, new
        {
            name = "Unsafe",
            body = "Invoke-Expression 'Get-Process'",
            timeoutSeconds = 60,
            maxOutputChars = 1000,
            allowedCommands = new[] { "Invoke-Expression" }
        });
        Assert.Equal(HttpStatusCode.BadRequest, unsafeScript.StatusCode);

        using var unlisted = await UserAsync(client, HttpMethod.Post, "/api/v1/scripts", tenant.Token, new
        {
            name = "Unlisted",
            body = "Remove-Item -Path C:\\temp",
            timeoutSeconds = 60,
            maxOutputChars = 1000,
            allowedCommands = new[] { "Get-Process" }
        });
        Assert.Equal(HttpStatusCode.BadRequest, unlisted.StatusCode);

        const string body = "Get-Process -Name chrome | Select-Object -First 5";
        using var created = await UserAsync(client, HttpMethod.Post, "/api/v1/scripts", tenant.Token, new
        {
            name = "List processes",
            description = "Lists the browser processes.",
            body,
            timeoutSeconds = 60,
            maxOutputChars = 1000,
            allowedCommands = new[] { "Get-Process", "Select-Object" }
        });
        Assert.Equal(HttpStatusCode.OK, created.StatusCode);
        var script = await created.Content.ReadFromJsonAsync<JsonElement>();
        var scriptId = script.GetProperty("id").GetGuid();
        var sha256 = script.GetProperty("sha256").GetString()!;
        Assert.Equal(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(body))).ToLowerInvariant(), sha256);
        Assert.Equal(1, script.GetProperty("version").GetInt32());
        Assert.Equal("Draft", script.GetProperty("status").GetString());

        // A draft cannot run.
        using var tooEarly = await UserAsync(client, HttpMethod.Post, $"/api/v1/scripts/{scriptId}/run", tenant.Token,
            new { deviceRecordIds = new[] { deviceRecordId }, confirm = true });
        Assert.Equal(HttpStatusCode.Conflict, tooEarly.StatusCode);

        using var approved = await UserAsync(client, HttpMethod.Post, $"/api/v1/scripts/{scriptId}/approve", tenant.Token);
        Assert.Equal("Approved", (await approved.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("status").GetString());

        using var unconfirmed = await UserAsync(client, HttpMethod.Post, $"/api/v1/scripts/{scriptId}/run", tenant.Token,
            new { deviceRecordIds = new[] { deviceRecordId }, confirm = false });
        Assert.Equal(HttpStatusCode.BadRequest, unconfirmed.StatusCode);

        using var run = await UserAsync(client, HttpMethod.Post, $"/api/v1/scripts/{scriptId}/run", tenant.Token,
            new { deviceRecordIds = new[] { deviceRecordId }, confirm = true });
        Assert.Equal(HttpStatusCode.OK, run.StatusCode);
        var runResponse = await run.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, runResponse.GetProperty("commandIds").GetArrayLength());
        Assert.Equal(sha256, runResponse.GetProperty("sha256").GetString());

        // The signed command pins the version and the hash; the endpoint fetches exactly that body.
        var command = Assert.Single(await PollAsync(client, deviceToken));
        Assert.Equal("RunScript", command.GetProperty("type").GetString());
        AssertSigned(command, publicKey);
        var parameters = JsonDocument.Parse(command.GetProperty("parametersJson").GetString()!).RootElement;
        Assert.Equal(scriptId, parameters.GetProperty("scriptId").GetGuid());
        Assert.Equal(1, parameters.GetProperty("version").GetInt32());
        Assert.Equal(sha256, parameters.GetProperty("sha256").GetString());

        using var fetched = await DeviceAsync(client, HttpMethod.Get, $"/api/v1/agent/scripts/{scriptId}", deviceToken);
        Assert.Equal(HttpStatusCode.OK, fetched.StatusCode);
        var agentScript = await fetched.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(body, agentScript.GetProperty("body").GetString());
        Assert.Equal(sha256, agentScript.GetProperty("sha256").GetString());
        Assert.Equal(60, agentScript.GetProperty("timeoutSeconds").GetInt32());

        await CompleteAsync(client, deviceToken, command, true);

        // Any edit is a new version that needs its own approval.
        using var updated = await UserAsync(client, HttpMethod.Put, $"/api/v1/scripts/{scriptId}", tenant.Token, new
        {
            name = "List processes",
            body = "Get-Process -Name firefox",
            timeoutSeconds = 60,
            maxOutputChars = 1000,
            allowedCommands = new[] { "Get-Process" }
        });
        var edited = await updated.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(2, edited.GetProperty("version").GetInt32());
        Assert.Equal("Draft", edited.GetProperty("status").GetString());
        Assert.NotEqual(sha256, edited.GetProperty("sha256").GetString());

        using var stale = await UserAsync(client, HttpMethod.Post, $"/api/v1/scripts/{scriptId}/run", tenant.Token,
            new { deviceRecordIds = new[] { deviceRecordId }, confirm = true });
        Assert.Equal(HttpStatusCode.Conflict, stale.StatusCode);

        // The endpoint cannot fetch a script that is not approved.
        using var notApproved = await DeviceAsync(client, HttpMethod.Get, $"/api/v1/agent/scripts/{scriptId}", deviceToken);
        Assert.Equal(HttpStatusCode.NotFound, notApproved.StatusCode);

        using var approvedAgain = await UserAsync(client, HttpMethod.Post, $"/api/v1/scripts/{scriptId}/approve", tenant.Token);
        Assert.Equal("Approved", (await approvedAgain.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("status").GetString());
        using var runV2 = await UserAsync(client, HttpMethod.Post, $"/api/v1/scripts/{scriptId}/run", tenant.Token,
            new { deviceRecordIds = new[] { deviceRecordId }, confirm = true });
        Assert.Equal(1, (await runV2.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("commandIds").GetArrayLength());

        // The emergency switch disables the script and cancels the command that was not picked up.
        using var emergency = await UserAsync(client, HttpMethod.Post, "/api/v1/scripts/emergency-disable", tenant.Token);
        Assert.Equal(HttpStatusCode.OK, emergency.StatusCode);
        var stopped = await emergency.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, stopped.GetProperty("scriptsDisabled").GetInt32());
        Assert.Equal(1, stopped.GetProperty("commandsCancelled").GetInt32());
        Assert.Empty(await PollAsync(client, deviceToken));

        using var afterStop = await UserAsync(client, HttpMethod.Post, $"/api/v1/scripts/{scriptId}/run", tenant.Token,
            new { deviceRecordIds = new[] { deviceRecordId }, confirm = true });
        Assert.Equal(HttpStatusCode.Conflict, afterStop.StatusCode);
    }

    // ------------------------------- compliance evidence -------------------------------

    [Fact]
    public async Task Evidence_IsHashChained_Signed_Exported_AndTamperEvident()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        await EnrollDeviceAsync(client, tenant, "WIN-EVIDENCE-001");

        using var firstResponse = await UserAsync(client, HttpMethod.Post, "/api/v1/compliance/evidence", tenant.Token, new { framework = "CIS" });
        Assert.Equal(HttpStatusCode.OK, firstResponse.StatusCode);
        var first = await firstResponse.Content.ReadFromJsonAsync<JsonElement>();
        var firstId = first.GetProperty("id").GetGuid();
        var firstHash = first.GetProperty("sha256").GetString()!;
        Assert.Equal(64, firstHash.Length);
        Assert.True(first.GetProperty("integrityVerified").GetBoolean());
        Assert.False(string.IsNullOrWhiteSpace(first.GetProperty("signature").GetString()));
        Assert.Equal(JsonValueKind.Null, first.GetProperty("previousHash").ValueKind);

        var report = first.GetProperty("report");
        Assert.Equal(13, report.GetProperty("controls").GetArrayLength());
        Assert.Equal(13, report.GetProperty("rows").GetArrayLength()); // one device
        Assert.Contains("not a certification", report.GetProperty("disclaimer").GetString());
        var statuses = report.GetProperty("rows").EnumerateArray()
            .ToDictionary(r => r.GetProperty("checkId").GetString()!, r => r.GetProperty("status").GetString());
        Assert.Equal("Fail", statuses["identity-mfa"]);            // the owner has not enrolled an authenticator
        Assert.Equal("NotMeasured", statuses["data-loss-prevention"]); // no central policy applies
        Assert.All(statuses.Values, status => Assert.Contains(status, new[] { "Pass", "Fail", "NotMeasured" }));

        var verification = await ReadAsync(client, $"/api/v1/compliance/evidence/{firstId}/verify", tenant.Token);
        Assert.True(verification.GetProperty("sha256Matches").GetBoolean());
        Assert.True(verification.GetProperty("signatureValid").GetBoolean());
        Assert.True(verification.GetProperty("chainIntact").GetBoolean());

        // A second bundle chains to the first.
        using var secondResponse = await UserAsync(client, HttpMethod.Post, "/api/v1/compliance/evidence", tenant.Token, new { framework = "ISO27001" });
        var second = await secondResponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(firstHash, second.GetProperty("previousHash").GetString());
        Assert.True(second.GetProperty("generatedAt").GetDateTimeOffset() > first.GetProperty("generatedAt").GetDateTimeOffset());

        // Exports carry everything needed to verify the bundle offline.
        using var jsonExport = await UserAsync(client, HttpMethod.Get, $"/api/v1/compliance/evidence/{firstId}/json", tenant.Token);
        Assert.Equal(HttpStatusCode.OK, jsonExport.StatusCode);
        var envelope = await jsonExport.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(firstHash, envelope.GetProperty("sha256").GetString());
        Assert.False(string.IsNullOrWhiteSpace(envelope.GetProperty("publicKey").GetString()));
        Assert.Equal("BECETTI-EVIDENCE-V1", envelope.GetProperty("signaturePayloadVersion").GetString());
        Assert.Equal(13, envelope.GetProperty("report").GetProperty("rows").GetArrayLength());

        using var pdfExport = await UserAsync(client, HttpMethod.Get, $"/api/v1/compliance/evidence/{firstId}/pdf", tenant.Token);
        Assert.Equal(HttpStatusCode.OK, pdfExport.StatusCode);
        Assert.Equal("application/pdf", pdfExport.Content.Headers.ContentType?.MediaType);
        var pdf = await pdfExport.Content.ReadAsByteArrayAsync();
        Assert.Equal("%PDF-", Encoding.ASCII.GetString(pdf, 0, 5));
        Assert.True(pdf.Length > 1000);

        // Changing the stored report is detected.
        var (db, scope) = await OpenDatabaseAsync();
        using (scope)
        {
            var stored = await db.ComplianceEvidence.FirstAsync(e => e.Id == firstId);
            stored.ReportJson = stored.ReportJson.Replace("becetti.evidence/v1", "becetti.evidence/v2");
            await db.SaveChangesAsync();
        }

        var afterTamper = await ReadAsync(client, $"/api/v1/compliance/evidence/{firstId}/verify", tenant.Token);
        Assert.False(afterTamper.GetProperty("sha256Matches").GetBoolean());

        // Schedules: a due schedule produces a bundle when it is run.
        using var scheduleResponse = await UserAsync(client, HttpMethod.Post, "/api/v1/compliance/schedules", tenant.Token,
            new { framework = "SOC2", intervalHours = 24, enabled = true });
        Assert.Equal(HttpStatusCode.OK, scheduleResponse.StatusCode);
        var scheduleId = (await scheduleResponse.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();
        Assert.Equal(1, (await ReadAsync(client, "/api/v1/compliance/schedules", tenant.Token)).GetArrayLength());

        using var notYet = await UserAsync(client, HttpMethod.Post, "/api/v1/compliance/schedules/run", tenant.Token);
        Assert.Equal(0, (await notYet.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("generated").GetInt32());

        var (database, scheduleScope) = await OpenDatabaseAsync();
        using (scheduleScope)
        {
            var schedule = await database.EvidenceSchedules.FirstAsync(s => s.Id == scheduleId);
            schedule.NextRunAt = DateTimeOffset.UtcNow.AddHours(-1);
            await database.SaveChangesAsync();
        }

        using var due = await UserAsync(client, HttpMethod.Post, "/api/v1/compliance/schedules/run", tenant.Token);
        Assert.Equal(1, (await due.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("generated").GetInt32());
        Assert.Equal(1, (await ReadAsync(client, "/api/v1/compliance/evidence?framework=SOC2", tenant.Token)).GetArrayLength());

        using var deleted = await UserAsync(client, HttpMethod.Delete, $"/api/v1/compliance/schedules/{scheduleId}", tenant.Token);
        Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
        Assert.Equal(0, (await ReadAsync(client, "/api/v1/compliance/schedules", tenant.Token)).GetArrayLength());
    }

    // ------------------------------- cloud posture -------------------------------

    [Fact]
    public async Task CloudConnection_StoresTheCredentialEncrypted_AndReportsWhatTheProviderReturned()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        const string token = "ghp_testtoken0000000000000000000000000000";

        _factory.CloudHandler.Clear();
        _factory.CloudHandler.Responder = request =>
        {
            if (request.Uri == "https://api.github.com/orgs/acme")
                return Json(HttpStatusCode.OK,
                    """{"two_factor_requirement_enabled":true,"default_repository_permission":"write","members_can_create_public_repositories":true}""");
            if (request.Uri.Contains("/dependabot/alerts"))
                return Json(HttpStatusCode.OK, """[{"number":1},{"number":2}]""");
            if (request.Uri.Contains("/secret-scanning/alerts"))
                return new HttpResponseMessage(HttpStatusCode.Forbidden);
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        };

        using var badScope = await UserAsync(client, HttpMethod.Post, "/api/v1/cloud-connections", tenant.Token,
            new { provider = "Aws", displayName = "Bad", scope = "12345", secret = "AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" });
        Assert.Equal(HttpStatusCode.BadRequest, badScope.StatusCode);

        using var created = await UserAsync(client, HttpMethod.Post, "/api/v1/cloud-connections", tenant.Token,
            new { provider = "Github", displayName = "Acme GitHub", scope = "acme", secret = token, secretKind = "PAT", enabled = true });
        Assert.Equal(HttpStatusCode.OK, created.StatusCode);
        var raw = await created.Content.ReadAsStringAsync();
        Assert.DoesNotContain(token, raw);
        var connectionId = (await created.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        var (db, scope2) = await OpenDatabaseAsync();
        using (scope2)
        {
            var stored = await db.CloudConnections.FirstAsync(c => c.Id == connectionId);
            Assert.DoesNotContain(token, stored.SecretCipher);
        }

        // The provider of a connection cannot be swapped.
        using var swapped = await UserAsync(client, HttpMethod.Put, $"/api/v1/cloud-connections/{connectionId}", tenant.Token,
            new { provider = "Aws", displayName = "Acme GitHub", scope = "123456789012", secret = "AKIAIOSFODNN7EXAMPLE:secret", enabled = true });
        Assert.Equal(HttpStatusCode.Conflict, swapped.StatusCode);

        using var checkedResponse = await UserAsync(client, HttpMethod.Post, $"/api/v1/cloud-connections/{connectionId}/check", tenant.Token);
        Assert.Equal(HttpStatusCode.OK, checkedResponse.StatusCode);
        var checkedConnection = await checkedResponse.Content.ReadFromJsonAsync<JsonElement>();
        var findings = checkedConnection.GetProperty("findings");
        Assert.Equal("Partial", checkedConnection.GetProperty("lastStatus").GetString()); // one check could not be read
        Assert.Equal("Pass", FindStatus(findings, "github-2fa"));
        Assert.Equal("Fail", FindStatus(findings, "github-default-permission"));
        Assert.Equal("Fail", FindStatus(findings, "github-public-repos"));
        Assert.Equal("Fail", FindStatus(findings, "github-dependabot"));
        Assert.Equal("Unknown", FindStatus(findings, "github-secret-scanning"));

        // The token was sent to GitHub and to nothing else.
        Assert.All(_factory.CloudHandler.Requests, request =>
        {
            Assert.StartsWith("https://api.github.com/orgs/acme", request.Uri);
            Assert.Equal("Bearer " + token, request.Headers["Authorization"]);
        });

        // A provider error is recorded as an error, not as a pass.
        _factory.CloudHandler.Responder = _ => new HttpResponseMessage(HttpStatusCode.Unauthorized);
        using var failed = await UserAsync(client, HttpMethod.Post, $"/api/v1/cloud-connections/{connectionId}/check", tenant.Token);
        Assert.Equal(HttpStatusCode.OK, failed.StatusCode);
        var failedConnection = await failed.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("Error", failedConnection.GetProperty("lastStatus").GetString());
        Assert.Contains("401", failedConnection.GetProperty("lastError").GetString());
        Assert.Empty(failedConnection.GetProperty("findings").EnumerateArray());
    }

    [Fact]
    public async Task AwsConnection_SignsEveryRequest_AndReadsNamespacedXml()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);

        _factory.CloudHandler.Clear();
        _factory.CloudHandler.Responder = request =>
        {
            // Real AWS answers carry a default XML namespace; the canned bodies do too.
            if (request.Uri.StartsWith("https://iam.amazonaws.com/?Action=GetAccountSummary"))
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        """<GetAccountSummaryResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetAccountSummaryResult><SummaryMap><AccountMFAEnabled>1</AccountMFAEnabled><AccountAccessKeysPresent>0</AccountAccessKeysPresent></SummaryMap></GetAccountSummaryResult></GetAccountSummaryResponse>""",
                        Encoding.UTF8, "text/xml")
                };
            if (request.Uri.StartsWith("https://s3.amazonaws.com/?publicAccessBlock="))
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        """<PublicAccessBlockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>""",
                        Encoding.UTF8, "text/xml")
                };
            if (request.Uri.StartsWith("https://iam.amazonaws.com/?Action=ListUsers"))
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        """<ListUsersResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListUsersResult><Users><User><UserName>alice</UserName></User><User><UserName>bob</UserName></User></Users></ListUsersResult></ListUsersResponse>""",
                        Encoding.UTF8, "text/xml")
                };
            if (request.Uri.StartsWith("https://iam.amazonaws.com/?Action=ListMFADevices"))
            {
                var withDevice = request.Uri.Contains("UserName=alice");
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(withDevice
                        ? """<ListMFADevicesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListMFADevicesResult><MFADevices><member><SerialNumber>arn:aws:iam::123456789012:mfa/alice</SerialNumber></member></MFADevices></ListMFADevicesResult></ListMFADevicesResponse>"""
                        : """<ListMFADevicesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListMFADevicesResult><MFADevices /></ListMFADevicesResult></ListMFADevicesResponse>""",
                        Encoding.UTF8, "text/xml")
                };
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        };

        using var created = await UserAsync(client, HttpMethod.Post, "/api/v1/cloud-connections", tenant.Token,
            new
            {
                provider = "Aws",
                displayName = "Production",
                scope = "123456789012",
                secret = "AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                secretKind = "Access key",
                enabled = true
            });
        Assert.Equal(HttpStatusCode.OK, created.StatusCode);
        var connectionId = (await created.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        using var checkedResponse = await UserAsync(client, HttpMethod.Post, $"/api/v1/cloud-connections/{connectionId}/check", tenant.Token);
        Assert.Equal(HttpStatusCode.OK, checkedResponse.StatusCode);
        var connection = await checkedResponse.Content.ReadFromJsonAsync<JsonElement>();
        var findings = connection.GetProperty("findings");
        Assert.Equal("Ok", connection.GetProperty("lastStatus").GetString());
        Assert.Equal("Pass", FindStatus(findings, "aws-root-mfa"));
        Assert.Equal("Pass", FindStatus(findings, "aws-root-access-keys"));
        Assert.Equal("Pass", FindStatus(findings, "aws-s3-public-access-block"));
        Assert.Equal("Fail", FindStatus(findings, "aws-iam-user-mfa")); // bob has no MFA device

        // Every request was signed for the service it was sent to.
        Assert.Equal(5, _factory.CloudHandler.Requests.Count);
        Assert.All(_factory.CloudHandler.Requests, request =>
        {
            Assert.StartsWith("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/", request.Headers["Authorization"]);
            Assert.True(request.Headers.ContainsKey("x-amz-date"));
        });
        Assert.Contains(_factory.CloudHandler.Requests, r => r.Headers["Authorization"].Contains("/us-east-1/s3/aws4_request"));
        Assert.Contains(_factory.CloudHandler.Requests, r => r.Headers["Authorization"].Contains("/us-east-1/iam/aws4_request"));
    }

    [Fact]
    public async Task M365Connection_ReadsGraphFindings_AndNamesWhatIsNotReadable()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        var tenantId = Guid.NewGuid();

        _factory.CloudHandler.Clear();
        _factory.CloudHandler.Responder = request =>
        {
            if (request.Method == "POST" && request.Uri == $"https://login.microsoftonline.com/{tenantId}/oauth2/v2.0/token")
                return Json(HttpStatusCode.OK, """{"token_type":"Bearer","expires_in":3599,"access_token":"graph-token"}""");
            if (request.Uri == "https://graph.microsoft.com/v1.0/organization")
                return Json(HttpStatusCode.OK, """{"value":[{"id":"11111111-1111-1111-1111-111111111111","verifiedDomains":[{"name":"contoso.test","isDefault":true},{"name":"contoso.example","isDefault":false}]}]}""");
            if (request.Uri == "https://graph.microsoft.com/v1.0/policies/identitySecurityDefaultsEnforcementPolicy")
                return Json(HttpStatusCode.OK, """{"id":"securityDefaults","isEnabled":false}""");
            if (request.Uri.StartsWith("https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails"))
                return Json(HttpStatusCode.OK, """{"value":[{"isMfaRegistered":true},{"isMfaRegistered":false},{"isMfaRegistered":true}]}""");
            if (request.Uri.StartsWith("https://graph.microsoft.com/v1.0/auditLogs/signIns"))
                return Json(HttpStatusCode.Forbidden, """{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges."}}""");
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        };

        using var created = await UserAsync(client, HttpMethod.Post, "/api/v1/cloud-connections", tenant.Token,
            new
            {
                provider = "Microsoft365",
                displayName = "Contoso",
                scope = tenantId.ToString(),
                secret = "client-id:client-secret",
                secretKind = "Client secret",
                enabled = true
            });
        Assert.Equal(HttpStatusCode.OK, created.StatusCode);
        var connectionId = (await created.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        using var checkedResponse = await UserAsync(client, HttpMethod.Post, $"/api/v1/cloud-connections/{connectionId}/check", tenant.Token);
        Assert.Equal(HttpStatusCode.OK, checkedResponse.StatusCode);
        var connection = await checkedResponse.Content.ReadFromJsonAsync<JsonElement>();
        var findings = connection.GetProperty("findings");
        Assert.Equal("Partial", connection.GetProperty("lastStatus").GetString()); // the audit log is not readable
        Assert.Equal("Pass", FindStatus(findings, "m365-verified-domains"));
        Assert.Equal("Fail", FindStatus(findings, "m365-security-defaults"));
        Assert.Equal("Fail", FindStatus(findings, "m365-mfa-registration"));
        Assert.Equal("Unknown", FindStatus(findings, "m365-audit-log"));

        // The token request carried the client credentials; every Graph call carried the token.
        var tokenRequest = Assert.Single(_factory.CloudHandler.Requests.Where(r => r.Method == "POST"));
        Assert.Contains("grant_type=client_credentials", tokenRequest.Body);
        Assert.Contains("client_id=client-id", tokenRequest.Body);
        Assert.Contains("client_secret=client-secret", tokenRequest.Body);
        Assert.Contains("scope=https%3A%2F%2Fgraph.microsoft.com%2F.default", tokenRequest.Body);
        Assert.All(_factory.CloudHandler.Requests.Where(r => r.Method == "GET"),
            request => Assert.Equal("Bearer graph-token", request.Headers["Authorization"]));
    }

    // ------------------------------- single sign-on -------------------------------

    [Fact]
    public async Task Sso_AuthorizationCodeWithPkce_LinksTheIdentity_AndValidatesTheIdToken()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        const string issuer = "https://idp.example.test/v2.0";
        const string redirectUri = "https://console.example.test/sso/callback";

        using var rsa = RSA.Create(2048);
        var securityKey = new RsaSecurityKey(rsa) { KeyId = "test-idp-key" };
        var jwks = JsonSerializer.Serialize(new { keys = new[] { JsonWebKeyConverter.ConvertFromRSASecurityKey(securityKey) } },
            new JsonSerializerOptions(JsonSerializerDefaults.Web));

        string? expectedNonce = null;
        string? expectedChallenge = null;
        var pkceVerified = false;
        string? tokenNonce = null;
        var tokenEmail = "alice@example.test";

        _factory.SsoHandler.Clear();
        _factory.SsoHandler.Responder = request =>
        {
            if (request.Uri == "https://idp.example.test/.well-known/openid-configuration")
                return Json(HttpStatusCode.OK, JsonSerializer.Serialize(new
                {
                    authorization_endpoint = "https://idp.example.test/authorize",
                    token_endpoint = "https://idp.example.test/token",
                    issuer,
                    jwks_uri = "https://idp.example.test/keys"
                }));
            if (request.Uri == "https://idp.example.test/keys")
                return Json(HttpStatusCode.OK, jwks);
            if (request.Uri == "https://idp.example.test/token")
            {
                var form = request.Body.Split('&').Select(pair => pair.Split('=', 2))
                    .ToDictionary(p => Uri.UnescapeDataString(p[0]), p => Uri.UnescapeDataString(p[1]));
                Assert.Equal("authorization_code", form["grant_type"]);
                Assert.Equal("becetti-test-client", form["client_id"]);
                Assert.Equal("test-client-secret", form["client_secret"]);
                Assert.Equal(redirectUri, form["redirect_uri"]);
                var challenge = Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(form["code_verifier"])))
                    .TrimEnd('=').Replace('+', '-').Replace('/', '_');
                pkceVerified = challenge == expectedChallenge;

                var descriptor = new SecurityTokenDescriptor
                {
                    Issuer = issuer,
                    Audience = "becetti-test-client",
                    IssuedAt = DateTime.UtcNow,
                    NotBefore = DateTime.UtcNow.AddMinutes(-1),
                    Expires = DateTime.UtcNow.AddMinutes(10),
                    Claims = new Dictionary<string, object>
                    {
                        ["nonce"] = tokenNonce ?? expectedNonce!,
                        ["oid"] = "00000000-0000-0000-0000-0000000000aa",
                        ["sub"] = "subject-1",
                        ["email"] = tokenEmail
                    },
                    SigningCredentials = new SigningCredentials(securityKey, SecurityAlgorithms.RsaSha256)
                };
                return Json(HttpStatusCode.OK, JsonSerializer.Serialize(new
                {
                    token_type = "Bearer",
                    expires_in = 3600,
                    id_token = new JwtSecurityTokenHandler().CreateEncodedJwt(descriptor)
                }));
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        };

        var status = await client.GetFromJsonAsync<JsonElement>($"/api/v1/auth/sso/status?organizationId={tenant.OrganizationId}");
        Assert.True(status.GetProperty("enabled").GetBoolean());
        Assert.False(status.GetProperty("required").GetBoolean());

        var start = await client.GetFromJsonAsync<JsonElement>(
            $"/api/v1/auth/sso/start?organizationId={tenant.OrganizationId}&redirectUri={Uri.EscapeDataString(redirectUri)}");
        var authorizeUrl = start.GetProperty("authorizeUrl").GetString()!;
        var state = start.GetProperty("state").GetString()!;
        Assert.StartsWith("https://idp.example.test/authorize?", authorizeUrl);
        var query = authorizeUrl[(authorizeUrl.IndexOf('?') + 1)..].Split('&')
            .Select(pair => pair.Split('=', 2))
            .ToDictionary(p => Uri.UnescapeDataString(p[0]), p => Uri.UnescapeDataString(p[1]));
        Assert.Equal("becetti-test-client", query["client_id"]);
        Assert.Equal("S256", query["code_challenge_method"]);
        Assert.Equal("openid profile email", query["scope"]);
        expectedNonce = query["nonce"];
        expectedChallenge = query["code_challenge"];

        // The first sign-in creates the account (auto-provisioning is on for this server).
        using var callback = await client.PostAsJsonAsync("/api/v1/auth/sso/callback", new { code = "auth-code-1", state });
        Assert.Equal(HttpStatusCode.OK, callback.StatusCode);
        Assert.True(pkceVerified);
        var tokens = await callback.Content.ReadFromJsonAsync<JsonElement>();
        var me = await ReadAsync(client, "/api/v1/auth/me", tokens.GetProperty("accessToken").GetString()!);
        Assert.Equal("alice@example.test", me.GetProperty("email").GetString());

        // The state is single use.
        using var replay = await client.PostAsJsonAsync("/api/v1/auth/sso/callback", new { code = "auth-code-1", state });
        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);

        // A token whose nonce is not the one from this sign-in request is refused.
        var second = await client.GetFromJsonAsync<JsonElement>(
            $"/api/v1/auth/sso/start?organizationId={tenant.OrganizationId}&redirectUri={Uri.EscapeDataString(redirectUri)}");
        tokenNonce = "not-the-nonce";
        using var wrongNonce = await client.PostAsJsonAsync("/api/v1/auth/sso/callback",
            new { code = "auth-code-2", state = second.GetProperty("state").GetString() });
        Assert.Equal(HttpStatusCode.Unauthorized, wrongNonce.StatusCode);

        // An e-mail domain outside the organization's allow-list cannot join.
        using var restricted = await UserAsync(client, HttpMethod.Put, $"/api/v1/organizations/{tenant.OrganizationId}/settings", tenant.Token,
            new { allowedEmailDomains = "example.test" });
        Assert.Equal(HttpStatusCode.OK, restricted.StatusCode);

        var third = await client.GetFromJsonAsync<JsonElement>(
            $"/api/v1/auth/sso/start?organizationId={tenant.OrganizationId}&redirectUri={Uri.EscapeDataString(redirectUri)}");
        expectedNonce = QueryValue(third.GetProperty("authorizeUrl").GetString()!, "nonce");
        tokenNonce = null;
        tokenEmail = "mallory@other.test";
        using var wrongDomain = await client.PostAsJsonAsync("/api/v1/auth/sso/callback",
            new { code = "auth-code-3", state = third.GetProperty("state").GetString() });
        Assert.Equal(HttpStatusCode.Forbidden, wrongDomain.StatusCode);

        Assert.True(SsoService.IsDomainAllowed("example.test, partner.test", "bob@Partner.Test"));
        Assert.False(SsoService.IsDomainAllowed("example.test", "bob@notexample.test"));
        Assert.True(SsoService.IsDomainAllowed(null, "anyone@anywhere.test"));
    }

    // ------------------------------- account security -------------------------------

    [Fact]
    public async Task Mfa_RecoveryCodes_Lockout_PasswordReset_AndEmailVerification()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        const string password = "correct-horse-123";

        var me = await ReadAsync(client, "/api/v1/auth/me", tenant.Token);
        Assert.False(me.GetProperty("mfaEnabled").GetBoolean());
        Assert.False(me.GetProperty("emailVerified").GetBoolean());

        // --- TOTP enrollment ---
        using var setup = await UserAsync(client, HttpMethod.Post, "/api/v1/auth/mfa/setup", tenant.Token);
        Assert.Equal(HttpStatusCode.OK, setup.StatusCode);
        var enrollment = await setup.Content.ReadFromJsonAsync<JsonElement>();
        var secret = enrollment.GetProperty("secret").GetString()!;
        var recoveryCodes = enrollment.GetProperty("recoveryCodes").EnumerateArray().Select(c => c.GetString()!).ToList();
        Assert.Equal(10, recoveryCodes.Count);
        Assert.StartsWith("otpauth://totp/", enrollment.GetProperty("otpAuthUri").GetString());

        using var wrong = await UserAsync(client, HttpMethod.Post, "/api/v1/auth/mfa/confirm", tenant.Token, new { code = "000000" });
        Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);

        using var confirmed = await UserAsync(client, HttpMethod.Post, "/api/v1/auth/mfa/confirm", tenant.Token,
            new { code = TotpService.CurrentCode(secret, DateTimeOffset.UtcNow) });
        Assert.Equal(HttpStatusCode.NoContent, confirmed.StatusCode);
        Assert.True((await ReadAsync(client, "/api/v1/auth/me", tenant.Token)).GetProperty("mfaEnabled").GetBoolean());

        // --- Sign-in now needs a second factor ---
        using var noCode = await client.PostAsJsonAsync("/api/v1/auth/login", new { email = tenant.Email, password });
        Assert.Equal(HttpStatusCode.Unauthorized, noCode.StatusCode);
        Assert.True((await noCode.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("mfaRequired").GetBoolean());

        using var badCode = await client.PostAsJsonAsync("/api/v1/auth/login",
            new { email = tenant.Email, password, mfaCode = "123456" });
        Assert.Equal(HttpStatusCode.Unauthorized, badCode.StatusCode);

        using var withCode = await client.PostAsJsonAsync("/api/v1/auth/login",
            new { email = tenant.Email, password, mfaCode = TotpService.CurrentCode(secret, DateTimeOffset.UtcNow) });
        Assert.Equal(HttpStatusCode.OK, withCode.StatusCode);

        // A recovery code works once.
        using var withRecovery = await client.PostAsJsonAsync("/api/v1/auth/login",
            new { email = tenant.Email, password, mfaCode = recoveryCodes[0] });
        Assert.Equal(HttpStatusCode.OK, withRecovery.StatusCode);
        using var reuse = await client.PostAsJsonAsync("/api/v1/auth/login",
            new { email = tenant.Email, password, mfaCode = recoveryCodes[0] });
        Assert.Equal(HttpStatusCode.Unauthorized, reuse.StatusCode);

        using var disabled = await UserAsync(client, HttpMethod.Post, "/api/v1/auth/mfa/disable", tenant.Token,
            new { code = TotpService.CurrentCode(secret, DateTimeOffset.UtcNow) });
        Assert.Equal(HttpStatusCode.NoContent, disabled.StatusCode);
        Assert.False((await ReadAsync(client, "/api/v1/auth/me", tenant.Token)).GetProperty("mfaEnabled").GetBoolean());

        // --- Lockout after repeated failures ---
        for (var attempt = 0; attempt < 5; attempt++)
        {
            using var failed = await client.PostAsJsonAsync("/api/v1/auth/login", new { email = tenant.Email, password = "wrong-password-1" });
            Assert.Equal(HttpStatusCode.Unauthorized, failed.StatusCode);
        }

        using var locked = await client.PostAsJsonAsync("/api/v1/auth/login", new { email = tenant.Email, password });
        Assert.Equal(HttpStatusCode.Unauthorized, locked.StatusCode);
        Assert.Contains("locked", (await locked.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());

        // --- E-mail verification ---
        _factory.Email.Clear();
        using var sent = await UserAsync(client, HttpMethod.Post, "/api/v1/auth/email/send", tenant.Token);
        Assert.Equal(HttpStatusCode.Accepted, sent.StatusCode);
        var verificationToken = TokenFromLink(_factory.Email.Sent.Single().Body, "verify-email");
        using var verified = await client.PostAsJsonAsync("/api/v1/auth/email/verify", new { token = verificationToken });
        Assert.Equal(HttpStatusCode.NoContent, verified.StatusCode);
        Assert.True((await ReadAsync(client, "/api/v1/auth/me", tenant.Token)).GetProperty("emailVerified").GetBoolean());
        using var verifyAgain = await client.PostAsJsonAsync("/api/v1/auth/email/verify", new { token = verificationToken });
        Assert.Equal(HttpStatusCode.BadRequest, verifyAgain.StatusCode);

        // --- Password reset ---
        using var signedIn = await client.PostAsJsonAsync("/api/v1/auth/login", new { email = tenant.Email, password });
        Assert.Equal(HttpStatusCode.Unauthorized, signedIn.StatusCode); // still locked

        // The lockout is cleared through the database so the reset itself can be tested.
        var (db, scope) = await OpenDatabaseAsync();
        using (scope)
        {
            var user = await db.Users.FirstAsync(u => u.Email == tenant.Email);
            user.LockoutEndUtc = null;
            user.FailedLoginAttempts = 0;
            await db.SaveChangesAsync();
        }

        using var session = await client.PostAsJsonAsync("/api/v1/auth/login", new { email = tenant.Email, password });
        Assert.Equal(HttpStatusCode.OK, session.StatusCode);
        var refreshToken = (await session.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("refreshToken").GetString()!;

        _factory.Email.Clear();
        using var forgot = await client.PostAsJsonAsync("/api/v1/auth/password/forgot", new { email = tenant.Email });
        Assert.Equal(HttpStatusCode.Accepted, forgot.StatusCode);
        var resetToken = TokenFromLink(_factory.Email.Sent.Single().Body, "reset-password");

        using var reset = await client.PostAsJsonAsync("/api/v1/auth/password/reset", new { token = resetToken, newPassword = "brand-new-pass-456" });
        Assert.Equal(HttpStatusCode.NoContent, reset.StatusCode);

        using var oldPassword = await client.PostAsJsonAsync("/api/v1/auth/login", new { email = tenant.Email, password });
        Assert.Equal(HttpStatusCode.Unauthorized, oldPassword.StatusCode);
        using var newPassword = await client.PostAsJsonAsync("/api/v1/auth/login", new { email = tenant.Email, password = "brand-new-pass-456" });
        Assert.Equal(HttpStatusCode.OK, newPassword.StatusCode);

        // The reset ended the sessions that existed before it.
        using var refreshed = await client.PostAsJsonAsync("/api/v1/auth/refresh", new { refreshToken });
        Assert.Equal(HttpStatusCode.Unauthorized, refreshed.StatusCode);

        // The reset link is single use.
        using var resetAgain = await client.PostAsJsonAsync("/api/v1/auth/password/reset", new { token = resetToken, newPassword = "another-pass-789" });
        Assert.Equal(HttpStatusCode.BadRequest, resetAgain.StatusCode);
    }

    private static string TokenFromLink(string body, string path)
    {
        var marker = "/" + path + "?token=";
        var start = body.IndexOf(marker, StringComparison.Ordinal) + marker.Length;
        var end = body.IndexOfAny(new[] { '\r', '\n', ' ' }, start);
        return body[start..(end < 0 ? body.Length : end)];
    }

    // ------------------------------- DLP policy -------------------------------

    [Fact]
    public async Task DlpPolicy_IsValidated_Stored_AndDeliveredToTheEndpoint()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        var (deviceToken, deviceRecordId) = await EnrollDeviceAsync(client, tenant, "WIN-DLP-001");

        using var unknownDetector = await UserAsync(client, HttpMethod.Post, "/api/v1/policies", tenant.Token, new
        {
            name = "Bad DLP",
            isDefault = false,
            settings = new { dlpClipboardInspection = true, dlpDetectors = new[] { "CreditCard", "Telepathy" } }
        });
        Assert.Equal(HttpStatusCode.BadRequest, unknownDetector.StatusCode);

        using var noDetector = await UserAsync(client, HttpMethod.Post, "/api/v1/policies", tenant.Token, new
        {
            name = "Empty DLP",
            isDefault = false,
            settings = new { dlpClipboardInspection = true, dlpDetectors = Array.Empty<string>() }
        });
        Assert.Equal(HttpStatusCode.BadRequest, noDetector.StatusCode);

        using var created = await UserAsync(client, HttpMethod.Post, "/api/v1/policies", tenant.Token, new
        {
            name = "Clipboard DLP",
            isDefault = true,
            settings = new
            {
                realTimeYaraGuard = true,
                dlpClipboardInspection = true,
                dlpClipboardAction = "Block",
                dlpDetectors = new[] { "CreditCard", "Iban", "Secret" },
                dlpNoticeText = "Payment data must not be copied.",
                dlpExceptionProcesses = new[] { "keepass.exe" }
            }
        });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);

        // The endpoint receives the DLP settings in its policy.
        using var policy = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/policy", deviceToken);
        Assert.Equal(HttpStatusCode.OK, policy.StatusCode);
        var settings = (await policy.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("settings");
        Assert.True(settings.GetProperty("dlpClipboardInspection").GetBoolean());
        Assert.Equal("Block", settings.GetProperty("dlpClipboardAction").GetString());
        Assert.Equal(new[] { "CreditCard", "Iban", "Secret" }, settings.GetProperty("dlpDetectors").EnumerateArray().Select(d => d.GetString()));
        Assert.Equal("Payment data must not be copied.", settings.GetProperty("dlpNoticeText").GetString());
        Assert.Equal(new[] { "keepass.exe" }, settings.GetProperty("dlpExceptionProcesses").EnumerateArray().Select(p => p.GetString()));
        Assert.True(settings.GetProperty("realTimeYaraGuard").GetBoolean());

        // The endpoint reports what the policy made it do - without the clipboard content.
        using var telemetry = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/telemetry", deviceToken, new
        {
            events = new[]
            {
                new
                {
                    eventType = "dlp.clipboard",
                    severity = "High",
                    title = "Sensitive data copied to the clipboard",
                    detail = "detectors=CreditCard; process=chrome.exe; action=Block; characters=19",
                    occurredAt = DateTimeOffset.UtcNow
                }
            }
        });
        Assert.Equal(HttpStatusCode.OK, telemetry.StatusCode);

        var timeline = await ReadAsync(client, "/api/v1/telemetry", tenant.Token);
        Assert.Equal(1, timeline.GetArrayLength());
        Assert.Equal("dlp.clipboard", timeline[0].GetProperty("eventType").GetString());
        Assert.DoesNotContain("4111", timeline[0].GetProperty("detail").GetString());
        Assert.Equal(deviceRecordId, timeline[0].GetProperty("deviceRecordId").GetGuid());
    }

    // ------------------------------- signed plugin catalog -------------------------------

    [Fact]
    public async Task Plugin_IsSignedWhenPublished_PinnedForTheEndpoint_AndStoppedInAnEmergency()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        var (deviceToken, _) = await EnrollDeviceAsync(client, tenant, "WIN-PLUGIN-001");
        var publicKey = (await client.GetFromJsonAsync<JsonElement>("/api/v1/agent/keys")).GetProperty("publicKey").GetString()!;
        const string rules = "rule becetti_test_marker {\n    strings:\n        $a = \"BECETTI-PLUGIN-TEST\"\n    condition:\n        $a\n}\n";

        using var created = await UserAsync(client, HttpMethod.Post, "/api/v1/plugins", tenant.Token,
            new { name = "Test pack", description = "Test rules." });
        Assert.Equal(HttpStatusCode.OK, created.StatusCode);
        var pluginId = (await created.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        // Content that is not a self-contained rule set is refused.
        foreach (var content in new[]
                 {
                     "include \"other.yar\"\nrule x { condition: true }",
                     "hello world",
                     "import \"ctypes\"\nrule x { condition: true }"
                 })
        {
            using var refused = await UserAsync(client, HttpMethod.Post, $"/api/v1/plugins/{pluginId}/versions", tenant.Token, new { content });
            Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        }

        // An API key can read the catalog but can never publish or enable.
        using var keyResponse = await UserAsync(client, HttpMethod.Post, "/api/v1/api-keys", tenant.Token, new { name = "automation", scopes = "admin" });
        var apiKey = (await keyResponse.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("key").GetString()!;
        using var keyPublish = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/plugins/{pluginId}/versions")
        {
            Content = JsonContent.Create(new { content = rules })
        };
        keyPublish.Headers.Add("X-Api-Key", apiKey);
        using var keyPublishResponse = await client.SendAsync(keyPublish);
        Assert.Equal(HttpStatusCode.Forbidden, keyPublishResponse.StatusCode);

        using var published = await UserAsync(client, HttpMethod.Post, $"/api/v1/plugins/{pluginId}/versions", tenant.Token,
            new { content = rules, notes = "first" });
        Assert.Equal(HttpStatusCode.OK, published.StatusCode);
        var plugin = await published.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, plugin.GetProperty("versions").GetArrayLength());
        Assert.Equal(PluginCatalogService.Hash(rules), plugin.GetProperty("versions")[0].GetProperty("sha256").GetString());
        Assert.Equal(16, plugin.GetProperty("versions")[0].GetProperty("keyId").GetString()!.Length);
        Assert.Equal(JsonValueKind.Null, plugin.GetProperty("enabledVersion").ValueKind);

        // Nothing reaches the endpoint until a version is enabled.
        using var before = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/plugins", deviceToken);
        Assert.Equal(0, (await before.Content.ReadFromJsonAsync<JsonElement>()).GetArrayLength());

        using var enabled = await UserAsync(client, HttpMethod.Post, $"/api/v1/plugins/{pluginId}/enable", tenant.Token, new { version = 1 });
        Assert.Equal(HttpStatusCode.OK, enabled.StatusCode);
        Assert.Equal(1, (await enabled.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("enabledVersion").GetInt32());

        // The endpoint receives the content with a signature it can verify with its enrolled key.
        using var delivered = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/plugins", deviceToken);
        var deliveredPlugin = Assert.Single((await delivered.Content.ReadFromJsonAsync<JsonElement>()).EnumerateArray().ToList());
        Assert.Equal(rules, deliveredPlugin.GetProperty("content").GetString());
        Assert.Equal(PluginCatalogService.Hash(rules), deliveredPlugin.GetProperty("sha256").GetString());
        var payload = PluginCatalogService.CanonicalPayload(
            deliveredPlugin.GetProperty("pluginId").GetGuid(),
            deliveredPlugin.GetProperty("version").GetInt32(),
            deliveredPlugin.GetProperty("sha256").GetString()!,
            deliveredPlugin.GetProperty("sizeBytes").GetInt32());
        var signature = deliveredPlugin.GetProperty("signature").GetString()!;
        Assert.True(CommandSigner.Verify(payload, signature, publicKey));
        Assert.False(CommandSigner.Verify(payload.Replace("BECETTI-PLUGIN-V1", "BECETTI-PLUGIN-V2"), signature, publicKey));
        var tampered = signature[0] == 'A' ? 'B' + signature[1..] : 'A' + signature[1..];
        Assert.False(CommandSigner.Verify(payload, tampered, publicKey));

        // A newer version is not delivered until it is the one that is enabled.
        using var second = await UserAsync(client, HttpMethod.Post, $"/api/v1/plugins/{pluginId}/versions", tenant.Token,
            new { content = rules + "rule becetti_second { condition: true }\n" });
        Assert.Equal(2, (await second.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("versions").GetArrayLength());
        using var stillV1 = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/plugins", deviceToken);
        Assert.Equal(1, (await stillV1.Content.ReadFromJsonAsync<JsonElement>())[0].GetProperty("version").GetInt32());

        using var enableV2 = await UserAsync(client, HttpMethod.Post, $"/api/v1/plugins/{pluginId}/enable", tenant.Token, new { version = 2 });
        Assert.Equal(2, (await enableV2.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("enabledVersion").GetInt32());
        using var nowV2 = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/plugins", deviceToken);
        Assert.Equal(2, (await nowV2.Content.ReadFromJsonAsync<JsonElement>())[0].GetProperty("version").GetInt32());

        // Another tenant can neither see nor enable this plugin.
        var other = await RegisterAsync(client, "Other tenant");
        Assert.Equal(0, (await ReadAsync(client, "/api/v1/plugins", other.Token)).GetArrayLength());
        using var crossTenant = await UserAsync(client, HttpMethod.Post, $"/api/v1/plugins/{pluginId}/enable", other.Token, new { version = 1 });
        Assert.Equal(HttpStatusCode.NotFound, crossTenant.StatusCode);

        // The emergency switch stops delivery for the whole tenant.
        using var emergency = await UserAsync(client, HttpMethod.Post, "/api/v1/plugins/emergency-disable", tenant.Token);
        Assert.Equal(1, (await emergency.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("pluginsDisabled").GetInt32());
        using var afterEmergency = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/plugins", deviceToken);
        Assert.Equal(0, (await afterEmergency.Content.ReadFromJsonAsync<JsonElement>()).GetArrayLength());
    }

    // ------------------------------- branding -------------------------------

    [Fact]
    public async Task Branding_StoresAValidatedLogo_RefusesExternalUrls_AndIsolatesTenants()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);

        // An external logo URL is refused: a tenant must not make the console or an endpoint load a third party.
        using var external = await UserAsync(client, HttpMethod.Put, $"/api/v1/organizations/{tenant.OrganizationId}/branding", tenant.Token,
            new { brandName = "Acme", logoUrl = "https://cdn.example.com/logo.png", primaryColor = "#0A84FF" });
        Assert.Equal(HttpStatusCode.BadRequest, external.StatusCode);

        using var named = await UserAsync(client, HttpMethod.Put, $"/api/v1/organizations/{tenant.OrganizationId}/branding", tenant.Token,
            new { brandName = "Acme Managed Security", primaryColor = "#0a84ff" });
        Assert.Equal(HttpStatusCode.NoContent, named.StatusCode);

        var branding = await ReadAsync(client, "/api/v1/branding", tenant.Token);
        Assert.Equal("Acme Managed Security", branding.GetProperty("brandName").GetString());
        Assert.Equal("#0A84FF", branding.GetProperty("primaryColor").GetString());
        Assert.False(branding.GetProperty("hasLogo").GetBoolean());
        Assert.Equal(JsonValueKind.Null, branding.GetProperty("logoUrl").ValueKind);

        async Task<HttpResponseMessage> UploadAsync(byte[] bytes, string contentType)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/branding/logo");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tenant.Token);
            request.Content = new ByteArrayContent(bytes);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue(contentType);
            return await client.SendAsync(request);
        }

        using var wrongType = await UploadAsync(new byte[] { 1, 2, 3 }, "application/pdf");
        Assert.Equal(HttpStatusCode.BadRequest, wrongType.StatusCode);
        using var fakeImage = await UploadAsync(Encoding.UTF8.GetBytes("this is not a PNG"), "image/png");
        Assert.Equal(HttpStatusCode.BadRequest, fakeImage.StatusCode);

        var png = Convert.FromBase64String(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==");
        using var uploaded = await UploadAsync(png, "image/png");
        Assert.Equal(HttpStatusCode.NoContent, uploaded.StatusCode);

        branding = await ReadAsync(client, "/api/v1/branding", tenant.Token);
        Assert.True(branding.GetProperty("hasLogo").GetBoolean());
        Assert.Equal("/api/v1/branding/logo", branding.GetProperty("logoUrl").GetString());

        using var logo = await UserAsync(client, HttpMethod.Get, "/api/v1/branding/logo", tenant.Token);
        Assert.Equal(HttpStatusCode.OK, logo.StatusCode);
        Assert.Equal("image/png", logo.Content.Headers.ContentType?.MediaType);
        Assert.Equal("nosniff", logo.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal(png, await logo.Content.ReadAsByteArrayAsync());

        // The endpoint receives its own organization's branding.
        var (deviceToken, _) = await EnrollDeviceAsync(client, tenant, "WIN-BRAND-001");
        using var agentBranding = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/branding", deviceToken);
        Assert.Equal(HttpStatusCode.OK, agentBranding.StatusCode);
        var agentBrandingBody = await agentBranding.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("Acme Managed Security", agentBrandingBody.GetProperty("brandName").GetString());
        Assert.Equal("#0A84FF", agentBrandingBody.GetProperty("primaryColor").GetString());
        Assert.Equal("/api/v1/agent/branding/logo", agentBrandingBody.GetProperty("logoUrl").GetString());
        using var agentLogo = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/branding/logo", deviceToken);
        Assert.Equal(png, await agentLogo.Content.ReadAsByteArrayAsync());

        // Another tenant sees none of it.
        var other = await RegisterAsync(client, "Other tenant");
        var otherBranding = await ReadAsync(client, "/api/v1/branding", other.Token);
        Assert.Equal(JsonValueKind.Null, otherBranding.GetProperty("brandName").ValueKind);
        Assert.False(otherBranding.GetProperty("hasLogo").GetBoolean());
        using var otherLogo = await UserAsync(client, HttpMethod.Get, "/api/v1/branding/logo", other.Token);
        Assert.Equal(HttpStatusCode.NotFound, otherLogo.StatusCode);

        var (otherDeviceToken, _) = await EnrollDeviceAsync(client, other, "WIN-BRAND-002");
        using var otherAgentBranding = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/branding", otherDeviceToken);
        Assert.Equal(JsonValueKind.Null, (await otherAgentBranding.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("brandName").ValueKind);
        using var otherAgentLogo = await DeviceAsync(client, HttpMethod.Get, "/api/v1/agent/branding/logo", otherDeviceToken);
        Assert.Equal(HttpStatusCode.NotFound, otherAgentLogo.StatusCode);

        using var deleted = await UserAsync(client, HttpMethod.Delete, "/api/v1/branding/logo", tenant.Token);
        Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
        using var gone = await UserAsync(client, HttpMethod.Get, "/api/v1/branding/logo", tenant.Token);
        Assert.Equal(HttpStatusCode.NotFound, gone.StatusCode);
    }
}

/// <summary>What the API answers when the server has no identity provider configured.</summary>
public sealed class SsoUnconfiguredTests
{
    [Fact]
    public async Task RequiringSingleSignOn_IsRefused_WhenTheServerHasNoIdentityProvider()
    {
        using var factory = new BecettiApiFactoryWithoutSso();
        using var client = factory.CreateClient();

        using var register = await client.PostAsJsonAsync("/api/v1/auth/register", new
        {
            email = $"owner-{Guid.NewGuid():N}@example.test",
            password = "correct-horse-123",
            organizationName = "No identity provider"
        });
        Assert.Equal(HttpStatusCode.OK, register.StatusCode);
        var token = (await register.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("accessToken").GetString()!;

        using var organizations = new HttpRequestMessage(HttpMethod.Get, "/api/v1/organizations");
        organizations.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var organizationsResponse = await client.SendAsync(organizations);
        Assert.Equal(HttpStatusCode.OK, organizationsResponse.StatusCode);
        var organizationId = (await organizationsResponse.Content.ReadFromJsonAsync<JsonElement>())[0].GetProperty("id").GetGuid();

        using var refused = new HttpRequestMessage(HttpMethod.Put, $"/api/v1/organizations/{organizationId}/settings")
        {
            Content = JsonContent.Create(new { ssoRequired = true })
        };
        refused.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var refusedResponse = await client.SendAsync(refused);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, refusedResponse.StatusCode);

        // Turning the requirement off never needs a provider.
        using var allowed = new HttpRequestMessage(HttpMethod.Put, $"/api/v1/organizations/{organizationId}/settings")
        {
            Content = JsonContent.Create(new { ssoRequired = false })
        };
        allowed.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var allowedResponse = await client.SendAsync(allowed);
        Assert.Equal(HttpStatusCode.OK, allowedResponse.StatusCode);
    }
}
