using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Becetti.Security.Api.Tests;

/// <summary>
/// Policy documents (JSON/YAML), the audit trail and its exports, Prometheus metrics and seat
/// billing, exercised through the real API pipeline. Outbound calls to Stripe are answered by a
/// recording handler and webhook signatures are computed here with the test webhook secret, so
/// nothing in this file reaches the network.
/// </summary>
public sealed class EnterpriseOpsTests : IClassFixture<BecettiApiFactoryWithBilling>
{
    private const string Sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    private readonly BecettiApiFactoryWithBilling _factory;

    public EnterpriseOpsTests(BecettiApiFactoryWithBilling factory)
    {
        _factory = factory;
    }

    private sealed record Tenant(string Token, Guid OrganizationId, string Email);

    // ------------------------------- helpers -------------------------------

    private static async Task<Tenant> RegisterAsync(HttpClient client, string organizationName = "Enterprise Ops Test")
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

    private static async Task<HttpResponseMessage> DeviceAsync(
        HttpClient client, HttpMethod method, string url, string deviceToken, object? body = null)
    {
        using var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Device", deviceToken);
        if (body is not null)
            request.Content = JsonContent.Create(body);
        return await client.SendAsync(request);
    }

    private static async Task<string> CreateEnrollmentTokenAsync(HttpClient client, Tenant tenant)
    {
        using var response = await UserAsync(client, HttpMethod.Post, "/api/v1/enrollment-tokens", tenant.Token,
            new { label = "deployment", maxUses = 10, expiresInHours = 24 });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString()!;
    }

    private static async Task<HttpResponseMessage> EnrollResponseAsync(HttpClient client, string enrollmentToken, string deviceId, string? deviceName = null)
    {
        return await client.PostAsJsonAsync("/api/v1/agent/enroll", new
        {
            enrollmentToken,
            deviceId,
            deviceName = deviceName ?? deviceId,
            platform = "Windows 11",
            appVersion = "1.3.0.0"
        });
    }

    private static async Task<string> EnrollDeviceAsync(HttpClient client, Tenant tenant, string deviceId, string? deviceName = null)
    {
        using var response = await EnrollResponseAsync(client, await CreateEnrollmentTokenAsync(client, tenant), deviceId, deviceName);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("deviceToken").GetString()!;
    }

    /// <summary>Registers an account and adds it to the tenant with the given role.</summary>
    private static async Task<string> AddMemberAsync(HttpClient client, Tenant tenant, string role)
    {
        var email = $"member-{Guid.NewGuid():N}@example.test";
        var register = await client.PostAsJsonAsync("/api/v1/auth/register", new
        {
            email,
            password = "correct-horse-123",
            organizationName = "Member Home"
        });
        Assert.Equal(HttpStatusCode.OK, register.StatusCode);
        var token = (await register.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("accessToken").GetString()!;

        using var add = await UserAsync(client, HttpMethod.Post, $"/api/v1/organizations/{tenant.OrganizationId}/members",
            tenant.Token, new { email, role }, tenant.OrganizationId);
        Assert.Equal(HttpStatusCode.NoContent, add.StatusCode);
        return token;
    }

    private static object CriticalEvent(string dedupeKey) => new
    {
        eventType = "malware.detected",
        severity = "Critical",
        title = "Trojan.Win32.Example",
        detail = @"C:\Temp\evil.exe",
        mitreTechnique = "T1059.001",
        sha256 = Sha,
        dedupeKey,
        occurredAt = DateTimeOffset.UtcNow
    };

    private async Task<(AppDbContext Db, IServiceScope Scope)> OpenDatabaseAsync()
    {
        var scope = _factory.Services.CreateScope();
        await Task.CompletedTask;
        return (scope.ServiceProvider.GetRequiredService<AppDbContext>(), scope);
    }

    private static async Task<HttpResponseMessage> SendEventAsync(HttpClient client, string eventId, string type, object data, string? secret = null)
    {
        var payload = JsonSerializer.Serialize(new { id = eventId, type, data = new { @object = data } });
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret ?? BecettiApiFactoryWithBilling.WebhookSecret));
        var signature = Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes($"{timestamp}.{payload}"))).ToLowerInvariant();

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/billing/webhook")
        {
            Content = new StringContent(payload, Encoding.UTF8, "application/json")
        };
        request.Headers.Add("Stripe-Signature", $"t={timestamp},v1={signature}");
        return await client.SendAsync(request);
    }

    // ------------------------------- web console -------------------------------

    [Fact]
    public async Task Console_IsServedAsStaticFiles_WithoutAuthentication()
    {
        using var client = _factory.CreateClient();

        using var page = await client.GetAsync("/");
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Equal("text/html", page.Content.Headers.ContentType!.MediaType);
        var html = await page.Content.ReadAsStringAsync();
        Assert.Contains("BECETTI SECURITY console", html);
        Assert.Contains("app.js", html);

        using var script = await client.GetAsync("/app.js");
        Assert.Equal(HttpStatusCode.OK, script.StatusCode);
        Assert.Contains("javascript", script.Content.Headers.ContentType!.MediaType);

        using var styles = await client.GetAsync("/styles.css");
        Assert.Equal(HttpStatusCode.OK, styles.StatusCode);
        Assert.Equal("text/css", styles.Content.Headers.ContentType!.MediaType);
    }

    // ------------------------------- policy documents -------------------------------

    private const string PolicyYaml = """
        apiVersion: becetti.security/v1
        kind: EndpointPolicy
        metadata:
          name: Workstations
          default: true
        spec:
          realTimeYaraGuard: true
          autoQuarantine: true
          scheduledScan: true
          scheduledScanIntervalHours: 24
          heartbeatSeconds: 300
          dlpClipboardInspection: true
          dlpClipboardAction: Block
          dlpDetectors:
            - CreditCard
            - Iban
          dlpNoticeText: "Protected by BECETTI"
          dlpExceptionProcesses: [keepass.exe]
        """;

    [Fact]
    public async Task PolicyDocument_ImportsYamlAndJson_AndRefusesWhatItCannotHonour()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);

        // --- A dry run validates and shows the result without storing anything. ---
        using (var dryRun = await UserAsync(client, HttpMethod.Post, "/api/v1/policies/import", tenant.Token,
                   new { document = PolicyYaml, dryRun = true }))
        {
            Assert.Equal(HttpStatusCode.OK, dryRun.StatusCode);
            var result = await dryRun.Content.ReadFromJsonAsync<JsonElement>();
            Assert.False(result.GetProperty("applied").GetBoolean());
            Assert.Equal("yaml", result.GetProperty("format").GetString());
            var policy = result.GetProperty("policy");
            Assert.Equal("Workstations", policy.GetProperty("name").GetString());
            Assert.Equal(1, policy.GetProperty("version").GetInt32());
            var settings = policy.GetProperty("settings");
            Assert.True(settings.GetProperty("realTimeYaraGuard").GetBoolean());
            Assert.Equal(24, settings.GetProperty("scheduledScanIntervalHours").GetInt32());
            Assert.Equal("Block", settings.GetProperty("dlpClipboardAction").GetString());
            Assert.Equal(new[] { "CreditCard", "Iban" }, settings.GetProperty("dlpDetectors").EnumerateArray().Select(d => d.GetString()!).ToArray());
            Assert.Equal(new[] { "keepass.exe" }, settings.GetProperty("dlpExceptionProcesses").EnumerateArray().Select(d => d.GetString()!).ToArray());
        }
        Assert.Empty((await ReadAsync(client, "/api/v1/policies", tenant.Token)).EnumerateArray());

        // --- Applying it creates the policy as the tenant default. ---
        using var applied = await UserAsync(client, HttpMethod.Post, "/api/v1/policies/import", tenant.Token, new { document = PolicyYaml });
        Assert.Equal(HttpStatusCode.OK, applied.StatusCode);
        var stored = await applied.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(stored.GetProperty("applied").GetBoolean());
        var policyId = stored.GetProperty("policy").GetProperty("id").GetGuid();
        Assert.True(stored.GetProperty("policy").GetProperty("isDefault").GetBoolean());
        Assert.Single((await ReadAsync(client, "/api/v1/policies", tenant.Token)).EnumerateArray());

        // --- The export is a document that imports again unchanged. ---
        using var exported = await UserAsync(client, HttpMethod.Get, $"/api/v1/policies/{policyId}/export", tenant.Token);
        Assert.Equal(HttpStatusCode.OK, exported.StatusCode);
        Assert.Equal("application/yaml", exported.Content.Headers.ContentType!.MediaType);
        var yaml = await exported.Content.ReadAsStringAsync();
        Assert.Contains("apiVersion: becetti.security/v1", yaml);
        Assert.Contains("kind: EndpointPolicy", yaml);
        Assert.Contains("realTimeYaraGuard: true", yaml);
        Assert.Contains("dlpClipboardAction: Block", yaml);

        using var roundTrip = await UserAsync(client, HttpMethod.Post, "/api/v1/policies/import", tenant.Token,
            new { document = yaml, dryRun = true });
        Assert.Equal(HttpStatusCode.OK, roundTrip.StatusCode);
        var roundTripped = (await roundTrip.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("policy").GetProperty("settings");
        Assert.Equal("Protected by BECETTI", roundTripped.GetProperty("dlpNoticeText").GetString());
        Assert.Equal(new[] { "CreditCard", "Iban" }, roundTripped.GetProperty("dlpDetectors").EnumerateArray().Select(d => d.GetString()!).ToArray());

        // --- JSON is the same document; importing it again bumps the version in place. ---
        var json = JsonSerializer.Serialize(new
        {
            apiVersion = "becetti.security/v1",
            kind = "EndpointPolicy",
            metadata = new { name = "Workstations", @default = false },
            spec = new { appLock = true, heartbeatSeconds = 600, dlpClipboardInspection = false }
        });
        using var importedJson = await UserAsync(client, HttpMethod.Post, "/api/v1/policies/import", tenant.Token,
            new { document = json, format = "json" });
        Assert.Equal(HttpStatusCode.OK, importedJson.StatusCode);
        var updated = await importedJson.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("json", updated.GetProperty("format").GetString());
        Assert.Equal(policyId, updated.GetProperty("policy").GetProperty("id").GetGuid());
        Assert.Equal(2, updated.GetProperty("policy").GetProperty("version").GetInt32());
        Assert.False(updated.GetProperty("policy").GetProperty("isDefault").GetBoolean());
        Assert.True(updated.GetProperty("policy").GetProperty("settings").GetProperty("appLock").GetBoolean());
        Assert.Equal(1, (await ReadAsync(client, "/api/v1/policies", tenant.Token)).GetArrayLength());

        using var exportedJson = await UserAsync(client, HttpMethod.Get, $"/api/v1/policies/{policyId}/export?format=json", tenant.Token);
        Assert.Equal(HttpStatusCode.OK, exportedJson.StatusCode);
        Assert.Equal("application/json", exportedJson.Content.Headers.ContentType!.MediaType);
        Assert.Contains("\"apiVersion\": \"becetti.security/v1\"", await exportedJson.Content.ReadAsStringAsync());

        // --- What the engine cannot honour is refused, with the reason. ---
        async Task<string[]> RejectAsync(object body)
        {
            using var response = await UserAsync(client, HttpMethod.Post, "/api/v1/policies/import", tenant.Token, body);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            var problem = await response.Content.ReadFromJsonAsync<JsonElement>();
            var error = problem.TryGetProperty("error", out var errorElement)
                ? errorElement.GetString()
                : problem.TryGetProperty("title", out var title) ? title.GetString() : null;
            Assert.False(string.IsNullOrWhiteSpace(error));

            // A document that was read but is not acceptable answers with a list of reasons; a
            // request that fails model validation answers with the standard validation problem.
            var errors = problem.TryGetProperty("errors", out var errorsElement) ? errorsElement : default;
            var messages = errors.ValueKind == JsonValueKind.Array
                ? errors.EnumerateArray().Select(e => e.GetString() ?? string.Empty).ToArray()
                : new[] { errors.ToString() };
            Assert.NotEmpty(messages);
            return messages;
        }

        Assert.Contains("realTimeYaraGaurd", string.Join(" ", await RejectAsync(new
        {
            document = "apiVersion: becetti.security/v1\nkind: EndpointPolicy\nmetadata:\n  name: Typo\nspec:\n  realTimeYaraGaurd: true\n"
        })));
        Assert.Contains("Duplicate key", string.Join(" ", await RejectAsync(new
        {
            document = "apiVersion: becetti.security/v1\nkind: EndpointPolicy\nmetadata:\n  name: Twice\nspec:\n  appLock: true\n  appLock: false\n"
        })));
        Assert.Contains("scheduledScanIntervalHours", string.Join(" ", await RejectAsync(new
        {
            document = "apiVersion: becetti.security/v1\nkind: EndpointPolicy\nmetadata:\n  name: Range\nspec:\n  scheduledScanIntervalHours: 999\n"
        })));
        Assert.Contains("anchors", string.Join(" ", await RejectAsync(new
        {
            document = "apiVersion: becetti.security/v1\nkind: EndpointPolicy\nmetadata:\n  name: Anchors\nspec:\n  appLock: &a true\n  selfHeal: *a\n"
        })));
        Assert.Contains("kind", string.Join(" ", await RejectAsync(new
        {
            document = "apiVersion: becetti.security/v1\nkind: FirewallRule\nmetadata:\n  name: Wrong kind\nspec: {}\n"
        })));
        Assert.NotEmpty(await RejectAsync(new { document = "apiVersion: becetti.security/v1\nkind: EndpointPolicy\nmetadata:\n  name: Broken\nspec: [unclosed\n" }));
        Assert.NotEmpty(await RejectAsync(new { document = "{\"apiVersion\": \"becetti.security/v1\",", format = "json" }));
        Assert.NotEmpty(await RejectAsync(new { document = PolicyYaml, format = "xml" }));
        Assert.NotEmpty(await RejectAsync(new { document = "just a string" }));

        // Nothing above was stored.
        Assert.Equal(1, (await ReadAsync(client, "/api/v1/policies", tenant.Token)).GetArrayLength());

        // --- Roles and tenants. ---
        var viewer = await AddMemberAsync(client, tenant, "Viewer");
        using var viewerImport = await UserAsync(client, HttpMethod.Post, "/api/v1/policies/import", viewer,
            new { document = PolicyYaml }, tenant.OrganizationId);
        Assert.Equal(HttpStatusCode.Forbidden, viewerImport.StatusCode);

        var other = await RegisterAsync(client);
        using var crossTenant = await UserAsync(client, HttpMethod.Get, $"/api/v1/policies/{policyId}/export", other.Token);
        Assert.Equal(HttpStatusCode.NotFound, crossTenant.StatusCode);
    }

    // ------------------------------- audit trail -------------------------------

    [Fact]
    public async Task AuditLog_IsTenantScoped_Filterable_AndExportsCsvAndPdf()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);

        using (var policy = await UserAsync(client, HttpMethod.Post, "/api/v1/policies", tenant.Token, new
               {
                   name = "Audited policy",
                   isDefault = false,
                   settings = new { appLock = true }
               }))
        {
            Assert.Equal(HttpStatusCode.Created, policy.StatusCode);
        }

        // A device name that a spreadsheet would evaluate as a formula.
        await EnrollDeviceAsync(client, tenant, "AUDIT-001", "=cmd|' /C calc'!A0");

        // --- Newest first, with an opaque cursor that does not repeat or skip rows. ---
        var firstPage = await ReadAsync(client, "/api/v1/audit?limit=1", tenant.Token);
        Assert.Equal(1, firstPage.GetProperty("count").GetInt32());
        var cursor = firstPage.GetProperty("nextCursor").GetString();
        Assert.False(string.IsNullOrWhiteSpace(cursor));
        var firstIds = firstPage.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("id").GetGuid()).ToHashSet();
        Assert.Single(firstIds);
        foreach (var item in firstPage.GetProperty("items").EnumerateArray())
        {
            Assert.False(string.IsNullOrWhiteSpace(item.GetProperty("action").GetString()));
            Assert.NotEqual(JsonValueKind.Undefined, item.GetProperty("timestamp").ValueKind);
        }

        var secondPage = await ReadAsync(client, $"/api/v1/audit?limit=2&cursor={Uri.EscapeDataString(cursor!)}", tenant.Token);
        var secondIds = secondPage.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("id").GetGuid()).ToHashSet();
        Assert.NotEmpty(secondIds);
        Assert.Empty(firstIds.Intersect(secondIds));

        // --- Filters. ---
        var policyEvents = await ReadAsync(client, "/api/v1/audit?action=policy.create", tenant.Token);
        Assert.Equal(1, policyEvents.GetProperty("count").GetInt32());
        Assert.Equal(tenant.Email, policyEvents.GetProperty("items")[0].GetProperty("userEmail").GetString());

        var enrollEvents = await ReadAsync(client, "/api/v1/audit?action=agent.enroll", tenant.Token);
        Assert.Equal(1, enrollEvents.GetProperty("count").GetInt32());
        Assert.Equal(JsonValueKind.Null, enrollEvents.GetProperty("items")[0].GetProperty("userEmail").ValueKind);

        var future = await ReadAsync(client, $"/api/v1/audit?from={Uri.EscapeDataString(DateTimeOffset.UtcNow.AddMinutes(5).ToString("O"))}", tenant.Token);
        Assert.Equal(0, future.GetProperty("count").GetInt32());
        Assert.Equal(JsonValueKind.Null, future.GetProperty("nextCursor").ValueKind);

        using (var invalidRange = await UserAsync(client, HttpMethod.Get,
                   $"/api/v1/audit?from=2026-12-10T00:00:00Z&to=2026-12-09T00:00:00Z", tenant.Token))
        {
            Assert.Equal(HttpStatusCode.BadRequest, invalidRange.StatusCode);
        }
        using (var invalidCursor = await UserAsync(client, HttpMethod.Get, "/api/v1/audit?cursor=not-a-cursor", tenant.Token))
        {
            Assert.Equal(HttpStatusCode.BadRequest, invalidCursor.StatusCode);
        }

        // --- CSV: one record per line, every field quoted, formulas neutralised. ---
        using var csvResponse = await UserAsync(client, HttpMethod.Get, "/api/v1/audit/export?format=csv", tenant.Token);
        Assert.Equal(HttpStatusCode.OK, csvResponse.StatusCode);
        Assert.Equal("text/csv", csvResponse.Content.Headers.ContentType!.MediaType);
        var csv = await csvResponse.Content.ReadAsStringAsync();
        Assert.StartsWith("timestamp,action,user,ip_address,detail\r\n", csv.TrimStart('\uFEFF'));
        Assert.Contains("\"policy.create\"", csv);
        Assert.Contains("\"'=cmd|' /C calc'!A0 (Windows 11) enrolled with token", csv);

        // One record per line: line breaks inside a value are replaced, never embedded.
        var lines = csv.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.True(lines.Length >= 4);
        Assert.DoesNotContain("\n", csv.Replace("\r\n", string.Empty));
        Assert.DoesNotContain("\r", csv.Replace("\r\n", string.Empty));

        // --- PDF. ---
        using var pdfResponse = await UserAsync(client, HttpMethod.Get, "/api/v1/audit/export?format=pdf", tenant.Token);
        Assert.Equal(HttpStatusCode.OK, pdfResponse.StatusCode);
        Assert.Equal("application/pdf", pdfResponse.Content.Headers.ContentType!.MediaType);
        var pdf = await pdfResponse.Content.ReadAsByteArrayAsync();
        Assert.Equal("%PDF", Encoding.ASCII.GetString(pdf, 0, 4));

        using (var badFormat = await UserAsync(client, HttpMethod.Get, "/api/v1/audit/export?format=xml", tenant.Token))
        {
            Assert.Equal(HttpStatusCode.BadRequest, badFormat.StatusCode);
        }

        // --- Exporting is itself audited. ---
        var exports = await ReadAsync(client, "/api/v1/audit?action=audit.export", tenant.Token);
        Assert.Equal(2, exports.GetProperty("count").GetInt32());

        // --- Roles and tenants. ---
        var viewer = await AddMemberAsync(client, tenant, "Viewer");
        using var viewerList = await UserAsync(client, HttpMethod.Get, "/api/v1/audit", viewer, null, tenant.OrganizationId);
        Assert.Equal(HttpStatusCode.Forbidden, viewerList.StatusCode);
        using var viewerExport = await UserAsync(client, HttpMethod.Get, "/api/v1/audit/export", viewer, null, tenant.OrganizationId);
        Assert.Equal(HttpStatusCode.Forbidden, viewerExport.StatusCode);

        var other = await RegisterAsync(client);
        var otherEvents = await ReadAsync(client, "/api/v1/audit", other.Token);
        Assert.Equal(0, otherEvents.GetProperty("count").GetInt32());
        var otherPolicyEvents = await ReadAsync(client, "/api/v1/audit?action=policy.create", other.Token);
        Assert.Equal(0, otherPolicyEvents.GetProperty("count").GetInt32());
    }

    // ------------------------------- metrics -------------------------------

    [Fact]
    public async Task Metrics_RequireTheScrapeKey_AndReportRequestsHeartbeatsAndFleet()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);

        using (var anonymous = await client.GetAsync("/metrics"))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        }
        using (var wrongKey = new HttpRequestMessage(HttpMethod.Get, "/metrics"))
        {
            wrongKey.Headers.Add("X-Metrics-Key", "not-the-key");
            using var rejected = await client.SendAsync(wrongKey);
            Assert.Equal(HttpStatusCode.Unauthorized, rejected.StatusCode);
        }

        // A request is counted once its response has been sent, so a scrape issued the instant a
        // response arrives can still be a moment ahead of the counter. Scrape until the expected
        // sample is there (or a short deadline passes) instead of racing the middleware.
        static double CounterValue(string text, string labels)
        {
            var line = text.Split('\n').Select(line => line.Trim())
                .FirstOrDefault(line => line.StartsWith(labels + " ", StringComparison.Ordinal));
            return line is not null && double.TryParse(line[(labels.Length + 1)..],
                System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var value)
                ? value : 0;
        }

        async Task<string> ScrapeUntilAsync(string labels, double minimum)
        {
            var text = string.Empty;
            for (var attempt = 0; attempt < 40; attempt++)
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, "/metrics");
                request.Headers.Add("X-Metrics-Key", BecettiApiFactoryWithBilling.MetricsKey);
                using var scrape = await client.SendAsync(request);
                Assert.Equal(HttpStatusCode.OK, scrape.StatusCode);
                Assert.StartsWith("text/plain", scrape.Content.Headers.ContentType!.MediaType);
                text = await scrape.Content.ReadAsStringAsync();
                if (CounterValue(text, labels) >= minimum)
                    break;
                await Task.Delay(50);
            }
            return text;
        }

        // A scrape with the key as a bearer token (what Prometheus sends) is accepted as well.
        using (var bearer = new HttpRequestMessage(HttpMethod.Get, "/metrics"))
        {
            bearer.Headers.Authorization = new AuthenticationHeaderValue("Bearer", BecettiApiFactoryWithBilling.MetricsKey);
            using var accepted = await client.SendAsync(bearer);
            Assert.Equal(HttpStatusCode.OK, accepted.StatusCode);
        }

        // The refused attempts are counted under the route template, never under the raw path.
        const string rejectedMetrics = "becetti_api_requests_total{method=\"GET\",route=\"metrics\",status=\"401\"}";
        var text = await ScrapeUntilAsync(rejectedMetrics, 2);
        Assert.Contains("# TYPE becetti_api_requests_total counter", text);
        Assert.Contains("# TYPE becetti_api_request_duration_seconds summary", text);
        Assert.Contains("# TYPE becetti_build_info gauge", text);
        Assert.Contains("becetti_build_info{version=\"1.3.0.0\"} 1", text);
        Assert.True(CounterValue(text, rejectedMetrics) >= 2);
        Assert.DoesNotContain("not-the-key", text);

        var deviceToken = await EnrollDeviceAsync(client, tenant, "METRICS-001");
        using (var heartbeat = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", deviceToken, new { }))
        {
            Assert.Equal(HttpStatusCode.OK, heartbeat.StatusCode);
        }
        using (var upload = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/telemetry", deviceToken,
                   new { events = new[] { CriticalEvent("metrics-alert-1") } }))
        {
            Assert.Equal(HttpStatusCode.OK, upload.StatusCode);
        }
        using (var heartbeat = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", deviceToken, new { }))
        {
            Assert.Equal(HttpStatusCode.OK, heartbeat.StatusCode);
        }

        const string heartbeatSample = "becetti_api_requests_total{method=\"POST\",route=\"api/v1/agent/heartbeat\",status=\"200\"}";
        var after = await ScrapeUntilAsync(heartbeatSample, 2);
        var organization = tenant.OrganizationId.ToString();
        Assert.Contains($"becetti_agent_heartbeats_total{{organization=\"{organization}\"}} 2", after);
        Assert.Contains($"becetti_agent_enrollments_total{{organization=\"{organization}\"}} 1", after);
        Assert.Contains($"becetti_devices{{organization=\"{organization}\",state=\"online\"}} 1", after);
        Assert.Contains($"becetti_alerts_open{{organization=\"{organization}\",severity=\"Critical\"}} 1", after);

        // Both heartbeats are counted under the route template, never under the raw path.
        var postedSamples = after.Split('\n')
            .Where(line => line.StartsWith("becetti_api_requests_total{method=\"POST\"", StringComparison.Ordinal))
            .Select(line => line.Trim())
            .ToArray();
        Assert.True(CounterValue(after, heartbeatSample) >= 2,
            "POST request samples: " + string.Join(" | ", postedSamples));
    }

    // ------------------------------- billing -------------------------------

    [Fact]
    public async Task Billing_Checkout_Webhooks_SuspendAndReactivate_AndEnforceSeats()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        var deviceToken = await EnrollDeviceAsync(client, tenant, "BILLING-001");
        var enrollmentToken = await CreateEnrollmentTokenAsync(client, tenant);

        // --- Before billing: nothing is enforced. ---
        var initial = await ReadAsync(client, "/api/v1/billing", tenant.Token);
        Assert.True(initial.GetProperty("configured").GetBoolean());
        Assert.False(initial.GetProperty("enforced").GetBoolean());
        Assert.Equal("Unmanaged", initial.GetProperty("status").GetString());
        Assert.True(initial.GetProperty("active").GetBoolean());
        Assert.Equal(1, initial.GetProperty("seatsUsed").GetInt32());

        // --- Checkout is created at Stripe with the seat quantity and the tenant reference. ---
        _factory.StripeHandler.Responder = _ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("{\"id\":\"cs_test_1\",\"url\":\"https://checkout.stripe.com/c/pay/cs_test_1\"}",
                Encoding.UTF8, "application/json")
        };
        using (var checkout = await UserAsync(client, HttpMethod.Post, "/api/v1/billing/checkout", tenant.Token, new { seats = 3 }))
        {
            Assert.Equal(HttpStatusCode.OK, checkout.StatusCode);
            Assert.Equal("https://checkout.stripe.com/c/pay/cs_test_1",
                (await checkout.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("url").GetString());
        }

        var stripeRequest = Assert.Single(_factory.StripeHandler.Requests);
        Assert.Equal("POST", stripeRequest.Method);
        Assert.Equal("https://api.stripe.com/v1/checkout/sessions", stripeRequest.Uri);
        Assert.Equal("Bearer sk_test_fake", stripeRequest.Headers["Authorization"]);
        Assert.Contains("mode=subscription", stripeRequest.Body);
        Assert.Contains("line_items%5B0%5D%5Bprice%5D=price_test_seat", stripeRequest.Body);
        Assert.Contains("line_items%5B0%5D%5Bquantity%5D=3", stripeRequest.Body);
        Assert.Contains($"client_reference_id={tenant.OrganizationId}", stripeRequest.Body);
        Assert.Contains("customer_email=owner-", stripeRequest.Body);
        _factory.StripeHandler.Clear();

        using (var portal = await UserAsync(client, HttpMethod.Post, "/api/v1/billing/portal", tenant.Token))
        {
            Assert.Equal(HttpStatusCode.Conflict, portal.StatusCode);
        }

        // --- A webhook that is not signed with the webhook secret changes nothing. ---
        using (var forged = await SendEventAsync(client, $"evt_{Guid.NewGuid():N}", "checkout.session.completed",
                   new { client_reference_id = tenant.OrganizationId, customer = "cus_test_1", subscription = "sub_test_1" },
                   secret: "whsec_wrong"))
        {
            Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        }
        Assert.False((await ReadAsync(client, "/api/v1/billing", tenant.Token)).GetProperty("enforced").GetBoolean());

        // --- Checkout completed: the tenant now has a subscription. ---
        using (var completed = await SendEventAsync(client, $"evt_{Guid.NewGuid():N}", "checkout.session.completed",
                   new { client_reference_id = tenant.OrganizationId, customer = "cus_test_1", subscription = "sub_test_1", mode = "subscription" }))
        {
            Assert.Equal(HttpStatusCode.OK, completed.StatusCode);
            Assert.True((await completed.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("received").GetBoolean());
        }

        var afterCheckout = await ReadAsync(client, "/api/v1/billing", tenant.Token);
        Assert.True(afterCheckout.GetProperty("enforced").GetBoolean());
        Assert.Equal("Active", afterCheckout.GetProperty("status").GetString());
        Assert.True(afterCheckout.GetProperty("hasCustomer").GetBoolean());

        // --- Past due: endpoints are suspended without losing their credential. ---
        var periodEnd = DateTimeOffset.UtcNow.AddDays(30).ToUnixTimeSeconds();
        using (var pastDue = await SendEventAsync(client, $"evt_{Guid.NewGuid():N}", "customer.subscription.updated",
                   new
                   {
                       id = "sub_test_1",
                       customer = "cus_test_1",
                       status = "past_due",
                       items = new { data = new[] { new { quantity = 2, current_period_end = periodEnd } } },
                       metadata = new { organizationId = tenant.OrganizationId }
                   }))
        {
            Assert.Equal(HttpStatusCode.OK, pastDue.StatusCode);
        }

        var suspended = await ReadAsync(client, "/api/v1/billing", tenant.Token);
        Assert.Equal("PastDue", suspended.GetProperty("status").GetString());
        Assert.False(suspended.GetProperty("active").GetBoolean());
        Assert.Equal(2, suspended.GetProperty("seats").GetInt32());
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(periodEnd), suspended.GetProperty("currentPeriodEndsAt").GetDateTimeOffset());

        using (var heartbeat = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", deviceToken, new { }))
        {
            Assert.Equal(HttpStatusCode.Forbidden, heartbeat.StatusCode);
            Assert.Contains("subscription", (await heartbeat.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
        }
        using (var blockedEnroll = await EnrollResponseAsync(client, enrollmentToken, "BILLING-002"))
        {
            Assert.Equal(HttpStatusCode.PaymentRequired, blockedEnroll.StatusCode);
        }

        // --- Paid: the endpoints resume by themselves and seats are counted again. ---
        using (var paid = await SendEventAsync(client, $"evt_{Guid.NewGuid():N}", "invoice.paid", new { customer = "cus_test_1" }))
        {
            Assert.Equal(HttpStatusCode.OK, paid.StatusCode);
        }
        Assert.True((await ReadAsync(client, "/api/v1/billing", tenant.Token)).GetProperty("active").GetBoolean());
        using (var heartbeat = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", deviceToken, new { }))
        {
            Assert.Equal(HttpStatusCode.OK, heartbeat.StatusCode);
        }
        using (var secondEnroll = await EnrollResponseAsync(client, enrollmentToken, "BILLING-002"))
        {
            Assert.Equal(HttpStatusCode.OK, secondEnroll.StatusCode);
        }
        using (var thirdEnroll = await EnrollResponseAsync(client, enrollmentToken, "BILLING-003"))
        {
            Assert.Equal(HttpStatusCode.PaymentRequired, thirdEnroll.StatusCode);
            Assert.Contains("seats", (await thirdEnroll.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
        }
        // Re-enrolling an endpoint that already holds a seat does not need another one.
        using (var reEnroll = await EnrollResponseAsync(client, enrollmentToken, "BILLING-002"))
        {
            Assert.Equal(HttpStatusCode.OK, reEnroll.StatusCode);
        }

        // --- Canceled: suspended again; the same event delivered twice is applied once. ---
        var deletedEventId = $"evt_{Guid.NewGuid():N}";
        using (var deleted = await SendEventAsync(client, deletedEventId, "customer.subscription.deleted",
                   new { id = "sub_test_1", customer = "cus_test_1" }))
        {
            Assert.Equal(HttpStatusCode.OK, deleted.StatusCode);
        }
        using (var redelivered = await SendEventAsync(client, deletedEventId, "customer.subscription.deleted",
                   new { id = "sub_test_1", customer = "cus_test_1" }))
        {
            Assert.Equal(HttpStatusCode.OK, redelivered.StatusCode);
        }
        var canceled = await ReadAsync(client, "/api/v1/billing", tenant.Token);
        Assert.Equal("Canceled", canceled.GetProperty("status").GetString());
        Assert.False(canceled.GetProperty("active").GetBoolean());

        using (var heartbeat = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", deviceToken, new { }))
        {
            Assert.Equal(HttpStatusCode.Forbidden, heartbeat.StatusCode);
        }

        // A late payment does not resurrect a canceled subscription.
        using (var lateInvoice = await SendEventAsync(client, $"evt_{Guid.NewGuid():N}", "invoice.paid", new { customer = "cus_test_1" }))
        {
            Assert.Equal(HttpStatusCode.OK, lateInvoice.StatusCode);
        }
        Assert.Equal("Canceled", (await ReadAsync(client, "/api/v1/billing", tenant.Token)).GetProperty("status").GetString());

        var (db, scope) = await OpenDatabaseAsync();
        using (scope)
        {
            Assert.Equal(1, await db.BillingEvents.CountAsync(e => e.ExternalId == deletedEventId));
            Assert.True(await db.BillingEvents.AllAsync(e => e.ProcessedAt != null));
        }

        // --- The transitions are on the audit trail. ---
        Assert.True((await ReadAsync(client, "/api/v1/audit?action=billing.suspend", tenant.Token)).GetProperty("count").GetInt32() >= 2);
        Assert.True((await ReadAsync(client, "/api/v1/audit?action=billing.activate", tenant.Token)).GetProperty("count").GetInt32() >= 1);

        // --- Roles. ---
        var viewer = await AddMemberAsync(client, tenant, "Viewer");
        using (var viewerCheckout = await UserAsync(client, HttpMethod.Post, "/api/v1/billing/checkout", viewer, new { seats = 5 }, tenant.OrganizationId))
        {
            Assert.Equal(HttpStatusCode.Forbidden, viewerCheckout.StatusCode);
        }
        using (var viewerSummary = await UserAsync(client, HttpMethod.Get, "/api/v1/billing", viewer, null, tenant.OrganizationId))
        {
            Assert.Equal(HttpStatusCode.OK, viewerSummary.StatusCode);
        }
    }

    [Fact]
    public async Task Billing_ManualSubscription_IsOwnerOnly_AndSetsSeatsAndStatus()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);

        using (var set = await UserAsync(client, HttpMethod.Put, "/api/v1/billing/subscription", tenant.Token,
                   new { plan = "Enterprise", seats = 5, status = "Active" }))
        {
            Assert.Equal(HttpStatusCode.OK, set.StatusCode);
            var summary = await set.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("Enterprise", summary.GetProperty("plan").GetString());
            Assert.Equal(5, summary.GetProperty("seats").GetInt32());
            Assert.True(summary.GetProperty("enforced").GetBoolean());
            Assert.True(summary.GetProperty("active").GetBoolean());
        }

        using (var invalid = await UserAsync(client, HttpMethod.Put, "/api/v1/billing/subscription", tenant.Token,
                   new { plan = "Platinum", seats = 5, status = "Active" }))
        {
            Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        }

        var viewer = await AddMemberAsync(client, tenant, "Viewer");
        using (var viewerSet = await UserAsync(client, HttpMethod.Put, "/api/v1/billing/subscription", viewer,
                   new { plan = "Enterprise", seats = 500, status = "Active" }, tenant.OrganizationId))
        {
            Assert.Equal(HttpStatusCode.Forbidden, viewerSet.StatusCode);
        }

        // Suspending through the same route stops the endpoints; reactivating resumes them.
        var deviceToken = await EnrollDeviceAsync(client, tenant, "MANUAL-001");
        using (var suspend = await UserAsync(client, HttpMethod.Put, "/api/v1/billing/subscription", tenant.Token,
                   new { plan = "Enterprise", seats = 5, status = "PastDue" }))
        {
            Assert.Equal(HttpStatusCode.OK, suspend.StatusCode);
        }
        using (var heartbeat = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", deviceToken, new { }))
        {
            Assert.Equal(HttpStatusCode.Forbidden, heartbeat.StatusCode);
        }
        using (var activate = await UserAsync(client, HttpMethod.Put, "/api/v1/billing/subscription", tenant.Token,
                   new { plan = "Enterprise", seats = 5, status = "Active" }))
        {
            Assert.Equal(HttpStatusCode.OK, activate.StatusCode);
        }
        using (var heartbeat = await DeviceAsync(client, HttpMethod.Post, "/api/v1/agent/heartbeat", deviceToken, new { }))
        {
            Assert.Equal(HttpStatusCode.OK, heartbeat.StatusCode);
        }
    }
}

/// <summary>
/// What the same routes answer on a server that was started without Stripe keys, a metrics key
/// or the manual-subscription switch: nothing is exposed and nothing is enforced.
/// </summary>
public sealed class EnterpriseOpsUnconfiguredTests : IClassFixture<BecettiApiFactory>
{
    private readonly BecettiApiFactory _factory;

    public EnterpriseOpsUnconfiguredTests(BecettiApiFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task Metrics_AreNotServed_AndBilling_IsNotConfigured()
    {
        using var client = _factory.CreateClient();

        using var metrics = await client.GetAsync("/metrics");
        Assert.Equal(HttpStatusCode.NotFound, metrics.StatusCode);

        var email = $"owner-{Guid.NewGuid():N}@example.test";
        var register = await client.PostAsJsonAsync("/api/v1/auth/register", new
        {
            email,
            password = "correct-horse-123",
            organizationName = "Unconfigured"
        });
        Assert.Equal(HttpStatusCode.OK, register.StatusCode);
        var token = (await register.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("accessToken").GetString()!;

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/billing");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var summary = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, summary.StatusCode);
        var body = await summary.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(body.GetProperty("configured").GetBoolean());
        Assert.False(body.GetProperty("enforced").GetBoolean());

        using var checkoutRequest = new HttpRequestMessage(HttpMethod.Post, "/api/v1/billing/checkout")
        {
            Content = JsonContent.Create(new { seats = 3 })
        };
        checkoutRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var checkout = await client.SendAsync(checkoutRequest);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, checkout.StatusCode);

        using var manualRequest = new HttpRequestMessage(HttpMethod.Put, "/api/v1/billing/subscription")
        {
            Content = JsonContent.Create(new { plan = "Enterprise", seats = 500, status = "Active" })
        };
        manualRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var manual = await client.SendAsync(manualRequest);
        Assert.Equal(HttpStatusCode.NotFound, manual.StatusCode);

        // A webhook cannot be verified without a webhook secret, whatever it claims.
        using var webhook = await client.PostAsync("/api/v1/billing/webhook",
            new StringContent("{\"id\":\"evt_1\",\"type\":\"invoice.paid\",\"data\":{\"object\":{}}}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.BadRequest, webhook.StatusCode);
    }
}
