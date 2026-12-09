using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Becetti.Security.Api.Tests;

/// <summary>
/// Service-level reporting: the objectives of the tenant's plan, what its own alerts, endpoints
/// and commands show for a period, the breaches behind a missed objective, the CSV/PDF export,
/// the Prometheus gauges and the fact that nothing of one tenant is visible to another.
/// </summary>
public sealed class SlaTests : IClassFixture<BecettiApiFactoryWithBilling>
{
    private readonly BecettiApiFactoryWithBilling _factory;

    public SlaTests(BecettiApiFactoryWithBilling factory)
    {
        _factory = factory;
    }

    private sealed record Tenant(string Token, Guid OrganizationId, string Email);

    // ------------------------------- helpers -------------------------------

    private static async Task<Tenant> RegisterAsync(HttpClient client)
    {
        var email = $"owner-{Guid.NewGuid():N}@example.test";
        var register = await client.PostAsJsonAsync("/api/v1/auth/register", new
        {
            email,
            password = "correct-horse-123",
            organizationName = "SLA Test"
        });
        Assert.Equal(HttpStatusCode.OK, register.StatusCode);
        var token = (await register.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("accessToken").GetString()!;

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

    private static async Task SetPlanAsync(HttpClient client, Tenant tenant, string plan)
    {
        using var response = await UserAsync(client, HttpMethod.Put, "/api/v1/billing/subscription", tenant.Token,
            new { plan, seats = 25, status = "Active" });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static async Task<string> EnrollDeviceAsync(HttpClient client, Tenant tenant, string deviceId)
    {
        using var token = await UserAsync(client, HttpMethod.Post, "/api/v1/enrollment-tokens", tenant.Token,
            new { label = "sla", maxUses = 10, expiresInHours = 24 });
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        var enrollmentToken = (await token.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString()!;

        using var enroll = await client.PostAsJsonAsync("/api/v1/agent/enroll", new
        {
            enrollmentToken,
            deviceId,
            deviceName = deviceId,
            platform = "Windows 11",
            appVersion = "1.3.0.0"
        });
        Assert.Equal(HttpStatusCode.OK, enroll.StatusCode);
        return (await enroll.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("deviceToken").GetString()!;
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

    private async Task<(AppDbContext Db, IServiceScope Scope)> OpenDatabaseAsync()
    {
        var scope = _factory.Services.CreateScope();
        await Task.CompletedTask;
        return (scope.ServiceProvider.GetRequiredService<AppDbContext>(), scope);
    }

    private static Alert NewAlert(
        Guid organizationId,
        Guid deviceRecordId,
        string severity,
        string title,
        DateTimeOffset createdAt,
        DateTimeOffset? acknowledgedAt = null,
        DateTimeOffset? resolvedAt = null,
        string status = "New") =>
        new()
        {
            OrganizationId = organizationId,
            DeviceRecordId = deviceRecordId,
            RuleId = "sla-test",
            Severity = severity,
            Title = title,
            Status = status,
            CreatedAt = createdAt,
            AcknowledgedAt = acknowledgedAt,
            ResolvedAt = resolvedAt
        };

    private static JsonElement Result(JsonElement report, string key) =>
        report.GetProperty("results").EnumerateArray().Single(r => r.GetProperty("key").GetString() == key);

    private static List<JsonElement> Breaches(JsonElement report) =>
        report.GetProperty("breaches").EnumerateArray().ToList();

    // ------------------------------- the report -------------------------------

    [Fact]
    public async Task Report_MeasuresEveryObjective_AndListsWhatBreached()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        await SetPlanAsync(client, tenant, "Enterprise");
        await EnrollDeviceAsync(client, tenant, "sla-online");
        await EnrollDeviceAsync(client, tenant, "sla-offline");

        var now = DateTimeOffset.UtcNow;
        var (db, scope) = await OpenDatabaseAsync();
        using (scope)
        {
            var devices = await db.Devices.Where(d => d.OrganizationId == tenant.OrganizationId).ToListAsync();
            var online = devices.Single(d => d.DeviceId == "sla-online");
            var offline = devices.Single(d => d.DeviceId == "sla-offline");
            online.LastSeenAt = now;
            offline.LastSeenAt = now.AddHours(-3);

            db.Alerts.AddRange(
                // Answered in 5 minutes: inside the 15 the Enterprise plan promises.
                NewAlert(tenant.OrganizationId, online.Id, "Critical", "Critical answered fast", now.AddHours(-2),
                    acknowledgedAt: now.AddHours(-2).AddMinutes(5)),
                // Nobody has answered it for two hours: an open breach.
                NewAlert(tenant.OrganizationId, online.Id, "Critical", "Critical ignored", now.AddHours(-2)),
                // Answered after three hours: a closed breach of the 60 minutes for High.
                NewAlert(tenant.OrganizationId, online.Id, "High", "High answered late", now.AddHours(-5),
                    acknowledgedAt: now.AddHours(-2)),
                // Answered in 10 minutes and resolved after two hours: inside the 8 hours.
                NewAlert(tenant.OrganizationId, online.Id, "Critical", "Critical resolved", now.AddHours(-6),
                    acknowledgedAt: now.AddHours(-6).AddMinutes(10), resolvedAt: now.AddHours(-4), status: "Resolved"),
                // No objective is set for Low.
                NewAlert(tenant.OrganizationId, online.Id, "Low", "Low ignored", now.AddHours(-2)),
                // A suppressed alert is not work and is not measured.
                NewAlert(tenant.OrganizationId, online.Id, "Critical", "Suppressed", now.AddHours(-2), status: "Suppressed"));
            await db.SaveChangesAsync();
        }

        var report = await ReadAsync(client, "/api/v1/sla?days=30", tenant.Token);

        Assert.Equal("Enterprise", report.GetProperty("plan").GetString());
        var objectives = report.GetProperty("objectives");
        Assert.Equal(15, objectives.GetProperty("criticalResponseMinutes").GetInt32());
        Assert.Equal(60, objectives.GetProperty("highResponseMinutes").GetInt32());
        Assert.Equal(8, objectives.GetProperty("criticalResolutionHours").GetInt32());
        Assert.False(report.GetProperty("compliant").GetBoolean());

        var availability = Result(report, "api_availability");
        Assert.True(availability.GetProperty("sampleSize").GetInt32() > 0);
        Assert.InRange(availability.GetProperty("measured").GetDouble(), 0, 100);

        var critical = Result(report, "alert_response_critical");
        Assert.Equal(3, critical.GetProperty("sampleSize").GetInt32());
        Assert.Equal(66.67, critical.GetProperty("measured").GetDouble(), 2);
        Assert.False(critical.GetProperty("met").GetBoolean());

        var high = Result(report, "alert_response_high");
        Assert.Equal(1, high.GetProperty("sampleSize").GetInt32());
        Assert.Equal(0, high.GetProperty("measured").GetDouble(), 2);
        Assert.False(high.GetProperty("met").GetBoolean());

        // Two of the three critical alerts are still inside their eight hours, the third was
        // resolved after two: all three count as resolved in time.
        var resolution = Result(report, "alert_resolution_critical");
        Assert.Equal(3, resolution.GetProperty("sampleSize").GetInt32());
        Assert.Equal(100, resolution.GetProperty("measured").GetDouble(), 2);
        Assert.True(resolution.GetProperty("met").GetBoolean());

        var reporting = Result(report, "endpoint_reporting");
        Assert.Equal(2, reporting.GetProperty("sampleSize").GetInt32());
        Assert.Equal(50, reporting.GetProperty("measured").GetDouble(), 2);
        Assert.False(reporting.GetProperty("met").GetBoolean());

        // Nothing was measured for commands: "not measured", never "met".
        var commands = Result(report, "command_completion");
        Assert.Equal(0, commands.GetProperty("sampleSize").GetInt32());
        Assert.Equal(JsonValueKind.Null, commands.GetProperty("measured").ValueKind);
        Assert.Equal(JsonValueKind.Null, commands.GetProperty("met").ValueKind);

        var breaches = Breaches(report);
        Assert.Equal(3, report.GetProperty("breachCount").GetInt32());
        Assert.Equal(3, breaches.Count);

        var ignored = breaches.Single(b => b.GetProperty("subject").GetString() == "Critical ignored");
        Assert.Equal("alert_response", ignored.GetProperty("kind").GetString());
        Assert.True(ignored.GetProperty("open").GetBoolean());
        Assert.Equal(15, ignored.GetProperty("allowedMinutes").GetDouble());
        Assert.InRange(ignored.GetProperty("ageMinutes").GetDouble(), 119, 121);

        var late = breaches.Single(b => b.GetProperty("subject").GetString() == "High answered late");
        Assert.Equal("High", late.GetProperty("severity").GetString());
        Assert.False(late.GetProperty("open").GetBoolean());
        Assert.Equal(60, late.GetProperty("allowedMinutes").GetDouble());

        var offlineBreach = breaches.Single(b => b.GetProperty("kind").GetString() == "endpoint_offline");
        Assert.Equal("sla-offline", offlineBreach.GetProperty("subject").GetString());
        Assert.True(offlineBreach.GetProperty("open").GetBoolean());
        Assert.InRange(offlineBreach.GetProperty("ageMinutes").GetDouble(), 179, 181);

        Assert.DoesNotContain(breaches, b => b.GetProperty("subject").GetString() is
            "Low ignored" or "Suppressed" or "Critical resolved" or "Critical answered fast");
    }

    [Fact]
    public async Task Report_FollowsThePlan_AndCountsCommandsThatFailedOrNeverFinished()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        await SetPlanAsync(client, tenant, "Pro");
        await EnrollDeviceAsync(client, tenant, "sla-commands");

        var now = DateTimeOffset.UtcNow;
        var (db, scope) = await OpenDatabaseAsync();
        using (scope)
        {
            var device = await db.Devices.SingleAsync(d => d.OrganizationId == tenant.OrganizationId);
            device.LastSeenAt = now;

            // Pro promises 120 minutes for a command.
            db.RemoteCommands.AddRange(
                NewCommand(tenant.OrganizationId, device.Id, "completed-fast", "Completed", now.AddHours(-3), completedAt: now.AddHours(-3).AddMinutes(10)),
                NewCommand(tenant.OrganizationId, device.Id, "completed-late", "Completed", now.AddHours(-5), completedAt: now.AddHours(-1)),
                NewCommand(tenant.OrganizationId, device.Id, "failed", "Failed", now.AddHours(-3)),
                NewCommand(tenant.OrganizationId, device.Id, "waiting", "Delivered", now.AddHours(-3)),
                // Cancelled commands are not measured at all.
                NewCommand(tenant.OrganizationId, device.Id, "cancelled", "Cancelled", now.AddHours(-3)));
            await db.SaveChangesAsync();
        }

        var report = await ReadAsync(client, "/api/v1/sla?days=30", tenant.Token);
        Assert.Equal("Pro", report.GetProperty("plan").GetString());
        Assert.Equal(120, report.GetProperty("objectives").GetProperty("commandCompletionMinutes").GetInt32());

        var commands = Result(report, "command_completion");
        Assert.Equal(4, commands.GetProperty("sampleSize").GetInt32());
        Assert.Equal(25, commands.GetProperty("measured").GetDouble(), 2);
        Assert.False(commands.GetProperty("met").GetBoolean());

        var breaches = Breaches(report);
        Assert.Equal(3, report.GetProperty("breachCount").GetInt32());
        var waiting = breaches.Single(b => b.GetProperty("subject").GetString()!.StartsWith("Scan on ", StringComparison.Ordinal) &&
                                            b.GetProperty("open").GetBoolean());
        Assert.Equal("command_completion", waiting.GetProperty("kind").GetString());
        Assert.Equal(120, waiting.GetProperty("allowedMinutes").GetDouble());
        Assert.DoesNotContain(breaches, b => b.GetProperty("subject").GetString()!.Contains("cancelled", StringComparison.Ordinal));

        // The endpoint is reporting, and there is no alert: the only missed objective is commands.
        Assert.True(Result(report, "endpoint_reporting").GetProperty("met").GetBoolean());
        Assert.Equal(JsonValueKind.Null, Result(report, "alert_response_critical").GetProperty("met").ValueKind);
    }

    [Fact]
    public async Task Report_ShowsOnlyTheCallersOrganization()
    {
        using var client = _factory.CreateClient();
        var first = await RegisterAsync(client);
        var second = await RegisterAsync(client);
        await SetPlanAsync(client, first, "Enterprise");
        await EnrollDeviceAsync(client, first, "sla-first");

        var now = DateTimeOffset.UtcNow;
        var (db, scope) = await OpenDatabaseAsync();
        using (scope)
        {
            // The device is reporting; the alert is not answered.
            var device = await db.Devices.SingleAsync(d => d.OrganizationId == first.OrganizationId);
            db.Alerts.Add(NewAlert(first.OrganizationId, device.Id, "Critical", "First tenant only", now.AddHours(-4)));
            await db.SaveChangesAsync();
        }

        var mine = await ReadAsync(client, "/api/v1/sla?days=30", first.Token);
        Assert.Equal(1, mine.GetProperty("breachCount").GetInt32());
        Assert.Equal("First tenant only", Breaches(mine)[0].GetProperty("subject").GetString());

        var theirs = await ReadAsync(client, "/api/v1/sla?days=30", second.Token);
        Assert.Equal("Free", theirs.GetProperty("plan").GetString());
        Assert.Equal(0, theirs.GetProperty("breachCount").GetInt32());
        Assert.Empty(Breaches(theirs));
        Assert.Equal(0, Result(theirs, "alert_response_critical").GetProperty("sampleSize").GetInt32());
        Assert.Equal(0, Result(theirs, "endpoint_reporting").GetProperty("sampleSize").GetInt32());
        Assert.True(theirs.GetProperty("compliant").GetBoolean());
    }

    [Fact]
    public async Task Report_ValidatesThePeriod_AndNeedsASession()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);

        foreach (var url in new[]
                 {
                     "/api/v1/sla?days=0",
                     "/api/v1/sla?days=400",
                     "/api/v1/sla?from=2026-01-02T00:00:00Z&to=2026-01-01T00:00:00Z",
                     "/api/v1/sla?from=2020-01-01T00:00:00Z"
                 })
        {
            using var response = await UserAsync(client, HttpMethod.Get, url, tenant.Token);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }

        using (var anonymous = await client.GetAsync("/api/v1/sla"))
            Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);

        // A period in the past is judged as of its end: an alert answered after it was still unanswered then.
        var past = await ReadAsync(client, "/api/v1/sla?from=2026-01-01T00:00:00Z&to=2026-01-02T00:00:00Z", tenant.Token);
        Assert.Equal(0, past.GetProperty("breachCount").GetInt32());
        Assert.Equal(JsonValueKind.Null, Result(past, "alert_response_critical").GetProperty("measured").ValueKind);
    }

    // ------------------------------- export -------------------------------

    [Fact]
    public async Task Export_WritesCsvAndPdf_ForAdminsOnly()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        await SetPlanAsync(client, tenant, "Business");
        var viewer = await AddMemberAsync(client, tenant, "Viewer");

        // A viewer may read the report but not export it.
        using (var read = await UserAsync(client, HttpMethod.Get, "/api/v1/sla", viewer, null, tenant.OrganizationId))
            Assert.Equal(HttpStatusCode.OK, read.StatusCode);
        using (var denied = await UserAsync(client, HttpMethod.Get, "/api/v1/sla/export?format=csv", viewer, null, tenant.OrganizationId))
            Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);

        using (var csv = await UserAsync(client, HttpMethod.Get, "/api/v1/sla/export?format=csv&days=7", tenant.Token))
        {
            Assert.Equal(HttpStatusCode.OK, csv.StatusCode);
            Assert.Equal("text/csv", csv.Content.Headers.ContentType!.MediaType);
            var text = await csv.Content.ReadAsStringAsync();
            Assert.Contains("section,key,title,target,unit,measured,met,sample_size,detail", text);
            Assert.Contains("objective,\"alert_response_critical\",", text);
            Assert.Contains("\"Critical alerts answered within 30 minutes\"", text);
            Assert.Contains("breach,kind,subject,severity,since,age_minutes,allowed_minutes,open,detail", text);
        }

        using (var pdf = await UserAsync(client, HttpMethod.Get, "/api/v1/sla/export?format=pdf&days=7", tenant.Token))
        {
            Assert.Equal(HttpStatusCode.OK, pdf.StatusCode);
            Assert.Equal("application/pdf", pdf.Content.Headers.ContentType!.MediaType);
            var bytes = await pdf.Content.ReadAsByteArrayAsync();
            Assert.Equal("%PDF", Encoding.ASCII.GetString(bytes, 0, 4));
        }

        using (var bad = await UserAsync(client, HttpMethod.Get, "/api/v1/sla/export?format=xml", tenant.Token))
            Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);

        var audit = await ReadAsync(client, "/api/v1/audit?action=sla.export", tenant.Token);
        Assert.True(audit.GetProperty("count").GetInt32() >= 2);
    }

    // ------------------------------- Prometheus -------------------------------

    [Fact]
    public async Task Metrics_ExposeAlertsThatWaitedLongerThanThePlanPromises()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        await SetPlanAsync(client, tenant, "Enterprise");
        await EnrollDeviceAsync(client, tenant, "sla-metrics");

        var now = DateTimeOffset.UtcNow;
        var (db, scope) = await OpenDatabaseAsync();
        using (scope)
        {
            var device = await db.Devices.SingleAsync(d => d.OrganizationId == tenant.OrganizationId);
            db.Alerts.AddRange(
                NewAlert(tenant.OrganizationId, device.Id, "Critical", "Waited two hours", now.AddHours(-2)),
                NewAlert(tenant.OrganizationId, device.Id, "High", "Waited five minutes", now.AddMinutes(-5)),
                NewAlert(tenant.OrganizationId, device.Id, "Critical", "Already answered", now.AddHours(-2),
                    acknowledgedAt: now.AddHours(-2).AddMinutes(1), status: "Acknowledged"));
            await db.SaveChangesAsync();
        }

        var body = await ScrapeAsync(client);
        Assert.Contains($"becetti_sla_alerts_overdue{{organization=\"{tenant.OrganizationId}\",severity=\"Critical\"}} 1", body);
        Assert.DoesNotContain($"becetti_sla_alerts_overdue{{organization=\"{tenant.OrganizationId}\",severity=\"High\"}}", body);
        Assert.Contains($"becetti_sla_oldest_unanswered_alert_seconds{{organization=\"{tenant.OrganizationId}\"}}", body);
    }

    private static async Task<string> ScrapeAsync(HttpClient client)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/metrics");
        request.Headers.Add("X-Metrics-Key", BecettiApiFactoryWithBilling.MetricsKey);
        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync();
    }

    private static RemoteCommand NewCommand(
        Guid organizationId,
        Guid deviceRecordId,
        string idempotencyKey,
        string status,
        DateTimeOffset createdAt,
        DateTimeOffset? completedAt = null) =>
        new()
        {
            OrganizationId = organizationId,
            DeviceRecordId = deviceRecordId,
            Type = "Scan",
            Status = status,
            IdempotencyKey = idempotencyKey,
            CreatedAt = createdAt,
            ExpiresAt = createdAt.AddHours(1),
            CompletedAt = completedAt
        };
}
