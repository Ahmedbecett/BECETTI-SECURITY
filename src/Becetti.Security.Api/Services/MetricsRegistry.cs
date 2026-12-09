using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Text;
using Becetti.Security.Api.Data;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Services;

/// <summary>
/// Prometheus metrics for the control plane, exposed as text at GET /metrics. Counters are kept in
/// memory; gauges are read from the database when the endpoint is scraped. No tenant name, user or
/// device identity is ever a label - only organization ids - and the endpoint itself is protected
/// by a scrape key (see <c>Metrics:ApiKey</c>).
/// </summary>
public sealed class MetricsRegistry
{
    private const string RequestCounter = "becetti_api_requests_total";
    private const string RequestDuration = "becetti_api_request_duration_seconds";
    private const string HeartbeatCounter = "becetti_agent_heartbeats_total";
    private const string EnrollmentCounter = "becetti_agent_enrollments_total";

    private static readonly string BuildVersion =
        typeof(MetricsRegistry).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?.Split('+')[0] ?? "unknown";

    private static readonly double ProcessStartSeconds = ReadProcessStartSeconds();

    private readonly ConcurrentDictionary<(string Name, string Labels), long> _counters = new();
    private readonly ConcurrentDictionary<string, (double Sum, long Count)> _durations = new();
    private long _requestsTotal;
    private long _requestsServerErrors;

    public void ObserveRequest(string method, string route, int status, double seconds)
    {
        var labels = $"{{method=\"{Escape(method)}\",route=\"{Escape(route)}\",status=\"{status}\"}}";
        _counters.AddOrUpdate((RequestCounter, labels), 1, (_, current) => current + 1);
        Interlocked.Increment(ref _requestsTotal);
        if (status >= 500)
            Interlocked.Increment(ref _requestsServerErrors);

        var durationLabels = $"{{method=\"{Escape(method)}\",route=\"{Escape(route)}\"}}";
        _durations.AddOrUpdate(durationLabels, (seconds, 1), (_, current) => (current.Sum + seconds, current.Count + 1));
    }

    /// <summary>Requests handled by this process since it started, and how many ended in a server error.</summary>
    public (long Total, long ServerErrors) RequestTotals =>
        (Interlocked.Read(ref _requestsTotal), Interlocked.Read(ref _requestsServerErrors));

    /// <summary>When this process started, as reported by the operating system.</summary>
    public static DateTimeOffset ProcessStartedAt => DateTimeOffset.FromUnixTimeSeconds((long)ProcessStartSeconds);

    public void CountHeartbeat(Guid organizationId) => Count(HeartbeatCounter, organizationId);

    public void CountEnrollment(Guid organizationId) => Count(EnrollmentCounter, organizationId);

    private void Count(string name, Guid organizationId) =>
        _counters.AddOrUpdate((name, $"{{organization=\"{organizationId}\"}}"), 1, (_, current) => current + 1);

    public async Task<string> RenderAsync(IServiceScopeFactory scopes, CancellationToken ct)
    {
        var builder = new StringBuilder();

        var requests = _counters
            .Where(c => c.Key.Name == RequestCounter)
            .OrderBy(c => c.Key.Labels, StringComparer.Ordinal)
            .Select(c => (c.Key.Labels, (double)c.Value))
            .ToList();
        Write(builder, RequestCounter, "counter", "Total HTTP requests handled by the API.", requests);

        var durations = _durations.OrderBy(d => d.Key, StringComparer.Ordinal).ToList();
        builder.Append("# HELP ").Append(RequestDuration).Append(" Time spent handling HTTP requests (seconds).\n");
        builder.Append("# TYPE ").Append(RequestDuration).Append(" summary\n");
        foreach (var duration in durations)
        {
            var suffix = duration.Key.EndsWith('}') ? duration.Key[..^1] : duration.Key;
            builder.Append(RequestDuration).Append("_sum").Append(suffix).Append("} ")
                .Append(Number(duration.Value.Sum)).Append('\n');
            builder.Append(RequestDuration).Append("_count").Append(suffix).Append("} ")
                .Append(duration.Value.Count.ToString(CultureInfo.InvariantCulture)).Append('\n');
        }

        Write(builder, HeartbeatCounter, "counter", "Endpoint heartbeats received.",
            Samples(HeartbeatCounter));
        Write(builder, EnrollmentCounter, "counter", "Enrollment tokens redeemed.",
            Samples(EnrollmentCounter));

        // ------------------------------- gauges -------------------------------
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var now = DateTimeOffset.UtcNow;
        var onlineSince = now.AddMinutes(-15);

        var online = await db.Devices.AsNoTracking()
            .Where(d => d.Enrolled && d.LastSeenAt >= onlineSince)
            .GroupBy(d => d.OrganizationId)
            .Select(g => new { OrganizationId = g.Key, Count = g.Count() })
            .ToListAsync(ct);
        var offline = await db.Devices.AsNoTracking()
            .Where(d => d.Enrolled && d.LastSeenAt < onlineSince)
            .GroupBy(d => d.OrganizationId)
            .Select(g => new { OrganizationId = g.Key, Count = g.Count() })
            .ToListAsync(ct);
        Write(builder, "becetti_devices", "gauge",
            "Enrolled endpoints by whether they checked in during the last 15 minutes.",
            online.Select(o => ($"{{organization=\"{o.OrganizationId}\",state=\"online\"}}", (double)o.Count))
                .Concat(offline.Select(o => ($"{{organization=\"{o.OrganizationId}\",state=\"offline\"}}", (double)o.Count)))
                .OrderBy(s => s.Item1, StringComparer.Ordinal));

        var alerts = await db.Alerts.AsNoTracking()
            .Where(a => a.Status == "New" || a.Status == "Acknowledged")
            .GroupBy(a => new { a.OrganizationId, a.Severity })
            .Select(g => new { g.Key.OrganizationId, g.Key.Severity, Count = g.Count() })
            .ToListAsync(ct);
        Write(builder, "becetti_alerts_open", "gauge", "Alerts that are new or acknowledged.",
            alerts.Select(a => ($"{{organization=\"{a.OrganizationId}\",severity=\"{Escape(a.Severity)}\"}}", (double)a.Count))
                .OrderBy(s => s.Item1, StringComparer.Ordinal));

        var commands = await db.RemoteCommands.AsNoTracking()
            .Where(c => c.Status == "Pending" && c.ExpiresAt > now)
            .GroupBy(c => c.OrganizationId)
            .Select(g => new { OrganizationId = g.Key, Count = g.Count() })
            .ToListAsync(ct);
        Write(builder, "becetti_commands_pending", "gauge", "Remote commands waiting to be delivered.",
            commands.Select(c => ($"{{organization=\"{c.OrganizationId}\"}}", (double)c.Count))
                .OrderBy(s => s.Item1, StringComparer.Ordinal));

        var seatsUsed = await db.Devices.AsNoTracking()
            .Where(d => d.Enrolled)
            .GroupBy(d => d.OrganizationId)
            .Select(g => new { OrganizationId = g.Key, Count = g.Count() })
            .ToListAsync(ct);
        Write(builder, "becetti_subscription_seats_used", "gauge",
            "Enrolled endpoints per organization (the seats in use).",
            seatsUsed.Select(u => ($"{{organization=\"{u.OrganizationId}\"}}", (double)u.Count))
                .OrderBy(s => s.Item1, StringComparer.Ordinal));

        var subscriptions = await db.Subscriptions.AsNoTracking()
            .Select(s => new { s.OrganizationId, s.Status, s.Seats, s.Plan })
            .ToListAsync(ct);
        Write(builder, "becetti_subscription_seats", "gauge", "Seats purchased per organization and subscription status.",
            subscriptions.Select(s => ($"{{organization=\"{s.OrganizationId}\",status=\"{Escape(s.Status)}\"}}", (double)s.Seats))
                .OrderBy(s => s.Item1, StringComparer.Ordinal));
        Write(builder, "becetti_subscription_active", "gauge",
            "1 when the organization's subscription allows service, 0 when it is suspended.",
            subscriptions.Select(s => ($"{{organization=\"{s.OrganizationId}\"}}",
                    BillingService.IsSuspended(s.Status) ? 0d : 1d))
                .OrderBy(s => s.Item1, StringComparer.Ordinal));

        // ------------------------------- service level -------------------------------
        // Alerts that have waited longer than the response time their plan promises, and the age
        // of the oldest alert nobody has answered yet. Both are computed from the open alerts
        // only, so a scrape stays cheap however much history the tenant has.
        var configuration = scope.ServiceProvider.GetRequiredService<IConfiguration>();
        var plans = subscriptions.ToDictionary(s => s.OrganizationId, s => s.Plan);
        var unanswered = await db.Alerts.AsNoTracking()
            .Where(a => a.Status == "New")
            .Select(a => new { a.OrganizationId, a.Severity, a.CreatedAt })
            .ToListAsync(ct);

        var overdue = new List<(string Labels, double Value)>();
        var oldest = new List<(string Labels, double Value)>();
        foreach (var group in unanswered.GroupBy(a => a.OrganizationId))
        {
            var objectives = SlaService.For(plans.TryGetValue(group.Key, out var plan) ? plan : "Free", configuration);
            var oldestSeconds = 0d;
            foreach (var alert in group)
            {
                var age = (now - alert.CreatedAt).TotalSeconds;
                if (age < 0)
                    age = 0;
                if (age > oldestSeconds)
                    oldestSeconds = age;
                var allowedMinutes = alert.Severity switch
                {
                    "Critical" => objectives.CriticalResponseMinutes,
                    "High" => objectives.HighResponseMinutes,
                    _ => 0
                };
                if (allowedMinutes > 0 && age > allowedMinutes * 60d)
                    overdue.Add(($"{{organization=\"{group.Key}\",severity=\"{Escape(alert.Severity)}\"}}", 1d));
            }

            oldest.Add(($"{{organization=\"{group.Key}\"}}", Math.Round(oldestSeconds, 1)));
        }

        Write(builder, "becetti_sla_alerts_overdue", "gauge",
            "Alerts that have waited longer than their plan's response time.",
            overdue.GroupBy(sample => sample.Labels, StringComparer.Ordinal)
                .Select(g => (Labels: g.Key, Value: (double)g.Count()))
                .OrderBy(s => s.Labels, StringComparer.Ordinal));
        Write(builder, "becetti_sla_oldest_unanswered_alert_seconds", "gauge",
            "Age of the oldest alert that nobody has answered yet.",
            oldest.OrderBy(s => s.Labels, StringComparer.Ordinal));

        Write(builder, "becetti_build_info", "gauge", "Build information.",
            new[] { ($"{{version=\"{Escape(BuildVersion)}\"}}", 1d) });

        // Process-level gauges for availability monitoring. No labels: one process, one sample.
        Write(builder, "becetti_up", "gauge", "1 while the API process answers a scrape.", new[] { ("", 1d) });
        Write(builder, "becetti_process_start_time_seconds", "gauge",
            "Start time of the API process, in seconds since the Unix epoch.", new[] { ("", ProcessStartSeconds) });

        return builder.ToString();
    }

    private List<(string Labels, double Value)> Samples(string name) => _counters
        .Where(c => c.Key.Name == name)
        .OrderBy(c => c.Key.Labels, StringComparer.Ordinal)
        .Select(c => (c.Key.Labels, (double)c.Value))
        .ToList();

    private static void Write(StringBuilder builder, string name, string type, string help, IEnumerable<(string Labels, double Value)> samples)
    {
        builder.Append("# HELP ").Append(name).Append(' ').Append(help.Replace("\\", "\\\\").Replace("\n", "\\n")).Append('\n');
        builder.Append("# TYPE ").Append(name).Append(' ').Append(type).Append('\n');
        foreach (var (labels, value) in samples)
            builder.Append(name).Append(labels).Append(' ').Append(Number(value)).Append('\n');
    }

    /// <summary>
    /// The process start time, read once. A host that refuses to report it answers with "now",
    /// which is wrong by the process age but never stops the endpoint from serving metrics.
    /// </summary>
    private static double ReadProcessStartSeconds()
    {
        try
        {
            return new DateTimeOffset(Process.GetCurrentProcess().StartTime.ToUniversalTime()).ToUnixTimeSeconds();
        }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException or System.ComponentModel.Win32Exception)
        {
            return DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        }
    }

    private static string Number(double value) =>
        value == Math.Floor(value) && Math.Abs(value) < 1e15
            ? ((long)value).ToString(CultureInfo.InvariantCulture)
            : value.ToString("0.######", CultureInfo.InvariantCulture);

    private static string Escape(string value) =>
        value.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", "\\n");
}
