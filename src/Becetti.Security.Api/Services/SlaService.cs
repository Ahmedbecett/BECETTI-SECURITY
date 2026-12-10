using System.Globalization;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Services;

/// <summary>
/// Service-level reporting for one tenant: what the plan promises and what the tenant's own data
/// shows for a period. Everything is computed from rows the control plane already stores (alerts,
/// remote commands, devices) plus the request counters of this API process - no new table, no
/// background job, and nothing that could be edited after the fact.
///
/// Two things are deliberately not claimed here:
///  - availability is the share of requests handled by <em>this</em> process that did not end in a
///    server error; it resets when the process restarts. The 30-day figure is measured by
///    Prometheus (becetti:api_request_success_ratio:30d);
///  - endpoint reporting is measured now, because heartbeat history is not stored; Prometheus
///    keeps the history of the becetti_devices gauge.
/// </summary>
public sealed class SlaService
{
    public const int DefaultPeriodDays = 30;
    public const int MaxPeriodDays = 366;
    public const int MaxBreaches = 200;

    private readonly AppDbContext _db;
    private readonly IConfiguration _configuration;
    private readonly MetricsRegistry _metrics;

    public SlaService(AppDbContext db, IConfiguration configuration, MetricsRegistry metrics)
    {
        _db = db;
        _configuration = configuration;
        _metrics = metrics;
    }

    /// <summary>The objectives for a plan, with any server-wide Sla:* override applied.</summary>
    public static SlaObjectives For(string? plan, IConfiguration configuration)
    {
        SlaObjectives objectives = plan switch
        {
            "Enterprise" => new SlaObjectives
            {
                ApiAvailabilityPercent = 99.9, CriticalResponseMinutes = 15, HighResponseMinutes = 60,
                CriticalResolutionHours = 8, ResponsePercent = 99, EndpointReportingPercent = 99,
                CommandCompletionMinutes = 30
            },
            "Business" => new SlaObjectives
            {
                ApiAvailabilityPercent = 99.9, CriticalResponseMinutes = 30, HighResponseMinutes = 240,
                CriticalResolutionHours = 24, ResponsePercent = 98, EndpointReportingPercent = 97,
                CommandCompletionMinutes = 60
            },
            "Pro" => new SlaObjectives
            {
                ApiAvailabilityPercent = 99.5, CriticalResponseMinutes = 60, HighResponseMinutes = 480,
                CriticalResolutionHours = 48, ResponsePercent = 95, EndpointReportingPercent = 95,
                CommandCompletionMinutes = 120
            },
            _ => new SlaObjectives
            {
                ApiAvailabilityPercent = 99.0, CriticalResponseMinutes = 240, HighResponseMinutes = 1440,
                CriticalResolutionHours = 72, ResponsePercent = 90, EndpointReportingPercent = 90,
                CommandCompletionMinutes = 240
            }
        };

        // An override that is not a number in range is ignored: the plan default stands.
        objectives.ApiAvailabilityPercent = Override(configuration, "Sla:ApiAvailabilityPercent", objectives.ApiAvailabilityPercent, 0, 100);
        objectives.CriticalResponseMinutes = Override(configuration, "Sla:CriticalResponseMinutes", objectives.CriticalResponseMinutes, 1, 43200);
        objectives.HighResponseMinutes = Override(configuration, "Sla:HighResponseMinutes", objectives.HighResponseMinutes, 1, 43200);
        objectives.CriticalResolutionHours = Override(configuration, "Sla:CriticalResolutionHours", objectives.CriticalResolutionHours, 1, 8760);
        objectives.ResponsePercent = Override(configuration, "Sla:ResponsePercent", objectives.ResponsePercent, 0, 100);
        objectives.EndpointReportingPercent = Override(configuration, "Sla:EndpointReportingPercent", objectives.EndpointReportingPercent, 0, 100);
        objectives.HeartbeatMinutes = Override(configuration, "Sla:HeartbeatMinutes", objectives.HeartbeatMinutes, 1, 1440);
        objectives.CommandCompletionMinutes = Override(configuration, "Sla:CommandCompletionMinutes", objectives.CommandCompletionMinutes, 1, 43200);
        return objectives;
    }

    private static int Override(IConfiguration configuration, string key, int current, int min, int max) =>
        int.TryParse(configuration[key], NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) &&
        value >= min && value <= max
            ? value
            : current;

    private static double Override(IConfiguration configuration, string key, double current, double min, double max) =>
        double.TryParse(configuration[key], NumberStyles.Float, CultureInfo.InvariantCulture, out var value) &&
        value >= min && value <= max
            ? value
            : current;

    public async Task<SlaReportResponse> GetReportAsync(Guid organizationId, DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        // A period that ends in the past is judged as of its end, not as of now.
        var asOf = to > now ? now : to;

        var plan = await _db.Subscriptions.AsNoTracking()
            .Where(s => s.OrganizationId == organizationId)
            .Select(s => s.Plan)
            .FirstOrDefaultAsync(ct) ?? "Free";
        var objectives = For(plan, _configuration);

        var report = new SlaReportResponse
        {
            From = from,
            To = asOf,
            Plan = plan,
            Objectives = objectives
        };
        var results = report.Results;
        var breaches = new List<SlaBreach>();

        // ------------------------------- availability -------------------------------
        var (total, serverErrors) = _metrics.RequestTotals;
        double? availability = total > 0
            ? Math.Round(100d * (total - serverErrors) / total, 3, MidpointRounding.AwayFromZero)
            : null;
        results.Add(new SlaObjectiveResult
        {
            Key = "api_availability",
            Title = "API availability",
            Target = objectives.ApiAvailabilityPercent,
            Measured = availability,
            Met = availability is null ? null : availability >= objectives.ApiAvailabilityPercent - 0.0005,
            SampleSize = (int)Math.Min(total, int.MaxValue),
            Detail = total > 0
                ? $"{total} requests handled by this API process since " +
                  $"{MetricsRegistry.ProcessStartedAt.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)} UTC, " +
                  $"{serverErrors} of them server errors. A restart resets the count; the 30-day figure measured by Prometheus is " +
                  "becetti:api_request_success_ratio:30d."
                : "This API process has not handled a request yet."
        });

        // ------------------------------- alerts -------------------------------
        var alerts = await _db.Alerts.AsNoTracking()
            .Where(a => a.OrganizationId == organizationId && a.CreatedAt >= from && a.CreatedAt < to && a.Status != "Suppressed")
            .Select(a => new { a.Id, a.Severity, a.Title, a.CreatedAt, a.AcknowledgedAt, a.ResolvedAt })
            .ToListAsync(ct);

        foreach (var severity in new[] { "Critical", "High" })
        {
            var allowed = severity == "Critical" ? objectives.CriticalResponseMinutes : objectives.HighResponseMinutes;
            var sample = alerts.Where(a => string.Equals(a.Severity, severity, StringComparison.OrdinalIgnoreCase)).ToList();
            var within = 0;
            foreach (var alert in sample)
            {
                // An alert that was resolved without being acknowledged has still been answered.
                DateTimeOffset? answeredAt = alert.AcknowledgedAt ?? alert.ResolvedAt;
                if (answeredAt is DateTimeOffset response && response > asOf)
                    answeredAt = null;
                var answered = answeredAt is not null;
                var age = Minutes(answeredAt is DateTimeOffset answeredTime ? answeredTime - alert.CreatedAt : asOf - alert.CreatedAt);
                if (age <= allowed)
                {
                    within++;
                    continue;
                }

                breaches.Add(new SlaBreach
                {
                    Kind = "alert_response",
                    Subject = alert.Title,
                    AlertId = alert.Id,
                    Severity = severity,
                    Since = alert.CreatedAt,
                    AgeMinutes = Math.Round(age, 1),
                    AllowedMinutes = allowed,
                    Open = !answered,
                    Detail = answered ? "Answered late." : "No response yet."
                });
            }

            results.Add(Percent(
                $"alert_response_{severity.ToLowerInvariant()}",
                $"{severity} alerts answered within {allowed} minutes",
                objectives.ResponsePercent,
                within,
                sample.Count,
                "An alert that is still waiting counts as answered only while it is inside its time limit."));
        }

        var critical = alerts.Where(a => string.Equals(a.Severity, "Critical", StringComparison.OrdinalIgnoreCase)).ToList();
        var resolutionMinutes = objectives.CriticalResolutionHours * 60d;
        var resolvedInTime = 0;
        foreach (var alert in critical)
        {
            DateTimeOffset? resolvedAt = alert.ResolvedAt;
            if (resolvedAt is DateTimeOffset resolution && resolution > asOf)
                resolvedAt = null;
            var resolved = resolvedAt is not null;
            var age = Minutes(resolvedAt is DateTimeOffset resolvedTime ? resolvedTime - alert.CreatedAt : asOf - alert.CreatedAt);
            if (age <= resolutionMinutes)
            {
                resolvedInTime++;
                continue;
            }

            breaches.Add(new SlaBreach
            {
                Kind = "alert_resolution",
                Subject = alert.Title,
                AlertId = alert.Id,
                Severity = "Critical",
                Since = alert.CreatedAt,
                AgeMinutes = Math.Round(age, 1),
                AllowedMinutes = resolutionMinutes,
                Open = !resolved,
                Detail = resolved ? "Resolved late." : "Still open."
            });
        }

        results.Add(Percent(
            "alert_resolution_critical",
            $"Critical alerts resolved within {objectives.CriticalResolutionHours} hours",
            objectives.ResponsePercent,
            resolvedInTime,
            critical.Count,
            "An alert that is still open counts as resolved only while it is inside its time limit."));

        // ------------------------------- endpoints -------------------------------
        var devices = await _db.Devices.AsNoTracking()
            .Where(d => d.OrganizationId == organizationId)
            .Select(d => new { d.Id, d.DeviceName, d.Enrolled, d.LastSeenAt })
            .ToListAsync(ct);
        var deviceNames = devices.ToDictionary(d => d.Id, d => d.DeviceName);
        var enrolled = devices.Where(d => d.Enrolled).ToList();
        var reportingSince = now.AddMinutes(-objectives.HeartbeatMinutes);
        var reporting = enrolled.Count(d => d.LastSeenAt >= reportingSince);

        results.Add(Percent(
            "endpoint_reporting",
            $"Endpoints reporting within {objectives.HeartbeatMinutes} minutes",
            objectives.EndpointReportingPercent,
            reporting,
            enrolled.Count,
            "Measured now: heartbeat history is not stored by the API (Prometheus keeps the history of becetti_devices)."));
        foreach (var device in enrolled.Where(d => d.LastSeenAt < reportingSince))
        {
            breaches.Add(new SlaBreach
            {
                Kind = "endpoint_offline",
                Subject = device.DeviceName,
                DeviceRecordId = device.Id,
                Since = device.LastSeenAt,
                AgeMinutes = Math.Round(Minutes(now - device.LastSeenAt), 1),
                AllowedMinutes = objectives.HeartbeatMinutes,
                Open = true,
                Detail = "No heartbeat."
            });
        }

        // ------------------------------- commands -------------------------------
        var commands = await _db.RemoteCommands.AsNoTracking()
            .Where(c => c.OrganizationId == organizationId && c.CreatedAt >= from && c.CreatedAt < to && c.Status != "Cancelled")
            .Select(c => new { c.Id, c.Type, c.Status, c.DeviceRecordId, c.CreatedAt, c.CompletedAt, c.ExpiresAt })
            .ToListAsync(ct);
        var completedInTime = 0;
        foreach (var command in commands)
        {
            DateTimeOffset? completedAt = command.CompletedAt;
            if (completedAt is DateTimeOffset completion && completion > asOf)
                completedAt = null;
            var done = command.Status == "Completed" && completedAt is not null;
            var failed = command.Status is "Failed" or "Expired" ||
                         (command.Status == "Pending" && command.ExpiresAt <= asOf);
            var age = Minutes(completedAt is DateTimeOffset finished ? finished - command.CreatedAt : asOf - command.CreatedAt);
            if (!failed && age <= objectives.CommandCompletionMinutes)
            {
                completedInTime++;
                continue;
            }

            breaches.Add(new SlaBreach
            {
                Kind = "command_completion",
                Subject = deviceNames.TryGetValue(command.DeviceRecordId, out var name)
                    ? $"{command.Type} on {name}"
                    : $"{command.Type} command",
                DeviceRecordId = command.DeviceRecordId,
                Since = command.CreatedAt,
                AgeMinutes = Math.Round(age, 1),
                AllowedMinutes = objectives.CommandCompletionMinutes,
                Open = !done && !failed,
                Detail = done ? "Completed late." : failed ? $"Ended as {command.Status}." : "Not completed yet."
            });
        }

        results.Add(Percent(
            "command_completion",
            $"Response commands completed within {objectives.CommandCompletionMinutes} minutes",
            objectives.ResponsePercent,
            completedInTime,
            commands.Count,
            "A command that failed or expired never counts as completed."));

        report.BreachCount = breaches.Count;
        report.Breaches = breaches
            .OrderByDescending(b => b.Open)
            .ThenBy(b => b.Since)
            .Take(MaxBreaches)
            .ToList();
        report.Compliant = results.All(r => r.Met != false);
        return report;
    }

    private static double Minutes(TimeSpan span) => span.TotalMinutes < 0 ? 0 : span.TotalMinutes;

    private static SlaObjectiveResult Percent(string key, string title, double target, int within, int sample, string detail)
    {
        double? measured = sample > 0
            ? Math.Round(100d * within / sample, 2, MidpointRounding.AwayFromZero)
            : null;
        return new SlaObjectiveResult
        {
            Key = key,
            Title = title,
            Target = target,
            Measured = measured,
            Met = measured is null ? null : measured >= target - 0.005,
            SampleSize = sample,
            Detail = sample > 0 ? $"{within} of {sample} within the target. {detail}" : $"Nothing measured in this period. {detail}"
        };
    }
}
