using System.Text.Json;
using System.Text.RegularExpressions;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Services;

/// <summary>
/// Telemetry ingest, alert creation and posture storage.
/// Nothing here is inferred or synthesised: every row originates from an event or a measurement
/// that an enrolled endpoint actually uploaded.
/// </summary>
public sealed class TelemetryService
{
    private static readonly string[] Severities = { "Info", "Low", "Medium", "High", "Critical" };
    private static readonly Regex EventTypePattern = new("^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$", RegexOptions.Compiled);
    private static readonly Regex Sha256Pattern = new("^[0-9a-fA-F]{64}$", RegexOptions.Compiled);
    private static readonly Regex MitrePattern = new("^T[0-9]{4}(\\.[0-9]{3})?$", RegexOptions.Compiled);
    private static readonly JsonSerializerOptions Compact = new() { WriteIndented = false };

    private readonly AppDbContext _db;
    private readonly RemoteCommandService _commands;
    private readonly ConnectorService _connectors;

    public TelemetryService(AppDbContext db, RemoteCommandService commands, ConnectorService connectors)
    {
        _db = db;
        _commands = commands;
        _connectors = connectors;
    }

    public static int SeverityRank(string? severity) => severity is null ? -1 : Array.IndexOf(Severities, severity);

    public static string? NormalizeSeverity(string? severity) =>
        Severities.FirstOrDefault(s => string.Equals(s, severity, StringComparison.OrdinalIgnoreCase));

    public async Task<TelemetryBatchResponse> IngestAsync(Device device, TelemetryBatchRequest request, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var response = new TelemetryBatchResponse();
        var inputs = request.Events;

        var rules = await _db.AutomationRules.AsNoTracking()
            .Where(r => r.OrganizationId == device.OrganizationId && r.Enabled)
            .OrderBy(r => r.CreatedAt)
            .ToListAsync(ct);

        var keys = inputs
            .Where(i => !string.IsNullOrWhiteSpace(i.DedupeKey))
            .Select(i => i.DedupeKey!.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var seenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (keys.Count > 0)
        {
            var stored = await _db.TelemetryEvents.AsNoTracking()
                .Where(e => e.OrganizationId == device.OrganizationId && e.DeviceRecordId == device.Id &&
                            e.DedupeKey != null && keys.Contains(e.DedupeKey))
                .Select(e => e.DedupeKey!)
                .ToListAsync(ct);
            foreach (var key in stored)
                seenKeys.Add(key);
        }

        var sharingOptIn = await _db.Organizations.AsNoTracking()
            .Where(o => o.Id == device.OrganizationId)
            .Select(o => o.ThreatSharingOptIn)
            .FirstOrDefaultAsync(ct);

        var newEvents = new List<TelemetryEvent>();
        var newAlerts = new List<Alert>();
        var notifications = new List<TelemetryEvent>();
        var isolations = new List<(Guid EventId, string Reason)>();
        var shared = new List<(string Sha256, string Severity, string? Mitre)>();

        for (var index = 0; index < inputs.Count; index++)
        {
            var input = inputs[index];
            var error = Validate(input, now);
            if (error is not null)
            {
                response.Rejected++;
                response.Errors.Add($"events[{index}]: {error}");
                continue;
            }

            var dedupeKey = string.IsNullOrWhiteSpace(input.DedupeKey) ? null : input.DedupeKey.Trim();
            if (dedupeKey is not null && !seenKeys.Add(dedupeKey))
            {
                response.Duplicates++;
                continue;
            }

            var severity = NormalizeSeverity(input.Severity)!;
            var entity = new TelemetryEvent
            {
                OrganizationId = device.OrganizationId,
                DeviceRecordId = device.Id,
                EventType = input.EventType.Trim(),
                Severity = severity,
                Title = input.Title.Trim(),
                Detail = input.Detail,
                MitreTechnique = input.MitreTechnique?.ToUpperInvariant(),
                Sha256 = input.Sha256?.ToLowerInvariant(),
                DedupeKey = dedupeKey,
                OccurredAt = input.OccurredAt,
                ReceivedAt = now
            };
            newEvents.Add(entity);
            response.Accepted++;

            var rank = SeverityRank(severity);
            Alert? alert = null;
            if (rank >= SeverityRank("High"))
                alert = NewAlert(entity, "builtin.severity", now);

            foreach (var rule in rules)
            {
                if (!Matches(rule, entity, rank))
                    continue;

                switch (rule.Action)
                {
                    case "Alert":
                    case "AlertAndIsolate":
                        alert ??= NewAlert(entity, "rule:" + rule.Id, now);
                        if (rule.Action == "AlertAndIsolate")
                            isolations.Add((entity.Id, $"Automation rule '{rule.Name}'."));
                        break;
                    case "Isolate":
                        isolations.Add((entity.Id, $"Automation rule '{rule.Name}'."));
                        break;
                    case "Notify":
                        notifications.Add(entity);
                        break;
                }
            }

            if (alert is not null)
                newAlerts.Add(alert);

            if (sharingOptIn && entity.Sha256 is not null && rank >= SeverityRank("High"))
                shared.Add((entity.Sha256, severity, entity.MitreTechnique));
        }

        if (newEvents.Count > 0)
            _db.TelemetryEvents.AddRange(newEvents);
        if (newAlerts.Count > 0)
            _db.Alerts.AddRange(newAlerts);
        if (newEvents.Count > 0)
            await _db.SaveChangesAsync(ct);

        foreach (var alert in newAlerts)
        {
            response.AlertIds.Add(alert.Id);
            await _connectors.EnqueueForAlertAsync(alert, ct);
        }

        foreach (var telemetryEvent in notifications)
            await _connectors.EnqueueForEventAsync(telemetryEvent, device, ct);

        foreach (var (eventId, reason) in isolations)
        {
            var parameters = JsonSerializer.Serialize(new { reason, eventId }, Compact);
            var result = await _commands.CreateSystemCommandAsync(device, "Isolate", parameters, $"auto-isolate:{eventId}", ct);
            if (result.Command is null)
                response.Warnings.Add($"An automation rule asked to isolate the device, but the command was not issued: {result.Error}");
        }

        await ShareIndicatorsAsync(shared, ct);

        response.AlertsCreated = newAlerts.Count;
        return response;
    }

    public async Task<PostureResponse> ReportPostureAsync(Device device, PostureReportRequest request, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var posture = await _db.DevicePostures.FirstOrDefaultAsync(p => p.DeviceRecordId == device.Id, ct);
        if (posture is null)
        {
            posture = new DevicePosture { OrganizationId = device.OrganizationId, DeviceRecordId = device.Id };
            _db.DevicePostures.Add(posture);
        }

        posture.ReportedAt = now;
        posture.OsVersion = request.OsVersion;
        posture.AppVersion = request.AppVersion;
        posture.AntivirusEnabled = request.AntivirusEnabled;
        posture.RealTimeProtection = request.RealTimeProtection;
        posture.FirewallEnabled = request.FirewallEnabled;
        posture.BitLockerEnabled = request.BitLockerEnabled;
        posture.SecureBootEnabled = request.SecureBootEnabled;
        posture.TpmReady = request.TpmReady;
        posture.AutoUpdateEnabled = request.AutoUpdateEnabled;
        posture.SecurityScore = request.SecurityScore;
        posture.HardeningScore = request.HardeningScore;
        posture.ComplianceScore = request.ComplianceScore;
        posture.PrivacyScore = request.PrivacyScore;
        posture.YaraVersion = request.YaraVersion;
        posture.YaraRuleCount = request.YaraRuleCount;
        posture.Isolated = request.Isolated;
        posture.LastScanUtc = request.LastScanUtc;

        string? details = null;
        if (request.Details is { } extra && extra.ValueKind == JsonValueKind.Object)
        {
            details = JsonSerializer.Serialize(extra, Compact);
            if (details.Length > 8000)
                details = details[..8000];
        }
        posture.DetailsJson = details;

        // Snapshot of the alert queue at report time (the console also counts live).
        posture.OpenAlertCount = await _db.Alerts.CountAsync(
            a => a.DeviceRecordId == device.Id && (a.Status == "New" || a.Status == "Acknowledged"), ct);

        device.Isolated = request.Isolated;
        if (!string.IsNullOrWhiteSpace(request.AppVersion))
            device.AppVersion = request.AppVersion.Trim();
        device.LastSeenAt = now;

        await _db.SaveChangesAsync(ct);
        return ToResponse(posture);
    }

    public static PostureResponse ToResponse(DevicePosture posture) => new()
    {
        ReportedAt = posture.ReportedAt,
        OsVersion = posture.OsVersion,
        AppVersion = posture.AppVersion,
        AntivirusEnabled = posture.AntivirusEnabled,
        RealTimeProtection = posture.RealTimeProtection,
        FirewallEnabled = posture.FirewallEnabled,
        BitLockerEnabled = posture.BitLockerEnabled,
        SecureBootEnabled = posture.SecureBootEnabled,
        TpmReady = posture.TpmReady,
        AutoUpdateEnabled = posture.AutoUpdateEnabled,
        SecurityScore = posture.SecurityScore,
        HardeningScore = posture.HardeningScore,
        ComplianceScore = posture.ComplianceScore,
        PrivacyScore = posture.PrivacyScore,
        YaraVersion = posture.YaraVersion,
        YaraRuleCount = posture.YaraRuleCount,
        Isolated = posture.Isolated,
        LastScanUtc = posture.LastScanUtc,
        OpenAlertCount = posture.OpenAlertCount
    };

    private static Alert NewAlert(TelemetryEvent telemetryEvent, string ruleId, DateTimeOffset now) => new()
    {
        OrganizationId = telemetryEvent.OrganizationId,
        DeviceRecordId = telemetryEvent.DeviceRecordId,
        TelemetryEventId = telemetryEvent.Id,
        RuleId = ruleId,
        Severity = telemetryEvent.Severity,
        Status = "New",
        Title = telemetryEvent.Title,
        Detail = telemetryEvent.Detail,
        MitreTechnique = telemetryEvent.MitreTechnique,
        Sha256 = telemetryEvent.Sha256,
        CreatedAt = now
    };

    /// <summary>
    /// The (hash, tenant) pairs that the Threat Cloud may count: only tenants that opted in.
    /// A tenant that never shared - or that later withdrew - is not part of any count.
    /// </summary>
    private async Task<List<(string Sha256, Guid OrganizationId)>> OptedInSightingsAsync(List<string> hashes, CancellationToken ct)
    {
        var rows = await (from e in _db.TelemetryEvents.AsNoTracking()
                          join o in _db.Organizations.AsNoTracking() on e.OrganizationId equals o.Id
                          where e.Sha256 != null && hashes.Contains(e.Sha256) && o.ThreatSharingOptIn
                          select new { e.Sha256, e.OrganizationId })
            .Distinct()
            .ToListAsync(ct);
        return rows.Select(r => (r.Sha256!, r.OrganizationId)).ToList();
    }

    /// <summary>
    /// Re-counts every indicator that a tenant's events contributed to. Called when the tenant
    /// withdraws from the Threat Cloud so its sightings stop counting immediately.
    /// </summary>
    public async Task<int> RecomputeSourceCountsAsync(Guid organizationId, CancellationToken ct)
    {
        var hashes = await _db.TelemetryEvents.AsNoTracking()
            .Where(e => e.OrganizationId == organizationId && e.Sha256 != null)
            .Select(e => e.Sha256!)
            .Distinct()
            .ToListAsync(ct);

        var updated = 0;
        for (var offset = 0; offset < hashes.Count; offset += 500)
        {
            var batch = hashes.Skip(offset).Take(500).ToList();
            var indicators = await _db.ThreatIndicators
                .Where(i => i.Type == "Sha256" && batch.Contains(i.Value))
                .ToListAsync(ct);
            if (indicators.Count == 0)
                continue;

            var pairs = await OptedInSightingsAsync(batch, ct);
            var counts = pairs
                .GroupBy(p => p.Sha256, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.Select(x => x.OrganizationId).Distinct().Count(), StringComparer.OrdinalIgnoreCase);

            foreach (var indicator in indicators)
            {
                if (counts.TryGetValue(indicator.Value, out var count) && indicator.SourceCount != count)
                {
                    indicator.SourceCount = count;
                    updated++;
                }
            }
        }

        if (updated > 0)
            await _db.SaveChangesAsync(ct);
        return updated;
    }

    private static bool Matches(AutomationRule rule, TelemetryEvent telemetryEvent, int rank)
    {
        if (!string.IsNullOrWhiteSpace(rule.EventType) &&
            !string.Equals(rule.EventType, telemetryEvent.EventType, StringComparison.OrdinalIgnoreCase))
            return false;
        if (rank < SeverityRank(rule.MinSeverity))
            return false;
        if (!string.IsNullOrWhiteSpace(rule.TitleContains) &&
            telemetryEvent.Title.IndexOf(rule.TitleContains, StringComparison.OrdinalIgnoreCase) < 0)
            return false;
        return true;
    }

    private static string? Validate(TelemetryEventInput input, DateTimeOffset now)
    {
        if (string.IsNullOrWhiteSpace(input.EventType) || !EventTypePattern.IsMatch(input.EventType.Trim()))
            return "eventType must match ^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$.";
        if (NormalizeSeverity(input.Severity) is null)
            return "severity must be one of Info, Low, Medium, High, Critical.";
        if (string.IsNullOrWhiteSpace(input.Title))
            return "title is required.";
        if (input.Sha256 is not null && !Sha256Pattern.IsMatch(input.Sha256))
            return "sha256 must be 64 hexadecimal characters.";
        if (input.MitreTechnique is not null && !MitrePattern.IsMatch(input.MitreTechnique))
            return "mitreTechnique must look like T1059 or T1059.001.";
        if (input.OccurredAt == default)
            return "occurredAt is required.";
        if (input.OccurredAt > now.AddMinutes(5))
            return "occurredAt is more than 5 minutes in the future.";
        if (input.OccurredAt < now.AddDays(-30))
            return "occurredAt is older than 30 days.";
        return null;
    }

    /// <summary>
    /// Threat Cloud: an opted-in tenant contributes anonymous sightings of a hash. Which tenant
    /// reported what is never stored with the indicator; only the number of distinct tenants is.
    /// </summary>
    private async Task ShareIndicatorsAsync(List<(string Sha256, string Severity, string? Mitre)> shared, CancellationToken ct)
    {
        if (shared.Count == 0)
            return;

        var now = DateTimeOffset.UtcNow;
        var hashes = shared.Select(s => s.Sha256).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var existing = await _db.ThreatIndicators
            .Where(i => i.Type == "Sha256" && hashes.Contains(i.Value))
            .ToListAsync(ct);
        var byHash = existing.ToDictionary(i => i.Value, StringComparer.OrdinalIgnoreCase);

        foreach (var item in shared)
        {
            if (!byHash.TryGetValue(item.Sha256, out var indicator))
            {
                indicator = new ThreatIndicator
                {
                    Type = "Sha256",
                    Value = item.Sha256,
                    Severity = item.Severity,
                    MitreTechnique = item.Mitre,
                    FirstSeenAt = now,
                    LastSeenAt = now
                };
                _db.ThreatIndicators.Add(indicator);
                byHash[item.Sha256] = indicator;
            }

            indicator.Sightings++;
            indicator.LastSeenAt = now;
            if (SeverityRank(item.Severity) > SeverityRank(indicator.Severity))
                indicator.Severity = item.Severity;
            indicator.MitreTechnique ??= item.Mitre;
        }

        await _db.SaveChangesAsync(ct);

        var pairs = await OptedInSightingsAsync(hashes, ct);
        var counts = pairs
            .GroupBy(p => p.Sha256!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

        foreach (var indicator in byHash.Values)
        {
            if (counts.TryGetValue(indicator.Value, out var count))
                indicator.SourceCount = count;
        }

        await _db.SaveChangesAsync(ct);
    }
}
