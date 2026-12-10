using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Services;

public sealed class EvidenceControlRow
{
    public string CheckId { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;

    /// <summary>Pass | Fail | NotMeasured.</summary>
    public string Status { get; set; } = "NotMeasured";

    /// <summary>What was observed (the measured value), never an assumption.</summary>
    public string Observed { get; set; } = string.Empty;

    public DateTimeOffset? MeasuredAt { get; set; }
    public Guid? DeviceRecordId { get; set; }
    public string? DeviceName { get; set; }

    /// <summary>Where the value comes from (table/column or agent report).</summary>
    public string EvidenceSource { get; set; } = string.Empty;

    public string? Limitation { get; set; }
    public List<string> References { get; set; } = new();
}

public sealed class EvidenceControlSummary
{
    public string CheckId { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public int Pass { get; set; }
    public int Fail { get; set; }
    public int NotMeasured { get; set; }
    public List<string> References { get; set; } = new();
}

public sealed class EvidenceReport
{
    public string Schema { get; set; } = "becetti.evidence/v1";
    public Guid OrganizationId { get; set; }
    public string OrganizationName { get; set; } = string.Empty;
    public string Framework { get; set; } = string.Empty;
    public string Scope { get; set; } = "tenant";
    public Guid? DeviceRecordId { get; set; }
    public DateTimeOffset GeneratedAt { get; set; }
    public int Score { get; set; }
    public int PassCount { get; set; }
    public int FailCount { get; set; }
    public int NotMeasuredCount { get; set; }
    public int DeviceCount { get; set; }
    public List<EvidenceControlSummary> Controls { get; set; } = new();
    public List<EvidenceControlRow> Rows { get; set; } = new();
    public List<string> Limitations { get; set; } = new();
    public string Disclaimer { get; set; } = string.Empty;
}

public sealed class EvidenceVerification
{
    public bool Sha256Matches { get; set; }
    public bool SigningConfigured { get; set; }
    public bool SignatureValid { get; set; }
    public bool ChainIntact { get; set; }
    public string? PublicKey { get; set; }
    public string? KeyId { get; set; }
    public string? Note { get; set; }
}

/// <summary>
/// Builds compliance evidence from values the product actually measured: the endpoint posture
/// reports, the last check-in, the policy the endpoint confirmed, patch results and telemetry
/// activity. Every row names its source and, where something could not be measured, says so.
/// A bundle is hashed, signed and chained to the previous bundle of the tenant; it states which
/// controls were checked and never claims a certification.
/// </summary>
public sealed class ComplianceEvidenceService
{
    public const string PayloadVersion = "BECETTI-EVIDENCE-V1";
    private const int MaxDevicesPerBundle = 200;

    private static readonly JsonSerializerOptions Canonical = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false
    };

    private readonly AppDbContext _db;
    private readonly CommandSigner _signer;
    private readonly PolicyService _policies;

    public ComplianceEvidenceService(AppDbContext db, CommandSigner signer, PolicyService policies)
    {
        _db = db;
        _signer = signer;
        _policies = policies;
    }

    private sealed record CheckDefinition(
        string Id,
        string Title,
        string Source,
        string[] References,
        string? FixedLimitation = null);

    private static readonly CheckDefinition[] Checks =
    {
        new("endpoint-protection", "Malware protection is enabled", "DevicePostures.AntivirusEnabled (endpoint posture report)",
            new[] { "CIS v8 Control 10 (Malware Defenses)", "ISO/IEC 27001:2022 A.8.7" }),
        new("real-time-protection", "Real-time malware protection is enabled", "DevicePostures.RealTimeProtection (endpoint posture report)",
            new[] { "CIS v8 Control 10 (Malware Defenses)", "ISO/IEC 27001:2022 A.8.7" }),
        new("firewall", "Host firewall is enabled", "DevicePostures.FirewallEnabled (endpoint posture report)",
            new[] { "CIS v8 Control 4 (Secure Configuration)", "ISO/IEC 27001:2022 A.8.20" }),
        new("disk-encryption", "Fixed drives are encrypted", "DevicePostures.BitLockerEnabled (endpoint posture report)",
            new[] { "CIS v8 Control 3 (Data Protection)", "ISO/IEC 27001:2022 A.8.24" }),
        new("secure-boot", "Secure Boot is enabled", "DevicePostures.SecureBootEnabled (endpoint posture report)",
            new[] { "CIS v8 Control 4 (Secure Configuration)", "ISO/IEC 27001:2022 A.8.9" }),
        new("tpm", "A trusted platform module is ready", "DevicePostures.TpmReady (endpoint posture report)",
            new[] { "CIS v8 Control 4 (Secure Configuration)", "ISO/IEC 27001:2022 A.8.9" }),
        new("automatic-updates", "Automatic updates are enabled", "DevicePostures.AutoUpdateEnabled (endpoint posture report)",
            new[] { "CIS v8 Controls 2 and 7", "ISO/IEC 27001:2022 A.8.8" }),
        new("agent-current", "The endpoint checked in during the last 7 days", "Devices.LastSeenAt (agent heartbeat)",
            new[] { "CIS v8 Control 1 (Inventory of Enterprise Assets)" }),
        new("central-policy", "The endpoint applied the current central policy", "Devices.AppliedPolicyVersion vs. the effective policy version",
            new[] { "CIS v8 Control 4 (Secure Configuration)", "ISO/IEC 27001:2022 A.8.9" }),
        new("patch-compliance", "No patch installation failed in the last 30 days", "PatchResults (endpoint reports)",
            new[] { "CIS v8 Control 7 (Continuous Vulnerability Management)", "ISO/IEC 27001:2022 A.8.8" }),
        new("telemetry-flow", "Security telemetry was received in the last 30 days", "TelemetryEvents (agent upload)",
            new[] { "CIS v8 Control 8 (Audit Log Management)" }),
        new("identity-mfa", "Multi-factor authentication for console users", "Users.MfaEnabled (console accounts of the organization)",
            new[] { "CIS v8 Control 6 (Access Control Management)", "ISO/IEC 27001:2022 A.8.5" }),
        new("data-loss-prevention", "Clipboard data loss prevention is enforced", "effective central policy (DlpClipboardInspection) and the version the endpoint applied",
            new[] { "CIS v8 Control 3 (Data Protection)", "ISO/IEC 27001:2022 A.8.12" })
    };

    public static string CanonicalPayload(Guid organizationId, string framework, DateTimeOffset generatedAt, string sha256, string? previousHash) =>
        string.Join(
            "\n",
            PayloadVersion,
            organizationId.ToString("D"),
            framework,
            generatedAt.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture),
            sha256,
            previousHash ?? string.Empty);

    public static EvidenceReport ReadReport(string json) =>
        JsonSerializer.Deserialize<EvidenceReport>(json, Canonical) ?? new EvidenceReport();

    public static string Hash(string reportJson) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(reportJson))).ToLowerInvariant();

    public async Task<ComplianceEvidence> GenerateAsync(Guid organizationId, string framework, Guid? deviceRecordId, CancellationToken ct)
    {
        var organization = await _db.Organizations.AsNoTracking().FirstOrDefaultAsync(o => o.Id == organizationId, ct)
            ?? throw new InvalidOperationException("The organization does not exist.");

        var deviceQuery = _db.Devices.AsNoTracking().Where(d => d.OrganizationId == organizationId);
        if (deviceRecordId is Guid only)
            deviceQuery = deviceQuery.Where(d => d.Id == only);
        var allDevices = await deviceQuery.OrderBy(d => d.DeviceName).ToListAsync(ct);
        if (deviceRecordId is Guid && allDevices.Count == 0)
            throw new InvalidOperationException("The device does not belong to this organization.");

        var devices = allDevices.Take(MaxDevicesPerBundle).ToList();
        var deviceIds = devices.Select(d => d.Id).ToList();
        var now = DateTimeOffset.UtcNow;

        // Bundles form a per-tenant chain, so their timestamps must be strictly increasing even
        // when two are generated within the same clock tick.
        var latest = await _db.ComplianceEvidence.AsNoTracking()
            .Where(e => e.OrganizationId == organizationId)
            .OrderByDescending(e => e.GeneratedAt)
            .Select(e => new { e.GeneratedAt, e.Sha256 })
            .FirstOrDefaultAsync(ct);
        var generatedAt = DateTimeOffset.FromUnixTimeMilliseconds(now.ToUnixTimeMilliseconds());
        if (latest is not null && generatedAt <= latest.GeneratedAt)
            generatedAt = latest.GeneratedAt.AddTicks(10);

        var postures = await _db.DevicePostures.AsNoTracking()
            .Where(p => deviceIds.Contains(p.DeviceRecordId))
            .ToDictionaryAsync(p => p.DeviceRecordId, ct);
        var telemetrySince = now.AddDays(-30);
        var activeDevices = await _db.TelemetryEvents.AsNoTracking()
            .Where(e => e.OrganizationId == organizationId && deviceIds.Contains(e.DeviceRecordId) && e.OccurredAt >= telemetrySince)
            .Select(e => e.DeviceRecordId)
            .Distinct()
            .ToListAsync(ct);
        var failedPatches = await _db.PatchResults.AsNoTracking()
            .Where(r => r.OrganizationId == organizationId && deviceIds.Contains(r.DeviceRecordId) &&
                        r.Status == "Failed" && r.ReportedAt >= telemetrySince)
            .Select(r => r.DeviceRecordId)
            .Distinct()
            .ToListAsync(ct);

        // Console users of the organization: the same measurement applies to every endpoint row.
        var memberIds = await _db.OrganizationMemberships.AsNoTracking()
            .Where(m => m.OrganizationId == organizationId)
            .Select(m => m.UserId)
            .Distinct()
            .ToListAsync(ct);
        var mfaEnabled = await _db.Users.AsNoTracking()
            .CountAsync(u => memberIds.Contains(u.Id) && u.MfaEnabled, ct);

        var assignments = await _db.DevicePolicyAssignments.AsNoTracking()
            .Where(a => a.OrganizationId == organizationId)
            .ToListAsync(ct);
        var memberships = await _db.DeviceGroupMembers.AsNoTracking()
            .Where(m => deviceIds.Contains(m.DeviceRecordId))
            .ToListAsync(ct);
        var policies = await _db.DevicePolicies.AsNoTracking()
            .Where(p => p.OrganizationId == organizationId)
            .ToDictionaryAsync(p => p.Id, ct);

        var report = new EvidenceReport
        {
            OrganizationId = organizationId,
            OrganizationName = organization.Name,
            Framework = framework,
            Scope = deviceRecordId is null ? "tenant" : "device",
            DeviceRecordId = deviceRecordId,
            GeneratedAt = generatedAt,
            DeviceCount = devices.Count,
            Disclaimer = "This bundle lists the controls that were checked and the values observed on the listed endpoints at the " +
                         "stated time. It is not a certification, an attestation or a legal opinion, and it does not state that the " +
                         "organization complies with any standard. Control references are informational cross-references; verify them " +
                         "against the current text of each framework."
        };

        foreach (var device in devices)
        {
            postures.TryGetValue(device.Id, out var posture);
            var groupIds = memberships.Where(m => m.DeviceRecordId == device.Id).Select(m => m.GroupId).ToList();
            var effective = PolicyService.Resolve(organizationId, device.Id, groupIds, assignments, policies);

            foreach (var check in Checks)
            {
                var row = Evaluate(check, device, posture, effective, activeDevices.Contains(device.Id), failedPatches.Contains(device.Id),
                    mfaEnabled, memberIds.Count, now);
                report.Rows.Add(row);
            }
        }

        foreach (var check in Checks)
        {
            var rows = report.Rows.Where(r => r.CheckId == check.Id).ToList();
            report.Controls.Add(new EvidenceControlSummary
            {
                CheckId = check.Id,
                Title = check.Title,
                Pass = rows.Count(r => r.Status == "Pass"),
                Fail = rows.Count(r => r.Status == "Fail"),
                NotMeasured = rows.Count(r => r.Status == "NotMeasured"),
                References = check.References.ToList()
            });
        }

        report.PassCount = report.Rows.Count(r => r.Status == "Pass");
        report.FailCount = report.Rows.Count(r => r.Status == "Fail");
        report.NotMeasuredCount = report.Rows.Count(r => r.Status == "NotMeasured");
        report.Score = report.PassCount + report.FailCount == 0
            ? 0
            : (int)Math.Round(100.0 * report.PassCount / (report.PassCount + report.FailCount));

        report.Limitations.Add("Values are point-in-time observations reported by the endpoint agent; a control can change after the report was generated.");
        report.Limitations.Add("A check marked NotMeasured means the product has no measurement for it; it is not a pass.");
        if (allDevices.Count > devices.Count)
            report.Limitations.Add($"Only the first {devices.Count} of {allDevices.Count} devices are included in this bundle.");
        if (devices.Count == 0)
            report.Limitations.Add("No enrolled endpoint was in scope, so no control could be evaluated.");
        if (!_signer.IsConfigured)
            report.Limitations.Add("The server signing key is not configured, so this bundle is hashed but not signed.");

        var json = JsonSerializer.Serialize(report, Canonical);
        var previous = latest?.Sha256;

        var evidence = new ComplianceEvidence
        {
            OrganizationId = organizationId,
            DeviceRecordId = deviceRecordId,
            Framework = framework,
            GeneratedAt = report.GeneratedAt,
            Score = report.Score,
            PassCount = report.PassCount,
            FailCount = report.FailCount,
            ReportJson = json,
            Sha256 = Hash(json),
            PreviousHash = previous
        };

        if (_signer.IsConfigured)
        {
            evidence.KeyId = _signer.KeyId;
            evidence.Signature = _signer.Sign(CanonicalPayload(
                evidence.OrganizationId, evidence.Framework, evidence.GeneratedAt, evidence.Sha256, evidence.PreviousHash));
        }

        _db.ComplianceEvidence.Add(evidence);
        await _db.SaveChangesAsync(ct);
        return evidence;
    }

    /// <summary>Re-hashes the stored report, verifies the signature and checks the chain link.</summary>
    public async Task<EvidenceVerification> VerifyAsync(ComplianceEvidence evidence, CancellationToken ct)
    {
        var result = new EvidenceVerification
        {
            Sha256Matches = string.Equals(Hash(evidence.ReportJson), evidence.Sha256, StringComparison.OrdinalIgnoreCase),
            SigningConfigured = _signer.IsConfigured,
            PublicKey = _signer.PublicKey,
            KeyId = evidence.KeyId
        };

        if (evidence.Signature is null || !_signer.IsConfigured)
        {
            result.Note = "The bundle is not signed (the server signing key was not configured when it was generated).";
        }
        else
        {
            result.SignatureValid = CommandSigner.Verify(
                CanonicalPayload(evidence.OrganizationId, evidence.Framework, evidence.GeneratedAt, evidence.Sha256, evidence.PreviousHash),
                evidence.Signature,
                _signer.PublicKey!);
        }

        var expectedPrevious = await _db.ComplianceEvidence.AsNoTracking()
            .Where(e => e.OrganizationId == evidence.OrganizationId && e.GeneratedAt < evidence.GeneratedAt)
            .OrderByDescending(e => e.GeneratedAt)
            .Select(e => e.Sha256)
            .FirstOrDefaultAsync(ct);
        result.ChainIntact = string.Equals(expectedPrevious ?? string.Empty, evidence.PreviousHash ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        return result;
    }

    public EvidenceResponse ToResponse(ComplianceEvidence evidence, EvidenceVerification verification) => new()
    {
        Id = evidence.Id,
        OrganizationId = evidence.OrganizationId,
        DeviceRecordId = evidence.DeviceRecordId,
        Framework = evidence.Framework,
        GeneratedAt = evidence.GeneratedAt,
        Score = evidence.Score,
        PassCount = evidence.PassCount,
        FailCount = evidence.FailCount,
        NotMeasuredCount = ReadReport(evidence.ReportJson).NotMeasuredCount,
        Sha256 = evidence.Sha256,
        Signature = evidence.Signature,
        KeyId = evidence.KeyId,
        PreviousHash = evidence.PreviousHash,
        IntegrityVerified = verification.Sha256Matches && (verification.SignatureValid || !verification.SigningConfigured),
        IntegrityNote = verification.Note,
        Report = JsonSerializer.Deserialize<JsonElement>(evidence.ReportJson, Canonical)
    };

    public static byte[] ToPdf(ComplianceEvidence evidence)
    {
        var report = ReadReport(evidence.ReportJson);
        var lines = new List<string>
        {
            "BECETTI SECURITY - Compliance evidence bundle",
            $"Organization: {report.OrganizationName}",
            $"Framework: {report.Framework}    Scope: {report.Scope}    Devices: {report.DeviceCount}",
            $"Generated: {report.GeneratedAt:yyyy-MM-dd HH:mm:ss} UTC",
            $"Bundle SHA-256: {evidence.Sha256}",
            $"Signature: {(evidence.Signature is null ? "not signed" : "ECDSA P-256, key " + evidence.KeyId)}",
            $"Previous bundle: {evidence.PreviousHash ?? "(none)"}",
            $"Result: {report.PassCount} pass, {report.FailCount} fail, {report.NotMeasuredCount} not measured; score {report.Score}/100",
            string.Empty,
            "Summary by control",
            "Status counts are over the devices in scope. NotMeasured is not a pass."
        };

        foreach (var control in report.Controls)
            lines.Add($"  {control.CheckId,-24} pass {control.Pass,4}  fail {control.Fail,4}  not measured {control.NotMeasured,4}  - {control.Title}");

        lines.Add(string.Empty);
        lines.Add("Limitations");
        foreach (var limitation in report.Limitations)
            lines.Add("  - " + limitation);

        lines.Add(string.Empty);
        lines.Add("Observations");
        foreach (var row in report.Rows)
        {
            var who = row.DeviceName ?? "(tenant)";
            lines.Add($"  {who} | {row.CheckId} | {row.Status} | {row.Observed}");
            if (!string.IsNullOrWhiteSpace(row.Limitation))
                lines.Add($"      limitation: {row.Limitation}");
        }

        lines.Add(string.Empty);
        lines.Add(report.Disclaimer);
        return SimplePdfWriter.Write("BECETTI SECURITY compliance evidence", lines);
    }

    private static EvidenceControlRow Evaluate(
        CheckDefinition check,
        Device device,
        DevicePosture? posture,
        DevicePolicy? effectivePolicy,
        bool telemetryActive,
        bool patchFailed,
        int mfaEnabled,
        int memberCount,
        DateTimeOffset now)
    {
        var row = new EvidenceControlRow
        {
            CheckId = check.Id,
            Title = check.Title,
            DeviceRecordId = device.Id,
            DeviceName = device.DeviceName,
            EvidenceSource = check.Source,
            References = check.References.ToList(),
            Limitation = check.FixedLimitation
        };

        if (check.FixedLimitation is not null)
        {
            row.Status = "NotMeasured";
            row.Observed = "not measured";
            return row;
        }

        switch (check.Id)
        {
            case "agent-current":
                row.MeasuredAt = device.LastSeenAt;
                row.Status = device.LastSeenAt >= now.AddDays(-7) ? "Pass" : "Fail";
                row.Observed = $"last check-in {device.LastSeenAt:yyyy-MM-dd HH:mm:ss} UTC";
                return row;

            case "central-policy":
                if (effectivePolicy is null)
                {
                    row.Status = "NotMeasured";
                    row.Observed = "no central policy applies to this endpoint";
                    return row;
                }

                row.MeasuredAt = device.AppliedPolicyAt;
                row.Status = device.AppliedPolicyVersion == effectivePolicy.Version ? "Pass" : "Fail";
                row.Observed = device.AppliedPolicyVersion is null
                    ? $"policy v{effectivePolicy.Version} has not been acknowledged"
                    : $"applied v{device.AppliedPolicyVersion}, current v{effectivePolicy.Version}";
                return row;

            case "patch-compliance":
                row.Status = patchFailed ? "Fail" : "Pass";
                row.Observed = patchFailed ? "at least one patch installation failed in the last 30 days" : "no failed patch installation in the last 30 days";
                row.Limitation = "Only packages managed through BECETTI patch rings are covered.";
                return row;

            case "telemetry-flow":
                row.Status = telemetryActive ? "Pass" : "Fail";
                row.Observed = telemetryActive ? "events received in the last 30 days" : "no event received in the last 30 days";
                return row;

            case "identity-mfa":
                row.MeasuredAt = now;
                row.Limitation = "Covers the organization's console accounts only. Multi-factor authentication enforced by an identity provider is not measured.";
                if (memberCount == 0)
                {
                    row.Status = "NotMeasured";
                    row.Observed = "no console user is a member of this organization";
                    return row;
                }

                row.Status = mfaEnabled == memberCount ? "Pass" : "Fail";
                row.Observed = $"{mfaEnabled} of {memberCount} console user(s) have multi-factor authentication enabled";
                return row;

            case "data-loss-prevention":
                row.Limitation = "Only the clipboard channel is inspected. Removable media, cloud uploads and browser or AI-site " +
                                 "destinations are not inspected or blocked.";
                if (effectivePolicy is null)
                {
                    row.Status = "NotMeasured";
                    row.Observed = "no central policy applies to this endpoint";
                    return row;
                }

                row.MeasuredAt = device.AppliedPolicyAt;
                var settings = PolicyService.Deserialize(effectivePolicy.SettingsJson);
                if (settings.DlpClipboardInspection != true)
                {
                    row.Status = "Fail";
                    row.Observed = $"policy v{effectivePolicy.Version} does not enable clipboard inspection";
                    return row;
                }

                if (device.AppliedPolicyVersion != effectivePolicy.Version)
                {
                    row.Status = "Fail";
                    row.Observed = $"policy v{effectivePolicy.Version} enables clipboard inspection but the endpoint has not applied it" +
                                  (device.AppliedPolicyVersion is null ? string.Empty : $" (applied v{device.AppliedPolicyVersion})");
                    return row;
                }

                row.Status = "Pass";
                row.Observed = $"clipboard inspection is applied (policy v{effectivePolicy.Version}, " +
                              $"{settings.DlpClipboardAction ?? "Audit"} mode, detectors: " +
                              $"{(settings.DlpDetectors is { Count: > 0 } detectors ? string.Join(", ", detectors) : "none")})";
                return row;

            default:
                if (posture is null)
                {
                    row.Status = "NotMeasured";
                    row.Observed = "the endpoint has not reported posture";
                    return row;
                }

                var value = check.Id switch
                {
                    "endpoint-protection" => posture.AntivirusEnabled,
                    "real-time-protection" => posture.RealTimeProtection,
                    "firewall" => posture.FirewallEnabled,
                    "disk-encryption" => posture.BitLockerEnabled,
                    "secure-boot" => posture.SecureBootEnabled,
                    "tpm" => posture.TpmReady,
                    "automatic-updates" => posture.AutoUpdateEnabled,
                    _ => null
                };
                row.MeasuredAt = posture.ReportedAt;
                if (value is null)
                {
                    row.Status = "NotMeasured";
                    row.Observed = "the endpoint could not measure this value";
                    return row;
                }

                row.Status = value.Value ? "Pass" : "Fail";
                row.Observed = value.Value ? "enabled" : "disabled";
                if (posture.ReportedAt < now.AddDays(-30))
                    row.Limitation = "The posture report is older than 30 days.";
                return row;
        }
    }
}

/// <summary>Generates the bundles that enabled schedules are due for.</summary>
public sealed class EvidenceSchedulerService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly IConfiguration _configuration;

    public EvidenceSchedulerService(IServiceScopeFactory scopes, IConfiguration configuration)
    {
        _scopes = scopes;
        _configuration = configuration;
    }

    /// <summary>Generates the due bundles; pass an organization id to run only that tenant's schedules.</summary>
    public async Task<int> RunOnceAsync(Guid? organizationId, CancellationToken ct)
    {
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var now = DateTimeOffset.UtcNow;
        var query = db.EvidenceSchedules.Where(s => s.Enabled && s.NextRunAt <= now);
        if (organizationId is Guid tenant)
            query = query.Where(s => s.OrganizationId == tenant);
        var due = await query.OrderBy(s => s.NextRunAt).Take(50).ToListAsync(ct);

        var generated = 0;
        var service = scope.ServiceProvider.GetRequiredService<ComplianceEvidenceService>();
        foreach (var schedule in due)
        {
            try
            {
                await service.GenerateAsync(schedule.OrganizationId, schedule.Framework, null, ct);
                generated++;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // A failed run is recorded and retried at the next interval; nothing is reported as done.
                schedule.LastRunAt = now;
                schedule.NextRunAt = now.AddHours(Math.Clamp(schedule.IntervalHours, 1, 8760));
                await db.SaveChangesAsync(ct);
                continue;
            }

            schedule.LastRunAt = now;
            schedule.NextRunAt = now.AddHours(Math.Clamp(schedule.IntervalHours, 1, 8760));
            await db.SaveChangesAsync(ct);
        }

        return generated;
    }

    public TimeSpan Interval
    {
        get
        {
            var minutes = int.TryParse(_configuration["Evidence:IntervalMinutes"], out var configured) && configured >= 1
                ? configured
                : 15;
            return TimeSpan.FromMinutes(minutes);
        }
    }
}

/// <summary>Background loop around <see cref="EvidenceSchedulerService.RunOnceAsync"/>.</summary>
public sealed class EvidenceSchedulerHostedService : BackgroundService
{
    private readonly EvidenceSchedulerService _scheduler;

    public EvidenceSchedulerHostedService(EvidenceSchedulerService scheduler)
    {
        _scheduler = scheduler;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await _scheduler.RunOnceAsync(null, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch
            {
                // The next pass retries; a transient database error must not stop the scheduler.
            }

            try
            {
                await Task.Delay(_scheduler.Interval, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }
}
