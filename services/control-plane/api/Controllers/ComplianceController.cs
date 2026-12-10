using System.Text.Json;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Compliance evidence: generate a bundle from measured values, list and download it (JSON with
/// its signature, or PDF), verify its integrity, and manage the schedules that generate it.
/// </summary>
[ApiController]
[Route("api/v1/compliance")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class ComplianceController : TenantControllerBase
{
    private readonly ComplianceEvidenceService _evidence;
    private readonly EvidenceSchedulerService _scheduler;
    private readonly CommandSigner _signer;

    public ComplianceController(
        AppDbContext db,
        TenantAccessService access,
        ComplianceEvidenceService evidence,
        EvidenceSchedulerService scheduler,
        CommandSigner signer)
        : base(db, access)
    {
        _evidence = evidence;
        _scheduler = scheduler;
        _signer = signer;
    }

    [HttpPost("evidence")]
    public async Task<ActionResult<EvidenceResponse>> Generate([FromBody] GenerateEvidenceRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        ComplianceEvidence evidence;
        try
        {
            evidence = await _evidence.GenerateAsync(Tenant.OrganizationId, request.Framework, request.DeviceRecordId, ct);
        }
        catch (InvalidOperationException ex)
        {
            return NotFound(new { error = ex.Message });
        }

        await AuditAsync("compliance.evidence.generate",
            $"{evidence.Framework} ({evidence.PassCount} pass, {evidence.FailCount} fail) {evidence.Sha256[..12]}", ct);
        return _evidence.ToResponse(evidence, await _evidence.VerifyAsync(evidence, ct));
    }

    [HttpGet("evidence")]
    public async Task<ActionResult<List<EvidenceSummaryResponse>>> List([FromQuery] string? framework, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var query = Db.ComplianceEvidence.AsNoTracking().Where(e => e.OrganizationId == Tenant.OrganizationId);
        if (!string.IsNullOrWhiteSpace(framework))
            query = query.Where(e => e.Framework == framework);

        var bundles = await query.OrderByDescending(e => e.GeneratedAt).Take(200).ToListAsync(ct);
        return bundles.Select(e => new EvidenceSummaryResponse
        {
            Id = e.Id,
            DeviceRecordId = e.DeviceRecordId,
            Framework = e.Framework,
            GeneratedAt = e.GeneratedAt,
            Score = e.Score,
            PassCount = e.PassCount,
            FailCount = e.FailCount,
            NotMeasuredCount = ComplianceEvidenceService.ReadReport(e.ReportJson).NotMeasuredCount,
            Sha256 = e.Sha256,
            KeyId = e.KeyId
        }).ToList();
    }

    [HttpGet("evidence/{evidenceId:guid}")]
    public async Task<ActionResult<EvidenceResponse>> Get(Guid evidenceId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var evidence = await FindAsync(evidenceId, ct);
        if (evidence is null)
            return NotFound();
        return _evidence.ToResponse(evidence, await _evidence.VerifyAsync(evidence, ct));
    }

    [HttpGet("evidence/{evidenceId:guid}/verify")]
    public async Task<ActionResult<EvidenceVerification>> Verify(Guid evidenceId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var evidence = await FindAsync(evidenceId, ct);
        if (evidence is null)
            return NotFound();
        return await _evidence.VerifyAsync(evidence, ct);
    }

    /// <summary>The bundle and everything needed to verify it offline (hash, signature, public key).</summary>
    [HttpGet("evidence/{evidenceId:guid}/json")]
    public async Task<IActionResult> DownloadJson(Guid evidenceId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var evidence = await FindAsync(evidenceId, ct);
        if (evidence is null)
            return NotFound();

        var envelope = new
        {
            id = evidence.Id,
            organizationId = evidence.OrganizationId,
            framework = evidence.Framework,
            generatedAt = evidence.GeneratedAt,
            sha256 = evidence.Sha256,
            signature = evidence.Signature,
            keyId = evidence.KeyId,
            publicKey = _signer.PublicKey,
            previousHash = evidence.PreviousHash,
            signaturePayloadVersion = ComplianceEvidenceService.PayloadVersion,
            report = JsonSerializer.Deserialize<JsonElement>(evidence.ReportJson)
        };
        var bytes = JsonSerializer.SerializeToUtf8Bytes(envelope, new JsonSerializerOptions { WriteIndented = true });
        return File(bytes, "application/json", $"becetti-evidence-{evidence.Framework}-{evidence.GeneratedAt:yyyyMMddHHmmss}.json");
    }

    [HttpGet("evidence/{evidenceId:guid}/pdf")]
    public async Task<IActionResult> DownloadPdf(Guid evidenceId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var evidence = await FindAsync(evidenceId, ct);
        if (evidence is null)
            return NotFound();

        var pdf = ComplianceEvidenceService.ToPdf(evidence);
        return File(pdf, "application/pdf", $"becetti-evidence-{evidence.Framework}-{evidence.GeneratedAt:yyyyMMddHHmmss}.pdf");
    }

    [HttpGet("schedules")]
    public async Task<ActionResult<List<EvidenceScheduleResponse>>> ListSchedules(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var schedules = await Db.EvidenceSchedules.AsNoTracking()
            .Where(s => s.OrganizationId == Tenant.OrganizationId)
            .OrderBy(s => s.Framework)
            .ToListAsync(ct);
        return schedules.Select(ToResponse).ToList();
    }

    [HttpPost("schedules")]
    public async Task<ActionResult<EvidenceScheduleResponse>> CreateSchedule([FromBody] UpsertEvidenceScheduleRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        if (await Db.EvidenceSchedules.AnyAsync(
                s => s.OrganizationId == Tenant.OrganizationId && s.Framework == request.Framework, ct))
            return Conflict(new { error = "A schedule for this framework already exists." });

        var schedule = new EvidenceSchedule
        {
            OrganizationId = Tenant.OrganizationId,
            Framework = request.Framework,
            IntervalHours = request.IntervalHours,
            Enabled = request.Enabled,
            NextRunAt = DateTimeOffset.UtcNow.AddHours(request.IntervalHours),
            CreatedByUserId = Tenant.UserId
        };
        Db.EvidenceSchedules.Add(schedule);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("compliance.schedule.create", $"{schedule.Framework} every {schedule.IntervalHours} h", ct);
        return ToResponse(schedule);
    }

    [HttpPut("schedules/{scheduleId:guid}")]
    public async Task<ActionResult<EvidenceScheduleResponse>> UpdateSchedule(
        Guid scheduleId, [FromBody] UpsertEvidenceScheduleRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var schedule = await Db.EvidenceSchedules
            .FirstOrDefaultAsync(s => s.Id == scheduleId && s.OrganizationId == Tenant.OrganizationId, ct);
        if (schedule is null)
            return NotFound();

        schedule.Framework = request.Framework;
        schedule.IntervalHours = request.IntervalHours;
        schedule.Enabled = request.Enabled;
        schedule.NextRunAt = DateTimeOffset.UtcNow.AddHours(request.IntervalHours);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("compliance.schedule.update", $"{schedule.Framework} every {schedule.IntervalHours} h", ct);
        return ToResponse(schedule);
    }

    [HttpDelete("schedules/{scheduleId:guid}")]
    public async Task<IActionResult> DeleteSchedule(Guid scheduleId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var schedule = await Db.EvidenceSchedules
            .FirstOrDefaultAsync(s => s.Id == scheduleId && s.OrganizationId == Tenant.OrganizationId, ct);
        if (schedule is null)
            return NotFound();

        Db.EvidenceSchedules.Remove(schedule);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("compliance.schedule.delete", schedule.Framework, ct);
        return NoContent();
    }

    /// <summary>Runs every schedule that is due now and returns how many bundles were generated.</summary>
    [HttpPost("schedules/run")]
    public async Task<IActionResult> RunDueSchedules(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var generated = await _scheduler.RunOnceAsync(Tenant.OrganizationId, ct);
        await AuditAsync("compliance.schedule.run", $"{generated} bundle(s) generated", ct);
        return Ok(new { generated });
    }

    private Task<ComplianceEvidence?> FindAsync(Guid evidenceId, CancellationToken ct) =>
        Db.ComplianceEvidence.AsNoTracking()
            .FirstOrDefaultAsync(e => e.Id == evidenceId && e.OrganizationId == Tenant.OrganizationId, ct);

    private static EvidenceScheduleResponse ToResponse(EvidenceSchedule schedule) => new()
    {
        Id = schedule.Id,
        Framework = schedule.Framework,
        IntervalHours = schedule.IntervalHours,
        Enabled = schedule.Enabled,
        NextRunAt = schedule.NextRunAt,
        LastRunAt = schedule.LastRunAt,
        CreatedAt = schedule.CreatedAt
    };
}
