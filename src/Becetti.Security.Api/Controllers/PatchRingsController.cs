using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Staged patch rollout: rings (pinned package identifiers, optional maintenance window),
/// second-person activation, dispatch of signed InstallPatch commands, results and retries.
/// </summary>
[ApiController]
[Route("api/v1/patch-rings")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class PatchRingsController : TenantControllerBase
{
    private readonly PatchOrchestrationService _patches;

    public PatchRingsController(AppDbContext db, TenantAccessService access, PatchOrchestrationService patches)
        : base(db, access)
    {
        _patches = patches;
    }

    [HttpGet]
    public async Task<ActionResult<List<PatchRingResponse>>> List(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var rings = await Db.PatchRings.AsNoTracking()
            .Where(r => r.OrganizationId == Tenant.OrganizationId)
            .OrderBy(r => r.Order).ThenBy(r => r.Name)
            .ToListAsync(ct);
        var counts = await Db.PatchResults.AsNoTracking()
            .Where(r => r.OrganizationId == Tenant.OrganizationId)
            .GroupBy(r => new { r.RingId, r.Status })
            .Select(g => new { g.Key.RingId, g.Key.Status, Count = g.Count() })
            .ToListAsync(ct);

        var responses = new List<PatchRingResponse>(rings.Count);
        foreach (var ring in rings)
        {
            var statusCounts = counts
                .Where(c => c.RingId == ring.Id)
                .ToDictionary(c => c.Status, c => c.Count);
            responses.Add(PatchOrchestrationService.ToResponse(ring, statusCounts));
        }

        return responses;
    }

    [HttpGet("{ringId:guid}")]
    public async Task<ActionResult<PatchRingResponse>> Get(Guid ringId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var ring = await FindAsync(ringId, ct);
        if (ring is null)
            return NotFound();
        return PatchOrchestrationService.ToResponse(ring, await CountsAsync(ring.Id, ct));
    }

    [HttpPost]
    public async Task<ActionResult<PatchRingResponse>> Create([FromBody] UpsertPatchRingRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var name = request.Name.Trim();
        if (await Db.PatchRings.AnyAsync(r => r.OrganizationId == Tenant.OrganizationId && r.Name == name, ct))
            return Conflict(new { error = "A ring with this name already exists." });

        var error = await _patches.ValidateAsync(Tenant.OrganizationId, request, ct);
        if (error is not null)
            return BadRequest(new { error });

        var ring = new PatchRing
        {
            OrganizationId = Tenant.OrganizationId,
            Name = name,
            Order = request.Order,
            Kind = request.Kind,
            PackageIdsJson = PatchOrchestrationService.NormalizePackageIds(request),
            TargetVersion = null,
            RollbackVersion = null,
            GroupId = request.GroupId,
            MaintenanceWindowId = request.MaintenanceWindowId,
            Status = "Draft",
            CreatedByUserId = Tenant.UserId
        };
        Db.PatchRings.Add(ring);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("patch.ring.create", $"{ring.Name} ({ring.Kind})", ct);

        return PatchOrchestrationService.ToResponse(ring, new Dictionary<string, int>());
    }

    /// <summary>Editing a ring invalidates its activation: it returns to Draft and must be approved again.</summary>
    [HttpPut("{ringId:guid}")]
    public async Task<ActionResult<PatchRingResponse>> Update(Guid ringId, [FromBody] UpsertPatchRingRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var ring = await FindAsync(ringId, ct);
        if (ring is null)
            return NotFound();
        if (ring.Status == "Completed")
            return Conflict(new { error = "A completed ring can no longer be edited." });

        var name = request.Name.Trim();
        if (await Db.PatchRings.AnyAsync(r => r.OrganizationId == Tenant.OrganizationId && r.Name == name && r.Id != ring.Id, ct))
            return Conflict(new { error = "A ring with this name already exists." });

        var error = await _patches.ValidateAsync(Tenant.OrganizationId, request, ct);
        if (error is not null)
            return BadRequest(new { error });

        ring.Name = name;
        ring.Order = request.Order;
        ring.Kind = request.Kind;
        ring.PackageIdsJson = PatchOrchestrationService.NormalizePackageIds(request);
        ring.TargetVersion = null;
        ring.RollbackVersion = null;
        ring.GroupId = request.GroupId;
        ring.MaintenanceWindowId = request.MaintenanceWindowId;
        ring.Status = "Draft";
        await Db.SaveChangesAsync(ct);
        await AuditAsync("patch.ring.update", $"{ring.Name} returned to Draft", ct);

        return PatchOrchestrationService.ToResponse(ring, await CountsAsync(ring.Id, ct));
    }

    /// <summary>
    /// Second-person activation: the administrator who defined the ring cannot activate it unless
    /// they are the tenant owner, and an API key can never activate a ring.
    /// </summary>
    [HttpPost("{ringId:guid}/activate")]
    public async Task<ActionResult<PatchRingResponse>> Activate(Guid ringId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var ring = await FindAsync(ringId, ct);
        if (ring is null)
            return NotFound();
        if (ring.Status is not ("Draft" or "Paused"))
            return Conflict(new { error = $"The ring is {ring.Status}." });
        if (Tenant.UserId is not Guid approver)
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "A ring must be activated by a signed-in administrator." });
        if (!Tenant.IsOwner && ring.CreatedByUserId == approver)
            return StatusCode(StatusCodes.Status403Forbidden,
                new { error = "A ring must be activated by a different administrator than the one who defined it (or by the owner)." });

        ring.Status = "Active";
        await Db.SaveChangesAsync(ct);
        await AuditAsync("patch.ring.activate", $"{ring.Name} activated", ct);
        return PatchOrchestrationService.ToResponse(ring, await CountsAsync(ring.Id, ct));
    }

    [HttpPost("{ringId:guid}/pause")]
    public async Task<ActionResult<PatchRingResponse>> Pause(Guid ringId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var ring = await FindAsync(ringId, ct);
        if (ring is null)
            return NotFound();
        if (ring.Status != "Active")
            return Conflict(new { error = $"The ring is {ring.Status}." });

        ring.Status = "Paused";
        await Db.SaveChangesAsync(ct);
        await AuditAsync("patch.ring.pause", ring.Name, ct);
        return PatchOrchestrationService.ToResponse(ring, await CountsAsync(ring.Id, ct));
    }

    [HttpPost("{ringId:guid}/complete")]
    public async Task<ActionResult<PatchRingResponse>> Complete(Guid ringId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var ring = await FindAsync(ringId, ct);
        if (ring is null)
            return NotFound();
        if (ring.Status is not ("Active" or "Paused"))
            return Conflict(new { error = $"The ring is {ring.Status}." });

        ring.Status = "Completed";
        await Db.SaveChangesAsync(ct);
        await AuditAsync("patch.ring.complete", ring.Name, ct);
        return PatchOrchestrationService.ToResponse(ring, await CountsAsync(ring.Id, ct));
    }

    [HttpDelete("{ringId:guid}")]
    public async Task<IActionResult> Delete(Guid ringId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var ring = await FindAsync(ringId, ct);
        if (ring is null)
            return NotFound();
        if (ring.Status == "Active")
            return Conflict(new { error = "Pause or complete an Active ring before deleting it." });

        Db.PatchRings.Remove(ring);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("patch.ring.delete", ring.Name, ct);
        return NoContent();
    }

    [HttpPost("{ringId:guid}/dispatch")]
    public async Task<ActionResult<PatchDispatchResponse>> Dispatch(Guid ringId, [FromBody] PatchDispatchRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var ring = await FindAsync(ringId, ct);
        if (ring is null)
            return NotFound();

        var result = await _patches.DispatchAsync(Tenant, ring, request.Confirm, ct);
        if (result.Response is null)
            return StatusCode(result.StatusCode, new { error = result.Error });

        await AuditAsync("patch.ring.dispatch",
            $"{ring.Name}: {result.Response.CommandsIssued} command(s), {result.Response.AlreadyDone} already done", ct);
        return Ok(result.Response);
    }

    [HttpPost("{ringId:guid}/retry")]
    public async Task<ActionResult<PatchDispatchResponse>> Retry(Guid ringId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var ring = await FindAsync(ringId, ct);
        if (ring is null)
            return NotFound();

        var result = await _patches.RetryFailedAsync(Tenant, ring, ct);
        if (result.Response is null)
            return StatusCode(result.StatusCode, new { error = result.Error });

        await AuditAsync("patch.ring.retry", $"{ring.Name}: {result.Response.CommandsIssued} command(s)", ct);
        return Ok(result.Response);
    }

    [HttpGet("{ringId:guid}/results")]
    public async Task<ActionResult<List<PatchResultResponse>>> Results(Guid ringId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var ring = await FindAsync(ringId, ct);
        if (ring is null)
            return NotFound();

        var results = await Db.PatchResults.AsNoTracking()
            .Where(r => r.RingId == ring.Id && r.OrganizationId == Tenant.OrganizationId)
            .OrderBy(r => r.PackageId).ThenBy(r => r.ReportedAt)
            .ToListAsync(ct);
        var names = await Db.Devices.AsNoTracking()
            .Where(d => d.OrganizationId == Tenant.OrganizationId)
            .ToDictionaryAsync(d => d.Id, d => d.DeviceName, ct);

        return results.Select(r => new PatchResultResponse
        {
            Id = r.Id,
            RingId = r.RingId,
            DeviceRecordId = r.DeviceRecordId,
            DeviceName = names.GetValueOrDefault(r.DeviceRecordId, string.Empty),
            PackageId = r.PackageId,
            Status = r.Status,
            Version = r.Version,
            Detail = r.Detail,
            ReportedAt = r.ReportedAt
        }).ToList();
    }

    private Task<PatchRing?> FindAsync(Guid ringId, CancellationToken ct) =>
        Db.PatchRings.FirstOrDefaultAsync(r => r.Id == ringId && r.OrganizationId == Tenant.OrganizationId, ct);

    private async Task<IReadOnlyDictionary<string, int>> CountsAsync(Guid ringId, CancellationToken ct)
    {
        var grouped = await Db.PatchResults.AsNoTracking()
            .Where(r => r.RingId == ringId && r.OrganizationId == Tenant.OrganizationId)
            .GroupBy(r => r.Status)
            .Select(g => new { Status = g.Key, Count = g.Count() })
            .ToListAsync(ct);
        return grouped.ToDictionary(g => g.Status, g => g.Count);
    }
}

/// <summary>Maintenance windows gate when a patch ring may issue commands.</summary>
[ApiController]
[Route("api/v1/maintenance-windows")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class MaintenanceWindowsController : TenantControllerBase
{
    public MaintenanceWindowsController(AppDbContext db, TenantAccessService access)
        : base(db, access)
    {
    }

    [HttpGet]
    public async Task<ActionResult<List<MaintenanceWindowResponse>>> List(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var windows = await Db.MaintenanceWindows.AsNoTracking()
            .Where(w => w.OrganizationId == Tenant.OrganizationId)
            .OrderBy(w => w.Name)
            .ToListAsync(ct);
        return windows.Select(ToResponse).ToList();
    }

    [HttpPost]
    public async Task<ActionResult<MaintenanceWindowResponse>> Create([FromBody] UpsertMaintenanceWindowRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var error = Validate(request);
        if (error is not null)
            return BadRequest(new { error });

        var window = new MaintenanceWindow
        {
            OrganizationId = Tenant.OrganizationId,
            Name = request.Name.Trim(),
            DaysMask = request.DaysMask,
            StartTime = request.StartTime,
            EndTime = request.EndTime,
            TimeZoneId = request.TimeZoneId.Trim(),
            Active = request.Active
        };
        Db.MaintenanceWindows.Add(window);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("maintenance.window.create", window.Name, ct);
        return ToResponse(window);
    }

    [HttpPut("{windowId:guid}")]
    public async Task<ActionResult<MaintenanceWindowResponse>> Update(Guid windowId, [FromBody] UpsertMaintenanceWindowRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var error = Validate(request);
        if (error is not null)
            return BadRequest(new { error });

        var window = await Db.MaintenanceWindows
            .FirstOrDefaultAsync(w => w.Id == windowId && w.OrganizationId == Tenant.OrganizationId, ct);
        if (window is null)
            return NotFound();

        window.Name = request.Name.Trim();
        window.DaysMask = request.DaysMask;
        window.StartTime = request.StartTime;
        window.EndTime = request.EndTime;
        window.TimeZoneId = request.TimeZoneId.Trim();
        window.Active = request.Active;
        await Db.SaveChangesAsync(ct);
        await AuditAsync("maintenance.window.update", window.Name, ct);
        return ToResponse(window);
    }

    [HttpDelete("{windowId:guid}")]
    public async Task<IActionResult> Delete(Guid windowId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var window = await Db.MaintenanceWindows
            .FirstOrDefaultAsync(w => w.Id == windowId && w.OrganizationId == Tenant.OrganizationId, ct);
        if (window is null)
            return NotFound();

        Db.MaintenanceWindows.Remove(window);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("maintenance.window.delete", window.Name, ct);
        return NoContent();
    }

    private static string? Validate(UpsertMaintenanceWindowRequest request)
    {
        if (request.StartTime < TimeSpan.Zero || request.StartTime >= TimeSpan.FromHours(24) ||
            request.EndTime < TimeSpan.Zero || request.EndTime >= TimeSpan.FromHours(24))
            return "Start and end times must be within a day (00:00:00 - 23:59:59).";
        if (request.StartTime == request.EndTime)
            return "Start and end times must differ.";
        try
        {
            TimeZoneInfo.FindSystemTimeZoneById(request.TimeZoneId.Trim());
        }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException)
        {
            return $"Unknown time zone '{request.TimeZoneId}'.";
        }

        return null;
    }

    private static MaintenanceWindowResponse ToResponse(MaintenanceWindow window) => new()
    {
        Id = window.Id,
        Name = window.Name,
        DaysMask = window.DaysMask,
        StartTime = window.StartTime,
        EndTime = window.EndTime,
        TimeZoneId = window.TimeZoneId,
        Active = window.Active,
        CreatedAt = window.CreatedAt
    };
}
