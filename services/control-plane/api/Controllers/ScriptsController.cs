using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Reviewed scripts. A draft is written by one administrator and approved by a second one for one
/// exact body; running it issues signed RunScript commands that pin the body's SHA-256, and the
/// endpoint repeats the safety review before it executes anything.
/// </summary>
[ApiController]
[Route("api/v1/scripts")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class ScriptsController : TenantControllerBase
{
    private readonly ScriptCatalogService _scripts;

    public ScriptsController(AppDbContext db, TenantAccessService access, ScriptCatalogService scripts)
        : base(db, access)
    {
        _scripts = scripts;
    }

    [HttpGet]
    public async Task<ActionResult<List<ScriptResponse>>> List(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var scripts = await Db.ManagedScripts.AsNoTracking()
            .Where(s => s.OrganizationId == Tenant.OrganizationId)
            .OrderBy(s => s.Name)
            .ToListAsync(ct);
        return scripts.Select(ScriptCatalogService.ToResponse).ToList();
    }

    [HttpGet("{scriptId:guid}")]
    public async Task<ActionResult<ScriptResponse>> Get(Guid scriptId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var script = await FindAsync(scriptId, ct);
        return script is null ? NotFound() : ScriptCatalogService.ToResponse(script);
    }

    [HttpPost]
    public async Task<ActionResult<ScriptResponse>> Create([FromBody] UpsertScriptRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var name = request.Name.Trim();
        if (await Db.ManagedScripts.AnyAsync(s => s.OrganizationId == Tenant.OrganizationId && s.Name == name, ct))
            return Conflict(new { error = "A script with this name already exists." });

        var error = _scripts.Validate(request);
        if (error is not null)
            return BadRequest(new { error });

        var script = new ManagedScript
        {
            OrganizationId = Tenant.OrganizationId,
            Name = name,
            Description = string.IsNullOrWhiteSpace(request.Description) ? null : request.Description.Trim(),
            Version = 1,
            Body = request.Body,
            Sha256 = ScriptCatalogService.Hash(request.Body),
            Status = "Draft",
            TimeoutSeconds = request.TimeoutSeconds,
            MaxOutputChars = request.MaxOutputChars,
            AllowedCommandsJson = ScriptCatalogService.SerializeAllowedCommands(request.AllowedCommands),
            CreatedByUserId = Tenant.UserId
        };
        Db.ManagedScripts.Add(script);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("script.create", $"{script.Name} v{script.Version} ({script.Sha256[..12]})", ct);
        return ScriptCatalogService.ToResponse(script);
    }

    /// <summary>Any edit creates a new version and returns the script to Draft: approval is per body.</summary>
    [HttpPut("{scriptId:guid}")]
    public async Task<ActionResult<ScriptResponse>> Update(Guid scriptId, [FromBody] UpsertScriptRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var script = await FindAsync(scriptId, ct);
        if (script is null)
            return NotFound();

        var name = request.Name.Trim();
        if (await Db.ManagedScripts.AnyAsync(s => s.OrganizationId == Tenant.OrganizationId && s.Name == name && s.Id != script.Id, ct))
            return Conflict(new { error = "A script with this name already exists." });

        var error = _scripts.Validate(request);
        if (error is not null)
            return BadRequest(new { error });

        script.Name = name;
        script.Description = string.IsNullOrWhiteSpace(request.Description) ? null : request.Description.Trim();
        script.Version++;
        script.Body = request.Body;
        script.Sha256 = ScriptCatalogService.Hash(request.Body);
        script.Status = "Draft";
        script.TimeoutSeconds = request.TimeoutSeconds;
        script.MaxOutputChars = request.MaxOutputChars;
        script.AllowedCommandsJson = ScriptCatalogService.SerializeAllowedCommands(request.AllowedCommands);
        script.ApprovedByUserId = null;
        script.ApprovedAt = null;
        script.UpdatedAt = DateTimeOffset.UtcNow;
        await Db.SaveChangesAsync(ct);
        await AuditAsync("script.update", $"{script.Name} v{script.Version} returned to Draft", ct);
        return ScriptCatalogService.ToResponse(script);
    }

    /// <summary>Second-person approval of the current version.</summary>
    [HttpPost("{scriptId:guid}/approve")]
    public async Task<ActionResult<ScriptResponse>> Approve(Guid scriptId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var script = await FindAsync(scriptId, ct);
        if (script is null)
            return NotFound();
        if (script.Status != "Draft")
            return Conflict(new { error = $"The script is {script.Status}; only a Draft can be approved." });
        if (Tenant.UserId is not Guid approver)
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "A script must be approved by a signed-in administrator." });
        if (!Tenant.IsOwner && script.CreatedByUserId == approver)
            return StatusCode(StatusCodes.Status403Forbidden,
                new { error = "A script must be approved by a different administrator than its author (or by the owner)." });

        script.Status = "Approved";
        script.ApprovedByUserId = approver;
        script.ApprovedAt = DateTimeOffset.UtcNow;
        script.UpdatedAt = script.ApprovedAt.Value;
        await Db.SaveChangesAsync(ct);
        await AuditAsync("script.approve", $"{script.Name} v{script.Version} ({script.Sha256[..12]})", ct);
        return ScriptCatalogService.ToResponse(script);
    }

    [HttpPost("{scriptId:guid}/disable")]
    public async Task<ActionResult<ScriptResponse>> Disable(Guid scriptId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var script = await FindAsync(scriptId, ct);
        if (script is null)
            return NotFound();

        script.Status = "Disabled";
        script.ApprovedByUserId = null;
        script.ApprovedAt = null;
        script.UpdatedAt = DateTimeOffset.UtcNow;
        await CancelPendingRunsAsync(script.Id, ct);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("script.disable", $"{script.Name} v{script.Version}", ct);
        return ScriptCatalogService.ToResponse(script);
    }

    /// <summary>
    /// Emergency switch: disables every approved script of the tenant and cancels every RunScript
    /// command that has not been acknowledged yet. Re-enabling requires a new approval.
    /// </summary>
    [HttpPost("emergency-disable")]
    public async Task<IActionResult> EmergencyDisable(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var now = DateTimeOffset.UtcNow;
        var approved = await Db.ManagedScripts
            .Where(s => s.OrganizationId == Tenant.OrganizationId && s.Status == "Approved")
            .ToListAsync(ct);
        foreach (var script in approved)
        {
            script.Status = "Disabled";
            script.ApprovedByUserId = null;
            script.ApprovedAt = null;
            script.UpdatedAt = now;
        }

        var pending = await Db.RemoteCommands
            .Where(c => c.OrganizationId == Tenant.OrganizationId && c.Type == "RunScript" &&
                        (c.Status == "Pending" || c.Status == "Delivered"))
            .ToListAsync(ct);
        foreach (var command in pending)
            command.Status = "Cancelled";

        await Db.SaveChangesAsync(ct);
        await AuditAsync("script.emergency_disable",
            $"{approved.Count} script(s) disabled, {pending.Count} pending command(s) cancelled", ct);
        return Ok(new { scriptsDisabled = approved.Count, commandsCancelled = pending.Count });
    }

    [HttpPost("{scriptId:guid}/run")]
    public async Task<ActionResult<RunScriptResponse>> Run(Guid scriptId, [FromBody] RunScriptRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var script = await FindAsync(scriptId, ct);
        if (script is null)
            return NotFound();

        var result = await _scripts.RunAsync(Tenant, script, request, ct);
        if (result.Response is null)
            return StatusCode(result.StatusCode, new { error = result.Error });

        await AuditAsync("script.run",
            $"{script.Name} v{script.Version} -> {result.Response.CommandIds.Count} device(s)", ct);
        return Ok(result.Response);
    }

    [HttpDelete("{scriptId:guid}")]
    public async Task<IActionResult> Delete(Guid scriptId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var script = await FindAsync(scriptId, ct);
        if (script is null)
            return NotFound();
        if (script.Status == "Approved")
            return Conflict(new { error = "Disable an Approved script before deleting it." });

        Db.ManagedScripts.Remove(script);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("script.delete", script.Name, ct);
        return NoContent();
    }

    private Task<ManagedScript?> FindAsync(Guid scriptId, CancellationToken ct) =>
        Db.ManagedScripts.FirstOrDefaultAsync(s => s.Id == scriptId && s.OrganizationId == Tenant.OrganizationId, ct);

    private async Task CancelPendingRunsAsync(Guid scriptId, CancellationToken ct)
    {
        var id = scriptId.ToString();
        var pending = await Db.RemoteCommands
            .Where(c => c.OrganizationId == Tenant.OrganizationId && c.Type == "RunScript" &&
                        (c.Status == "Pending" || c.Status == "Delivered") &&
                        c.ParametersJson != null && c.ParametersJson.Contains(id))
            .ToListAsync(ct);
        foreach (var command in pending)
            command.Status = "Cancelled";
    }
}
