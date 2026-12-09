using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Central policy management. A policy is the tenant-managed subset of the endpoint settings;
/// every edit bumps the version so an endpoint can tell whether it is current, and each device
/// reports the version it actually applied.
/// </summary>
[ApiController]
[Route("api/v1/policies")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class PoliciesController : TenantControllerBase
{
    private readonly PolicyService _policies;

    public PoliciesController(AppDbContext db, TenantAccessService access, PolicyService policies)
        : base(db, access)
    {
        _policies = policies;
    }

    [HttpGet]
    public async Task<ActionResult<List<PolicyResponse>>> List(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var policies = await Db.DevicePolicies.AsNoTracking()
            .Where(p => p.OrganizationId == Tenant.OrganizationId)
            .OrderBy(p => p.Name)
            .ToListAsync(ct);
        var assigned = await Db.DevicePolicyAssignments.AsNoTracking()
            .Where(a => a.OrganizationId == Tenant.OrganizationId)
            .Select(a => a.PolicyId)
            .ToListAsync(ct);
        var counts = assigned.GroupBy(id => id).ToDictionary(g => g.Key, g => g.Count());

        return policies.Select(p => PolicyService.ToResponse(p, counts.GetValueOrDefault(p.Id, 0))).ToList();
    }

    [HttpGet("{policyId:guid}")]
    public async Task<ActionResult<PolicyResponse>> Get(Guid policyId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var policy = await Db.DevicePolicies.AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == policyId && p.OrganizationId == Tenant.OrganizationId, ct);
        if (policy is null)
            return NotFound();

        var assignmentCount = await Db.DevicePolicyAssignments.CountAsync(a => a.PolicyId == policy.Id, ct);
        return PolicyService.ToResponse(policy, assignmentCount);
    }

    [HttpPost]
    public async Task<ActionResult<PolicyResponse>> Create([FromBody] UpsertPolicyRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var name = request.Name.Trim();
        if (await Db.DevicePolicies.AnyAsync(p => p.OrganizationId == Tenant.OrganizationId && p.Name == name, ct))
            return Conflict(new { error = "A policy with this name already exists." });

        var settingsError = PolicyService.ValidateSettings(request.Settings);
        if (settingsError is not null)
            return BadRequest(new { error = settingsError });

        var now = DateTimeOffset.UtcNow;
        var policy = new DevicePolicy
        {
            OrganizationId = Tenant.OrganizationId,
            Name = name,
            Version = 1,
            IsDefault = request.IsDefault,
            SettingsJson = PolicyService.Serialize(request.Settings),
            CreatedByUserId = Tenant.UserId,
            CreatedAt = now,
            UpdatedAt = now
        };
        Db.DevicePolicies.Add(policy);
        if (policy.IsDefault)
            await _policies.ClearOtherDefaultsAsync(Tenant.OrganizationId, policy.Id, ct);

        await Db.SaveChangesAsync(ct);
        await AuditAsync("policy.create", $"{policy.Name} v{policy.Version}", ct);
        return StatusCode(StatusCodes.Status201Created, PolicyService.ToResponse(policy, 0));
    }

    [HttpPut("{policyId:guid}")]
    public async Task<ActionResult<PolicyResponse>> Update(Guid policyId, [FromBody] UpsertPolicyRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var policy = await Db.DevicePolicies
            .FirstOrDefaultAsync(p => p.Id == policyId && p.OrganizationId == Tenant.OrganizationId, ct);
        if (policy is null)
            return NotFound();

        var name = request.Name.Trim();
        if (!string.Equals(policy.Name, name, StringComparison.Ordinal) &&
            await Db.DevicePolicies.AnyAsync(p => p.OrganizationId == Tenant.OrganizationId && p.Name == name, ct))
            return Conflict(new { error = "A policy with this name already exists." });

        var settingsError = PolicyService.ValidateSettings(request.Settings);
        if (settingsError is not null)
            return BadRequest(new { error = settingsError });

        policy.Name = name;
        policy.SettingsJson = PolicyService.Serialize(request.Settings);
        policy.IsDefault = request.IsDefault;
        policy.Version++;
        policy.UpdatedAt = DateTimeOffset.UtcNow;
        if (policy.IsDefault)
            await _policies.ClearOtherDefaultsAsync(Tenant.OrganizationId, policy.Id, ct);

        await Db.SaveChangesAsync(ct);
        await AuditAsync("policy.update", $"{policy.Name} v{policy.Version}", ct);

        var assignmentCount = await Db.DevicePolicyAssignments.CountAsync(a => a.PolicyId == policy.Id, ct);
        return PolicyService.ToResponse(policy, assignmentCount);
    }

    [HttpDelete("{policyId:guid}")]
    public async Task<IActionResult> Delete(Guid policyId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var policy = await Db.DevicePolicies
            .FirstOrDefaultAsync(p => p.Id == policyId && p.OrganizationId == Tenant.OrganizationId, ct);
        if (policy is null)
            return NotFound();

        // Assignments are removed with the policy; devices fall back to the tenant default.
        var assignments = await Db.DevicePolicyAssignments.Where(a => a.PolicyId == policy.Id).ToListAsync(ct);
        Db.DevicePolicyAssignments.RemoveRange(assignments);
        Db.DevicePolicies.Remove(policy);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("policy.delete", policy.Name, ct);
        return NoContent();
    }

    /// <summary>Assigns the policy to exactly one device or one device group.</summary>
    [HttpPost("{policyId:guid}/assign")]
    public async Task<IActionResult> Assign(Guid policyId, [FromBody] AssignPolicyRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var policy = await Db.DevicePolicies.AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == policyId && p.OrganizationId == Tenant.OrganizationId, ct);
        if (policy is null)
            return NotFound();

        if ((request.DeviceRecordId is null) == (request.GroupId is null))
            return BadRequest(new { error = "Exactly one of deviceRecordId or groupId must be supplied." });

        DevicePolicyAssignment? assignment;
        string target;
        if (request.DeviceRecordId is Guid deviceRecordId)
        {
            var deviceExists = await Db.Devices.AnyAsync(
                d => d.Id == deviceRecordId && d.OrganizationId == Tenant.OrganizationId, ct);
            if (!deviceExists)
                return NotFound(new { error = "The device was not found in this organization." });

            assignment = await Db.DevicePolicyAssignments.FirstOrDefaultAsync(a => a.DeviceRecordId == deviceRecordId, ct);
            target = $"device {deviceRecordId}";
        }
        else
        {
            var groupId = request.GroupId!.Value;
            var groupExists = await Db.DeviceGroups.AnyAsync(
                g => g.Id == groupId && g.OrganizationId == Tenant.OrganizationId, ct);
            if (!groupExists)
                return NotFound(new { error = "The group was not found in this organization." });

            assignment = await Db.DevicePolicyAssignments.FirstOrDefaultAsync(a => a.GroupId == groupId, ct);
            target = $"group {groupId}";
        }

        if (assignment is null)
        {
            assignment = new DevicePolicyAssignment
            {
                OrganizationId = Tenant.OrganizationId,
                DeviceRecordId = request.DeviceRecordId,
                GroupId = request.GroupId
            };
            Db.DevicePolicyAssignments.Add(assignment);
        }

        assignment.PolicyId = policy.Id;
        assignment.PolicyVersion = policy.Version;
        assignment.AssignedAt = DateTimeOffset.UtcNow;
        assignment.AssignedByUserId = Tenant.UserId;
        await Db.SaveChangesAsync(ct);
        await AuditAsync("policy.assign", $"{policy.Name} v{policy.Version} -> {target}", ct);
        return NoContent();
    }

    [HttpDelete("{policyId:guid}/assign")]
    public async Task<IActionResult> Unassign(Guid policyId, [FromQuery] Guid? deviceRecordId, [FromQuery] Guid? groupId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        if ((deviceRecordId is null) == (groupId is null))
            return BadRequest(new { error = "Exactly one of deviceRecordId or groupId must be supplied." });

        var assignment = deviceRecordId is Guid device
            ? await Db.DevicePolicyAssignments.FirstOrDefaultAsync(a => a.DeviceRecordId == device && a.OrganizationId == Tenant.OrganizationId, ct)
            : await Db.DevicePolicyAssignments.FirstOrDefaultAsync(a => a.GroupId == groupId && a.OrganizationId == Tenant.OrganizationId, ct);
        if (assignment is null)
            return NotFound();

        Db.DevicePolicyAssignments.Remove(assignment);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("policy.unassign", $"{policyId} from {(deviceRecordId?.ToString() ?? groupId?.ToString())}", ct);
        return NoContent();
    }
}
