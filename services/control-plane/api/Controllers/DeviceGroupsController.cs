using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>Device groups: the target for policies, rollout rings and enrollment tokens.</summary>
[ApiController]
[Route("api/v1/device-groups")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class DeviceGroupsController : TenantControllerBase
{
    public DeviceGroupsController(AppDbContext db, TenantAccessService access) : base(db, access)
    {
    }

    [HttpGet]
    public async Task<ActionResult<List<DeviceGroupResponse>>> List(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var groups = await Db.DeviceGroups.AsNoTracking()
            .Where(g => g.OrganizationId == Tenant.OrganizationId)
            .OrderBy(g => g.Name)
            .ToListAsync(ct);
        var groupIds = groups.Select(g => g.Id).ToList();
        var members = groupIds.Count == 0
            ? new List<DeviceGroupMember>()
            : await Db.DeviceGroupMembers.AsNoTracking().Where(m => groupIds.Contains(m.GroupId)).ToListAsync(ct);
        var counts = members.GroupBy(m => m.GroupId).ToDictionary(g => g.Key, g => g.Count());

        return groups.Select(g => ToResponse(g, counts.GetValueOrDefault(g.Id, 0))).ToList();
    }

    [HttpPost]
    public async Task<ActionResult<DeviceGroupResponse>> Create([FromBody] UpsertDeviceGroupRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var name = request.Name.Trim();
        if (await Db.DeviceGroups.AnyAsync(g => g.OrganizationId == Tenant.OrganizationId && g.Name == name, ct))
            return Conflict(new { error = "A group with this name already exists." });

        var group = new DeviceGroup
        {
            OrganizationId = Tenant.OrganizationId,
            Name = name,
            Description = string.IsNullOrWhiteSpace(request.Description) ? null : request.Description.Trim()
        };
        Db.DeviceGroups.Add(group);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("devicegroup.create", group.Name, ct);
        return Ok(ToResponse(group, 0));
    }

    [HttpPut("{groupId:guid}")]
    public async Task<ActionResult<DeviceGroupResponse>> Update(Guid groupId, [FromBody] UpsertDeviceGroupRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var group = await Db.DeviceGroups.FirstOrDefaultAsync(
            g => g.Id == groupId && g.OrganizationId == Tenant.OrganizationId, ct);
        if (group is null)
            return NotFound();

        var name = request.Name.Trim();
        if (!string.Equals(group.Name, name, StringComparison.Ordinal) &&
            await Db.DeviceGroups.AnyAsync(g => g.OrganizationId == Tenant.OrganizationId && g.Name == name, ct))
            return Conflict(new { error = "A group with this name already exists." });

        group.Name = name;
        group.Description = string.IsNullOrWhiteSpace(request.Description) ? null : request.Description.Trim();
        await Db.SaveChangesAsync(ct);
        await AuditAsync("devicegroup.update", group.Name, ct);

        var memberCount = await Db.DeviceGroupMembers.CountAsync(m => m.GroupId == group.Id, ct);
        return Ok(ToResponse(group, memberCount));
    }

    [HttpDelete("{groupId:guid}")]
    public async Task<IActionResult> Delete(Guid groupId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var group = await Db.DeviceGroups.FirstOrDefaultAsync(
            g => g.Id == groupId && g.OrganizationId == Tenant.OrganizationId, ct);
        if (group is null)
            return NotFound();

        var members = await Db.DeviceGroupMembers.Where(m => m.GroupId == group.Id).ToListAsync(ct);
        Db.DeviceGroupMembers.RemoveRange(members);
        Db.DeviceGroups.Remove(group);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("devicegroup.delete", group.Name, ct);
        return NoContent();
    }

    [HttpPost("{groupId:guid}/members")]
    public async Task<IActionResult> AddMember(Guid groupId, [FromBody] DeviceGroupMemberRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var groupExists = await Db.DeviceGroups.AnyAsync(
            g => g.Id == groupId && g.OrganizationId == Tenant.OrganizationId, ct);
        if (!groupExists)
            return NotFound();

        var deviceExists = await Db.Devices.AnyAsync(
            d => d.Id == request.DeviceRecordId && d.OrganizationId == Tenant.OrganizationId, ct);
        if (!deviceExists)
            return NotFound(new { error = "The device was not found in this organization." });

        var alreadyMember = await Db.DeviceGroupMembers.AnyAsync(
            m => m.GroupId == groupId && m.DeviceRecordId == request.DeviceRecordId, ct);
        if (alreadyMember)
            return NoContent();

        Db.DeviceGroupMembers.Add(new DeviceGroupMember { GroupId = groupId, DeviceRecordId = request.DeviceRecordId });
        await Db.SaveChangesAsync(ct);
        await AuditAsync("devicegroup.member.add", $"{request.DeviceRecordId} -> group {groupId}", ct);
        return NoContent();
    }

    [HttpDelete("{groupId:guid}/members/{deviceRecordId:guid}")]
    public async Task<IActionResult> RemoveMember(Guid groupId, Guid deviceRecordId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var groupExists = await Db.DeviceGroups.AnyAsync(
            g => g.Id == groupId && g.OrganizationId == Tenant.OrganizationId, ct);
        if (!groupExists)
            return NotFound();

        var member = await Db.DeviceGroupMembers.FirstOrDefaultAsync(
            m => m.GroupId == groupId && m.DeviceRecordId == deviceRecordId, ct);
        if (member is null)
            return NotFound();

        Db.DeviceGroupMembers.Remove(member);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("devicegroup.member.remove", $"{deviceRecordId} from group {groupId}", ct);
        return NoContent();
    }

    private static DeviceGroupResponse ToResponse(DeviceGroup group, int memberCount) => new()
    {
        Id = group.Id,
        Name = group.Name,
        Description = group.Description,
        MemberCount = memberCount,
        CreatedAt = group.CreatedAt
    };
}
