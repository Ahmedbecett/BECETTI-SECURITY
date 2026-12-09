using System.Text.Json;
using System.Text.Json.Serialization;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Services;

/// <summary>
/// Centrally managed endpoint policies. A device receives the most specific policy that applies:
/// a direct assignment, then an assignment of one of its groups, then the tenant default.
/// </summary>
public sealed class PolicyService
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private readonly AppDbContext _db;

    public PolicyService(AppDbContext db)
    {
        _db = db;
    }

    public static string Serialize(PolicySettingsDto settings) => JsonSerializer.Serialize(settings, Json);

    public static PolicySettingsDto Deserialize(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return new PolicySettingsDto();
        try
        {
            return JsonSerializer.Deserialize<PolicySettingsDto>(json, Json) ?? new PolicySettingsDto();
        }
        catch (JsonException)
        {
            return new PolicySettingsDto();
        }
    }

    public async Task<DevicePolicy?> GetEffectivePolicyAsync(Device device, CancellationToken ct)
    {
        var direct = await _db.DevicePolicyAssignments.AsNoTracking()
            .FirstOrDefaultAsync(a => a.DeviceRecordId == device.Id && a.OrganizationId == device.OrganizationId, ct);
        if (direct is not null)
            return await FindAsync(direct.PolicyId, ct);

        var groupIds = await _db.DeviceGroupMembers.AsNoTracking()
            .Where(m => m.DeviceRecordId == device.Id)
            .Select(m => (Guid?)m.GroupId)
            .ToListAsync(ct);
        if (groupIds.Count > 0)
        {
            var groupAssignment = await _db.DevicePolicyAssignments.AsNoTracking()
                .Where(a => a.OrganizationId == device.OrganizationId && a.GroupId != null && groupIds.Contains(a.GroupId))
                .OrderBy(a => a.AssignedAt)
                .FirstOrDefaultAsync(ct);
            if (groupAssignment is not null)
                return await FindAsync(groupAssignment.PolicyId, ct);
        }

        return await _db.DevicePolicies.AsNoTracking()
            .Where(p => p.OrganizationId == device.OrganizationId && p.IsDefault)
            .OrderByDescending(p => p.UpdatedAt)
            .FirstOrDefaultAsync(ct);
    }

    /// <summary>
    /// Clears the other default policies of the tenant so at most one remains. Callers must save.
    /// </summary>
    public async Task ClearOtherDefaultsAsync(Guid organizationId, Guid keepPolicyId, CancellationToken ct)
    {
        var others = await _db.DevicePolicies
            .Where(p => p.OrganizationId == organizationId && p.IsDefault && p.Id != keepPolicyId)
            .ToListAsync(ct);
        foreach (var policy in others)
            policy.IsDefault = false;
    }

    public static PolicyResponse ToResponse(DevicePolicy policy, int assignmentCount) => new()
    {
        Id = policy.Id,
        Name = policy.Name,
        Version = policy.Version,
        IsDefault = policy.IsDefault,
        Settings = Deserialize(policy.SettingsJson),
        CreatedAt = policy.CreatedAt,
        UpdatedAt = policy.UpdatedAt,
        AssignmentCount = assignmentCount
    };

    /// <summary>
    /// The same precedence as <see cref="GetEffectivePolicyAsync"/>, evaluated over sets that were
    /// already loaded. Used to resolve a whole fleet in one pass instead of one query per device.
    /// </summary>
    public static DevicePolicy? Resolve(
        Guid organizationId,
        Guid deviceRecordId,
        IReadOnlyCollection<Guid> groupIds,
        IReadOnlyList<DevicePolicyAssignment> assignments,
        IReadOnlyDictionary<Guid, DevicePolicy> policies)
    {
        var direct = assignments.FirstOrDefault(a => a.DeviceRecordId == deviceRecordId);
        if (direct is not null && policies.TryGetValue(direct.PolicyId, out var directPolicy))
            return directPolicy;

        var groupAssignment = assignments
            .Where(a => a.GroupId is Guid groupId && groupIds.Contains(groupId))
            .OrderBy(a => a.AssignedAt)
            .FirstOrDefault();
        if (groupAssignment is not null && policies.TryGetValue(groupAssignment.PolicyId, out var groupPolicy))
            return groupPolicy;

        return policies.Values
            .Where(p => p.OrganizationId == organizationId && p.IsDefault)
            .OrderByDescending(p => p.UpdatedAt)
            .FirstOrDefault();
    }

    private Task<DevicePolicy?> FindAsync(Guid policyId, CancellationToken ct) =>
        _db.DevicePolicies.AsNoTracking().FirstOrDefaultAsync(p => p.Id == policyId, ct);
}
