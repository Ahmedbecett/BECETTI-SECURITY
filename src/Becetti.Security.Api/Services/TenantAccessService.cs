using System.Security.Claims;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Services;

/// <summary>Who is acting, in which tenant, and with what role.</summary>
public sealed class TenantContext
{
    public required Guid OrganizationId { get; init; }
    public Guid? UserId { get; init; }
    public string Role { get; init; } = "Viewer";
    public bool IsApiKey { get; init; }
    public string Principal { get; init; } = string.Empty;

    public int Rank => TenantAccessService.RoleRank(Role);
    public bool CanAnalyze => Rank >= 2;
    public bool CanAdminister => Rank >= 3;
    public bool IsOwner => Rank >= 4;
}

public sealed class TenantResult
{
    public TenantContext? Tenant { get; init; }
    public string? Error { get; init; }
    public int StatusCode { get; init; }
}

/// <summary>
/// Resolves the calling principal to exactly one organization and a role.
///  * User JWT: membership in the requested organization (X-Organization-Id, required when the
///    account belongs to several), or - for an MSP - Owner/Admin membership in an ancestor tenant.
///  * Organization API key: the key's own tenant; "admin" / "write" / "read" scopes map to
///    Admin / Analyst / Viewer.
/// Every tenant-scoped controller starts with this check; nothing is ever queried without it.
/// </summary>
public sealed class TenantAccessService
{
    private const int MaxMspDepth = 10;
    private readonly AppDbContext _db;

    public TenantAccessService(AppDbContext db)
    {
        _db = db;
    }

    public static int RoleRank(string? role) => role switch
    {
        "Owner" => 4,
        "Admin" => 3,
        "Analyst" => 2,
        "Viewer" => 1,
        _ => 0
    };

    public async Task<TenantResult> ResolveAsync(HttpContext http, string minimumRole, CancellationToken ct)
    {
        var principal = http.User;
        if (principal.Identity?.IsAuthenticated != true)
            return Fail("Authentication is required.", StatusCodes.Status401Unauthorized);

        // ---- Organization API key ----
        if (Guid.TryParse(principal.FindFirstValue("api_key_org"), out var keyOrganizationId))
        {
            var scopes = principal.FindFirstValue("api_key_scopes") ?? "read";
            var role = scopes.Contains("admin", StringComparison.OrdinalIgnoreCase) ? "Admin"
                : scopes.Contains("write", StringComparison.OrdinalIgnoreCase) ? "Analyst"
                : "Viewer";
            if (RoleRank(role) < RoleRank(minimumRole))
                return Fail("The API key scope does not permit this operation.", StatusCodes.Status403Forbidden);

            return new TenantResult
            {
                Tenant = new TenantContext
                {
                    OrganizationId = keyOrganizationId,
                    Role = role,
                    IsApiKey = true,
                    Principal = principal.FindFirstValue("api_key_name") ?? "api-key"
                }
            };
        }

        // ---- User JWT ----
        var subject = principal.FindFirstValue(ClaimTypes.NameIdentifier) ?? principal.FindFirstValue("sub");
        if (!Guid.TryParse(subject, out var userId))
            return Fail("Authentication is required.", StatusCodes.Status401Unauthorized);

        var rawOrganizationId = http.Request.Headers["X-Organization-Id"].ToString();
        Guid? requested = null;
        if (!string.IsNullOrWhiteSpace(rawOrganizationId))
        {
            if (!Guid.TryParse(rawOrganizationId.Trim(), out var parsed))
                return Fail("X-Organization-Id must be a valid organization ID.", StatusCodes.Status400BadRequest);
            requested = parsed;
        }

        var memberships = await _db.OrganizationMemberships.AsNoTracking()
            .Where(m => m.UserId == userId)
            .ToListAsync(ct);

        OrganizationMembership? membership;
        if (requested is Guid target)
        {
            membership = memberships.FirstOrDefault(m => m.OrganizationId == target);
            if (membership is null)
            {
                membership = await FindAncestorAdministratorAsync(memberships, target, ct);
                if (membership is null)
                    return Fail("Organization not found.", StatusCodes.Status404NotFound);
            }
        }
        else
        {
            if (memberships.Count == 0)
                return Fail("Organization not found.", StatusCodes.Status404NotFound);
            if (memberships.Count > 1)
                return Fail("X-Organization-Id is required when the account belongs to multiple organizations.", StatusCodes.Status400BadRequest);
            membership = memberships[0];
        }

        if (RoleRank(membership.Role) < RoleRank(minimumRole))
            return Fail("The organization role does not permit this operation.", StatusCodes.Status403Forbidden);

        return new TenantResult
        {
            Tenant = new TenantContext
            {
                OrganizationId = requested ?? membership.OrganizationId,
                UserId = userId,
                Role = membership.Role,
                Principal = principal.FindFirstValue(ClaimTypes.Email)
                    ?? principal.FindFirstValue("email")
                    ?? userId.ToString()
            }
        };
    }

    /// <summary>
    /// MSP access: an Owner/Admin of a parent tenant may act on its child tenants.
    /// Walks at most <see cref="MaxMspDepth"/> levels so a cyclic parent chain can never loop.
    /// </summary>
    private async Task<OrganizationMembership?> FindAncestorAdministratorAsync(
        List<OrganizationMembership> memberships, Guid organizationId, CancellationToken ct)
    {
        var current = organizationId;
        for (var depth = 0; depth < MaxMspDepth; depth++)
        {
            var parentId = await _db.Organizations.AsNoTracking()
                .Where(o => o.Id == current)
                .Select(o => o.ParentOrganizationId)
                .FirstOrDefaultAsync(ct);
            if (parentId is not Guid parent)
                return null;

            var parentMembership = memberships.FirstOrDefault(m => m.OrganizationId == parent);
            if (parentMembership is not null && RoleRank(parentMembership.Role) >= RoleRank("Admin"))
                return parentMembership;

            current = parent;
        }

        return null;
    }

    private static TenantResult Fail(string error, int statusCode) => new() { Error = error, StatusCode = statusCode };
}
