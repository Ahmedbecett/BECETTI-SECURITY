using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Mvc;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Base class for tenant-scoped controllers. Every action starts with
/// <see cref="RequireTenantAsync"/>; after it returns null, <see cref="Tenant"/> is the verified
/// organization and role of the caller and no query may leave that organization.
/// </summary>
public abstract class TenantControllerBase : ControllerBase
{
    protected TenantControllerBase(AppDbContext db, TenantAccessService access)
    {
        Db = db;
        Access = access;
    }

    protected AppDbContext Db { get; }

    protected TenantAccessService Access { get; }

    protected TenantContext Tenant { get; private set; } = null!;

    /// <summary>
    /// Resolves the caller's tenant and verifies the minimum role. Returns null when the caller may
    /// proceed; otherwise the result to return (401 / 400 / 403 / 404 with a reason).
    /// </summary>
    protected async Task<ActionResult?> RequireTenantAsync(string minimumRole, CancellationToken ct)
    {
        var result = await Access.ResolveAsync(HttpContext, minimumRole, ct);
        if (result.Tenant is null)
            return StatusCode(result.StatusCode, new { error = result.Error });

        Tenant = result.Tenant;
        return null;
    }

    protected async Task AuditAsync(string action, string? detail, CancellationToken ct)
    {
        Db.AuditLogs.Add(new AuditLog
        {
            UserId = Tenant?.UserId,
            OrganizationId = Tenant?.OrganizationId,
            Action = action,
            Detail = detail,
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString()
        });
        await Db.SaveChangesAsync(ct);
    }

    protected static string Truncate(string? value, int max) =>
        value is null || value.Length <= max ? value ?? string.Empty : value[..max];
}
