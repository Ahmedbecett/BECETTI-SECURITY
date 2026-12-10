using System.Security.Cryptography;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Organization API keys for integrations (SIEM, PSA, scripting). A key is scoped to one tenant;
/// "read" maps to Viewer, "write" to Analyst and "admin" to Admin.
/// </summary>
[ApiController]
[Route("api/v1/api-keys")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class ApiKeysController : TenantControllerBase
{
    private static readonly string[] AllowedScopes = { "read", "write", "admin" };

    public ApiKeysController(AppDbContext db, TenantAccessService access) : base(db, access)
    {
    }

    [HttpGet]
    public async Task<ActionResult<List<ApiKeyResponse>>> List(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var keys = await Db.ApiKeys.AsNoTracking()
            .Where(k => k.OrganizationId == Tenant.OrganizationId)
            .OrderByDescending(k => k.CreatedAt)
            .ToListAsync(ct);
        return keys.Select(ToResponse).ToList();
    }

    [HttpPost]
    public async Task<ActionResult<ApiKeyCreatedResponse>> Create([FromBody] CreateApiKeyRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var scopes = ParseScopes(request.Scopes);
        if (scopes is null)
            return BadRequest(new { error = "scopes must be a comma-separated subset of: read, write, admin." });

        var raw = "bsk_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var key = new ApiKey
        {
            OrganizationId = Tenant.OrganizationId,
            Name = request.Name.Trim(),
            Prefix = raw[..12],
            KeyHash = TokenService.HashToken(raw),
            Scopes = string.Join(",", scopes),
            CreatedByUserId = Tenant.UserId,
            CreatedAt = DateTimeOffset.UtcNow
        };
        Db.ApiKeys.Add(key);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("apikey.create", $"{key.Name} ({key.Prefix}, {key.Scopes})", ct);

        return Ok(new ApiKeyCreatedResponse
        {
            Id = key.Id,
            Name = key.Name,
            Key = raw,
            Prefix = key.Prefix,
            Scopes = key.Scopes
        });
    }

    [HttpDelete("{keyId:guid}")]
    public async Task<IActionResult> Revoke(Guid keyId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var key = await Db.ApiKeys.FirstOrDefaultAsync(
            k => k.Id == keyId && k.OrganizationId == Tenant.OrganizationId, ct);
        if (key is null)
            return NotFound();
        if (key.RevokedAt is not null)
            return NoContent();

        key.RevokedAt = DateTimeOffset.UtcNow;
        await Db.SaveChangesAsync(ct);
        await AuditAsync("apikey.revoke", $"{key.Name} ({key.Prefix})", ct);
        return NoContent();
    }

    private static List<string>? ParseScopes(string raw)
    {
        var scopes = raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(s => s.ToLowerInvariant())
            .Distinct()
            .ToList();
        if (scopes.Count == 0 || scopes.Any(s => !AllowedScopes.Contains(s)))
            return null;
        return scopes;
    }

    private static ApiKeyResponse ToResponse(ApiKey key) => new()
    {
        Id = key.Id,
        Name = key.Name,
        Prefix = key.Prefix,
        Scopes = key.Scopes,
        CreatedAt = key.CreatedAt,
        LastUsedAt = key.LastUsedAt,
        RevokedAt = key.RevokedAt
    };
}
