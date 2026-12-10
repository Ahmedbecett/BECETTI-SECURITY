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
/// Enrollment tokens let an endpoint join the tenant without a user session (MSI / GPO / Intune
/// deployment). The raw token is shown once at creation; only its SHA-256 hash is stored, and it
/// can be limited to a number of uses, an expiry and a device group.
/// </summary>
[ApiController]
[Route("api/v1/enrollment-tokens")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class EnrollmentTokensController : TenantControllerBase
{
    public EnrollmentTokensController(AppDbContext db, TenantAccessService access) : base(db, access)
    {
    }

    [HttpGet]
    public async Task<ActionResult<List<EnrollmentTokenResponse>>> List(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var tokens = await Db.EnrollmentTokens.AsNoTracking()
            .Where(t => t.OrganizationId == Tenant.OrganizationId)
            .OrderByDescending(t => t.CreatedAt)
            .ToListAsync(ct);
        return tokens.Select(ToResponse).ToList();
    }

    [HttpPost]
    public async Task<ActionResult<EnrollmentTokenCreatedResponse>> Create([FromBody] CreateEnrollmentTokenRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        if (request.GroupId is Guid groupId)
        {
            var groupExists = await Db.DeviceGroups.AnyAsync(
                g => g.Id == groupId && g.OrganizationId == Tenant.OrganizationId, ct);
            if (!groupExists)
                return BadRequest(new { error = "The group was not found in this organization." });
        }

        var now = DateTimeOffset.UtcNow;
        var raw = "bse_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var token = new EnrollmentToken
        {
            OrganizationId = Tenant.OrganizationId,
            GroupId = request.GroupId,
            TokenHash = TokenService.HashToken(raw),
            TokenPrefix = raw[..12],
            Label = string.IsNullOrWhiteSpace(request.Label) ? "Enrollment token" : request.Label.Trim(),
            MaxUses = request.MaxUses,
            Uses = 0,
            ExpiresAt = now.AddHours(request.ExpiresInHours),
            CreatedByUserId = Tenant.UserId,
            CreatedAt = now
        };
        Db.EnrollmentTokens.Add(token);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("enrollment.token.create", $"{token.Label} ({token.TokenPrefix}, {token.MaxUses} use(s))", ct);

        return Ok(new EnrollmentTokenCreatedResponse
        {
            Id = token.Id,
            Token = raw,
            Prefix = token.TokenPrefix,
            Label = token.Label,
            MaxUses = token.MaxUses,
            ExpiresAt = token.ExpiresAt,
            GroupId = token.GroupId
        });
    }

    [HttpDelete("{tokenId:guid}")]
    public async Task<IActionResult> Revoke(Guid tokenId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var token = await Db.EnrollmentTokens
            .FirstOrDefaultAsync(t => t.Id == tokenId && t.OrganizationId == Tenant.OrganizationId, ct);
        if (token is null)
            return NotFound();
        if (token.RevokedAt is not null)
            return NoContent();

        token.RevokedAt = DateTimeOffset.UtcNow;
        await Db.SaveChangesAsync(ct);
        await AuditAsync("enrollment.token.revoke", $"{token.Label} ({token.TokenPrefix})", ct);
        return NoContent();
    }

    private static EnrollmentTokenResponse ToResponse(EnrollmentToken token) => new()
    {
        Id = token.Id,
        Prefix = token.TokenPrefix,
        Label = token.Label,
        MaxUses = token.MaxUses,
        Uses = token.Uses,
        ExpiresAt = token.ExpiresAt,
        CreatedAt = token.CreatedAt,
        RevokedAt = token.RevokedAt,
        GroupId = token.GroupId
    };
}
