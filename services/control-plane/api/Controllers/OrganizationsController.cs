using System.Security.Claims;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>Tenant and membership administration. Every operation is scoped to an authenticated membership.</summary>
[ApiController]
[Route("api/v1/organizations")]
[Authorize]
[EnableRateLimiting("api")]
public sealed class OrganizationsController : ControllerBase
{
    private readonly AppDbContext _db;

    public OrganizationsController(AppDbContext db) => _db = db;

    [HttpGet]
    public async Task<ActionResult<List<OrganizationResponse>>> ListMine(CancellationToken ct)
    {
        var userId = GetCurrentUserId();
        if (userId is null) return Unauthorized();

        var memberships = await _db.OrganizationMemberships
            .AsNoTracking()
            .Where(m => m.UserId == userId.Value)
            .Select(m => new OrganizationResponse
            {
                Id = m.OrganizationId,
                Name = m.Organization.Name,
                ParentOrganizationId = m.Organization.ParentOrganizationId,
                Role = m.Role,
                CreatedAt = m.Organization.CreatedAt,
                BrandName = m.Organization.BrandName,
                LogoUrl = m.Organization.LogoBytes != null ? "/api/v1/branding/logo" : null,
                PrimaryColor = m.Organization.PrimaryColor
            })
            .OrderBy(o => o.Name)
            .ToListAsync(ct);

        return Ok(memberships);
    }

    [HttpGet("{organizationId:guid}")]
    public async Task<ActionResult<OrganizationResponse>> Get(Guid organizationId, CancellationToken ct)
    {
        var userId = GetCurrentUserId();
        if (userId is null) return Unauthorized();

        var response = await _db.OrganizationMemberships.AsNoTracking()
            .Where(m => m.OrganizationId == organizationId && m.UserId == userId.Value)
            .Select(m => new OrganizationResponse
            {
                Id = m.OrganizationId,
                Name = m.Organization.Name,
                ParentOrganizationId = m.Organization.ParentOrganizationId,
                Role = m.Role,
                CreatedAt = m.Organization.CreatedAt,
                BrandName = m.Organization.BrandName,
                LogoUrl = m.Organization.LogoBytes != null ? "/api/v1/branding/logo" : null,
                PrimaryColor = m.Organization.PrimaryColor
            })
            .FirstOrDefaultAsync(ct);
        if (response is null) return NotFound();
        return Ok(response);
    }

    [HttpPost]
    public async Task<ActionResult<OrganizationResponse>> Create([FromBody] CreateOrganizationRequest request, CancellationToken ct)
    {
        var userId = GetCurrentUserId();
        if (userId is null) return Unauthorized();
        if (!ModelState.IsValid) return ValidationProblem(ModelState);
        if (request.Name.Trim().Length < 2)
            return BadRequest(new { error = "Organization name must contain at least two non-space characters." });
        if (!string.IsNullOrWhiteSpace(request.LogoUrl))
            return BadRequest(new { error = "An external logo URL is not accepted; upload the logo with POST /api/v1/branding/logo." });

        if (request.ParentOrganizationId.HasValue)
        {
            var parentMembership = await _db.OrganizationMemberships.AsNoTracking().FirstOrDefaultAsync(
                m => m.OrganizationId == request.ParentOrganizationId.Value && m.UserId == userId.Value, ct);
            if (parentMembership is null || !CanAdminister(parentMembership.Role))
                return NotFound(); // Do not disclose another tenant's existence.
        }

        var organization = new Organization
        {
            Name = request.Name.Trim(),
            CreatedByUserId = userId.Value,
            ParentOrganizationId = request.ParentOrganizationId,
            BrandName = NormalizeOptional(request.BrandName),
            LogoUrl = null, // the logo is an asset stored by the server, never an external URL
            PrimaryColor = NormalizeColor(request.PrimaryColor)
        };
        organization.Memberships.Add(new OrganizationMembership
        {
            UserId = userId.Value,
            AddedByUserId = userId.Value,
            Role = "Owner"
        });
        _db.Organizations.Add(organization);
        await _db.SaveChangesAsync(ct);
        await AuditAsync(userId.Value, organization.Id, "organization.create", organization.Name, ct);

        var response = new OrganizationResponse
        {
            Id = organization.Id,
            Name = organization.Name,
            ParentOrganizationId = organization.ParentOrganizationId,
            Role = "Owner",
            CreatedAt = organization.CreatedAt,
            BrandName = organization.BrandName,
            LogoUrl = organization.LogoUrl,
            PrimaryColor = organization.PrimaryColor
        };
        return CreatedAtAction(nameof(Get), new { organizationId = organization.Id }, response);
    }

    [HttpPut("{organizationId:guid}/branding")]
    public async Task<IActionResult> UpdateBranding(Guid organizationId, [FromBody] UpdateOrganizationBrandingRequest request, CancellationToken ct)
    {
        var userId = GetCurrentUserId();
        if (userId is null) return Unauthorized();
        if (!ModelState.IsValid) return ValidationProblem(ModelState);

        var membership = await _db.OrganizationMemberships.FirstOrDefaultAsync(
            m => m.OrganizationId == organizationId && m.UserId == userId.Value, ct);
        if (membership is null) return NotFound();
        if (!CanAdminister(membership.Role)) return Forbid();

        var organization = await _db.Organizations.FirstOrDefaultAsync(o => o.Id == organizationId, ct);
        if (organization is null) return NotFound();

        // The logo is an asset stored by the server (POST /api/v1/branding/logo), never an
        // external URL: a tenant must not be able to make a console or endpoint load a third party.
        if (!string.IsNullOrWhiteSpace(request.LogoUrl))
            return BadRequest(new { error = "An external logo URL is not accepted; upload the logo with POST /api/v1/branding/logo." });
        if (request.BrandName is { Length: > 0 } brandName && brandName.Any(char.IsControl))
            return BadRequest(new { error = "The brand name must not contain control characters." });

        organization.BrandName = NormalizeOptional(request.BrandName);
        organization.LogoUrl = null;
        organization.PrimaryColor = NormalizeColor(request.PrimaryColor);
        await _db.SaveChangesAsync(ct);
        await AuditAsync(userId.Value, organizationId, "organization.branding.update", "Tenant branding updated", ct);
        return NoContent();
    }

    [HttpGet("{organizationId:guid}/members")]
    public async Task<ActionResult<List<OrganizationMemberResponse>>> ListMembers(Guid organizationId, CancellationToken ct)
    {
        var userId = GetCurrentUserId();
        if (userId is null) return Unauthorized();
        if (!await HasMembershipAsync(organizationId, userId.Value, ct)) return NotFound();

        var members = await _db.OrganizationMemberships.AsNoTracking()
            .Where(m => m.OrganizationId == organizationId)
            .OrderBy(m => m.User.Email)
            .Select(m => new OrganizationMemberResponse
            {
                UserId = m.UserId,
                Email = m.User.Email,
                Role = m.Role,
                CreatedAt = m.CreatedAt
            })
            .ToListAsync(ct);
        return Ok(members);
    }

    /// <summary>Adds an already-registered account. Invitations/email delivery will be a separate verified integration.</summary>
    [HttpPost("{organizationId:guid}/members")]
    public async Task<IActionResult> AddMember(Guid organizationId, [FromBody] AddOrganizationMemberRequest request, CancellationToken ct)
    {
        var userId = GetCurrentUserId();
        if (userId is null) return Unauthorized();
        if (!ModelState.IsValid) return ValidationProblem(ModelState);

        var actor = await _db.OrganizationMemberships.FirstOrDefaultAsync(
            m => m.OrganizationId == organizationId && m.UserId == userId.Value, ct);
        if (actor is null) return NotFound();
        if (!CanAdminister(actor.Role)) return Forbid();

        var role = NormalizeRole(request.Role);
        if (role is null || role == "Owner")
            return BadRequest(new { error = "Role must be Admin, Analyst, or Viewer. Owner transfer is not supported by this endpoint." });
        if (actor.Role == "Admin" && role == "Admin") return Forbid();

        var email = request.Email.Trim().ToLowerInvariant();
        var target = await _db.Users.FirstOrDefaultAsync(u => u.Email == email, ct);
        if (target is null) return NotFound(new { error = "The account must register before it can be added." });
        if (await HasMembershipAsync(organizationId, target.Id, ct))
            return Conflict(new { error = "The account is already a member of this organization." });

        _db.OrganizationMemberships.Add(new OrganizationMembership
        {
            OrganizationId = organizationId,
            UserId = target.Id,
            AddedByUserId = userId.Value,
            Role = role
        });
        await _db.SaveChangesAsync(ct);
        await AuditAsync(userId.Value, organizationId, "organization.member.add", $"{email} ({role})", ct);
        return NoContent();
    }

    [HttpDelete("{organizationId:guid}/members/{memberUserId:guid}")]
    public async Task<IActionResult> RemoveMember(Guid organizationId, Guid memberUserId, CancellationToken ct)
    {
        var userId = GetCurrentUserId();
        if (userId is null) return Unauthorized();

        var actor = await _db.OrganizationMemberships.FirstOrDefaultAsync(
            m => m.OrganizationId == organizationId && m.UserId == userId.Value, ct);
        if (actor is null) return NotFound();
        if (!CanAdminister(actor.Role)) return Forbid();

        var target = await _db.OrganizationMemberships.FirstOrDefaultAsync(
            m => m.OrganizationId == organizationId && m.UserId == memberUserId, ct);
        if (target is null) return NotFound();
        if (target.Role == "Owner")
        {
            var owners = await _db.OrganizationMemberships.CountAsync(
                m => m.OrganizationId == organizationId && m.Role == "Owner", ct);
            if (owners <= 1) return Conflict(new { error = "An organization must retain at least one owner." });
            if (actor.Role != "Owner") return Forbid();
        }

        _db.OrganizationMemberships.Remove(target);
        await _db.SaveChangesAsync(ct);
        await AuditAsync(userId.Value, organizationId, "organization.member.remove", memberUserId.ToString(), ct);
        return NoContent();
    }

    private Guid? GetCurrentUserId()
    {
        var sub = User.FindFirstValue(ClaimTypes.NameIdentifier) ?? User.FindFirstValue("sub");
        return Guid.TryParse(sub, out var id) ? id : null;
    }

    private Task<bool> HasMembershipAsync(Guid organizationId, Guid userId, CancellationToken ct) =>
        _db.OrganizationMemberships.AnyAsync(m => m.OrganizationId == organizationId && m.UserId == userId, ct);

    internal static bool CanAdminister(string role) => role is "Owner" or "Admin";

    internal static string? NormalizeRole(string? role) => role?.Trim().ToLowerInvariant() switch
    {
        "admin" => "Admin",
        "analyst" => "Analyst",
        "viewer" => "Viewer",
        "owner" => "Owner",
        _ => null
    };

    private static string? NormalizeOptional(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static string? NormalizeColor(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var color = value.Trim();
        return System.Text.RegularExpressions.Regex.IsMatch(color, "^#[0-9A-Fa-f]{6}$") ? color.ToUpperInvariant() : null;
    }

    private async Task AuditAsync(Guid userId, Guid organizationId, string action, string detail, CancellationToken ct)
    {
        _db.AuditLogs.Add(new AuditLog
        {
            UserId = userId,
            OrganizationId = organizationId,
            Action = action,
            Detail = detail,
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString()
        });
        await _db.SaveChangesAsync(ct);
    }
}
