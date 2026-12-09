using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Tenant settings that are not branding: support contacts (white-label), telemetry retention,
/// Threat Cloud sharing and single sign-on requirements.
/// </summary>
[ApiController]
[Route("api/v1/organizations/{organizationId:guid}/settings")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class OrganizationSettingsController : TenantControllerBase
{
    private readonly IConfiguration _configuration;

    public OrganizationSettingsController(AppDbContext db, TenantAccessService access, IConfiguration configuration)
        : base(db, access)
    {
        _configuration = configuration;
    }

    [HttpGet]
    public async Task<ActionResult<OrganizationSettingsResponse>> Get(Guid organizationId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;
        if (Tenant.OrganizationId != organizationId)
            return NotFound();

        var organization = await Db.Organizations.AsNoTracking().FirstOrDefaultAsync(o => o.Id == organizationId, ct);
        return organization is null ? NotFound() : ToResponse(organization);
    }

    [HttpPut]
    public async Task<ActionResult<OrganizationSettingsResponse>> Update(
        Guid organizationId,
        [FromBody] UpdateOrganizationSettingsRequest request,
        CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;
        if (Tenant.OrganizationId != organizationId)
            return NotFound();

        var organization = await Db.Organizations.FirstOrDefaultAsync(o => o.Id == organizationId, ct);
        if (organization is null)
            return NotFound();

        if (request.SsoRequired is bool ssoRequired && ssoRequired != organization.SsoRequired)
        {
            if (!Tenant.IsOwner)
                return StatusCode(StatusCodes.Status403Forbidden,
                    new { error = "Only an Owner can change whether single sign-on is required." });
            if (ssoRequired &&
                (string.IsNullOrWhiteSpace(_configuration["Sso:Authority"]) || string.IsNullOrWhiteSpace(_configuration["Sso:ClientId"])))
                return StatusCode(StatusCodes.Status503ServiceUnavailable,
                    new { error = "Single sign-on is not configured on this server (Sso:Authority / Sso:ClientId)." });
            organization.SsoRequired = ssoRequired;
        }

        if (request.SupportEmail is not null)
            organization.SupportEmail = string.IsNullOrWhiteSpace(request.SupportEmail) ? null : request.SupportEmail.Trim();
        if (request.SupportUrl is not null)
            organization.SupportUrl = string.IsNullOrWhiteSpace(request.SupportUrl) ? null : request.SupportUrl.Trim();
        if (request.RetentionDays is int days)
            organization.RetentionDays = days;
        var withdrew = request.ThreatSharingOptIn is false && organization.ThreatSharingOptIn;
        if (request.ThreatSharingOptIn is bool sharing)
            organization.ThreatSharingOptIn = sharing;
        if (request.AllowedEmailDomains is not null)
            organization.AllowedEmailDomains = string.IsNullOrWhiteSpace(request.AllowedEmailDomains) ? null : request.AllowedEmailDomains.Trim();

        await Db.SaveChangesAsync(ct);
        if (withdrew)
        {
            // The tenant's sightings must stop counting in the Threat Cloud right away.
            var telemetry = HttpContext.RequestServices.GetRequiredService<TelemetryService>();
            await telemetry.RecomputeSourceCountsAsync(organization.Id, ct);
        }
        await AuditAsync(
            "organization.settings.update",
            $"retention={organization.RetentionDays}d sharing={organization.ThreatSharingOptIn} ssoRequired={organization.SsoRequired}",
            ct);
        return ToResponse(organization);
    }

    private static OrganizationSettingsResponse ToResponse(Organization organization) => new()
    {
        OrganizationId = organization.Id,
        SupportEmail = organization.SupportEmail,
        SupportUrl = organization.SupportUrl,
        RetentionDays = organization.RetentionDays,
        ThreatSharingOptIn = organization.ThreatSharingOptIn,
        SsoRequired = organization.SsoRequired,
        AllowedEmailDomains = organization.AllowedEmailDomains
    };
}
