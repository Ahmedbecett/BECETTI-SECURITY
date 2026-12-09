using System.Security.Claims;
using System.Security.Cryptography;
using Becetti.Security.Api.Auth;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Tenant branding. The logo is an asset stored by the server (validated image bytes), never an
/// external URL: a tenant cannot make the console or an endpoint load a third-party resource.
/// Every read and write is resolved to the caller's own organization.
/// </summary>
[ApiController]
[Route("api/v1/branding")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class BrandingController : TenantControllerBase
{
    public const int MaxLogoBytes = 256 * 1024;

    private static readonly Dictionary<string, byte[]> Signatures = new(StringComparer.OrdinalIgnoreCase)
    {
        ["image/png"] = new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A },
        ["image/jpeg"] = new byte[] { 0xFF, 0xD8, 0xFF },
        ["image/webp"] = new byte[] { 0x52, 0x49, 0x46, 0x46 } // "RIFF"; the "WEBP" tag is checked too
    };

    public BrandingController(AppDbContext db, TenantAccessService access)
        : base(db, access)
    {
    }

    [HttpGet]
    public async Task<ActionResult<BrandingResponse>> Get(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var organization = await Db.Organizations.AsNoTracking()
            .FirstOrDefaultAsync(o => o.Id == Tenant.OrganizationId, ct);
        return organization is null ? NotFound() : ToResponse(organization, "/api/v1/branding/logo");
    }

    /// <summary>
    /// Stores the tenant's logo. The body is the raw image (image/png, image/jpeg or image/webp);
    /// its magic bytes must match the declared type and it must be at most 256 KiB.
    /// </summary>
    [HttpPost("logo")]
    public async Task<IActionResult> UploadLogo(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var contentType = Request.ContentType?.Split(';')[0].Trim() ?? string.Empty;
        if (!Signatures.ContainsKey(contentType))
            return BadRequest(new { error = "The logo must be sent as image/png, image/jpeg or image/webp." });

        using var buffer = new MemoryStream();
        await Request.Body.CopyToAsync(buffer, ct);
        var bytes = buffer.ToArray();
        var error = ValidateImage(contentType, bytes);
        if (error is not null)
            return BadRequest(new { error });

        var organization = await Db.Organizations.FirstOrDefaultAsync(o => o.Id == Tenant.OrganizationId, ct);
        if (organization is null)
            return NotFound();

        organization.LogoContentType = contentType.ToLowerInvariant();
        organization.LogoBytes = bytes;
        organization.LogoSha256 = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        organization.LogoUrl = null; // derived from the stored asset
        await Db.SaveChangesAsync(ct);
        await AuditAsync("branding.logo.upload", $"{organization.LogoContentType} {bytes.Length} bytes {organization.LogoSha256[..12]}", ct);
        return NoContent();
    }

    [HttpGet("logo")]
    public async Task<IActionResult> GetLogo(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var organization = await Db.Organizations.AsNoTracking()
            .FirstOrDefaultAsync(o => o.Id == Tenant.OrganizationId, ct);
        if (organization?.LogoBytes is not { Length: > 0 } bytes || organization.LogoContentType is null)
            return NotFound();

        Response.Headers.CacheControl = "private, max-age=300";
        Response.Headers["X-Content-Type-Options"] = "nosniff";
        Response.Headers["Content-Security-Policy"] = "default-src 'none'; sandbox";
        return File(bytes, organization.LogoContentType, "logo");
    }

    [HttpDelete("logo")]
    public async Task<IActionResult> DeleteLogo(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var organization = await Db.Organizations.FirstOrDefaultAsync(o => o.Id == Tenant.OrganizationId, ct);
        if (organization is null)
            return NotFound();

        organization.LogoBytes = null;
        organization.LogoContentType = null;
        organization.LogoSha256 = null;
        organization.LogoUrl = null;
        await Db.SaveChangesAsync(ct);
        await AuditAsync("branding.logo.delete", "Logo removed", ct);
        return NoContent();
    }

    /// <summary>Returns null when the bytes are an image of the declared type, otherwise the reason.</summary>
    internal static string? ValidateImage(string contentType, byte[] bytes)
    {
        if (bytes.Length == 0)
            return "The image is empty.";
        if (bytes.Length > MaxLogoBytes)
            return $"The image is {bytes.Length} bytes; the limit is {MaxLogoBytes} bytes.";

        var signature = Signatures[contentType];
        if (bytes.Length < signature.Length || !bytes.Take(signature.Length).SequenceEqual(signature))
            return "The file content does not match the declared image type.";

        if (string.Equals(contentType, "image/webp", StringComparison.OrdinalIgnoreCase) &&
            (bytes.Length < 12 || bytes[8] != 'W' || bytes[9] != 'E' || bytes[10] != 'B' || bytes[11] != 'P'))
            return "The file content does not match the declared image type.";

        return null;
    }

    internal static BrandingResponse ToResponse(Organization organization, string logoPath) => new()
    {
        BrandName = organization.BrandName,
        PrimaryColor = organization.PrimaryColor,
        HasLogo = organization.LogoBytes is { Length: > 0 },
        LogoUrl = organization.LogoBytes is { Length: > 0 } ? logoPath : null,
        SupportEmail = organization.SupportEmail,
        SupportUrl = organization.SupportUrl
    };
}

/// <summary>Branding of the endpoint's own organization, resolved from the device credential.</summary>
[ApiController]
[Route("api/v1/agent/branding")]
[Authorize(AuthenticationSchemes = DeviceAuthenticationHandler.SchemeName)]
[EnableRateLimiting("agent")]
public sealed class AgentBrandingController : ControllerBase
{
    private readonly AppDbContext _db;

    public AgentBrandingController(AppDbContext db)
    {
        _db = db;
    }

    [HttpGet]
    public async Task<ActionResult<BrandingResponse>> Get(CancellationToken ct)
    {
        var organization = await CurrentOrganizationAsync(ct);
        return organization is null
            ? Unauthorized()
            : BrandingController.ToResponse(organization, "/api/v1/agent/branding/logo");
    }

    [HttpGet("logo")]
    public async Task<IActionResult> GetLogo(CancellationToken ct)
    {
        var organization = await CurrentOrganizationAsync(ct);
        if (organization is null)
            return Unauthorized();
        if (organization.LogoBytes is not { Length: > 0 } bytes || organization.LogoContentType is null)
            return NotFound();

        Response.Headers.CacheControl = "private, max-age=300";
        Response.Headers["X-Content-Type-Options"] = "nosniff";
        Response.Headers["Content-Security-Policy"] = "default-src 'none'; sandbox";
        return File(bytes, organization.LogoContentType, "logo");
    }

    private async Task<Organization?> CurrentOrganizationAsync(CancellationToken ct)
    {
        var raw = User.FindFirstValue(DeviceAuthenticationHandler.DeviceRecordIdClaim);
        if (!Guid.TryParse(raw, out var deviceRecordId))
            return null;

        var device = await _db.Devices.AsNoTracking().FirstOrDefaultAsync(d => d.Id == deviceRecordId, ct);
        return device is null
            ? null
            : await _db.Organizations.AsNoTracking().FirstOrDefaultAsync(o => o.Id == device.OrganizationId, ct);
    }
}
