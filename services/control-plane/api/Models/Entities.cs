using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace Becetti.Security.Api.Models;

/// <summary>Application user. Passwords are stored only as BCrypt hashes.</summary>
public sealed class User
{
    public Guid Id { get; set; } = Guid.NewGuid();

    [Required, MaxLength(256)]
    public string Email { get; set; } = string.Empty;

    [MaxLength(128)]
    public string? DisplayName { get; set; }

    [Required]
    public string PasswordHash { get; set; } = string.Empty;

    public bool IsAdmin { get; set; }

    public DateTimeOffset? LastLoginAt { get; set; }

    /// <summary>True once the address was confirmed through a single-use email token.</summary>
    public bool EmailVerified { get; set; }

    /// <summary>True when a TOTP authenticator is enrolled for this account.</summary>
    public bool MfaEnabled { get; set; }

    /// <summary>TOTP secret, encrypted at rest with the server master key. Never returned by the API.</summary>
    [MaxLength(1024)]
    public string? MfaSecretCipher { get; set; }

    /// <summary>Single-use MFA recovery codes, encrypted at rest. Never returned by the API.</summary>
    [MaxLength(2048)]
    public string? MfaRecoveryCodesCipher { get; set; }

    public int FailedLoginAttempts { get; set; }

    /// <summary>Set after repeated failed logins; sign-in is refused until this moment passes.</summary>
    public DateTimeOffset? LockoutEndUtc { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public ICollection<RefreshToken> RefreshTokens { get; set; } = new List<RefreshToken>();
    public ICollection<Device> Devices { get; set; } = new List<Device>();
    public ICollection<OrganizationMembership> OrganizationMemberships { get; set; } = new List<OrganizationMembership>();
}

/// <summary>Tenant boundary for one customer organization or MSP-managed customer.</summary>
public sealed class Organization
{
    public Guid Id { get; set; } = Guid.NewGuid();

    [Required, MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    public Guid CreatedByUserId { get; set; }
    public Guid? ParentOrganizationId { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    // Branding values are tenant-scoped; asset URLs must be validated by the UI/API before use.
    [MaxLength(128)] public string? BrandName { get; set; }
    [MaxLength(512)] public string? LogoUrl { get; set; }
    [MaxLength(16)] public string? PrimaryColor { get; set; }

    /// <summary>
    /// Logo asset stored by the server (validated PNG/JPEG/WebP, at most 256 KiB). An external
    /// logo URL is never accepted; <see cref="LogoUrl"/> is derived from this asset.
    /// </summary>
    [MaxLength(64)] public string? LogoContentType { get; set; }
    [MaxLength(64)] public string? LogoSha256 { get; set; }
    public byte[]? LogoBytes { get; set; }

    /// <summary>White-label support contact shown in the console and the agent.</summary>
    [MaxLength(256)] public string? SupportEmail { get; set; }
    [MaxLength(512)] public string? SupportUrl { get; set; }

    /// <summary>How long telemetry events are kept for this tenant (days).</summary>
    public int RetentionDays { get; set; } = 90;

    /// <summary>Opt-in: anonymous indicator sightings from this tenant feed the shared Threat Cloud.</summary>
    public bool ThreatSharingOptIn { get; set; }

    /// <summary>When true, members must sign in through the configured identity provider.</summary>
    public bool SsoRequired { get; set; }

    /// <summary>Comma-separated email domains allowed to join this tenant through SSO (empty = any).</summary>
    [MaxLength(1024)] public string? AllowedEmailDomains { get; set; }

    public User CreatedBy { get; set; } = null!;
    public Organization? ParentOrganization { get; set; }
    public ICollection<OrganizationMembership> Memberships { get; set; } = new List<OrganizationMembership>();
    public ICollection<Device> Devices { get; set; } = new List<Device>();
    public ICollection<AuditLog> AuditLogs { get; set; } = new List<AuditLog>();
}

/// <summary>Membership and least-privilege role within one organization.</summary>
public sealed class OrganizationMembership
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid OrganizationId { get; set; }
    public Guid UserId { get; set; }

    /// <summary>Owner, Admin, Analyst, or Viewer.</summary>
    [Required, MaxLength(16)]
    public string Role { get; set; } = "Viewer";

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public Guid AddedByUserId { get; set; }

    public Organization Organization { get; set; } = null!;
    public User User { get; set; } = null!;
    public User AddedBy { get; set; } = null!;
}

/// <summary>Hashed refresh token (the raw token is only ever shown once, at issuance).</summary>
public sealed class RefreshToken
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid UserId { get; set; }

    [Required]
    public string TokenHash { get; set; } = string.Empty;

    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? RevokedAt { get; set; }

    public User User { get; set; } = null!;
}

/// <summary>Cached file-reputation verdict. Only real provider responses are stored.</summary>
public sealed class ReputationEntry
{
    public Guid Id { get; set; } = Guid.NewGuid();

    [Required, MaxLength(64)]
    public string Sha256 { get; set; } = string.Empty;

    /// <summary>clean | malicious | suspicious | unknown</summary>
    [Required, MaxLength(32)]
    public string Verdict { get; set; } = "unknown";

    [Required, MaxLength(64)]
    public string Source { get; set; } = string.Empty;

    [MaxLength(1024)]
    public string? Detail { get; set; }

    public DateTimeOffset FirstSeenAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastCheckedAt { get; set; } = DateTimeOffset.UtcNow;
    public long TimesSeen { get; set; }
}

/// <summary>Published application release (for the update-check endpoint).</summary>
public sealed class ReleaseVersion
{
    public Guid Id { get; set; } = Guid.NewGuid();

    [Required, MaxLength(32)]
    public string Version { get; set; } = string.Empty;

    [Required, MaxLength(32)]
    public string Channel { get; set; } = "stable";

    [MaxLength(8192)]
    public string? ReleaseNotes { get; set; }

    [MaxLength(1024)]
    public string? StoreUrl { get; set; }

    public bool IsMandatory { get; set; }
    public DateTimeOffset PublishedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// A device that has checked in under a signed-in user's account, for the
/// multi-device dashboard. "DeviceId" is a stable identifier generated once
/// on each installation (stored locally in app settings) — it is how the
/// same physical device is recognized across repeated heartbeats, separate
/// from the database row's own Id.
/// </summary>
public sealed class Device
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }
    public Guid UserId { get; set; }

    [Required, MaxLength(128)]
    public string DeviceId { get; set; } = string.Empty;

    [Required, MaxLength(128)]
    public string DeviceName { get; set; } = string.Empty;

    [Required, MaxLength(64)]
    public string Platform { get; set; } = string.Empty;

    [Required, MaxLength(32)]
    public string AppVersion { get; set; } = string.Empty;

    public DateTimeOffset FirstSeenAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastSeenAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>True once the device redeemed an enrollment token and holds a device credential.</summary>
    public bool Enrolled { get; set; }

    /// <summary>Last state reported by the agent's network isolation guard.</summary>
    public bool Isolated { get; set; }

    /// <summary>Policy the device last fetched and the version it confirmed applying.</summary>
    public Guid? AppliedPolicyId { get; set; }
    public int? AppliedPolicyVersion { get; set; }
    public DateTimeOffset? AppliedPolicyAt { get; set; }

    /// <summary>Compact status from the last heartbeat (JSON, display only).</summary>
    [MaxLength(4000)]
    public string? StatusJson { get; set; }

    public DateTimeOffset? StatusReportedAt { get; set; }

    public User User { get; set; } = null!;
    public Organization Organization { get; set; } = null!;
}

/// <summary>Server-side audit trail for security-relevant actions.</summary>
public sealed class AuditLog
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;

    public Guid? UserId { get; set; }
    public Guid? OrganizationId { get; set; }

    [Required, MaxLength(128)]
    public string Action { get; set; } = string.Empty;

    [MaxLength(2048)]
    public string? Detail { get; set; }

    [MaxLength(64)]
    public string? IpAddress { get; set; }

    public Organization? Organization { get; set; }
}
