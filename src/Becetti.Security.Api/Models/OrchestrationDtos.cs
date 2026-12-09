using System.ComponentModel.DataAnnotations;
using System.Text.Json;

namespace Becetti.Security.Api.Models;

// ------------------------------- Patch orchestration -------------------------------

public sealed class UpsertPatchRingRequest
{
    [Required, MinLength(2), MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    /// <summary>Lower rings roll out first.</summary>
    [Range(0, 1000)]
    public int Order { get; set; }

    /// <summary>Winget (third-party packages by pinned id). App-version rings are not available in this release.</summary>
    [Required, RegularExpression("^(Winget|Agent)$")]
    public string Kind { get; set; } = "Winget";

    /// <summary>Winget package identifiers (Kind = Winget). Identifiers only - never a command line.</summary>
    public List<string> PackageIds { get; set; } = new();

    /// <summary>App version to roll out (Kind = Agent).</summary>
    [MaxLength(32)]
    public string? TargetVersion { get; set; }

    /// <summary>App version to roll back to when a device reports a failure (Kind = Agent).</summary>
    [MaxLength(32)]
    public string? RollbackVersion { get; set; }

    /// <summary>Devices in this group receive the ring (null = every enrolled device of the tenant).</summary>
    public Guid? GroupId { get; set; }

    /// <summary>When set, commands are only issued while this window is open.</summary>
    public Guid? MaintenanceWindowId { get; set; }
}

public sealed class PatchRingResponse
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public int Order { get; set; }
    public string Kind { get; set; } = string.Empty;
    public List<string> PackageIds { get; set; } = new();
    public string? TargetVersion { get; set; }
    public string? RollbackVersion { get; set; }
    public Guid? GroupId { get; set; }
    public Guid? MaintenanceWindowId { get; set; }
    public string Status { get; set; } = string.Empty;
    public Guid? CreatedByUserId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }

    public int PendingCount { get; set; }
    public int InstalledCount { get; set; }
    public int FailedCount { get; set; }
    public int SkippedCount { get; set; }
    public int RolledBackCount { get; set; }
}

public sealed class PatchDispatchRequest
{
    /// <summary>Must be true: a rollout is never started silently.</summary>
    public bool Confirm { get; set; }
}

public sealed class PatchDispatchResponse
{
    public int CommandsIssued { get; set; }
    public int AlreadyDone { get; set; }
    public int InFlight { get; set; }
    public int AttemptLimitReached { get; set; }
    public List<string> Notes { get; set; } = new();
}

public sealed class PatchResultResponse
{
    public Guid Id { get; set; }
    public Guid RingId { get; set; }
    public Guid DeviceRecordId { get; set; }
    public string DeviceName { get; set; } = string.Empty;
    public string PackageId { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public string? Version { get; set; }
    public string? Detail { get; set; }
    public DateTimeOffset ReportedAt { get; set; }
}

public sealed class UpsertMaintenanceWindowRequest
{
    [Required, MinLength(2), MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    /// <summary>Bit mask, bit 0 = Sunday … bit 6 = Saturday (1-127).</summary>
    [Range(1, 127)]
    public int DaysMask { get; set; } = 0b1111111;

    public TimeSpan StartTime { get; set; } = TimeSpan.Zero;

    public TimeSpan EndTime { get; set; } = TimeSpan.FromHours(6);

    [Required, MaxLength(128)]
    public string TimeZoneId { get; set; } = "UTC";

    public bool Active { get; set; } = true;
}

public sealed class MaintenanceWindowResponse
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public int DaysMask { get; set; }
    public TimeSpan StartTime { get; set; }
    public TimeSpan EndTime { get; set; }
    public string TimeZoneId { get; set; } = string.Empty;
    public bool Active { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

// ------------------------------- Software inventory -------------------------------

public sealed class InventoryPackageInput
{
    [Required, MaxLength(128)]
    public string Id { get; set; } = string.Empty;

    [MaxLength(256)]
    public string Name { get; set; } = string.Empty;

    [MaxLength(64)]
    public string InstalledVersion { get; set; } = string.Empty;

    [MaxLength(64)]
    public string AvailableVersion { get; set; } = string.Empty;
}

public sealed class InventoryUploadRequest
{
    public bool PackageManagerAvailable { get; set; } = true;

    [Required, MaxLength(2000)]
    public List<InventoryPackageInput> Packages { get; set; } = new();
}

public sealed class InventoryResponse
{
    public Guid DeviceRecordId { get; set; }
    public string DeviceName { get; set; } = string.Empty;
    public DateTimeOffset CollectedAt { get; set; }
    public int PackageCount { get; set; }
    public int OutdatedCount { get; set; }
    public bool PackageManagerAvailable { get; set; }
    public List<InventoryPackageInput> Packages { get; set; } = new();
}

// ------------------------------- Compliance evidence -------------------------------

public sealed class GenerateEvidenceRequest
{
    /// <summary>CIS | ISO27001 | SOC2 | NIST | GDPR.</summary>
    [Required, RegularExpression("^(CIS|ISO27001|SOC2|NIST|GDPR)$")]
    public string Framework { get; set; } = "CIS";

    /// <summary>Null = tenant-wide bundle.</summary>
    public Guid? DeviceRecordId { get; set; }
}

public sealed class EvidenceResponse
{
    public Guid Id { get; set; }
    public Guid OrganizationId { get; set; }
    public Guid? DeviceRecordId { get; set; }
    public string Framework { get; set; } = string.Empty;
    public DateTimeOffset GeneratedAt { get; set; }
    public int Score { get; set; }
    public int PassCount { get; set; }
    public int FailCount { get; set; }
    public int NotMeasuredCount { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public string? Signature { get; set; }
    public string? KeyId { get; set; }
    public string? PreviousHash { get; set; }

    /// <summary>Result of re-hashing the stored report and verifying the signature at read time.</summary>
    public bool IntegrityVerified { get; set; }

    public string? IntegrityNote { get; set; }

    public JsonElement Report { get; set; }
}

public sealed class EvidenceSummaryResponse
{
    public Guid Id { get; set; }
    public Guid? DeviceRecordId { get; set; }
    public string Framework { get; set; } = string.Empty;
    public DateTimeOffset GeneratedAt { get; set; }
    public int Score { get; set; }
    public int PassCount { get; set; }
    public int FailCount { get; set; }
    public int NotMeasuredCount { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public string? KeyId { get; set; }
}

public sealed class UpsertEvidenceScheduleRequest
{
    [Required, RegularExpression("^(CIS|ISO27001|SOC2|NIST|GDPR)$")]
    public string Framework { get; set; } = "CIS";

    [Range(1, 8760)]
    public int IntervalHours { get; set; } = 24;

    public bool Enabled { get; set; } = true;
}

public sealed class EvidenceScheduleResponse
{
    public Guid Id { get; set; }
    public string Framework { get; set; } = string.Empty;
    public int IntervalHours { get; set; }
    public bool Enabled { get; set; }
    public DateTimeOffset NextRunAt { get; set; }
    public DateTimeOffset? LastRunAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

// ------------------------------- Managed scripts -------------------------------

public sealed class UpsertScriptRequest
{
    [Required, MinLength(2), MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    [MaxLength(1000)]
    public string? Description { get; set; }

    /// <summary>PowerShell body. Every command it calls must be listed in AllowedCommands.</summary>
    [Required, MinLength(1), MaxLength(16000)]
    public string Body { get; set; } = string.Empty;

    [Range(10, 900)]
    public int TimeoutSeconds { get; set; } = 120;

    [Range(500, 8000)]
    public int MaxOutputChars { get; set; } = 8000;

    /// <summary>Commands / executables the script may call (1-64 entries).</summary>
    [Required, MinLength(1), MaxLength(64)]
    public List<string> AllowedCommands { get; set; } = new();
}

public sealed class ScriptResponse
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }
    public int Version { get; set; }
    public string Body { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public int TimeoutSeconds { get; set; }
    public int MaxOutputChars { get; set; }
    public List<string> AllowedCommands { get; set; } = new();
    public Guid? CreatedByUserId { get; set; }
    public Guid? ApprovedByUserId { get; set; }
    public DateTimeOffset? ApprovedAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
}

public sealed class RunScriptRequest
{
    [Required, MinLength(1), MaxLength(500)]
    public List<Guid> DeviceRecordIds { get; set; } = new();

    /// <summary>Must be true: a script is never pushed to a fleet silently.</summary>
    public bool Confirm { get; set; }

    [Range(60, 86400)]
    public int? TtlSeconds { get; set; }
}

public sealed class RunScriptResponse
{
    public Guid ScriptId { get; set; }
    public int Version { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public List<Guid> CommandIds { get; set; } = new();
    public List<string> Notes { get; set; } = new();
}

public sealed class AgentScriptDto
{
    public Guid Id { get; set; }
    public int Version { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public string Body { get; set; } = string.Empty;
    public int TimeoutSeconds { get; set; }
    public int MaxOutputChars { get; set; }
    public List<string> AllowedCommands { get; set; } = new();
}

// ------------------------------- Cloud posture -------------------------------

public sealed class UpsertCloudConnectionRequest
{
    /// <summary>Microsoft365 | Aws | Github.</summary>
    [Required, RegularExpression("^(Microsoft365|Aws|Github)$")]
    public string Provider { get; set; } = string.Empty;

    [Required, MinLength(2), MaxLength(128)]
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>Entra tenant id, AWS account id or GitHub organization login.</summary>
    [Required, MinLength(2), MaxLength(128)]
    public string Scope { get; set; } = string.Empty;

    /// <summary>Credential; stored encrypted and never returned.</summary>
    [Required, MinLength(8), MaxLength(2000)]
    public string Secret { get; set; } = string.Empty;

    /// <summary>What the credential is (PAT, app secret, access key pair...).</summary>
    [MaxLength(64)]
    public string? SecretKind { get; set; }

    public bool Enabled { get; set; } = true;
}

public sealed class CloudFinding
{
    public string Id { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;

    /// <summary>Pass | Fail | Unknown.</summary>
    public string Status { get; set; } = "Unknown";

    public string Observed { get; set; } = string.Empty;
    public string Recommendation { get; set; } = string.Empty;
    public string? Limitation { get; set; }
}

public sealed class CloudConnectionResponse
{
    public Guid Id { get; set; }
    public string Provider { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string Scope { get; set; } = string.Empty;
    public string? SecretKind { get; set; }
    public bool Enabled { get; set; }
    public DateTimeOffset? LastCheckedAt { get; set; }
    public string? LastStatus { get; set; }
    public string? LastError { get; set; }
    public List<CloudFinding> Findings { get; set; } = new();
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
}

// ------------------------------- Single sign-on -------------------------------

public sealed class SamlStartResponse
{
    public string RedirectUrl { get; set; } = string.Empty;
    public string RelayState { get; set; } = string.Empty;
}

public sealed class SamlRedeemRequest
{
    [Required, MaxLength(128)]
    public string Ticket { get; set; } = string.Empty;
}

public sealed class SsoStartResponse
{
    public string AuthorizeUrl { get; set; } = string.Empty;
    public string State { get; set; } = string.Empty;
}

public sealed class SsoCallbackRequest
{
    [Required, MaxLength(2048)]
    public string Code { get; set; } = string.Empty;

    [Required, MaxLength(128)]
    public string State { get; set; } = string.Empty;
}

public sealed class SsoDiscoverResponse
{
    public List<SsoDiscoverOrganization> Organizations { get; set; } = new();
}

public sealed class SsoDiscoverOrganization
{
    public Guid OrganizationId { get; set; }
    public string Name { get; set; } = string.Empty;
    public bool OpenIdConnect { get; set; }
    public bool Saml { get; set; }
}

public sealed class SsoStatusResponse
{
    public bool Enabled { get; set; }
    public bool Required { get; set; }
    public string? Authority { get; set; }
    public List<string> AllowedEmailDomains { get; set; } = new();
}

// ------------------------------- Signed plugin catalog -------------------------------

public sealed class CreatePluginRequest
{
    [Required, MinLength(2), MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    [MaxLength(1000)]
    public string? Description { get; set; }
}

public sealed class PublishPluginVersionRequest
{
    /// <summary>YARA rule text. Validated and signed by the server before it is stored.</summary>
    [Required, MinLength(1), MaxLength(524288)]
    public string Content { get; set; } = string.Empty;

    [MaxLength(500)]
    public string? Notes { get; set; }
}

public sealed class EnablePluginRequest
{
    [Range(1, 100000)]
    public int Version { get; set; }
}

public sealed class PluginVersionResponse
{
    public Guid Id { get; set; }
    public int Version { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public string KeyId { get; set; } = string.Empty;
    public int SizeBytes { get; set; }
    public string? Notes { get; set; }
    public Guid? PublishedByUserId { get; set; }
    public DateTimeOffset PublishedAt { get; set; }
}

public sealed class PluginResponse
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }
    public string Category { get; set; } = string.Empty;
    public Guid? EnabledVersionId { get; set; }
    public int? EnabledVersion { get; set; }
    public Guid? EnabledByUserId { get; set; }
    public DateTimeOffset? EnabledAt { get; set; }
    public Guid? CreatedByUserId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
    public List<PluginVersionResponse> Versions { get; set; } = new();
}

/// <summary>One enabled plugin version as the endpoint receives it (content included).</summary>
public sealed class AgentPluginDto
{
    public Guid PluginId { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public int Version { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public string Signature { get; set; } = string.Empty;
    public string KeyId { get; set; } = string.Empty;
    public int SizeBytes { get; set; }
    public string Content { get; set; } = string.Empty;
}

// ------------------------------- Branding -------------------------------

public sealed class BrandingResponse
{
    public string? BrandName { get; set; }
    public string? PrimaryColor { get; set; }
    public bool HasLogo { get; set; }

    /// <summary>Relative path of this tenant's logo (null when none is stored). Never an external URL.</summary>
    public string? LogoUrl { get; set; }

    public string? SupportEmail { get; set; }
    public string? SupportUrl { get; set; }
}
