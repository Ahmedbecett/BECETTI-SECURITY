using System.ComponentModel.DataAnnotations;
using System.Text.Json;

namespace Becetti.Security.Api.Models;

// ---------------------------------------------------------------------------------------------
// Control-plane contracts (enterprise / MSP edition).
// Three audiences:
//   * the endpoint agent (authenticates with a device credential),
//   * the web console / desktop app (authenticates with a user JWT),
//   * integrations (authenticate with an organization API key).
// ---------------------------------------------------------------------------------------------

// ------------------------------- Agent: enrollment -------------------------------

public sealed class AgentEnrollRequest
{
    [Required, MaxLength(256)]
    public string EnrollmentToken { get; set; } = string.Empty;

    /// <summary>Stable identifier generated once by the agent installation.</summary>
    [Required, MaxLength(128)]
    public string DeviceId { get; set; } = string.Empty;

    [Required, MaxLength(128)]
    public string DeviceName { get; set; } = string.Empty;

    [Required, MaxLength(64)]
    public string Platform { get; set; } = string.Empty;

    [Required, MaxLength(32)]
    public string AppVersion { get; set; } = string.Empty;
}

public sealed class AgentEnrollResponse
{
    public Guid DeviceRecordId { get; set; }
    public Guid OrganizationId { get; set; }
    public string OrganizationName { get; set; } = string.Empty;

    /// <summary>Device credential. Shown once; only its SHA-256 hash is stored.</summary>
    public string DeviceToken { get; set; } = string.Empty;

    /// <summary>Key id and SPKI public key (base64) used to verify remote-command signatures.</summary>
    public string CommandKeyId { get; set; } = string.Empty;
    public string CommandPublicKey { get; set; } = string.Empty;

    public int HeartbeatSeconds { get; set; }
}

// ------------------------------- Agent: heartbeat -------------------------------

public sealed class AgentHeartbeatRequest
{
    [MaxLength(128)] public string? DeviceName { get; set; }
    [MaxLength(64)] public string? Platform { get; set; }
    [MaxLength(32)] public string? AppVersion { get; set; }

    /// <summary>What the endpoint measured since the last full posture upload (null when nothing was).</summary>
    public AgentStatusReportDto? Status { get; set; }
}

/// <summary>
/// The compact endpoint status that travels with every heartbeat: security state, last scan and
/// update state. A null field was not measured. Display only - never used for authorization.
/// </summary>
public sealed class AgentStatusReportDto
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    [Range(0, 100)] public int? SecurityScore { get; set; }
    public bool? AntivirusEnabled { get; set; }
    public bool? RealTimeProtection { get; set; }
    public bool? FirewallEnabled { get; set; }
    public bool? BitLockerEnabled { get; set; }
    public bool Isolated { get; set; }
    public DateTimeOffset? LastScanAt { get; set; }
    public DateTimeOffset? LastVerifiedScanAt { get; set; }
    public bool? PackageManagerAvailable { get; set; }
    [Range(0, 100000)] public int? OutdatedPackages { get; set; }

    /// <summary>Full-disk encryption on platforms that do not call it BitLocker (FileVault on macOS).</summary>
    public bool? DiskEncryptionEnabled { get; set; }

    /// <summary>Whether a newer app release than the one running was found at the last check.</summary>
    public bool? AppUpdateAvailable { get; set; }

    /// <summary>The newest published app version at the last successful check.</summary>
    [MaxLength(64)] public string? LatestAppVersion { get; set; }

    /// <summary>When the endpoint last checked for an app update successfully.</summary>
    public DateTimeOffset? LastUpdateCheckAt { get; set; }

    public string ToJson() => JsonSerializer.Serialize(this, Json);

    /// <summary>Stored JSON is never trusted: a malformed row reads as "no status".</summary>
    public static AgentStatusReportDto? FromJson(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return null;
        try
        {
            return JsonSerializer.Deserialize<AgentStatusReportDto>(json, Json);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

public sealed class AgentHeartbeatResponse
{
    public DateTimeOffset ServerTime { get; set; }
    public bool Isolated { get; set; }

    /// <summary>Version of the effective policy (0 when the tenant has none); fetch when it changes.</summary>
    public int PolicyVersion { get; set; }

    public int PendingCommands { get; set; }

    /// <summary>Alerts this device still has open on the control plane (New or Acknowledged).</summary>
    public int OpenAlerts { get; set; }
}

// ------------------------------- Agent: telemetry & posture -------------------------------

public sealed class TelemetryEventInput
{
    [Required, MaxLength(64)]
    public string EventType { get; set; } = string.Empty;

    /// <summary>Info | Low | Medium | High | Critical.</summary>
    [Required, MaxLength(16)]
    public string Severity { get; set; } = "Info";

    [Required, MaxLength(256)]
    public string Title { get; set; } = string.Empty;

    [MaxLength(4000)]
    public string? Detail { get; set; }

    [MaxLength(16)]
    public string? MitreTechnique { get; set; }

    [MaxLength(64)]
    public string? Sha256 { get; set; }

    /// <summary>Optional idempotency key; a re-uploaded event with the same key is ignored.</summary>
    [MaxLength(128)]
    public string? DedupeKey { get; set; }

    public DateTimeOffset OccurredAt { get; set; }
}

public sealed class TelemetryBatchRequest
{
    [Required, MinLength(1), MaxLength(500)]
    public List<TelemetryEventInput> Events { get; set; } = new();
}

public sealed class TelemetryBatchResponse
{
    public int Accepted { get; set; }
    public int Duplicates { get; set; }
    public int Rejected { get; set; }
    public int AlertsCreated { get; set; }
    public List<Guid> AlertIds { get; set; } = new();

    /// <summary>One entry per rejected event: "events[3]: reason".</summary>
    public List<string> Errors { get; set; } = new();

    /// <summary>Non-fatal notes, e.g. an automation rule that could not be carried out.</summary>
    public List<string> Warnings { get; set; } = new();
}

public sealed class PostureReportRequest
{
    [MaxLength(128)] public string? OsVersion { get; set; }
    [MaxLength(32)] public string? AppVersion { get; set; }

    // Null means "the agent could not measure this", never "false".
    public bool? AntivirusEnabled { get; set; }
    public bool? RealTimeProtection { get; set; }
    public bool? FirewallEnabled { get; set; }
    public bool? BitLockerEnabled { get; set; }
    public bool? SecureBootEnabled { get; set; }
    public bool? TpmReady { get; set; }
    public bool? AutoUpdateEnabled { get; set; }

    [Range(0, 100)] public int? SecurityScore { get; set; }
    [Range(0, 100)] public int? HardeningScore { get; set; }
    [Range(0, 100)] public int? ComplianceScore { get; set; }
    [Range(0, 100)] public int? PrivacyScore { get; set; }

    [MaxLength(32)] public string? YaraVersion { get; set; }
    [Range(0, 1_000_000)] public int? YaraRuleCount { get; set; }

    public bool Isolated { get; set; }
    public DateTimeOffset? LastScanUtc { get; set; }

    /// <summary>Additional measured values (bounded JSON object).</summary>
    public JsonElement? Details { get; set; }
}

public sealed class PostureResponse
{
    public DateTimeOffset ReportedAt { get; set; }
    public string? OsVersion { get; set; }
    public string? AppVersion { get; set; }
    public bool? AntivirusEnabled { get; set; }
    public bool? RealTimeProtection { get; set; }
    public bool? FirewallEnabled { get; set; }
    public bool? BitLockerEnabled { get; set; }
    public bool? SecureBootEnabled { get; set; }
    public bool? TpmReady { get; set; }
    public bool? AutoUpdateEnabled { get; set; }
    public int? SecurityScore { get; set; }
    public int? HardeningScore { get; set; }
    public int? ComplianceScore { get; set; }
    public int? PrivacyScore { get; set; }
    public string? YaraVersion { get; set; }
    public int? YaraRuleCount { get; set; }
    public bool Isolated { get; set; }
    public DateTimeOffset? LastScanUtc { get; set; }
    public int OpenAlertCount { get; set; }
}

// ------------------------------- Agent: policy -------------------------------

public sealed class AgentPolicyResponse
{
    public Guid? PolicyId { get; set; }
    public string? Name { get; set; }
    public int Version { get; set; }
    public PolicySettingsDto? Settings { get; set; }
    public DateTimeOffset? UpdatedAt { get; set; }
}

public sealed class PolicyAckRequest
{
    public Guid PolicyId { get; set; }

    [Range(1, 1_000_000)]
    public int Version { get; set; }
}

// ------------------------------- Agent: remote commands -------------------------------

public sealed class AgentCommandDto
{
    public Guid Id { get; set; }
    public Guid OrganizationId { get; set; }
    public Guid DeviceRecordId { get; set; }
    public string Type { get; set; } = string.Empty;

    /// <summary>Canonical compact JSON (or null). Signed exactly as returned.</summary>
    public string? ParametersJson { get; set; }

    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public string KeyId { get; set; } = string.Empty;
    public string Signature { get; set; } = string.Empty;
}

public sealed class CommandCompleteRequest
{
    public bool Success { get; set; }

    /// <summary>Result payload (bounded JSON).</summary>
    public JsonElement? Result { get; set; }

    [MaxLength(1000)]
    public string? ErrorMessage { get; set; }
}

public sealed class CommandKeyResponse
{
    public string KeyId { get; set; } = string.Empty;

    /// <summary>ECDSA P-256 public key in SPKI form, base64.</summary>
    public string PublicKey { get; set; } = string.Empty;

    public string Algorithm { get; set; } = "ECDSA-P256-SHA256";
}

// ------------------------------- Console: policies -------------------------------

/// <summary>
/// Centrally managed subset of the endpoint settings. Every property is nullable:
/// null means "not managed by this policy" and the endpoint keeps its local value.
/// The names map one-to-one onto the desktop application's settings.
/// </summary>
public sealed class PolicySettingsDto
{
    public bool? RealTimeYaraGuard { get; set; }
    public bool? AutoQuarantine { get; set; }
    public bool? RansomwareCanary { get; set; }
    public bool? ClipboardGuard { get; set; }
    public bool? UsbAutoScan { get; set; }
    public bool? HostsGuard { get; set; }
    public bool? FimAutoWatch { get; set; }
    public bool? ScheduledScan { get; set; }

    [Range(1, 168)]
    public int? ScheduledScanIntervalHours { get; set; }

    public bool? AppLock { get; set; }
    public bool? SelfHeal { get; set; }
    public bool? BehavioralBiometrics { get; set; }
    public bool? LockOnAnomaly { get; set; }
    public bool? ThreatMesh { get; set; }
    public bool? CriticalAlertNotifications { get; set; }

    [MaxLength(1024), RegularExpression("^$|^https://[^\\s]+$", ErrorMessage = "CriticalAlertWebhookUrl must be empty or an HTTPS URL.")]
    public string? CriticalAlertWebhookUrl { get; set; }

    public bool? AiShareDeviceState { get; set; }

    [Range(30, 3600)]
    public int? HeartbeatSeconds { get; set; }

    public bool? UploadTelemetry { get; set; }
    public bool? UploadPosture { get; set; }

    // Data loss prevention. In this release the endpoint enforces the clipboard/paste channel
    // only; removable media, cloud upload and browser coverage are not enforced and are not
    // offered here, so nothing claims coverage that does not exist.
    public bool? DlpClipboardInspection { get; set; }

    /// <summary>Audit (report only) | Block (report and clear the clipboard).</summary>
    [RegularExpression("^(Audit|Block)$", ErrorMessage = "DlpClipboardAction must be Audit or Block.")]
    public string? DlpClipboardAction { get; set; }

    /// <summary>CreditCard | Iban | Secret.</summary>
    public List<string>? DlpDetectors { get; set; }

    /// <summary>Notice shown to the user when the policy acts (transparent enforcement).</summary>
    [MaxLength(500)]
    public string? DlpNoticeText { get; set; }

    /// <summary>Process names the clipboard policy does not apply to (e.g. "keepass.exe").</summary>
    public List<string>? DlpExceptionProcesses { get; set; }
}

public sealed class UpsertPolicyRequest
{
    [Required, MinLength(2), MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    public bool IsDefault { get; set; }

    [Required]
    public PolicySettingsDto Settings { get; set; } = new();
}

public sealed class PolicyResponse
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public int Version { get; set; }
    public bool IsDefault { get; set; }
    public PolicySettingsDto Settings { get; set; } = new();
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
    public int AssignmentCount { get; set; }
}

public sealed class AssignPolicyRequest
{
    /// <summary>Exactly one of DeviceRecordId / GroupId must be set (DELETE with the same pair removes it).</summary>
    public Guid? DeviceRecordId { get; set; }
    public Guid? GroupId { get; set; }
}

// ------------------------------- Console: remote commands -------------------------------

public sealed class CreateCommandRequest
{
    /// <summary>Isolate | Release | Scan | CollectEvidence | Quarantine | RefreshPolicy.</summary>
    [Required, MaxLength(32)]
    public string Type { get; set; } = string.Empty;

    public JsonElement? Parameters { get; set; }

    /// <summary>Caller-supplied key; repeating a create with the same key returns the first command.</summary>
    [Required, MinLength(8), MaxLength(128)]
    public string IdempotencyKey { get; set; } = string.Empty;

    [Range(60, 86400)]
    public int? TtlSeconds { get; set; }

    /// <summary>Must be true for disruptive commands (Isolate, Quarantine, CollectEvidence).</summary>
    public bool Confirm { get; set; }
}

public sealed class CommandResponse
{
    public Guid Id { get; set; }
    public Guid DeviceRecordId { get; set; }
    public string DeviceName { get; set; } = string.Empty;
    public string Type { get; set; } = string.Empty;
    public string? ParametersJson { get; set; }
    public string Status { get; set; } = string.Empty;
    public Guid? CreatedByUserId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? DeliveredAt { get; set; }
    public DateTimeOffset? AcknowledgedAt { get; set; }
    public DateTimeOffset? CompletedAt { get; set; }
    public string? ResultJson { get; set; }
    public string? ErrorMessage { get; set; }
    public string? KeyId { get; set; }
}

// ------------------------------- Console: alerts -------------------------------

// Not sealed: AlertDetailResponse extends it with the comment thread.
public class AlertResponse
{
    public Guid Id { get; set; }
    public Guid DeviceRecordId { get; set; }
    public string DeviceName { get; set; } = string.Empty;
    public string RuleId { get; set; } = string.Empty;
    public string Severity { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string? Detail { get; set; }
    public string? MitreTechnique { get; set; }
    public string? Sha256 { get; set; }
    public Guid? AssigneeUserId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? AcknowledgedAt { get; set; }
    public Guid? AcknowledgedByUserId { get; set; }
    public DateTimeOffset? ResolvedAt { get; set; }
    public Guid? ResolvedByUserId { get; set; }
    public string? ResolutionNote { get; set; }
}

public sealed class ResolveAlertRequest
{
    [MaxLength(2000)]
    public string? Note { get; set; }
}

public sealed class AssignAlertRequest
{
    public Guid? AssigneeUserId { get; set; }
}

public sealed class AddAlertCommentRequest
{
    [Required, MinLength(1), MaxLength(4000)]
    public string Body { get; set; } = string.Empty;
}

public sealed class AlertCommentResponse
{
    public Guid Id { get; set; }
    public Guid? UserId { get; set; }
    public string? AuthorEmail { get; set; }
    public string Body { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
}

// ------------------------------- Console: enrollment tokens -------------------------------

public sealed class CreateEnrollmentTokenRequest
{
    [MaxLength(128)]
    public string? Label { get; set; }

    [Range(1, 100_000)]
    public int MaxUses { get; set; } = 1;

    [Range(1, 43_200)]
    public int ExpiresInHours { get; set; } = 24;

    /// <summary>Enrolling devices are added to this group.</summary>
    public Guid? GroupId { get; set; }
}

public sealed class EnrollmentTokenCreatedResponse
{
    public Guid Id { get; set; }

    /// <summary>The raw token. Shown once; only its SHA-256 hash is stored.</summary>
    public string Token { get; set; } = string.Empty;

    public string Prefix { get; set; } = string.Empty;
    public string Label { get; set; } = string.Empty;
    public int MaxUses { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public Guid? GroupId { get; set; }
}

public sealed class EnrollmentTokenResponse
{
    public Guid Id { get; set; }
    public string Prefix { get; set; } = string.Empty;
    public string Label { get; set; } = string.Empty;
    public int MaxUses { get; set; }
    public int Uses { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public Guid? GroupId { get; set; }
}

// ------------------------------- Console: device groups & fleet -------------------------------

public sealed class UpsertDeviceGroupRequest
{
    [Required, MinLength(2), MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    [MaxLength(512)]
    public string? Description { get; set; }
}

public sealed class DeviceGroupResponse
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }
    public int MemberCount { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

public sealed class DeviceGroupMemberRequest
{
    public Guid DeviceRecordId { get; set; }
}

public sealed class FleetDeviceResponse
{
    public Guid DeviceRecordId { get; set; }
    public string DeviceId { get; set; } = string.Empty;
    public string DeviceName { get; set; } = string.Empty;
    public string Platform { get; set; } = string.Empty;
    public string AppVersion { get; set; } = string.Empty;
    public DateTimeOffset FirstSeenAt { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }
    public bool Enrolled { get; set; }
    public bool Isolated { get; set; }
    public Guid? AppliedPolicyId { get; set; }
    public int? AppliedPolicyVersion { get; set; }
    public int EffectivePolicyVersion { get; set; }
    public PostureResponse? Posture { get; set; }
    public int OpenAlerts { get; set; }
    public List<Guid> Groups { get; set; } = new();

    /// <summary>Status from the device's last heartbeat (null when it reported none).</summary>
    public AgentStatusReportDto? Status { get; set; }
    public DateTimeOffset? StatusReportedAt { get; set; }

    /// <summary>True when a newer stable release than the device's app version is published.</summary>
    public bool UpdateAvailable { get; set; }
}

public sealed class AlertDetailResponse : AlertResponse
{
    public List<AlertCommentResponse> Comments { get; set; } = new();
}

// ------------------------------- Console: connectors -------------------------------

public sealed class UpsertConnectorRequest
{
    [Required, MinLength(2), MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    /// <summary>WebhookJson | WebhookTemplate | ConnectWise | HaloPsa | NinjaOne | Slack | Teams | SplunkHec | Sentinel | SyslogCef.</summary>
    [Required, MaxLength(32)]
    public string Type { get; set; } = "WebhookJson";

    /// <summary>HTTPS URL, "host:port" for syslog, or the workspace id for Sentinel.</summary>
    [MaxLength(1024)]
    public string? Endpoint { get; set; }

    [MaxLength(64)]
    public string? AuthHeaderName { get; set; }

    /// <summary>
    /// Write-only. The complete header value (for example "Bearer eyJ..." or "Splunk abc..."),
    /// the Sentinel shared key, or a PSK for a syslog collector. Stored encrypted; never returned.
    /// </summary>
    [MaxLength(1024)]
    public string? AuthSecret { get; set; }

    public bool Enabled { get; set; } = true;

    /// <summary>Lowest alert severity that is forwarded: Info | Low | Medium | High | Critical.</summary>
    [Required, MaxLength(16)]
    public string MinSeverity { get; set; } = "High";

    /// <summary>Type-specific options as JSON, e.g. {"transport":"tcp","facility":16} or {"template":"..."}.</summary>
    [MaxLength(4000)]
    public string? OptionsJson { get; set; }
}

public sealed class ConnectorResponse
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Type { get; set; } = string.Empty;
    public string? Endpoint { get; set; }
    public string? AuthHeaderName { get; set; }
    public bool HasSecret { get; set; }
    public bool Enabled { get; set; }
    public string MinSeverity { get; set; } = string.Empty;
    public string? OptionsJson { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
    public DateTimeOffset? LastDeliveryAt { get; set; }
    public string? LastError { get; set; }
    public int FailureCount { get; set; }
}

public sealed class ConnectorDeliveryResponse
{
    public Guid Id { get; set; }
    public Guid ConnectorId { get; set; }
    public Guid? AlertId { get; set; }
    public string Status { get; set; } = string.Empty;
    public int Attempts { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset NextAttemptAt { get; set; }
    public DateTimeOffset? DeliveredAt { get; set; }
    public string? LastError { get; set; }
}

// ------------------------------- Console: API keys -------------------------------

public sealed class CreateApiKeyRequest
{
    [Required, MinLength(2), MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    /// <summary>Comma-separated subset of: read, write, admin.</summary>
    [Required, MaxLength(256)]
    public string Scopes { get; set; } = "read";
}

public sealed class ApiKeyCreatedResponse
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;

    /// <summary>The raw key. Shown once; only its SHA-256 hash is stored.</summary>
    public string Key { get; set; } = string.Empty;

    public string Prefix { get; set; } = string.Empty;
    public string Scopes { get; set; } = string.Empty;
}

public sealed class ApiKeyResponse
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Prefix { get; set; } = string.Empty;
    public string Scopes { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? LastUsedAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
}

// ------------------------------- Console: telemetry timeline, threat intel, tenant settings -------------------------------

public sealed class TelemetryEventResponse
{
    public Guid Id { get; set; }
    public Guid DeviceRecordId { get; set; }
    public string DeviceName { get; set; } = string.Empty;
    public string EventType { get; set; } = string.Empty;
    public string Severity { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string? Detail { get; set; }
    public string? MitreTechnique { get; set; }
    public string? Sha256 { get; set; }
    public DateTimeOffset OccurredAt { get; set; }
    public DateTimeOffset ReceivedAt { get; set; }
}

public sealed class ThreatIntelLookupRequest
{
    /// <summary>SHA-256 hashes to look up (max 500 per request).</summary>
    [Required, MinLength(1), MaxLength(500)]
    public List<string> Sha256 { get; set; } = new();
}

public sealed class ThreatIndicatorResponse
{
    public string Type { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
    public string Severity { get; set; } = string.Empty;
    public string? MitreTechnique { get; set; }
    public long Sightings { get; set; }

    /// <summary>Number of distinct tenants that reported this indicator (never which ones).</summary>
    public int SourceCount { get; set; }

    public DateTimeOffset FirstSeenAt { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }
}

public sealed class OrganizationSettingsResponse
{
    public Guid OrganizationId { get; set; }
    public string? SupportEmail { get; set; }
    public string? SupportUrl { get; set; }
    public int RetentionDays { get; set; }
    public bool ThreatSharingOptIn { get; set; }
    public bool SsoRequired { get; set; }
    public string? AllowedEmailDomains { get; set; }
}

public sealed class UpdateOrganizationSettingsRequest
{
    [MaxLength(256), RegularExpression("^$|^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$", ErrorMessage = "SupportEmail must be empty or an email address.")]
    public string? SupportEmail { get; set; }

    [MaxLength(512), RegularExpression("^$|^https://[^\\s]+$", ErrorMessage = "SupportUrl must be empty or an HTTPS URL.")]
    public string? SupportUrl { get; set; }

    [Range(7, 3650)]
    public int? RetentionDays { get; set; }

    public bool? ThreatSharingOptIn { get; set; }

    /// <summary>Owner only. Requires the server to have an identity provider configured.</summary>
    public bool? SsoRequired { get; set; }

    [MaxLength(1024)]
    public string? AllowedEmailDomains { get; set; }
}
