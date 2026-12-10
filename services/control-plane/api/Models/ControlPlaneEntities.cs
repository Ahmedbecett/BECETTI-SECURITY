using System.ComponentModel.DataAnnotations;

namespace Becetti.Security.Api.Models;

// ---------------------------------------------------------------------------------------------
// Control-plane entities (enterprise / MSP edition).
//
// Conventions used by every entity in this file so the EF model stays predictable:
//   * Guid Id primary key generated client-side.
//   * OrganizationId is the tenant boundary on every tenant-owned row.
//   * DeviceRecordId is a foreign key to Devices.Id (the database row), NOT the client-generated
//     DeviceId string, so device-scoped data disappears with the device.
//   * "CreatedBy"/"Assignee"-style user references are nullable and use ON DELETE SET NULL, so a
//     user account can be deleted (GDPR erasure) without losing the security record.
//   * No navigation properties: relationships are configured explicitly in AppDbContext.
// ---------------------------------------------------------------------------------------------

/// <summary>
/// Token that lets an endpoint enroll itself into a tenant without a user session.
/// Only the SHA-256 hash is stored; the raw token is shown once, at creation.
/// </summary>
public sealed class EnrollmentToken
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    /// <summary>Devices that enroll with this token are added to this group (optional).</summary>
    public Guid? GroupId { get; set; }

    [Required, MaxLength(64)]
    public string TokenHash { get; set; } = string.Empty;

    /// <summary>First characters of the raw token, for display only.</summary>
    [MaxLength(16)]
    public string TokenPrefix { get; set; } = string.Empty;

    [MaxLength(128)]
    public string Label { get; set; } = string.Empty;

    public int MaxUses { get; set; } = 1;

    public int Uses { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }

    public Guid? CreatedByUserId { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? RevokedAt { get; set; }
}

/// <summary>
/// Long-lived credential issued to an enrolled device. The agent sends it as
/// "Authorization: Device &lt;token&gt;"; only the hash is stored server-side and it can be
/// revoked instantly (unlike a JWT).
/// </summary>
public sealed class DeviceCredential
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    public Guid DeviceRecordId { get; set; }

    [Required, MaxLength(64)]
    public string TokenHash { get; set; } = string.Empty;

    [MaxLength(16)]
    public string TokenPrefix { get; set; } = string.Empty;

    public DateTimeOffset IssuedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset LastUsedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? RevokedAt { get; set; }
}

/// <summary>Latest measured security posture of one device. Every field is reported by the agent, never inferred.</summary>
public sealed class DevicePosture
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    public Guid DeviceRecordId { get; set; }

    public DateTimeOffset ReportedAt { get; set; } = DateTimeOffset.UtcNow;

    [MaxLength(128)]
    public string? OsVersion { get; set; }

    [MaxLength(32)]
    public string? AppVersion { get; set; }

    // Nullable: null means "the agent could not measure this", never "false".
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

    [MaxLength(32)]
    public string? YaraVersion { get; set; }

    public int? YaraRuleCount { get; set; }

    public bool Isolated { get; set; }

    public DateTimeOffset? LastScanUtc { get; set; }

    public int OpenAlertCount { get; set; }

    /// <summary>Extra measured values as JSON (bounded).</summary>
    [MaxLength(8000)]
    public string? DetailsJson { get; set; }
}

/// <summary>One security event uploaded by an agent. DedupeKey makes re-uploads idempotent.</summary>
public sealed class TelemetryEvent
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    public Guid DeviceRecordId { get; set; }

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

    [MaxLength(128)]
    public string? DedupeKey { get; set; }

    public DateTimeOffset OccurredAt { get; set; }

    public DateTimeOffset ReceivedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>An alert raised from telemetry. Alerts are the operator-facing work queue.</summary>
public sealed class Alert
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    public Guid DeviceRecordId { get; set; }

    public Guid? TelemetryEventId { get; set; }

    [Required, MaxLength(64)]
    public string RuleId { get; set; } = string.Empty;

    [Required, MaxLength(16)]
    public string Severity { get; set; } = "High";

    /// <summary>New | Acknowledged | Resolved | Suppressed.</summary>
    [Required, MaxLength(16)]
    public string Status { get; set; } = "New";

    [Required, MaxLength(256)]
    public string Title { get; set; } = string.Empty;

    [MaxLength(4000)]
    public string? Detail { get; set; }

    [MaxLength(16)]
    public string? MitreTechnique { get; set; }

    [MaxLength(64)]
    public string? Sha256 { get; set; }

    public Guid? AssigneeUserId { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? AcknowledgedAt { get; set; }
    public Guid? AcknowledgedByUserId { get; set; }

    public DateTimeOffset? ResolvedAt { get; set; }
    public Guid? ResolvedByUserId { get; set; }

    [MaxLength(2000)]
    public string? ResolutionNote { get; set; }
}

/// <summary>A tenant policy: the centrally managed subset of the agent's settings, stored as JSON.</summary>
public sealed class DevicePolicy
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    [Required, MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    /// <summary>Incremented on every edit so an agent can tell whether it has the latest policy.</summary>
    public int Version { get; set; } = 1;

    /// <summary>Applied to devices that have no explicit assignment.</summary>
    public bool IsDefault { get; set; }

    [Required, MaxLength(16000)]
    public string SettingsJson { get; set; } = "{}";

    public Guid? CreatedByUserId { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Binds a policy to exactly one target: a single device or a device group.
/// The version a device actually applied is recorded on the Device row, because a group
/// assignment is shared by many devices.
/// </summary>
public sealed class DevicePolicyAssignment
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    public Guid? DeviceRecordId { get; set; }

    public Guid? GroupId { get; set; }

    public Guid PolicyId { get; set; }

    public int PolicyVersion { get; set; }

    public DateTimeOffset AssignedAt { get; set; } = DateTimeOffset.UtcNow;

    public Guid? AssignedByUserId { get; set; }
}

/// <summary>A named set of devices, used as a target for policies and patch rings.</summary>
public sealed class DeviceGroup
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    [Required, MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    [MaxLength(512)]
    public string? Description { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>Membership of one device in one group.</summary>
public sealed class DeviceGroupMember
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid GroupId { get; set; }

    public Guid DeviceRecordId { get; set; }

    public DateTimeOffset AddedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>Invitation for a person to join a tenant with a role. Only the token hash is stored.</summary>
public sealed class OrganizationInvitation
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    [Required, MaxLength(256)]
    public string Email { get; set; } = string.Empty;

    /// <summary>Admin | Analyst | Viewer (Owner is never granted through an invitation).</summary>
    [Required, MaxLength(16)]
    public string Role { get; set; } = "Viewer";

    [Required, MaxLength(64)]
    public string TokenHash { get; set; } = string.Empty;

    public DateTimeOffset ExpiresAt { get; set; }

    public Guid? InvitedByUserId { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? AcceptedAt { get; set; }

    public Guid? AcceptedByUserId { get; set; }
}

/// <summary>Recurring maintenance window (local time of the tenant) during which disruptive actions may run.</summary>
public sealed class MaintenanceWindow
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    [Required, MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    /// <summary>Bit mask, bit 0 = Sunday … bit 6 = Saturday.</summary>
    public int DaysMask { get; set; } = 0b1111111;

    public TimeSpan StartTime { get; set; } = TimeSpan.Zero;

    public TimeSpan EndTime { get; set; } = TimeSpan.FromHours(6);

    /// <summary>IANA or Windows time zone id; resolved by the caller.</summary>
    [MaxLength(128)]
    public string TimeZoneId { get; set; } = "UTC";

    public bool Active { get; set; } = true;

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Server-side response rule: when telemetry matches, raise an alert and optionally isolate the
/// device or notify a connector. Evaluated in order of creation.
/// </summary>
public sealed class AutomationRule
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    [Required, MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    /// <summary>Exact event type to match; null matches every type.</summary>
    [MaxLength(64)]
    public string? EventType { get; set; }

    /// <summary>Lowest severity that triggers the rule.</summary>
    [Required, MaxLength(16)]
    public string MinSeverity { get; set; } = "High";

    /// <summary>Case-insensitive substring of the event title; null matches any title.</summary>
    [MaxLength(256)]
    public string? TitleContains { get; set; }

    /// <summary>Alert | Isolate | AlertAndIsolate | Notify.</summary>
    [Required, MaxLength(32)]
    public string Action { get; set; } = "Alert";

    public bool Enabled { get; set; } = true;

    public Guid? CreatedByUserId { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>Provider webhook event, stored before processing so redeliveries are idempotent.</summary>
public sealed class BillingEvent
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid? OrganizationId { get; set; }

    [Required, MaxLength(32)]
    public string Provider { get; set; } = "Stripe";

    [Required, MaxLength(128)]
    public string ExternalId { get; set; } = string.Empty;

    [Required, MaxLength(64)]
    public string Type { get; set; } = string.Empty;

    [Required]
    public string PayloadJson { get; set; } = "{}";

    public DateTimeOffset ReceivedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? ProcessedAt { get; set; }
}

/// <summary>
/// A signed, expiring, idempotent instruction for one device (isolate, release, scan, collect
/// evidence, quarantine). The agent verifies the signature before executing anything.
/// </summary>
public sealed class RemoteCommand
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    public Guid DeviceRecordId { get; set; }

    /// <summary>Isolate | Release | Scan | CollectEvidence | Quarantine | RefreshPolicy.</summary>
    [Required, MaxLength(32)]
    public string Type { get; set; } = string.Empty;

    [MaxLength(4000)]
    public string? ParametersJson { get; set; }

    /// <summary>Pending | Delivered | Acknowledged | Completed | Failed | Expired | Cancelled.</summary>
    [Required, MaxLength(16)]
    public string Status { get; set; } = "Pending";

    /// <summary>Caller-supplied key; a repeated create with the same key returns the existing command.</summary>
    [Required, MaxLength(128)]
    public string IdempotencyKey { get; set; } = string.Empty;

    public Guid? CreatedByUserId { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset ExpiresAt { get; set; }

    public DateTimeOffset? DeliveredAt { get; set; }
    public DateTimeOffset? AcknowledgedAt { get; set; }
    public DateTimeOffset? CompletedAt { get; set; }

    [MaxLength(8000)]
    public string? ResultJson { get; set; }

    [MaxLength(1000)]
    public string? ErrorMessage { get; set; }

    /// <summary>Base64 ECDSA-P256 signature over the canonical command payload.</summary>
    [MaxLength(512)]
    public string? Signature { get; set; }

    [MaxLength(32)]
    public string? KeyId { get; set; }
}

/// <summary>Organization-scoped API key for the public REST API (SIEM, PSA, scripting).</summary>
public sealed class ApiKey
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    [Required, MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    [Required, MaxLength(16)]
    public string Prefix { get; set; } = string.Empty;

    [Required, MaxLength(64)]
    public string KeyHash { get; set; } = string.Empty;

    /// <summary>Comma-separated scopes, e.g. "read,alerts:write".</summary>
    [Required, MaxLength(256)]
    public string Scopes { get; set; } = "read";

    public Guid? CreatedByUserId { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? LastUsedAt { get; set; }

    public DateTimeOffset? RevokedAt { get; set; }
}

/// <summary>
/// Single-use token for email verification, password reset and SSO login state.
/// Only the hash is stored.
/// </summary>
public sealed class UserToken
{
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>Null for an SSO login state that has not been resolved to a user yet.</summary>
    public Guid? UserId { get; set; }

    /// <summary>EmailVerification | PasswordReset | SsoState.</summary>
    [Required, MaxLength(32)]
    public string Purpose { get; set; } = string.Empty;

    [Required, MaxLength(64)]
    public string TokenHash { get; set; } = string.Empty;

    /// <summary>
    /// Encrypted JSON payload (PKCE verifier, provider, redirect) for SsoState tokens.
    /// Encrypted with the server master key; never returned by the API.
    /// </summary>
    [MaxLength(2048)]
    public string? Payload { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? ConsumedAt { get; set; }
}

/// <summary>Analyst note on an alert (who said what, when). Append-only.</summary>
public sealed class AlertComment
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    public Guid AlertId { get; set; }

    public Guid? UserId { get; set; }

    [Required, MaxLength(4000)]
    public string Body { get; set; } = string.Empty;

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>Recurring, server-side generation of compliance evidence for one framework.</summary>
public sealed class EvidenceSchedule
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    /// <summary>CIS | ISO27001 | SOC2 | NIST | GDPR.</summary>
    [Required, MaxLength(32)]
    public string Framework { get; set; } = "CIS";

    public int IntervalHours { get; set; } = 24;

    public bool Enabled { get; set; } = true;

    public DateTimeOffset NextRunAt { get; set; } = DateTimeOffset.UtcNow.AddHours(24);

    public DateTimeOffset? LastRunAt { get; set; }

    public Guid? CreatedByUserId { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>Links a local account to an external identity provider (Entra ID / OIDC).</summary>
public sealed class ExternalIdentity
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid UserId { get; set; }

    [Required, MaxLength(32)]
    public string Provider { get; set; } = string.Empty;

    [Required, MaxLength(256)]
    public string Subject { get; set; } = string.Empty;

    [MaxLength(256)]
    public string? Email { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Outbound integration: SIEM (CEF/Syslog/JSON, Sentinel, Splunk), chat (Slack/Teams) or PSA
/// (ConnectWise, HaloPSA, NinjaOne). Secrets are stored encrypted and never returned.
/// </summary>
public sealed class OutboundConnector
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    [Required, MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    /// <summary>WebhookJson | SyslogCef | Sentinel | SplunkHec | Slack | Teams | ConnectWise | HaloPsa | NinjaOne.</summary>
    [Required, MaxLength(32)]
    public string Type { get; set; } = "WebhookJson";

    [MaxLength(1024)]
    public string? Endpoint { get; set; }

    [MaxLength(64)]
    public string? AuthHeaderName { get; set; }

    /// <summary>Encrypted at rest with the server master key; never exposed through the API.</summary>
    [MaxLength(1024)]
    public string? AuthSecretCipher { get; set; }

    public bool Enabled { get; set; } = true;

    [Required, MaxLength(16)]
    public string MinSeverity { get; set; } = "High";

    [MaxLength(4000)]
    public string? OptionsJson { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? LastDeliveryAt { get; set; }

    [MaxLength(1000)]
    public string? LastError { get; set; }

    public int FailureCount { get; set; }
}

/// <summary>One queued delivery to a connector, with retry state and a dead-letter outcome.</summary>
public sealed class ConnectorDelivery
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    public Guid ConnectorId { get; set; }

    public Guid? AlertId { get; set; }

    [Required, MaxLength(16000)]
    public string PayloadJson { get; set; } = "{}";

    /// <summary>Pending | Delivered | Failed | DeadLetter.</summary>
    [Required, MaxLength(16)]
    public string Status { get; set; } = "Pending";

    public int Attempts { get; set; }

    public DateTimeOffset NextAttemptAt { get; set; } = DateTimeOffset.UtcNow;

    [MaxLength(1000)]
    public string? LastError { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? DeliveredAt { get; set; }
}

/// <summary>
/// A compliance evidence bundle. ReportJson is hashed (SHA-256), chained to the previous bundle
/// of the same tenant (PreviousHash) and signed by the server, so tampering is detectable.
/// </summary>
public sealed class ComplianceEvidence
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    /// <summary>Null for a tenant-wide bundle.</summary>
    public Guid? DeviceRecordId { get; set; }

    /// <summary>CIS | ISO27001 | SOC2 | NIST | GDPR.</summary>
    [Required, MaxLength(32)]
    public string Framework { get; set; } = string.Empty;

    public DateTimeOffset GeneratedAt { get; set; } = DateTimeOffset.UtcNow;

    public int Score { get; set; }
    public int PassCount { get; set; }
    public int FailCount { get; set; }

    [Required]
    public string ReportJson { get; set; } = "{}";

    [Required, MaxLength(64)]
    public string Sha256 { get; set; } = string.Empty;

    [MaxLength(512)]
    public string? Signature { get; set; }

    [MaxLength(32)]
    public string? KeyId { get; set; }

    [MaxLength(64)]
    public string? PreviousHash { get; set; }
}

/// <summary>A patch rollout ring (Pilot → Early → Late) with an optional maintenance window.</summary>
public sealed class PatchRing
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    [Required, MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    public int Order { get; set; }

    /// <summary>Winget (third-party packages) | Agent (BECETTI SECURITY app update).</summary>
    [Required, MaxLength(16)]
    public string Kind { get; set; } = "Winget";

    /// <summary>JSON array of winget package identifiers (Kind = Winget).</summary>
    [Required, MaxLength(8000)]
    public string PackageIdsJson { get; set; } = "[]";

    /// <summary>App version to roll out (Kind = Agent).</summary>
    [MaxLength(32)]
    public string? TargetVersion { get; set; }

    /// <summary>App version to roll back to when a device reports a failure.</summary>
    [MaxLength(32)]
    public string? RollbackVersion { get; set; }

    /// <summary>Devices in this group receive the ring (null = every device of the tenant).</summary>
    public Guid? GroupId { get; set; }

    public Guid? MaintenanceWindowId { get; set; }

    /// <summary>Draft | Active | Paused | Completed.</summary>
    [Required, MaxLength(16)]
    public string Status { get; set; } = "Draft";

    public Guid? CreatedByUserId { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>Result reported by one device for one package in one ring.</summary>
public sealed class PatchResult
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    public Guid RingId { get; set; }

    public Guid DeviceRecordId { get; set; }

    [Required, MaxLength(128)]
    public string PackageId { get; set; } = string.Empty;

    /// <summary>Pending | Installed | Failed | Skipped | RolledBack.</summary>
    [Required, MaxLength(16)]
    public string Status { get; set; } = "Pending";

    /// <summary>Version reported by the device after the attempt (Agent rings).</summary>
    [MaxLength(32)]
    public string? Version { get; set; }

    [MaxLength(1000)]
    public string? Detail { get; set; }

    public DateTimeOffset ReportedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>Commercial plan and seat entitlement of one tenant.</summary>
public sealed class Subscription
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    /// <summary>Free | Pro | Business | Enterprise.</summary>
    [Required, MaxLength(32)]
    public string Plan { get; set; } = "Free";

    public int Seats { get; set; } = 1;

    /// <summary>Trialing | Active | PastDue | Canceled.</summary>
    [Required, MaxLength(16)]
    public string Status { get; set; } = "Active";

    public DateTimeOffset? TrialEndsAt { get; set; }

    public DateTimeOffset? CurrentPeriodEndsAt { get; set; }

    [MaxLength(128)]
    public string? StripeCustomerId { get; set; }

    [MaxLength(128)]
    public string? StripeSubscriptionId { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>Offline / air-gapped license key. Only the hash is stored.</summary>
public sealed class LicenseKey
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    [Required, MaxLength(64)]
    public string KeyHash { get; set; } = string.Empty;

    [Required, MaxLength(16)]
    public string Prefix { get; set; } = string.Empty;

    public int Seats { get; set; } = 1;

    public DateTimeOffset ExpiresAt { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? RevokedAt { get; set; }
}

/// <summary>
/// A threat indicator in the shared BECETTI Threat Cloud. Sightings are anonymous counts; no
/// tenant or device identity is ever stored with an indicator.
/// </summary>
public sealed class ThreatIndicator
{
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>Sha256 | Domain | Ip | Url.</summary>
    [Required, MaxLength(16)]
    public string Type { get; set; } = "Sha256";

    [Required, MaxLength(256)]
    public string Value { get; set; } = string.Empty;

    [Required, MaxLength(16)]
    public string Severity { get; set; } = "High";

    [MaxLength(16)]
    public string? MitreTechnique { get; set; }

    public long Sightings { get; set; }

    /// <summary>Number of distinct reporting tenants (never which ones).</summary>
    public int SourceCount { get; set; }

    public DateTimeOffset FirstSeenAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset LastSeenAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>Audit record of an AI analyst interaction (what was asked, what was answered, by whom).</summary>
/// <summary>
/// Software inventory reported by an endpoint from the local package manager (winget metadata
/// only: package id, name, installed version, available version). One row per device, replaced
/// on every upload, so the console always shows the latest inventory.
/// </summary>
public sealed class DeviceInventory
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    public Guid DeviceRecordId { get; set; }

    public DateTimeOffset CollectedAt { get; set; } = DateTimeOffset.UtcNow;

    public int PackageCount { get; set; }

    public int OutdatedCount { get; set; }

    public bool PackageManagerAvailable { get; set; } = true;

    /// <summary>JSON array of {id, name, installedVersion, availableVersion} (bounded).</summary>
    [Required, MaxLength(200000)]
    public string PackagesJson { get; set; } = "[]";
}

/// <summary>
/// A reviewed PowerShell script that may be sent to endpoints. A script is never executed
/// unsigned: it must be approved by a second administrator, and the command that delivers it is
/// signed and pins the SHA-256 of this exact body.
/// </summary>
public sealed class ManagedScript
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    [Required, MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    [MaxLength(1000)]
    public string? Description { get; set; }

    /// <summary>Incremented on every body edit; an approval applies to one version only.</summary>
    public int Version { get; set; } = 1;

    [Required, MaxLength(16000)]
    public string Body { get; set; } = string.Empty;

    /// <summary>SHA-256 (hex) of the UTF-8 body; the value pinned in every signed command.</summary>
    [Required, MaxLength(64)]
    public string Sha256 { get; set; } = string.Empty;

    /// <summary>Draft | Approved | Disabled.</summary>
    [Required, MaxLength(16)]
    public string Status { get; set; } = "Draft";

    public int TimeoutSeconds { get; set; } = 120;

    public int MaxOutputChars { get; set; } = 8000;

    /// <summary>JSON array of the commands/executables this script is allowed to call.</summary>
    [Required, MaxLength(4000)]
    public string AllowedCommandsJson { get; set; } = "[]";

    public Guid? CreatedByUserId { get; set; }

    public Guid? ApprovedByUserId { get; set; }

    public DateTimeOffset? ApprovedAt { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// A read-only cloud posture connection (Microsoft 365, AWS or GitHub). The credential is stored
/// AES-256-GCM encrypted with the server master key and is never returned by the API.
/// </summary>
public sealed class CloudConnection
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    /// <summary>Microsoft365 | Aws | Github.</summary>
    [Required, MaxLength(32)]
    public string Provider { get; set; } = string.Empty;

    [Required, MaxLength(128)]
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>Entra tenant id, AWS account id or GitHub organization login.</summary>
    [Required, MaxLength(128)]
    public string Scope { get; set; } = string.Empty;

    /// <summary>Encrypted credential (v1:nonce:tag:cipher); never returned.</summary>
    [Required, MaxLength(4000)]
    public string SecretCipher { get; set; } = string.Empty;

    /// <summary>What kind of credential it is (PAT, app secret, access key) - not the value.</summary>
    [MaxLength(64)]
    public string? SecretKind { get; set; }

    public bool Enabled { get; set; } = true;

    public DateTimeOffset? LastCheckedAt { get; set; }

    /// <summary>Ok | Partial | Error.</summary>
    [MaxLength(16)]
    public string? LastStatus { get; set; }

    [MaxLength(1000)]
    public string? LastError { get; set; }

    /// <summary>JSON array of the findings of the last check (bounded).</summary>
    [Required, MaxLength(16000)]
    public string FindingsJson { get; set; } = "[]";

    public Guid? CreatedByUserId { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class AiAnalysis
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    public Guid? AlertId { get; set; }

    /// <summary>Triage | ExecutiveSummary | Query.</summary>
    [Required, MaxLength(32)]
    public string Kind { get; set; } = "Triage";

    [MaxLength(2000)]
    public string? Summary { get; set; }

    [Required]
    public string Response { get; set; } = string.Empty;

    [MaxLength(64)]
    public string? Model { get; set; }

    public Guid? CreatedByUserId { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

// ------------------------------- Signed plugin catalog (phase 8) -------------------------------

/// <summary>
/// A tenant's catalog entry for a detection-content pack (YARA rules). Versions are immutable and
/// signed by the server; an administrator pins one version for the tenant's endpoints.
/// </summary>
public sealed class Plugin
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OrganizationId { get; set; }

    [Required, MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    [MaxLength(1000)]
    public string? Description { get; set; }

    /// <summary>Yara.</summary>
    [Required, MaxLength(32)]
    public string Category { get; set; } = "Yara";

    /// <summary>The version the tenant's endpoints receive; null when the plugin is not enabled.</summary>
    public Guid? EnabledVersionId { get; set; }

    public Guid? EnabledByUserId { get; set; }
    public DateTimeOffset? EnabledAt { get; set; }

    public Guid? CreatedByUserId { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;

    public Organization Organization { get; set; } = null!;
    public PluginVersion? EnabledVersion { get; set; }
    public ICollection<PluginVersion> Versions { get; set; } = new List<PluginVersion>();
}

/// <summary>One immutable, signed version of a plugin's content.</summary>
public sealed class PluginVersion
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid PluginId { get; set; }

    public int Version { get; set; }

    [Required, MaxLength(64)]
    public string Sha256 { get; set; } = string.Empty;

    /// <summary>ECDSA signature over the plugin payload; never null for a published version.</summary>
    [Required]
    public string Signature { get; set; } = string.Empty;

    [Required, MaxLength(32)]
    public string KeyId { get; set; } = string.Empty;

    [Required]
    public string Content { get; set; } = string.Empty;

    public int SizeBytes { get; set; }

    [MaxLength(500)]
    public string? Notes { get; set; }

    public Guid? PublishedByUserId { get; set; }
    public DateTimeOffset PublishedAt { get; set; } = DateTimeOffset.UtcNow;

    public Plugin Plugin { get; set; } = null!;
}
