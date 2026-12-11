using System.Text.Json;

namespace Becetti.Security.Core.Services;

/// <summary>
/// Contracts of the BECETTI SECURITY control plane, endpoint side. They mirror the server DTOs
/// one-to-one; the JSON names are the server's camelCase names (the client uses web defaults).
/// </summary>
public sealed class AgentEnrollment
{
    public string BaseUrl { get; set; } = string.Empty;
    public string EnrollmentToken { get; set; } = string.Empty;
    public string DeviceId { get; set; } = string.Empty;
    public string DeviceName { get; set; } = string.Empty;
    public string Platform { get; set; } = string.Empty;
    public string AppVersion { get; set; } = string.Empty;
}

/// <summary>What the endpoint keeps after a successful enrollment (the credential is a secret).</summary>
public sealed class AgentSession
{
    public string BaseUrl { get; set; } = string.Empty;
    public string DeviceToken { get; set; } = string.Empty;
    public Guid DeviceRecordId { get; set; }
    public Guid OrganizationId { get; set; }
    public string OrganizationName { get; set; } = string.Empty;
    public string CommandKeyId { get; set; } = string.Empty;
    public string CommandPublicKey { get; set; } = string.Empty;
    public int HeartbeatSeconds { get; set; } = 300;
    public DateTimeOffset EnrolledAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class AgentEnrollResponse
{
    public Guid DeviceRecordId { get; set; }
    public Guid OrganizationId { get; set; }
    public string OrganizationName { get; set; } = string.Empty;
    public string DeviceToken { get; set; } = string.Empty;
    public string CommandKeyId { get; set; } = string.Empty;
    public string CommandPublicKey { get; set; } = string.Empty;
    public int HeartbeatSeconds { get; set; }
}

public sealed class AgentHeartbeatResponse
{
    public DateTimeOffset ServerTime { get; set; }
    public bool Isolated { get; set; }
    public int PolicyVersion { get; set; }
    public int PendingCommands { get; set; }

    /// <summary>Alerts the control plane still has open for this device (New or Acknowledged).</summary>
    public int OpenAlerts { get; set; }
}

/// <summary>
/// The compact endpoint status that travels with every heartbeat: what the agent measured since
/// the last full posture upload. A null field was not measured; nothing here is ever assumed.
/// </summary>
public sealed class AgentStatusReport
{
    // Security state
    public int? SecurityScore { get; set; }
    public bool? AntivirusEnabled { get; set; }
    public bool? RealTimeProtection { get; set; }
    public bool? FirewallEnabled { get; set; }
    public bool? BitLockerEnabled { get; set; }
    public bool Isolated { get; set; }

    /// <summary>When the antivirus product reports its last scan finished.</summary>
    public DateTimeOffset? LastScanAt { get; set; }

    /// <summary>When this endpoint last completed one of its own verified scans (null until one ran).</summary>
    public DateTimeOffset? LastVerifiedScanAt { get; set; }

    // Update state
    public bool? PackageManagerAvailable { get; set; }
    public int? OutdatedPackages { get; set; }

    /// <summary>Whether a newer app release than the one running was found at the last check.</summary>
    public bool? AppUpdateAvailable { get; set; }

    /// <summary>The newest published app version at the last successful check.</summary>
    public string? LatestAppVersion { get; set; }

    /// <summary>When the endpoint last checked for an app update successfully (null until one did).</summary>
    public DateTimeOffset? LastUpdateCheckAt { get; set; }
}

public sealed class AgentTelemetryEvent
{
    public string EventType { get; set; } = string.Empty;
    public string Severity { get; set; } = "Info";
    public string Title { get; set; } = string.Empty;
    public string? Detail { get; set; }
    public string? MitreTechnique { get; set; }
    public string? Sha256 { get; set; }
    public string? DedupeKey { get; set; }
    public DateTimeOffset OccurredAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class AgentTelemetryBatchResponse
{
    public int Accepted { get; set; }
    public int Duplicates { get; set; }
    public int Rejected { get; set; }
    public int AlertsCreated { get; set; }
    public List<string> Errors { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
}

/// <summary>
/// Measured endpoint posture. Every nullable flag means "could not be measured" - never "false".
/// </summary>
public sealed class AgentPostureReport
{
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
    public JsonElement? Details { get; set; }
}

public sealed class AgentPolicy
{
    public Guid? PolicyId { get; set; }
    public string? Name { get; set; }
    public int Version { get; set; }
    public AgentPolicySettings? Settings { get; set; }
    public DateTimeOffset? UpdatedAt { get; set; }
}

/// <summary>
/// Centrally managed subset of the endpoint settings. Every property is nullable:
/// null means "not managed" and the endpoint keeps its local value.
/// </summary>
public sealed class AgentPolicySettings
{
    public bool? RealTimeYaraGuard { get; set; }
    public bool? AutoQuarantine { get; set; }
    public bool? RansomwareCanary { get; set; }
    public bool? ClipboardGuard { get; set; }
    public bool? UsbAutoScan { get; set; }
    public bool? HostsGuard { get; set; }
    public bool? FimAutoWatch { get; set; }
    public bool? ScheduledScan { get; set; }
    public int? ScheduledScanIntervalHours { get; set; }
    public bool? AppLock { get; set; }
    public bool? SelfHeal { get; set; }
    public bool? BehavioralBiometrics { get; set; }
    public bool? LockOnAnomaly { get; set; }
    public bool? ThreatMesh { get; set; }
    public bool? CriticalAlertNotifications { get; set; }
    public string? CriticalAlertWebhookUrl { get; set; }
    public bool? AiShareDeviceState { get; set; }
    public int? HeartbeatSeconds { get; set; }
    public bool? UploadTelemetry { get; set; }
    public bool? UploadPosture { get; set; }

    // Data loss prevention: the clipboard/paste channel only.
    public bool? DlpClipboardInspection { get; set; }
    public string? DlpClipboardAction { get; set; }
    public List<string>? DlpDetectors { get; set; }
    public string? DlpNoticeText { get; set; }
    public List<string>? DlpExceptionProcesses { get; set; }
}

/// <summary>One package reported by the endpoint's package manager.</summary>
public sealed class AgentInventoryPackage
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string InstalledVersion { get; set; } = string.Empty;
    public string AvailableVersion { get; set; } = string.Empty;
}

/// <summary>Software inventory the endpoint uploads to the control plane.</summary>
public sealed class AgentInventoryReport
{
    public bool PackageManagerAvailable { get; set; } = true;
    public List<AgentInventoryPackage> Packages { get; set; } = new();
}

/// <summary>One enabled plugin version the endpoint receives from the control plane.</summary>
public sealed class AgentPlugin
{
    public Guid PluginId { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Category { get; set; } = "Yara";
    public int Version { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public string Signature { get; set; } = string.Empty;
    public string KeyId { get; set; } = string.Empty;
    public int SizeBytes { get; set; }
    public string Content { get; set; } = string.Empty;
}

/// <summary>The branding of the endpoint's own organization.</summary>
public sealed class AgentBranding
{
    public string? BrandName { get; set; }
    public string? PrimaryColor { get; set; }
    public bool HasLogo { get; set; }
    public string? LogoUrl { get; set; }
    public string? SupportEmail { get; set; }
    public string? SupportUrl { get; set; }
}

/// <summary>An approved script fetched for a signed RunScript command.</summary>
public sealed class AgentScript
{
    public Guid Id { get; set; }
    public int Version { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public string Body { get; set; } = string.Empty;
    public int TimeoutSeconds { get; set; } = 120;
    public int MaxOutputChars { get; set; } = 8000;
    public List<string> AllowedCommands { get; set; } = new();
}

public sealed class AgentCommand
{
    public Guid Id { get; set; }
    public Guid OrganizationId { get; set; }
    public Guid DeviceRecordId { get; set; }
    public string Type { get; set; } = string.Empty;
    public string? ParametersJson { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public string KeyId { get; set; } = string.Empty;
    public string Signature { get; set; } = string.Empty;
}

public sealed class ThreatIndicator
{
    public string Type { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
    public string Severity { get; set; } = string.Empty;
    public string? MitreTechnique { get; set; }
    public long Sightings { get; set; }
    public int SourceCount { get; set; }
    public DateTimeOffset FirstSeenAt { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }
}

/// <summary>Result of running one remote command on the endpoint.</summary>
public sealed record AgentActionOutcome(bool Success, object? Result, string? ErrorMessage)
{
    public static AgentActionOutcome Ok(object? result = null) => new(true, result, null);

    public static AgentActionOutcome Fail(string error) => new(false, null, error);
}

/// <summary>One provider's verdict from the SOC hash-reputation intermediary.</summary>
public sealed class AgentHashReputationProvider
{
    public string State { get; init; } = string.Empty;
    public string? Signature { get; init; }
    public string? FileName { get; init; }
    public string? FileType { get; init; }
    public string? FirstSeen { get; init; }
    public string? LastSeen { get; init; }
    public string? Tags { get; init; }
    public string? DeliveryMethod { get; init; }
    public string? Clamav { get; init; }
    public string? Detail { get; init; }
    public string? Source { get; init; }
}

/// <summary>
/// Live hash reputation from the BECETTI secure intermediary (the API holds
/// the MalwareBazaar / VirusTotal keys — they never ship inside this app).
/// </summary>
public sealed class AgentHashReputation
{
    public string Hash { get; init; } = string.Empty;
    public string Source { get; init; } = string.Empty;
    public DateTimeOffset FetchedAt { get; init; }
    public AgentHashReputationProvider? MalwareBazaar { get; init; }
    public AgentHashReputationProvider? VirusTotal { get; init; }
}
