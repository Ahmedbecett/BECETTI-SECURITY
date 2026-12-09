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
