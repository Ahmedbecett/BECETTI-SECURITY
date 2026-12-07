using System.Text.Json.Serialization;

namespace Becetti.Security.Core.Models;

/// <summary>
/// Contract with the BECETTI SOC Platform (platform/) — <em>not</em> the
/// licensing API. The two are separate services with separate credentials:
/// the licensing API answers "may this copy update?", the SOC platform answers
/// "what is happening on this estate?".
///
/// The platform authenticates a device with a long-lived agent key issued once
/// at enrolment, so the agent never needs the user's password to report
/// telemetry.
/// </summary>
public sealed class PlatformEnrollment
{
    /// <summary>Raw agent key. Shown to the user exactly once, by the platform.</summary>
    public string AgentKey { get; init; } = string.Empty;

    public Guid DeviceId { get; init; }

    public string IngestUrl { get; init; } = string.Empty;

    /// <summary>Human-readable warning the server returns alongside the key.</summary>
    public string? Warning { get; init; }
}

/// <summary>A single normalized security event, shaped like the platform's ECS-inspired model.</summary>
public sealed class PlatformEvent
{
    [JsonPropertyName("event_uid")]
    public string EventUid { get; init; } = string.Empty;

    [JsonPropertyName("event_type")]
    public string EventType { get; init; } = string.Empty;

    [JsonPropertyName("severity")]
    public string Severity { get; init; } = "info";

    [JsonPropertyName("occurred_at")]
    public DateTimeOffset OccurredAt { get; init; } = DateTimeOffset.UtcNow;

    [JsonPropertyName("correlation_id")]
    public string? CorrelationId { get; init; }

    [JsonPropertyName("host")]
    public PlatformHost? Host { get; init; }

    [JsonPropertyName("process")]
    public PlatformProcess? Process { get; init; }

    [JsonPropertyName("file")]
    public PlatformFile? File { get; init; }

    [JsonPropertyName("network")]
    public PlatformNetwork? Network { get; init; }

    [JsonPropertyName("user")]
    public PlatformUser? User { get; init; }

    [JsonPropertyName("registry")]
    public PlatformRegistry? Registry { get; init; }
}

public sealed class PlatformHost
{
    [JsonPropertyName("hostname")]
    public string Hostname { get; init; } = string.Empty;

    [JsonPropertyName("platform")]
    public string Platform { get; init; } = "windows";

    [JsonPropertyName("os_version")]
    public string? OsVersion { get; init; }
}

public sealed class PlatformProcess
{
    [JsonPropertyName("name")]
    public string? Name { get; init; }

    [JsonPropertyName("pid")]
    public int? Pid { get; init; }

    [JsonPropertyName("command_line")]
    public string? CommandLine { get; init; }

    [JsonPropertyName("executable")]
    public string? Executable { get; init; }

    [JsonPropertyName("parent")]
    public PlatformParentProcess? Parent { get; init; }

    [JsonPropertyName("hashes")]
    public PlatformHashes? Hashes { get; init; }

    [JsonPropertyName("signed")]
    public bool? Signed { get; init; }

    [JsonPropertyName("signer")]
    public string? Signer { get; init; }
}

public sealed class PlatformParentProcess
{
    [JsonPropertyName("name")]
    public string? Name { get; init; }

    [JsonPropertyName("pid")]
    public int? Pid { get; init; }
}

public sealed class PlatformHashes
{
    [JsonPropertyName("sha256")]
    public string? Sha256 { get; init; }

    [JsonPropertyName("md5")]
    public string? Md5 { get; init; }
}

public sealed class PlatformFile
{
    [JsonPropertyName("path")]
    public string? Path { get; init; }

    [JsonPropertyName("extension")]
    public string? Extension { get; init; }

    [JsonPropertyName("size")]
    public long? Size { get; init; }

    [JsonPropertyName("entropy")]
    public double? Entropy { get; init; }

    [JsonPropertyName("direction")]
    public string? Direction { get; init; }
}

public sealed class PlatformNetwork
{
    [JsonPropertyName("direction")]
    public string? Direction { get; init; }

    [JsonPropertyName("source")]
    public PlatformEndpoint? Source { get; init; }

    [JsonPropertyName("destination")]
    public PlatformEndpoint? Destination { get; init; }

    [JsonPropertyName("protocol")]
    public string? Protocol { get; init; }
}

public sealed class PlatformEndpoint
{
    [JsonPropertyName("ip")]
    public string? Ip { get; init; }

    [JsonPropertyName("port")]
    public int? Port { get; init; }
}

public sealed class PlatformUser
{
    [JsonPropertyName("name")]
    public string? Name { get; init; }

    [JsonPropertyName("domain")]
    public string? Domain { get; init; }
}

public sealed class PlatformRegistry
{
    [JsonPropertyName("key")]
    public string? Key { get; init; }

    [JsonPropertyName("value")]
    public string? Value { get; init; }

    [JsonPropertyName("value_data")]
    public string? ValueData { get; init; }
}

/// <summary>Response from the ingest endpoint: what the server accepted and what fired.</summary>
public sealed class PlatformIngestResult
{
    [JsonPropertyName("accepted")]
    public int Accepted { get; init; }

    [JsonPropertyName("duplicates")]
    public int Duplicates { get; init; }

    [JsonPropertyName("detections")]
    public List<PlatformDetection> Detections { get; init; } = new();
}

public sealed class PlatformDetection
{
    [JsonPropertyName("ruleId")]
    public string? RuleId { get; init; }

    [JsonPropertyName("ruleName")]
    public string? RuleName { get; init; }

    [JsonPropertyName("severity")]
    public string? Severity { get; init; }

    [JsonPropertyName("detectionId")]
    public string? DetectionId { get; init; }

    [JsonPropertyName("techniques")]
    public List<string>? Techniques { get; init; }
}

/// <summary>Work the SOC has queued for this device, returned on every check-in.</summary>
public sealed class PlatformPendingAction
{
    [JsonPropertyName("id")]
    public string Id { get; init; } = string.Empty;

    [JsonPropertyName("type")]
    public string Type { get; init; } = string.Empty;

    [JsonPropertyName("params")]
    public Dictionary<string, object?>? Params { get; init; }
}

public sealed class PlatformCheckinResult
{
    [JsonPropertyName("ok")]
    public bool Ok { get; init; }

    [JsonPropertyName("pendingActions")]
    public List<PlatformPendingAction> PendingActions { get; init; } = new();
}
