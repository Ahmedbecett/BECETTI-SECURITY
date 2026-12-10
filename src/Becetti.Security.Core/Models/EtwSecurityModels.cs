namespace Becetti.Security.Core.Models;

/// <summary>A bounded, in-memory event captured from a Windows ETW kernel session.</summary>
public sealed class EtwSecurityEvent
{
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public string EventType { get; init; } = string.Empty;
    public string Severity { get; init; } = "Information";
    public int ProcessId { get; init; }
    public int? ParentProcessId { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string Summary { get; init; } = string.Empty;
    public string? Details { get; init; }
    public string? RemoteAddress { get; init; }
    public int? RemotePort { get; init; }
    public string RemoteEndpoint => string.IsNullOrWhiteSpace(RemoteAddress) ? string.Empty : $"{RemoteAddress}:{RemotePort}";

    public string DisplayLine =>
        $"{Timestamp.ToLocalTime():HH:mm:ss} [{Severity}] {EventType} · {ProcessName} (PID {ProcessId}) · {Summary}";
}

/// <summary>Current state of the optional live ETW monitor.</summary>
public sealed class EtwMonitorStatus
{
    public bool IsRunning { get; init; }
    public DateTimeOffset? StartedAt { get; init; }
    public int EventsCaptured { get; init; }
    public string? LastError { get; init; }
}
