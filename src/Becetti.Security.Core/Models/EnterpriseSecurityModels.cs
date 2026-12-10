namespace Becetti.Security.Core.Models;

// ── 1) Windows Sandbox Detonator ───────────────────────────────────────────────

public sealed class SandboxLaunchRequest
{
    public string SamplePath { get; init; } = string.Empty;
    public bool NetworkingEnabled { get; init; } = false;
    public bool MappedFolderReadOnly { get; init; } = true;
    public string? LogonCommand { get; init; }
}

public sealed class SandboxLaunchResult
{
    public DateTimeOffset CreatedAt { get; init; } = DateTimeOffset.UtcNow;
    public string SamplePath { get; init; } = string.Empty;
    public string WsbPath { get; init; } = string.Empty;
    public string SandboxFolder { get; init; } = string.Empty;
    public bool NetworkingEnabled { get; init; }
    public bool ReadOnly { get; init; }
    public string Status { get; init; } = string.Empty;
}

// ── 2) AMSI Script Scanner (consumer-side) ─────────────────────────────────────

public sealed class AmsiScanResult
{
    public DateTimeOffset ScannedAt { get; init; } = DateTimeOffset.UtcNow;
    public string Target { get; init; } = string.Empty;
    public string ContentType { get; init; } = string.Empty; // File / Text
    public bool AmsiAvailable { get; init; }
    public bool ShouldBlock { get; init; }
    public int RiskScore { get; init; }
    public string Verdict { get; init; } = "Unknown";
    public uint AmsiResultRaw { get; init; }
    public string AmsiResultName { get; init; } = string.Empty;
    public IReadOnlyList<string> Findings { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> MatchedYaraRules { get; init; } = Array.Empty<string>();
}

// ── 3) Unbacked Memory / Suspicious Thread Hunter ──────────────────────────────

public sealed class SuspiciousThreadFinding
{
    public int ProcessId { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string ProcessPath { get; init; } = string.Empty;
    public int ThreadId { get; init; }
    public string StartAddress { get; init; } = string.Empty;
    public string AllocationBase { get; init; } = string.Empty;
    public string RegionSize { get; init; } = string.Empty;
    public string MemoryState { get; init; } = string.Empty;
    public string MemoryType { get; init; } = string.Empty;
    public string Protection { get; init; } = string.Empty;
    public bool IsPrivateExecutable { get; init; }
    public bool IsUnbacked { get; init; }
    public string Risk { get; init; } = "Low"; // Low/Medium/High/Critical
    public string Reason { get; init; } = string.Empty;
}

public sealed class UnbackedMemoryScanReport
{
    public DateTimeOffset ScannedAt { get; init; } = DateTimeOffset.UtcNow;
    public int ProcessesScanned { get; init; }
    public int ThreadsScanned { get; init; }
    public int SuspiciousFindings { get; init; }
    public IReadOnlyList<SuspiciousThreadFinding> Findings { get; init; } = Array.Empty<SuspiciousThreadFinding>();
    public string Summary { get; init; } = string.Empty;
}

// ── 4) Syslog / CEF Export ─────────────────────────────────────────────────────

public enum SyslogTransport
{
    Udp,
    Tcp
}

public enum SyslogExportFormat
{
    Cef,
    Json
}

public sealed class SyslogExportConfig
{
    public bool Enabled { get; set; }
    public string Host { get; set; } = "127.0.0.1";
    public int Port { get; set; } = 514;
    public SyslogTransport Transport { get; set; } = SyslogTransport.Udp;
    public SyslogExportFormat Format { get; set; } = SyslogExportFormat.Cef;
    public string AppName { get; set; } = "BECETTI-SECURITY";
    public bool ExportOnNewEvents { get; set; } = false;
}

public sealed class SyslogExportResult
{
    public DateTimeOffset ExportedAt { get; init; } = DateTimeOffset.UtcNow;
    public int EventsExported { get; init; }
    public string Destination { get; init; } = string.Empty;
    public string Transport { get; init; } = string.Empty;
    public string Format { get; init; } = string.Empty;
    public string Message { get; init; } = string.Empty;
}

// ── 5) Live Process Threat Watcher (WMI process creation) ─────────────────────

public sealed class ProcessThreatAlert
{
    public DateTimeOffset DetectedAt { get; init; } = DateTimeOffset.UtcNow;
    public uint ProcessId { get; init; }
    public uint ParentProcessId { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string CommandLine { get; init; } = string.Empty;
    public string ParentName { get; init; } = string.Empty;
    public string Severity { get; init; } = "Medium";
    public string Technique { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
}

public sealed class ProcessThreatWatchStatus
{
    public bool IsWatching { get; init; }
    public DateTimeOffset? StartedAt { get; init; }
    public int AlertsCount { get; init; }
    public string Message { get; init; } = string.Empty;
}
