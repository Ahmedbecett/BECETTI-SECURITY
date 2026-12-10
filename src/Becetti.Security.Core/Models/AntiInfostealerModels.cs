namespace Becetti.Security.Core.Models;

public sealed class SensitiveDataTarget
{
    public string Category { get; init; } = string.Empty; // Browser, Wallet, Other
    public string AppName { get; init; } = string.Empty;
    public string Path { get; init; } = string.Empty;
    public bool Exists { get; init; }
}

public sealed class InfostealerAlert
{
    public DateTimeOffset DetectedAt { get; init; } = DateTimeOffset.UtcNow;
    public string Severity { get; init; } = "High";
    public string ProcessName { get; init; } = string.Empty;
    public int ProcessId { get; init; }
    public string? ExecutablePath { get; init; }
    public string TargetPath { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
    public string ActionTaken { get; init; } = string.Empty; // Blocked, Alert only, Terminated
}

public sealed class InfostealerWhitelistEntry
{
    public string Name { get; init; } = string.Empty; // process name or full path
    public string Note { get; init; } = string.Empty;
}

public sealed class AntiInfostealerSnapshot
{
    public bool GuardEnabled { get; init; }
    public bool AutoBlockEnabled { get; init; }
    public int WatchedTargetCount { get; init; }
    public int ExistingTargetCount { get; init; }
    public int BlockedOrAlertedCount { get; init; }
    public int WhitelistCount { get; init; }
    public IReadOnlyList<SensitiveDataTarget> Targets { get; init; } = Array.Empty<SensitiveDataTarget>();
    public IReadOnlyList<InfostealerWhitelistEntry> Whitelist { get; init; } = Array.Empty<InfostealerWhitelistEntry>();
    public IReadOnlyList<InfostealerAlert> RecentAlerts { get; init; } = Array.Empty<InfostealerAlert>();
    public string Status { get; init; } = string.Empty;
}
