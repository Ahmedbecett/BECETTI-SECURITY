using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>
/// Maps real Windows observations onto the platform's normalized event model.
///
/// The platform's detection rules were written against a specific ECS-inspired
/// shape (process.name, process.parent.name, registry.key, network.destination.port…).
/// Sending raw Windows Event Log records would match nothing, so this adapter is
/// what makes the 49 built-in rules actually fire on this endpoint.
///
/// Two rules govern everything here:
///
/// 1. <b>Never invent a field.</b> If the OS did not tell us the parent process,
///    the field is null rather than guessed. A fabricated parent would create a
///    false positive, and a false positive in a SOC destroys trust faster than a
///    missed detection.
/// 2. <b>Event ids are deterministic.</b> The uid is derived from what the event
///    actually is (time + type + subject), so a retry after a failed delivery
///    deduplicates on the platform instead of double-counting.
/// </summary>
public static class PlatformEventMapper
{
    /// <summary>
    /// Windows Security event ids that describe security-relevant activity,
    /// mapped to the platform's event_type vocabulary. Anything not listed is
    /// still forwarded (as <c>windows.event</c>) so hunting can see raw material,
    /// but it takes part in no rule.
    /// </summary>
    private static readonly Dictionary<int, (string Type, string Severity)> WindowsEventMap = new()
    {
        // Process
        [4688] = ("process.start", "info"),
        [4689] = ("process.end", "info"),
        // Authentication
        [4624] = ("auth.logon", "info"),
        [4625] = ("auth.failed", "medium"),
        [4634] = ("auth.logoff", "info"),
        [4648] = ("auth.explicit_credentials", "medium"),
        [4647] = ("auth.logoff", "info"),
        [4768] = ("auth.kerberos_tgt", "info"),
        [4769] = ("auth.kerberos_service", "info"),
        [4771] = ("auth.kerberos_failed", "medium"),
        [4776] = ("auth.ntlm", "info"),
        // Privilege / account manipulation
        [4672] = ("privilege.assigned", "high"),
        [4720] = ("account.created", "high"),
        [4722] = ("account.enabled", "medium"),
        [4724] = ("account.password_reset", "high"),
        [4726] = ("account.deleted", "high"),
        [4728] = ("group.member_added", "high"),
        [4732] = ("group.member_added", "high"),
        [4756] = ("group.member_added", "high"),
        // Service / driver installation
        [7045] = ("service.installed", "high"),
        [7040] = ("service.modified", "medium"),
        // Scheduled tasks
        [4698] = ("schedule.created", "high"),
        [4699] = ("schedule.deleted", "medium"),
        [4700] = ("schedule.enabled", "medium"),
        [4702] = ("schedule.modified", "medium"),
        // Audit / defence evasion
        [1102] = ("audit.cleared", "critical"),
        [4719] = ("audit.policy_changed", "high"),
        [4907] = ("audit.acl_changed", "medium"),
        // Defender
        [1116] = ("malware.detected", "high"),
        [1117] = ("malware.action_taken", "high"),
        [5001] = ("defender.disabled", "critical"),
        [5007] = ("defender.config_changed", "high"),
        [5010] = ("defender.scan_failed", "medium"),
        // PowerShell
        [4103] = ("powershell.module_log", "info"),
        [4104] = ("powershell.script_block", "medium"),
        // System integrity
        [6005] = ("system.startup", "info"),
        [6006] = ("system.shutdown", "info"),
        [6008] = ("system.unexpected_shutdown", "medium"),
    };

    /// <summary>One collected Windows log record, as the collector reports it.</summary>
    public sealed record WindowsRecord(
        string LogName,
        int Id,
        string? Level,
        string? Provider,
        DateTimeOffset Time,
        string? Message);

    /// <summary>
    /// Convert a Windows Event Log record into a platform event.
    /// Returns null only when the record is unusable (no timestamp).
    /// </summary>
    public static PlatformEvent? FromWindowsEvent(WindowsRecord record, string hostname)
    {
        if (record.Time == default) return null;

        var (type, severity) = WindowsEventMap.TryGetValue(record.Id, out var mapped)
            ? mapped
            : ("windows.event", "info");

        // Level can override severity upward (an Error-level 4688 is suspicious)
        // but never downward: the mapping is the floor, not the ceiling.
        severity = Escalate(severity, record.Level);

        var message = record.Message ?? string.Empty;

        // Enrichment is computed first and applied in the initializer below.
        // PlatformEvent's members are init-only on purpose — an event is a record
        // of something that already happened, and letting code mutate one after
        // construction invites fields being overwritten by a later branch.
        var extra = ExtractFields(record, message);

        var evt = new PlatformEvent
        {
            EventUid = DeterministicUid(type, record.Time, hostname, record.Id, message),
            EventType = type,
            Severity = severity,
            OccurredAt = record.Time,
            Host = new PlatformHost
            {
                Hostname = hostname,
                Platform = "windows",
                OsVersion = Environment.OSVersion.Version.ToString(),
            },
            Process = extra.Process,
            User = extra.User,
            File = extra.File,
            Registry = extra.Registry,
        };

        return evt;
    }

    /// <summary>Build an event describing a process observed on this machine.</summary>
    public static PlatformEvent FromProcess(ProcessSnapshot snapshot, string hostname)
    {
        var evt = new PlatformEvent
        {
            EventUid = DeterministicUid("process.start", snapshot.StartedAt ?? DateTimeOffset.UtcNow,
                hostname, snapshot.Pid, snapshot.Path ?? snapshot.Name),
            EventType = "process.start",
            Severity = "info",
            OccurredAt = snapshot.StartedAt ?? DateTimeOffset.UtcNow,
            Host = new PlatformHost { Hostname = hostname, Platform = "windows" },
            Process = new PlatformProcess
            {
                Name = snapshot.Name,
                Pid = snapshot.Pid,
                CommandLine = snapshot.CommandLine,
                Executable = snapshot.Path,
                Signed = snapshot.Signer is not null,
                Signer = snapshot.Signer,
                Parent = snapshot.ParentName is null
                    ? null
                    : new PlatformParentProcess { Name = snapshot.ParentName, Pid = snapshot.ParentPid },
            },
        };
        return evt;
    }

    /// <summary>Build an event for an outbound or inbound connection.</summary>
    public static PlatformEvent FromConnection(ConnectionSnapshot conn, string hostname)
    {
        return new PlatformEvent
        {
            EventUid = DeterministicUid("network.connect", DateTimeOffset.UtcNow, hostname,
                conn.ProcessId, $"{conn.RemoteAddress}:{conn.RemotePort}"),
            EventType = "network.connect",
            Severity = "info",
            OccurredAt = DateTimeOffset.UtcNow,
            Host = new PlatformHost { Hostname = hostname, Platform = "windows" },
            Network = new PlatformNetwork
            {
                Direction = conn.IsOutbound ? "outbound" : "inbound",
                Protocol = conn.Protocol,
                Destination = new PlatformEndpoint { Ip = conn.RemoteAddress, Port = conn.RemotePort },
            },
            Process = conn.ProcessName is null ? null : new PlatformProcess
            {
                Name = conn.ProcessName,
                Pid = conn.ProcessId,
            },
        };
    }

    /// <summary>Build an event for a file write the platform's ransomware rules can score.</summary>
    public static PlatformEvent FromFileWrite(string path, long? size, double? entropy, string hostname)
    {
        var extension = Path.GetExtension(path);
        return new PlatformEvent
        {
            EventUid = DeterministicUid("file.modify", DateTimeOffset.UtcNow, hostname, path),
            EventType = "file.modify",
            Severity = "info",
            OccurredAt = DateTimeOffset.UtcNow,
            Host = new PlatformHost { Hostname = hostname, Platform = "windows" },
            File = new PlatformFile
            {
                Path = path,
                Extension = string.IsNullOrEmpty(extension) ? null : extension.ToLowerInvariant(),
                Size = size,
                Entropy = entropy,
                Direction = "write",
            },
        };
    }

    // ------------------------------------------------------------------ helpers ---

    /// <summary>
    /// Two different machines must never produce the same uid, and the same
    /// event replayed must always produce the same one. A hash of the stable
    /// facts about the event satisfies both; a random GUID would break retries.
    /// </summary>
    internal static string DeterministicUid(params object?[] parts)
    {
        var material = string.Join("|", parts.Select(p => p?.ToString() ?? string.Empty));
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(material));
        // 128 bits is plenty for uniqueness and keeps the uid compact.
        return Convert.ToHexString(hash.AsSpan(0, 16)).ToLowerInvariant();
    }

    private static string Escalate(string severity, string? level)
    {
        var order = new[] { "info", "low", "medium", "high", "critical" };
        var idx = Array.IndexOf(order, severity);
        if (idx < 0) idx = 0;

        var levelSeverity = level?.Trim().ToLowerInvariant() switch
        {
            "critical" or "error" => 3,
            "warning" => 2,
            _ => 0,
        };
        return order[Math.Max(idx, levelSeverity)];
    }

    /// <summary>Fields recovered from a Windows event message.</summary>
    private readonly record struct EventFields(
        PlatformProcess? Process,
        PlatformUser? User,
        PlatformFile? File,
        PlatformRegistry? Registry);

    /// <summary>
    /// Recover typed fields from the flattened message text of a Windows record.
    /// Pure: it reads the record and returns values, so <see cref="PlatformEvent"/>
    /// can stay immutable.
    /// </summary>
    private static EventFields ExtractFields(WindowsRecord record, string message)
    {
        PlatformProcess? process = null;
        PlatformUser? user = null;
        PlatformFile? file = null;
        PlatformRegistry? registry = null;

        // 4688/4689 carry the created process; the command line, when auditing is
        // enabled, is the single most valuable field for detection.
        if (record.Id is 4688 or 4689)
        {
            var image = ExtractQuotedOrToken(message, "New Process Name:");
            var commandLine = ExtractQuotedOrToken(message, "Process Command Line:");
            var parent = ExtractQuotedOrToken(message, "Creator Process Name:");
            process = new PlatformProcess
            {
                Name = image is null ? null : Path.GetFileName(image),
                Executable = image,
                CommandLine = string.IsNullOrWhiteSpace(commandLine) ? null : commandLine,
                Parent = parent is null ? null : new PlatformParentProcess { Name = Path.GetFileName(parent) },
            };
        }

        // 4624/4625 identify the account, which the credential rules key on.
        if (record.Id is 4624 or 4625 or 4648 or 4672)
        {
            var account = ExtractQuotedOrToken(message, "Account Name:");
            var domain = ExtractQuotedOrToken(message, "Account Domain:");
            if (!string.IsNullOrWhiteSpace(account) && account != "-")
                user = new PlatformUser { Name = account, Domain = domain };
        }

        // 4698/7045 name the persistence artefact being installed.
        if (record.Id is 4698 or 7045)
        {
            var name = ExtractQuotedOrToken(message, "Task Name:") ?? ExtractQuotedOrToken(message, "Service Name:");
            var imagePath = ExtractQuotedOrToken(message, "Service File Name:")
                            ?? ExtractQuotedOrToken(message, "Task Content:");
            if (imagePath is not null)
                file = new PlatformFile { Path = imagePath };
            if (name is not null)
                registry = new PlatformRegistry { Key = name };
        }

        // 1116/1117 name what Defender found.
        if (record.Id is 1116 or 1117)
        {
            var threat = ExtractQuotedOrToken(message, "Name:");
            if (threat is not null)
                file = new PlatformFile { Path = threat };
        }

        // 4104 script blocks are the highest-signal PowerShell source.
        if (record.Id is 4104 && message.Length > 0)
        {
            var trimmed = message.Length > 2000 ? message[..2000] : message;
            process = new PlatformProcess { Name = "powershell.exe", CommandLine = trimmed };
        }

        return new EventFields(process, user, file, registry);
    }

    /// <summary>
    /// Pull the value after a known label in a flattened Windows event message.
    /// Windows formats these as "Label:\r\n\tValue" before flattening, so after
    /// flattening the value follows the label and runs to the next label tab.
    /// </summary>
    internal static string? ExtractQuotedOrToken(string message, string label)
    {
        var at = message.IndexOf(label, StringComparison.OrdinalIgnoreCase);
        if (at < 0) return null;

        // The value starts after the label and its separators. Windows uses tabs
        // here, but the collector's newline flattening turns some into spaces, so
        // both are skipped.
        var rest = message[(at + label.Length)..].TrimStart(' ', '\t');
        if (rest.Length == 0) return null;

        // A value ends at whichever comes first: the next tab (the original field
        // separator) or the next "Title Case Label:" fragment. Relying on the tab
        // alone returned values like "jsmith  Account Domain:" whenever the tab
        // had been flattened to spaces — a corrupted field is worse than a missing
        // one, because the rule engine then matches on text that is not the value.
        var tabAt = rest.IndexOf('\t');
        var labelAt = FindNextLabelStart(rest, 1);

        var end = (tabAt, labelAt) switch
        {
            (< 0, < 0) => rest.Length,
            (< 0, _) => labelAt,
            (_, < 0) => tabAt,
            _ => Math.Min(tabAt, labelAt),
        };

        var value = rest[..end].Trim();
        return value.Length == 0 ? null : value;
    }

    /// <summary>
    /// Index at which a following "Account Domain:" style label begins, or -1.
    ///
    /// Requires at least two spaces before the label so ordinary values are not
    /// truncated: a command line such as "powershell.exe -nop -w hidden" is full
    /// of single spaces and must survive intact.
    /// </summary>
    private static int FindNextLabelStart(string text, int from)
    {
        for (var i = Math.Max(from, 0); i < text.Length - 2; i++)
        {
            if (text[i] != ' ' || text[i + 1] != ' ') continue;

            var start = i;
            while (start < text.Length && text[start] == ' ') start++;
            if (start >= text.Length || !char.IsUpper(text[start])) continue;

            // Walk the label: words, digits and the few separators labels use.
            var j = start;
            while (j < text.Length && j - start < 64 &&
                   (char.IsLetterOrDigit(text[j]) || text[j] == ' ' || text[j] == '-' ||
                    text[j] == '.' || text[j] == '#' || text[j] == '/'))
                j++;

            while (j < text.Length && text[j] == ' ') j++;
            if (j < text.Length && text[j] == ':') return i;
        }
        return -1;
    }
}

/// <summary>A process as observed on this machine.</summary>
public sealed record ProcessSnapshot(
    string Name,
    int Pid,
    string? Path,
    string? CommandLine,
    string? ParentName,
    int? ParentPid,
    string? Signer,
    DateTimeOffset? StartedAt);

/// <summary>A network connection as observed on this machine.</summary>
public sealed record ConnectionSnapshot(
    string? ProcessName,
    int? ProcessId,
    string RemoteAddress,
    int? RemotePort,
    string? Protocol,
    bool IsOutbound);
