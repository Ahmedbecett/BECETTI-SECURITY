using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

public interface ILocalSiemService
{
    Task<OperationResult<SiemAuditReport>> CollectAndCorrelateAsync(int maxEventsPerLog = 40, CancellationToken ct = default);
}

/// <summary>
/// #1: Local SIEM &amp; Live Event Correlation Engine.
/// Queries real Windows Event Logs (System, Security, PowerShell Operational, Defender Operational)
/// via Get-WinEvent and applies deterministic correlation rules (Brute-Force 4625, New Service 7045,
/// Log Tampering 1102/104, Defender Detections 1116/1117, Encoded PowerShell 4104). Zero simulation.
/// </summary>
public sealed class LocalSiemService : ILocalSiemService
{
    public async Task<OperationResult<SiemAuditReport>> CollectAndCorrelateAsync(int maxEventsPerLog = 40, CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return OperationResult<SiemAuditReport>.Fail("Local SIEM Event Collector requires Windows.", "UNSUPPORTED_OS");

        maxEventsPerLog = Math.Clamp(maxEventsPerLog, 10, 150);

        var script =
            "$logs = @('System','Security','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-Sysmon/Operational');" +
            "$out = @();" +
            "foreach ($l in $logs) {" +
            $"  try {{ $evts = Get-WinEvent -LogName $l -MaxEvents {maxEventsPerLog} -ErrorAction Stop;" +
            "    foreach ($e in $evts) {" +
            "      $msg = if ($e.Message) { ($e.Message -replace '\\r?\\n',' ') } else { '' };" +
            "      if ($msg.Length -gt 500) { $msg = $msg.Substring(0,500) };" +
            "      $out += [pscustomobject]@{ LogName=$l; Id=$e.Id; Level=$e.LevelDisplayName; Provider=$e.ProviderName; Time=$e.TimeCreated.ToUniversalTime().ToString('o'); Message=$msg }" +
            "    }" +
            "  } catch { }" +
            "};" +
            "$out | ConvertTo-Json -Compress -Depth 3";

        var json = await RunPowerShellAsync(script, ct).ConfigureAwait(false);
        var events = ParseEventsJson(json);
        var alerts = CorrelateEvents(events);

        var report = new SiemAuditReport
        {
            AuditedAt = DateTimeOffset.UtcNow,
            TotalEventsScanned = events.Count,
            Alerts = alerts,
            RecentEvents = events.OrderByDescending(e => e.Timestamp).Take(120).ToList(),
            Summary = alerts.Count > 0
                ? $"SIEM Alert: {alerts.Count} correlation alert(s) across {events.Count} real Windows events."
                : $"SIEM Clean: {events.Count} real Windows events inspected, 0 high-risk correlation alerts."
        };

        return OperationResult<SiemAuditReport>.Ok(report, report.Summary);
    }

    internal static List<SiemEventEntry> ParseEventsJson(string json)
    {
        var list = new List<SiemEventEntry>();
        if (string.IsNullOrWhiteSpace(json)) return list;

        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in root.EnumerateArray())
                    TryAddEvent(el, list);
            }
            else if (root.ValueKind == JsonValueKind.Object)
            {
                TryAddEvent(root, list);
            }
        }
        catch { }

        return list;
    }

    private static void TryAddEvent(JsonElement el, List<SiemEventEntry> list)
    {
        int id = el.TryGetProperty("Id", out var idEl) && idEl.TryGetInt32(out var v) ? v : 0;
        string log = el.TryGetProperty("LogName", out var lEl) ? lEl.GetString() ?? "" : "";
        string lvl = el.TryGetProperty("Level", out var lvEl) ? lvEl.GetString() ?? "Information" : "Information";
        string prov = el.TryGetProperty("Provider", out var pEl) ? pEl.GetString() ?? "" : "";
        string msg = el.TryGetProperty("Message", out var mEl) ? mEl.GetString() ?? "" : "";
        DateTimeOffset ts = el.TryGetProperty("Time", out var tEl) && DateTimeOffset.TryParse(tEl.GetString(), out var parsed)
            ? parsed
            : DateTimeOffset.UtcNow;

        list.Add(new SiemEventEntry
        {
            EventId = id,
            LogName = log,
            Level = string.IsNullOrWhiteSpace(lvl) ? "Information" : lvl,
            ProviderName = prov,
            Message = msg,
            Timestamp = ts,
            MitreTechniqueId = InferMitreForEvent(id, msg, log)
        });
    }

    internal static IReadOnlyList<SiemCorrelationAlert> CorrelateEvents(IReadOnlyList<SiemEventEntry> events)
    {
        var alerts = new List<SiemCorrelationAlert>();

        // Rule 1: Failed logon burst (Event ID 4625 >= 5)
        var failedLogons = events.Where(e => e.EventId == 4625).ToList();
        if (failedLogons.Count >= 5)
        {
            alerts.Add(new SiemCorrelationAlert
            {
                RuleId = "SIEM-001",
                Title = "Brute-Force / Repeated Failed Logons Detected",
                Severity = "Critical",
                MitreTechniqueId = "T1110",
                EventCount = failedLogons.Count,
                Evidence = $"{failedLogons.Count} failed Windows logon attempts (Event 4625) in recent log window."
            });
        }

        // Rule 2: Audit / Event log cleared (Event ID 1102 or 104)
        var cleared = events.Where(e => e.EventId is 1102 or 104).ToList();
        if (cleared.Count > 0)
        {
            alerts.Add(new SiemCorrelationAlert
            {
                RuleId = "SIEM-002",
                Title = "Windows Event Log Cleared (Anti-Forensics)",
                Severity = "Critical",
                MitreTechniqueId = "T1070.001",
                EventCount = cleared.Count,
                Evidence = $"Security or System log wipe event ({string.Join(", ", cleared.Select(c => "#" + c.EventId).Distinct())})."
            });
        }

        // Rule 3: Defender malware detection (Event ID 1116 or 1117)
        var defenderHits = events.Where(e => e.EventId is 1116 or 1117).ToList();
        if (defenderHits.Count > 0)
        {
            alerts.Add(new SiemCorrelationAlert
            {
                RuleId = "SIEM-003",
                Title = "Microsoft Defender Real Malware Detection Logged",
                Severity = "Critical",
                MitreTechniqueId = "T1204.002",
                EventCount = defenderHits.Count,
                Evidence = defenderHits[0].Message.Length > 120 ? defenderHits[0].Message[..120] + "…" : defenderHits[0].Message
            });
        }

        // Rule 4: Suspicious PowerShell Script Block (Event ID 4104 with obfuscation/download indicators)
        var suspPs = events.Where(e => e.EventId == 4104 && IsSuspiciousPowerShellMessage(e.Message)).ToList();
        if (suspPs.Count > 0)
        {
            alerts.Add(new SiemCorrelationAlert
            {
                RuleId = "SIEM-004",
                Title = "Suspicious PowerShell Script Block Activity (Event 4104)",
                Severity = "High",
                MitreTechniqueId = "T1059.001",
                EventCount = suspPs.Count,
                Evidence = "Detected download cradle, AMSI bypass, or Base64 execution indicators in PowerShell log."
            });
        }

        // Rule 5: New Windows Service Installed (Event ID 7045)
        var newSvcs = events.Where(e => e.EventId == 7045).ToList();
        if (newSvcs.Count > 0)
        {
            alerts.Add(new SiemCorrelationAlert
            {
                RuleId = "SIEM-005",
                Title = "New Windows Service Installed (Event 7045)",
                Severity = "Medium",
                MitreTechniqueId = "T1543.003",
                EventCount = newSvcs.Count,
                Evidence = newSvcs[0].Message.Length > 120 ? newSvcs[0].Message[..120] + "…" : newSvcs[0].Message
            });
        }

        // Rule 6: Sysmon can audit CreateRemoteThread (Event 8) and high-rights
        // cross-process access (Event 10). Event 10 alone is an indicator, not proof.
        var sysmonEvents = events.Where(e => e.LogName.Contains("Sysmon", StringComparison.OrdinalIgnoreCase)).ToList();
        var remoteThreadEvents = sysmonEvents.Where(e => e.EventId == 8).ToList();
        var processMemoryAccessEvents = sysmonEvents
            .Where(e => e.EventId == 10 && HasInjectionAccessRights(e.Message))
            .ToList();
        var injectionIndicators = remoteThreadEvents.Concat(processMemoryAccessEvents).ToList();
        if (injectionIndicators.Count > 0)
        {
            alerts.Add(new SiemCorrelationAlert
            {
                RuleId = "SIEM-006",
                Title = "Potential Process Injection / Cross-Process Access (Sysmon)",
                Severity = remoteThreadEvents.Count > 0 ? "High" : "Medium",
                MitreTechniqueId = "T1055",
                EventCount = injectionIndicators.Count,
                Evidence = $"Sysmon recorded {remoteThreadEvents.Count} CreateRemoteThread event(s) and {processMemoryAccessEvents.Count} process-access event(s) with VM write/operation or thread-creation rights. Review source/target process context; access events alone do not confirm injection."
            });
        }

        // Rule 7: Windows Security Event 4720 records real account creation.
        // Generic account creation is Medium severity because legitimate admin work is common.
        var accountCreatedEvents = events
            .Where(e => e.EventId == 4720 && e.LogName.Contains("Security", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (accountCreatedEvents.Count > 0)
        {
            var accountNames = accountCreatedEvents
                .Select(ExtractTargetAccountName)
                .Where(name => !string.IsNullOrWhiteSpace(name))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(5)
                .ToList();
            alerts.Add(new SiemCorrelationAlert
            {
                RuleId = "SIEM-007",
                Title = "Windows User Account Created (Event 4720)",
                Severity = "Medium",
                MitreTechniqueId = "T1136",
                EventCount = accountCreatedEvents.Count,
                Evidence = accountNames.Count > 0
                    ? $"Windows audited {accountCreatedEvents.Count} new account(s): {string.Join(", ", accountNames)}. Verify the creator, purpose, and approval; routine administration can also generate this event."
                    : $"Windows audited {accountCreatedEvents.Count} user-account creation event(s). Review the account and creator fields; routine administration can also generate this event."
            });
        }

        // Hidden-account indicators are intentionally narrow: a newly created
        // dollar-suffixed account, or an audited write to the Winlogon
        // SpecialAccounts\\UserList hide-from-logon registry location.
        var specialAccountsWrites = events.Where(IsSpecialAccountsUserListWrite).ToList();
        var hiddenAccountEvents = accountCreatedEvents
            .Where(e => IsHiddenAccountName(ExtractTargetAccountName(e)))
            .Concat(specialAccountsWrites)
            .Distinct()
            .ToList();
        if (hiddenAccountEvents.Count > 0)
        {
            var names = hiddenAccountEvents
                .Select(ExtractTargetAccountName)
                .Where(name => !string.IsNullOrWhiteSpace(name))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(5)
                .ToList();
            alerts.Add(new SiemCorrelationAlert
            {
                RuleId = "SIEM-008",
                Title = "Potential Hidden Account / Logon-Visibility Change",
                Severity = specialAccountsWrites.Count > 0 ? "High" : "Medium",
                MitreTechniqueId = specialAccountsWrites.Count > 0 ? "T1112" : "T1136",
                EventCount = hiddenAccountEvents.Count,
                Evidence = names.Count > 0 && specialAccountsWrites.Count > 0
                    ? $"Unusual new-account name(s) {string.Join(", ", names)} coincide with an audited SpecialAccounts\\UserList registry write. Confirm both; the signal is not proof of malicious activity."
                    : names.Count > 0
                        ? $"New account name pattern(s) {string.Join(", ", names)} use hidden-style characters or a trailing dollar sign. Verify the accounts; service and administrative naming practices can also be legitimate."
                        : "An audited write to the Winlogon SpecialAccounts\\UserList path may hide an account from the sign-in screen. Confirm the registry value and account; this heuristic is not proof of malicious activity."
            });
        }

        // Rule 9: Correlate account creation with adding the same account to
        // high-privilege local/domain groups when those events are in the window.
        var createdNames = accountCreatedEvents
            .Select(ExtractTargetAccountName)
            .Where(name => !string.IsNullOrWhiteSpace(name))
            .Select(name => name!)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var privilegedGroupAdds = events.Where(e => e.EventId is 4732 or 4728 or 4756)
            .Where(e => IsAdministratorGroupEvent(e.Message) &&
                        createdNames.Contains(ExtractTargetAccountName(e) ?? string.Empty))
            .ToList();
        if (privilegedGroupAdds.Count > 0)
        {
            alerts.Add(new SiemCorrelationAlert
            {
                RuleId = "SIEM-009",
                Title = "New Account Added to a Privileged Group",
                Severity = "High",
                MitreTechniqueId = "T1098",
                EventCount = privilegedGroupAdds.Count,
                Evidence = $"{privilegedGroupAdds.Count} audited local/domain group-add event(s) involve an account created in the same collection window. Verify the group, account, and approver."
            });
        }

        return alerts;
    }

    private static bool IsSuspiciousPowerShellMessage(string msg)
    {
        var lower = (msg ?? string.Empty).ToLowerInvariant();
        return lower.Contains("frombase64string") ||
               lower.Contains("downloadstring") ||
               lower.Contains("amsiinitfailed") ||
               lower.Contains("invoke-expression") ||
               lower.Contains("-encodedcommand") ||
               lower.Contains("vssadmin delete");
    }

    internal static string? ExtractTargetAccountName(SiemEventEntry entry)
    {
        var message = entry.Message ?? string.Empty;
        var sectionName = entry.EventId switch
        {
            4720 => "New Account:",
            4732 or 4728 or 4756 => "Member:",
            _ => string.Empty
        };
        var sectionStart = string.IsNullOrEmpty(sectionName)
            ? 0
            : message.IndexOf(sectionName, StringComparison.OrdinalIgnoreCase);
        if (sectionStart < 0)
            return null;

        var marker = message.IndexOf("Account Name:", sectionStart, StringComparison.OrdinalIgnoreCase);
        if (marker < 0)
            return null;

        var valueStart = marker + "Account Name:".Length;
        var lineEnd = message.IndexOfAny(new[] { '\r', '\n' }, valueStart);
        var accountName = (lineEnd < 0 ? message[valueStart..] : message[valueStart..lineEnd]).Trim();
        return string.IsNullOrWhiteSpace(accountName) || accountName == "-" ? null : accountName;
    }

    private static bool IsHiddenAccountName(string? accountName)
    {
        if (string.IsNullOrWhiteSpace(accountName))
            return false;

        return accountName.EndsWith('$') || accountName.Any(character =>
            character == '\u200B' || character == '\u200C' || character == '\u200D' ||
            character == '\u2060' || character == '\uFEFF' || char.IsControl(character));
    }

    private static bool IsSpecialAccountsUserListWrite(SiemEventEntry entry)
    {
        if (entry.EventId is not (4657 or 12 or 13 or 14))
            return false;

        return entry.Message.Contains("SpecialAccounts", StringComparison.OrdinalIgnoreCase) &&
               entry.Message.Contains("UserList", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsAdministratorGroupEvent(string message)
    {
        return message.Contains("S-1-5-32-544", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("Administrators", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("Domain Admins", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("Enterprise Admins", StringComparison.OrdinalIgnoreCase);
    }

    private static bool HasInjectionAccessRights(string message)
    {
        var marker = message.IndexOf("GrantedAccess", StringComparison.OrdinalIgnoreCase);
        if (marker < 0)
            return false;

        var hexStart = message.IndexOf("0x", marker, StringComparison.OrdinalIgnoreCase);
        if (hexStart < 0)
            return false;

        var digits = new string(message[(hexStart + 2)..].TakeWhile(Uri.IsHexDigit).ToArray());
        if (!uint.TryParse(digits, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var accessMask))
            return false;

        const uint CreateThread = 0x0002;
        const uint VmOperation = 0x0008;
        const uint VmWrite = 0x0020;
        return (accessMask & (CreateThread | VmOperation | VmWrite)) != 0;
    }

    private static string InferMitreForEvent(int eventId, string msg, string logName) => eventId switch
    {
        4625 => "T1110",
        7045 => "T1543.003",
        1102 or 104 => "T1070.001",
        1116 or 1117 => "T1204.002",
        4104 when IsSuspiciousPowerShellMessage(msg) => "T1059.001",
        4698 => "T1053.005",
        4720 => "T1136",
        4732 or 4728 or 4756 => "T1098",
        4657 => "T1112",
        12 or 13 or 14 when logName.Contains("Sysmon", StringComparison.OrdinalIgnoreCase) => "T1112",
        8 or 10 when logName.Contains("Sysmon", StringComparison.OrdinalIgnoreCase) => "T1055",
        _ => string.Empty
    };

    private static async Task<string> RunPowerShellAsync(string command, CancellationToken ct)
    {
        try
        {
            using var p = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{command.Replace("\"", "\\\"")}\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };
            p.Start();
            var outputTask = p.StandardOutput.ReadToEndAsync(ct);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(20));
            await p.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            return await outputTask.ConfigureAwait(false);
        }
        catch
        {
            return string.Empty;
        }
    }
}
