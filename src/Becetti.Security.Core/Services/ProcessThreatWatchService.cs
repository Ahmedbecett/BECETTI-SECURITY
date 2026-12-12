using System.Diagnostics;
using System.Management;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

public interface IProcessThreatWatchService
{
    bool IsWatching { get; }
    int AlertsCount { get; }
    IReadOnlyList<ProcessThreatAlert> GetRecentAlerts(int max = 100);
    Task<OperationResult<ProcessThreatWatchStatus>> StartAsync(CancellationToken ct = default);
    OperationResult<ProcessThreatWatchStatus> Stop();
    event EventHandler<ProcessThreatAlert>? AlertRaised;
}

/// <summary>
/// Live process creation watcher using WMI (Win32_ProcessStartTrace).
/// Detects suspicious process/command-line patterns in real time (LOLBins, credential dumping,
/// encoded PowerShell, Office->shell chains, injection tooling, etc.).
/// </summary>
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public sealed class ProcessThreatWatchService : IProcessThreatWatchService, IDisposable
{
    private readonly object _lock = new();
    private ManagementEventWatcher? _watcher;
    private readonly List<ProcessThreatAlert> _alerts = new();
    private DateTimeOffset? _startedAt;

    public bool IsWatching { get { lock (_lock) return _watcher is not null; } }
    public int AlertsCount { get { lock (_lock) return _alerts.Count; } }

    public event EventHandler<ProcessThreatAlert>? AlertRaised;

    public IReadOnlyList<ProcessThreatAlert> GetRecentAlerts(int max = 100)
    {
        lock (_lock)
        {
            return _alerts.OrderByDescending(a => a.DetectedAt).Take(Math.Clamp(max, 1, 500)).ToList();
        }
    }

    public Task<OperationResult<ProcessThreatWatchStatus>> StartAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return Task.FromResult(OperationResult<ProcessThreatWatchStatus>.Fail("Process threat watch requires Windows.", "UNSUPPORTED_OS"));

        return Task.Run(() =>
        {
            lock (_lock)
            {
                if (_watcher is not null)
                    return OperationResult<ProcessThreatWatchStatus>.Ok(Status("Already watching."), "Already watching.");

                try
                {
                    var query = new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace");
                    var watcher = new ManagementEventWatcher(new ManagementScope(@"\\.\root\CIMV2"), query);
                    watcher.EventArrived += OnProcessStarted;
                    watcher.Start();
                    _watcher = watcher;
                    _startedAt = DateTimeOffset.UtcNow;
                    return OperationResult<ProcessThreatWatchStatus>.Ok(Status("Live process threat watcher started."), "Live process threat watcher started.");
                }
                catch (ManagementException ex)
                {
                    return OperationResult<ProcessThreatWatchStatus>.Fail($"Could not start process watcher (WMI): {ex.Message}. Try running as Administrator.", "WMI_START_FAILED");
                }
                catch (Exception ex)
                {
                    return OperationResult<ProcessThreatWatchStatus>.Fail($"Could not start process watcher: {ex.Message}", "WATCH_START_FAILED");
                }
            }
        }, ct);
    }

    public OperationResult<ProcessThreatWatchStatus> Stop()
    {
        lock (_lock)
        {
            if (_watcher is null)
                return OperationResult<ProcessThreatWatchStatus>.Ok(Status("Watcher is not running."), "Watcher is not running.");

            try
            {
                _watcher.EventArrived -= OnProcessStarted;
                _watcher.Stop();
                _watcher.Dispose();
            }
            catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("ProcessThreatWatchService", ex); }
            finally
            {
                _watcher = null;
            }

            return OperationResult<ProcessThreatWatchStatus>.Ok(Status("Live process threat watcher stopped."), "Stopped.");
        }
    }

    private void OnProcessStarted(object sender, EventArrivedEventArgs e)
    {
        try
        {
            var processName = e.NewEvent.Properties["ProcessName"]?.Value?.ToString() ?? string.Empty;
            var pid = ConvertToUInt(e.NewEvent.Properties["ProcessID"]?.Value);
            var parentPid = ConvertToUInt(e.NewEvent.Properties["ParentProcessID"]?.Value);
            var sessionId = e.NewEvent.Properties["SessionID"]?.Value?.ToString() ?? string.Empty;

            // Win32_ProcessStartTrace doesn't include command line; enrich from Win32_Process.
            var commandLine = TryGetCommandLine(pid);
            var parentName = TryGetProcessName(parentPid);

            var alert = Evaluate(processName, pid, parentPid, parentName, commandLine);
            if (alert is null)
                return;

            lock (_lock)
            {
                _alerts.Add(alert);
                if (_alerts.Count > 500)
                    _alerts.RemoveRange(0, _alerts.Count - 500);
            }

            AlertRaised?.Invoke(this, alert);
        }
        catch
        {
            // Never throw from WMI event callback.
        }
        finally
        {
            try { e.NewEvent.Dispose(); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("ProcessThreatWatchService", ex); }
        }
    }

    private static ProcessThreatAlert? Evaluate(string processName, uint pid, uint parentPid, string? parentName, string commandLine)
    {
        var name = (processName ?? string.Empty).Trim();
        var lowerName = name.ToLowerInvariant();
        var cmd = commandLine ?? string.Empty;
        var lowerCmd = cmd.ToLowerInvariant();
        var lowerParent = (parentName ?? string.Empty).ToLowerInvariant();

        // Office spawning script/shell
        bool officeParent = lowerParent is "winword.exe" or "excel.exe" or "powerpnt.exe" or "outlook.exe" or "msaccess.exe" or "eqnedt32.exe";
        bool shellChild = lowerName is "powershell.exe" or "pwsh.exe" or "cmd.exe" or "wscript.exe" or "cscript.exe" or "mshta.exe" or "rundll32.exe" or "regsvr32.exe" or "msbuild.exe";
        if (officeParent && shellChild)
        {
            return MakeAlert(pid, parentPid, name, cmd, parentName, "High", "T1204/T1059",
                "Office application spawned a shell/script engine (common macro/dropper behavior).");
        }

        // Encoded PowerShell
        if ((lowerName is "powershell.exe" or "pwsh.exe") && (lowerCmd.Contains("-enc") || lowerCmd.Contains("encodedcommand") || lowerCmd.Contains("frombase64string")))
        {
            return MakeAlert(pid, parentPid, name, cmd, parentName, "High", "T1059.001",
                "PowerShell launched with encoded/obfuscated command.");
        }

        // PowerShell download cradle
        if ((lowerName is "powershell.exe" or "pwsh.exe") && (lowerCmd.Contains("downloadstring") || lowerCmd.Contains("downloadfile") || lowerCmd.Contains("invoke-webrequest") || lowerCmd.Contains("iwr ") || lowerCmd.Contains("curl ")))
        {
            return MakeAlert(pid, parentPid, name, cmd, parentName, "High", "T1105",
                "PowerShell launched with download/fetch pattern.");
        }

        // AMSI/Defender tampering
        if ((lowerName is "powershell.exe" or "pwsh.exe") && (lowerCmd.Contains("amsiutils") || lowerCmd.Contains("set-mppreference") || lowerCmd.Contains("add-mppreference")))
        {
            return MakeAlert(pid, parentPid, name, cmd, parentName, "Critical", "T1562.001",
                "PowerShell command indicates AMSI/Defender tampering attempt.");
        }

        // Credential dumping tools / patterns
        if (lowerCmd.Contains("sekurlsa") || lowerCmd.Contains("mimikatz") || lowerCmd.Contains("procdump") && lowerCmd.Contains("lsass"))
        {
            return MakeAlert(pid, parentPid, name, cmd, parentName, "Critical", "T1003.001",
                "Command line indicates credential dumping / LSASS access pattern.");
        }

        // LSASS access via comsvcs.dll (rundll32 MiniDump)
        if (lowerName == "rundll32.exe" && lowerCmd.Contains("comsvcs") && lowerCmd.Contains("minidump"))
        {
            return MakeAlert(pid, parentPid, name, cmd, parentName, "Critical", "T1003.001",
                "rundll32 comsvcs MiniDump pattern detected (possible LSASS dump).");
        }

        // Suspicious LOLBins with network/script indicators
        if (lowerName is "mshta.exe" or "regsvr32.exe" or "certutil.exe" or "bitsadmin.exe")
        {
            if (lowerCmd.Contains("http") || lowerCmd.Contains("script:") || lowerCmd.Contains("-decode") || lowerCmd.Contains("/urlcache") || lowerCmd.Contains("-urlcache"))
            {
                return MakeAlert(pid, parentPid, name, cmd, parentName, "High", "T1218",
                    $"LOLBin {name} launched with suspicious network/script arguments.");
            }
        }

        // Schtasks creation
        if (lowerName == "schtasks.exe" && lowerCmd.Contains("/create"))
        {
            return MakeAlert(pid, parentPid, name, cmd, parentName, "Medium", "T1053.005",
                "Scheduled task creation detected.");
        }

        // reg.exe persistence / policy tamper
        if (lowerName == "reg.exe" && (lowerCmd.Contains("\\run") || lowerCmd.Contains("policies\\microsoft\\windows defender") || lowerCmd.Contains("disableantispyware")))
        {
            return MakeAlert(pid, parentPid, name, cmd, parentName, "High", "T1112",
                "Registry modification targeting persistence/Defender policy.");
        }

        // whoami / recon from suspicious parent
        if (lowerName is "whoami.exe" or "nltest.exe" or "net.exe" or "net1.exe" or "systeminfo.exe")
        {
            if (officeParent || lowerParent is "wscript.exe" or "cscript.exe" or "mshta.exe" or "powershell.exe" or "pwsh.exe")
            {
                return MakeAlert(pid, parentPid, name, cmd, parentName, "Medium", "T1033/T1082",
                    "Reconnaissance command launched by a suspicious parent process.");
            }
        }

        return null;
    }

    private static ProcessThreatAlert MakeAlert(uint pid, uint parentPid, string name, string cmd, string? parent, string severity, string technique, string reason)
    {
        return new ProcessThreatAlert
        {
            DetectedAt = DateTimeOffset.UtcNow,
            ProcessId = pid,
            ParentProcessId = parentPid,
            ProcessName = name,
            CommandLine = cmd,
            ParentName = parent ?? string.Empty,
            Severity = severity,
            Technique = technique,
            Reason = reason
        };
    }

    private static uint ConvertToUInt(object? value)
    {
        try { return value is null ? 0 : Convert.ToUInt32(value); } catch { return 0; }
    }

    private static string TryGetCommandLine(uint pid)
    {
        if (pid == 0) return string.Empty;
        try
        {
            using var searcher = new ManagementObjectSearcher($"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {pid}");
            foreach (ManagementObject obj in searcher.Get())
            {
                using (obj)
                {
                    return obj["CommandLine"]?.ToString() ?? string.Empty;
                }
            }
        }
        catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("ProcessThreatWatchService", ex); }
        return string.Empty;
    }

    private static string TryGetProcessName(uint pid)
    {
        if (pid == 0) return string.Empty;
        try
        {
            using var p = Process.GetProcessById((int)pid);
            return p.ProcessName + ".exe";
        }
        catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("ProcessThreatWatchService", ex); }
        return string.Empty;
    }

    private ProcessThreatWatchStatus Status(string message)
    {
        return new ProcessThreatWatchStatus
        {
            IsWatching = _watcher is not null,
            StartedAt = _startedAt,
            AlertsCount = _alerts.Count,
            Message = message
        };
    }

    public void Dispose()
    {
        try { Stop(); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("ProcessThreatWatchService", ex); }
    }
}
