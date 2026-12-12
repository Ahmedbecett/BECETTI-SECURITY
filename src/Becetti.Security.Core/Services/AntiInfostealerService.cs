using System.Diagnostics;
using System.Runtime.InteropServices;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

public interface IAntiInfostealerService
{
    AntiInfostealerSnapshot GetSnapshot();
    Task<OperationResult<AntiInfostealerSnapshot>> ScanNowAsync(CancellationToken ct = default);
    Task<OperationResult> StartGuardAsync(CancellationToken ct = default);
    Task<OperationResult> StopGuardAsync(CancellationToken ct = default);
    Task<OperationResult> AddWhitelistEntryAsync(string processName, CancellationToken ct = default);
    Task<OperationResult> RemoveWhitelistEntryAsync(string processName, CancellationToken ct = default);
    IReadOnlyList<SensitiveDataTarget> DiscoverTargets();
}

public sealed class AntiInfostealerService : IAntiInfostealerService, IDisposable
{
    private readonly ISettingsService _settings;
    private readonly IEventLogService _events;
    private readonly object _lock = new();
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly List<InfostealerAlert> _alerts = new();
    private DateTimeOffset _lastScanAt = DateTimeOffset.MinValue;

    private static readonly string[] DefaultWhitelistedProcessNames =
    [
        "chrome", "msedge", "firefox", "brave", "opera", "opera_gx", "vivaldi", "chromium",
        "iexplore", "msedgewebview2", "browser", "zen", "arc", "waterfox", "librewolf",
        "becetti.security.app", "becetti.security"
    ];

    public AntiInfostealerService(ISettingsService settings, IEventLogService events)
    {
        _settings = settings;
        _events = events;
    }

    public IReadOnlyList<SensitiveDataTarget> DiscoverTargets()
    {
        var targets = new List<SensitiveDataTarget>();
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        void Add(string category, string app, string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            targets.Add(new SensitiveDataTarget { Category = category, AppName = app, Path = path, Exists = File.Exists(path) || Directory.Exists(path) });
        }

        // Chromium browsers
        AddBrowserTargets(targets, local, "Google Chrome", Path.Combine(local, "Google", "Chrome", "User Data"));
        AddBrowserTargets(targets, local, "Microsoft Edge", Path.Combine(local, "Microsoft", "Edge", "User Data"));
        AddBrowserTargets(targets, local, "Brave", Path.Combine(local, "BraveSoftware", "Brave-Browser", "User Data"));
        AddBrowserTargets(targets, local, "Vivaldi", Path.Combine(local, "Vivaldi", "User Data"));
        AddBrowserTargets(targets, roaming, "Opera", Path.Combine(roaming, "Opera Software", "Opera Stable"));
        AddBrowserTargets(targets, roaming, "Opera GX", Path.Combine(roaming, "Opera Software", "Opera GX Stable"));

        // Firefox
        var firefoxProfiles = Path.Combine(roaming, "Mozilla", "Firefox", "Profiles");
        if (Directory.Exists(firefoxProfiles))
        {
            try
            {
                foreach (var profile in Directory.GetDirectories(firefoxProfiles))
                {
                    Add("Browser", "Firefox", Path.Combine(profile, "logins.json"));
                    Add("Browser", "Firefox", Path.Combine(profile, "key4.db"));
                    Add("Browser", "Firefox", Path.Combine(profile, "cookies.sqlite"));
                }
            }
            catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AntiInfostealerService", ex); }
        }

        // Crypto wallets
        Add("Wallet", "Exodus", Path.Combine(roaming, "Exodus", "exodus.wallet"));
        Add("Wallet", "Electrum", Path.Combine(roaming, "Electrum", "wallets"));
        Add("Wallet", "Bitcoin Core", Path.Combine(roaming, "Bitcoin", "wallets"));
        Add("Wallet", "Ethereum Keystore", Path.Combine(roaming, "Ethereum", "keystore"));
        Add("Wallet", "Atomic Wallet", Path.Combine(roaming, "atomic", "Local Storage", "leveldb"));
        Add("Wallet", "Ledger Live", Path.Combine(roaming, "Ledger Live"));

        // Sensitive auth files
        Add("Other", "Windows Credential-related DPAPI path", Path.Combine(local, "Microsoft", "Credentials"));

        return targets
            .GroupBy(t => t.Path, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();
    }

    private static void AddBrowserTargets(List<SensitiveDataTarget> targets, string local, string appName, string userDataRoot)
    {
        if (string.IsNullOrWhiteSpace(userDataRoot)) return;
        // common profile dirs
        var profiles = new List<string> { Path.Combine(userDataRoot, "Default") };
        try
        {
            if (Directory.Exists(userDataRoot))
            {
                foreach (var dir in Directory.GetDirectories(userDataRoot, "Profile *"))
                    profiles.Add(dir);
            }
        }
        catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AntiInfostealerService", ex); }

        foreach (var profile in profiles.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            targets.Add(new SensitiveDataTarget { Category = "Browser", AppName = appName, Path = Path.Combine(profile, "Login Data"), Exists = File.Exists(Path.Combine(profile, "Login Data")) });
            targets.Add(new SensitiveDataTarget { Category = "Browser", AppName = appName, Path = Path.Combine(profile, "Cookies"), Exists = File.Exists(Path.Combine(profile, "Cookies")) });
            targets.Add(new SensitiveDataTarget { Category = "Browser", AppName = appName, Path = Path.Combine(profile, "Web Data"), Exists = File.Exists(Path.Combine(profile, "Web Data")) });
            targets.Add(new SensitiveDataTarget { Category = "Browser", AppName = appName, Path = Path.Combine(profile, "Local Extension Settings"), Exists = Directory.Exists(Path.Combine(profile, "Local Extension Settings")) });
        }
    }

    public AntiInfostealerSnapshot GetSnapshot()
    {
        var targets = DiscoverTargets();
        lock (_lock)
        {
            var wl = GetEffectiveWhitelist();
            return new AntiInfostealerSnapshot
            {
                GuardEnabled = _watchers.Count > 0,
                AutoBlockEnabled = _settings.Current.AntiInfostealerAutoBlockEnabled,
                WatchedTargetCount = targets.Count,
                ExistingTargetCount = targets.Count(t => t.Exists),
                BlockedOrAlertedCount = _alerts.Count,
                WhitelistCount = wl.Count,
                Targets = targets,
                Whitelist = wl.Select(x => new InfostealerWhitelistEntry { Name = x, Note = DefaultWhitelistedProcessNames.Contains(x, StringComparer.OrdinalIgnoreCase) ? "Default trusted" : "User whitelist" }).ToList(),
                RecentAlerts = _alerts.OrderByDescending(a => a.DetectedAt).Take(100).ToList(),
                Status = _watchers.Count > 0 ? $"Guard active. Monitoring {targets.Count(t => t.Exists)} existing sensitive targets." : "Guard is not active. Click Start Guard to monitor sensitive browser/wallet paths."
            };
        }
    }

    public async Task<OperationResult<AntiInfostealerSnapshot>> ScanNowAsync(CancellationToken ct = default)
    {
        try
        {
            var targets = DiscoverTargets();
            var existing = targets.Where(t => t.Exists).ToList();
            var whitelist = GetEffectiveWhitelist();
            var newAlerts = new List<InfostealerAlert>();

            // 1) Restart Manager: who locks sensitive files
            foreach (var target in existing.Where(t => File.Exists(t.Path)))
            {
                ct.ThrowIfCancellationRequested();
                foreach (var proc in GetLockingProcesses(target.Path))
                {
                    try { TryHandleSuspiciousProcess(proc, target.Path, "Process holds an open handle to a sensitive browser/wallet data file.", whitelist, newAlerts); }
                    finally { try { proc.Dispose(); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AntiInfostealerService", ex); } }
                }
            }

            // 2) Heuristic: suspicious running processes from risky locations (not whitelisted)
            foreach (var proc in Process.GetProcesses())
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    if (proc.HasExited) continue;
                    var name = proc.ProcessName;
                    if (IsWhitelisted(name, whitelist, proc)) continue;
                    var exe = SafeGetProcessPath(proc);
                    if (string.IsNullOrWhiteSpace(exe)) continue;
                    if (IsRiskyLocation(exe) && existing.Count > 0)
                    {
                        // suspicious process running from risky location while sensitive targets exist
                        TryHandleSuspiciousProcess(proc, existing.First().Path, $"Non-whitelisted process running from risky location: {exe}", whitelist, newAlerts);
                    }
                }
                catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AntiInfostealerService", ex); }
                finally { try { proc.Dispose(); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AntiInfostealerService", ex); } }
            }

            lock (_lock)
            {
                _alerts.AddRange(newAlerts);
                if (_alerts.Count > 500) _alerts.RemoveRange(0, _alerts.Count - 500);
                _lastScanAt = DateTimeOffset.UtcNow;
            }

            foreach (var alert in newAlerts)
            {
                await _events.RecordAsync("infostealer.alert", $"{alert.ActionTaken}: {alert.ProcessName} (PID {alert.ProcessId}) - {alert.Reason}", false, alert.TargetPath, ct).ConfigureAwait(false);
            }

            var snap = GetSnapshot();
            var msg = newAlerts.Count == 0
                ? $"Scan complete. No suspicious non-whitelisted access detected. {snap.ExistingTargetCount} sensitive targets present."
                : $"Scan complete. {newAlerts.Count} suspicious access alert(s) recorded.";
            return OperationResult<AntiInfostealerSnapshot>.Ok(snap, msg);
        }
        catch (Exception ex)
        {
            return OperationResult<AntiInfostealerSnapshot>.Fail($"Anti-infostealer scan failed: {ex.Message}");
        }
    }

    private void TryHandleSuspiciousProcess(Process proc, string targetPath, string reason, HashSet<string> whitelist, List<InfostealerAlert> newAlerts)
    {
        try
        {
            if (proc.HasExited) return;
            var name = proc.ProcessName;
            if (IsWhitelisted(name, whitelist, proc)) return;
            var exe = SafeGetProcessPath(proc);

            // Avoid duplicate alert for same process+target in one scan
            lock (_lock)
            {
                if (newAlerts.Any(a => a.ProcessId == proc.Id && string.Equals(a.TargetPath, targetPath, StringComparison.OrdinalIgnoreCase)))
                    return;
                if (_alerts.Any(a => a.ProcessId == proc.Id && string.Equals(a.TargetPath, targetPath, StringComparison.OrdinalIgnoreCase) && (DateTimeOffset.UtcNow - a.DetectedAt).TotalMinutes < 5))
                    return;
            }

            string action = "Alert only";
            bool autoBlock = _settings.Current.AntiInfostealerAutoBlockEnabled;
            if (autoBlock && IsRiskyLocation(exe))
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                    action = "Terminated (auto-block)";
                }
                catch (Exception ex)
                {
                    action = $"Alert only (terminate failed: {ex.Message})";
                }
            }

            newAlerts.Add(new InfostealerAlert
            {
                Severity = "Critical",
                ProcessName = name,
                ProcessId = proc.Id,
                ExecutablePath = exe,
                TargetPath = targetPath,
                Reason = reason,
                ActionTaken = action
            });
        }
        catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AntiInfostealerService", ex); }
    }

    public async Task<OperationResult> StartGuardAsync(CancellationToken ct = default)
    {
        try
        {
            StopWatchers();
            var targets = DiscoverTargets().Where(t => t.Exists).ToList();
            var dirs = targets
                .Select(t => File.Exists(t.Path) ? Path.GetDirectoryName(t.Path) : t.Path)
                .Where(p => !string.IsNullOrWhiteSpace(p) && Directory.Exists(p))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            int started = 0;
            foreach (var dir in dirs)
            {
                try
                {
                    var watcher = new FileSystemWatcher(dir!)
                    {
                        IncludeSubdirectories = false,
                        NotifyFilter = NotifyFilters.LastAccess | NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.Size,
                        EnableRaisingEvents = true
                    };
                    watcher.Changed += OnSensitiveFileActivity;
                    watcher.Created += OnSensitiveFileActivity;
                    watcher.Renamed += (s, e) => OnSensitiveFileActivity(s, e);
                    lock (_lock) _watchers.Add(watcher);
                    started++;
                }
                catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AntiInfostealerService", ex); }
            }

            _settings.Current.AntiInfostealerGuardEnabled = true;
            await _settings.SaveAsync(ct).ConfigureAwait(false);
            await _events.RecordAsync("infostealer.guard", $"Anti-Infostealer Guard started. Watching {started} sensitive directories.", true, null, ct).ConfigureAwait(false);
            return OperationResult.Ok($"Guard started. Watching {started} sensitive directories.");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail($"Could not start guard: {ex.Message}");
        }
    }

    public async Task<OperationResult> StopGuardAsync(CancellationToken ct = default)
    {
        StopWatchers();
        _settings.Current.AntiInfostealerGuardEnabled = false;
        await _settings.SaveAsync(ct).ConfigureAwait(false);
        await _events.RecordAsync("infostealer.guard", "Anti-Infostealer Guard stopped.", true, null, ct).ConfigureAwait(false);
        return OperationResult.Ok("Guard stopped.");
    }

    public async Task<OperationResult> AddWhitelistEntryAsync(string processName, CancellationToken ct = default)
    {
        processName = (processName ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(processName)) return OperationResult.Fail("Enter a process name (e.g. chrome.exe).");
        processName = Path.GetFileNameWithoutExtension(processName);
        var list = _settings.Current.AntiInfostealerWhitelist ?? new List<string>();
        if (!list.Contains(processName, StringComparer.OrdinalIgnoreCase))
        {
            list.Add(processName);
            _settings.Current.AntiInfostealerWhitelist = list;
            await _settings.SaveAsync(ct).ConfigureAwait(false);
        }
        return OperationResult.Ok($"Whitelisted: {processName}");
    }

    public async Task<OperationResult> RemoveWhitelistEntryAsync(string processName, CancellationToken ct = default)
    {
        processName = Path.GetFileNameWithoutExtension((processName ?? string.Empty).Trim());
        var list = _settings.Current.AntiInfostealerWhitelist ?? new List<string>();
        var removed = list.RemoveAll(x => string.Equals(x, processName, StringComparison.OrdinalIgnoreCase));
        _settings.Current.AntiInfostealerWhitelist = list;
        await _settings.SaveAsync(ct).ConfigureAwait(false);
        return removed > 0 ? OperationResult.Ok($"Removed: {processName}") : OperationResult.Fail("Entry not found.");
    }

    private void OnSensitiveFileActivity(object sender, FileSystemEventArgs e)
    {
        // Debounce: avoid storms
        var now = DateTimeOffset.UtcNow;
        lock (_lock)
        {
            if ((now - _lastScanAt).TotalSeconds < 10) return;
            _lastScanAt = now;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                var targets = DiscoverTargets();
                var whitelist = GetEffectiveWhitelist();
                var newAlerts = new List<InfostealerAlert>();

                // On file activity, check locking processes for the specific file if possible
                if (File.Exists(e.FullPath))
                {
                    foreach (var proc in GetLockingProcesses(e.FullPath))
                    {
                        try { TryHandleSuspiciousProcess(proc, e.FullPath, "Process accessed a sensitive browser/wallet data file during guard monitoring.", whitelist, newAlerts); }
                        finally { try { proc.Dispose(); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AntiInfostealerService", ex); } }
                    }
                }

                // Also do a light suspicious-process scan
                foreach (var proc in Process.GetProcesses())
                {
                    try
                    {
                        if (proc.HasExited) continue;
                        if (IsWhitelisted(proc.ProcessName, whitelist, proc)) continue;
                        var exe = SafeGetProcessPath(proc);
                        if (string.IsNullOrWhiteSpace(exe)) continue;
                        if (IsRiskyLocation(exe))
                            TryHandleSuspiciousProcess(proc, e.FullPath, $"Suspicious non-whitelisted process running from risky location while sensitive data was accessed: {exe}", whitelist, newAlerts);
                    }
                    catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AntiInfostealerService", ex); }
                    finally { try { proc.Dispose(); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AntiInfostealerService", ex); } }
                }

                if (newAlerts.Count > 0)
                {
                    lock (_lock)
                    {
                        _alerts.AddRange(newAlerts);
                        if (_alerts.Count > 500) _alerts.RemoveRange(0, _alerts.Count - 500);
                    }
                    foreach (var alert in newAlerts)
                        await _events.RecordAsync("infostealer.alert", $"{alert.ActionTaken}: {alert.ProcessName} (PID {alert.ProcessId}) - {alert.Reason}", false, alert.TargetPath).ConfigureAwait(false);
                }
            }
            catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AntiInfostealerService", ex); }
        });
    }

    private HashSet<string> GetEffectiveWhitelist()
    {
        var set = new HashSet<string>(DefaultWhitelistedProcessNames, StringComparer.OrdinalIgnoreCase);
        var custom = _settings.Current.AntiInfostealerWhitelist;
        if (custom is not null)
        {
            foreach (var name in custom)
            {
                var n = Path.GetFileNameWithoutExtension((name ?? string.Empty).Trim());
                if (!string.IsNullOrWhiteSpace(n)) set.Add(n);
            }
        }
        return set;
    }

    private static bool IsWhitelisted(string processName, HashSet<string> whitelist, Process proc)
    {
        if (whitelist.Contains(processName, StringComparer.OrdinalIgnoreCase)) return true;
        var exe = SafeGetProcessPath(proc);
        if (!string.IsNullOrWhiteSpace(exe))
        {
            var fileName = Path.GetFileNameWithoutExtension(exe);
            if (whitelist.Contains(fileName, StringComparer.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    private static string? SafeGetProcessPath(Process proc)
    {
        try { return proc.MainModule?.FileName; } catch { return null; }
    }

    private static bool IsRiskyLocation(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath)) return false;
        var p = exePath.ToLowerInvariant();
        var temp = Path.GetTempPath().ToLowerInvariant();
        var downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads").ToLowerInvariant();
        var appDataLocalTemp = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp").ToLowerInvariant();
        return p.StartsWith(temp, StringComparison.OrdinalIgnoreCase)
            || p.StartsWith(downloads, StringComparison.OrdinalIgnoreCase)
            || p.StartsWith(appDataLocalTemp, StringComparison.OrdinalIgnoreCase)
            || p.Contains("\\appdata\\local\\temp\\")
            || p.Contains("\\downloads\\");
    }

    private static List<Process> GetLockingProcesses(string path)
    {
        var result = new List<Process>();
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return result;
        try
        {
            int res = RmStartSession(out uint sessionHandle, 0, Guid.NewGuid().ToString("N"));
            if (res != 0) return result;
            try
            {
                string[] resources = [path];
                res = RmRegisterResources(sessionHandle, (uint)resources.Length, resources, 0, null, 0, null);
                if (res != 0) return result;

                uint pnProcInfoNeeded = 0, pnProcInfo = 0, lpdwRebootReasons = 0;
                res = RmGetList(sessionHandle, out pnProcInfoNeeded, ref pnProcInfo, null, ref lpdwRebootReasons);
                if (res == 234 /* ERROR_MORE_DATA */ && pnProcInfoNeeded > 0)
                {
                    var processInfo = new RM_PROCESS_INFO[pnProcInfoNeeded];
                    pnProcInfo = pnProcInfoNeeded;
                    res = RmGetList(sessionHandle, out pnProcInfoNeeded, ref pnProcInfo, processInfo, ref lpdwRebootReasons);
                    if (res == 0)
                    {
                        for (int i = 0; i < pnProcInfo; i++)
                        {
                            try { result.Add(Process.GetProcessById(processInfo[i].Process.dwProcessId)); }
                            catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AntiInfostealerService", ex); }
                        }
                    }
                }
            }
            finally
            {
                RmEndSession(sessionHandle);
            }
        }
        catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AntiInfostealerService", ex); }
        return result;
    }

    private void StopWatchers()
    {
        lock (_lock)
        {
            foreach (var w in _watchers)
            {
                try { w.EnableRaisingEvents = false; w.Dispose(); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AntiInfostealerService", ex); }
            }
            _watchers.Clear();
        }
    }

    public void Dispose()
    {
        StopWatchers();
    }

    // Restart Manager P/Invoke
    [StructLayout(LayoutKind.Sequential)]
    private struct RM_UNIQUE_PROCESS
    {
        public int dwProcessId;
        public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string strAppName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string strServiceShortName;
        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;
        [MarshalAs(UnmanagedType.Bool)] public bool bRestartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, string strSessionKey);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmRegisterResources(uint pSessionHandle, uint nFiles, string[]? rgsFilenames, uint nApplications, RM_UNIQUE_PROCESS[]? rgApplications, uint nServices, string[]? rgsServiceNames);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmGetList(uint dwSessionHandle, out uint pnProcInfoNeeded, ref uint pnProcInfo, [In, Out] RM_PROCESS_INFO[]? rgAffectedApps, ref uint lpdwRebootReasons);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmEndSession(uint pSessionHandle);
}
