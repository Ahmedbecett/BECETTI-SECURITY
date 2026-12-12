using System.Diagnostics;
using System.Runtime.InteropServices;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

public sealed class FullscreenActivityChangedEventArgs(bool isActive, string? processName) : EventArgs
{
    public bool IsActive { get; } = isActive;
    public string? ProcessName { get; } = processName;
}

/// <summary>
/// Polls the real foreground window and monitor bounds. When enabled by the user,
/// a fullscreen foreground app activates quiet mode; no process is paused or changed.
/// </summary>
public interface IFullscreenActivityMonitorService : IDisposable
{
    bool IsFullscreenAppActive { get; }
    string? ActiveProcessName { get; }
    event EventHandler<FullscreenActivityChangedEventArgs>? ActivityChanged;
    void Start();
    void Stop();
}

public sealed class FullscreenActivityMonitorService : IFullscreenActivityMonitorService
{
    private static readonly HashSet<string> IgnoredProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer", "dwm", "shellexperiencehost", "startmenuexperiencehost", "searchhost", "lockapp"
    };

    private readonly object _sync = new();
    private readonly ISettingsService _settings;
    private CancellationTokenSource? _cts;
    private bool _isActive;
    private string? _activeProcessName;

    public FullscreenActivityMonitorService(ISettingsService settings) => _settings = settings;

    public bool IsFullscreenAppActive { get { lock (_sync) return _isActive; } }
    public string? ActiveProcessName { get { lock (_sync) return _activeProcessName; } }
    public event EventHandler<FullscreenActivityChangedEventArgs>? ActivityChanged;

    public void Start()
    {
        if (!OperatingSystem.IsWindows() || !_settings.Current.FullscreenQuietModeEnabled)
            return;

        lock (_sync)
        {
            if (_cts is { IsCancellationRequested: false })
                return;

            _cts?.Dispose();
            _cts = new CancellationTokenSource();
            var token = _cts.Token;
            _ = Task.Run(() => PollLoopAsync(token), token);
        }
    }

    public void Stop()
    {
        CancellationTokenSource? cts;
        lock (_sync)
        {
            cts = _cts;
            _cts = null;
        }

        try { cts?.Cancel(); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("FullscreenActivityMonitorService", ex); }
        cts?.Dispose();
        SetActivity(null);
    }

    private async Task PollLoopAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(2));
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var processName = _settings.Current.FullscreenQuietModeEnabled
                    ? TryGetFullscreenForegroundProcessName()
                    : null;
                SetActivity(processName);
                await timer.WaitForNextTickAsync(ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        catch
        {
            SetActivity(null);
        }
    }

    private void SetActivity(string? processName)
    {
        var active = !string.IsNullOrWhiteSpace(processName);
        EventHandler<FullscreenActivityChangedEventArgs>? handler = null;
        FullscreenActivityChangedEventArgs? args = null;
        lock (_sync)
        {
            if (_isActive == active && string.Equals(_activeProcessName, processName, StringComparison.OrdinalIgnoreCase))
                return;

            _isActive = active;
            _activeProcessName = active ? processName : null;
            handler = ActivityChanged;
            args = new FullscreenActivityChangedEventArgs(active, _activeProcessName);
        }

        try { handler?.Invoke(this, args); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("FullscreenActivityMonitorService", ex); }
    }

    internal static string? TryGetFullscreenForegroundProcessName()
    {
        if (!OperatingSystem.IsWindows())
            return null;

        try
        {
            var window = GetForegroundWindow();
            if (window == IntPtr.Zero || IsIconic(window) || !IsWindowVisible(window) || !GetWindowRect(window, out var bounds))
                return null;

            var monitor = MonitorFromWindow(window, MonitorDefaultToNearest);
            if (monitor == IntPtr.Zero)
                return null;

            var monitorInfo = new MonitorInfo { Size = Marshal.SizeOf<MonitorInfo>() };
            if (!GetMonitorInfo(monitor, ref monitorInfo) || !CoversMonitor(bounds, monitorInfo.Monitor))
                return null;

            _ = GetWindowThreadProcessId(window, out var processId);
            if (processId == 0 || processId == (uint)Environment.ProcessId)
                return null;

            using var process = Process.GetProcessById((int)processId);
            var name = process.ProcessName;
            return IgnoredProcessNames.Contains(name) ? null : name;
        }
        catch
        {
            // Protected/system windows and transient process exits are not actionable.
            return null;
        }
    }

    internal static bool CoversMonitor(ScreenRect window, ScreenRect monitor, int tolerancePixels = 2) =>
        Math.Abs(window.Left - monitor.Left) <= tolerancePixels &&
        Math.Abs(window.Top - monitor.Top) <= tolerancePixels &&
        Math.Abs(window.Right - monitor.Right) <= tolerancePixels &&
        Math.Abs(window.Bottom - monitor.Bottom) <= tolerancePixels;

    public void Dispose() => Stop();

    private const uint MonitorDefaultToNearest = 2;

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetWindowRect(IntPtr hWnd, out ScreenRect lpRect);

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint dwFlags);

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetMonitorInfo(IntPtr hMonitor, ref MonitorInfo lpmi);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [StructLayout(LayoutKind.Sequential)]
    internal struct ScreenRect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    private struct MonitorInfo
    {
        public int Size;
        public ScreenRect Monitor;
        public ScreenRect Work;
        public uint Flags;
    }
}
