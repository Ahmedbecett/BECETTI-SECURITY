using System.Runtime.InteropServices;

namespace Becetti.Security.App.Services;

/// <summary>
/// Lightweight background mouse probe for behavioural biometrics: samples the
/// cursor position on a dispatcher timer and reports movement speed (px/s) to
/// the Core scoring service. No global hooks — just GetCursorPos, so it can
/// never destabilise other applications.
/// </summary>
public sealed class BehavioralMouseProbe : IDisposable
{
    [DllImport("user32.dll")]
    private static extern bool GetCursorPos(out POINT lpPoint);

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT
    {
        public int X;
        public int Y;
    }

    private readonly Microsoft.UI.Dispatching.DispatcherQueue _dispatcherQueue;
    private readonly Action<double> _onSpeed;
    private Microsoft.UI.Dispatching.DispatcherQueueTimer? _timer;
    private POINT _last;
    private long _lastTimestamp;
    private bool _hasLast;

    public BehavioralMouseProbe(Microsoft.UI.Dispatching.DispatcherQueue dispatcherQueue, Action<double> onSpeed)
    {
        _dispatcherQueue = dispatcherQueue;
        _onSpeed = onSpeed;
    }

    public void Start()
    {
        if (_timer is not null)
            return;

        _timer = _dispatcherQueue.CreateTimer();
        _timer.Interval = TimeSpan.FromMilliseconds(400);
        _timer.Tick += OnTick;
        _timer.Start();
    }

    public void Stop()
    {
        if (_timer is null)
            return;
        _timer.Stop();
        _timer.Tick -= OnTick;
        _timer = null;
        _hasLast = false;
    }

    private void OnTick(object? sender, object e)
    {
        try
        {
            if (!GetCursorPos(out var point))
                return;

            var now = Environment.TickCount64;
            if (_hasLast)
            {
                var dtMs = now - _lastTimestamp;
                if (dtMs > 0)
                {
                    var dx = point.X - _last.X;
                    var dy = point.Y - _last.Y;
                    var distance = Math.Sqrt(dx * dx + dy * dy);
                    if (distance > 0)
                        _onSpeed(distance * 1000.0 / dtMs);
                }
            }

            _last = point;
            _lastTimestamp = now;
            _hasLast = true;
        }
        catch
        {
            // Probe must never take the UI down.
        }
    }

    public void Dispose() => Stop();
}
