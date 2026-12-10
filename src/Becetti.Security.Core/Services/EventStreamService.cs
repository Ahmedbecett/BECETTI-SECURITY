using System.Collections.Concurrent;
using System.Diagnostics.Eventing.Reader;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>
/// A window of real Windows events, delivered as they are written rather than
/// on the next poll.
/// </summary>
public sealed class LiveEventBatch
{
    public DateTimeOffset StartedAt { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset EmittedAt { get; init; } = DateTimeOffset.UtcNow;
    public IReadOnlyList<SiemEventEntry> Events { get; init; } = Array.Empty<SiemEventEntry>();

    /// <summary>
    /// True when the backlog overflowed and events were dropped. A consumer
    /// must surface this: an attacker who can flood the log to hide an event
    /// should not also be able to hide the fact that the log was flooded.
    /// </summary>
    public bool DroppedEvents { get; init; }
    public int DroppedCount { get; init; }

    public bool IsEmpty => Events.Count == 0 && !DroppedEvents;
}

public interface IEventStreamService
{
    /// <summary>
    /// Begin watching the configured channels. Safe to call twice — the second
    /// call is a no-op — and safe to call on a host where some channels do not
    /// exist, which is treated as "that channel has no events here" rather than
    /// as a failure of the whole stream.
    /// </summary>
    OperationResult<bool> Start();

    /// <summary>Stop watching and release the OS handles.</summary>
    void Stop();

    bool IsRunning { get; }

    /// <summary>
    /// Drain everything received since the last call. Never blocks for longer
    /// than the batch window, so a caller can run it on a short timer.
    /// </summary>
    LiveEventBatch Drain();

    /// <summary>Channels that are being watched right now.</summary>
    IReadOnlyList<string> ActiveChannels { get; }
}

/// <summary>
/// Real-time Windows event consumption via EventLogWatcher.
///
/// The rest of the agent reads event logs on a timer: LocalSiemService runs a
/// Get-WinEvent query every time the operator asks, and the SOC agent polls
/// EventLogReader on an interval. Both are fine for "what happened recently"
/// and both are wrong for detection, because a service that is installed and
/// deleted inside one polling interval leaves no trace at all.
///
/// This service subscribes to the event channels with EventLogWatcher, which
/// pushes each record to the process as it is written. Records are converted to
/// the same SiemEventEntry model the polled path uses, so correlation rules do
/// not care where an event came from.
///
/// Design notes that matter for correctness:
///
///   - The event callback runs on a thread-pool thread owned by the eventing
///     infrastructure. It must not block. It therefore only enqueues and
///     returns; all parsing happens in Drain() on the caller's thread.
///   - The queue is bounded. A machine generating events faster than the
///     consumer can drain them (a noisy Security log, or an adversary trying to
///     bury one event under a million others) would otherwise grow the agent's
///     memory without limit. On overflow the newest events are dropped and the
///     batch reports DroppedEvents honestly.
///   - A channel that does not exist on this host (PowerShell Operational on a
///     Server Core install, for example) throws on subscription. That is caught
///     per channel so one missing log does not disable the others.
///   - EventLogWatcher requires the process to have read access to the channel.
///     A non-elevated agent cannot read Security, and is told so rather than
///     silently watching nothing.
/// </summary>
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public sealed class EventStreamService : IEventStreamService, IDisposable
{
    /// <summary>The channels worth watching on a Windows endpoint.</summary>
    public static readonly string[] DefaultChannels =
    {
        "Security",
        "System",
        "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-Sysmon/Operational",
        "Microsoft-Windows-TaskScheduler/Operational",
    };

    /// <summary>
    /// Bounded queue size. 8,192 events is several minutes of a busy but sane
    /// endpoint; beyond that the consumer is not keeping up and dropping is
    /// safer than exhausting memory on a protected endpoint.
    /// </summary>
    private const int MaxQueuedEvents = 8_192;

    /// <summary>Message text is truncated to keep a batch sendable.</summary>
    private const int MaxMessageLength = 320;

    /// <summary>
    /// Whether a channel exists on this host.
    ///
    /// EventLog.Exists is the cheap, documented check. It is Windows-only, so
    /// it sits behind the same guard as everything else here.
    /// </summary>
    private static bool ChannelExists(string channel)
    {
        if (!OnWindows) return false;
        try
        {
            return System.Diagnostics.EventLog.Exists(channel);
        }
        catch
        {
            // A name the API refuses to parse is, for our purposes, absent.
            return false;
        }
    }

    /// <summary>
    /// OS guard for the analyzer.
    ///
    /// EventLogWatcher, EventLogQuery and EventRecord are all annotated
    /// [SupportedOSPlatform("windows")]. Without a guard the platform
    /// compatibility analyzer emits CA1416 for every use, which drowns the build
    /// in warnings and, worse, trains readers to ignore them. A declared guard
    /// is the project's existing pattern (see PlatformAgentRunner) and is
    /// truthful: every path below is reached only when this is true or is
    /// already inside a Windows-only subscription.
    /// </summary>
    [System.Runtime.Versioning.SupportedOSPlatformGuard("windows")]
    private static bool OnWindows => OperatingSystem.IsWindows();

    private readonly string[] _channels;
    private readonly ConcurrentQueue<EventRecord> _queue = new();
    private readonly List<EventLogWatcher> _watchers = new();
    private readonly object _gate = new();

    private int _queued;
    private int _dropped;
    private volatile bool _running;

    public EventStreamService(IEnumerable<string>? channels = null)
    {
        _channels = (channels ?? DefaultChannels).Where(c => !string.IsNullOrWhiteSpace(c)).Distinct().ToArray();
    }

    public bool IsRunning => _running;

    public IReadOnlyList<string> ActiveChannels
    {
        get { lock (_gate) return _watchers.Select(w => w.ToString() ?? string.Empty).Where(s => s.Length > 0).ToArray(); }
    }

    public OperationResult<bool> Start()
    {
        if (!OnWindows)
            return OperationResult<bool>.Fail("The live event stream requires Windows.", "UNSUPPORTED_OS");

        lock (_gate)
        {
            if (_running) return OperationResult<bool>.Ok(true);

            var subscribed = new List<string>();
            var failures = new List<string>();

            foreach (var channel in _channels)
            {
                // EventLogWatcher does not verify that a channel exists: given a
                // name that is not present it subscribes happily and then
                // delivers nothing, forever. Reporting that as "watched" would
                // be a silent lie, so existence is checked explicitly first.
                if (!ChannelExists(channel))
                {
                    failures.Add($"{channel}: not present");
                    continue;
                }

                try
                {
                    var query = new EventLogQuery(channel, PathType.LogName, "*")
                    {
                        // Do not stop the watcher after N events; this is a stream.
                        TolerateQueryErrors = true,
                    };

                    var watcher = new EventLogWatcher(query);
                    watcher.EventRecordWritten += OnEventRecordWritten;

                    // Enable is what actually opens the channel, and it is where
                    // a missing channel or a permissions problem surfaces. It is
                    // done inside this try for exactly that reason: a watcher
                    // that throws here must be disposed, not recorded as active.
                    try
                    {
                        watcher.Enabled = true;
                    }
                    catch
                    {
                        watcher.EventRecordWritten -= OnEventRecordWritten;
                        watcher.Dispose();
                        throw;
                    }

                    _watchers.Add(watcher);
                    subscribed.Add(channel);
                }
                catch (EventLogNotFoundException)
                {
                    // The channel does not exist on this build. Not an error.
                    failures.Add($"{channel}: not present");
                }
                catch (UnauthorizedAccessException)
                {
                    // Non-elevated agent. The channel exists but cannot be read;
                    // the operator needs to know which one.
                    failures.Add($"{channel}: access denied");
                }
                catch (Exception ex)
                {
                    failures.Add($"{channel}: {ex.GetType().Name}");
                }
            }

            if (_watchers.Count == 0)
            {
                var detail = failures.Count > 0 ? string.Join("; ", failures) : "no channels configured";
                return OperationResult<bool>.Fail($"No event channel could be watched ({detail}).", "NO_CHANNELS");
            }

            _running = true;
            LastStartDiagnostics = failures;
            return OperationResult<bool>.Ok(true);
        }
    }

    /// <summary>
    /// Channels that could not be subscribed, with the reason, from the last
    /// successful Start(). Exposed so the UI can say "Sysmon is not installed"
    /// rather than implying a complete live feed.
    /// </summary>
    public IReadOnlyList<string> LastStartDiagnostics { get; private set; } = Array.Empty<string>();

    public void Stop()
    {
        lock (_gate)
        {
            foreach (var watcher in _watchers)
            {
                try
                {
                    if (OnWindows) watcher.Enabled = false;
                    watcher.EventRecordWritten -= OnEventRecordWritten;
                    watcher.Dispose();
                }
                catch
                {
                    // Disposing an already-broken watcher must not take the agent down.
                }
            }
            _watchers.Clear();
            _running = false;
        }

        // Drop anything still queued so a restart starts clean.
        while (_queue.TryDequeue(out var record))
        {
            try { record.Dispose(); } catch { /* already disposed */ }
        }
        Interlocked.Exchange(ref _queued, 0);
        Interlocked.Exchange(ref _dropped, 0);
    }

    /// <summary>
    /// Called by the eventing infrastructure for each record. This method must
    /// be fast and must never throw: an exception here terminates the watcher's
    /// subscription.
    /// </summary>
    private void OnEventRecordWritten(object? sender, EventRecordWrittenEventArgs e)
    {
        // This callback is only ever wired up from Start(), which refuses to run
        // off Windows. The guard is stated so the analyzer can see it too.
        if (!OnWindows) return;
        if (e.EventRecord is null) return;

        try
        {
            if (Interlocked.Increment(ref _queued) > MaxQueuedEvents)
            {
                Interlocked.Decrement(ref _queued);
                Interlocked.Increment(ref _dropped);
                // The record was handed to us and nobody else will dispose it.
                e.EventRecord.Dispose();
                return;
            }

            _queue.Enqueue(e.EventRecord);
        }
        catch
        {
            Interlocked.Decrement(ref _queued);
            try { e.EventRecord.Dispose(); } catch { /* ignore */ }
        }
    }

    public LiveEventBatch Drain()
    {
        var events = new List<SiemEventEntry>();
        var batchStart = DateTimeOffset.UtcNow;

        while (_queue.TryDequeue(out var record))
        {
            Interlocked.Decrement(ref _queued);
            try
            {
                events.Add(ToEntry(record));
            }
            catch
            {
                // A single malformed record must not abort the batch.
            }
            finally
            {
                try { record.Dispose(); } catch { /* ignore */ }
            }
        }

        var dropped = Interlocked.Exchange(ref _dropped, 0);

        return new LiveEventBatch
        {
            StartedAt = batchStart,
            Events = events,
            DroppedEvents = dropped > 0,
            DroppedCount = dropped,
        };
    }

    /// <summary>
    /// Convert a live record into the same shape the polling collector emits,
    /// so correlation rules are source-agnostic.
    /// </summary>
    internal static SiemEventEntry ToEntry(EventRecord record)
    {
        // Defensive: a caller could hand a record constructed elsewhere. Reading
        // FormatDescription off Windows would throw, so return the shape without
        // the formatted message instead of failing.
        if (!OnWindows)
        {
            return new SiemEventEntry
            {
                Timestamp = DateTimeOffset.UtcNow,
                LogName = record.LogName ?? string.Empty,
                EventId = record.Id,
                Level = MapLevel(record.Level),
                ProviderName = record.ProviderName ?? string.Empty,
                Message = string.Empty,
            };
        }

        var message = record.FormatDescription() ?? string.Empty;
        message = message.Replace("\r", " ").Replace("\n", " ").Trim();
        if (message.Length > MaxMessageLength) message = message[..MaxMessageLength];

        return new SiemEventEntry
        {
            Timestamp = record.TimeCreated is { } created
                ? new DateTimeOffset(created.ToUniversalTime(), TimeSpan.Zero)
                : DateTimeOffset.UtcNow,
            LogName = record.LogName ?? string.Empty,
            EventId = record.Id,
            Level = MapLevel(record.Level),
            ProviderName = record.ProviderName ?? string.Empty,
            Message = message,
        };
    }

    /// <summary>
    /// Map the numeric Windows level to the same words Get-WinEvent's
    /// LevelDisplayName produces, so an event looks identical whichever path
    /// collected it.
    /// </summary>
    internal static string MapLevel(byte? level) => level switch
    {
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        4 => "Information",
        5 => "Verbose",
        _ => "Information",
    };

    public void Dispose() => Stop();
}
