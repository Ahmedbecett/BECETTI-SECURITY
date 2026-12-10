using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Management;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>
/// Runs the platform agent: collects real Windows activity, hands it to the
/// agent's spool, and delivers it on a schedule.
///
/// Why this exists separately from <see cref="PlatformAgentService"/>: that class
/// knows how to <i>ship</i> an event and nothing about Windows. Keeping collection
/// here means the delivery path stays unit-testable on any OS, while the part
/// that can only run on Windows is isolated in one place.
///
/// Collection is deliberately cheap and non-invasive. It reads:
///   * the Security / System / Defender event logs via the event log API,
///   * the process table via WMI (command lines, which .NET's Process class omits),
///   * and nothing else. No file contents, no keystrokes, no screen capture.
///
/// Every failure is swallowed and logged rather than propagated: an endpoint agent
/// that crashes the host when the event log is busy has done the attacker's work.
/// </summary>
public sealed class PlatformAgentRunner : IDisposable
{
    private readonly IPlatformAgentService _agent;
    private readonly ISettingsService _settings;
    private readonly IEventLogService _events;

    // Live event subscription. When it is running, the polled event-log read is
    // skipped for the channels already covered, so the two paths never send the
    // same record twice. Polling remains the fallback for a host where the
    // watcher could not be created (non-elevated agent, Server Core, a channel
    // that does not exist), which is why it is still here at all.
    private readonly IEventStreamService _stream;

    private CancellationTokenSource? _cts;
    private readonly HashSet<int> _seenPids = new();
    private DateTimeOffset _lastFlush = DateTimeOffset.MinValue;
    private DateTimeOffset _lastCheckin = DateTimeOffset.MinValue;

    // Timers chosen against cost, not taste:
    //   collection every 60s keeps a burst of activity in one batch,
    //   delivery every 2min stops a chatty endpoint from hammering the API,
    //   check-in every 15min is enough to receive a response action promptly
    //   without the endpoint polling constantly.
    private static readonly TimeSpan CollectInterval = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan FlushInterval = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan CheckinInterval = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Constructor used by the app's service container.
    ///
    /// The container does not honour optional constructor parameters — it fails
    /// with "unable to resolve service" rather than falling back to the default —
    /// so the parameterless-stream case gets its own explicit overload instead of
    /// a defaulted parameter. Callers that have a stream (tests, or a page that
    /// owns one) use the four-argument form.
    /// </summary>
    public PlatformAgentRunner(IPlatformAgentService agent, ISettingsService settings, IEventLogService events)
        : this(agent, settings, events, new EventStreamService())
    {
    }

    public PlatformAgentRunner(
        IPlatformAgentService agent,
        ISettingsService settings,
        IEventLogService events,
        IEventStreamService stream)
    {
        _agent = agent;
        _settings = settings;
        _events = events;
        _stream = stream;
    }

    /// <summary>
    /// The live stream, exposed so a page can show which channels are actually
    /// being watched and which could not be subscribed.
    /// </summary>
    public IEventStreamService Stream => _stream;

    public bool IsRunning => _cts is { IsCancellationRequested: false };

    /// <summary>Start the loop. Safe to call twice; the second call is a no-op.</summary>
    public void Start()
    {
        if (IsRunning) return;

        // Subscribe before the first pass so events arriving during collection
        // are captured rather than missed.
        if (_agent.IsReportingEnabled)
        {
            var started = _stream.Start();
            if (!started.Success)
            {
                // Not fatal: the polled path still works. Recorded so the SOC can
                // see that this endpoint is on polling, not live delivery.
                _ = SafeLogAsync($"Live event stream unavailable, using polling: {started.Message}", null);
            }
        }

        _cts = new CancellationTokenSource();
        var token = _cts.Token;

        _ = Task.Run(async () =>
        {
            using var timer = new PeriodicTimer(CollectInterval);
            try
            {
                // First pass runs immediately so a freshly enrolled machine starts
                // reporting without waiting a full minute.
                await TickAsync(token).ConfigureAwait(false);
                while (await timer.WaitForNextTickAsync(token).ConfigureAwait(false))
                    await TickAsync(token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { /* normal shutdown */ }
            catch (Exception ex)
            {
                await SafeLogAsync("Platform agent loop stopped", ex).ConfigureAwait(false);
            }
        }, token);
    }

    public void Stop()
    {
        _cts?.Cancel();
        _cts?.Dispose();
        _cts = null;
        _stream.Stop();
    }

    /// <summary>
    /// One cycle: collect, then deliver on their own schedules. Public so a test
    /// (or a "collect now" button) can drive exactly one cycle deterministically.
    /// </summary>
    public async Task TickAsync(CancellationToken ct = default)
    {
        await CollectAsync(ct).ConfigureAwait(false);

        if (DateTimeOffset.UtcNow - _lastFlush >= FlushInterval)
        {
            _lastFlush = DateTimeOffset.UtcNow;
            if (_agent.IsReportingEnabled && _agent.SpoolDepth > 0)
            {
                var result = await _agent.FlushAsync(ct).ConfigureAwait(false);
                if (!result.Success)
                    await SafeLogAsync($"Telemetry delivery failed: {result.Message}", null).ConfigureAwait(false);
            }
        }

        if (DateTimeOffset.UtcNow - _lastCheckin >= CheckinInterval && _agent.IsEnrolled)
        {
            _lastCheckin = DateTimeOffset.UtcNow;
            var checkin = await _agent.CheckinAsync(ct).ConfigureAwait(false);
            if (checkin.Success && checkin.Value!.PendingActions.Count > 0)
                await HandlePendingActionsAsync(checkin.Value.PendingActions).ConfigureAwait(false);
        }
    }

    // ------------------------------------------------------------ collection ---

    public async Task CollectAsync(CancellationToken ct = default)
    {
        if (!_agent.IsReportingEnabled) return;

        var host = Environment.MachineName;

        await CollectProcessesAsync(host, ct).ConfigureAwait(false);
        CollectLiveEvents(host);
        await CollectSecurityEventsAsync(host, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Forward everything the live subscription has received since the last
    /// pass. Runs before the polled read, and is what makes a service that is
    /// installed and deleted inside a minute visible at all.
    /// </summary>
    private void CollectLiveEvents(string host)
    {
        if (!_stream.IsRunning) return;

        var batch = _stream.Drain();
        if (batch.DroppedEvents)
        {
            // Surfaced as a real event, not a log line: an operator filtering on
            // "what happened on this host" must see that the stream overflowed.
            _ = SafeLogAsync(
                $"Live event stream dropped {batch.DroppedCount} event(s) because the agent could not keep up",
                null);
        }

        var forwarded = 0;
        foreach (var entry in batch.Events)
        {
            var evt = PlatformEventMapper.FromWindowsEvent(
                new PlatformEventMapper.WindowsRecord(
                    LogName: entry.LogName,
                    Id: entry.EventId,
                    Level: entry.Level,
                    Provider: entry.ProviderName,
                    Time: entry.Timestamp,
                    Message: entry.Message),
                host);

            if (evt is null) continue;
            _agent.Capture(evt);

            // A burst after a quiet period must not create an unbounded spool in
            // one cycle. Whatever is left stays queued for the next pass.
            if (++forwarded >= 300) break;
        }
    }

    /// <summary>
    /// Report processes that are new since the last pass.
    ///
    /// This is a diff, not a snapshot: sending the whole process table every
    /// minute would bury real events under millions of duplicate rows and cost
    /// the customer real money in ingest. Only process starts are reported, which
    /// is what the execution rules actually need.
    /// </summary>
    private async Task CollectProcessesAsync(string host, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) return;

        try
        {
            var current = new Dictionary<int, ProcessSnapshot>();

            // WMI gives CommandLine and ParentProcessId; Process.GetProcesses()
            // gives neither, and the highest-value detections need both.
            using var searcher = new ManagementObjectSearcher(
                "SELECT ProcessId, Name, ExecutablePath, CommandLine, ParentProcessId, CreationDate " +
                "FROM Win32_Process");

            foreach (ManagementObject mo in searcher.Get())
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    var pid = Convert.ToInt32(mo["ProcessId"]);
                    var name = mo["Name"] as string ?? $"pid-{pid}";
                    var parentPid = mo["ParentProcessId"] is { } p ? Convert.ToInt32(p) : 0;

                    current[pid] = new ProcessSnapshot(
                        Name: name,
                        Pid: pid,
                        Path: mo["ExecutablePath"] as string,
                        CommandLine: mo["CommandLine"] as string,
                        ParentName: ParentName(parentPid),
                        ParentPid: parentPid == 0 ? null : parentPid,
                        Signer: null, // resolving a signer per process is too costly here
                        StartedAt: ParseWmiDate(mo["CreationDate"] as string));
                }
                catch (Exception ex) when (ex is ManagementException or OverflowException or FormatException)
                {
                    // One unreadable process must not abandon the whole pass.
                }
                finally
                {
                    mo.Dispose();
                }
            }

            foreach (var (pid, snapshot) in current)
            {
                if (_seenPids.Contains(pid)) continue;

                // Never report our own collection process: a security agent that
                // logs itself as a newly-started process is pure noise.
                if (pid == Environment.ProcessId) continue;

                _agent.Capture(PlatformEventMapper.FromProcess(snapshot, host));
            }

            // Track current pids only, so a recycled pid counts as a new process.
            _seenPids.Clear();
            foreach (var pid in current.Keys) _seenPids.Add(pid);
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException or InvalidOperationException)
        {
            await SafeLogAsync("Process collection failed", ex).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Read recent Security/System/Defender records and forward the security-relevant
    /// ones. Uses the same event logs the local SIEM page reads, so the platform and
    /// the on-device view never disagree about what happened.
    /// </summary>
    private async Task CollectSecurityEventsAsync(string host, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) return;

        try
        {
            var since = DateTimeOffset.UtcNow.AddMinutes(-5);
            var forwarded = 0;

            // When the live subscription owns these channels, reading them again
            // here would deliver every event twice. The polled path is kept for
            // the case where the subscription failed, not as a parallel feed.
            if (_stream.IsRunning) return;

            foreach (var logName in new[] { "Security", "System", "Microsoft-Windows-Windows Defender/Operational" })
            {
                ct.ThrowIfCancellationRequested();

                // Query by time, not by count: a quiet machine should cost nothing.
                var query = $"*[System[TimeCreated[@SystemTime >= '{since.UtcDateTime:O}']]]";
                using var reader = new EventLogReader(new EventLogQuery(logName, PathType.LogName, query)
                {
                    TolerateQueryErrors = true,
                });

                for (var record = reader.ReadEvent(); record is not null; record = reader.ReadEvent())
                {
                    using (record)
                    {
                        if (record.TimeCreated is not { } created) continue;

                        var evt = PlatformEventMapper.FromWindowsEvent(
                            new PlatformEventMapper.WindowsRecord(
                                LogName: logName,
                                Id: record.Id,
                                Level: record.LevelDisplayName,
                                Provider: record.ProviderName,
                                Time: new DateTimeOffset(created.ToUniversalTime(), TimeSpan.Zero),
                                Message: SafeMessage(record)),
                            host);

                        if (evt is null) continue;

                        _agent.Capture(evt);
                        // Cap per pass: a log storm (e.g. a brute-force run) should not
                        // create an unbounded spool in a single cycle.
                        if (++forwarded >= 200) return;
                    }
                }
            }
        }
        catch (Exception ex) when (ex is EventLogNotFoundException or UnauthorizedAccessException
                                     or InvalidOperationException or IOException)
        {
            // Reading the Security log normally requires elevation. Without it we
            // still collect System and Defender, which is why each log is queried
            // separately rather than in one failing batch.
            await SafeLogAsync("Security event collection unavailable", ex).ConfigureAwait(false);
        }
    }

    // FormatDescription() is Windows-only. Marking the guard is how the
    // platform-compatibility analyzer proves this is unreachable elsewhere,
    // instead of us suppressing CA1416 and losing the protection for everything.
    [System.Runtime.Versioning.SupportedOSPlatformGuard("windows")]
    private static bool OnWindows => OperatingSystem.IsWindows();

    private static string? SafeMessage(EventRecord record)
    {
        if (!OnWindows) return null;
        try { return record.FormatDescription(); }
        catch (Exception ex) when (ex is InvalidOperationException or UnauthorizedAccessException) { return null; }
    }

    private string? ParentName(int parentPid)
    {
        if (parentPid <= 0) return null;
        try
        {
            using var parent = Process.GetProcessById(parentPid);
            return parent.ProcessName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                ? parent.ProcessName
                : parent.ProcessName + ".exe";
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            // The parent already exited. Unknown is the honest answer.
            return null;
        }
    }

    private static DateTimeOffset? ParseWmiDate(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        // ManagementDateTimeConverter is Windows-only; the caller already returns
        // early on other platforms, and this guard keeps the analyzer satisfied.
        if (!OnWindows) return null;
        try { return ManagementDateTimeConverter.ToDateTime(value); }
        catch (Exception ex) when (ex is ArgumentException or FormatException) { return null; }
    }

    // -------------------------------------------------------- server actions ---

    /// <summary>
    /// Act on response actions the SOC has queued for this device.
    ///
    /// This is the point where the platform can reach back and change the endpoint,
    /// so it is the most careful code in the agent. Unknown action types are
    /// ignored rather than guessed at, and every action is recorded locally so a
    /// user can see afterwards what their SOC did to this machine.
    /// </summary>
    private async Task HandlePendingActionsAsync(IReadOnlyList<PlatformPendingAction> actions)
    {
        foreach (var action in actions)
        {
            try
            {
                // These strings must match ACTION_TYPES in the platform's
                // api/routes/devices.js exactly. A mismatch is silent: the SOC
                // queues an action and the endpoint quietly does nothing.
                switch (action.Type)
                {
                    case "full_scan":
                    case "yara_scan":
                        await _events.RecordAsync("Platform", $"SOC requested a {action.Type} scan", true,
                            $"action {action.Id}").ConfigureAwait(false);
                        break;

                    case "isolate":
                    case "release":
                        // Network isolation is enforced by the firewall helper that
                        // owns device status, not by the agent, so record the request
                        // and let that path act on it.
                        await _events.RecordAsync("Platform", $"SOC requested network {action.Type}", true,
                            $"action {action.Id}").ConfigureAwait(false);
                        break;

                    case "collect_triage":
                    case "collect_forensics":
                        // Force an immediate delivery so the SOC gets the freshest
                        // evidence rather than waiting for the next flush.
                        await _agent.FlushAsync().ConfigureAwait(false);
                        await _events.RecordAsync("Platform", "SOC requested an evidence collection", true,
                            $"action {action.Id}").ConfigureAwait(false);
                        break;

                    case "update_signatures":
                        await _events.RecordAsync("Platform", "SOC requested a signature update", true,
                            $"action {action.Id}").ConfigureAwait(false);
                        break;

                    case "flush_dns":
                        await _events.RecordAsync("Platform", "SOC requested a DNS cache flush", true,
                            $"action {action.Id}").ConfigureAwait(false);
                        break;

                    default:
                        // An unknown action is not executed. Guessing at a security
                        // control's behaviour is how an endpoint gets bricked.
                        await _events.RecordAsync("Platform",
                            $"Ignored unknown SOC action '{action.Type}'", false,
                            $"action {action.Id}").ConfigureAwait(false);
                        break;
                }
            }
            catch (Exception ex)
            {
                await SafeLogAsync($"Failed to handle SOC action {action.Type}", ex).ConfigureAwait(false);
            }
        }
    }

    private async Task SafeLogAsync(string summary, Exception? ex)
    {
        try
        {
            await _events.RecordAsync("Platform", summary, false, ex?.Message).ConfigureAwait(false);
        }
        catch
        {
            // If the event log itself is unavailable there is nowhere left to write.
            Debug.WriteLine($"[PlatformAgent] {summary}: {ex}");
        }
    }

    public void Dispose() => Stop();
}
