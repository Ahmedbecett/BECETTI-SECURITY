using System.Diagnostics;
using System.Net;
using Becetti.Security.Core.Models;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

namespace Becetti.Security.Core.Services;

public interface IEtwMonitoringService : IDisposable
{
    event EventHandler<EtwSecurityEvent>? EventReceived;

    EtwMonitorStatus GetStatus();
    IReadOnlyList<EtwSecurityEvent> GetRecentEvents(int count = 200);
    Task<OperationResult> StartAsync(CancellationToken ct = default);
    Task<OperationResult> StopAsync(CancellationToken ct = default);
}

/// <summary>
/// Optional live Windows kernel ETW monitor for process-start and TCP-connect events.
/// It is deliberately opt-in because kernel tracing may require membership in
/// Performance Log Users or an elevated process. No kernel driver is installed.
/// Captured events stay in a bounded in-memory buffer and are not uploaded or persisted.
/// </summary>
public sealed class EtwMonitoringService : IEtwMonitoringService
{
    private const int MaxRecentEvents = 500;
    private readonly object _sync = new();
    private readonly List<EtwSecurityEvent> _events = new();
    private readonly Dictionary<int, string> _processNames = new();

    private TraceEventSession? _session;
    private Task? _consumerTask;
    private DateTimeOffset? _startedAt;
    private string? _lastError;

    public event EventHandler<EtwSecurityEvent>? EventReceived;

    public EtwMonitorStatus GetStatus()
    {
        lock (_sync)
        {
            return new EtwMonitorStatus
            {
                IsRunning = _session is not null && _consumerTask is { IsCompleted: false },
                StartedAt = _startedAt,
                EventsCaptured = _events.Count,
                LastError = _lastError
            };
        }
    }

    public IReadOnlyList<EtwSecurityEvent> GetRecentEvents(int count = 200)
    {
        lock (_sync)
            return _events.AsEnumerable().Reverse().Take(Math.Clamp(count, 1, MaxRecentEvents)).ToArray();
    }

    public Task<OperationResult> StartAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!OperatingSystem.IsWindows())
            return Task.FromResult(OperationResult.Fail("Live kernel ETW monitoring is available only on Windows.", "UNSUPPORTED_OS"));

        lock (_sync)
        {
            if (_session is not null && _consumerTask is { IsCompleted: false })
                return Task.FromResult(OperationResult.Ok("Live ETW monitoring is already running."));

            TraceEventSession? session = null;
            try
            {
                var sessionName = $"BECETTI-SECURITY-ETW-{Environment.ProcessId}-{Guid.NewGuid():N}";
                session = new TraceEventSession(sessionName) { StopOnDispose = true };
                session.EnableKernelProvider(
                    KernelTraceEventParser.Keywords.Process |
                    KernelTraceEventParser.Keywords.ImageLoad |
                    KernelTraceEventParser.Keywords.NetworkTCPIP);

                var kernel = session.Source.Kernel;
                kernel.ProcessStart += OnProcessStart;
                kernel.ProcessStop += OnProcessStop;
                kernel.ImageLoad += OnImageLoad;
                kernel.TcpIpConnect += OnTcpIpConnect;

                _session = session;
                _startedAt = DateTimeOffset.UtcNow;
                _lastError = null;
                // Assign under the same lock as _session so StopAsync cannot race startup.
                _consumerTask = Task.Run(() => Consume(session));
                return Task.FromResult(OperationResult.Ok(
                    "Live ETW monitoring started for process starts, image loads, and TCP connections. More advanced telemetry may require administrator or Performance Log Users permissions."));
            }
            catch (Exception ex)
            {
                try { session?.Dispose(); } catch (Exception dex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("EtwMonitoringService", dex); }
                _session = null;
                _consumerTask = null;
                _startedAt = null;
                _lastError = ex.Message;
                return Task.FromResult(OperationResult.Fail(
                    $"Could not start the kernel ETW session. Check Windows permissions (Administrator or Performance Log Users) and try again. Details: {ex.Message}",
                    "ETW_START_FAILED"));
            }
        }
    }

    public async Task<OperationResult> StopAsync(CancellationToken ct = default)
    {
        TraceEventSession? session;
        Task? consumer;
        lock (_sync)
        {
            session = _session;
            consumer = _consumerTask;
            _session = null;
            _consumerTask = null;
            _startedAt = null;
        }

        if (session is null)
            return OperationResult.Ok("Live ETW monitoring is already stopped.");

        try
        {
            session.Dispose(); // Stops the ETW session and releases the real-time consumer.
            if (consumer is not null)
                await consumer.WaitAsync(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
            return OperationResult.Ok("Live ETW monitoring stopped.");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return OperationResult.Fail("Stopping the ETW monitor was cancelled.", "CANCELLED");
        }
        catch (TimeoutException)
        {
            return OperationResult.Fail("The ETW consumer did not stop within five seconds.", "ETW_STOP_TIMEOUT");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail($"Could not stop the ETW monitor cleanly: {ex.Message}", "ETW_STOP_FAILED");
        }
    }

    private void Consume(TraceEventSession session)
    {
        try
        {
            session.Source.Process();
        }
        catch (ObjectDisposedException)
        {
            // Expected when StopAsync disposes the session.
        }
        catch (Exception ex)
        {
            lock (_sync)
            {
                _lastError = ex.Message;
                _startedAt = null;
            }
        }
    }

    private void OnProcessStart(ProcessTraceData data)
    {
        try
        {
            var processName = string.IsNullOrWhiteSpace(data.ImageFileName) ? "Unknown process" : data.ImageFileName;
            lock (_sync)
                _processNames[data.ProcessID] = processName;

            Publish(EtwEventAnalyzer.AnalyzeProcessStart(
                processName,
                data.ProcessID,
                data.ParentID,
                data.CommandLine,
                data.TimeStamp));
        }
        catch
        {
            // ETW callbacks must not terminate the session because one event was malformed.
        }
    }

    private void OnProcessStop(ProcessTraceData data)
    {
        lock (_sync)
            _processNames.Remove(data.ProcessID);
    }

    private void OnImageLoad(ImageLoadTraceData data)
    {
        try
        {
            var imagePath = data.FileName ?? string.Empty;
            if (string.IsNullOrWhiteSpace(imagePath))
                return;

            var normalized = imagePath.Replace('/', '\\');
            var lowerPath = normalized.ToLowerInvariant();
            var isUserWritableLocation = lowerPath.Contains("\\appdata\\") ||
                                         lowerPath.Contains("\\downloads\\") ||
                                         lowerPath.Contains("\\temp\\") ||
                                         lowerPath.StartsWith("\\\\");
            if (!isUserWritableLocation)
                return;

            string processName;
            lock (_sync)
                processName = _processNames.TryGetValue(data.ProcessID, out var name) ? name : "Unknown process";

            var pathIsScriptingHost = processName.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) ||
                                      processName.Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase) ||
                                      processName.Equals("rundll32.exe", StringComparison.OrdinalIgnoreCase) ||
                                      processName.Equals("regsvr32.exe", StringComparison.OrdinalIgnoreCase) ||
                                      processName.Equals("mshta.exe", StringComparison.OrdinalIgnoreCase);
            Publish(new EtwSecurityEvent
            {
                Timestamp = data.TimeStamp,
                EventType = "Image load",
                Severity = pathIsScriptingHost ? "High" : "Review",
                ProcessId = data.ProcessID,
                ProcessName = processName,
                Summary = pathIsScriptingHost
                    ? "A script/proxy execution host loaded an image from a user-writable or network location; review for DLL sideloading or injection."
                    : "Image loaded from a user-writable or network location; review for sideloading or injection.",
                Details = imagePath.Length > 500 ? imagePath[..500] + "…" : imagePath
            });
        }
        catch
        {
            // Ignore malformed provider payloads without stopping ETW collection.
        }
    }

    private void OnTcpIpConnect(TcpIpConnectTraceData data)
    {
        try
        {
            var remoteAddress = data.daddr?.ToString() ?? string.Empty;
            if (string.IsNullOrWhiteSpace(remoteAddress) || remoteAddress is "0.0.0.0" or "::" ||
                IPAddress.TryParse(remoteAddress, out var ip) && IPAddress.IsLoopback(ip))
                return;

            string processName;
            lock (_sync)
                processName = _processNames.TryGetValue(data.ProcessID, out var name) ? name : "Unknown process";

            Publish(new EtwSecurityEvent
            {
                Timestamp = data.TimeStamp,
                EventType = "TCP connect",
                Severity = "Information",
                ProcessId = data.ProcessID,
                ProcessName = processName,
                RemoteAddress = remoteAddress,
                RemotePort = data.dport,
                Summary = $"{data.saddr}:{data.sport} → {remoteAddress}:{data.dport}"
            });
        }
        catch
        {
            // Ignore malformed/incomplete provider payloads without stopping ETW collection.
        }
    }

    private void Publish(EtwSecurityEvent item)
    {
        lock (_sync)
        {
            _events.Add(item);
            if (_events.Count > MaxRecentEvents)
                _events.RemoveRange(0, _events.Count - MaxRecentEvents);
        }

        try { EventReceived?.Invoke(this, item); }
        catch { /* A UI subscriber must never break the ETW callback thread. */ }
    }

    public void Dispose()
    {
        TraceEventSession? session;
        lock (_sync)
        {
            session = _session;
            _session = null;
            _consumerTask = null;
            _startedAt = null;
        }
        try { session?.Dispose(); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("EtwMonitoringService", ex); }
    }
}

internal static class EtwEventAnalyzer
{
    internal static EtwSecurityEvent AnalyzeProcessStart(
        string? imagePath,
        int processId,
        int parentProcessId,
        string? commandLine,
        DateTimeOffset timestamp)
    {
        var processName = NormalizeProcessName(imagePath);
        var command = commandLine?.Trim() ?? string.Empty;
        var lowerName = processName.ToLowerInvariant();
        var lowerCommand = command.ToLowerInvariant();
        var indicators = new List<string>();
        var score = 0;

        if (lowerName is "powershell.exe" or "pwsh.exe")
        {
            if (lowerCommand.Contains("-encodedcommand") || lowerCommand.Contains(" -enc ") || lowerCommand.Contains(" -e "))
            {
                score += 55;
                indicators.Add("encoded PowerShell command");
            }
            if (lowerCommand.Contains("-windowstyle hidden") || lowerCommand.Contains("-w hidden"))
            {
                score += 25;
                indicators.Add("hidden PowerShell window");
            }
            if (lowerCommand.Contains("-executionpolicy bypass") || lowerCommand.Contains("-ep bypass"))
            {
                score += 25;
                indicators.Add("execution-policy bypass");
            }
            if (lowerCommand.Contains("downloadstring") || lowerCommand.Contains("invoke-webrequest") || lowerCommand.Contains("frombase64string") || lowerCommand.Contains("invoke-expression"))
            {
                score += 30;
                indicators.Add("download, decode, or dynamic-execution pattern");
            }
        }
        else if (lowerName == "certutil.exe" && (lowerCommand.Contains("-urlcache") || lowerCommand.Contains("-decode")))
        {
            score += 55;
            indicators.Add("certutil download/decode behavior");
        }
        else if (lowerName == "mshta.exe" && (lowerCommand.Contains("http://") || lowerCommand.Contains("https://") || lowerCommand.Contains("javascript:") || lowerCommand.Contains("vbscript:")))
        {
            score += 55;
            indicators.Add("remote or script-based MSHTA execution");
        }
        else if (lowerName == "rundll32.exe" && (lowerCommand.Contains("javascript:") || lowerCommand.Contains("url.dll") || lowerCommand.Contains("scrobj.dll")))
        {
            score += 50;
            indicators.Add("proxy-execution pattern in rundll32");
        }
        else if (lowerName == "regsvr32.exe" && (lowerCommand.Contains("/i:http") || lowerCommand.Contains("scrobj.dll")))
        {
            score += 55;
            indicators.Add("remote scriptlet pattern in regsvr32");
        }
        else if (lowerName == "bitsadmin.exe" && (lowerCommand.Contains("/transfer") || lowerCommand.Contains("/addfile")))
        {
            score += 45;
            indicators.Add("BITSAdmin transfer command");
        }

        var severity = score >= 75 ? "Critical" : score >= 45 ? "High" : "Information";
        var summary = indicators.Count == 0
            ? $"Process started (parent PID {parentProcessId})."
            : $"Review: {string.Join(", ", indicators)}.";

        return new EtwSecurityEvent
        {
            Timestamp = timestamp,
            EventType = "Process start",
            Severity = severity,
            ProcessId = processId,
            ParentProcessId = parentProcessId,
            ProcessName = processName,
            Summary = summary,
            // Command lines can contain passwords or tokens. Keep them only for flagged
            // starts, in the in-memory event buffer, and truncate them defensively.
            Details = severity == "Information" || command.Length == 0
                ? null
                : command.Length > 500 ? command[..500] + "…" : command
        };
    }

    private static string NormalizeProcessName(string? imagePath)
    {
        var value = string.IsNullOrWhiteSpace(imagePath) ? "Unknown process" : imagePath.Trim();
        return Path.GetFileName(value.Replace('\\', '/')) is { Length: > 0 } name ? name : value;
    }
}
