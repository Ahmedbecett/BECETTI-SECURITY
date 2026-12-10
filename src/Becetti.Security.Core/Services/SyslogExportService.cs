using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

public interface ISyslogExportService
{
    Task<OperationResult<SyslogExportResult>> ExportRecentEventsAsync(SyslogExportConfig config, int maxEvents = 100, CancellationToken ct = default);
    Task<OperationResult<SyslogExportResult>> SendTestMessageAsync(SyslogExportConfig config, CancellationToken ct = default);
}

/// <summary>
/// Exports BECETTI SECURITY events to external SIEM/SOC systems using CEF (Common Event Format)
/// or JSON over UDP/TCP. Real network send; no simulation.
/// </summary>
public sealed class SyslogExportService : ISyslogExportService
{
    private readonly IEventLogService _events;

    public SyslogExportService(IEventLogService events)
    {
        _events = events;
    }

    public async Task<OperationResult<SyslogExportResult>> SendTestMessageAsync(SyslogExportConfig config, CancellationToken ct = default)
    {
        var validation = Validate(config);
        if (validation is not null) return validation;

        var testEvent = new SecurityEvent
        {
            Timestamp = DateTimeOffset.UtcNow,
            Type = "BECETTI.Test.Export",
            Summary = "BECETTI SECURITY SIEM export test event",
            Success = true,
            Detail = "Manual test message"
        };

        return await SendEventsAsync(config, new[] { testEvent }, ct).ConfigureAwait(false);
    }

    public async Task<OperationResult<SyslogExportResult>> ExportRecentEventsAsync(SyslogExportConfig config, int maxEvents = 100, CancellationToken ct = default)
    {
        var validation = Validate(config);
        if (validation is not null) return validation;

        maxEvents = Math.Clamp(maxEvents, 1, 1000);
        var events = await _events.ReadRecentAsync(maxEvents, ct).ConfigureAwait(false);
        if (events.Count == 0)
        {
            return OperationResult<SyslogExportResult>.Ok(new SyslogExportResult
            {
                EventsExported = 0,
                Destination = $"{config.Host}:{config.Port}",
                Transport = config.Transport.ToString(),
                Format = config.Format.ToString(),
                Message = "No events to export."
            }, "No events to export.");
        }

        return await SendEventsAsync(config, events, ct).ConfigureAwait(false);
    }

    private static OperationResult<SyslogExportResult>? Validate(SyslogExportConfig config)
    {
        if (string.IsNullOrWhiteSpace(config.Host))
            return OperationResult<SyslogExportResult>.Fail("SIEM host is required (IP or hostname).", "INVALID_HOST");
        if (config.Port <= 0 || config.Port > 65535)
            return OperationResult<SyslogExportResult>.Fail("Port must be between 1 and 65535.", "INVALID_PORT");
        return null;
    }

    private async Task<OperationResult<SyslogExportResult>> SendEventsAsync(SyslogExportConfig config, IReadOnlyList<SecurityEvent> events, CancellationToken ct)
    {
        try
        {
            var payloads = events.Select(e => FormatEvent(config, e)).ToList();
            int sent = 0;

            if (config.Transport == SyslogTransport.Udp)
            {
                using var udp = new UdpClient();
                foreach (var payload in payloads)
                {
                    ct.ThrowIfCancellationRequested();
                    var bytes = Encoding.UTF8.GetBytes(payload);
                    // UDP syslog max practical payload ~64KB; keep safe.
                    if (bytes.Length > 65000)
                        bytes = Encoding.UTF8.GetBytes(payload[..8000]);
                    await udp.SendAsync(bytes, bytes.Length, config.Host, config.Port).ConfigureAwait(false);
                    sent++;
                }
            }
            else
            {
                using var tcp = new TcpClient();
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                connectCts.CancelAfter(TimeSpan.FromSeconds(10));
                await tcp.ConnectAsync(config.Host, config.Port, connectCts.Token).ConfigureAwait(false);
                using var stream = tcp.GetStream();
                foreach (var payload in payloads)
                {
                    ct.ThrowIfCancellationRequested();
                    // RFC 5425 style octet framing not mandatory; newline-delimited is widely accepted.
                    var bytes = Encoding.UTF8.GetBytes(payload + "\n");
                    await stream.WriteAsync(bytes, 0, bytes.Length, ct).ConfigureAwait(false);
                    sent++;
                }
                await stream.FlushAsync(ct).ConfigureAwait(false);
            }

            var result = new SyslogExportResult
            {
                EventsExported = sent,
                Destination = $"{config.Host}:{config.Port}",
                Transport = config.Transport.ToString(),
                Format = config.Format.ToString(),
                Message = $"Exported {sent} event(s) to {config.Host}:{config.Port} via {config.Transport} ({config.Format})."
            };

            return OperationResult<SyslogExportResult>.Ok(result, result.Message);
        }
        catch (SocketException ex)
        {
            return OperationResult<SyslogExportResult>.Fail($"Network error while exporting to SIEM: {ex.Message}", "SIEM_NETWORK_ERROR");
        }
        catch (Exception ex)
        {
            return OperationResult<SyslogExportResult>.Fail($"SIEM export failed: {ex.Message}", "SIEM_EXPORT_FAILED");
        }
    }

    private static string FormatEvent(SyslogExportConfig config, SecurityEvent ev)
    {
        if (config.Format == SyslogExportFormat.Json)
        {
            var obj = new
            {
                timestamp = ev.Timestamp.ToString("o"),
                host = Environment.MachineName,
                app = config.AppName,
                eventType = ev.EventType,
                severity = ev.Success ? 3 : 8,
                success = ev.Success,
                message = ev.Message,
                details = ev.Details
            };
            return JsonSerializer.Serialize(obj);
        }

        return FormatCef(config, ev);
    }

    private static string FormatCef(SyslogExportConfig config, SecurityEvent ev)
    {
        // CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
        var severity = ev.Success ? 3 : 8;
        var sigId = SanitizeCef(ev.Type);
        var name = SanitizeCef(string.IsNullOrWhiteSpace(ev.Summary) ? ev.Type : ev.Summary);
        var ext = $"rt={ev.Timestamp:MMM dd yyyy HH:mm:ss zzz} src={EscapeExt(Environment.MachineName)} outcome={(ev.Success ? "success" : "failure")} msg={EscapeExt(ev.Summary)}";
        if (!string.IsNullOrWhiteSpace(ev.Detail))
            ext += $" cs1={EscapeExt(ev.Detail)} cs1Label=Details";

        var syslogPri = ev.Success ? 134 : 131; // local0.notice / local0.error
        var timestamp = ev.Timestamp.ToString("MMM dd HH:mm:ss");
        var header = $"<{syslogPri}>{timestamp} {Environment.MachineName} {config.AppName}";
        return $"{header} CEF:0|BECETTI|BECETTI-SECURITY|1.3.0|{sigId}|{name}|{severity}|{ext}";
    }

    private static string SanitizeCef(string value)
    {
        if (string.IsNullOrEmpty(value)) return "event";
        return value.Replace("\\", "\\\\").Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ").Trim();
    }

    private static string EscapeExt(string value)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        return value.Replace("\\", "\\\\").Replace("=", "\\=").Replace("\r", " ").Replace("\n", " ").Trim();
    }
}
