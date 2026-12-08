using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>
/// HTTPS client for the backend's support-ticket relay (see
/// /backend/becetti-ai/api/support-ticket.js). The email-provider key lives
/// only in the backend's Vercel environment — never in this assembly, never
/// inside the .msix package. Diagnostics built here are strictly anonymous:
/// version numbers plus the app's own recent error summaries with Windows
/// usernames and personal file paths redacted.
/// </summary>
public sealed partial class SupportTicketService : ISupportTicketService
{
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(25);
    private const int MaxMessageChars = 3000;
    private const int MaxDiagnosticsChars = 6000;
    private const int MaxErrorEntries = 5;
    private const int MaxEntryChars = 300;

    private readonly HttpClient _http;
    private readonly ISettingsService _settings;
    private readonly IEventLogService _eventLog;
    private readonly IAppUpdaterService _updater;

    public SupportTicketService(
        HttpClient http,
        ISettingsService settings,
        IEventLogService eventLog,
        IAppUpdaterService updater)
    {
        _http = http;
        _settings = settings;
        _eventLog = eventLog;
        _updater = updater;
    }

    public bool IsConfigured => !string.IsNullOrWhiteSpace(_settings.Current.AiApiBaseUrl);

    private string BaseUrl => _settings.Current.AiApiBaseUrl.TrimEnd('/');

    public async Task<OperationResult<string>> SendAsync(SupportTicket ticket, CancellationToken ct = default)
    {
        if (!IsConfigured)
        {
            return OperationResult<string>.Fail(
                "The support endpoint is not configured. Open Settings and set the BECETTI AI server URL.",
                "NOT_CONFIGURED");
        }

        if (!Uri.TryCreate(BaseUrl, UriKind.Absolute, out var endpointUri) ||
            (endpointUri.Scheme != Uri.UriSchemeHttps && !(endpointUri.IsLoopback && endpointUri.Scheme == Uri.UriSchemeHttp)))
        {
            return OperationResult<string>.Fail(
                "The support endpoint must use HTTPS so your email and optional diagnostics are protected in transit.",
                "INSECURE_ENDPOINT");
        }

        if (ticket is null || string.IsNullOrWhiteSpace(ticket.UserEmail) || string.IsNullOrWhiteSpace(ticket.Message))
            return OperationResult<string>.Fail("Email and message are required.", "VALIDATION");

        if (!IsValidEmail(ticket.UserEmail.Trim()))
            return OperationResult<string>.Fail("Enter a valid email address.", "VALIDATION");

        var message = ticket.Message.Trim();
        if (message.Length > MaxMessageChars)
            message = message[..MaxMessageChars];

        var payload = new
        {
            userEmail = ticket.UserEmail.Trim(),
            subject = Truncate(ticket.Subject?.Trim() ?? string.Empty, 300),
            message,
            diagnostics = Truncate(ticket.Diagnostics?.Trim() ?? string.Empty, MaxDiagnosticsChars),
            appVersion = Truncate(_updater.GetCurrentVersion(), 64)
        };

        using var timeoutCts = new CancellationTokenSource(RequestTimeout);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, BaseUrl + "/api/support-ticket")
            {
                Content = JsonContent.Create(payload)
            };
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            using var response = await _http.SendAsync(request, linkedCts.Token).ConfigureAwait(false);
            var responseBody = await response.Content.ReadAsStringAsync(linkedCts.Token).ConfigureAwait(false);

            if (response.StatusCode == HttpStatusCode.ServiceUnavailable)
            {
                var err = TryReadError(responseBody);
                return OperationResult<string>.Fail(
                    err?.Message ?? "Ticket delivery is not configured on the server yet.",
                    "NOT_CONFIGURED");
            }

            if (response.StatusCode == HttpStatusCode.TooManyRequests)
            {
                var err = TryReadError(responseBody);
                return OperationResult<string>.Fail(
                    err?.Message ?? "Too many tickets were sent from this network. Wait a while and try again, or use the manual email fallback.",
                    "RATE_LIMITED");
            }

            if (response.StatusCode == HttpStatusCode.BadRequest)
            {
                var err = TryReadError(responseBody);
                return OperationResult<string>.Fail(err?.Message ?? "The ticket was rejected as invalid.", "VALIDATION");
            }

            if (!response.IsSuccessStatusCode)
            {
                var err = TryReadError(responseBody);
                return OperationResult<string>.Fail(
                    err?.Message ?? $"The server returned {(int)response.StatusCode} {response.StatusCode}.",
                    "SERVER_ERROR");
            }

            var dto = JsonSerializer.Deserialize<TicketResponseDto>(
                responseBody, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

            if (dto is null || !dto.Success || string.IsNullOrWhiteSpace(dto.TicketId))
                return OperationResult<string>.Fail("The server did not confirm the ticket.", "SERVER_ERROR");

            return OperationResult<string>.Ok(dto.TicketId.Trim());
        }
        catch (OperationCanceledException)
        {
            return ct.IsCancellationRequested
                ? OperationResult<string>.Fail("Sending was cancelled.", "CANCELLED")
                : OperationResult<string>.Fail(
                    "The support server did not respond in time. Check your connection and try again, or use the manual email fallback.",
                    "TIMEOUT");
        }
        catch (HttpRequestException)
        {
            return OperationResult<string>.Fail(
                "Could not reach the support server. Check your internet connection and try again, or use the manual email fallback.",
                "OFFLINE");
        }
        catch (JsonException)
        {
            return OperationResult<string>.Fail("The server returned an unreadable response.", "BAD_RESPONSE");
        }
    }

    public async Task<string> BuildDiagnosticsAsync(CancellationToken ct = default)
    {
        var sb = new StringBuilder();
        sb.AppendLine("BECETTI SECURITY anonymous diagnostics");
        sb.AppendLine($"App version: {Safe(_updater.GetCurrentVersion())}");
        sb.AppendLine($"Windows version: {Environment.OSVersion.Version}");
        sb.AppendLine("Recent app errors (Security History):");

        try
        {
            var events = await _eventLog.ReadRecentAsync(100, ct).ConfigureAwait(false);
            var errors = events
                .Where(e => e is not null && !e.Success)
                .OrderByDescending(e => e.Timestamp)
                .Take(MaxErrorEntries)
                .OrderBy(e => e.Timestamp);

            var any = false;
            foreach (var ev in errors)
            {
                any = true;
                var line = $"- {ev.Timestamp:yyyy-MM-dd HH:mm:ss} | {Sanitize(Truncate(ev.Type, 60))} | {Sanitize(Truncate(ev.Summary, MaxEntryChars))}";
                if (!string.IsNullOrWhiteSpace(ev.Detail))
                    line += $" | {Sanitize(Truncate(ev.Detail, MaxEntryChars))}";
                sb.AppendLine(line);
            }

            if (!any)
                sb.AppendLine("- (none)");
        }
        catch (OperationCanceledException)
        {
            sb.AppendLine("- (cancelled)");
        }
        catch
        {
            // Diagnostics must never break ticket sending — degrade honestly.
            sb.AppendLine("- (unavailable)");
        }

        var text = sb.ToString();
        return text.Length > MaxDiagnosticsChars ? text[..MaxDiagnosticsChars] : text;
    }

    private static bool IsValidEmail(string email)
    {
        if (email.Length is 0 or > 320 || email.Contains(' '))
            return false;
        var at = email.IndexOf('@');
        return at > 0 && at < email.Length - 1 && email.LastIndexOf('.') > at + 1;
    }

    private static string Truncate(string value, int max) =>
        string.IsNullOrEmpty(value) ? string.Empty : value.Length <= max ? value : value[..max];

    private static string Safe(string value) => string.IsNullOrWhiteSpace(value) ? "unknown" : value;

    /// <summary>
    /// Strips Windows usernames and personal home paths from diagnostic text
    /// (privacy rule: never ship the user's name or personal file paths).
    /// </summary>
    internal static string Sanitize(string text)
    {
        if (string.IsNullOrEmpty(text))
            return string.Empty;

        text = DrivePathRegex().Replace(text, "<redacted-path>");
        text = UncPathRegex().Replace(text, "<redacted-path>");
        text = UnixHomeRegex().Replace(text, "<redacted-path>");
        return text;
    }

    // Redact every absolute drive path (not only C:\\Users), since an app
    // error can include user-selected files on another volume. Also cover
    // UNC shares and Unix-style home paths. Losing the rest of a log line
    // after a path is intentional: privacy takes precedence over path detail.
    [GeneratedRegex(@"(?i)\b[A-Za-z]:[\\/][^\r\n""<>|?*]+")]
    private static partial Regex DrivePathRegex();

    [GeneratedRegex(@"(?i)(?:\\\\|//)[^\\/\s]+[\\/][^\\/\s]+(?:[\\/][^\r\n""<>|?*]*)?")]
    private static partial Regex UncPathRegex();

    [GeneratedRegex(@"(?i)(?:/home/|/Users/|~/)[^\r\n""<>|]+")]
    private static partial Regex UnixHomeRegex();

    private static BackendError? TryReadError(string body)
    {
        if (string.IsNullOrWhiteSpace(body))
            return null;
        try
        {
            return JsonSerializer.Deserialize<BackendError>(
                body, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private sealed class BackendError
    {
        public string? Error { get; set; }
        public string? Message { get; set; }
    }

    private sealed class TicketResponseDto
    {
        public bool Success { get; set; }
        public string? TicketId { get; set; }
    }
}
