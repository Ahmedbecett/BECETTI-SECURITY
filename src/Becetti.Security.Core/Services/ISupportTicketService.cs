using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>
/// One support ticket prepared by the in-app Support &amp; Assistant widget.
/// Contains no secrets — only what the user typed plus optional anonymous
/// diagnostics (version numbers + the app's own recent error entries).
/// </summary>
public sealed class SupportTicket
{
    public required string UserEmail { get; init; }
    public required string Subject { get; init; }
    public required string Message { get; init; }

    /// <summary>Anonymous diagnostics text, or null when the user opted out.</summary>
    public string? Diagnostics { get; init; }
}

/// <summary>
/// Client for the backend's /api/support-ticket relay (see
/// /backend/becetti-ai in the repo). The backend holds the email-provider
/// key; this class never contains one. Every call is a real HTTP request —
/// failures return real errors and never claim a ticket was delivered.
/// </summary>
public interface ISupportTicketService
{
    /// <summary>True when the support-ticket endpoint is reachable configuration-wise (backend URL set).</summary>
    bool IsConfigured { get; }

    /// <summary>
    /// Sends the ticket and returns the server-generated ticket id
    /// (e.g. "TKT-9421") on success.
    /// </summary>
    Task<OperationResult<string>> SendAsync(SupportTicket ticket, CancellationToken ct = default);

    /// <summary>
    /// Builds the anonymous diagnostics block: app version, Windows version
    /// number, and the most recent error entries of the app's own security
    /// history — with Windows usernames / personal paths redacted.
    /// </summary>
    Task<string> BuildDiagnosticsAsync(CancellationToken ct = default);
}
