using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>Aggregate outcome of one watchlist sweep.</summary>
public sealed class BreachWatchCheckSummary
{
    /// <summary>Emails successfully checked in this sweep.</summary>
    public int Checked { get; init; }

    /// <summary>Emails that were clean on their previous check and are breached now.</summary>
    public int NewBreaches { get; init; }

    /// <summary>Emails whose check failed (network/backend error) — retried next sweep.</summary>
    public int Errors { get; init; }
}

/// <summary>
/// Watchlist for the Data Breach Monitor page: a small set of email addresses
/// re-checked against the breach backend at every app start and on demand.
/// The list itself lives in <see cref="AppSettings.BreachWatchlist"/> (local,
/// no cloud copy); each check is appended to the local breach history like any
/// manual check.
/// </summary>
public interface IBreachWatchService
{
    /// <summary>Current watchlist (live list — callers may enumerate but must not mutate).</summary>
    IReadOnlyList<BreachWatchEntry> GetWatchlist();

    /// <summary>Adds a validated, normalised address. Fails on duplicates and at the cap.</summary>
    OperationResult<BreachWatchEntry> Add(string email);

    /// <summary>Removes an address (case-insensitive). Returns false when not found.</summary>
    bool Remove(string email);

    /// <summary>
    /// Re-checks every watched address once. New breaches (clean on the previous
    /// check, breached now) are counted in <see cref="BreachWatchCheckSummary.NewBreaches"/>
    /// so the caller can raise a single notification per sweep.
    /// </summary>
    Task<OperationResult<BreachWatchCheckSummary>> CheckAllAsync(CancellationToken ct = default);
}

public sealed class BreachWatchService : IBreachWatchService
{
    /// <summary>Hard cap — also keeps one sweep inside the backend's per-minute rate limit.</summary>
    public const int MaxWatchedEmails = 20;

    private readonly IDataBreachService _breach;
    private readonly ISettingsService _settings;
    private readonly IDataBreachHistoryService _history;

    public BreachWatchService(IDataBreachService breach, ISettingsService settings, IDataBreachHistoryService history)
    {
        _breach = breach;
        _settings = settings;
        _history = history;
    }

    /// <summary>
    /// Trim + lowercase + basic shape check. Returns null when the input cannot
    /// be an email address (empty, whitespace, missing '@' or '.', or any
    /// whitespace inside).
    /// </summary>
    public static string? NormalizeEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email))
            return null;

        var normalized = email.Trim().ToLowerInvariant();
        if (normalized.Length is < 3 or > 254)
            return null;
        if (normalized.Contains(' ') || normalized.Contains('\t'))
            return null;

        var at = normalized.IndexOf('@');
        if (at <= 0 || at != normalized.LastIndexOf('@'))
            return null;
        if (at == normalized.Length - 1)
            return null;

        var domain = normalized[(at + 1)..];
        if (domain.Length < 3 || !domain.Contains('.'))
            return null;
        if (domain.StartsWith('.') || domain.EndsWith('.') || domain.Contains(".."))
            return null;

        return normalized;
    }

    public IReadOnlyList<BreachWatchEntry> GetWatchlist() => _settings.Current.BreachWatchlist;

    public OperationResult<BreachWatchEntry> Add(string email)
    {
        var normalized = NormalizeEmail(email);
        if (normalized is null)
            return OperationResult<BreachWatchEntry>.Fail("Enter a valid email address.", "INVALID_EMAIL");

        var list = _settings.Current.BreachWatchlist;
        foreach (var existing in list)
        {
            if (string.Equals(existing.Email, normalized, StringComparison.OrdinalIgnoreCase))
                return OperationResult<BreachWatchEntry>.Fail("This email is already on the watchlist.", "ALREADY_WATCHED");
        }

        if (list.Count >= MaxWatchedEmails)
            return OperationResult<BreachWatchEntry>.Fail(
                $"Watchlist limit reached ({MaxWatchedEmails} emails).", "WATCH_LIMIT");

        var entry = new BreachWatchEntry { Email = normalized };
        list.Add(entry);

        // Persist in the background; the in-memory list is already correct even
        // if the write fails, and the next successful save persists it.
        _ = SaveQuietlyAsync();
        return OperationResult<BreachWatchEntry>.Ok(entry, "Added to the watchlist.");
    }

    public bool Remove(string email)
    {
        var list = _settings.Current.BreachWatchlist;
        var removed = list.RemoveAll(e => string.Equals(e.Email, email, StringComparison.OrdinalIgnoreCase)) > 0;
        if (removed)
            _ = SaveQuietlyAsync();
        return removed;
    }

    public async Task<OperationResult<BreachWatchCheckSummary>> CheckAllAsync(CancellationToken ct = default)
    {
        var list = _settings.Current.BreachWatchlist;
        if (list.Count == 0)
            return OperationResult<BreachWatchCheckSummary>.Ok(new BreachWatchCheckSummary(), "Watchlist is empty.");

        var checkedCount = 0;
        var newBreaches = 0;
        var errors = 0;

        foreach (var entry in list)
        {
            if (ct.IsCancellationRequested)
                break;

            try
            {
                var result = await _breach.CheckEmailAsync(entry.Email, ct);
                if (!result.Success || result.Value is null)
                {
                    entry.LastError = string.IsNullOrWhiteSpace(result.Message) ? "Check failed." : result.Message;
                    errors++;
                    continue;
                }

                var report = result.Value;
                var wasBreached = entry.LastBreached;

                entry.LastBreached = report.Breached;
                entry.BreachCount = report.BreachCount;
                entry.LastCheckedAt = DateTimeOffset.UtcNow;
                entry.LastError = null;
                checkedCount++;

                if (report.Breached && !wasBreached)
                    newBreaches++;

                try
                {
                    await _history.RecordAsync(new DataBreachCheckRecord
                    {
                        CheckType = DataBreachCheckType.Email,
                        TargetDisplay = entry.Email,
                        Breached = report.Breached,
                        Count = report.BreachCount
                    }, ct);
                }
                catch
                {
                    // History is an audit nicety — never fail a sweep on it.
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                entry.LastError = "Check failed.";
                errors++;
            }
        }

        try
        {
            await _settings.SaveAsync(ct);
        }
        catch
        {
            // The updated entries stay in memory for this session; the next
            // successful save persists them.
        }

        return OperationResult<BreachWatchCheckSummary>.Ok(
            new BreachWatchCheckSummary
            {
                Checked = checkedCount,
                NewBreaches = newBreaches,
                Errors = errors
            },
            $"Checked {checkedCount} email(s).");
    }

    private async Task SaveQuietlyAsync()
    {
        try
        {
            await _settings.SaveAsync();
        }
        catch
        {
            // See Add(): memory already holds the truth; retry on next save.
        }
    }
}
