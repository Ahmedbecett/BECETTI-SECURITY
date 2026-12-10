using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

/// <summary>
/// Coverage for the Data Breach Monitor watchlist: email validation and
/// normalisation, duplicate/cap enforcement, and the sweep logic that counts
/// NEW breaches (clean on the previous check, breached now) while persisting
/// state and audit history. All collaborators are in-memory fakes — no HTTP,
/// no disk.
/// </summary>
public sealed class BreachWatchServiceTests
{
    private sealed class FakeSettings : ISettingsService
    {
        public AppSettings Current { get; set; } = new();
        public int SaveCount { get; private set; }

        public Task LoadAsync(CancellationToken ct = default) => Task.CompletedTask;

        public Task SaveAsync(CancellationToken ct = default)
        {
            SaveCount++;
            return Task.CompletedTask;
        }

        public void Save() => SaveCount++;

        public string DataDirectory => Path.GetTempPath();
    }

    private sealed class FakeBreach : IDataBreachService
    {
        public Dictionary<string, EmailBreachReport> Reports { get; } = new();
        public HashSet<string> FailEmails { get; } = new();
        public List<string> CheckedEmails { get; } = new();

        public bool IsConfigured => true;

        public Task<OperationResult<EmailBreachReport>> CheckEmailAsync(string email, CancellationToken ct = default)
        {
            CheckedEmails.Add(email);

            if (FailEmails.Contains(email))
                return Task.FromResult(OperationResult<EmailBreachReport>.Fail("Backend unavailable.", "BACKEND_DOWN"));

            if (Reports.TryGetValue(email, out var report))
                return Task.FromResult(OperationResult<EmailBreachReport>.Ok(report));

            return Task.FromResult(OperationResult<EmailBreachReport>.Ok(
                new EmailBreachReport { Email = email, Breached = false, Message = "No breaches found." }));
        }

        public Task<OperationResult<PasswordBreachReport>> CheckPasswordAsync(string password, CancellationToken ct = default)
            => throw new NotSupportedException("The watchlist only checks emails.");
    }

    private sealed class FakeHistory : IDataBreachHistoryService
    {
        public List<DataBreachCheckRecord> Records { get; } = new();

        public Task RecordAsync(DataBreachCheckRecord record, CancellationToken ct = default)
        {
            Records.Add(record);
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<DataBreachCheckRecord>> ReadRecentAsync(int count = 100, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<DataBreachCheckRecord>>(Records.TakeLast(count).ToList());
    }

    private static (BreachWatchService Service, FakeSettings Settings, FakeBreach Breach, FakeHistory History) Create()
    {
        var settings = new FakeSettings();
        var breach = new FakeBreach();
        var history = new FakeHistory();
        return (new BreachWatchService(breach, settings, history), settings, breach, history);
    }

    // ---------------------------------------------------------------------
    // Normalisation
    // ---------------------------------------------------------------------

    [Theory]
    [InlineData("  User@Example.COM ", "user@example.com")]
    [InlineData("simple@mail.dz", "simple@mail.dz")]
    [InlineData("a+tag@sub.domain.org", "a+tag@sub.domain.org")]
    public void NormalizeEmail_TrimsAndLowercases(string input, string expected)
    {
        Assert.Equal(expected, BreachWatchService.NormalizeEmail(input));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("no-at-sign")]
    [InlineData("a@b")]
    [InlineData("@x.com")]
    [InlineData("a@@b.com")]
    [InlineData("a b@c.com")]
    [InlineData("user@.com")]
    [InlineData("user@nodot")]
    public void NormalizeEmail_RejectsMalformedInput(string? input)
    {
        Assert.Null(BreachWatchService.NormalizeEmail(input));
    }

    // ---------------------------------------------------------------------
    // Add / Remove
    // ---------------------------------------------------------------------

    [Fact]
    public void Add_NormalizesAndStoresTheEntry()
    {
        var (service, settings, _, _) = Create();

        var result = service.Add("  Person@Example.COM ");

        Assert.True(result.Success);
        Assert.Equal("person@example.com", result.Value!.Email);
        Assert.Single(settings.Current.BreachWatchlist);
        Assert.True(settings.SaveCount >= 1, "Add must persist the settings file.");
    }

    [Fact]
    public void Add_RejectsInvalidEmail_WithoutTouchingTheList()
    {
        var (service, settings, _, _) = Create();

        var result = service.Add("not an email");

        Assert.False(result.Success);
        Assert.Equal("INVALID_EMAIL", result.ErrorCode);
        Assert.Empty(settings.Current.BreachWatchlist);
    }

    [Fact]
    public void Add_RejectsDuplicates_CaseInsensitively()
    {
        var (service, _, _, _) = Create();

        Assert.True(service.Add("first@example.com").Success);
        var duplicate = service.Add("FIRST@example.com");

        Assert.False(duplicate.Success);
        Assert.Equal("ALREADY_WATCHED", duplicate.ErrorCode);
        Assert.Single(service.GetWatchlist());
    }

    [Fact]
    public void Add_EnforcesTheWatchCap()
    {
        var (service, _, _, _) = Create();

        for (var i = 0; i < BreachWatchService.MaxWatchedEmails; i++)
            Assert.True(service.Add($"user{i}@example.com").Success, $"email {i} should fit under the cap.");

        var overflow = service.Add("one-too-many@example.com");

        Assert.False(overflow.Success);
        Assert.Equal("WATCH_LIMIT", overflow.ErrorCode);
        Assert.Equal(BreachWatchService.MaxWatchedEmails, service.GetWatchlist().Count);
    }

    [Fact]
    public void Remove_DeletesCaseInsensitively_AndReportsAbsence()
    {
        var (service, _, _, _) = Create();
        service.Add("keep@example.com");
        service.Add("drop@example.com");

        Assert.True(service.Remove("DROP@example.com"));
        Assert.False(service.Remove("missing@example.com"));
        Assert.Single(service.GetWatchlist());
        Assert.Equal("keep@example.com", service.GetWatchlist()[0].Email);
    }

    // ---------------------------------------------------------------------
    // Sweep (CheckAllAsync)
    // ---------------------------------------------------------------------

    [Fact]
    public async Task CheckAll_EmptyWatchlist_ReturnsZeroSummary()
    {
        var (service, _, _, _) = Create();

        var result = await service.CheckAllAsync();

        Assert.True(result.Success);
        Assert.Equal(0, result.Value!.Checked);
        Assert.Equal(0, result.Value.NewBreaches);
        Assert.Equal(0, result.Value.Errors);
    }

    [Fact]
    public async Task CheckAll_UpdatesEntries_CountsOnlyNewBreaches_PersistsAndRecordsHistory()
    {
        var (service, settings, breach, history) = Create();
        service.Add("clean@example.com");
        service.Add("hit@example.com");
        breach.Reports["hit@example.com"] = new EmailBreachReport
        {
            Email = "hit@example.com",
            Breached = true,
            BreachCount = 3,
            Message = "Found in 3 breaches."
        };

        // First sweep: hit@example.com was never checked before → NEW breach.
        var first = await service.CheckAllAsync();

        Assert.True(first.Success);
        Assert.Equal(2, first.Value!.Checked);
        Assert.Equal(1, first.Value.NewBreaches);
        Assert.Equal(0, first.Value.Errors);
        // Two Add() saves already happened; the sweep persists once more.
        Assert.Equal(3, settings.SaveCount);

        var hit = service.GetWatchlist().Single(e => e.Email == "hit@example.com");
        Assert.True(hit.LastBreached);
        Assert.Equal(3, hit.BreachCount);
        Assert.NotNull(hit.LastCheckedAt);
        Assert.Null(hit.LastError);

        var clean = service.GetWatchlist().Single(e => e.Email == "clean@example.com");
        Assert.False(clean.LastBreached);
        Assert.Equal(0, clean.BreachCount);

        // Every check is appended to the local audit history.
        Assert.Equal(2, history.Records.Count);
        Assert.All(history.Records, r => Assert.Equal(DataBreachCheckType.Email, r.CheckType));

        // Second sweep: the breach is no longer NEW (already breached before).
        var second = await service.CheckAllAsync();

        Assert.Equal(2, second.Value!.Checked);
        Assert.Equal(0, second.Value.NewBreaches);
        Assert.Equal(4, history.Records.Count);
    }

    [Fact]
    public async Task CheckAll_CountsBackendFailures_WithoutMarkingEntries()
    {
        var (service, _, breach, _) = Create();
        service.Add("ok@example.com");
        service.Add("down@example.com");
        breach.FailEmails.Add("down@example.com");

        var result = await service.CheckAllAsync();

        Assert.True(result.Success);
        Assert.Equal(1, result.Value!.Checked);
        Assert.Equal(0, result.Value.NewBreaches);
        Assert.Equal(1, result.Value.Errors);

        var down = service.GetWatchlist().Single(e => e.Email == "down@example.com");
        Assert.NotNull(down.LastError);
        Assert.Null(down.LastCheckedAt);

        var ok = service.GetWatchlist().Single(e => e.Email == "ok@example.com");
        Assert.Null(ok.LastError);
        Assert.NotNull(ok.LastCheckedAt);
    }

    [Fact]
    public async Task CheckAll_RecordsAuditHistoryForEverySuccessfulCheck()
    {
        var (service, _, _, history) = Create();
        service.Add("audit@example.com");

        await service.CheckAllAsync();

        var record = Assert.Single(history.Records);
        Assert.Equal("audit@example.com", record.TargetDisplay);
        Assert.False(record.Breached);
    }
}
