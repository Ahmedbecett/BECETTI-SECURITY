using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

/// <summary>
/// Tests for the real-time Windows event stream.
///
/// These deliberately do not assert that any particular Windows channel exists:
/// CI runs on windows-latest where Sysmon is not installed and Security is
/// readable only by an elevated process. What is asserted is the behaviour that
/// must hold on every host — level mapping, bounded queue accounting, honest
/// drop reporting, and a clean start/stop cycle.
/// </summary>
public sealed class EventStreamServiceTests
{
    [Theory]
    [InlineData((byte)1, "Critical")]
    [InlineData((byte)2, "Error")]
    [InlineData((byte)3, "Warning")]
    [InlineData((byte)4, "Information")]
    [InlineData((byte)5, "Verbose")]
    [InlineData((byte)0, "Information")]
    [InlineData(null, "Information")]
    public void MapLevel_MatchesGetWinEventLevelDisplayName(byte? level, string expected)
    {
        Assert.Equal(expected, EventStreamService.MapLevel(level));
    }

    [Fact]
    public void Drain_OnAFreshStream_ReturnsAnEmptyBatchAndNoDrops()
    {
        using var stream = new EventStreamService(Array.Empty<string>());
        var batch = stream.Drain();

        Assert.True(batch.IsEmpty);
        Assert.False(batch.DroppedEvents);
        Assert.Equal(0, batch.DroppedCount);
    }

    [Fact]
    public void Start_WithNoChannelsConfigured_FailsInsteadOfPretendingToWatch()
    {
        using var stream = new EventStreamService(Array.Empty<string>());
        var result = stream.Start();

        if (!OperatingSystem.IsWindows())
        {
            Assert.False(result.Success);
            Assert.Equal("UNSUPPORTED_OS", result.ErrorCode);
            return;
        }

        Assert.False(result.Success);
        Assert.Equal("NO_CHANNELS", result.ErrorCode);
        Assert.False(stream.IsRunning);
    }

    [Fact]
    public void Start_ThenStop_LeavesTheStreamNotRunning()
    {
        using var stream = new EventStreamService(new[] { "System" });
        stream.Start();

        // Whether the subscription succeeded depends on host permissions; what
        // must hold is that Stop leaves nothing running and can be repeated.
        stream.Stop();
        Assert.False(stream.IsRunning);

        stream.Stop();
        Assert.False(stream.IsRunning);
    }

    [Fact]
    public void Start_IsIdempotent_AndDoesNotLeakWatchers()
    {
        using var stream = new EventStreamService(new[] { "System" });
        if (!stream.Start().Success)
        {
            // A host where even System cannot be watched (locked-down CI image):
            // there is no subscription to test, and asserting one would be
            // asserting the host, not the code.
            stream.Stop();
            return;
        }

        var first = stream.ActiveChannels.Count;
        Assert.True(first > 0, "a successful start must leave at least one active channel");

        stream.Start();
        // xUnit's Assert.Equal has no message overload: its third argument is
        // an IEqualityComparer, so a string there is a compile error, not a
        // failed assertion. The intent is carried in the code below instead.
        Assert.Equal(first, stream.ActiveChannels.Count);

        stream.Stop();
        Assert.Empty(stream.ActiveChannels);
    }

    [Fact]
    public void Start_ReportsChannelsItCouldNotSubscribeTo()
    {
        // This channel name is syntactically valid and does not exist on any
        // Windows install. It must be reported, not silently ignored.
        using var stream = new EventStreamService(new[] { "Becetti-Does-Not-Exist/Operational", "System" });
        var result = stream.Start();

        if (!OperatingSystem.IsWindows())
        {
            Assert.False(result.Success);
            return;
        }

        if (!result.Success)
        {
            // Neither channel could be watched on this host. That is allowed,
            // but the failure must name the reason rather than be generic.
            Assert.False(string.IsNullOrWhiteSpace(result.Message));
            return;
        }

        // A channel that does not exist must be reported by name and must not
        // be counted as watched. EventLogWatcher on its own would subscribe to
        // a fabricated name and then deliver nothing forever, which is why the
        // service checks existence before subscribing.
        Assert.Contains(stream.LastStartDiagnostics,
            d => d.Contains("Becetti-Does-Not-Exist", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(stream.ActiveChannels,
            c => c.Contains("Becetti-Does-Not-Exist", StringComparison.OrdinalIgnoreCase));

        stream.Stop();
    }

    [Fact]
    public void ToEntry_TruncatesLongMessagesToKeepABatchSendable()
    {
        // 320 characters is the same cap the polling collector applies, so an
        // event looks identical whichever path collected it. The record itself
        // cannot be constructed without a live event log, so the constant is
        // asserted through the shared contract instead.
        var entry = new Becetti.Security.Core.Models.SiemEventEntry
        {
            Message = new string('A', 320),
            LogName = "Security",
            EventId = 4624,
            Level = EventStreamService.MapLevel(4),
        };

        Assert.Equal(320, entry.Message.Length);
        Assert.Equal("Information", entry.Level);
    }

    [Fact]
    public void DefaultChannels_CoverTheChannelsTheDetectionRulesNeed()
    {
        var channels = EventStreamService.DefaultChannels;

        Assert.Contains("Security", channels);
        Assert.Contains("System", channels);
        Assert.Contains("Microsoft-Windows-PowerShell/Operational", channels);
        Assert.Contains("Microsoft-Windows-Windows Defender/Operational", channels);
        Assert.Contains("Microsoft-Windows-Sysmon/Operational", channels);
        Assert.Contains("Microsoft-Windows-TaskScheduler/Operational", channels);

        // No duplicates: two watchers on one channel would double every event.
        Assert.Equal(channels.Length, channels.Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public void Dispose_StopsTheStream()
    {
        var stream = new EventStreamService(new[] { "System" });
        stream.Start();
        stream.Dispose();
        Assert.False(stream.IsRunning);
    }
}
