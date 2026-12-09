using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

public sealed class FullscreenActivityMonitorServiceTests
{
    [Fact]
    public void CoversMonitor_AcceptsBorderlessFullscreenWithinSmallPixelTolerance()
    {
        var monitor = new FullscreenActivityMonitorService.ScreenRect
        {
            Left = 0, Top = 0, Right = 1920, Bottom = 1080
        };
        var window = new FullscreenActivityMonitorService.ScreenRect
        {
            Left = 1, Top = 0, Right = 1919, Bottom = 1080
        };

        Assert.True(FullscreenActivityMonitorService.CoversMonitor(window, monitor));
    }

    [Fact]
    public void CoversMonitor_RejectsMaximizedWindowThatLeavesTaskbarVisible()
    {
        var monitor = new FullscreenActivityMonitorService.ScreenRect
        {
            Left = 0, Top = 0, Right = 1920, Bottom = 1080
        };
        var maximized = new FullscreenActivityMonitorService.ScreenRect
        {
            Left = 0, Top = 0, Right = 1920, Bottom = 1040
        };

        Assert.False(FullscreenActivityMonitorService.CoversMonitor(maximized, monitor));
    }

    [Theory]
    [InlineData(false, true, false)]
    [InlineData(true, false, false)]
    [InlineData(true, true, true)]
    public void ScheduledScanPausesOnlyWhenBothSettingAndFullscreenAreActive(bool enabled, bool fullscreen, bool expected)
    {
        Assert.Equal(expected, ScanSchedulerService.ShouldPauseForFullscreen(enabled, fullscreen));
    }
}
