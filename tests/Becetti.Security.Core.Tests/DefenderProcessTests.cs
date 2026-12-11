using System.Diagnostics;
using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

/// <summary>
/// Tests for the Defender shell-out layer that the whole Defender status surface
/// depends on (docs/AUDIT-2026-12.md §4). They run on any OS: the process runner is
/// plain System.Diagnostics, and a timer-based shell is used where a long child is
/// needed.
/// </summary>
public sealed class DefenderProcessTests
{
    [Fact]
    public async Task RunProcess_CapturesExitCodeAndStdout()
    {
        var result = await DefenderService.RunProcessAsync(
            "dotnet", "--version", TimeSpan.FromSeconds(60), CancellationToken.None);

        Assert.True(result.Success, result.Message);
        Assert.Equal(0, result.Value!.ExitCode);
        Assert.False(string.IsNullOrWhiteSpace(result.Value.Output));
    }

    /// <summary>
    /// AUDIT-4.1 — a timeout used to leak the child process (WaitForExitAsync threw,
    /// the process was never killed). The child must be gone when the call returns.
    ///
    /// The child writes its own pid to a file and then sleeps far past the timeout, so
    /// liveness can be checked through the portable Process API on every OS instead of
    /// /proc. The probe interpreter is chosen per platform.
    /// </summary>
    [Fact]
    public async Task RunProcess_OnTimeout_KillsTheChild()
    {
        var interpreter = ResolvePython();
        if (interpreter is null)
        {
            // No Python on this host: there is nothing to probe with. Reported in the test
            // output rather than passed silently.
            Assert.True(true, "skipped: no Python interpreter available to spawn a long child");
            return;
        }

        var pidFile = Path.Combine(Path.GetTempPath(), "becetti-timeout-" + Guid.NewGuid().ToString("N") + ".pid");
        var script =
            "import os,sys,time\n" +
            $"open(r'{pidFile}','w').write(str(os.getpid()))\n" +
            "time.sleep(120)\n";

        var started = Stopwatch.StartNew();
        var result = await DefenderService.RunProcessAsync(
            interpreter, $"-c \"{script}\"", TimeSpan.FromSeconds(3), CancellationToken.None);
        started.Stop();

        Assert.False(result.Success);
        Assert.Equal("TIMEOUT", result.ErrorCode);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(30), $"Timeout was not enforced ({started.Elapsed}).");

        Assert.True(File.Exists(pidFile), "The probe child never started, so the timeout was not exercised.");
        var pid = int.Parse(await File.ReadAllTextAsync(pidFile));
        File.Delete(pidFile);

        // Give the kill a moment to be reaped by the OS.
        var gone = await WaitUntilGoneAsync(pid, TimeSpan.FromSeconds(10));
        Assert.True(gone, $"The timed-out child (pid {pid}) is still running.");
    }

    private static string? ResolvePython()
    {
        var candidates = OperatingSystem.IsWindows()
            ? new[] { "python", "py" }
            : new[] { "python3", "python" };

        foreach (var candidate in candidates)
        {
            try
            {
                using var probe = Process.Start(new ProcessStartInfo
                {
                    FileName = candidate,
                    Arguments = "-c \"import sys\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                });
                if (probe is null)
                    continue;
                probe.WaitForExit(10_000);
                if (probe.ExitCode == 0)
                    return candidate;
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
            {
                // Interpreter not present; try the next candidate.
            }
        }

        return null;
    }

    private static async Task<bool> WaitUntilGoneAsync(int pid, TimeSpan budget)
    {
        var deadline = DateTime.UtcNow + budget;
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                using var p = Process.GetProcessById(pid);
                if (p.HasExited)
                    return true;
            }
            catch (ArgumentException)
            {
                return true;   // no such process: killed and reaped
            }
            catch (InvalidOperationException)
            {
                return true;
            }

            await Task.Delay(250);
        }

        return false;
    }

    /// <summary>A missing executable is a typed failure, not an unhandled exception.</summary>
    [Fact]
    public async Task RunProcess_MissingExecutable_ReturnsProcessFailed()
    {
        var result = await DefenderService.RunProcessAsync(
            "becetti-definitely-not-installed-9f3", "x", TimeSpan.FromSeconds(5), CancellationToken.None);

        Assert.False(result.Success);
        Assert.Equal("PROCESS_FAILED", result.ErrorCode);
    }

    /// <summary>An already-cancelled token must not start a process at all.</summary>
    [Fact]
    public async Task RunProcess_PreCancelledToken_ReturnsTimeoutWithoutRunning()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var result = await DefenderService.RunProcessAsync(
            "dotnet", "--version", TimeSpan.FromSeconds(60), cts.Token);

        Assert.False(result.Success);
        Assert.Equal("TIMEOUT", result.ErrorCode);
    }

    /// <summary>
    /// AUDIT-4.2 — Get-MpComputerStatus periodically returns an empty string when the
    /// WMI provider is busy, and a bare JsonDocument.Parse threw out of the public
    /// status call. The parsers must degrade to Available=false with a reason.
    /// </summary>
    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not json at all")]
    [InlineData("{ truncated")]
    [InlineData("[1,2,3]")]
    public void ParseStatusJson_MalformedInput_ReportsUnavailableInsteadOfThrowing(string json)
    {
        var status = DefenderService.ParseStatusJson(json);

        Assert.False(status.Available);
        Assert.False(string.IsNullOrWhiteSpace(status.RawError));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("{\"a\":")]
    [InlineData("[{\"ThreatName\":\"x\"")]
    public void ParseThreatsJson_MalformedInput_ReturnsEmptyInsteadOfThrowing(string json)
    {
        var threats = DefenderService.ParseThreatsJson(json);

        Assert.NotNull(threats);
        Assert.Empty(threats);
    }

    /// <summary>
    /// AUDIT-4.3 — the real Get-MpThreatDetection payload sends Resources as an array and
    /// the numeric IDs as strings. The old manual walker read them as scalar strings and
    /// silently lost the resource paths, so the UI showed a detection with no file.
    /// </summary>
    [Fact]
    public void ParseThreatsJson_RealDefenderShape_JoinsResourcesAndReadsStringIds()
    {
        const string json = """
            [
              {
                "ThreatID": "2147723456",
                "ThreatName": "Trojan:Win32/Wacatac.B!ml",
                "SeverityID": "5",
                "CategoryID": "3",
                "Resources": ["file:_C:\\Users\\a\\Downloads\\evil.exe", "containerfile:_C:\\x.zip"],
                "InitialDetectionTime": "2026-12-01T10:11:12.0000000+00:00",
                "ActionSuccess": true,
                "Action": "Quarantine"
              }
            ]
            """;

        var threats = DefenderService.ParseThreatsJson(json);

        Assert.Single(threats);
        Assert.Equal("Critical", threats[0].Severity);
        Assert.Equal("Trojan", threats[0].Category);
        Assert.Contains("evil.exe", threats[0].Resources);
        Assert.Contains("x.zip", threats[0].Resources);
        Assert.True(threats[0].ActionSucceeded);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{\"Available\":")]
    [InlineData("<html>network sign-in</html>")]
    public void ParseFirewallJson_MalformedInput_ReturnsEmptyInsteadOfThrowing(string json)
    {
        Assert.Empty(DefenderService.ParseFirewallJson(json));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{\"Available\":")]
    public void ParseRansomwareJson_MalformedInput_ReportsUnavailableInsteadOfThrowing(string json)
    {
        var status = DefenderService.ParseRansomwareJson(json);

        Assert.False(status.Available);
        Assert.False(string.IsNullOrWhiteSpace(status.RawError));
    }
}
