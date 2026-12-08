using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

/// <summary>
/// 1.0.2.0: SafePowerShell executes scripts through -EncodedCommand so no
/// character of a script can ever be re-interpreted by a hand-built
/// -Command "..." command line. These tests run the real powershell.exe on
/// Windows (the CI runner) and are skipped on other operating systems.
/// </summary>
public sealed class SafePowerShellTests
{
    [Fact]
    public async Task RunAsync_ExecutesSimpleScript()
    {
        if (!OperatingSystem.IsWindows())
            return; // powershell.exe only exists on Windows; CI runs there.

        var output = await SafePowerShell.RunAsync("Write-Output 'BECETTI-OK'", TimeSpan.FromSeconds(30), CancellationToken.None);

        Assert.Equal("BECETTI-OK", output.Trim());
    }

    // The exact class of bug -EncodedCommand eliminates: quotes, braces and
    // dollar signs inside the script survive intact, which a hand-escaped
    // -Command "..." string historically got wrong.
    [Fact]
    public async Task RunAsync_PreservesQuotesBracesAndDollarSigns()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var script = "$s = 'a\"b{c}$d'; Write-Output $s";
        var output = await SafePowerShell.RunAsync(script, TimeSpan.FromSeconds(30), CancellationToken.None);

        Assert.Equal("a\"b{c}$d", output.Trim());
    }

    [Fact]
    public async Task RunAsync_ReturnsEmptyOnInvalidScriptInsteadOfThrowing()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var output = await SafePowerShell.RunAsync("This-Is-NotA-Commandlet -Broken", TimeSpan.FromSeconds(30), CancellationToken.None);

        // Parser/runtime failure -> empty string (the documented contract),
        // never an exception and never partial garbage.
        Assert.Equal(string.Empty, output);
    }

    [Fact]
    public async Task RunAsync_KillsRunawayScriptAtTimeout()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var output = await SafePowerShell.RunAsync("Start-Sleep -Seconds 30", TimeSpan.FromSeconds(2), CancellationToken.None);
        sw.Stop();

        Assert.Equal(string.Empty, output);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20),
            $"Timeout kill took too long: {sw.Elapsed} (expected well under 20s).");
    }

    [Fact]
    public async Task RunAsync_ReturnsEmptyForNullOrWhitespaceScript()
    {
        Assert.Equal(string.Empty, await SafePowerShell.RunAsync("", TimeSpan.FromSeconds(1), CancellationToken.None));
        Assert.Equal(string.Empty, await SafePowerShell.RunAsync("   ", TimeSpan.FromSeconds(1), CancellationToken.None));
        Assert.Equal(string.Empty, await SafePowerShell.RunAsync(null!, TimeSpan.FromSeconds(1), CancellationToken.None));
    }
}
