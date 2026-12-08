using System.Diagnostics;
using System.Text;

namespace Becetti.Security.Core.Services;

/// <summary>
/// Runs a PowerShell script via <c>-EncodedCommand</c> (UTF-16LE → base64) so
/// that no character of the script ever passes through a hand-built command
/// line where quotes, braces or metacharacters could be re-interpreted by
/// powershell.exe's argument parser.
///
/// This replaces the previous pattern of interpolating scripts into
/// <c>Arguments = "-Command \"{script}\""</c> (which required manual, easy-to-
/// forget quote escaping) with a single opaque argument — the same approach
/// Microsoft recommends for launching PowerShell from code.
///
/// Contract (identical to the helpers it replaces): never throws, never
/// hangs — a fixed timeout kills the whole process tree, and any failure or
/// timeout returns an empty string so callers keep treating empty output as
/// "no data available".
/// </summary>
internal static class SafePowerShell
{
    /// <param name="script">The PowerShell script text to execute.</param>
    /// <param name="timeout">Hard cap after which powershell.exe is killed.</param>
    /// <param name="ct">Caller cancellation (also kills the process).</param>
    public static async Task<string> RunAsync(string script, TimeSpan timeout, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(script))
            return string.Empty;

        Process? process = null;
        try
        {
            var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));

            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("-NoProfile");
            psi.ArgumentList.Add("-NonInteractive");
            psi.ArgumentList.Add("-ExecutionPolicy");
            psi.ArgumentList.Add("Bypass");
            psi.ArgumentList.Add("-EncodedCommand");
            psi.ArgumentList.Add(encoded);

            process = Process.Start(psi);
            if (process is null)
                return string.Empty;

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeout);

            var outTask = process.StandardOutput.ReadToEndAsync(timeoutCts.Token);
            // Drain stderr too (otherwise a chatty script can fill the pipe and
            // deadlock); the result is intentionally discarded — callers only
            // consume stdout, exactly as before.
            _ = process.StandardError.ReadToEndAsync().ContinueWith(
                _ => string.Empty, TaskScheduler.Default);

            await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            return await outTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            TryKill(process);
            return string.Empty;
        }
        catch
        {
            TryKill(process);
            return string.Empty;
        }
        finally
        {
            process?.Dispose();
        }
    }

    private static void TryKill(Process? process)
    {
        try
        {
            if (process is not null && !process.HasExited)
                process.Kill(entireProcessTree: true);
        }
        catch
        {
            // Process already exited — nothing to do.
        }
    }
}
