using System.Diagnostics;
using System.IO;

namespace Becetti.Security.App.Helpers;

/// <summary>
/// The one place the WinUI shell writes non-fatal failures to.
///
/// The 2026-12 audit found 30 empty <c>catch { }</c> blocks in the App project: a
/// failing tray icon, a rejected title bar, a settings save that silently did not
/// happen all looked identical to success. Nothing here changes control flow - the
/// app still degrades gracefully - but every swallowed failure now lands in the
/// debugger, in <see cref="Trace"/>, and in a rolling diagnostic file next to the
/// user's data so a support report can name it.
/// </summary>
public static class AppLog
{
    private const long MaxBytes = 2 * 1024 * 1024;
    private static readonly object Gate = new();

    /// <summary>Directory the app writes diagnostics to; null until resolved.</summary>
    public static string? DiagnosticsDirectory { get; set; }

    public static void Warning(string source, Exception ex) =>
        Write("WARN", source, $"{ex.GetType().Name}: {ex.Message}");

    public static void Info(string source, string message) => Write("INFO", source, message);

    public static void Error(string source, Exception ex) =>
        Write("ERROR", source, ex.ToString());

    private static void Write(string level, string source, string message)
    {
        var line = $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss.fff zzz} [{level}] {source}: {message}";
        Debug.WriteLine(line);
        Trace.WriteLine(line);

        var dir = DiagnosticsDirectory;
        if (string.IsNullOrWhiteSpace(dir))
            return;

        try
        {
            lock (Gate)
            {
                Directory.CreateDirectory(dir);
                var path = Path.Combine(dir, "diagnostics.log");
                if (File.Exists(path) && new FileInfo(path).Length > MaxBytes)
                    File.Move(path, Path.Combine(dir, "diagnostics.prev.log"), overwrite: true);
                File.AppendAllText(path, line + Environment.NewLine);
            }
        }
        catch (Exception logFailure) when (logFailure is IOException or UnauthorizedAccessException)
        {
            // A diagnostics log that cannot be written must never break the caller. There
            // is nowhere left to report it to except the debugger, which the two writes
            // above already did.
            Debug.WriteLine($"[AppLog] could not persist the previous message: {logFailure.Message}");
        }
    }
}
