using System.Diagnostics;

namespace Becetti.Security.Core.Diagnostics;

/// <summary>
/// Minimal, allocation-light logging sink for the Core library. Best-effort
/// swallows in data-collection paths must be recorded somewhere instead of
/// vanishing: every swallowed exception is traced with its concrete type and
/// message. Consumers (the app) can subscribe to <see cref="Emitted"/> to route
/// entries into their own diagnostics log.
/// </summary>
public static class CoreLog
{
    /// <summary>Raised for every recorded entry (message already formatted).</summary>
    public static event Action<string>? Emitted;

    public static void Warn(string source, Exception ex) =>
        Write($"WARN {source}: {ex.GetType().Name}: {ex.Message}");

    public static void Info(string source, string message) =>
        Write($"INFO {source}: {message}");

    private static void Write(string line)
    {
        try
        {
            Trace.WriteLine("[BECETTI-CORE] " + line);
            Emitted?.Invoke(line);
        }
        catch
        {
            // Logging must never throw — this one deliberate swallow is the
            // single documented exception to the no-silent-catch rule.
        }
    }
}
