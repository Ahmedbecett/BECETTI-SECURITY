using System.Text.RegularExpressions;

namespace Becetti.Security.Core.Services;

/// <summary>
/// Bounded in-memory buffer of endpoint events waiting to be uploaded. When the buffer is full
/// the oldest events are dropped and counted, so an offline endpoint never grows without limit.
/// </summary>
public sealed class AgentTelemetryQueue
{
    private readonly object _gate = new();
    private readonly Queue<AgentTelemetryEvent> _events = new();

    public AgentTelemetryQueue(int capacity = 5000)
    {
        Capacity = Math.Max(1, capacity);
    }

    private static readonly Regex Sha256Pattern = new("^[0-9a-fA-F]{64}$", RegexOptions.Compiled);

    public int Capacity { get; }

    public long Dropped { get; private set; }

    public int Count
    {
        get
        {
            lock (_gate)
                return _events.Count;
        }
    }

    /// <summary>
    /// Normalizes an event to the limits the control plane enforces, so a producer can hand over
    /// whatever it has: the type, title and detail are trimmed to the server's maximum lengths
    /// and a hash that is not a SHA-256 is dropped instead of making the whole batch fail.
    /// </summary>
    public static AgentTelemetryEvent Normalize(AgentTelemetryEvent telemetryEvent)
    {
        telemetryEvent.EventType = Clip(telemetryEvent.EventType, 64);
        telemetryEvent.Severity = Clip(telemetryEvent.Severity, 16);
        telemetryEvent.Title = Clip(telemetryEvent.Title, 256);
        telemetryEvent.Detail = telemetryEvent.Detail is null ? null : Clip(telemetryEvent.Detail, 4000);
        telemetryEvent.MitreTechnique = telemetryEvent.MitreTechnique is null ? null : Clip(telemetryEvent.MitreTechnique, 16);
        telemetryEvent.DedupeKey = telemetryEvent.DedupeKey is null ? null : Clip(telemetryEvent.DedupeKey, 128);
        if (telemetryEvent.Sha256 is not null && !Sha256Pattern.IsMatch(telemetryEvent.Sha256))
            telemetryEvent.Sha256 = null;
        if (telemetryEvent.OccurredAt == default)
            telemetryEvent.OccurredAt = DateTimeOffset.UtcNow;
        return telemetryEvent;
    }

    private static string Clip(string value, int max) =>
        value.Length <= max ? value : value[..max];

    public void Enqueue(AgentTelemetryEvent telemetryEvent)
    {
        Normalize(telemetryEvent);
        lock (_gate)
        {
            while (_events.Count >= Capacity)
            {
                _events.Dequeue();
                Dropped++;
            }

            _events.Enqueue(telemetryEvent);
        }
    }

    /// <summary>Removes and returns up to <paramref name="max"/> events, oldest first.</summary>
    public IReadOnlyList<AgentTelemetryEvent> Drain(int max)
    {
        var taken = new List<AgentTelemetryEvent>(Math.Max(0, max));
        lock (_gate)
        {
            while (taken.Count < max && _events.Count > 0)
                taken.Add(_events.Dequeue());
        }

        return taken;
    }
}
