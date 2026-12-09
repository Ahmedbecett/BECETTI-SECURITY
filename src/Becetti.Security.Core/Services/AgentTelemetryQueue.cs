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

    public void Enqueue(AgentTelemetryEvent telemetryEvent)
    {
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
