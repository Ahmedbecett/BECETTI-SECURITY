using System.Text.Json;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>Summary statistics for one behavioural dimension.</summary>
public sealed class DimensionStats
{
    public double Mean { get; set; }
    public double StdDev { get; set; }
    public int SampleCount { get; set; }

    public static DimensionStats From(IReadOnlyList<double> samples)
    {
        if (samples.Count == 0)
            return new DimensionStats();

        var mean = 0.0;
        foreach (var s in samples)
            mean += s;
        mean /= samples.Count;

        var variance = 0.0;
        foreach (var s in samples)
            variance += (s - mean) * (s - mean);
        variance /= Math.Max(1, samples.Count - 1);

        return new DimensionStats
        {
            Mean = mean,
            StdDev = Math.Sqrt(variance),
            SampleCount = samples.Count
        };
    }
}

/// <summary>Persisted behavioural baseline of the legitimate device user.</summary>
public sealed class BehavioralProfile
{
    /// <summary>Inter-key intervals in milliseconds (typing rhythm).</summary>
    public DimensionStats? Keystrokes { get; set; }

    /// <summary>Mouse movement speeds in pixels/second.</summary>
    public DimensionStats? Mouse { get; set; }

    public DateTimeOffset UpdatedUtc { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Pure scoring logic for behavioural biometrics: compares a current window
/// of samples against the enrolled baseline using per-dimension z-scores.
/// Higher = closer to the legitimate user (0–100); -1 = not enough samples
/// to judge (never claim an anomaly without evidence).
/// </summary>
public static class BehavioralScorer
{
    /// <summary>Minimum baseline samples per dimension before judging.</summary>
    public const int MinBaselineSamples = 30;

    /// <summary>Minimum current-window samples per dimension before judging.</summary>
    public const int MinCurrentSamples = 10;

    /// <summary>Similarity below this (with enough evidence) is an anomaly.</summary>
    public const int AnomalyThreshold = 40;

    /// <summary>Points of penalty per 1.0 of absolute z-score deviation.</summary>
    public const double PenaltyPerSigma = 50.0;

    /// <summary>
    /// Scores the current window against the baseline. Dimensions present in
    /// both are averaged; dimensions without enough evidence are skipped.
    /// Returns -1 when no dimension can be judged.
    /// </summary>
    public static int Compare(BehavioralProfile? baseline, BehavioralProfile? current)
    {
        if (baseline is null || current is null)
            return -1;

        var scores = new List<double>();

        if (baseline.Keystrokes is { SampleCount: >= MinBaselineSamples } bks &&
            current.Keystrokes is { SampleCount: >= MinCurrentSamples } cks)
        {
            scores.Add(DimensionSimilarity(bks, cks));
        }

        if (baseline.Mouse is { SampleCount: >= MinBaselineSamples } bm &&
            current.Mouse is { SampleCount: >= MinCurrentSamples } cm)
        {
            scores.Add(DimensionSimilarity(bm, cm));
        }

        if (scores.Count == 0)
            return -1;

        var sum = 0.0;
        foreach (var s in scores)
            sum += s;
        return (int)Math.Round(sum / scores.Count);
    }

    /// <summary>True when there is enough evidence AND the similarity is below the threshold.</summary>
    public static bool IsAnomaly(int similarity) => similarity >= 0 && similarity < AnomalyThreshold;

    private static double DimensionSimilarity(DimensionStats baseline, DimensionStats current)
    {
        var sigma = baseline.StdDev > 0.0001 ? baseline.StdDev : Math.Max(1.0, Math.Abs(baseline.Mean) * 0.1);
        var z = Math.Abs(current.Mean - baseline.Mean) / sigma;
        var penalty = Math.Min(100.0, z * PenaltyPerSigma);
        return Math.Clamp(100.0 - penalty, 0.0, 100.0);
    }
}

/// <summary>
/// Continuous behavioural biometrics: collects typing rhythm and mouse speed
/// samples, keeps a rolling current window, and raises an anomaly event when
/// the window deviates sharply from the enrolled baseline. The capture of raw
/// input happens in the app layer (timers/keydown); this service is pure
/// statistics + persistence, so every rule is unit-testable.
/// </summary>
public interface IBehavioralBiometricsService
{
    BehavioralProfile? Baseline { get; }
    bool HasBaseline { get; }

    void RecordTypingInterval(int milliseconds);
    void RecordMouseSpeed(double pixelsPerSecond);

    /// <summary>Freezes the buffers collected so far as the enrolled baseline.</summary>
    OperationResult EnrollFromBuffers();

    /// <summary>Scores the current window; -1 = insufficient evidence.</summary>
    int EvaluateCurrent();

    /// <summary>Raised when the current window is a proven anomaly.</summary>
    event EventHandler<int>? AnomalyDetected;

    Task LoadAsync(CancellationToken ct = default);
    Task SaveAsync(CancellationToken ct = default);
    void Reset();
}

public sealed class BehavioralBiometricsService : IBehavioralBiometricsService
{
    private const int MaxBuffer = 500;
    private const int MaxWindow = 100;

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _filePath;
    private readonly List<double> _typingBuffer = new();
    private readonly List<double> _mouseBuffer = new();
    private readonly Queue<double> _typingWindow = new();
    private readonly Queue<double> _mouseWindow = new();
    private readonly object _sync = new();

    public BehavioralBiometricsService(string? dataDirectory = null)
    {
        var baseDir = dataDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "BECETTI-SECURITY");
        _filePath = Path.Combine(baseDir, "behavioral-profile.json");
    }

    public BehavioralProfile? Baseline { get; private set; }
    public bool HasBaseline => Baseline is not null;

    public event EventHandler<int>? AnomalyDetected;

    public void RecordTypingInterval(int milliseconds)
    {
        if (milliseconds <= 0 || milliseconds > 5000)
            return;

        lock (_sync)
        {
            _typingBuffer.Add(milliseconds);
            if (_typingBuffer.Count > MaxBuffer)
                _typingBuffer.RemoveAt(0);

            _typingWindow.Enqueue(milliseconds);
            while (_typingWindow.Count > MaxWindow)
                _typingWindow.Dequeue();

            EvaluateLocked();
        }
    }

    public void RecordMouseSpeed(double pixelsPerSecond)
    {
        if (pixelsPerSecond <= 0 || pixelsPerSecond > 20000)
            return;

        lock (_sync)
        {
            _mouseBuffer.Add(pixelsPerSecond);
            if (_mouseBuffer.Count > MaxBuffer)
                _mouseBuffer.RemoveAt(0);

            _mouseWindow.Enqueue(pixelsPerSecond);
            while (_mouseWindow.Count > MaxWindow)
                _mouseWindow.Dequeue();

            EvaluateLocked();
        }
    }

    public OperationResult EnrollFromBuffers()
    {
        lock (_sync)
        {
            if (_typingBuffer.Count < BehavioralScorer.MinBaselineSamples &&
                _mouseBuffer.Count < BehavioralScorer.MinBaselineSamples)
            {
                return OperationResult.Fail(
                    $"Need at least {BehavioralScorer.MinBaselineSamples} typing or mouse samples to enroll.",
                    "NOT_ENOUGH_SAMPLES");
            }

            Baseline = new BehavioralProfile
            {
                Keystrokes = _typingBuffer.Count >= BehavioralScorer.MinBaselineSamples
                    ? DimensionStats.From(_typingBuffer)
                    : null,
                Mouse = _mouseBuffer.Count >= BehavioralScorer.MinBaselineSamples
                    ? DimensionStats.From(_mouseBuffer)
                    : null,
                UpdatedUtc = DateTimeOffset.UtcNow
            };
        }

        _ = SaveAsync();
        return OperationResult.Ok("Behavioural baseline enrolled.");
    }

    public int EvaluateCurrent()
    {
        lock (_sync)
        {
            return EvaluateLocked();
        }
    }

    public async Task LoadAsync(CancellationToken ct = default)
    {
        try
        {
            if (!File.Exists(_filePath))
                return;
            var json = await File.ReadAllTextAsync(_filePath, ct).ConfigureAwait(false);
            Baseline = JsonSerializer.Deserialize<BehavioralProfile>(json, JsonOptions);
        }
        catch
        {
            Baseline = null;
        }
    }

    public async Task SaveAsync(CancellationToken ct = default)
    {
        BehavioralProfile? baseline;
        lock (_sync)
        {
            baseline = Baseline;
        }

        if (baseline is null)
            return;

        try
        {
            var dir = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);
            await File.WriteAllTextAsync(_filePath, JsonSerializer.Serialize(baseline, JsonOptions), ct).ConfigureAwait(false);
        }
        catch
        {
            // Persistence is best-effort; the in-memory baseline keeps working.
        }
    }

    public void Reset()
    {
        lock (_sync)
        {
            _typingBuffer.Clear();
            _mouseBuffer.Clear();
            _typingWindow.Clear();
            _mouseWindow.Clear();
            Baseline = null;
        }
        try
        {
            if (File.Exists(_filePath))
                File.Delete(_filePath);
        }
        catch
        {
            // Best-effort delete.
        }
    }

    /// <summary>Caller must hold <c>_sync</c>.</summary>
    private int EvaluateLocked()
    {
        if (Baseline is null)
            return -1;

        var current = new BehavioralProfile
        {
            Keystrokes = _typingWindow.Count >= BehavioralScorer.MinCurrentSamples
                ? DimensionStats.From(_typingWindow.ToList())
                : null,
            Mouse = _mouseWindow.Count >= BehavioralScorer.MinCurrentSamples
                ? DimensionStats.From(_mouseWindow.ToList())
                : null
        };

        var similarity = BehavioralScorer.Compare(Baseline, current);
        if (BehavioralScorer.IsAnomaly(similarity))
            AnomalyDetected?.Invoke(this, similarity);
        return similarity;
    }
}
