using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

/// <summary>
/// Behavioural biometrics scoring: z-based similarity, anomaly threshold,
/// evidence requirements, and the statistics helper. Synthetic samples only —
/// no real input capture in tests.
/// </summary>
public sealed class BehavioralBiometricsTests
{
    private static BehavioralProfile TypingBaseline(double mean, double stdDev, int count)
    {
        // Deterministic samples with the requested mean/stdDev shape.
        var samples = new List<double>();
        for (var i = 0; i < count; i++)
        {
            // Alternating ±1σ around the mean.
            samples.Add(mean + (i % 2 == 0 ? stdDev : -stdDev));
        }
        return new BehavioralProfile { Keystrokes = DimensionStats.From(samples) };
    }

    private static BehavioralProfile MouseBaseline(double mean, double stdDev, int count)
    {
        var samples = new List<double>();
        for (var i = 0; i < count; i++)
        {
            samples.Add(mean + (i % 2 == 0 ? stdDev : -stdDev));
        }
        return new BehavioralProfile { Mouse = DimensionStats.From(samples) };
    }

    [Fact]
    public void IdenticalBehaviour_ScoresHigh()
    {
        var baseline = TypingBaseline(80, 15, 40);
        var current = TypingBaseline(80, 15, 40);

        var score = BehavioralScorer.Compare(baseline, current);

        Assert.True(score >= 95, $"Expected >= 95, got {score}");
        Assert.False(BehavioralScorer.IsAnomaly(score));
    }

    [Fact]
    public void WildlyDifferentTypingSpeed_IsAnAnomaly()
    {
        // Baseline 80ms/keystroke, current 400ms — many sigma away.
        var baseline = TypingBaseline(80, 15, 40);
        var current = TypingBaseline(400, 15, 40);

        var score = BehavioralScorer.Compare(baseline, current);

        Assert.True(BehavioralScorer.IsAnomaly(score), $"Expected anomaly, got {score}");
    }

    [Fact]
    public void SlightDrift_IsStillWithinTolerance()
    {
        // +1σ drift → penalty 50 → similarity ~50, above the 40 threshold.
        var baseline = TypingBaseline(100, 20, 40);
        var current = TypingBaseline(120, 20, 40);

        var score = BehavioralScorer.Compare(baseline, current);

        Assert.True(score >= BehavioralScorer.AnomalyThreshold, $"Score {score} should not be an anomaly.");
    }

    [Fact]
    public void InsufficientEvidence_ReturnsNeutral()
    {
        var baseline = TypingBaseline(80, 15, BehavioralScorer.MinBaselineSamples);
        var tooFewCurrent = TypingBaseline(400, 15, BehavioralScorer.MinCurrentSamples - 1);

        Assert.Equal(-1, BehavioralScorer.Compare(baseline, tooFewCurrent));
        Assert.Equal(-1, BehavioralScorer.Compare(null, baseline));
        Assert.Equal(-1, BehavioralScorer.Compare(baseline, null));
    }

    [Fact]
    public void CombinedDimensions_AreAveraged()
    {
        var baseline = new BehavioralProfile
        {
            Keystrokes = DimensionStats.From(Enumerable.Range(0, 40).Select(i => i % 2 == 0 ? 95.0 : 65.0).ToList()),
            Mouse = DimensionStats.From(Enumerable.Range(0, 40).Select(i => i % 2 == 0 ? 550.0 : 450.0).ToList())
        };
        // Keystrokes match exactly; mouse is far off (50 → 3000).
        var current = new BehavioralProfile
        {
            Keystrokes = DimensionStats.From(Enumerable.Range(0, 40).Select(i => i % 2 == 0 ? 95.0 : 65.0).ToList()),
            Mouse = DimensionStats.From(Enumerable.Range(0, 40).Select(_ => 3000.0).ToList())
        };

        var score = BehavioralScorer.Compare(baseline, current);

        // (100 + 0) / 2 = 50 → above threshold, but clearly degraded.
        Assert.InRange(score, 40, 60);
    }

    [Fact]
    public void Service_EnrollEvaluateAndAnomalyFlow()
    {
        var service = new BehavioralBiometricsService(Path.GetTempPath());

        // Not enough samples → enrollment refused.
        Assert.False(service.EnrollFromBuffers().Success);

        for (var i = 0; i < 60; i++)
            service.RecordTypingInterval(80 + (i % 2 == 0 ? 10 : -10));
        Assert.True(service.EnrollFromBuffers().Success);
        Assert.True(service.HasBaseline);

        // Same rhythm → no anomaly.
        for (var i = 0; i < 30; i++)
            service.RecordTypingInterval(80 + (i % 2 == 0 ? 10 : -10));
        var steady = service.EvaluateCurrent();
        Assert.True(steady >= BehavioralScorer.AnomalyThreshold, $"steady={steady}");

        // Collapse the window with a very different rhythm → anomaly fires.
        var fired = false;
        service.AnomalyDetected += (_, _) => fired = true;
        for (var i = 0; i < 60; i++)
            service.RecordTypingInterval(600);

        Assert.True(fired || BehavioralScorer.IsAnomaly(service.EvaluateCurrent()));
        service.Reset();
        Assert.False(service.HasBaseline);
    }

    [Fact]
    public void DimensionStats_ComputesMeanAndStdDev()
    {
        var stats = DimensionStats.From(new List<double> { 10, 20, 30 });
        Assert.Equal(20, stats.Mean, 3);
        Assert.Equal(10, stats.StdDev, 3); // sample stddev of {10,20,30}
        Assert.Equal(3, stats.SampleCount);
    }
}
