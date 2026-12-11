using System.Collections.ObjectModel;
using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;
using Microsoft.Extensions.DependencyInjection;

namespace Becetti.Security.App.ViewModels;

/// <summary>
/// Bento dashboard telemetry (UI/UX spec section 3). Every number on the
/// bento grid is derived from real, observed data: the real-time YARA guard
/// event window, the threat-intel lookup history, the live outbound radar
/// (real TCP connections + real IP geolocation), and the abuse.ch threat
/// feeds. Nothing on this dashboard is simulated — an empty host shows an
/// empty chart, not a pretty lie.
/// </summary>
public sealed partial class DashboardViewModel
{
    // ── Row 1: dual-series threat & scan overview ─────────────────────────
    public ObservableCollection<ScanBucket> ScanBuckets { get; } = new();

    private int _chartRangeIndex;
    public int ChartRangeIndex
    {
        get => _chartRangeIndex;
        set
        {
            if (SetProperty(ref _chartRangeIndex, value))
            {
                _ = RebuildScanBucketsAsync();
                RebuildTrafficBuckets();
                BentoLoaded?.Invoke(this, EventArgs.Empty);
            }
        }
    }

    // ── Row 1: severity & engine breakdown ────────────────────────────────
    public ObservableCollection<SeveritySlice> SeveritySlices { get; } = new();

    private string _kpiTotalScannedText = "0";
    public string KpiTotalScannedText
    {
        get => _kpiTotalScannedText;
        private set => SetProperty(ref _kpiTotalScannedText, value);
    }

    private string _kpiActiveThreatsText = "0";
    public string KpiActiveThreatsText
    {
        get => _kpiActiveThreatsText;
        private set => SetProperty(ref _kpiActiveThreatsText, value);
    }

    // ── Row 2: engine coverage rings ──────────────────────────────────────
    public ObservableCollection<EngineRing> EngineRings { get; } = new();

    // ── Row 2: live outbound GeoIP radar ──────────────────────────────────
    public ObservableCollection<RadarNode> RadarNodes { get; } = new();

    private int _radarConnectionCount;
    public int RadarConnectionCount
    {
        get => _radarConnectionCount;
        private set => SetProperty(ref _radarConnectionCount, value);
    }

    private string _radarFeedMatchesText = "0";
    public string RadarFeedMatchesText
    {
        get => _radarFeedMatchesText;
        private set => SetProperty(ref _radarFeedMatchesText, value);
    }

    // ── Row 2: top threat origins / ASN breakdown ─────────────────────────
    public ObservableCollection<OriginRow> TopOrigins { get; } = new();

    // ── Row 3: live detections table ──────────────────────────────────────
    public ObservableCollection<LiveDetectionRow> LiveDetections { get; } = new();

    private string _detectionsFilter = string.Empty;
    public string DetectionsFilter
    {
        get => _detectionsFilter;
        set
        {
            if (SetProperty(ref _detectionsFilter, value))
                ApplyDetectionsFilter();
        }
    }

    /// <summary>The rows currently visible in the table (after filtering + severity focus).</summary>
    public ObservableCollection<LiveDetectionRow> FilteredDetections { get; } = new();

    private string? _severityFocus;
    /// <summary>Severity filter chips from the Engine Coverage widget filter the whole dashboard table.</summary>
    public string? SeverityFocus
    {
        get => _severityFocus;
        set
        {
            if (SetProperty(ref _severityFocus, value))
                ApplyDetectionsFilter();
        }
    }

    public RelayCommand ExportForensicCommand { get; private set; } = null!;

    /// <summary>Raised after bento data loads so the page can repaint chart geometry.</summary>
    public event EventHandler? BentoLoaded;

    // Raw windows kept for bucket rebuilds across the range selector.
    private List<ThreatIntelScanRecord> _recentLookups = new();
    private List<RealTimeGuardEvent> _recentGuardEvents = new();
    private OutboundRadarReport? _radarReport;

    partial void InitializeBento()
    {
        ExportForensicCommand = new RelayCommand(ExportForensicAsync);
    }

    /// <summary>Called by LoadAsync after the classic dashboard values refresh.</summary>
    public async Task LoadBentoAsync()
    {
        // Real-time YARA guard window: scanned files and blocked threats.
        var folderGuard = App.Services.GetRequiredService<IRealTimeYaraGuardService>();
        _recentGuardEvents = folderGuard.RecentEvents.ToList();

        // Threat-intel lookup history: real verdicts for real targets.
        var history = App.Services.GetRequiredService<IThreatIntelHistoryService>();
        _recentLookups = (await history.ReadRecentAsync(200)).ToList();

        // Live outbound radar: real TCP connections + real IP geolocation,
        // cross-checked against the abuse.ch threat feeds inside the service.
        try
        {
            var radar = App.Services.GetRequiredService<IOutboundRadarService>();
            var res = await radar.ScanLiveOutboundAsync(resolveGeoIp: true);
            _radarReport = res.Success ? res.Value : null;
        }
        catch { _radarReport = null; }

        if (_radarReport is { } snapReport)
        {
            _connectionSnapshots.Add((snapReport.AuditedAt, snapReport.TotalExternalConnections, snapReport.ThreatFeedMatches));
            if (_connectionSnapshots.Count > 4096) _connectionSnapshots.RemoveAt(0);
        }

        await RebuildScanBucketsAsync(raise: false);
        RebuildSeveritySlices();
        RebuildEngineRings();
        RebuildRadar();
        RebuildTopOrigins();
        RebuildLiveDetections();
        ApplyDetectionsFilter();

        // SOC grid (reference cards A/B/C/E/F) — every value from real streams.
        RebuildTrafficBuckets();
        RebuildFocusedView();
        RebuildTopCountries();
        await RebuildActiveDevicesAsync();

        BentoLoaded?.Invoke(this, EventArgs.Empty);
    }

    private async Task RebuildScanBucketsAsync(bool raise = true)
    {
        var buckets = BuildBuckets(ChartRangeIndex);
        await Task.CompletedTask;

        ScanBuckets.Clear();
        foreach (var b in buckets)
            ScanBuckets.Add(b);
        if (raise) BentoLoaded?.Invoke(this, EventArgs.Empty);
    }

    private List<ScanBucket> BuildBuckets(int range)
    {
        var now = DateTimeOffset.Now;
        var buckets = new List<ScanBucket>();
        int count;
        Func<int, DateTimeOffset> startOf;
        Func<int, string> label;

        switch (range)
        {
            case 1: // Daily — last 14 days
                count = 14;
                startOf = i => now.AddDays(-i).Date;
                label = i => now.AddDays(-i).ToString("dd MMM");
                break;
            case 2: // Weekly — last 8 weeks
                count = 8;
                startOf = i => now.AddDays(-7 * i).Date;
                label = i => $"W-{i}";
                break;
            default: // Hourly — last 24 hours
                count = 24;
                startOf = i => now.AddHours(-i);
                label = i => now.AddHours(-i).ToString("HH:00");
                break;
        }

        for (int i = count - 1; i >= 0; i--)
        {
            var from = startOf(i);
            var to = range == 0 ? from.AddHours(1) : from.AddDays(1);
            int scanned = 0, blocked = 0;
            foreach (var e in _recentGuardEvents)
            {
                if (e.Timestamp >= from && e.Timestamp < to)
                {
                    scanned++;
                    if (e.ThreatDetected) blocked++;
                }
            }
            foreach (var r in _recentLookups)
            {
                if (r.Timestamp >= from && r.Timestamp < to)
                {
                    scanned++;
                    if (r.Verdict is ThreatIntelVerdict.Malicious or ThreatIntelVerdict.Suspicious) blocked++;
                }
            }
            buckets.Add(new ScanBucket { Label = label(i), Scanned = scanned, Blocked = blocked });
        }
        return buckets;
    }

    private void RebuildSeveritySlices()
    {
        // Five severity levels, counted straight from the real streams.
        // Definitions (also shown in the card): Critical = malicious intel
        // verdicts + abuse.ch C2 feed matches; High = suspicious verdicts;
        // Medium = real-time YARA guard blocks; Low = PUA-risk lookups (none
        // recorded yet unless a lookup raised one); Informational = clean
        // verified events. Levels with zero count are omitted from the donut.
        int critical = 0, high = 0, medium = 0, low = 0, informational = 0, quarantined = 0;

        foreach (var e in _recentGuardEvents)
        {
            if (e.ThreatDetected) medium++;
            else informational++;
            if (e.AutoQuarantined) quarantined++;
        }
        foreach (var r in _recentLookups)
        {
            switch (r.Verdict)
            {
                case ThreatIntelVerdict.Malicious: critical++; break;
                case ThreatIntelVerdict.Suspicious: high++; break;
                case ThreatIntelVerdict.Clean: informational++; break;
                default: low++; break;
            }
        }
        if (_radarReport is { } rep)
        {
            critical += rep.ThreatFeedMatches;
        }

        SeveritySlices.Clear();
        int sliceTotal = Math.Max(1, critical + high + medium + low + informational);
        string Pct(int n) => $"{Math.Round(100.0 * n / sliceTotal, 1)}%";
        if (critical > 0) SeveritySlices.Add(new SeveritySlice { Label = "Critical", Count = critical, BrushKey = "CriticalBrush", PercentText = Pct(critical) });
        if (high > 0) SeveritySlices.Add(new SeveritySlice { Label = "High", Count = high, BrushKey = "MajorBrush", PercentText = Pct(high) });
        if (medium > 0) SeveritySlices.Add(new SeveritySlice { Label = "Medium", Count = medium, BrushKey = "WarningBrush", PercentText = Pct(medium) });
        if (low > 0) SeveritySlices.Add(new SeveritySlice { Label = "Low", Count = low, BrushKey = "MinorBrush", PercentText = Pct(low) });
        if (informational > 0) SeveritySlices.Add(new SeveritySlice { Label = "Informational", Count = informational, BrushKey = "InfoBrush", PercentText = Pct(informational) });
        QuarantinedCount = quarantined;

        KpiTotalScannedText = (_recentGuardEvents.Count + _recentLookups.Count).ToString("N0");
        KpiActiveThreatsText = (critical + high + medium).ToString("N0");
    }

    private void RebuildEngineRings()
    {
        EngineRings.Clear();
        try
        {
            var engines = App.Services.GetRequiredService<IMultiEngineAvService>();
            var res = engines.GetEnginesStatusAsync().GetAwaiter().GetResult();
            if (res.Success && res.Value is { } list)
            {
                foreach (var e in list)
                    EngineRings.Add(new EngineRing
                    {
                        Name = e.Name,
                        Version = e.Version,
                        Readiness = e.IsInstalled ? 1.0 : 0.0,
                    });
            }
        }
        catch { /* engine probing is best-effort on non-Windows CI */ }

        var feeds = App.Services.GetService<IThreatFeedService>();
        var feedStatus = feeds?.GetStatus();
        bool feedsReady = feedStatus is not null && feedStatus.TotalIndicators > 0;
        EngineRings.Add(new EngineRing
        {
            Name = "abuse.ch Feeds",
            Version = feedsReady ? "synced" : "not synced",
            Readiness = feedsReady ? 1.0 : 0.0,
        });
    }

    private void RebuildRadar()
    {
        RadarNodes.Clear();
        var byCountry = new Dictionary<string, RadarNode>(StringComparer.OrdinalIgnoreCase);
        if (_radarReport is { } rep)
        {
            RadarConnectionCount = rep.TotalExternalConnections;
            RadarFeedMatchesText = rep.ThreatFeedMatches.ToString();
            foreach (var c in rep.Connections)
            {
                var name = string.IsNullOrWhiteSpace(c.Country) ? "Unknown" : c.Country;
                var cc = CountryCodes.CodeFor(name);
                if (!byCountry.TryGetValue(cc, out var node))
                {
                    node = new RadarNode { CountryCode = cc, Country = name, Connections = 0, IsThreatMatch = false };
                    byCountry[cc] = node;
                    RadarNodes.Add(node);
                }
                node.Connections++;
                if (c.IsThreatFeedMatch) node.IsThreatMatch = true;
            }
        }
        else
        {
            RadarConnectionCount = 0;
            RadarFeedMatchesText = "0";
        }
    }

    private void RebuildTopOrigins()
    {
        TopOrigins.Clear();
        foreach (var node in RadarNodes.OrderByDescending(n => n.Connections).Take(8))
        {
            TopOrigins.Add(new OriginRow
            {
                Country = node.Country,
                CountryCode = node.CountryCode,
                Connections = node.Connections,
                IsThreatMatch = node.IsThreatMatch,
            });
        }
        var max = TopOrigins.Count > 0 ? TopOrigins.Max(o => o.Connections) : 0;
        foreach (var row in TopOrigins)
            row.BarFraction = max == 0 ? 0 : (double)row.Connections / max;
    }

    private void RebuildLiveDetections()
    {
        LiveDetections.Clear();

        // Threat-feed C2 matches on live connections (abuse.ch: Feodo / URLhaus).
        if (_radarReport is { } rep)
        {
            foreach (var c in rep.Connections.Where(c => c.IsThreatFeedMatch))
            {
                LiveDetections.Add(new LiveDetectionRow
                {
                    SeverityLabel = "Critical",
                    SeverityBrushKey = "CriticalBrush",
                    RuleName = $"abuse.ch: {c.ThreatFeedSource} C2",
                    EngineSource = c.ThreatFeedSource.Contains("Feodo") ? "Feodo" :
                                   c.ThreatFeedSource.Contains("URLhaus") ? "URLhaus" : "abuse.ch",
                    TargetArtifact = $"{c.RemoteIp}:{c.RemotePort}",
                    RemoteIp = c.RemoteIp,
                    ExecutablePath = c.CanBlockApp ? c.ExecutablePath : null,
                    MitreTag = c.MitreTag,
                    TimestampUtc = DateTimeOffset.UtcNow,
                });
            }
        }

        // Verified malicious lookups (VirusTotal / MalwareBazaar / hash reputation).
        foreach (var r in _recentLookups.Where(r => r.Verdict == ThreatIntelVerdict.Malicious))
        {
            LiveDetections.Add(new LiveDetectionRow
            {
                SeverityLabel = "Critical",
                SeverityBrushKey = "CriticalBrush",
                RuleName = r.Sha256 is not null ? $"Malicious hash ({r.DetectionRatio})" : "Malicious indicator",
                EngineSource = "VirusTotal",
                TargetArtifact = r.TargetDisplay,
                RemoteIp = null,
                ExecutablePath = null,
                MitreTag = string.Empty,
                TimestampUtc = r.Timestamp,
            });
        }

        // Real-time YARA guard hits (local rule matches on watched folders).
        foreach (var e in _recentGuardEvents.Where(e => e.ThreatDetected))
        {
            LiveDetections.Add(new LiveDetectionRow
            {
                SeverityLabel = e.AutoQuarantined ? "Critical" : "Major",
                SeverityBrushKey = e.AutoQuarantined ? "CriticalBrush" : "MajorBrush",
                RuleName = string.IsNullOrWhiteSpace(e.MatchedRulesSummary) ? "YARA rule match" : e.MatchedRulesSummary,
                EngineSource = "YARA Guard",
                TargetArtifact = e.FilePath,
                RemoteIp = null,
                ExecutablePath = File.Exists(e.FilePath) ? e.FilePath : null,
                MitreTag = string.Empty,
                TimestampUtc = e.Timestamp,
            });
        }

        foreach (var row in LiveDetections.OrderByDescending(r => r.TimestampUtc))
            row.TimestampText = row.TimestampUtc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss");
    }

    private void ApplyDetectionsFilter()
    {
        FilteredDetections.Clear();
        var needle = (_detectionsFilter ?? string.Empty).Trim();
        foreach (var row in LiveDetections)
        {
            if (_severityFocus is not null &&
                !string.Equals(row.SeverityLabel, _severityFocus, StringComparison.OrdinalIgnoreCase))
                continue;
            if (needle.Length > 0 &&
                !(row.RuleName.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                  row.TargetArtifact.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                  row.EngineSource.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                  row.MitreTag.Contains(needle, StringComparison.OrdinalIgnoreCase)))
                continue;
            FilteredDetections.Add(row);
        }
    }

    /// <summary>
    /// Export the forensic bundle: the live detections table, the radar
    /// report and the raw guard/lookup windows as JSON in a real .zip.
    /// </summary>
    private async Task ExportForensicAsync()
    {
        try
        {
            IsBusy = true;
            var folder = Path.Combine(_settings.DataDirectory, "forensics");
            Directory.CreateDirectory(folder);
            var zipPath = Path.Combine(folder, $"becetti-forensic-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.zip");

            var payload = System.Text.Json.JsonSerializer.Serialize(new
            {
                exportedAtUtc = DateTimeOffset.UtcNow,
                host = Environment.MachineName,
                detections = FilteredDetections.Select(d => new
                {
                    severity = d.SeverityLabel,
                    rule = d.RuleName,
                    engine = d.EngineSource,
                    target = d.TargetArtifact,
                    mitre = d.MitreTag,
                    timestampUtc = d.TimestampText,
                }),
                radar = _radarReport is null ? null : new
                {
                    _radarReport.AuditedAt,
                    _radarReport.TotalExternalConnections,
                    _radarReport.UniqueCountries,
                    _radarReport.ThreatFeedMatches,
                },
            });

            using (var zip = System.IO.Compression.ZipFile.Open(zipPath, System.IO.Compression.ZipArchiveMode.Create))
            {
                var entry = zip.CreateEntry("detections.json");
                await using var stream = entry.Open();
                await using var writer = new StreamWriter(stream);
                await writer.WriteAsync(payload);
            }

            StatusMessage = $"Forensic archive exported: {zipPath}";
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Export failed: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }
}

// ── Bento chart models ──────────────────────────────────────────────────

public sealed class ScanBucket
{
    public string Label { get; init; } = string.Empty;
    public int Scanned { get; init; }
    public int Blocked { get; init; }
}

public sealed class SeveritySlice
{
    public string Label { get; init; } = string.Empty;
    public int Count { get; init; }
    public string BrushKey { get; init; } = "CriticalBrush";
    public string PercentText { get; init; } = "0%";
    public string DisplayLabel => $"{Label}   {PercentText}";
}

public sealed class EngineRing
{
    public string Name { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public double Readiness { get; init; }
}

public sealed class RadarNode
{
    public string CountryCode { get; set; } = "??";
    public string Country { get; set; } = "Unknown";
    public int Connections { get; set; }
    public bool IsThreatMatch { get; set; }
}

public sealed class OriginRow
{
    public string Country { get; init; } = "Unknown";
    public string CountryCode { get; init; } = "??";
    public int Connections { get; init; }
    public bool IsThreatMatch { get; init; }
    public double BarFraction { get; set; }
}

public sealed class LiveDetectionRow
{
    public string SeverityLabel { get; init; } = "Minor";
    public string SeverityBrushKey { get; init; } = "MinorBrush";
    public string RuleName { get; init; } = string.Empty;
    public string EngineSource { get; init; } = string.Empty;
    public string TargetArtifact { get; init; } = string.Empty;
    public string MitreTag { get; init; } = string.Empty;
    public string? RemoteIp { get; init; }
    public string? ExecutablePath { get; init; }
    public DateTimeOffset TimestampUtc { get; init; }
    public string TimestampText { get; set; } = string.Empty;
}

/// <summary>
/// Geographic reference data: ISO 3166-1 alpha-2 codes and real country
/// centroids (latitude/longitude) used to place radar nodes on the map.
/// Reference data, not telemetry — the node presence/counts are the real
/// data; these coordinates only say where a country is on the map.
/// </summary>
public static class CountryCodes
{
    private static readonly Dictionary<string, string> NameToCode = new(StringComparer.OrdinalIgnoreCase)
    {
        ["United States"] = "US", ["USA"] = "US", ["United States of America"] = "US",
        ["Germany"] = "DE", ["France"] = "FR", ["United Kingdom"] = "GB", ["Netherlands"] = "NL",
        ["Russia"] = "RU", ["China"] = "CN", ["Japan"] = "JP", ["South Korea"] = "KR",
        ["India"] = "IN", ["Brazil"] = "BR", ["Canada"] = "CA", ["Australia"] = "AU",
        ["Turkey"] = "TR", ["Iran"] = "IR", ["Israel"] = "IL", ["Saudi Arabia"] = "SA",
        ["United Arab Emirates"] = "AE", ["Egypt"] = "EG", ["Algeria"] = "DZ", ["Morocco"] = "MA",
        ["Tunisia"] = "TN", ["Libya"] = "LY", ["Nigeria"] = "NG", ["South Africa"] = "ZA",
        ["Spain"] = "ES", ["Portugal"] = "PT", ["Italy"] = "IT", ["Poland"] = "PL",
        ["Ukraine"] = "UA", ["Romania"] = "RO", ["Sweden"] = "SE", ["Norway"] = "NO",
        ["Finland"] = "FI", ["Denmark"] = "DK", ["Belgium"] = "BE", ["Austria"] = "AT",
        ["Switzerland"] = "CH", ["Greece"] = "GR", ["Czechia"] = "CZ", ["Czech Republic"] = "CZ",
        ["Hungary"] = "HU", ["Ireland"] = "IE", ["Mexico"] = "MX", ["Argentina"] = "AR",
        ["Colombia"] = "CO", ["Chile"] = "CL", ["Vietnam"] = "VN", ["Thailand"] = "TH",
        ["Indonesia"] = "ID", ["Malaysia"] = "MY", ["Singapore"] = "SG", ["Philippines"] = "PH",
        ["Pakistan"] = "PK", ["Bangladesh"] = "BD", ["Kazakhstan"] = "KZ",
    };

    public static string CodeFor(string countryName) =>
        NameToCode.TryGetValue(countryName ?? string.Empty, out var code) ? code : "??";

    /// <summary>Real country centroids (lat, lon) for the equirectangular radar map.</summary>
    public static readonly Dictionary<string, (double Lat, double Lon)> Centroids = new(StringComparer.OrdinalIgnoreCase)
    {
        ["US"] = (39.8, -98.6), ["CA"] = (56.1, -106.3), ["MX"] = (23.6, -102.6),
        ["BR"] = (-14.2, -51.9), ["AR"] = (-38.4, -63.6), ["CO"] = (4.6, -74.3), ["CL"] = (-35.7, -71.5),
        ["GB"] = (55.4, -3.4), ["IE"] = (53.4, -8.2), ["FR"] = (46.2, 2.2), ["DE"] = (51.2, 10.5),
        ["NL"] = (52.1, 5.3), ["BE"] = (50.5, 4.5), ["ES"] = (40.4, -3.7), ["PT"] = (39.4, -8.2),
        ["IT"] = (41.9, 12.6), ["CH"] = (46.8, 8.2), ["AT"] = (47.5, 14.6), ["PL"] = (51.9, 19.1),
        ["CZ"] = (49.8, 15.5), ["HU"] = (47.2, 19.5), ["RO"] = (45.9, 25.0), ["GR"] = (39.1, 21.8),
        ["SE"] = (60.1, 18.6), ["NO"] = (60.5, 8.5), ["FI"] = (61.9, 25.7), ["DK"] = (56.3, 9.5),
        ["UA"] = (48.4, 31.2), ["RU"] = (61.5, 105.3), ["TR"] = (38.9, 35.2), ["KZ"] = (48.0, 66.9),
        ["IR"] = (32.4, 53.7), ["IL"] = (31.0, 34.9), ["SA"] = (23.9, 45.1), ["AE"] = (23.4, 53.8),
        ["EG"] = (26.8, 30.8), ["DZ"] = (28.0, 1.7), ["MA"] = (31.8, -7.1), ["TN"] = (33.9, 9.6),
        ["LY"] = (26.3, 17.2), ["NG"] = (9.1, 8.7), ["ZA"] = (-30.6, 22.9),
        ["CN"] = (35.9, 104.2), ["JP"] = (36.2, 138.3), ["KR"] = (35.9, 127.8), ["IN"] = (20.6, 79.0),
        ["PK"] = (30.4, 69.3), ["BD"] = (23.7, 90.4), ["VN"] = (14.1, 108.3), ["TH"] = (15.9, 100.9),
        ["ID"] = (-0.8, 113.9), ["MY"] = (4.2, 101.9), ["SG"] = (1.35, 103.8), ["PH"] = (12.9, 121.8),
        ["AU"] = (-25.3, 133.8),
    };
}
