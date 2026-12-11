using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Becetti.Security.App.Services;
using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;
using ShapePath = Microsoft.UI.Xaml.Shapes.Path;

namespace Becetti.Security.App.Views;

/// <summary>
/// Interactive World Threat Map.
///
/// Honesty contract (no fabricated geography):
///  * outlines = real Natural Earth 110m country polygons (public domain);
///  * event points = real outbound TCP connections of THIS device, geolocated
///    by ipwho.is at COUNTRY-APPROXIMATE accuracy — an IP never proves a
///    physical location, and the UI says so;
///  * connections without coordinates are counted as “no coordinates” and
///    listed, never plotted at an invented position;
///  * severity colors are computed from real abuse.ch C2 threat-feed matches;
///  * time filters aggregate real refresh snapshots taken by this control.
/// </summary>
public sealed partial class WorldMapControl : UserControl
{
    private const double MapW = 1200;
    private const double MapH = 600;

    private sealed class CountryAgg
    {
        public string Name = string.Empty;
        public string Iso2 = string.Empty;
        public double Lon;
        public double Lat;
        public bool HasCentroid;
        public int Connections;
        public int FeedMatches;
        public int NoCoord;
        public int CoordCount;
        public DateTimeOffset LastSeen;
        public string Severity = "Informational";
        public readonly List<(string Process, string Ip, int Port, bool Threat, string Org)> Samples = new();
    }

    private sealed class Snapshot
    {
        public DateTimeOffset At;
        public readonly List<CountryAgg> Countries = new();
        public int NoCoordTotal;
        public double? LocalLat;
        public double? LocalLon;
        public string LocalCountry = string.Empty;
    }

    private readonly List<Snapshot> _history = new();
    private readonly Dictionary<string, ShapePath> _countryPaths = new(StringComparer.OrdinalIgnoreCase);
    private string _selectedCountry = string.Empty;
    private bool _mapBuilt;
    private bool _loadedOnce;

    public WorldMapControl()
    {
        InitializeComponent();
        Loaded += OnLoaded;
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (_loadedOnce) return;
        _loadedOnce = true;
        BuildBaseMap();
        await RefreshAsync();
    }

    /// <summary>Re-scan live outbound connections and redraw the map (real data).</summary>
    public async Task RefreshAsync()
    {
        MapFooterText.Text = "Scanning live outbound connections…";
        try
        {
            var radar = App.Services.GetRequiredService<IOutboundRadarService>();
            var result = await radar.ScanLiveOutboundAsync(resolveGeoIp: true);
            if (!result.Success || result.Value is null)
            {
                MapFooterText.Text = $"Live scan unavailable: {result.Message}";
                return;
            }

            var snap = new Snapshot
            {
                At = result.Value.AuditedAt,
                NoCoordTotal = 0,
                LocalLat = result.Value.LocalLatitude,
                LocalLon = result.Value.LocalLongitude,
                LocalCountry = result.Value.LocalCountry
            };

            foreach (var group in result.Value.Connections.GroupBy(c => c.Country, StringComparer.OrdinalIgnoreCase))
            {
                var agg = new CountryAgg
                {
                    Name = group.Key,
                    LastSeen = result.Value.AuditedAt
                };
                foreach (var c in group)
                {
                    agg.Connections++;
                    if (c.IsThreatFeedMatch) agg.FeedMatches++;
                    if (c.Latitude is double la && c.Longitude is double lo)
                    {
                        // centroid = running mean of real coordinates
                        agg.CoordCount++;
                        agg.Lon = agg.HasCentroid ? agg.Lon + (lo - agg.Lon) / agg.CoordCount : lo;
                        agg.Lat = agg.HasCentroid ? agg.Lat + (la - agg.Lat) / agg.CoordCount : la;
                        agg.HasCentroid = true;
                    }
                    else
                    {
                        agg.NoCoord++;
                        snap.NoCoordTotal++;
                    }
                    if (agg.Samples.Count < 6)
                        agg.Samples.Add((c.ProcessName, c.RemoteIp, c.RemotePort, c.IsThreatFeedMatch, c.Organization));
                    if (!string.IsNullOrEmpty(c.CountryCode) && agg.Iso2.Length == 0)
                        agg.Iso2 = c.CountryCode.Length == 2 ? c.CountryCode : agg.Iso2;
                }
                agg.Severity = agg.FeedMatches > 0 ? "Critical"
                    : agg.Connections >= 50 ? "Medium"
                    : agg.Connections >= 10 ? "Low"
                    : "Informational";
                if (string.IsNullOrEmpty(agg.Iso2))
                {
                    var shape = WorldGeoData.Countries.FirstOrDefault(s =>
                        string.Equals(s.Name, agg.Name, StringComparison.OrdinalIgnoreCase) ||
                        agg.Name.StartsWith(s.Name, StringComparison.OrdinalIgnoreCase));
                    if (shape is not null) agg.Iso2 = shape.Iso2;
                }
                snap.Countries.Add(agg);
            }

            _history.Add(snap);
            if (_history.Count > 64) _history.RemoveAt(0);

            MapUpdatedChip.Text = $"snapshot {snap.At:HH:mm:ss} UTC";
            RedrawOverlays();
            UpdateDetails();
            MapFooterText.Text =
                $"Data sources: live Windows TCP connections (this device, {result.Value.TotalExternalConnections} external) + ipwho.is GeoIP (country-approximate) + abuse.ch C2 feeds ({result.Value.ThreatFeedMatches} matches). No sample map data is shown.";
        }
        catch (Exception ex)
        {
            MapFooterText.Text = $"Map refresh failed: {ex.Message}";
        }
    }

    // ------------------------------------------------------------- base map --
    private void BuildBaseMap()
    {
        if (_mapBuilt) return;
        _mapBuilt = true;

        foreach (var country in WorldGeoData.Countries)
        {
            var geometry = new PathGeometry();
            foreach (var ring in country.Rings)
            {
                if (ring.Count < 3) continue;
                var figure = new PathFigure { IsClosed = true, IsFilled = true };
                var first = Project(ring[0].Lon, ring[0].Lat);
                figure.StartPoint = first;
                var segment = new PolyLineSegment();
                for (int i = 1; i < ring.Count; i++)
                {
                    var p = Project(ring[i].Lon, ring[i].Lat);
                    segment.Points.Add(p);
                }
                figure.Segments.Add(segment);
                geometry.Figures.Add(figure);
            }

            var path = new ShapePath
            {
                Data = geometry,
                Fill = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 20, 30, 46)),
                Stroke = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 42, 58, 84)),
                StrokeThickness = 0.6,
                Tag = country.Name
            };
            path.Tapped += Country_Tapped;
            _countryPaths[country.Name] = path;
            MapCanvas.Children.Add(path);
        }
    }

    private static Point Project(double lon, double lat) =>
        new((lon + 180.0) / 360.0 * MapW, (90.0 - lat) / 180.0 * MapH);

    // -------------------------------------------------------------- overlay --
    private void RedrawOverlays()
    {
        // Remove previous overlay children (keep the base country paths).
        for (int i = MapCanvas.Children.Count - 1; i >= 0; i--)
        {
            if (MapCanvas.Children[i] is ShapePath p && p.Tag is not string)
                MapCanvas.Children.RemoveAt(i);
            else if (MapCanvas.Children[i] is not ShapePath)
                MapCanvas.Children.RemoveAt(i);
        }

        foreach (var path in _countryPaths.Values)
        {
            path.Stroke = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 42, 58, 84));
            path.StrokeThickness = 0.6;
        }

        var snapshots = FilteredSnapshots();
        var merged = Merge(snapshots);
        int plotted = 0;

        // Arcs from the approximate local position to each remote centroid.
        if (snapshots.LastOrDefault() is { LocalLat: double llat, LocalLon: double llon })
        {
            var local = Project(llon, llat);
            foreach (var agg in merged.Values.Where(c => c.HasCentroid))
            {
                var remote = Project(agg.Lon, agg.Lat);
                var mid = new Point((local.X + remote.X) / 2, Math.Min(local.Y, remote.Y) - Math.Abs(local.X - remote.X) / 6 - 20);
                var figure = new PathFigure { StartPoint = local };
                figure.Segments.Add(new QuadraticBezierSegment { Point1 = mid, Point2 = remote });
                var arc = new ShapePath
                {
                    Data = new PathGeometry { Figures = { figure } },
                    Stroke = new SolidColorBrush(Windows.UI.Color.FromArgb(110, 6, 182, 212)),
                    StrokeThickness = 1.1
                };
                MapCanvas.Children.Add(arc);
            }

            var localDot = new Grid { Width = 16, Height = 16 };
            localDot.Children.Add(new Ellipse
            {
                Width = 16,
                Height = 16,
                Fill = new SolidColorBrush(Windows.UI.Color.FromArgb(60, 16, 185, 129))
            });
            localDot.Children.Add(new Ellipse
            {
                Width = 8,
                Height = 8,
                Fill = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 16, 185, 129)),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            });
            Canvas.SetLeft(localDot, local.X - 8);
            Canvas.SetTop(localDot, local.Y - 8);
            MapCanvas.Children.Add(localDot);
        }

        // Dots per country with real coordinates (never invented).
        foreach (var agg in merged.Values.OrderByDescending(c => c.Connections))
        {
            if (!agg.HasCentroid)
                continue;
            plotted++;
            var center = Project(agg.Lon, agg.Lat);
            double size = Math.Clamp(6 + Math.Sqrt(agg.Connections) * 3.2, 8, 26);
            var color = agg.Severity switch
            {
                "Critical" => Windows.UI.Color.FromArgb(255, 239, 68, 68),
                "High" => Windows.UI.Color.FromArgb(255, 249, 115, 22),
                "Medium" => Windows.UI.Color.FromArgb(255, 245, 158, 11),
                "Low" => Windows.UI.Color.FromArgb(255, 16, 185, 129),
                _ => Windows.UI.Color.FromArgb(255, 6, 182, 212)
            };

            var dot = new Grid
            {
                Width = size * 2,
                Height = size * 2,
                Tag = agg.Name,
                IsHitTestVisible = true
            };
            dot.Children.Add(new Ellipse
            {
                Width = size * 2,
                Height = size * 2,
                Fill = new SolidColorBrush(Windows.UI.Color.FromArgb(64, color.R, color.G, color.B))
            });
            dot.Children.Add(new Ellipse
            {
                Width = size,
                Height = size,
                Fill = new SolidColorBrush(color),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            });
            dot.Tapped += Country_Tapped;
            Canvas.SetLeft(dot, center.X - size);
            Canvas.SetTop(dot, center.Y - size);
            MapCanvas.Children.Add(dot);

            if (string.Equals(_selectedCountry, agg.Name, StringComparison.OrdinalIgnoreCase))
            {
                var ring = new Ellipse
                {
                    Width = size * 2.8,
                    Height = size * 2.8,
                    Stroke = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 245, 158, 11)),
                    StrokeThickness = 2
                };
                Canvas.SetLeft(ring, center.X - size * 1.4);
                Canvas.SetTop(ring, center.Y - size * 1.4);
                MapCanvas.Children.Add(ring);
            }
        }

        // Selection highlight on the country outline.
        if (_selectedCountry.Length > 0 && _countryPaths.TryGetValue(_selectedCountry, out var selected))
        {
            selected.Stroke = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 245, 158, 11));
            selected.StrokeThickness = 1.6;
        }

        var missing = merged.Values.Sum(c => c.NoCoord);
        MapCountsText.Text =
            $"{plotted} plotted point(s) · {merged.Values.Count} country/region(s) with activity · " +
            $"{missing} connection(s) with no coordinates (listed, never invented)";
    }

    private List<Snapshot> FilteredSnapshots()
    {
        int idx = TimeFilterCombo.SelectedIndex;
        var window = idx switch
        {
            1 => TimeSpan.FromHours(1),
            2 => TimeSpan.FromDays(1),
            3 => TimeSpan.FromDays(7),
            _ => TimeSpan.MaxValue
        };
        var cutoff = DateTimeOffset.UtcNow - window;
        return _history.Where(s => window == TimeSpan.MaxValue || s.At >= cutoff).ToList();
    }

    private Dictionary<string, CountryAgg> Merge(List<Snapshot> snapshots)
    {
        var merged = new Dictionary<string, CountryAgg>(StringComparer.OrdinalIgnoreCase);
        foreach (var snap in snapshots)
        {
            foreach (var agg in snap.Countries)
            {
                if (!merged.TryGetValue(agg.Name, out var m))
                {
                    m = new CountryAgg { Name = agg.Name, Iso2 = agg.Iso2 };
                    merged[agg.Name] = m;
                }
                m.Connections += agg.Connections;
                m.FeedMatches += agg.FeedMatches;
                m.NoCoord += agg.NoCoord;
                if (agg.HasCentroid && !m.HasCentroid)
                {
                    m.Lon = agg.Lon;
                    m.Lat = agg.Lat;
                    m.HasCentroid = true;
                }
                if (agg.LastSeen > m.LastSeen) m.LastSeen = agg.LastSeen;
                if (m.Iso2.Length == 0) m.Iso2 = agg.Iso2;
                foreach (var sample in agg.Samples.Where(_ => m.Samples.Count < 6))
                    m.Samples.Add(sample);
            }
        }

        // Threat-type filter.
        int threatIdx = ThreatFilterCombo.SelectedIndex;
        if (threatIdx == 1)
            foreach (var key in merged.Where(kv => kv.Value.FeedMatches == 0).Select(kv => kv.Key).ToList())
                merged.Remove(key);
        else if (threatIdx == 2)
            foreach (var key in merged.Where(kv => kv.Value.FeedMatches > 0).Select(kv => kv.Key).ToList())
                merged.Remove(key);

        // Severity filter.
        int sevIdx = SeverityFilterCombo.SelectedIndex;
        if (sevIdx > 0)
        {
            string want = SeverityFilterCombo.SelectedIndex switch { 1 => "Critical", 2 => "High", 3 => "Medium", 4 => "Low", _ => "Informational" };
            foreach (var key in merged.Keys.ToList())
            {
                var m = merged[key];
                m.Severity = m.FeedMatches > 0 ? "Critical"
                    : m.Connections >= 50 ? "Medium"
                    : m.Connections >= 10 ? "Low"
                    : "Informational";
                if (!string.Equals(m.Severity, want, StringComparison.OrdinalIgnoreCase))
                    merged.Remove(key);
            }
        }

        return merged;
    }

    // ------------------------------------------------------------ details ---
    private void UpdateDetails()
    {
        var merged = Merge(FilteredSnapshots());
        if (_selectedCountry.Length == 0 || !merged.TryGetValue(_selectedCountry, out var agg))
        {
            CountryFlagText.Text = string.Empty;
            CountryNameText.Text = merged.Count == 0 ? "No activity in this window" : "No country selected";
            CountryHintText.Text = "Click a country or a point on the map to see its real activity.";
            CountryStatsText.Text = merged.Count == 0
                ? "The filters currently hide every connection. Widen the window or reset the view."
                : string.Empty;
            return;
        }

        CountryFlagText.Text = WorldGeoData.FlagEmoji(agg.Iso2);
        CountryNameText.Text = agg.Name;
        CountryHintText.Text = agg.HasCentroid
            ? $"Plotted at approximate centroid ({agg.Lat:F0}°, {agg.Lon:F0}°) — GeoIP country-approximate, source ipwho.is."
            : "No coordinates available for this activity — NOT plotted on the map (never invented).";
        CountryStatsText.Text =
            $"Connections: {agg.Connections}\n" +
            $"Security events (abuse.ch feed matches): {agg.FeedMatches}\n" +
            $"Severity: {agg.Severity}\n" +
            $"Allowed/Blocked breakdown: N/A (no block-log source in this snapshot)\n" +
            $"Last activity (snapshot): {agg.LastSeen:yyyy-MM-dd HH:mm:ss} UTC\n" +
            $"Without coordinates: {agg.NoCoord}\n" +
            $"Data source: ipwho.is GeoIP · confidence: country-approximate\n" +
            (agg.Samples.Count == 0 ? string.Empty : "Recent: " + string.Join("\n", agg.Samples.Take(4)
                .Select(s => $"  • {s.Process} → {s.Ip}:{s.Port}{(s.Threat ? " [FEED MATCH]" : "")} ({s.Org})")));
    }

    /// <summary>Select (or clear) a country from outside — e.g. the Top Countries card.</summary>
    public void SelectCountry(string? name)
    {
        _selectedCountry = name ?? string.Empty;
        if (_mapBuilt)
        {
            RedrawOverlays();
            UpdateDetails();
        }
    }

    // --------------------------------------------------------- interaction --
    private void Country_Tapped(object sender, TappedRoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string name })
        {
            _selectedCountry = string.Equals(_selectedCountry, name, StringComparison.OrdinalIgnoreCase) ? string.Empty : name;
            RedrawOverlays();
            UpdateDetails();
            e.Handled = true;
        }
    }

    private void Filter_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (!_mapBuilt) return;
        RedrawOverlays();
        UpdateDetails();
    }

    private void ZoomIn_Click(object sender, RoutedEventArgs e) =>
        MapScroll.ChangeView(null, null, Math.Min(MapScroll.ZoomFactor * 1.25f, MapScroll.MaxZoomFactor));

    private void ZoomOut_Click(object sender, RoutedEventArgs e) =>
        MapScroll.ChangeView(null, null, Math.Max(MapScroll.ZoomFactor / 1.25f, MapScroll.MinZoomFactor));

    private void ResetView_Click(object sender, RoutedEventArgs e)
    {
        MapScroll.ChangeView(0, 0, 1.0f);
        _selectedCountry = string.Empty;
        TimeFilterCombo.SelectedIndex = 0;
        ThreatFilterCombo.SelectedIndex = 0;
        SeverityFilterCombo.SelectedIndex = 0;
        RedrawOverlays();
        UpdateDetails();
    }

    private async void Refresh_Click(object sender, RoutedEventArgs e) =>
        await RefreshAsync();
}
