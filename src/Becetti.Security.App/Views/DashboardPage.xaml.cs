using Becetti.Security.App.ViewModels;
using Becetti.Security.Core.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Microsoft.UI.Xaml.Navigation;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;
using ShapePath = Microsoft.UI.Xaml.Shapes.Path;

namespace Becetti.Security.App.Views;

public sealed partial class DashboardPage : Page
{
    private Storyboard? _mascotFloatStoryboard;

    public DashboardViewModel ViewModel { get; }

    public DashboardPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<DashboardViewModel>();
        ViewModel.BentoLoaded += (_, _) => DispatcherQueue.TryEnqueue(PaintBento);
        ScanBarsCanvas.SizeChanged += (_, _) => PaintScanBars();
        GeoRadarCanvas.SizeChanged += (_, _) => PaintGeoRadar();
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();

        if (ViewModel.EnableAnimations)
            StartMascotFloat();
    }

    private void ScanNowButton_Click(object sender, RoutedEventArgs e) =>
        App.MainWindow?.NavigateTo("Scan", null);

    private void OpenYara_Click(object sender, RoutedEventArgs e) =>
        App.MainWindow?.NavigateTo("Yara", null);

    private void OpenEdr_Click(object sender, RoutedEventArgs e) =>
        App.MainWindow?.NavigateTo("EdrCenter", null);

    private void OpenSocAnalytics_Click(object sender, RoutedEventArgs e) =>
        App.MainWindow?.NavigateTo("SocAnalytics", null);

    private void OpenAdvancedDefense_Click(object sender, RoutedEventArgs e) =>
        App.MainWindow?.NavigateTo("AdvancedDefense", null);

    private void OpenCommandPalette_Click(object sender, RoutedEventArgs e) =>
        App.MainWindow?.OpenCommandPalette();

    // ────────────────────────────────────────────────────────────────────
    // Bento chart painting (custom SVG-style canvas — spec section 4:
    // "custom SVG Path canvas"). All geometry is computed from the real
    // numbers in the view-model; nothing is drawn from canned data.
    // ────────────────────────────────────────────────────────────────────

    private void PaintBento()
    {
        PaintScanBars();
        PaintSeverityDonut();
        PaintEngineRings();
        PaintGeoRadar();
        RadarConnectionsText.Text = string.Format(
            Localization.Get("DashRadarConnections.Text", "{0} connections"), ViewModel.RadarConnectionCount);
        RadarFeedMatchesLabel.Text = string.Format(
            Localization.Get("DashRadarFeedMatches.Text", "{0} feed matches"), ViewModel.RadarFeedMatchesText);
        RadarEmptyText.Visibility = ViewModel.RadarNodes.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        OriginsEmptyText.Visibility = ViewModel.TopOrigins.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        DetectionsEmptyText.Visibility = ViewModel.FilteredDetections.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private static LocalizationService Localization =>
        App.Services.GetRequiredService<LocalizationService>();

    private void PaintScanBars()
    {
        var canvas = ScanBarsCanvas;
        canvas.Children.Clear();
        double w = canvas.ActualWidth > 0 ? canvas.ActualWidth : 640;
        double h = canvas.Height;
        var buckets = ViewModel.ScanBuckets;
        if (buckets.Count == 0) return;

        int max = 1;
        foreach (var b in buckets)
            max = Math.Max(max, b.Scanned);

        double slot = w / buckets.Count;
        double barW = Math.Max(3, slot * 0.62);

        for (int i = 0; i < buckets.Count; i++)
        {
            var b = buckets[i];
            double x = i * slot + (slot - barW) / 2;
            double scannedH = b.Scanned * (h - 18) / max;
            double blockedH = b.Blocked * (h - 18) / max;

            var clean = new Microsoft.UI.Xaml.Shapes.Rectangle
            {
                Width = barW,
                Height = Math.Max(1, scannedH - blockedH),
                Fill = Brush("PrimaryBlueBrush"),
                RadiusX = 2,
                RadiusY = 2,
            };
            Canvas.SetLeft(clean, x);
            Canvas.SetTop(clean, h - 18 - scannedH);
            canvas.Children.Add(clean);

            if (blockedH > 0)
            {
                var blocked = new Microsoft.UI.Xaml.Shapes.Rectangle
                {
                    Width = barW,
                    Height = Math.Max(2, blockedH),
                    Fill = Brush("InfoBrush"),
                    RadiusX = 2,
                    RadiusY = 2,
                };
                Canvas.SetLeft(blocked, x);
                Canvas.SetTop(blocked, h - 18 - blockedH);
                canvas.Children.Add(blocked);
            }

            // X-axis labels: every 4th bucket keeps the axis readable.
            if (i % Math.Max(1, buckets.Count / 6) == 0)
            {
                var label = new TextBlock
                {
                    Text = b.Label,
                    FontSize = 9,
                    Foreground = Brush("TextMutedBrush"),
                };
                Canvas.SetLeft(label, Math.Max(0, x - 6));
                Canvas.SetTop(label, h - 16);
                canvas.Children.Add(label);
            }
        }
    }

    private void PaintSeverityDonut()
    {
        var canvas = SeverityDonutCanvas;
        canvas.Children.Clear();
        double size = 148, cx = size / 2, cy = size / 2, outer = 68, inner = 44;

        var slices = ViewModel.SeveritySlices;
        int total = 0;
        foreach (var s in slices) total += s.Count;

        if (total == 0)
        {
            // Honest empty state: an inert ring, not fake slices.
            var emptyRing = RingArc(cx, cy, outer, inner, 0, 359.9, Brush("SubtleBorderColor"));
            canvas.Children.Add(emptyRing);
            return;
        }

        double start = -90;
        foreach (var s in slices)
        {
            double sweep = 360.0 * s.Count / total;
            canvas.Children.Add(RingArc(cx, cy, outer, inner, start, sweep, Brush(s.BrushKey)));
            start += sweep;
        }
    }

    private void PaintEngineRings()
    {
        var canvas = EngineRingsCanvas;
        canvas.Children.Clear();
        double size = 132, cx = size / 2, cy = size / 2;

        var rings = ViewModel.EngineRings;
        double radius = 60;
        foreach (var ring in rings.Take(4))
        {
            double thickness = 9;
            double inner = radius - thickness;
            if (ring.Readiness >= 1.0)
            {
                canvas.Children.Add(RingArc(cx, cy, radius, inner, -90, 359.9, Brush("PrimaryBlueBrush")));
            }
            else
            {
                canvas.Children.Add(RingArc(cx, cy, radius, inner, -90, 359.9, Brush("SubtleBorderColor")));
            }
            radius -= thickness + 4;
            if (radius < 16) break;
        }
    }

    private void PaintGeoRadar()
    {
        var canvas = GeoRadarCanvas;
        canvas.Children.Clear();
        double w = canvas.ActualWidth > 0 ? canvas.ActualWidth : 560;
        double h = canvas.Height;

        // Subtle graticule (equirectangular reference grid).
        for (int i = 1; i < 4; i++)
        {
            var line = new Line
            {
                X1 = 0, X2 = w, Y1 = h * i / 4, Y2 = h * i / 4,
                Stroke = Brush("SubtleBorderColor"),
                StrokeThickness = 0.6,
                Opacity = 0.5,
            };
            canvas.Children.Add(line);
        }
        for (int i = 1; i < 6; i++)
        {
            var line = new Line
            {
                X1 = w * i / 6, X2 = w * i / 6, Y1 = 0, Y2 = h,
                Stroke = Brush("SubtleBorderColor"),
                StrokeThickness = 0.6,
                Opacity = 0.5,
            };
            canvas.Children.Add(line);
        }

        // The local host sits at the bottom center of the radar.
        var hostX = w / 2;
        var hostY = h - 10;

        foreach (var node in ViewModel.RadarNodes)
        {
            if (!CountryCodes.Centroids.TryGetValue(node.CountryCode, out var latLon))
                continue;
            double x = (latLon.Lon + 180) / 360.0 * w;
            double y = (90 - latLon.Lat) / 180.0 * h;

            // Connection arc: host -> node.
            var arc = new ShapePath
            {
                Stroke = node.IsThreatMatch ? Brush("CriticalBrush") : Brush("PrimaryBlueBrush"),
                StrokeThickness = node.IsThreatMatch ? 1.6 : 1.1,
                Opacity = node.IsThreatMatch ? 0.85 : 0.45,
            };
            var geometry = new PathGeometry();
            var figure = new PathFigure { StartPoint = new Point(hostX, hostY) };
            var control = new Point((hostX + x) / 2, Math.Min(hostY, y) - h * 0.22);
            figure.Segments.Add(new QuadraticBezierSegment { Point1 = control, Point2 = new Point(x, y) });
            geometry.Figures.Add(figure);
            arc.Data = geometry;
            canvas.Children.Add(arc);

            // Glowing node: outer halo + inner dot.
            double size = node.IsThreatMatch ? 12 : 9;
            var halo = new Ellipse
            {
                Width = size, Height = size,
                Fill = node.IsThreatMatch ? Brush("CriticalBrush") : Brush("ElectricBlueBrush"),
                Opacity = 0.28,
            };
            Canvas.SetLeft(halo, x - size / 2);
            Canvas.SetTop(halo, y - size / 2);
            canvas.Children.Add(halo);

            var dot = new Ellipse
            {
                Width = size * 0.48, Height = size * 0.48,
                Fill = node.IsThreatMatch ? Brush("CriticalBrush") : Brush("ElectricBlueBrush"),
            };
            Canvas.SetLeft(dot, x - size * 0.24);
            Canvas.SetTop(dot, y - size * 0.24);
            canvas.Children.Add(dot);

            var label = new TextBlock
            {
                Text = node.CountryCode,
                FontSize = 9,
                Foreground = Brush("TextSecondaryBrush"),
            };
            Canvas.SetLeft(label, x + 7);
            Canvas.SetTop(label, y - 7);
            canvas.Children.Add(label);
        }

        // Host marker.
        var host = new Ellipse
        {
            Width = 10, Height = 10,
            Fill = Brush("MinorBrush"),
        };
        Canvas.SetLeft(host, hostX - 5);
        Canvas.SetTop(host, hostY - 5);
        canvas.Children.Add(host);
    }

    /// <summary>Builds one donut/ring segment as a closed path figure.</summary>
    private static ShapePath RingArc(double cx, double cy, double outer, double inner, double startDeg, double sweepDeg, Brush fill)
    {
        double a0 = startDeg * Math.PI / 180.0;
        double a1 = (startDeg + sweepDeg) * Math.PI / 180.0;
        var outerStart = new Point(cx + outer * Math.Cos(a0), cy + outer * Math.Sin(a0));
        var outerEnd = new Point(cx + outer * Math.Cos(a1), cy + outer * Math.Sin(a1));
        var innerEnd = new Point(cx + inner * Math.Cos(a1), cy + inner * Math.Sin(a1));
        var innerStart = new Point(cx + inner * Math.Cos(a0), cy + inner * Math.Sin(a0));

        var figure = new PathFigure { StartPoint = outerStart, IsClosed = true };
        figure.Segments.Add(new ArcSegment
        {
            Point = outerEnd,
            Size = new Size(outer, outer),
            SweepDirection = SweepDirection.Clockwise,
            IsLargeArc = sweepDeg > 180,
        });
        figure.Segments.Add(new LineSegment { Point = innerEnd });
        figure.Segments.Add(new ArcSegment
        {
            Point = innerStart,
            Size = new Size(inner, inner),
            SweepDirection = SweepDirection.Counterclockwise,
            IsLargeArc = sweepDeg > 180,
        });

        var geometry = new PathGeometry();
        geometry.Figures.Add(figure);
        return new ShapePath { Data = geometry, Fill = fill };
    }

    private static Brush Brush(string key) =>
        (Brush)(Microsoft.UI.Xaml.Application.Current.Resources.TryGetValue(key, out var b)
            ? b
            : Microsoft.UI.Xaml.Application.Current.Resources["TextPrimaryBrush"]);

    // ────────────────────────────────────────────────────────────────────
    // Severity focus filters (spec: "dynamically filter the dashboard").
    // ────────────────────────────────────────────────────────────────────

    private void SeverityFilter_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string severity) return;
        ViewModel.SeverityFocus = ViewModel.SeverityFocus == severity ? null : severity;
        PaintSeverityFilterState();
    }

    private void SeverityFilterClear_Click(object sender, RoutedEventArgs e)
    {
        ViewModel.SeverityFocus = null;
        PaintSeverityFilterState();
    }

    private void PaintSeverityFilterState()
    {
        foreach (var (btn, tag) in new (Button?, string)[]
        {
            (FilterCriticalBtn, "Critical"), (FilterMajorBtn, "Major"), (FilterMinorBtn, "Minor"),
        })
        {
            if (btn is null) continue;
            bool active = ViewModel.SeverityFocus == tag;
            btn.Background = active ? Brush("PrimaryBlueBrush") : Brush("CardElevatedBrush");
            btn.BorderBrush = active ? Brush("PrimaryBlueHoverBrush") : Brush("SubtleBorderColor");
        }
    }

    // ────────────────────────────────────────────────────────────────────
    // Row quick actions — real containment only (spec row 3).
    // ────────────────────────────────────────────────────────────────────

    private async void QuickQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not LiveDetectionRow row) return;
        if (string.IsNullOrWhiteSpace(row.ExecutablePath))
        {
            ViewModel.StatusMessage = "No local file to quarantine for this row (network/lookup detections have no artifact on disk).";
            return;
        }
        try
        {
            var quarantine = App.Services.GetRequiredService<IQuarantineService>();
            var res = await quarantine.QuarantineFileAsync(row.ExecutablePath, "Dashboard",
                $"Contained from the bento detections table: {row.RuleName}", "Dashboard");
            ViewModel.StatusMessage = res.Message;
        }
        catch (Exception ex) { ViewModel.ErrorMessage = ex.Message; }
    }

    private async void QuickBlockIp_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not LiveDetectionRow row) return;
        var ip = row.RemoteIp;
        if (string.IsNullOrWhiteSpace(ip))
        {
            // The row may carry "ip:port" inside the target column.
            var target = row.TargetArtifact;
            int colon = target.IndexOf(':');
            ip = colon > 0 ? target[..colon] : target.Trim();
        }
        if (string.IsNullOrWhiteSpace(ip) || !System.Text.RegularExpressions.Regex.IsMatch(ip, @"^\d{1,3}(\.\d{1,3}){3}$"))
        {
            ViewModel.StatusMessage = "No IPv4 address on this row to block.";
            return;
        }
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "netsh",
                Arguments = $"advfirewall firewall add rule name=\"BECETTI Block {ip}\" dir=out action=block remoteip={ip} enable=yes",
                CreateNoWindow = true,
                UseShellExecute = false,
            };
            using var proc = System.Diagnostics.Process.Start(psi);
            if (proc is null) { ViewModel.ErrorMessage = "Failed to start netsh."; return; }
            await proc.WaitForExitAsync();
            ViewModel.StatusMessage = proc.ExitCode == 0
                ? $"Outbound firewall rule added for {ip}."
                : $"netsh exited with code {proc.ExitCode} (administrator rights required).";
        }
        catch (Exception ex) { ViewModel.ErrorMessage = ex.Message; }
    }

    private void QuickAskAi_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not LiveDetectionRow row) return;
        App.MainWindow?.NavigateTo("Ai",
            $"Analyze this detection and recommend response steps: rule '{row.RuleName}' (engine {row.EngineSource}) targeting '{row.TargetArtifact}'" +
            (string.IsNullOrWhiteSpace(row.MitreTag) ? "." : $" [MITRE {row.MitreTag}]."));
    }

    private void StartMascotFloat()
    {
        if (_mascotFloatStoryboard is not null)
            return;

        var animation = new DoubleAnimation
        {
            From = -6,
            To = 6,
            Duration = new Duration(TimeSpan.FromSeconds(2.2)),
            AutoReverse = true,
            RepeatBehavior = RepeatBehavior.Forever,
            EasingFunction = new SineEase { EasingMode = EasingMode.EaseInOut }
        };
        Storyboard.SetTarget(animation, MascotTransform);
        Storyboard.SetTargetProperty(animation, "Y");

        _mascotFloatStoryboard = new Storyboard();
        _mascotFloatStoryboard.Children.Add(animation);
        _mascotFloatStoryboard.Begin();
    }
}
