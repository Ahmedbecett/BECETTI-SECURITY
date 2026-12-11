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
        DetectionsEmptyText.Visibility = ViewModel.FilteredDetections.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        DeviceEmptyText.Visibility = ViewModel.FilteredActiveDevices.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        DevicePageLabel.Text = ViewModel.DevicePageLabel;
    }

    private static LocalizationService Localization =>
        App.Services.GetRequiredService<LocalizationService>();

    private void PaintScanBars()
    {
        var canvas = ScanBarsCanvas;
        canvas.Children.Clear();
        double w = canvas.ActualWidth > 0 ? canvas.ActualWidth : 640;
        double h = canvas.Height;
        var buckets = ViewModel.TrafficBuckets;
        if (buckets.Count == 0) return;

        int max = 1;
        foreach (var b in buckets)
            max = Math.Max(max, Math.Max(b.Scanned, Math.Max(b.Blocked, Math.Max(b.Detections, Math.Max(b.Suspicious, b.Connections)))));

        double slot = w / buckets.Count;
        double barW = Math.Max(3, slot * 0.62);

        for (int i = 0; i < buckets.Count; i++)
        {
            var b = buckets[i];
            double x = i * slot + (slot - barW) / 2;
            double scale = (h - 18) / max;

            // Five real series stacked as segments of one column.
            var segments = new (double Value, string BrushKey)[]
            {
                (b.Scanned, "PrimaryBlueBrush"),
                (b.Blocked, "InfoBrush"),
                (b.Detections, "CriticalBrush"),
                (b.Suspicious, "MajorBrush"),
                (b.Connections, "ElectricBlueBrush"),
            };
            double yCursor = h - 18;
            var column = new StackPanel
            {
                Width = barW,
                Orientation = Orientation.Vertical,
                Spacing = 0.6,
            };
            foreach (var (value, brushKey) in segments)
            {
                if (value <= 0) continue;
                double segH = Math.Max(1.2, value * scale);
                column.Children.Add(new Microsoft.UI.Xaml.Shapes.Rectangle
                {
                    Width = barW,
                    Height = segH,
                    Fill = Brush(brushKey),
                    RadiusX = 1.5,
                    RadiusY = 1.5,
                });
            }
            Canvas.SetLeft(column, x);
            double columnHeight = column.Children.Sum(c => ((Microsoft.UI.Xaml.Shapes.Rectangle)c).Height) + Math.Max(0, column.Children.Count - 1) * column.Spacing;
            Canvas.SetTop(column, h - 18 - columnHeight);
            // Click a column → period details in TrafficDetailText.
            var captured = b;
            var hit = new Microsoft.UI.Xaml.Shapes.Rectangle
            {
                Width = barW,
                Height = h - 18,
                Fill = new SolidColorBrush(Windows.UI.Color.FromArgb(1, 255, 255, 255)),
            };
            hit.Tapped += (_, _) =>
            {
                TrafficDetailText.Text =
                    $"{captured.Label} — scanned/verified: {captured.Scanned}, blocked: {captured.Blocked}, " +
                    $"detections: {captured.Detections}, suspicious: {captured.Suspicious}, connections: {captured.Connections} " +
                    "(sources: YARA guard events, threat-intel lookups, live connection snapshots). " +
                    "Bandwidth bytes: N/A — no historical byte-counter source.";
            };
            Canvas.SetLeft(hit, x);
            Canvas.SetTop(hit, 0);
            canvas.Children.Add(column);
            canvas.Children.Add(hit);

            // X-axis labels: every Nth bucket keeps the axis readable.
            if (i % Math.Max(1, buckets.Count / 6) == 0)
            {
                var label = new TextBlock
                {
                    Text = captured.Label,
                    FontSize = 9,
                    Foreground = Brush("TextMutedBrush"),
                };
                Canvas.SetLeft(label, x - 4);
                Canvas.SetTop(label, h - 16);
                canvas.Children.Add(label);
            }
        }
    }

    // ── SOC grid interactions (cards C/E/F) ──────────────────────────────

    private void TopCountry_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: TopCountryRow row })
            WorldMap.SelectCountry(row.Country);
    }

    private void DeviceStatusFilter_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (DeviceStatusFilter?.SelectedItem is ComboBoxItem item)
            ViewModel.DeviceStatusFilter = item.Content?.ToString() ?? "All";
    }

    private void DevicePrevPage_Click(object sender, RoutedEventArgs e) => ViewModel.PrevDevicePage();

    private void DeviceNextPage_Click(object sender, RoutedEventArgs e) => ViewModel.NextDevicePage();

    private readonly HashSet<string> _selectedDevices = new(StringComparer.OrdinalIgnoreCase);

    private void DeviceSelect_Changed(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox { Tag: string name })
        {
            if (sender is CheckBox cb && cb.IsChecked == true) _selectedDevices.Add(name);
            else _selectedDevices.Remove(name);
        }
    }

    private void DeviceDetails_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string name }) return;
        var row = ViewModel.ActiveDevices.FirstOrDefault(d =>
            string.Equals(d.AssetName, name, StringComparison.OrdinalIgnoreCase));
        if (row is null) return;

        var flyout = new Flyout();
        flyout.Content = new StackPanel
        {
            Spacing = 6,
            MaxWidth = 420,
            Children =
            {
                new TextBlock { Text = row.AssetName, FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold },
                new TextBlock { Text = $"Type: {row.DeviceType} · IP: {row.IpAddress}", FontSize = 12, TextWrapping = TextWrapping.Wrap },
                new TextBlock { Text = $"Status: {row.SecurityStatus}", FontSize = 12, TextWrapping = TextWrapping.Wrap },
                new TextBlock { Text = $"Severity: {row.SeverityText} · Alerts: {row.Alerts}", FontSize = 12, TextWrapping = TextWrapping.Wrap },
                new TextBlock { Text = $"First detected: {row.FirstDetectedText} · Last active: {row.LastActiveText} · Detected (UTC): {row.TimeDetectedUtcText}", FontSize = 11, TextWrapping = TextWrapping.Wrap },
                new TextBlock { Text = $"Associated: {row.AssociatedAssets}", FontSize = 11, TextWrapping = TextWrapping.Wrap },
                new TextBlock { Text = "Source: this device (live) + LAN ICMP/ARP discovery. Geolocation of remote endpoints on the map is country-approximate.", FontSize = 10, Foreground = Brush("TextMutedBrush"), TextWrapping = TextWrapping.Wrap },
            }
        };
        flyout.ShowAt(sender as Button);
    }

    private void DeviceExportSelected_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedDevices.Count == 0)
        {
            DeviceEmptyText.Text = "Select at least one device first (checkboxes).";
            DeviceEmptyText.Visibility = Visibility.Visible;
            return;
        }
        try
        {
            var rows = ViewModel.ActiveDevices
                .Where(d => _selectedDevices.Contains(d.AssetName))
                .ToList();
            var sb = new System.Text.StringBuilder();
            sb.AppendLine("AssetName,DeviceType,IpAddress,Severity,SecurityStatus,LastActive,FirstDetected,TimeDetectedUtc,Alerts,AssociatedAssets");
            foreach (var d in rows)
                sb.AppendLine("\"" + d.AssetName + "\",\"" + d.DeviceType + "\",\"" + d.IpAddress + "\",\"" + d.SeverityText + "\",\"" + d.SecurityStatus + "\",\"" + d.LastActiveText + "\",\"" + d.FirstDetectedText + "\",\"" + d.TimeDetectedUtcText + "\"," + d.Alerts + ",\"" + d.AssociatedAssets + "\"");

            // Same real export path as the forensic ZIP: the app data folder.
            var settings = App.Services.GetRequiredService<ISettingsService>();
            var folder = System.IO.Path.Combine(settings.DataDirectory, "devices");
            System.IO.Directory.CreateDirectory(folder);
            var path = System.IO.Path.Combine(folder, "becetti-devices-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + ".csv");
            System.IO.File.WriteAllText(path, sb.ToString());
            DeviceEmptyText.Text = "Exported " + rows.Count + " device(s) to " + path;
            DeviceEmptyText.Visibility = Visibility.Visible;
        }
        catch (Exception ex)
        {
            DeviceEmptyText.Text = "Export failed: " + ex.Message;
            DeviceEmptyText.Visibility = Visibility.Visible;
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
