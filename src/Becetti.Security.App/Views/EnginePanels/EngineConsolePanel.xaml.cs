using Becetti.Security.App.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;

namespace Becetti.Security.App.Views.EnginePanels;

/// <summary>
/// Shared "real engine" analytics surface. The page provides real data through
/// <see cref="Apply"/>; every painter (sparklines, donut, trend, heat, bars,
/// gauges, table) draws only from that data. Empty sections collapse.
/// </summary>
public sealed partial class EngineConsolePanel : UserControl
{
    public event EventHandler? ActionRequested;

    public FeatureEngineModel Model { get; private set; } = new();

    public bool HasBadge => !string.IsNullOrEmpty(Model.BadgeText);
    public bool HasPills => Model.Pills.Count > 0;
    public bool HasKpis => Model.Kpis.Count > 0;
    public bool HasDonut => Model.Donut is { Slices.Count: > 0 };
    public bool HasTrend => Model.Trend is { Series.Count: > 0 } s && s.Series.Any(x => x.Points.Count > 1);
    public bool HasBars => Model.Bars.Count > 0;
    public bool HasGauges => Model.Gauges.Count > 0;
    public bool HasHeat => Model.HeatCells.Count > 0;
    public bool HasFeed => Model.Feed.Count > 0;
    public bool HasTable => Model.Table is { Rows.Count: > 0 };
    public bool HasTools => Model.Tools.Count > 0;
    public bool HasScore => Model.Score is not null;
    public bool HasScoreAction => Model.Score is { ActionText.Length: > 0 };
    public bool HasToolsOrScore => HasTools || HasScore;
    public bool HasTabs => Model.Tabs.Count > 0;
    public bool HasDonuts => Model.Donuts.Count > 0;
    public bool HasFlow => Model.FlowSteps.Count > 0;
    public bool HasAiCard => Model.AiCard is { Text.Length: > 0 };
    public bool HasAiAction => Model.AiCard is { ActionText.Length: > 0 };
    public bool HasExtraTables => Model.ExtraTables.Count > 0;

    public EngineConsolePanel()
    {
        InitializeComponent();
    }

    /// <summary>Sets the model, refreshes x:Bind, and repaints all canvas visuals.</summary>
    public void Apply(FeatureEngineModel model)
    {
        Model = model;
        Bindings.Update();
        PaintDonut();
        PaintTrend();
        PaintHeat();
        BuildTable();
    }

    // ------------------------------------------------------------------ brushes

    /// <summary>
    /// Resolves a brush by resource key with a documented, deliberate cosmetic
    /// fallback chain (key → fallback key → SteelBlue). A missing brush key must
    /// never crash rendering; the fallback is intentional best-effort for theme
    /// resources only (audit 2026-12: documented, not hidden).
    /// </summary>
    private static Brush BrushOf(string key, string fallbackKey = "PrimaryBlueBrush")
    {
        try
        {
            if (Application.Current.Resources.TryGetValue(key, out var b) && b is Brush brush)
                return brush;
        }
        catch { }
        try
        {
            if (Application.Current.Resources.TryGetValue(fallbackKey, out var b) && b is Brush brush)
                return brush;
        }
        catch { }
        return new SolidColorBrush(Colors.SteelBlue);
    }

    private static Brush KindBrush(string kind) => kind.ToLowerInvariant() switch
    {
        "critical" => BrushOf("CriticalBrush", "CriticalBrush"),
        "high" => BrushOf("MajorBrush", "WarningBrush"),
        "medium" => BrushOf("WarningBrush", "WarningBrush"),
        "low" => BrushOf("InfoBrush", "PrimaryBlueBrush"),
        "ok" => BrushOf("AccentGreenBrush", "AccentGreenBrush"),
        _ => BrushOf("TextMutedBrush", "TextMutedBrush"),
    };

    // ------------------------------------------------------------------ template handlers

    private void Pill_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is Border b && b.DataContext is EnginePill pill)
        {
            b.Background = pill.Selected
                ? BrushOf(pill.AccentKey)
                : BrushOf("CardBackgroundBrush", "PanelBackgroundBrush");
            b.BorderBrush = pill.Selected ? BrushOf(pill.AccentKey) : BrushOf("SubtleBorderColor", "GlowBorderBrush");
            b.BorderThickness = new Thickness(1);
        }
    }

    private void PillDot_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is Ellipse dot && dot.DataContext is EnginePill pill)
            dot.Fill = pill.Selected ? BrushOf("TextPrimaryBrush") : BrushOf(pill.AccentKey);
    }

    private void KpiValue_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is TextBlock t && t.DataContext is EngineKpi kpi)
            t.Foreground = BrushOf(kpi.AccentKey, "TextPrimaryBrush");
    }

    private void KpiDelta_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is TextBlock t && t.DataContext is EngineKpi kpi)
        {
            if (string.IsNullOrEmpty(kpi.DeltaText))
            {
                t.Visibility = Visibility.Collapsed;
                return;
            }
            t.Text = kpi.DeltaText;
            t.Foreground = BrushOf(kpi.DeltaUp ? "AccentGreenBrush" : "CriticalBrush", "TextMutedBrush");
        }
    }

    private void KpiSpark_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is Canvas c && c.DataContext is EngineKpi kpi)
            PaintSpark(c, kpi.Spark, BrushOf(kpi.AccentKey, "ElectricBlueBrush"));
    }

    private static void PaintSpark(Canvas c, IReadOnlyList<double> points, Brush brush)
    {
        c.Children.Clear();
        const double w = 168, h = 32;
        if (points.Count < 2)
            return;
        double min = points.Min(), max = points.Max();
        double range = Math.Max(1e-9, max - min);
        var pts = new List<Point>();
        for (int i = 0; i < points.Count; i++)
            pts.Add(new Point(i * w / (points.Count - 1), h - 2 - (points[i] - min) / range * (h - 6)));

        var fill = new Polygon
        {
            Fill = new SolidColorBrush(((SolidColorBrush)brush).Color) { Opacity = 0.18 },
            Points = new PointCollection()
        };
        foreach (var p in pts) fill.Points.Add(p);
        fill.Points.Add(new Point(w, h));
        fill.Points.Add(new Point(0, h));
        c.Children.Add(fill);

        var line = new Polyline { Stroke = brush, StrokeThickness = 1.6, Points = new PointCollection() };
        foreach (var p in pts) line.Points.Add(p);
        c.Children.Add(line);
    }

    private void SliceDot_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is Ellipse dot && dot.DataContext is EngineSlice slice)
            dot.Fill = BrushOf(slice.BrushKey);
    }

    private void BarFill_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is Border b && b.DataContext is EngineBar bar)
            b.Background = BrushOf(bar.BrushKey);
    }

    private void GaugeFill_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is Border b && b.DataContext is EngineGaugeColumn g)
            b.Background = BrushOf(g.BrushKey);
    }

    private void FeedIconBg_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is Border b && b.DataContext is EngineFeedItem item)
        {
            var brush = (SolidColorBrush)KindBrush(item.BadgeKind);
            b.Background = new SolidColorBrush(brush.Color) { Opacity = 0.16 };
        }
    }

    private void FeedIcon_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is FontIcon icon && icon.DataContext is EngineFeedItem item)
            icon.Foreground = KindBrush(item.BadgeKind);
    }

    private void FeedBadge_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is Border b && b.DataContext is EngineFeedItem item)
        {
            var brush = (SolidColorBrush)KindBrush(item.BadgeKind);
            b.Background = new SolidColorBrush(brush.Color) { Opacity = 0.16 };
            if (b.Child is TextBlock t)
            {
                t.Foreground = brush;
                if (string.IsNullOrEmpty(item.Badge))
                    b.Visibility = Visibility.Collapsed;
            }
        }
    }

    private void ToolIconBg_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is Border b && b.DataContext is EngineTool tool)
        {
            var brush = (SolidColorBrush)BrushOf(tool.AccentKey);
            b.Background = new SolidColorBrush(brush.Color) { Opacity = 0.16 };
        }
    }

    private void ToolIcon_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is FontIcon icon && icon.DataContext is EngineTool tool)
            icon.Foreground = BrushOf(tool.AccentKey);
    }

    private void ToolDot_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is Ellipse dot && dot.DataContext is EngineTool tool)
        {
            dot.Fill = tool.StatusKind switch
            {
                "ok" => BrushOf("AccentGreenBrush"),
                "warn" => BrushOf("WarningBrush"),
                "off" => BrushOf("TextMutedBrush"),
                _ => BrushOf("InfoBrush", "PrimaryBlueBrush"),
            };
        }
    }

    private void ToolStatus_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is TextBlock t && t.DataContext is EngineTool tool)
        {
            t.Foreground = tool.StatusKind switch
            {
                "ok" => BrushOf("AccentGreenBrush"),
                "warn" => BrushOf("WarningBrush"),
                "off" => BrushOf("TextMutedBrush"),
                _ => BrushOf("InfoBrush", "PrimaryBlueBrush"),
            };
        }
    }

    private void ScoreActionButton_Click(object sender, RoutedEventArgs e) => ActionRequested?.Invoke(this, EventArgs.Empty);

    // ------------------------------------------------------------------ archetype slots

    private void Tab_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is Border b && b.DataContext is EngineTab tab)
        {
            b.Background = tab.Selected
                ? BrushOf("ElectricBlueBrush")
                : BrushOf("CardBackgroundBrush", "PanelBackgroundBrush");
            b.BorderBrush = tab.Selected ? BrushOf("ElectricBlueBrush") : BrushOf("SubtleBorderColor", "GlowBorderBrush");
            b.BorderThickness = new Thickness(1);
            if (b.Content is StackPanel sp && sp.Children.Count > 0 && sp.Children[0] is TextBlock t)
                t.Foreground = tab.Selected ? BrushOf("TextPrimaryBrush") : BrushOf("TextSecondaryBrush");
        }
    }

    private void TabCountBg_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is Border b && b.DataContext is EngineTab tab)
        {
            var brush = (SolidColorBrush)BrushOf(tab.Selected ? "TextPrimaryBrush" : "ElectricBlueBrush");
            b.Background = new SolidColorBrush(brush.Color) { Opacity = tab.Selected ? 0.25 : 0.16 };
            if (b.Child is TextBlock t)
                t.Foreground = tab.Selected ? BrushOf("TextPrimaryBrush") : BrushOf("ElectricBlueBrush");
        }
    }

    private void DonutCanvas_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is Canvas c && c.DataContext is EngineDonut donut)
            PaintMiniDonut(c, donut);
    }

    private static void PaintMiniDonut(Canvas c, EngineDonut donut)
    {
        c.Children.Clear();
        const double size = 120, thickness = 15;
        double total = donut.Slices.Sum(s => Math.Max(0, s.Value));
        if (total <= 0)
            return;
        double units = Math.PI * (size - thickness) / thickness;
        double cum = 0;
        foreach (var slice in donut.Slices)
        {
            double frac = Math.Max(0, slice.Value) / total;
            if (frac <= 0)
                continue;
            var e = new Ellipse
            {
                Width = size,
                Height = size,
                Stroke = BrushOf(slice.BrushKey),
                StrokeThickness = thickness,
            };
            double dash = Math.Max(0.001, frac * units);
            e.StrokeDashArray = new DoubleCollection { dash, Math.Max(0.001, units - dash) };
            e.RenderTransform = new RotateTransform { Angle = -90 + cum * 360, CenterX = size / 2, CenterY = size / 2 };
            c.Children.Add(e);
            cum += frac;
        }
    }

    private void FlowFlag_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is Border b && b.DataContext is EngineFlowStep step)
        {
            if (string.IsNullOrEmpty(step.Flag))
            {
                b.Visibility = Visibility.Collapsed;
                return;
            }
            var brush = (SolidColorBrush)KindBrush("critical");
            b.Background = new SolidColorBrush(brush.Color) { Opacity = 0.18 };
            if (b.Child is TextBlock t)
                t.Foreground = brush;
        }
    }

    private void ExtraTable_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is not StackPanel host || host.DataContext is not EngineTable table)
            return;
        host.Children.Clear();
        BuildTableInto(host, table);
    }

    /// <summary>Builds a header grid + row borders for a table (shared by main + extra tables).</summary>
    private void BuildTableInto(StackPanel host, EngineTable table)
    {
        var header = new Grid();
        for (int c = 0; c < table.Headers.Count; c++)
            header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        for (int c = 0; c < table.Headers.Count; c++)
        {
            var t = new TextBlock
            {
                Text = table.Headers[c],
                FontSize = 10,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                Foreground = BrushOf("TextMutedBrush", "TextSecondaryBrush"),
                Margin = new Thickness(0, 0, 10, 0),
                TextTrimming = TextTrimming.CharacterEllipsis,
            };
            Grid.SetColumn(t, c);
            header.Children.Add(t);
        }
        host.Children.Add(header);

        if (table.Rows.Count == 0)
        {
            host.Children.Add(new TextBlock
            {
                Text = table.EmptyText,
                FontSize = 11,
                Foreground = BrushOf("TextMutedBrush", "TextSecondaryBrush"),
            });
            return;
        }

        foreach (var row in table.Rows)
        {
            var grid = new Grid { Margin = new Thickness(0, 3, 0, 3) };
            for (int c = 0; c < table.Headers.Count; c++)
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            for (int c = 0; c < table.Headers.Count; c++)
            {
                string text = c < row.Cells.Count ? row.Cells[c] : string.Empty;
                string? kind = c < row.CellKinds.Count ? row.CellKinds[c] : null;
                var t = new TextBlock
                {
                    Text = text,
                    FontSize = 10.5,
                    Foreground = kind is null ? BrushOf("TextSecondaryBrush", "TextPrimaryBrush") : KindBrush(kind),
                    FontWeight = kind is null ? Microsoft.UI.Text.FontWeights.Normal : Microsoft.UI.Text.FontWeights.SemiBold,
                    Margin = new Thickness(0, 0, 10, 0),
                    TextTrimming = TextTrimming.CharacterEllipsis,
                };
                Grid.SetColumn(t, c);
                grid.Children.Add(t);
            }
            host.Children.Add(new Border
            {
                Background = BrushOf("PanelBackgroundBrush", "CardBackgroundBrush"),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 4, 10, 4),
                Child = grid,
            });
        }
    }

    // ------------------------------------------------------------------ painters

    private void PaintDonut()
    {
        DonutCanvas.Children.Clear();
        if (Model.Donut is not { Slices.Count: > 0 } donut)
            return;

        const double size = 168, thickness = 21;
        double total = donut.Slices.Sum(s => Math.Max(0, s.Value));
        if (total <= 0)
            return;

        double units = Math.PI * (size - thickness) / thickness; // circumference in stroke-thickness units
        double cum = 0;
        foreach (var slice in donut.Slices)
        {
            double frac = Math.Max(0, slice.Value) / total;
            if (frac <= 0)
                continue;
            var e = new Ellipse
            {
                Width = size,
                Height = size,
                Stroke = BrushOf(slice.BrushKey),
                StrokeThickness = thickness,
            };
            double dash = Math.Max(0.001, frac * units);
            e.StrokeDashArray = new DoubleCollection { dash, Math.Max(0.001, units - dash) };
            e.RenderTransform = new RotateTransform
            {
                Angle = -90 + cum * 360,
                CenterX = size / 2,
                CenterY = size / 2,
            };
            DonutCanvas.Children.Add(e);
            cum += frac;
        }
    }

    private void TrendCanvas_SizeChanged(object sender, SizeChangedEventArgs e) => PaintTrend();

    private void PaintTrend()
    {
        TrendCanvas.Children.Clear();
        TrendLegend.Children.Clear();
        TrendXAxis.Children.Clear();
        if (Model.Trend is not { Series.Count: > 0 } trend)
            return;

        double w = TrendCanvas.ActualWidth;
        double h = TrendCanvas.ActualHeight;
        if (w < 20 || h < 20)
            return;

        foreach (var series in trend.Series)
        {
            TrendLegend.Children.Add(new StackPanel
            {
                Orientation = Orientation.Horizontal,
                Spacing = 5,
                Children =
                {
                    new Ellipse { Width = 7, Height = 7, Fill = BrushOf(series.BrushKey), VerticalAlignment = VerticalAlignment.Center },
                    new TextBlock { Text = series.Name, FontSize = 10, Foreground = BrushOf("TextMutedBrush", "TextSecondaryBrush") },
                },
            });
        }

        double max = trend.Series.SelectMany(s => s.Points).DefaultIfEmpty(1).Max();
        double min = trend.Series.SelectMany(s => s.Points).DefaultIfEmpty(0).Min();
        double range = Math.Max(1e-9, max - min);

        foreach (var series in trend.Series)
        {
            if (series.Points.Count < 2)
                continue;
            var pts = new List<Point>();
            for (int i = 0; i < series.Points.Count; i++)
                pts.Add(new Point(i * w / (series.Points.Count - 1), h - 4 - (series.Points[i] - min) / range * (h - 12)));

            if (series.Fill)
            {
                var fill = new Polygon
                {
                    Fill = new SolidColorBrush(((SolidColorBrush)BrushOf(series.BrushKey)).Color) { Opacity = 0.16 },
                    Points = new PointCollection(),
                };
                foreach (var p in pts) fill.Points.Add(p);
                fill.Points.Add(new Point(w, h));
                fill.Points.Add(new Point(0, h));
                TrendCanvas.Children.Add(fill);
            }

            var line = new Polyline { Stroke = BrushOf(series.BrushKey), StrokeThickness = 1.8, Points = new PointCollection() };
            foreach (var p in pts) line.Points.Add(p);
            TrendCanvas.Children.Add(line);
        }

        if (trend.XLabels.Count > 0)
        {
            var grid = new Grid();
            foreach (var _ in trend.XLabels)
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            for (int i = 0; i < trend.XLabels.Count; i++)
            {
                var t = new TextBlock
                {
                    Text = trend.XLabels[i],
                    FontSize = 9,
                    Foreground = BrushOf("TextMutedBrush", "TextSecondaryBrush"),
                    HorizontalAlignment = HorizontalAlignment.Center,
                };
                Grid.SetColumn(t, i);
                grid.Children.Add(t);
            }
            TrendXAxis.Children.Add(grid);
        }
    }

    private void HeatCanvas_SizeChanged(object sender, SizeChangedEventArgs e) => PaintHeat();

    private void PaintHeat()
    {
        HeatCanvas.Children.Clear();
        if (Model.HeatCells.Count == 0)
            return;

        double w = HeatCanvas.ActualWidth;
        double h = HeatCanvas.ActualHeight;
        if (w < 20 || h < 10)
            return;

        const int cols = 12;
        int rows = Math.Max(1, (int)Math.Ceiling(Model.HeatCells.Count / (double)cols));
        double cellW = w / cols;
        double cellH = h / rows;
        var baseColor = ((SolidColorBrush)BrushOf("PrimaryBlueBrush")).Color;

        for (int i = 0; i < Model.HeatCells.Count; i++)
        {
            double v = Math.Clamp(Model.HeatCells[i], 0, 1);
            var rect = new Rectangle
            {
                Width = Math.Max(1, cellW - 3),
                Height = Math.Max(1, cellH - 3),
                RadiusX = 3,
                RadiusY = 3,
                Fill = new SolidColorBrush(baseColor) { Opacity = 0.08 + 0.92 * v },
            };
            Canvas.SetLeft(rect, (i % cols) * cellW + 1.5);
            Canvas.SetTop(rect, i / cols * cellH + 1.5);
            HeatCanvas.Children.Add(rect);
        }
    }

    private void BuildTable()
    {
        TableHeaderRow.Children.Clear();
        TableHeaderRow.ColumnDefinitions.Clear();
        TableRowsHost.Children.Clear();
        TableEmptyText.Text = string.Empty;

        if (Model.Table is not { Headers.Count: > 0 } table)
            return;

        if (table.Rows.Count == 0)
        {
            TableEmptyText.Text = table.EmptyText;
            return;
        }

        for (int c = 0; c < table.Headers.Count; c++)
            TableHeaderRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        for (int c = 0; c < table.Headers.Count; c++)
        {
            var t = new TextBlock
            {
                Text = table.Headers[c],
                FontSize = 10,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                Foreground = BrushOf("TextMutedBrush", "TextSecondaryBrush"),
                Margin = new Thickness(0, 0, 10, 0),
                TextTrimming = TextTrimming.CharacterEllipsis,
            };
            Grid.SetColumn(t, c);
            TableHeaderRow.Children.Add(t);
        }

        foreach (var row in table.Rows)
        {
            var grid = new Grid { Margin = new Thickness(0, 3, 0, 3) };
            for (int c = 0; c < table.Headers.Count; c++)
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            for (int c = 0; c < table.Headers.Count; c++)
            {
                string text = c < row.Cells.Count ? row.Cells[c] : string.Empty;
                string? kind = c < row.CellKinds.Count ? row.CellKinds[c] : null;
                var t = new TextBlock
                {
                    Text = text,
                    FontSize = 10.5,
                    Foreground = kind is null ? BrushOf("TextSecondaryBrush", "TextPrimaryBrush") : KindBrush(kind),
                    FontWeight = kind is null ? Microsoft.UI.Text.FontWeights.Normal : Microsoft.UI.Text.FontWeights.SemiBold,
                    Margin = new Thickness(0, 0, 10, 0),
                    TextTrimming = TextTrimming.CharacterEllipsis,
                };
                Grid.SetColumn(t, c);
                grid.Children.Add(t);
            }

            var rowBorder = new Border
            {
                Background = BrushOf("PanelBackgroundBrush", "CardBackgroundBrush"),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 4, 10, 4),
                Child = grid,
            };
            TableRowsHost.Children.Add(rowBorder);
        }
    }
}
