using Microsoft.UI.Xaml;

namespace Becetti.Security.App.ViewModels;

/// <summary>
/// Data model for <c>EngineConsolePanel</c> — the shared "real engine" analytics
/// surface used across feature pages (KPI strip with sparklines + deltas,
/// severity pills, donut with legend, trend chart, bar list, gauge columns,
/// feed with severity badges, tools grid, score bar, records table).
///
/// Every value comes from the page's real service data. Where a metric has no
/// real source the value is "N/A" / "No Data" — never a decorative number.
/// </summary>
public sealed class EngineKpi
{
    public string Label { get; init; } = string.Empty;
    public string Value { get; init; } = "N/A";
    /// <summary>Delta text like "↑ 16% vs previous period", or null when unknown.</summary>
    public string? DeltaText { get; init; }
    public bool DeltaUp { get; init; }
    /// <summary>Resource key of the accent brush (e.g. "CriticalBrush").</summary>
    public string AccentKey { get; init; } = "ElectricBlueBrush";
    public IReadOnlyList<double> Spark { get; init; } = Array.Empty<double>();
}

public sealed class EnginePill
{
    public string Label { get; init; } = string.Empty;
    public string Count { get; init; } = string.Empty;
    public bool Selected { get; init; }
    public string AccentKey { get; init; } = "ElectricBlueBrush";
}

public sealed class EngineSlice
{
    public string Label { get; init; } = string.Empty;
    public double Value { get; init; }
    public string BrushKey { get; init; } = "PrimaryBlueBrush";
    public string PercentText { get; init; } = string.Empty;
}

public sealed class EngineDonut
{
    public string CenterLabel { get; init; } = string.Empty;
    public string CenterValue { get; init; } = "N/A";
    public IReadOnlyList<EngineSlice> Slices { get; init; } = Array.Empty<EngineSlice>();
}

public sealed class EngineSeries
{
    public string Name { get; init; } = string.Empty;
    public string BrushKey { get; init; } = "PrimaryBlueBrush";
    public IReadOnlyList<double> Points { get; init; } = Array.Empty<double>();
    /// <summary>Fill the area under the line (stacked-area look).</summary>
    public bool Fill { get; init; } = true;
}

public sealed class EngineTrend
{
    public IReadOnlyList<EngineSeries> Series { get; init; } = Array.Empty<EngineSeries>();
    public IReadOnlyList<string> XLabels { get; init; } = Array.Empty<string>();
}

public sealed class EngineBar
{
    public string Label { get; init; } = string.Empty;
    public string ValueText { get; init; } = string.Empty;
    /// <summary>0..1 fill ratio.</summary>
    public double Ratio { get; init; }
    public string BrushKey { get; init; } = "PrimaryBlueBrush";
    public string? Badge { get; init; }

    /// <summary>Proportional column widths for converter-free XAML bar rows.</summary>
    public GridLength FillWidth => new(Math.Max(0.001, Math.Clamp(Ratio, 0, 1)), GridUnitType.Star);
    public GridLength RestWidth => new(Math.Max(0.001, 1 - Math.Clamp(Ratio, 0, 1)), GridUnitType.Star);
}

public sealed class EngineGaugeColumn
{
    public string Label { get; init; } = string.Empty;
    /// <summary>0..1 fill ratio (bottom-up column).</summary>
    public double Ratio { get; init; }
    public string BrushKey { get; init; } = "AccentGreenBrush";
    public string ValueText { get; init; } = string.Empty;

    public GridLength FillHeight => new(Math.Max(0.001, Math.Clamp(Ratio, 0, 1)), GridUnitType.Star);
    public GridLength RestHeight => new(Math.Max(0.001, 1 - Math.Clamp(Ratio, 0, 1)), GridUnitType.Star);
}

public sealed class EngineFeedItem
{
    public string IconGlyph { get; init; } = "\uE73E";
    public string Title { get; init; } = string.Empty;
    public string Subtitle { get; init; } = string.Empty;
    public string Badge { get; init; } = string.Empty;
    /// <summary>critical | high | medium | low | info | ok</summary>
    public string BadgeKind { get; init; } = "info";
    public string TimeText { get; init; } = string.Empty;
}

public sealed class EngineTableRow
{
    public IReadOnlyList<string> Cells { get; init; } = Array.Empty<string>();
    /// <summary>optional per-cell kind: critical|high|medium|low|info|ok|null (plain)</summary>
    public IReadOnlyList<string?> CellKinds { get; init; } = Array.Empty<string?>();
}

public sealed class EngineTable
{
    public IReadOnlyList<string> Headers { get; init; } = Array.Empty<string>();
    public IReadOnlyList<EngineTableRow> Rows { get; init; } = Array.Empty<EngineTableRow>();
    public string EmptyText { get; init; } = "No Data";
}

public sealed class EngineTool
{
    public string IconGlyph { get; init; } = "\uE73E";
    public string Name { get; init; } = string.Empty;
    public string Category { get; init; } = string.Empty;
    public string Status { get; init; } = "N/A";
    /// <summary>ok | info | warn | off</summary>
    public string StatusKind { get; init; } = "info";
    public string AccentKey { get; init; } = "PrimaryBlueBrush";
}

public sealed class EngineScore
{
    public string ValueText { get; init; } = "N/A";
    public string MaxText { get; init; } = string.Empty;
    public double Ratio { get; init; }
    public string Label { get; init; } = string.Empty;
    /// <summary>Analytical recommendation text — never an unverified claim.</summary>
    public string InsightText { get; init; } = string.Empty;
    public string ActionText { get; init; } = string.Empty;

    public GridLength FillWidth => new(Math.Max(0.001, Math.Clamp(Ratio, 0, 1)), GridUnitType.Star);
    public GridLength RestWidth => new(Math.Max(0.001, 1 - Math.Clamp(Ratio, 0, 1)), GridUnitType.Star);
}

/// <summary>Model of one complete engine console surface for a feature page.</summary>
public sealed class FeatureEngineModel
{
    public string Title { get; init; } = string.Empty;
    public string Subtitle { get; init; } = string.Empty;
    public string? BadgeText { get; init; }
    public IReadOnlyList<EngineKpi> Kpis { get; init; } = Array.Empty<EngineKpi>();
    public IReadOnlyList<EnginePill> Pills { get; init; } = Array.Empty<EnginePill>();
    public EngineDonut? Donut { get; init; }
    public EngineTrend? Trend { get; init; }
    public IReadOnlyList<EngineBar> Bars { get; init; } = Array.Empty<EngineBar>();
    public IReadOnlyList<EngineGaugeColumn> Gauges { get; init; } = Array.Empty<EngineGaugeColumn>();
    /// <summary>Title of the gauge-columns card (default "System Health").</summary>
    public string GaugesTitle { get; init; } = "System Health";

    /// <summary>Heat-strip cells, 0..1 intensity, painted as a grid (security-events style).</summary>
    public IReadOnlyList<double> HeatCells { get; init; } = Array.Empty<double>();
    public IReadOnlyList<EngineFeedItem> Feed { get; init; } = Array.Empty<EngineFeedItem>();
    public EngineTable? Table { get; init; }
    public IReadOnlyList<EngineTool> Tools { get; init; } = Array.Empty<EngineTool>();
    public EngineScore? Score { get; init; }

    // ---- archetype slots (reference designs A/C/D/E) ----

    /// <summary>Results tabs with counts (lookup-console style: Overview | URLs 286 | …).</summary>
    public IReadOnlyList<EngineTab> Tabs { get; init; } = Array.Empty<EngineTab>();

    /// <summary>Extra donut cards arranged in a grid (EDR style: hosts-by-OS, EPxRT, severity).</summary>
    public IReadOnlyList<EngineDonut> Donuts { get; init; } = Array.Empty<EngineDonut>();

    /// <summary>Attack-chain flow boxes with arrows (analyst-console style).</summary>
    public IReadOnlyList<EngineFlowStep> FlowSteps { get; init; } = Array.Empty<EngineFlowStep>();

    /// <summary>AI insight card — analytical recommendation only, never a claim of proof.</summary>
    public EngineAiCard? AiCard { get; init; }

    /// <summary>Additional records tables rendered under the primary table.</summary>
    public IReadOnlyList<EngineTable> ExtraTables { get; init; } = Array.Empty<EngineTable>();
}

public sealed class EngineTab
{
    public string Label { get; init; } = string.Empty;
    public string Count { get; init; } = string.Empty;
    public bool Selected { get; init; }
}

public sealed class EngineFlowStep
{
    public string IconGlyph { get; init; } = "\uE73E";
    public string Title { get; init; } = string.Empty;
    public string Subtitle { get; init; } = string.Empty;
    /// <summary>optional red-flag chip (e.g. "active"), or empty</summary>
    public string Flag { get; init; } = string.Empty;
}

public sealed class EngineAiCard
{
    public string Title { get; init; } = "AI Analyst Insights";
    public string Text { get; init; } = string.Empty;
    public string ActionText { get; init; } = string.Empty;
}
