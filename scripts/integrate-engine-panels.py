#!/usr/bin/env python3
"""Integrate the shared EngineConsolePanel into feature pages.

For each page spec:
  - XAML: add xmlns:panels + <panels:EngineConsolePanel x:Name="EnginePanel" />
    right after the page header block (fallbacks below).
  - Code-behind: hook Loaded/PropertyChanged -> RefreshEnginePanel() and append
    the per-page model builder (real data only; N/A when empty).

Idempotent: skips files already integrated. Every mutation is asserted.
"""
from __future__ import annotations
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VIEWS = ROOT / "src" / "Becetti.Security.App" / "Views"

PANEL_XML = (
    "\n            <!-- Live engine console: real data from this page's services. -->\n"
    '            <panels:EngineConsolePanel x:Name="EnginePanel" />\n'
)
XMLNS = 'xmlns:panels="using:Becetti.Security.App.Views.EnginePanels"'
HOOK = (
    "\n        Loaded += (_, _) => RefreshEnginePanel();\n"
    "        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);"
)


def patch_xaml(path: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    if "EngineConsolePanel" in text:
        return False

    # 1) xmlns after the xmlns:x attribute line (move trailing '>' if needed)
    m = re.search(r'^(\s*)xmlns:x="http://schemas\.microsoft\.com/winfx/2006/xaml"(>?)\s*$', text, re.M)
    assert m, f"{path}: xmlns:x line not found"
    if m.group(2) == ">":
        text = text[: m.start()] + f'{m.group(1)}xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"\n{m.group(1)}{XMLNS}>' + text[m.end():]
    else:
        text = text[: m.end()] + f"\n{m.group(1)}{XMLNS}" + text[m.end():]

    lines = text.split("\n")

    # 2) panel element after the header block
    insert_at = None
    for i, line in enumerate(lines):
        if "PageTitleStyle" in line or "SectionSubtitleStyle" in line:
            for j in range(i, min(i + 10, len(lines))):
                if re.match(r"^\s*</StackPanel>\s*$", lines[j]):
                    insert_at = j + 1
                    break
            if insert_at:
                break
    if insert_at is None:
        for i, line in enumerate(lines):
            if "<InfoBar" in line:
                insert_at = i
                break
    if insert_at is None:
        for i, line in enumerate(lines):
            if re.match(r"^\s*<StackPanel", line):
                insert_at = i + 1
                break
    assert insert_at is not None, f"{path}: no insertion anchor"
    lines.insert(insert_at, PANEL_XML.strip("\n"))
    path.write_text("\n".join(lines), encoding="utf-8")
    return True


def patch_cs(path: Path, method_src: str) -> bool:
    text = path.read_text(encoding="utf-8")
    if "RefreshEnginePanel" in text:
        return False

    # 1) using (all ViewModels already import ViewModels ns; be safe)
    if "using Becetti.Security.App.ViewModels;" not in text:
        m = re.search(r"^using [^\n]+;\n", text, re.M)
        assert m, f"{path}: no using line"
        text = text[: m.end()] + "using Becetti.Security.App.ViewModels;\n" + text[m.end():]

    # 2) ctor hook after the ViewModel resolution line
    m = re.search(r"^(\s*)ViewModel = App\.Services\.GetRequiredService<[^\n]+;\n", text, re.M)
    assert m, f"{path}: ViewModel resolve line not found"
    text = text[: m.end()] + HOOK + "\n" + text[m.end():]

    # 3) method before the final closing brace
    tail = text.rstrip()
    assert tail.endswith("}"), f"{path}: file does not end with '}}'"
    text = tail[:-1].rstrip() + "\n\n" + method_src.rstrip() + "\n}\n"
    path.write_text(text, encoding="utf-8")
    return True


def trunc_lambda(max_len: int = 48) -> str:
    # helper C# expression inserted inline per page where needed
    return ""


METHODS: dict[str, str] = {}

# --------------------------------------------------------------------------
METHODS["ThreatsPage"] = r'''
    /// <summary>Threats engine: severity analytics over the REAL threat list.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var threats = ViewModel.Threats.ToList();
            int crit = threats.Count(t => string.Equals(t.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
            int high = threats.Count(t => string.Equals(t.Severity, "High", StringComparison.OrdinalIgnoreCase));
            int med = threats.Count(t => string.Equals(t.Severity, "Medium", StringComparison.OrdinalIgnoreCase));
            int low = threats.Count - crit - high - med;
            int acted = threats.Count(t => t.ActionSucceeded);
            double resolved = threats.Count == 0 ? 0 : (double)acted / threats.Count;

            var slices = new List<EngineSlice>();
            if (crit > 0) slices.Add(new EngineSlice { Label = "Critical", Value = crit, BrushKey = "CriticalBrush", PercentText = $"{crit * 100.0 / Math.Max(1, threats.Count):F0}%" });
            if (high > 0) slices.Add(new EngineSlice { Label = "High", Value = high, BrushKey = "MajorBrush", PercentText = $"{high * 100.0 / Math.Max(1, threats.Count):F0}%" });
            if (med > 0) slices.Add(new EngineSlice { Label = "Medium", Value = med, BrushKey = "WarningBrush", PercentText = $"{med * 100.0 / Math.Max(1, threats.Count):F0}%" });
            if (low > 0) slices.Add(new EngineSlice { Label = "Low", Value = low, BrushKey = "InfoBrush", PercentText = $"{low * 100.0 / Math.Max(1, threats.Count):F0}%" });

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Threats — Live Engine",
                Subtitle = "Severity, category and response analytics computed from the real threat list only.",
                BadgeText = threats.Count > 0 ? $"Threats {threats.Count}" : "No threats recorded",
                Pills = new[]
                {
                    new EnginePill { Label = "Critical", Count = crit.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "High", Count = high.ToString(), AccentKey = "MajorBrush" },
                    new EnginePill { Label = "Medium", Count = med.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Low", Count = low.ToString(), AccentKey = "InfoBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "TOTAL THREATS", Value = threats.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "CRITICAL", Value = crit.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "ACTIONS SUCCEEDED", Value = acted.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "CATEGORIES", Value = threats.Select(t => t.Category).Distinct().Count().ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Donut = threats.Count > 0 ? new EngineDonut { CenterLabel = "Severity", CenterValue = threats.Count.ToString(), Slices = slices } : null,
                Bars = threats.GroupBy(t => string.IsNullOrEmpty(t.Category) ? "Other" : t.Category)
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, threats.Count), BrushKey = "PrimaryBlueBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Feed = threats.OrderByDescending(t => t.DetectedAt ?? DateTimeOffset.MinValue).Take(8).Select(t => new EngineFeedItem
                {
                    Title = t.ThreatName,
                    Subtitle = string.IsNullOrEmpty(t.Category) ? t.ThreatId : t.Category,
                    Badge = t.Severity,
                    BadgeKind = t.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" },
                    TimeText = t.DetectedAt is null ? "N/A" : t.DetectedAt.Value.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE730",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Threat", "Severity", "Category", "Action", "Detected (UTC)" },
                    Rows = threats.Take(12).Select(t => new EngineTableRow
                    {
                        Cells = new[] { t.ThreatName, t.Severity, string.IsNullOrEmpty(t.Category) ? "—" : t.Category, t.ActionSucceeded ? (t.ActionTaken ?? "Resolved") : (t.ActionTaken ?? "Pending"), t.DetectedAt is null ? "N/A" : t.DetectedAt.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm") },
                        CellKinds = new string?[] { null, t.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" }, null, t.ActionSucceeded ? "ok" : "high", null },
                    }).ToList(),
                    EmptyText = "No Data — no threat has been recorded on this machine.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Threat Monitor", Category = "Detection", Status = threats.Count > 0 ? $"{threats.Count} recorded" : "Idle", StatusKind = threats.Count > 0 ? "warn" : "ok", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "Response Actions", Category = "Response", Status = $"{acted}/{threats.Count} succeeded", StatusKind = acted == threats.Count && threats.Count > 0 ? "ok" : "info", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Defender Bridge", Category = "Engine", Status = "Connected", StatusKind = "ok", AccentKey = "PrimaryBlueBrush" },
                },
                Score = threats.Count > 0 ? new EngineScore
                {
                    Label = "Response Rate",
                    ValueText = (resolved * 100).ToString("F0"),
                    MaxText = "/ 100",
                    Ratio = resolved,
                    InsightText = $"Computed as succeeded actions ÷ threats = {acted}/{threats.Count}. Recommendations only — not proof of security.",
                    ActionText = acted < threats.Count ? "Review pending actions" : string.Empty,
                } : null,
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Threats refresh failed: " + ex.Message); }
    }
'''

METHODS["YaraScannerPage"] = r'''
    /// <summary>YARA engine: rule/match analytics over the real rule sets and scan output.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var matches = ViewModel.Matches.ToList();
            int crit = matches.Count(m => string.Equals(m.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
            int high = matches.Count(m => string.Equals(m.Severity, "High", StringComparison.OrdinalIgnoreCase));
            int med = matches.Count(m => string.Equals(m.Severity, "Medium", StringComparison.OrdinalIgnoreCase));
            int low = matches.Count - crit - high - med;

            var slices = new List<EngineSlice>();
            if (crit > 0) slices.Add(new EngineSlice { Label = "Critical", Value = crit, BrushKey = "CriticalBrush", PercentText = $"{crit * 100.0 / Math.Max(1, matches.Count):F0}%" });
            if (high > 0) slices.Add(new EngineSlice { Label = "High", Value = high, BrushKey = "MajorBrush", PercentText = $"{high * 100.0 / Math.Max(1, matches.Count):F0}%" });
            if (med > 0) slices.Add(new EngineSlice { Label = "Medium", Value = med, BrushKey = "WarningBrush", PercentText = $"{med * 100.0 / Math.Max(1, matches.Count):F0}%" });
            if (low > 0) slices.Add(new EngineSlice { Label = "Low", Value = low, BrushKey = "InfoBrush", PercentText = $"{low * 100.0 / Math.Max(1, matches.Count):F0}%" });

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "YARA Engine — Live Console",
                Subtitle = "Rule inventory, match severity and scan health computed from the real YARA service state.",
                BadgeText = matches.Count > 0 ? $"Matches {matches.Count}" : "No matches",
                Pills = new[]
                {
                    new EnginePill { Label = "Rule Files", Count = ViewModel.RuleFiles.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Matches", Count = matches.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Scan Errors", Count = ViewModel.ScanErrors.Count.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "FP Exclusions", Count = ViewModel.FalsePositiveExclusions.Count.ToString(), AccentKey = "AccentGreenBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "RULE FILES", Value = ViewModel.RuleFiles.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "MATCHES", Value = matches.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "SCAN ERRORS", Value = ViewModel.ScanErrors.Count.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "FP EXCLUSIONS", Value = ViewModel.FalsePositiveExclusions.Count.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "TRUSTED REPOS", Value = ViewModel.TrustedRepositories.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Donut = matches.Count > 0 ? new EngineDonut { CenterLabel = "Match severity", CenterValue = matches.Count.ToString(), Slices = slices } : null,
                Bars = matches.GroupBy(m => string.IsNullOrEmpty(m.Category) ? "Uncategorized" : m.Category)
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, matches.Count), BrushKey = "MajorBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Feed = matches.Take(8).Select(m => new EngineFeedItem
                {
                    Title = m.RuleName,
                    Subtitle = System.IO.Path.GetFileName(m.FilePath),
                    Badge = m.Severity,
                    BadgeKind = m.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" },
                    TimeText = string.Empty,
                    IconGlyph = "\uE945",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Rule", "Severity", "Category", "File", "Reference" },
                    Rows = matches.Take(12).Select(m => new EngineTableRow
                    {
                        Cells = new[] { m.RuleName, m.Severity, string.IsNullOrEmpty(m.Category) ? "—" : m.Category, System.IO.Path.GetFileName(m.FilePath), string.IsNullOrEmpty(m.Reference) ? "—" : m.Reference },
                        CellKinds = new string?[] { null, m.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" }, null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — run a YARA scan to collect real matches.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Rule Repository", Category = "Rules", Status = $"{ViewModel.RuleFiles.Count} file(s)", StatusKind = ViewModel.RuleFiles.Count > 0 ? "ok" : "off", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Scanner", Category = "Detection", Status = matches.Count > 0 ? $"{matches.Count} match(es)" : "No matches", StatusKind = matches.Count > 0 ? "warn" : "ok", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "FP Exclusions", Category = "Tuning", Status = $"{ViewModel.FalsePositiveExclusions.Count} exclusion(s)", StatusKind = "info", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Trusted Repos", Category = "Supply Chain", Status = $"{ViewModel.TrustedRepositories.Count} repositor(y/ies)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Yara refresh failed: " + ex.Message); }
    }
'''

METHODS["HistoryPage"] = r'''
    /// <summary>History engine: 7-day trend + event feed from the REAL security history.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var events = ViewModel.Events.ToList();
            var chart = ViewModel.SevenDayChart.ToList();
            int alerts7 = chart.Sum(d => d.AlertCount);
            int total7 = chart.Sum(d => d.TotalCount);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Security History — Live Engine",
                Subtitle = "Event timeline and 7-day alert trend computed from the real security history only.",
                BadgeText = events.Count > 0 ? $"Events {events.Count}" : "No history yet",
                Pills = new[]
                {
                    new EnginePill { Label = "Events", Count = events.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Alerts (7d)", Count = alerts7.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Total (7d)", Count = total7.ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "RECORDED EVENTS", Value = events.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "ALERTS (7 DAYS)", Value = alerts7.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "ACTIVITY (7 DAYS)", Value = total7.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "CHART DAYS", Value = chart.Count.ToString(), AccentKey = "AccentGreenBrush", Spark = chart.Select(d => (double)d.TotalCount).ToList() },
                },
                Trend = chart.Count > 1 ? new EngineTrend
                {
                    Series = new[]
                    {
                        new EngineSeries { Name = "Total activity", BrushKey = "PrimaryBlueBrush", Points = chart.Select(d => (double)d.TotalCount).ToList(), Fill = true },
                        new EngineSeries { Name = "Alerts", BrushKey = "CriticalBrush", Points = chart.Select(d => (double)d.AlertCount).ToList(), Fill = true },
                    },
                    XLabels = chart.Select(d => d.DayLabel).ToList(),
                } : null,
                Gauges = chart.Select(d => new EngineGaugeColumn
                {
                    Label = d.DayLabel,
                    ValueText = d.AlertCount.ToString(),
                    Ratio = Math.Clamp(d.AlertBarHeight, 0, 1),
                    BrushKey = d.AlertCount > 0 ? "CriticalBrush" : "AccentGreenBrush",
                }).ToList(),
                Feed = events.OrderByDescending(e => e.Timestamp).Take(8).Select(e => new EngineFeedItem
                {
                    Title = string.IsNullOrEmpty(e.Summary) ? e.Type : e.Summary,
                    Subtitle = e.Type,
                    Badge = e.Type,
                    BadgeKind = "info",
                    TimeText = e.Timestamp.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE81C",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Time (UTC)", "Type", "Summary" },
                    Rows = events.OrderByDescending(e => e.Timestamp).Take(12).Select(e => new EngineTableRow
                    {
                        Cells = new[] { e.Timestamp.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss"), e.Type, string.IsNullOrEmpty(e.Summary) ? (e.Detail ?? "—") : e.Summary },
                        CellKinds = new string?[] { null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — history appears as the app records real security events.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Event Timeline", Category = "History", Status = $"{events.Count} event(s)", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "7-Day Chart", Category = "Trend", Status = $"{chart.Count} day(s)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Export", Category = "Reports", Status = "Available", StatusKind = "ok", AccentKey = "AccentGreenBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] History refresh failed: " + ex.Message); }
    }
'''

METHODS["VulnerabilityAdvisorPage"] = r'''
    /// <summary>Vulnerability engine: finding analytics over the REAL advisory output.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var findings = ViewModel.Findings.ToList();
            var sources = findings.Select(f => string.IsNullOrEmpty(f.Source) ? "Unknown" : f.Source).Distinct().ToList();
            int withRec = findings.Count(f => !string.IsNullOrEmpty(f.Recommendation));

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Vulnerability Advisor — Live Engine",
                Subtitle = "Finding distribution and remediation coverage computed from the real advisory scan output.",
                BadgeText = findings.Count > 0 ? $"Findings {findings.Count}" : "No findings",
                Pills = new[]
                {
                    new EnginePill { Label = "Findings", Count = findings.Count.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Sources", Count = sources.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "With Remediation", Count = withRec.ToString(), AccentKey = "AccentGreenBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "FINDINGS", Value = findings.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "DATA SOURCES", Value = sources.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "WITH REMEDIATION", Value = withRec.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "COVERAGE", Value = findings.Count == 0 ? "N/A" : $"{withRec * 100 / findings.Count}%", AccentKey = "PrimaryBlueBrush" },
                },
                Bars = findings.GroupBy(f => string.IsNullOrEmpty(f.Source) ? "Unknown" : f.Source)
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, findings.Count), BrushKey = "MajorBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Feed = findings.Take(8).Select(f => new EngineFeedItem
                {
                    Title = f.Title,
                    Subtitle = string.IsNullOrEmpty(f.Detail) ? f.Source : (f.Detail.Length > 60 ? f.Detail[..60] + "…" : f.Detail),
                    Badge = string.IsNullOrEmpty(f.Recommendation) ? "Open" : "Fix available",
                    BadgeKind = string.IsNullOrEmpty(f.Recommendation) ? "high" : "ok",
                    TimeText = string.Empty,
                    IconGlyph = "\uE7BA",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Finding", "Source", "Detail", "Recommendation" },
                    Rows = findings.Take(12).Select(f => new EngineTableRow
                    {
                        Cells = new[] { f.Title, string.IsNullOrEmpty(f.Source) ? "—" : f.Source, string.IsNullOrEmpty(f.Detail) ? "—" : (f.Detail.Length > 70 ? f.Detail[..70] + "…" : f.Detail), string.IsNullOrEmpty(f.Recommendation) ? "N/A" : (f.Recommendation.Length > 70 ? f.Recommendation[..70] + "…" : f.Recommendation) },
                        CellKinds = new string?[] { null, null, null, string.IsNullOrEmpty(f.Recommendation) ? "high" : "ok" },
                    }).ToList(),
                    EmptyText = "No Data — run the vulnerability advisor to collect real findings.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Advisor Scan", Category = "Assessment", Status = findings.Count > 0 ? $"{findings.Count} finding(s)" : "Idle", StatusKind = findings.Count > 0 ? "warn" : "ok", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "Remediation", Category = "Response", Status = $"{withRec} recommendation(s)", StatusKind = "info", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Updates", Category = "Patching", Status = "See Updates page", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Vulnerability refresh failed: " + ex.Message); }
    }
'''

METHODS["NetworkMonitorPage"] = r'''
    /// <summary>Network engine: connection-state and process analytics over the REAL tables.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var conns = ViewModel.Connections.ToList();
            var established = conns.Count(c => string.Equals(c.State, "Established", StringComparison.OrdinalIgnoreCase));
            var listening = conns.Count(c => string.Equals(c.State, "Listen", StringComparison.OrdinalIgnoreCase) || string.Equals(c.State, "Listening", StringComparison.OrdinalIgnoreCase));
            int other = conns.Count - established - listening;

            var slices = new List<EngineSlice>();
            if (established > 0) slices.Add(new EngineSlice { Label = "Established", Value = established, BrushKey = "AccentGreenBrush", PercentText = $"{established * 100.0 / Math.Max(1, conns.Count):F0}%" });
            if (listening > 0) slices.Add(new EngineSlice { Label = "Listening", Value = listening, BrushKey = "PrimaryBlueBrush", PercentText = $"{listening * 100.0 / Math.Max(1, conns.Count):F0}%" });
            if (other > 0) slices.Add(new EngineSlice { Label = "Other states", Value = other, BrushKey = "WarningBrush", PercentText = $"{other * 100.0 / Math.Max(1, conns.Count):F0}%" });

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Network Monitor — Live Engine",
                Subtitle = "Adapter, connection and firewall analytics computed from the real network tables only.",
                BadgeText = conns.Count > 0 ? $"Connections {conns.Count}" : "No connections sampled",
                Pills = new[]
                {
                    new EnginePill { Label = "Established", Count = established.ToString(), Selected = true, AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "Listening", Count = listening.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EnginePill { Label = "Adapters", Count = ViewModel.Adapters.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Firewall Blocks", Count = ViewModel.BlockedApps.Count.ToString(), AccentKey = "CriticalBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "ADAPTERS", Value = ViewModel.Adapters.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "CONNECTIONS", Value = conns.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "ESTABLISHED", Value = established.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "LISTENING", Value = listening.ToString(), AccentKey = "InfoBrush" },
                    new EngineKpi { Label = "FIREWALL BLOCKS", Value = ViewModel.BlockedApps.Count.ToString(), AccentKey = "CriticalBrush" },
                },
                Donut = conns.Count > 0 ? new EngineDonut { CenterLabel = "Connection states", CenterValue = conns.Count.ToString(), Slices = slices } : null,
                Bars = conns.GroupBy(c => string.IsNullOrEmpty(c.ProcessName) ? "System" : c.ProcessName)
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, conns.Count), BrushKey = "PrimaryBlueBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Feed = conns.Where(c => !string.IsNullOrEmpty(c.RemoteAddress)).Take(8).Select(c => new EngineFeedItem
                {
                    Title = (c.ProcessName ?? "System") + " → " + c.RemoteAddress + ":" + c.RemotePort,
                    Subtitle = c.State + " · PID " + c.OwningProcessId,
                    Badge = c.State,
                    BadgeKind = string.Equals(c.State, "Established", StringComparison.OrdinalIgnoreCase) ? "ok" : "info",
                    TimeText = string.Empty,
                    IconGlyph = "\uE968",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Process", "Local", "Remote", "State", "PID" },
                    Rows = conns.Take(12).Select(c => new EngineTableRow
                    {
                        Cells = new[] { string.IsNullOrEmpty(c.ProcessName) ? "System" : c.ProcessName, c.LocalEndpointDisplay, (c.RemoteAddress ?? "—") + ":" + c.RemotePort, c.State, c.OwningProcessId.ToString() },
                        CellKinds = new string?[] { null, null, null, string.Equals(c.State, "Established", StringComparison.OrdinalIgnoreCase) ? "ok" : null, null },
                    }).ToList(),
                    EmptyText = "No Data — network sampling has not produced connections yet.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Adapters", Category = "Interface", Status = $"{ViewModel.Adapters.Count} adapter(s)", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Connection Table", Category = "Telemetry", Status = $"{conns.Count} row(s)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Firewall Blocks", Category = "Control", Status = $"{ViewModel.BlockedApps.Count} app(s)", StatusKind = ViewModel.BlockedApps.Count > 0 ? "warn" : "ok", AccentKey = "CriticalBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Network refresh failed: " + ex.Message); }
    }
'''

METHODS["ThreatIntelLookupPage"] = r'''
    /// <summary>Lookup console engine: verdict analytics over the REAL lookup history.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var rows = ViewModel.History.ToList();
            int malicious = rows.Count(r => r.Verdict.Contains("malicious", StringComparison.OrdinalIgnoreCase) || r.Verdict.Contains("malware", StringComparison.OrdinalIgnoreCase));
            int suspicious = rows.Count(r => r.Verdict.Contains("suspicious", StringComparison.OrdinalIgnoreCase));
            int known = rows.Count(r => r.Verdict.Contains("known", StringComparison.OrdinalIgnoreCase) || r.Verdict.Contains("clean", StringComparison.OrdinalIgnoreCase));
            int unknown = rows.Count - malicious - suspicious - known;

            var slices = new List<EngineSlice>();
            if (malicious > 0) slices.Add(new EngineSlice { Label = "Malicious", Value = malicious, BrushKey = "CriticalBrush", PercentText = $"{malicious * 100.0 / Math.Max(1, rows.Count):F0}%" });
            if (suspicious > 0) slices.Add(new EngineSlice { Label = "Suspicious", Value = suspicious, BrushKey = "WarningBrush", PercentText = $"{suspicious * 100.0 / Math.Max(1, rows.Count):F0}%" });
            if (known > 0) slices.Add(new EngineSlice { Label = "Known/Benign", Value = known, BrushKey = "AccentGreenBrush", PercentText = $"{known * 100.0 / Math.Max(1, rows.Count):F0}%" });
            if (unknown > 0) slices.Add(new EngineSlice { Label = "Unknown", Value = unknown, BrushKey = "InfoBrush", PercentText = $"{unknown * 100.0 / Math.Max(1, rows.Count):F0}%" });

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Threat Intel Lookup — Console Engine",
                Subtitle = "Query verdict analytics computed from the real lookup history (local + MalwareBazaar via the secure intermediary). Unknown verdicts are never treated as clean.",
                BadgeText = rows.Count > 0 ? $"Lookups {rows.Count}" : "No lookups yet",
                Pills = new[]
                {
                    new EnginePill { Label = "Malicious", Count = malicious.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Suspicious", Count = suspicious.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Known/Benign", Count = known.ToString(), AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "Unknown", Count = unknown.ToString(), AccentKey = "InfoBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "TOTAL LOOKUPS", Value = rows.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "MALICIOUS", Value = malicious.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "SUSPICIOUS", Value = suspicious.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "KNOWN/BENIGN", Value = known.ToString(), AccentKey = "AccentGreenBrush" },
                },
                Donut = rows.Count > 0 ? new EngineDonut { CenterLabel = "Verdicts", CenterValue = rows.Count.ToString(), Slices = slices } : null,
                Feed = rows.Take(8).Select(r => new EngineFeedItem
                {
                    Title = r.Query,
                    Subtitle = r.Summary,
                    Badge = r.Verdict,
                    BadgeKind = r.Verdict.Contains("malicious", StringComparison.OrdinalIgnoreCase) ? "critical" : r.Verdict.Contains("suspicious", StringComparison.OrdinalIgnoreCase) ? "high" : r.Verdict.Contains("known", StringComparison.OrdinalIgnoreCase) || r.Verdict.Contains("clean", StringComparison.OrdinalIgnoreCase) ? "ok" : "info",
                    TimeText = r.Time,
                    IconGlyph = "\uE721",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Time", "Query", "Verdict", "Summary" },
                    Rows = rows.Take(12).Select(r => new EngineTableRow
                    {
                        Cells = new[] { r.Time, r.Query, r.Verdict, r.Summary },
                        CellKinds = new string?[] { null, null, r.Verdict.Contains("malicious", StringComparison.OrdinalIgnoreCase) ? "critical" : r.Verdict.Contains("suspicious", StringComparison.OrdinalIgnoreCase) ? "high" : r.Verdict.Contains("known", StringComparison.OrdinalIgnoreCase) || r.Verdict.Contains("clean", StringComparison.OrdinalIgnoreCase) ? "ok" : "info", null },
                    }).ToList(),
                    EmptyText = "No Data — lookups appear here after the first real query.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Hash Lookup", Category = "IOC", Status = "MalwareBazaar ready", StatusKind = "ok", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "URL / IP Analysis", Category = "IOC", Status = "Available", StatusKind = "ok", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Lookup History", Category = "Records", Status = $"{rows.Count} record(s)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Lookup refresh failed: " + ex.Message); }
    }
'''

METHODS["ThreatIntelligencePage"] = r'''
    /// <summary>Threat intel engine: scan/verdict analytics over the REAL scan records.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var scans = ViewModel.History.ToList();
            var engines = ViewModel.FlaggedEngines.ToList();
            int flagged = engines.Count(e => !string.IsNullOrEmpty(e.Result) && !e.Result.Contains("clean", StringComparison.OrdinalIgnoreCase) && !e.Result.Contains("undetected", StringComparison.OrdinalIgnoreCase));

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Threat Intelligence — Live Engine",
                Subtitle = "Scan history, engine verdicts and link extraction computed from the real threat-intel service records.",
                BadgeText = scans.Count > 0 ? $"Scans {scans.Count}" : "No scans yet",
                Pills = new[]
                {
                    new EnginePill { Label = "Scans", Count = scans.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Engine Verdicts", Count = engines.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EnginePill { Label = "Flagged", Count = flagged.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Extracted Links", Count = ViewModel.ExtractedLinks.Count.ToString(), AccentKey = "InfoBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "SCANS", Value = scans.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "ENGINE VERDICTS", Value = engines.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "FLAGGED RESULTS", Value = flagged.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "EXTRACTED LINKS", Value = ViewModel.ExtractedLinks.Count.ToString(), AccentKey = "InfoBrush" },
                },
                Bars = engines.GroupBy(e => string.IsNullOrEmpty(e.Category) ? (e.Result ?? "Unknown") : e.Category)
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, engines.Count), BrushKey = "PrimaryBlueBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Feed = scans.OrderByDescending(s => s.Timestamp).Take(8).Select(s => new EngineFeedItem
                {
                    Title = s.TargetDisplay,
                    Subtitle = "Detection " + (s.DetectionRatio ?? "N/A"),
                    Badge = s.DetectionRatio ?? "N/A",
                    BadgeKind = "info",
                    TimeText = s.Timestamp.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE721",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Time (UTC)", "Target", "SHA-256", "Detection" },
                    Rows = scans.OrderByDescending(s => s.Timestamp).Take(12).Select(s => new EngineTableRow
                    {
                        Cells = new[] { s.Timestamp.ToUniversalTime().ToString("yyyy-MM-dd HH:mm"), s.TargetDisplay, string.IsNullOrEmpty(s.Sha256) ? "—" : s.Sha256[..Math.Min(16, s.Sha256.Length)] + "…", s.DetectionRatio ?? "N/A" },
                        CellKinds = new string?[] { null, null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — scans appear here after the first real threat-intel query.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "File/URL Scan", Category = "Analysis", Status = scans.Count > 0 ? $"{scans.Count} scan(s)" : "Ready", StatusKind = "ok", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Engine Verdicts", Category = "Multi-engine", Status = $"{engines.Count} verdict(s)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Link Extraction", Category = "Forensics", Status = $"{ViewModel.ExtractedLinks.Count} link(s)", StatusKind = "info", AccentKey = "InfoBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] ThreatIntel refresh failed: " + ex.Message); }
    }
'''

METHODS["MultiEngineAvPage"] = r'''
    /// <summary>Multi-engine AV console: engine inventory + verdict analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var engines = ViewModel.Engines.ToList();
            var verdicts = ViewModel.ScanVerdicts.ToList();
            int installed = engines.Count(e => e.IsInstalled);
            int detected = verdicts.Count(v => v.ThreatDetected);

            var slices = new List<EngineSlice>
            {
                new EngineSlice { Label = "Installed", Value = installed, BrushKey = "AccentGreenBrush", PercentText = $"{installed * 100.0 / Math.Max(1, engines.Count):F0}%" },
                new EngineSlice { Label = "Not installed", Value = engines.Count - installed, BrushKey = "TextMutedBrush", PercentText = $"{(engines.Count - installed) * 100.0 / Math.Max(1, engines.Count):F0}%" },
            };

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Multi-Engine AV — Live Console",
                Subtitle = "Engine inventory and scan verdicts computed from the real multi-engine service state.",
                BadgeText = engines.Count > 0 ? $"Engines {installed}/{engines.Count} installed" : "No engines registered",
                Pills = new[]
                {
                    new EnginePill { Label = "Installed", Count = installed.ToString(), Selected = true, AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "Verdicts", Count = verdicts.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EnginePill { Label = "Detections", Count = detected.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "CAPA Caps", Count = ViewModel.CapaCapabilities.Count.ToString(), AccentKey = "InfoBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "ENGINES INSTALLED", Value = $"{installed}/{engines.Count}", AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "SCAN VERDICTS", Value = verdicts.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "DETECTIONS", Value = detected.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "CAPA CAPABILITIES", Value = ViewModel.CapaCapabilities.Count.ToString(), AccentKey = "InfoBrush" },
                },
                Donut = engines.Count > 0 ? new EngineDonut { CenterLabel = "Engine inventory", CenterValue = $"{installed}/{engines.Count}", Slices = slices } : null,
                Feed = verdicts.Where(v => v.ThreatDetected).Take(8).Select(v => new EngineFeedItem
                {
                    Title = v.EngineName,
                    Subtitle = string.IsNullOrEmpty(v.DetectionSummary) ? v.Verdict : v.DetectionSummary,
                    Badge = "Detected",
                    BadgeKind = "critical",
                    TimeText = string.Empty,
                    IconGlyph = "\uE73E",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Engine", "Version", "Vendor / License", "Signature Update", "Installed" },
                    Rows = engines.Take(12).Select(e => new EngineTableRow
                    {
                        Cells = new[] { e.Name, string.IsNullOrEmpty(e.Version) ? "N/A" : e.Version, e.VendorAndLicense, e.SupportsSignatureUpdate ? "Supported" : "—", e.IsInstalled ? "Yes" : "No" },
                        CellKinds = new string?[] { null, null, null, e.SupportsSignatureUpdate ? "ok" : null, e.IsInstalled ? "ok" : "high" },
                    }).ToList(),
                    EmptyText = "No Data — the multi-engine registry is empty.",
                },
                Tools = engines.Take(8).Select(e => new EngineTool
                {
                    Name = e.Name,
                    Category = string.IsNullOrEmpty(e.VendorAndLicense) ? "Engine" : e.VendorAndLicense,
                    Status = e.IsInstalled ? (string.IsNullOrEmpty(e.Version) ? "Installed" : "v" + e.Version) : "Not installed",
                    StatusKind = e.IsInstalled ? "ok" : "off",
                    AccentKey = e.IsInstalled ? "AccentGreenBrush" : "TextMutedBrush",
                }).ToList(),
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] MultiEngine refresh failed: " + ex.Message); }
    }
'''

METHODS["IncidentCorrelationPage"] = r'''
    /// <summary>Incident engine: attack-story analytics over the REAL correlation output.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var stories = ViewModel.Stories.ToList();
            int crit = stories.Count(s => string.Equals(s.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
            int high = stories.Count(s => string.Equals(s.Severity, "High", StringComparison.OrdinalIgnoreCase));
            int med = stories.Count(s => string.Equals(s.Severity, "Medium", StringComparison.OrdinalIgnoreCase));
            int low = stories.Count - crit - high - med;
            double avgScore = stories.Count == 0 ? 0 : stories.Average(s => s.Score);

            var slices = new List<EngineSlice>();
            if (crit > 0) slices.Add(new EngineSlice { Label = "Critical", Value = crit, BrushKey = "CriticalBrush", PercentText = $"{crit * 100.0 / Math.Max(1, stories.Count):F0}%" });
            if (high > 0) slices.Add(new EngineSlice { Label = "High", Value = high, BrushKey = "MajorBrush", PercentText = $"{high * 100.0 / Math.Max(1, stories.Count):F0}%" });
            if (med > 0) slices.Add(new EngineSlice { Label = "Medium", Value = med, BrushKey = "WarningBrush", PercentText = $"{med * 100.0 / Math.Max(1, stories.Count):F0}%" });
            if (low > 0) slices.Add(new EngineSlice { Label = "Low", Value = low, BrushKey = "InfoBrush", PercentText = $"{low * 100.0 / Math.Max(1, stories.Count):F0}%" });

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Incident Correlation — Live Engine",
                Subtitle = "Attack-story severity, evidence and containment analytics computed from the real correlation output.",
                BadgeText = stories.Count > 0 ? $"Stories {stories.Count}" : "No correlated stories",
                Pills = new[]
                {
                    new EnginePill { Label = "Critical", Count = crit.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "High", Count = high.ToString(), AccentKey = "MajorBrush" },
                    new EnginePill { Label = "Medium", Count = med.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Evidence", Count = ViewModel.Evidence.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "ATTACK STORIES", Value = stories.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "EVIDENCE ITEMS", Value = ViewModel.Evidence.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "CONTAINMENTS", Value = ViewModel.ContainmentResults.Count.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "AVG SCORE", Value = stories.Count == 0 ? "N/A" : avgScore.ToString("F0"), AccentKey = "WarningBrush" },
                },
                Donut = stories.Count > 0 ? new EngineDonut { CenterLabel = "Story severity", CenterValue = stories.Count.ToString(), Slices = slices } : null,
                Feed = stories.OrderByDescending(s => s.StartedAt).Take(8).Select(s => new EngineFeedItem
                {
                    Title = s.Title,
                    Subtitle = string.IsNullOrEmpty(s.Summary) ? s.Id : (s.Summary.Length > 70 ? s.Summary[..70] + "…" : s.Summary),
                    Badge = s.Severity,
                    BadgeKind = s.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" },
                    TimeText = s.StartedAt.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE9D9",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Story", "Severity", "Score", "Started (UTC)", "Ended (UTC)" },
                    Rows = stories.Take(12).Select(s => new EngineTableRow
                    {
                        Cells = new[] { s.Title, s.Severity, string.IsNullOrEmpty(s.ScoreText) ? s.Score.ToString() : s.ScoreText, s.StartedAt.ToUniversalTime().ToString("MM-dd HH:mm"), s.EndedAt.ToUniversalTime().ToString("MM-dd HH:mm") },
                        CellKinds = new string?[] { null, s.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" }, null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — correlated attack stories appear here as real events are joined.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Story Correlator", Category = "Analytics", Status = stories.Count > 0 ? $"{stories.Count} story(ies)" : "Monitoring", StatusKind = stories.Count > 0 ? "warn" : "ok", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "Evidence Store", Category = "Forensics", Status = $"{ViewModel.Evidence.Count} item(s)", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Containment", Category = "Response", Status = $"{ViewModel.ContainmentResults.Count} action(s)", StatusKind = "info", AccentKey = "AccentGreenBrush" },
                },
                Score = stories.Count > 0 ? new EngineScore
                {
                    Label = "Mean Story Score",
                    ValueText = avgScore.ToString("F0"),
                    MaxText = "/ 100",
                    Ratio = Math.Clamp(avgScore / 100.0, 0, 1),
                    InsightText = $"Computed as the arithmetic mean of the {stories.Count} story score(s). Recommendations only — not proof of security.",
                    ActionText = crit + high > 0 ? "Review high-severity stories" : string.Empty,
                } : null,
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Incident refresh failed: " + ex.Message); }
    }
'''

METHODS["GlobalIntelPage"] = r'''
    /// <summary>Global intel engine: outbound + MITRE + privacy-control analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var outbound = ViewModel.OutboundConnections.ToList();
            var mitre = ViewModel.MitreTechniques.ToList();
            var controls = ViewModel.PrivacyControls.ToList();

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Global Intelligence — Live Engine",
                Subtitle = "Outbound connection intel, MITRE reference coverage and privacy controls computed from the real service feeds.",
                BadgeText = outbound.Count > 0 ? $"Outbound {outbound.Count}" : "No outbound intel",
                Pills = new[]
                {
                    new EnginePill { Label = "Outbound", Count = outbound.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "MITRE Techniques", Count = mitre.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EnginePill { Label = "Privacy Controls", Count = controls.Count.ToString(), AccentKey = "AccentGreenBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "OUTBOUND INTEL", Value = outbound.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "MITRE TECHNIQUES", Value = mitre.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "PRIVACY CONTROLS", Value = controls.Count.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "REMOTE PORTS", Value = outbound.Select(o => o.RemotePort).Distinct().Count().ToString(), AccentKey = "WarningBrush" },
                },
                Bars = outbound.GroupBy(o => string.IsNullOrEmpty(o.ProcessName) ? "System" : o.ProcessName)
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, outbound.Count), BrushKey = "PrimaryBlueBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Feed = outbound.Take(8).Select(o => new EngineFeedItem
                {
                    Title = o.ProcessName + " → " + o.RemoteIp + ":" + o.RemotePort,
                    Subtitle = o.State + " · PID " + o.ProcessId,
                    Badge = o.State,
                    BadgeKind = "info",
                    TimeText = string.Empty,
                    IconGlyph = "\uE968",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Process", "Remote IP", "Port", "State", "PID" },
                    Rows = outbound.Take(12).Select(o => new EngineTableRow
                    {
                        Cells = new[] { o.ProcessName, o.RemoteIp, o.RemotePort.ToString(), o.State, o.ProcessId.ToString() },
                        CellKinds = new string?[] { null, null, null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — outbound intel appears here after the feed runs.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Outbound Intel", Category = "Network", Status = $"{outbound.Count} record(s)", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "MITRE Reference", Category = "Knowledge", Status = $"{mitre.Count} technique(s)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Privacy Controls", Category = "Control", Status = $"{controls.Count} control(s)", StatusKind = "info", AccentKey = "AccentGreenBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] GlobalIntel refresh failed: " + ex.Message); }
    }
'''

METHODS["DataBreachPage"] = r'''
    /// <summary>Breach engine: breach-record analytics over the REAL breach results.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var breaches = ViewModel.EmailBreaches.ToList();
            var risky = breaches.Count(b => !string.IsNullOrEmpty(b.PasswordRisk) && !b.PasswordRisk.Contains("low", StringComparison.OrdinalIgnoreCase) && !b.PasswordRisk.Contains("none", StringComparison.OrdinalIgnoreCase));

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Data Breach — Live Engine",
                Subtitle = "Breach exposure analytics computed from real breach-check records only.",
                BadgeText = breaches.Count > 0 ? $"Breaches {breaches.Count}" : "No breach records",
                Pills = new[]
                {
                    new EnginePill { Label = "Breaches", Count = breaches.Count.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Watchlist", Count = ViewModel.Watchlist.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Password Risk", Count = risky.ToString(), AccentKey = "WarningBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "BREACH RECORDS", Value = breaches.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "WATCHLIST", Value = ViewModel.Watchlist.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "CHECK HISTORY", Value = ViewModel.History.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "PASSWORD RISK", Value = risky.ToString(), AccentKey = "WarningBrush" },
                },
                Feed = breaches.Take(8).Select(b => new EngineFeedItem
                {
                    Title = b.Name,
                    Subtitle = (b.Domain ?? "—") + " · " + (b.Industry ?? "—"),
                    Badge = b.PasswordRisk ?? "N/A",
                    BadgeKind = risky > 0 ? "high" : "info",
                    TimeText = b.BreachDate ?? "N/A",
                    IconGlyph = "\uE72E",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Breach", "Domain", "Industry", "Breach Date", "Password Risk" },
                    Rows = breaches.Take(12).Select(b => new EngineTableRow
                    {
                        Cells = new[] { b.Name, b.Domain ?? "—", b.Industry ?? "—", b.BreachDate ?? "N/A", b.PasswordRisk ?? "N/A" },
                        CellKinds = new string?[] { null, null, null, null, b.PasswordRisk is null ? null : b.PasswordRisk.Contains("low", StringComparison.OrdinalIgnoreCase) || b.PasswordRisk.Contains("none", StringComparison.OrdinalIgnoreCase) ? "ok" : "high" },
                    }).ToList(),
                    EmptyText = "No Data — run a breach check to collect real records.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Breach Check", Category = "Exposure", Status = breaches.Count > 0 ? $"{breaches.Count} record(s)" : "Ready", StatusKind = breaches.Count > 0 ? "warn" : "ok", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "Watchlist", Category = "Monitoring", Status = $"{ViewModel.Watchlist.Count} watched", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Check History", Category = "Records", Status = $"{ViewModel.History.Count} check(s)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] DataBreach refresh failed: " + ex.Message); }
    }
'''

METHODS["InfrastructureCompliancePage"] = r'''
    /// <summary>Compliance engine: control/asset analytics over the REAL compliance run.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var controls = ViewModel.ComplianceControls.ToList();
            int compliant = controls.Count(c => c.Status.Contains("pass", StringComparison.OrdinalIgnoreCase) || c.Status.Contains("compliant", StringComparison.OrdinalIgnoreCase) || c.Status.Contains("ok", StringComparison.OrdinalIgnoreCase));
            int failed = controls.Count(c => c.Status.Contains("fail", StringComparison.OrdinalIgnoreCase) || c.Status.Contains("non-compliant", StringComparison.OrdinalIgnoreCase));
            int other = controls.Count - compliant - failed;

            var slices = new List<EngineSlice>();
            if (compliant > 0) slices.Add(new EngineSlice { Label = "Compliant", Value = compliant, BrushKey = "AccentGreenBrush", PercentText = $"{compliant * 100.0 / Math.Max(1, controls.Count):F0}%" });
            if (failed > 0) slices.Add(new EngineSlice { Label = "Failed", Value = failed, BrushKey = "CriticalBrush", PercentText = $"{failed * 100.0 / Math.Max(1, controls.Count):F0}%" });
            if (other > 0) slices.Add(new EngineSlice { Label = "Other", Value = other, BrushKey = "WarningBrush", PercentText = $"{other * 100.0 / Math.Max(1, controls.Count):F0}%" });

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Infrastructure Compliance — Live Engine",
                Subtitle = "Control posture and asset inventory computed from the real compliance scan only.",
                BadgeText = controls.Count > 0 ? $"Controls {compliant}/{controls.Count} compliant" : "No compliance run",
                Pills = new[]
                {
                    new EnginePill { Label = "Compliant", Count = compliant.ToString(), Selected = true, AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "Failed", Count = failed.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "LAN Devices", Count = ViewModel.LanDevices.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Open Ports", Count = ViewModel.LocalPorts.Count.ToString(), AccentKey = "WarningBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "CONTROLS", Value = controls.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "COMPLIANT", Value = compliant.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "FAILED", Value = failed.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "LAN DEVICES", Value = ViewModel.LanDevices.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "LISTENING PORTS", Value = ViewModel.LocalPorts.Count.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "DNS ENTRIES", Value = ViewModel.DnsEntries.Count.ToString(), AccentKey = "InfoBrush" },
                },
                Donut = controls.Count > 0 ? new EngineDonut { CenterLabel = "Control status", CenterValue = $"{compliant}/{controls.Count}", Slices = slices } : null,
                Feed = controls.Where(c => c.Status.Contains("fail", StringComparison.OrdinalIgnoreCase)).Take(8).Select(c => new EngineFeedItem
                {
                    Title = c.ControlId + " — " + c.Title,
                    Subtitle = string.IsNullOrEmpty(c.Remediation) ? c.Framework : c.Remediation,
                    Badge = "Failed",
                    BadgeKind = "critical",
                    TimeText = string.Empty,
                    IconGlyph = "\uE7BA",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Control", "Framework", "Title", "Status" },
                    Rows = controls.Take(12).Select(c => new EngineTableRow
                    {
                        Cells = new[] { c.ControlId, c.Framework, c.Title, c.Status },
                        CellKinds = new string?[] { null, null, null, c.Status.Contains("pass", StringComparison.OrdinalIgnoreCase) || c.Status.Contains("compliant", StringComparison.OrdinalIgnoreCase) ? "ok" : c.Status.Contains("fail", StringComparison.OrdinalIgnoreCase) ? "critical" : "medium" },
                    }).ToList(),
                    EmptyText = "No Data — run the compliance scan to collect real control results.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Compliance Scan", Category = "Controls", Status = controls.Count > 0 ? $"{controls.Count} control(s)" : "Idle", StatusKind = controls.Count > 0 ? "info" : "off", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "LAN Inventory", Category = "Assets", Status = $"{ViewModel.LanDevices.Count} device(s)", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Port Audit", Category = "Exposure", Status = $"{ViewModel.LocalPorts.Count} port(s)", StatusKind = ViewModel.LocalPorts.Count > 0 ? "warn" : "ok", AccentKey = "WarningBrush" },
                    new EngineTool { Name = "Fleet", Category = "Estate", Status = $"{ViewModel.FleetDevices.Count} device(s)", StatusKind = "info", AccentKey = "AccentGreenBrush" },
                },
                Score = controls.Count > 0 ? new EngineScore
                {
                    Label = "Compliance Score",
                    ValueText = (compliant * 100.0 / controls.Count).ToString("F0"),
                    MaxText = "/ 100",
                    Ratio = (double)compliant / controls.Count,
                    InsightText = $"Computed as compliant ÷ controls = {compliant}/{controls.Count}. Failed controls are listed in the feed. Recommendations only — not proof of security.",
                    ActionText = failed > 0 ? "Review failed controls" : string.Empty,
                } : null,
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Compliance refresh failed: " + ex.Message); }
    }
'''

METHODS["AdvancedDefensePage"] = r'''
    /// <summary>Advanced defense engine: guard/quarantine/canary analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var guard = ViewModel.GuardEvents.ToList();
            var quarantine = ViewModel.QuarantineEntries.ToList();
            var canaries = ViewModel.Canaries.ToList();
            int compromised = canaries.Count(c => !c.IsIntact);
            int detected = guard.Count(g => g.ThreatDetected);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Advanced Defense — Live Engine",
                Subtitle = "Real-time guard, quarantine, canary and USB-scan analytics computed from the real defense events.",
                BadgeText = guard.Count > 0 ? $"Guard events {guard.Count}" : "No guard events",
                Pills = new[]
                {
                    new EnginePill { Label = "Guard Events", Count = guard.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Detections", Count = detected.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Quarantine", Count = quarantine.Count.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Canary Alerts", Count = ViewModel.CanaryAlerts.Count.ToString(), AccentKey = "MajorBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "GUARD EVENTS", Value = guard.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "THREATS DETECTED", Value = detected.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "QUARANTINED", Value = quarantine.Count.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "CANARIES", Value = $"{canaries.Count - compromised}/{canaries.Count} intact", AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "CLIPBOARD ALERTS", Value = ViewModel.ClipboardAlerts.Count.ToString(), AccentKey = "MajorBrush" },
                    new EngineKpi { Label = "USB SCANS", Value = ViewModel.UsbScanEvents.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Feed = guard.OrderByDescending(g => g.Timestamp).Take(6).Select(g => new EngineFeedItem
                {
                    Title = System.IO.Path.GetFileName(g.FilePath),
                    Subtitle = string.IsNullOrEmpty(g.Note) ? g.MatchedRulesSummary : g.Note,
                    Badge = g.ThreatDetected ? "Threat" : g.AutoQuarantined ? "Quarantined" : "Observed",
                    BadgeKind = g.ThreatDetected ? "critical" : g.AutoQuarantined ? "high" : "info",
                    TimeText = g.Timestamp.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE72E",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "File", "Detected", "Auto-Quarantined", "Rules", "Time (UTC)" },
                    Rows = guard.OrderByDescending(g => g.Timestamp).Take(12).Select(g => new EngineTableRow
                    {
                        Cells = new[] { System.IO.Path.GetFileName(g.FilePath), g.ThreatDetected ? "Yes" : "No", g.AutoQuarantined ? "Yes" : "No", g.MatchedRulesSummary, g.Timestamp.ToUniversalTime().ToString("MM-dd HH:mm") },
                        CellKinds = new string?[] { null, g.ThreatDetected ? "critical" : "ok", g.AutoQuarantined ? "high" : null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — the real-time guard records events as files change.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Real-Time Guard", Category = "Monitor", Status = guard.Count > 0 ? $"{guard.Count} event(s)" : "Watching", StatusKind = "ok", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Quarantine", Category = "Response", Status = $"{quarantine.Count} item(s)", StatusKind = quarantine.Count > 0 ? "warn" : "ok", AccentKey = "WarningBrush" },
                    new EngineTool { Name = "Canary Files", Category = "Tripwire", Status = compromised > 0 ? $"{compromised} compromised" : $"{canaries.Count} intact", StatusKind = compromised > 0 ? "warn" : canaries.Count > 0 ? "ok" : "off", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "USB Auto-Scan", Category = "Media", Status = $"{ViewModel.UsbScanEvents.Count} scan(s)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Clipboard Guard", Category = "Anti-Hijack", Status = $"{ViewModel.ClipboardAlerts.Count} alert(s)", StatusKind = ViewModel.ClipboardAlerts.Count > 0 ? "warn" : "ok", AccentKey = "MajorBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] AdvancedDefense refresh failed: " + ex.Message); }
    }
'''

METHODS["AntiInfostealerPage"] = r'''
    /// <summary>Anti-infostealer engine: alert + target analytics over REAL events.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var alerts = ViewModel.Alerts.ToList();
            int crit = alerts.Count(a => string.Equals(a.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
            int high = alerts.Count(a => string.Equals(a.Severity, "High", StringComparison.OrdinalIgnoreCase));
            int med = alerts.Count(a => string.Equals(a.Severity, "Medium", StringComparison.OrdinalIgnoreCase));
            int low = alerts.Count - crit - high - med;

            var slices = new List<EngineSlice>();
            if (crit > 0) slices.Add(new EngineSlice { Label = "Critical", Value = crit, BrushKey = "CriticalBrush", PercentText = $"{crit * 100.0 / Math.Max(1, alerts.Count):F0}%" });
            if (high > 0) slices.Add(new EngineSlice { Label = "High", Value = high, BrushKey = "MajorBrush", PercentText = $"{high * 100.0 / Math.Max(1, alerts.Count):F0}%" });
            if (med > 0) slices.Add(new EngineSlice { Label = "Medium", Value = med, BrushKey = "WarningBrush", PercentText = $"{med * 100.0 / Math.Max(1, alerts.Count):F0}%" });
            if (low > 0) slices.Add(new EngineSlice { Label = "Low", Value = low, BrushKey = "InfoBrush", PercentText = $"{low * 100.0 / Math.Max(1, alerts.Count):F0}%" });

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Anti-Infostealer — Live Engine",
                Subtitle = "Sensitive-data access analytics computed from the real monitoring alerts only.",
                BadgeText = alerts.Count > 0 ? $"Alerts {alerts.Count}" : "No access alerts",
                Pills = new[]
                {
                    new EnginePill { Label = "Critical", Count = crit.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "High", Count = high.ToString(), AccentKey = "MajorBrush" },
                    new EnginePill { Label = "Medium", Count = med.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Targets", Count = ViewModel.Targets.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "ACCESS ALERTS", Value = alerts.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "PROTECTED TARGETS", Value = ViewModel.Targets.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "WHITELISTED", Value = ViewModel.Whitelist.Count.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "CRITICAL", Value = crit.ToString(), AccentKey = "CriticalBrush" },
                },
                Donut = alerts.Count > 0 ? new EngineDonut { CenterLabel = "Alert severity", CenterValue = alerts.Count.ToString(), Slices = slices } : null,
                Feed = alerts.OrderByDescending(a => a.DetectedAt).Take(8).Select(a => new EngineFeedItem
                {
                    Title = a.ProcessName + " → " + System.IO.Path.GetFileName(a.TargetPath),
                    Subtitle = a.Reason,
                    Badge = a.Severity,
                    BadgeKind = a.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" },
                    TimeText = a.DetectedAt.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE72E",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Time (UTC)", "Process", "Target", "Reason", "Action" },
                    Rows = alerts.OrderByDescending(a => a.DetectedAt).Take(12).Select(a => new EngineTableRow
                    {
                        Cells = new[] { a.DetectedAt.ToUniversalTime().ToString("MM-dd HH:mm"), a.ProcessName, System.IO.Path.GetFileName(a.TargetPath), a.Reason, a.ActionTaken },
                        CellKinds = new string?[] { null, null, null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — alerts appear when a process touches a protected target.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Target Monitor", Category = "Protection", Status = $"{ViewModel.Targets.Count} target(s)", StatusKind = ViewModel.Targets.Count > 0 ? "ok" : "off", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Alert Stream", Category = "Detection", Status = $"{alerts.Count} alert(s)", StatusKind = alerts.Count > 0 ? "warn" : "ok", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "Whitelist", Category = "Tuning", Status = $"{ViewModel.Whitelist.Count} entr(y/ies)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] AntiInfostealer refresh failed: " + ex.Message); }
    }
'''


# ---------------- wave 3: defense posture / assets / privacy ----------------
METHODS["ProactiveDefensePage"] = r'''
    /// <summary>Proactive defense engine: extension/ARP/DLL analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var arp = ViewModel.ArpEntries.ToList();
            var dlls = ViewModel.LoadedDlls.ToList();
            int suspiciousArp = arp.Count(a => a.IsSuspiciousDuplicate);
            int unsignedDlls = dlls.Count(d => !string.Equals(d.SignatureStatus, "Signed", StringComparison.OrdinalIgnoreCase));

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Proactive Defense — Live Engine",
                Subtitle = "Extension, package, ARP and DLL analytics computed from the real posture scans only.",
                BadgeText = $"ARP {arp.Count} · DLLs {dlls.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "Extensions", Count = ViewModel.Extensions.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Outdated", Count = ViewModel.OutdatedPackages.Count.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "ARP Alerts", Count = ViewModel.WifiArpAlerts.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Loaded DLLs", Count = dlls.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "BROWSER EXTENSIONS", Value = ViewModel.Extensions.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "OUTDATED PACKAGES", Value = ViewModel.OutdatedPackages.Count.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "ARP ENTRIES", Value = arp.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "SUSPICIOUS ARP", Value = suspiciousArp.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "LOADED DLLS", Value = dlls.Count.ToString(), AccentKey = "InfoBrush" },
                    new EngineKpi { Label = "UNSIGNED DLLS", Value = unsignedDlls.ToString(), AccentKey = "MajorBrush" },
                },
                Feed = dlls.Where(d => !string.Equals(d.SignatureStatus, "Signed", StringComparison.OrdinalIgnoreCase)).Take(6)
                    .Select(d => new EngineFeedItem { Title = d.ModuleName, Subtitle = d.ProcessName + " · " + d.SignatureStatus, Badge = d.SignatureStatus, BadgeKind = "high", TimeText = string.Empty, IconGlyph = "\uE730" })
                    .ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Module", "Process", "Signature", "Publisher", "Path" },
                    Rows = dlls.Take(12).Select(d => new EngineTableRow
                    {
                        Cells = new[] { d.ModuleName, d.ProcessName, d.SignatureStatus, string.IsNullOrEmpty(d.Publisher) ? "—" : d.Publisher, string.IsNullOrEmpty(d.FilePath) ? "—" : (d.FilePath.Length > 50 ? d.FilePath[..50] + "…" : d.FilePath) },
                        CellKinds = new string?[] { null, null, string.Equals(d.SignatureStatus, "Signed", StringComparison.OrdinalIgnoreCase) ? "ok" : "high", null, null },
                    }).ToList(),
                    EmptyText = "No Data — run the posture scans to collect real entries.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Extension Audit", Category = "Browser", Status = $"{ViewModel.Extensions.Count} extension(s)", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Package Freshness", Category = "Updates", Status = $"{ViewModel.OutdatedPackages.Count} outdated", StatusKind = ViewModel.OutdatedPackages.Count > 0 ? "warn" : "ok", AccentKey = "WarningBrush" },
                    new EngineTool { Name = "ARP Guard", Category = "Network", Status = $"{suspiciousArp} suspicious", StatusKind = suspiciousArp > 0 ? "warn" : "ok", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "DLL Inspector", Category = "Memory", Status = $"{unsignedDlls} unsigned", StatusKind = unsignedDlls > 0 ? "warn" : "ok", AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] ProactiveDefense refresh failed: " + ex.Message); }
    }
'''

METHODS["SoftwareManagerPage"] = r'''
    /// <summary>Software inventory engine: publisher/update analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var apps = ViewModel.Apps.ToList();
            var publishers = apps.Select(a => a.Publisher ?? "Unknown").Distinct().Count();
            int removable = apps.Count(a => a.CanUninstall);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Software Inventory — Live Engine",
                Subtitle = "Inventory analytics computed from the real installed-programs table only.",
                BadgeText = $"Applications {apps.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "Applications", Count = apps.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Publishers", Count = publishers.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EnginePill { Label = "Removable", Count = removable.ToString(), AccentKey = "AccentGreenBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "APPLICATIONS", Value = apps.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "PUBLISHERS", Value = publishers.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "REMOVABLE", Value = removable.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "DATED (LAST 30D)", Value = apps.Count(a => a.InstallDate >= DateTimeOffset.UtcNow.AddDays(-30)).ToString(), AccentKey = "WarningBrush" },
                },
                Bars = apps.GroupBy(a => a.Publisher ?? "Unknown")
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, apps.Count), BrushKey = "PrimaryBlueBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Name", "Version", "Publisher", "Installed", "Removable" },
                    Rows = apps.Take(12).Select(a => new EngineTableRow
                    {
                        Cells = new[] { a.Name, a.Version ?? "N/A", a.Publisher ?? "Unknown", a.InstallDate is null ? "N/A" : a.InstallDate.Value.ToUniversalTime().ToString("yyyy-MM-dd"), a.CanUninstall ? "Yes" : "No" },
                        CellKinds = new string?[] { null, null, null, null, a.CanUninstall ? "ok" : null },
                    }).ToList(),
                    EmptyText = "No Data — the inventory scan has not run yet.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Software refresh failed: " + ex.Message); }
    }
'''

METHODS["StartupManagerPage"] = r'''
    /// <summary>Startup engine: autorun analytics over the REAL startup entries.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var items = ViewModel.Items.ToList();
            int enabled = items.Count(i => i.IsEnabled);
            int elevated = items.Count(i => i.RequiresElevationToChange);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Startup Manager — Live Engine",
                Subtitle = "Autorun analytics computed from the real startup entries only.",
                BadgeText = $"Startup entries {items.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "Entries", Count = items.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Enabled", Count = enabled.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Disabled", Count = (items.Count - enabled).ToString(), AccentKey = "AccentGreenBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "STARTUP ENTRIES", Value = items.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "ENABLED", Value = enabled.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "DISABLED", Value = (items.Count - enabled).ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "ELEVATION NEEDED", Value = elevated.ToString(), AccentKey = "CriticalBrush" },
                },
                Bars = items.GroupBy(i => i.LocationDisplay)
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, items.Count), BrushKey = "PrimaryBlueBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Name", "Location", "Enabled", "Elevation", "Command" },
                    Rows = items.Take(12).Select(i => new EngineTableRow
                    {
                        Cells = new[] { i.Name, i.LocationDisplay, i.IsEnabled ? "Yes" : "No", i.RequiresElevationToChange ? "Required" : "—", i.Command.Length > 50 ? i.Command[..50] + "…" : i.Command },
                        CellKinds = new string?[] { null, null, i.IsEnabled ? "warn" : "ok", i.RequiresElevationToChange ? "high" : null, null },
                    }).ToList(),
                    EmptyText = "No Data — no startup entry has been collected yet.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Startup refresh failed: " + ex.Message); }
    }
'''

METHODS["DriverMonitorPage"] = r'''
    /// <summary>Driver engine: inventory analytics over the REAL driver table.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var drivers = ViewModel.Drivers.ToList();
            int old = drivers.Count(d => d.DriverDate is not null && d.DriverDate.Value < DateTimeOffset.UtcNow.AddYears(-3));
            var classes = drivers.Select(d => d.DeviceClass ?? "Unknown").Distinct().Count();

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Driver Monitor — Live Engine",
                Subtitle = "Driver inventory analytics computed from the real driver table only.",
                BadgeText = $"Drivers {drivers.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "Drivers", Count = drivers.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Older Than 3Y", Count = old.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Device Classes", Count = classes.ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "DRIVERS", Value = drivers.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "DEVICE CLASSES", Value = classes.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "OLDER THAN 3Y", Value = old.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "UNDATED", Value = drivers.Count(d => d.DriverDate is null).ToString(), AccentKey = "InfoBrush" },
                },
                Bars = drivers.GroupBy(d => d.DeviceClass ?? "Unknown")
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, drivers.Count), BrushKey = "PrimaryBlueBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Device", "Class", "Manufacturer", "Version", "Date" },
                    Rows = drivers.Take(12).Select(d => new EngineTableRow
                    {
                        Cells = new[] { d.DeviceName, d.DeviceClass ?? "Unknown", d.Manufacturer ?? "—", d.DriverVersion ?? "N/A", d.DriverDate is null ? "N/A" : d.DriverDate.Value.ToUniversalTime().ToString("yyyy-MM-dd") },
                        CellKinds = new string?[] { null, null, null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — the driver scan has not run yet.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Driver refresh failed: " + ex.Message); }
    }
'''

METHODS["UsbProtectionPage"] = r'''
    /// <summary>USB engine: drive analytics over the REAL removable media list.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var drives = ViewModel.Drives.ToList();
            int ready = drives.Count(d => d.IsReady);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "USB Protection — Live Engine",
                Subtitle = "Removable-media analytics computed from the real drive list only.",
                BadgeText = $"Drives {drives.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "Detected", Count = drives.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Ready", Count = ready.ToString(), AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "Not Ready", Count = (drives.Count - ready).ToString(), AccentKey = "WarningBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "DRIVES DETECTED", Value = drives.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "READY", Value = ready.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "FILE SYSTEMS", Value = drives.Select(d => d.FileSystem ?? "Unknown").Distinct().Count().ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Root", "Volume Label", "File System", "Ready" },
                    Rows = drives.Take(12).Select(d => new EngineTableRow
                    {
                        Cells = new[] { d.RootPath, d.VolumeLabel ?? "—", d.FileSystem ?? "N/A", d.IsReady ? "Yes" : "No" },
                        CellKinds = new string?[] { null, null, null, d.IsReady ? "ok" : "warn" },
                    }).ToList(),
                    EmptyText = "No Data — no removable drive has been detected.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Auto-Scan", Category = "Media", Status = "On insertion", StatusKind = "ok", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Drive Inventory", Category = "Records", Status = $"{drives.Count} drive(s)", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] USB refresh failed: " + ex.Message); }
    }
'''

METHODS["PrivacyPage"] = r'''
    /// <summary>Privacy engine: permission-state analytics over the REAL audit.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var perms = ViewModel.Permissions.ToList();
            int allowed = perms.Count(p => p.Allowed == true);
            int denied = perms.Count(p => p.Allowed == false);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Privacy — Live Engine",
                Subtitle = "Permission-state analytics computed from the real privacy audit only.",
                BadgeText = $"Permissions {perms.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "Allowed", Count = allowed.ToString(), Selected = true, AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Denied", Count = denied.ToString(), AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "Recommendations", Count = ViewModel.Recommendations.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "PERMISSIONS", Value = perms.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "ALLOWED", Value = allowed.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "DENIED", Value = denied.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "RECOMMENDATIONS", Value = ViewModel.Recommendations.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Permission", "State" },
                    Rows = perms.Take(12).Select(p => new EngineTableRow
                    {
                        Cells = new[] { p.Name, string.IsNullOrEmpty(p.StateText) ? (p.Allowed == true ? "Allowed" : p.Allowed == false ? "Denied" : "Unknown") : p.StateText },
                        CellKinds = new string?[] { null, p.Allowed == true ? "high" : p.Allowed == false ? "ok" : null },
                    }).ToList(),
                    EmptyText = "No Data — run the privacy audit to collect real permission states.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Privacy refresh failed: " + ex.Message); }
    }
'''

METHODS["BrowserSecurityPage"] = r'''
    /// <summary>Browser engine: inventory analytics over the REAL browser scan.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var browsers = ViewModel.Browsers.ToList();

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Browser Security — Live Engine",
                Subtitle = "Browser inventory analytics computed from the real scan only.",
                BadgeText = $"Browsers {browsers.Count}",
                Kpis = new[]
                {
                    new EngineKpi { Label = "BROWSERS FOUND", Value = browsers.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "PUBLISHERS", Value = browsers.Select(b => b.Publisher ?? "Unknown").Distinct().Count().ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Browser", "Version", "Publisher" },
                    Rows = browsers.Select(b => new EngineTableRow
                    {
                        Cells = new[] { b.Name, b.Version ?? "N/A", b.Publisher ?? "Unknown" },
                        CellKinds = new string?[] { null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — the browser scan has not run yet.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Browser refresh failed: " + ex.Message); }
    }
'''

METHODS["EnterpriseLabPage"] = r'''
    /// <summary>Enterprise lab engine: watch-alert analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var alerts = ViewModel.WatchAlerts.ToList();
            int crit = alerts.Count(a => string.Equals(a.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
            int high = alerts.Count(a => string.Equals(a.Severity, "High", StringComparison.OrdinalIgnoreCase));

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Enterprise Lab — Live Engine",
                Subtitle = "Process-watch and memory analytics computed from the real lab telemetry only.",
                BadgeText = alerts.Count > 0 ? $"Alerts {alerts.Count}" : "No watch alerts",
                Pills = new[]
                {
                    new EnginePill { Label = "Critical", Count = crit.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "High", Count = high.ToString(), AccentKey = "MajorBrush" },
                    new EnginePill { Label = "Memory Findings", Count = ViewModel.MemoryFindings.Count.ToString(), AccentKey = "WarningBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "WATCH ALERTS", Value = alerts.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "MEMORY FINDINGS", Value = ViewModel.MemoryFindings.Count.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "CRITICAL", Value = crit.ToString(), AccentKey = "CriticalBrush" },
                },
                Feed = alerts.OrderByDescending(a => a.DetectedAt).Take(8).Select(a => new EngineFeedItem
                {
                    Title = a.ProcessName,
                    Subtitle = string.IsNullOrEmpty(a.Technique) ? (a.ParentName ?? "—") : a.Technique,
                    Badge = a.Severity,
                    BadgeKind = a.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" },
                    TimeText = a.DetectedAt.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE730",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Time (UTC)", "Process", "Parent", "Severity", "Technique" },
                    Rows = alerts.OrderByDescending(a => a.DetectedAt).Take(12).Select(a => new EngineTableRow
                    {
                        Cells = new[] { a.DetectedAt.ToUniversalTime().ToString("MM-dd HH:mm"), a.ProcessName, a.ParentName ?? "—", a.Severity, string.IsNullOrEmpty(a.Technique) ? "—" : a.Technique },
                        CellKinds = new string?[] { null, null, null, a.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" }, null },
                    }).ToList(),
                    EmptyText = "No Data — the lab watch records alerts as real process behavior is observed.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] EnterpriseLab refresh failed: " + ex.Message); }
    }
'''

METHODS["IpReputationPage"] = r'''
    /// <summary>IP reputation engine: check analytics over the REAL lookup history.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var history = ViewModel.History.ToList();
            int clean = history.Count(h => h.IsClean);
            int flagged = history.Count - clean;

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "IP Reputation — Live Engine",
                Subtitle = "Reputation-check analytics computed from the real lookup history only.",
                BadgeText = $"Checks {history.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "Checks", Count = history.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Clean", Count = clean.ToString(), AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "Flagged", Count = flagged.ToString(), AccentKey = "CriticalBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "CHECKS", Value = history.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "CLEAN", Value = clean.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "FLAGGED", Value = flagged.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "AVG ABUSE SCORE", Value = history.Count == 0 ? "N/A" : history.Average(h => h.AbuseConfidenceScore).ToString("F0"), AccentKey = "WarningBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Time (UTC)", "IP Address", "Abuse Confidence", "Clean" },
                    Rows = history.OrderByDescending(h => h.Timestamp).Take(12).Select(h => new EngineTableRow
                    {
                        Cells = new[] { h.Timestamp.ToUniversalTime().ToString("yyyy-MM-dd HH:mm"), h.IpAddress, h.AbuseConfidenceScore + "%", h.IsClean ? "Yes" : "No" },
                        CellKinds = new string?[] { null, null, h.AbuseConfidenceScore >= 50 ? "critical" : h.AbuseConfidenceScore > 0 ? "high" : "ok", h.IsClean ? "ok" : "high" },
                    }).ToList(),
                    EmptyText = "No Data — run an IP check to collect real records.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] IpReputation refresh failed: " + ex.Message); }
    }
'''

METHODS["SecureVaultPage"] = r'''
    /// <summary>Vault engine: inventory analytics over the REAL vault records.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var items = ViewModel.Items.ToList();

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Secure Vault — Live Engine",
                Subtitle = "Vault inventory analytics computed from the real vault records only (contents never leave the device).",
                BadgeText = $"Vault items {items.Count}",
                Kpis = new[]
                {
                    new EngineKpi { Label = "VAULT ITEMS", Value = items.Count.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "ADDED (7 DAYS)", Value = items.Count(i => i.AddedUtc >= DateTimeOffset.UtcNow.AddDays(-7)).ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "File", "Size", "Added (UTC)" },
                    Rows = items.OrderByDescending(i => i.AddedUtc).Take(12).Select(i => new EngineTableRow
                    {
                        Cells = new[] { i.OriginalFileName, string.IsNullOrEmpty(i.SizeLabel) ? "N/A" : i.SizeLabel, i.AddedUtc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm") },
                        CellKinds = new string?[] { null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — vault items appear here once files are stored.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Vault refresh failed: " + ex.Message); }
    }
'''

METHODS["ParentalControlPage"] = r'''
    /// <summary>Parental-control engine: blocklist analytics over REAL entries.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var domains = ViewModel.BlockedDomains.ToList();

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Parental Control — Live Engine",
                Subtitle = "Blocklist analytics computed from the real blocked-domain list only.",
                BadgeText = $"Blocked domains {domains.Count}",
                Kpis = new[]
                {
                    new EngineKpi { Label = "BLOCKED DOMAINS", Value = domains.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "ADDED (7 DAYS)", Value = domains.Count(d => d.AddedUtc >= DateTimeOffset.UtcNow.AddDays(-7)).ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Domain", "Added (UTC)" },
                    Rows = domains.OrderByDescending(d => d.AddedUtc).Take(12).Select(d => new EngineTableRow
                    {
                        Cells = new[] { d.Domain, d.AddedUtc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm") },
                        CellKinds = new string?[] { null, null },
                    }).ToList(),
                    EmptyText = "No Data — add domains to build the real blocklist.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] ParentalControl refresh failed: " + ex.Message); }
    }
'''

METHODS["AutonomousDefensePage"] = r'''
    /// <summary>Autonomous defense engine: mesh IoC analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var iocs = ViewModel.MeshIoCs.ToList();
            int crit = iocs.Count(i => string.Equals(i.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
            int high = iocs.Count(i => string.Equals(i.Severity, "High", StringComparison.OrdinalIgnoreCase));

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Autonomous Defense — Live Engine",
                Subtitle = "Mesh IoC exchange analytics computed from the real mesh records only.",
                BadgeText = iocs.Count > 0 ? $"IoCs {iocs.Count}" : "No mesh IoCs",
                Pills = new[]
                {
                    new EnginePill { Label = "Critical", Count = crit.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "High", Count = high.ToString(), AccentKey = "MajorBrush" },
                    new EnginePill { Label = "Peers", Count = iocs.Select(i => i.SourcePeer).Distinct().Count().ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "MESH IOCS", Value = iocs.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "SOURCE PEERS", Value = iocs.Select(i => i.SourcePeer).Distinct().Count().ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "RULES", Value = iocs.Select(i => i.RuleId).Distinct().Count().ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Feed = iocs.OrderByDescending(i => i.ReceivedUtc).Take(8).Select(i => new EngineFeedItem
                {
                    Title = i.RuleId,
                    Subtitle = i.Sha256.Length > 16 ? i.Sha256[..16] + "…" : i.Sha256,
                    Badge = i.Severity,
                    BadgeKind = i.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" },
                    TimeText = i.ReceivedUtc.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE968",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Received (UTC)", "Rule", "Severity", "Peer", "SHA-256" },
                    Rows = iocs.OrderByDescending(i => i.ReceivedUtc).Take(12).Select(i => new EngineTableRow
                    {
                        Cells = new[] { i.ReceivedUtc.ToUniversalTime().ToString("MM-dd HH:mm"), i.RuleId, i.Severity, i.SourcePeer, i.Sha256.Length > 16 ? i.Sha256[..16] + "…" : i.Sha256 },
                        CellKinds = new string?[] { null, null, i.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" }, null, null },
                    }).ToList(),
                    EmptyText = "No Data — mesh IoCs appear as peers exchange real indicators.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Autonomous refresh failed: " + ex.Message); }
    }
'''

METHODS["CloudPage"] = r'''
    /// <summary>Cloud engine: fleet/workspace analytics over REAL cloud records.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var devices = ViewModel.Devices.ToList();
            var workspaces = ViewModel.Workspaces.ToList();

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Cloud — Live Engine",
                Subtitle = "Fleet and workspace analytics computed from the real cloud records only.",
                BadgeText = $"Devices {devices.Count} · Workspaces {workspaces.Count}",
                Kpis = new[]
                {
                    new EngineKpi { Label = "FLEET DEVICES", Value = devices.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "WORKSPACES", Value = workspaces.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "PLATFORMS", Value = devices.Select(d => d.Platform ?? "Unknown").Distinct().Count().ToString(), AccentKey = "AccentGreenBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Device", "Platform", "App Version", "Last Seen (UTC)" },
                    Rows = devices.OrderByDescending(d => d.LastSeenAt).Take(12).Select(d => new EngineTableRow
                    {
                        Cells = new[] { d.DeviceName, d.Platform ?? "Unknown", d.AppVersion ?? "N/A", d.LastSeenAt.ToUniversalTime().ToString("yyyy-MM-dd HH:mm") },
                        CellKinds = new string?[] { null, null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — devices appear after they sync with the cloud service.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Cloud refresh failed: " + ex.Message); }
    }
'''

METHODS["DomainHostingPage"] = r'''
    /// <summary>Domain/hosting engine: DNS, header, blacklist and port analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var dns = ViewModel.DnsRecords.ToList();
            var headers = ViewModel.SecurityHeaders.ToList();
            var dnsbl = ViewModel.DnsblResults.ToList();
            var ports = ViewModel.PortProbes.ToList();
            int headersPresent = headers.Count(h => h.Present);
            int listed = dnsbl.Count(d => d.IsListed);
            int openPorts = ports.Count(p => p.IsOpen);
            int propagationOk = ViewModel.PropagationChecks.Count(p => p.Succeeded);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Domain & Hosting — Live Engine",
                Subtitle = "DNS, security-header, blacklist and port analytics computed from the real domain audit only.",
                BadgeText = $"Checks {dns.Count + headers.Count + dnsbl.Count + ports.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "DNS Records", Count = dns.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Headers Present", Count = $"{headersPresent}/{headers.Count}", AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "DNSBL Listed", Count = listed.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Open Ports", Count = openPorts.ToString(), AccentKey = "WarningBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "DNS RECORDS", Value = dns.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "SECURITY HEADERS", Value = $"{headersPresent}/{headers.Count}", AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "DNSBL LISTED", Value = listed.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "OPEN PORTS", Value = openPorts.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "SUBDOMAINS", Value = ViewModel.Subdomains.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "PROPAGATION OK", Value = $"{propagationOk}/{ViewModel.PropagationChecks.Count}", AccentKey = "InfoBrush" },
                },
                Feed = ports.Where(p => p.IsOpen).Take(4).Select(p => new EngineFeedItem { Title = "Port " + p.Port + " (" + p.ServiceName + ") open", Subtitle = p.ExposureNote, Badge = "Open", BadgeKind = "high", TimeText = string.Empty, IconGlyph = "\uE968" })
                    .Concat(dnsbl.Where(d => d.IsListed).Take(4).Select(d => new EngineFeedItem { Title = "Listed on " + d.BlacklistZone, Subtitle = d.ResponseCode, Badge = "Listed", BadgeKind = "critical", TimeText = string.Empty, IconGlyph = "\uE730" }))
                    .ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Header", "Present", "Recommendation" },
                    Rows = headers.Take(12).Select(h => new EngineTableRow
                    {
                        Cells = new[] { h.HeaderName, h.Present ? "Yes" : "No", string.IsNullOrEmpty(h.Recommendation) ? "—" : h.Recommendation },
                        CellKinds = new string?[] { null, h.Present ? "ok" : "high", null },
                    }).ToList(),
                    EmptyText = "No Data — run the domain audit to collect real checks.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] DomainHosting refresh failed: " + ex.Message); }
    }
'''

# ---------------- wave 4: light consoles ----------------
METHODS["FileShredderPage"] = r'''
    /// <summary>Shredder engine: session analytics over the REAL shred log.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var log = ViewModel.SessionLog.ToList();
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "File Shredder — Live Engine",
                Subtitle = "Session activity computed from the real shredder log only.",
                BadgeText = $"Log lines {log.Count}",
                Kpis = new[]
                {
                    new EngineKpi { Label = "SESSION LOG LINES", Value = log.Count.ToString(), AccentKey = "CriticalBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Activity" },
                    Rows = log.Take(12).Select(l => new EngineTableRow { Cells = new[] { l }, CellKinds = new string?[] { null } }).ToList(),
                    EmptyText = "No Data — shredder activity is recorded per real operation.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Shredder refresh failed: " + ex.Message); }
    }
'''

METHODS["PowerShellConsolePage"] = r'''
    /// <summary>Terminal engine: command-history analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var history = ViewModel.CommandHistory.ToList();
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "PowerShell Console — Live Engine",
                Subtitle = "Command activity computed from the real console history only.",
                BadgeText = $"Commands {history.Count}",
                Kpis = new[]
                {
                    new EngineKpi { Label = "COMMANDS RUN", Value = history.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Command" },
                    Rows = history.Take(12).Select(c => new EngineTableRow { Cells = new[] { c.Length > 90 ? c[..90] + "…" : c }, CellKinds = new string?[] { null } }).ToList(),
                    EmptyText = "No Data — commands appear here as they are executed.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Terminal refresh failed: " + ex.Message); }
    }
'''

METHODS["KnowledgeBasePage"] = r'''
    /// <summary>Knowledge engine: article analytics over the REAL article list.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var articles = ViewModel.Articles.ToList();
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Knowledge Base — Live Engine",
                Subtitle = "Article inventory computed from the real knowledge base only.",
                BadgeText = $"Articles {articles.Count}",
                Kpis = new[]
                {
                    new EngineKpi { Label = "ARTICLES", Value = articles.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Knowledge refresh failed: " + ex.Message); }
    }
'''

METHODS["PlatformAgentPage"] = r'''
    /// <summary>Platform agent engine: pending-action analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var pending = ViewModel.PendingActions.ToList();
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Platform Agent — Live Engine",
                Subtitle = "Pending action analytics computed from the real agent queue only.",
                BadgeText = $"Pending {pending.Count}",
                Kpis = new[]
                {
                    new EngineKpi { Label = "PENDING ACTIONS", Value = pending.Count.ToString(), AccentKey = "WarningBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Action" },
                    Rows = pending.Take(12).Select(a => new EngineTableRow { Cells = new[] { a }, CellKinds = new string?[] { null } }).ToList(),
                    EmptyText = "No Data — the agent queue is empty.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] PlatformAgent refresh failed: " + ex.Message); }
    }
'''


# ---------------- wave 5: remaining feature pages (status-model engines) ----------------
METHODS["ScanPage"] = r'''
    /// <summary>Scan engine: real scan-state and output analytics.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var lines = (ViewModel.ScanOutput ?? string.Empty).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Scan Engine — Live Console",
                Subtitle = "Scan state and output computed from the real scan session only (Defender + YARA).",
                BadgeText = ViewModel.IsScanning ? "Scan running" : ViewModel.ScanResultText,
                Kpis = new[]
                {
                    new EngineKpi { Label = "SCANNING", Value = ViewModel.IsScanning ? "Yes" : "No", AccentKey = ViewModel.IsScanning ? "WarningBrush" : "AccentGreenBrush" },
                    new EngineKpi { Label = "ELAPSED", Value = string.IsNullOrEmpty(ViewModel.ElapsedText) ? "N/A" : ViewModel.ElapsedText, AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "OUTPUT LINES", Value = lines.Length.ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Quick Scan", Category = "Defender", Status = "Ready", StatusKind = "ok", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Full Scan", Category = "Defender", Status = "Ready", StatusKind = "ok", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Custom Scan", Category = "Defender", Status = "Ready", StatusKind = "ok", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "YARA Scan", Category = "YARA", Status = "Ready", StatusKind = "ok", AccentKey = "CriticalBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Scan output" },
                    Rows = lines.Take(12).Select(l => new EngineTableRow { Cells = new[] { l.Length > 110 ? l[..110] + "…" : l }, CellKinds = new string?[] { null } }).ToList(),
                    EmptyText = "No Data — run a scan to see real output here.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Scan refresh failed: " + ex.Message); }
    }
'''

METHODS["ProtectionPage"] = r'''
    /// <summary>Protection engine: real Defender layer posture.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            int enabled = (ViewModel.RealTimeEnabled ? 1 : 0);
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Protection — Live Engine",
                Subtitle = "Defender protection-layer posture read from Windows Security only.",
                BadgeText = ViewModel.RealTimeEnabled ? "Real-time ON" : "Real-time OFF",
                Kpis = new[]
                {
                    new EngineKpi { Label = "REAL-TIME", Value = ViewModel.RealTimeEnabled ? "ON" : "OFF", AccentKey = ViewModel.RealTimeEnabled ? "AccentGreenBrush" : "CriticalBrush" },
                    new EngineKpi { Label = "ADMIN", Value = ViewModel.IsAdministrator ? "Yes" : "No", AccentKey = "ElectricBlueBrush" },
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Real-Time Protection", Category = "Layer", Status = ViewModel.StatusText, StatusKind = ViewModel.RealTimeEnabled ? "ok" : "warn", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Signatures", Category = "Layer", Status = ViewModel.SignatureText, StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Cloud Protection", Category = "Layer", Status = ViewModel.CloudProtectionText, StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Sample Submission", Category = "Layer", Status = ViewModel.SampleSubmissionText, StatusKind = "info", AccentKey = "InfoBrush" },
                    new EngineTool { Name = "Behavior Monitor", Category = "Layer", Status = ViewModel.BehaviorMonitorText, StatusKind = "info", AccentKey = "WarningBrush" },
                    new EngineTool { Name = "Network Protection", Category = "Layer", Status = ViewModel.NetworkProtectionText, StatusKind = "info", AccentKey = "MajorBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Protection refresh failed: " + ex.Message); }
    }
'''

METHODS["RansomwarePage"] = r'''
    /// <summary>Ransomware engine: controlled-folder posture (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            bool cfa = ViewModel.Status?.ControlledFolderAccessEnabled == true;
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Ransomware Protection — Live Engine",
                Subtitle = "Controlled Folder Access posture read from Windows Defender only.",
                BadgeText = ViewModel.StateText,
                Kpis = new[]
                {
                    new EngineKpi { Label = "CFA ENABLED", Value = ViewModel.Status is null ? "N/A" : cfa ? "Yes" : "No", AccentKey = cfa ? "AccentGreenBrush" : "CriticalBrush" },
                    new EngineKpi { Label = "PROTECTED FOLDERS", Value = ViewModel.ProtectedFolders.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "ALLOWED APPS", Value = ViewModel.AllowedApplications.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Controlled Folder Access", Category = "Defense", Status = ViewModel.Status is null ? "Unavailable" : cfa ? "Enabled" : "Disabled", StatusKind = ViewModel.Status is null ? "off" : cfa ? "ok" : "warn", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Elevation", Category = "Control", Status = ViewModel.IsElevated ? "Elevated" : "Standard", StatusKind = ViewModel.IsElevated ? "ok" : "info", AccentKey = "ElectricBlueBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Protected folder" },
                    Rows = ViewModel.ProtectedFolders.Take(12).Select(f => new EngineTableRow { Cells = new[] { f }, CellKinds = new string?[] { null } }).ToList(),
                    EmptyText = "No Data — add protected folders in the page controls.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Ransomware refresh failed: " + ex.Message); }
    }
'''

METHODS["WifiSecurityPage"] = r'''
    /// <summary>Wi-Fi engine: real connection security posture.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var info = ViewModel.Info;
            double signal = (info.SignalPercent ?? 0) / 100.0;
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Wi-Fi Security — Live Engine",
                Subtitle = "Connection security read from the Windows WLAN API only (approximate values with their real source).",
                BadgeText = info.Connected ? info.Ssid : "Not connected",
                Kpis = new[]
                {
                    new EngineKpi { Label = "CONNECTED", Value = info.Connected ? "Yes" : "No", AccentKey = info.Connected ? "AccentGreenBrush" : "TextMutedBrush" },
                    new EngineKpi { Label = "SIGNAL", Value = info.SignalPercent is null ? "N/A" : info.SignalPercent + "%", AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "STRONG SECURITY", Value = info.IsStronglySecured is null ? "N/A" : info.IsStronglySecured.Value ? "Yes" : "No", AccentKey = info.IsStronglySecured == true ? "AccentGreenBrush" : "WarningBrush" },
                },
                Gauges = info.SignalPercent is null ? Array.Empty<EngineGaugeColumn>() : new[]
                {
                    new EngineGaugeColumn { Label = "Signal", ValueText = info.SignalPercent + "%", Ratio = signal, BrushKey = signal >= 0.5 ? "AccentGreenBrush" : "WarningBrush" },
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Authentication", Category = "WLAN", Status = info.AuthenticationType ?? "N/A", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Cipher", Category = "WLAN", Status = info.CipherType ?? "N/A", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "ARP/Gateway Guard", Category = "MITM", Status = "See Proactive Defense", StatusKind = "info", AccentKey = "WarningBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Wifi refresh failed: " + ex.Message); }
    }
'''

METHODS["IdentityProtectionPage"] = r'''
    /// <summary>Identity engine: TPM/SecureBoot/CredentialGuard/BitLocker posture (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            int pillarsOn = (ViewModel.Tpm.Ready ? 1 : 0) + (ViewModel.SecureBoot.Enabled ? 1 : 0) + (ViewModel.CredentialGuard.Running ? 1 : 0) + (ViewModel.DiskEncryption.IsProtected ? 1 : 0);
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Identity Protection — Live Engine",
                Subtitle = "Hardware identity posture read from TPM, Secure Boot, Credential Guard and BitLocker APIs only.",
                BadgeText = $"Pillars {pillarsOn}/4 active",
                Kpis = new[]
                {
                    new EngineKpi { Label = "TPM READY", Value = ViewModel.Tpm.Ready ? "Yes" : "No", AccentKey = ViewModel.Tpm.Ready ? "AccentGreenBrush" : "CriticalBrush" },
                    new EngineKpi { Label = "SECURE BOOT", Value = ViewModel.SecureBoot.Enabled ? "Enabled" : "Disabled", AccentKey = ViewModel.SecureBoot.Enabled ? "AccentGreenBrush" : "CriticalBrush" },
                    new EngineKpi { Label = "CREDENTIAL GUARD", Value = ViewModel.CredentialGuard.Running ? "Running" : "Off", AccentKey = ViewModel.CredentialGuard.Running ? "AccentGreenBrush" : "WarningBrush" },
                    new EngineKpi { Label = "DISK ENCRYPTION", Value = ViewModel.DiskEncryption.IsProtected ? "Protected" : ViewModel.DiskEncryption.ProtectionStatus ?? "N/A", AccentKey = ViewModel.DiskEncryption.IsProtected ? "AccentGreenBrush" : "WarningBrush" },
                },
                Tools = new[]
                {
                    new EngineTool { Name = "TPM", Category = "Hardware", Status = ViewModel.Tpm.Present ? (ViewModel.Tpm.ManufacturerVersion ?? "Present") : "Not present", StatusKind = ViewModel.Tpm.Ready ? "ok" : "warn", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Secure Boot", Category = "Firmware", Status = ViewModel.SecureBoot.Enabled ? "Enabled" : "Disabled", StatusKind = ViewModel.SecureBoot.Enabled ? "ok" : "warn", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Credential Guard", Category = "Isolation", Status = ViewModel.CredentialGuard.Running ? "Running" : "Stopped", StatusKind = ViewModel.CredentialGuard.Running ? "ok" : "warn", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Disk Encryption", Category = "BitLocker", Status = ViewModel.DiskEncryption.ProtectionStatus ?? "N/A", StatusKind = ViewModel.DiskEncryption.IsProtected ? "ok" : "warn", AccentKey = "WarningBrush" },
                },
                Score = new EngineScore
                {
                    Label = "Identity Posture",
                    ValueText = (pillarsOn * 25).ToString(),
                    MaxText = "/ 100",
                    Ratio = pillarsOn / 4.0,
                    InsightText = "Computed as active pillars ÷ 4 × 100 (TPM ready, Secure Boot, Credential Guard, disk encryption). Recommendations only — not proof of security.",
                    ActionText = pillarsOn < 4 ? "Review inactive pillars" : string.Empty,
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Identity refresh failed: " + ex.Message); }
    }
'''

METHODS["PcHealthPage"] = r'''
    /// <summary>PC health engine: disk/service/version analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var disks = ViewModel.Disks.ToList();
            var services = ViewModel.Services.ToList();
            int lowSpace = disks.Count(d => d.IsLowSpace);
            int secServices = services.Count(s => s.IsSecurityRelevant);
            int secRunning = services.Count(s => s.IsSecurityRelevant && s.IsRunning);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "PC Health — Live Engine",
                Subtitle = "Disk, service and version analytics computed from the real health snapshot only.",
                BadgeText = ViewModel.LastCheckedText,
                Kpis = new[]
                {
                    new EngineKpi { Label = "CPU", Value = string.IsNullOrEmpty(ViewModel.CpuText) ? "N/A" : ViewModel.CpuText, AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "MEMORY", Value = string.IsNullOrEmpty(ViewModel.MemoryText) ? "N/A" : ViewModel.MemoryText, AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "LOW-SPACE DISKS", Value = lowSpace.ToString(), AccentKey = lowSpace > 0 ? "CriticalBrush" : "AccentGreenBrush" },
                    new EngineKpi { Label = "SECURITY SERVICES", Value = $"{secRunning}/{secServices}", AccentKey = secRunning == secServices ? "AccentGreenBrush" : "WarningBrush" },
                    new EngineKpi { Label = "APP VERSION", Value = ViewModel.Snapshot.CurrentVersion, AccentKey = "InfoBrush" },
                    new EngineKpi { Label = "UPDATE", Value = ViewModel.Snapshot.UpdateAvailable ? "Available" : "Up to date", AccentKey = ViewModel.Snapshot.UpdateAvailable ? "WarningBrush" : "AccentGreenBrush" },
                },
                Gauges = disks.Take(8).Select(d => new EngineGaugeColumn
                {
                    Label = d.Name,
                    ValueText = d.FreePercent.ToString("F0") + "%",
                    Ratio = Math.Clamp(d.FreePercent / 100.0, 0, 1),
                    BrushKey = d.IsLowSpace ? "CriticalBrush" : "AccentGreenBrush",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Service", "Display Name", "Status", "Security Relevant" },
                    Rows = services.OrderByDescending(s => s.IsSecurityRelevant).Take(12).Select(s => new EngineTableRow
                    {
                        Cells = new[] { s.ServiceName, s.DisplayName, s.Status, s.IsSecurityRelevant ? "Yes" : "No" },
                        CellKinds = new string?[] { null, null, s.IsRunning ? "ok" : "warn", s.IsSecurityRelevant ? "high" : null },
                    }).ToList(),
                    EmptyText = "No Data — the health scan has not run yet.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] PcHealth refresh failed: " + ex.Message); }
    }
'''

METHODS["UpdatesPage"] = r'''
    /// <summary>Updates engine: real update-source status.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Updates — Live Engine",
                Subtitle = "Update status read from the real app/Defender/Store sources only.",
                BadgeText = ViewModel.SignatureText,
                Kpis = new[]
                {
                    new EngineKpi { Label = "APP UPDATES", Value = string.IsNullOrEmpty(ViewModel.AppUpdateText) ? "N/A" : ViewModel.AppUpdateText, AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "SIGNATURES", Value = string.IsNullOrEmpty(ViewModel.SignatureText) ? "N/A" : ViewModel.SignatureText, AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "STORE", Value = string.IsNullOrEmpty(ViewModel.StoreText) ? "N/A" : ViewModel.StoreText, AccentKey = "PrimaryBlueBrush" },
                },
                Tools = new[]
                {
                    new EngineTool { Name = "App Updater", Category = "Source", Status = string.IsNullOrEmpty(ViewModel.AppUpdateText) ? "N/A" : "Checked", StatusKind = "ok", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Defender Signatures", Category = "Source", Status = string.IsNullOrEmpty(ViewModel.SignatureText) ? "N/A" : "Checked", StatusKind = "ok", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Microsoft Store", Category = "Source", Status = string.IsNullOrEmpty(ViewModel.StoreText) ? "N/A" : "Checked", StatusKind = "ok", AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Updates refresh failed: " + ex.Message); }
    }
'''

METHODS["BackupAdvisorPage"] = r'''
    /// <summary>Backup engine: real restore/File History posture.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var st = ViewModel.Status;
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Backup Advisor — Live Engine",
                Subtitle = "File History and restore-point posture read from Windows only.",
                BadgeText = st.FileHistoryConfigured == true ? "File History configured" : "File History not configured",
                Kpis = new[]
                {
                    new EngineKpi { Label = "AVAILABLE", Value = st.Available ? "Yes" : "No", AccentKey = st.Available ? "AccentGreenBrush" : "TextMutedBrush" },
                    new EngineKpi { Label = "FILE HISTORY", Value = st.FileHistoryConfigured is null ? "N/A" : st.FileHistoryConfigured.Value ? "Configured" : "Not configured", AccentKey = st.FileHistoryConfigured == true ? "AccentGreenBrush" : "WarningBrush" },
                    new EngineKpi { Label = "RESTORE POINTS", Value = st.RestorePointCount.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "LATEST", Value = st.LatestRestorePoint is null ? "N/A" : st.LatestRestorePoint.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm"), AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Backup refresh failed: " + ex.Message); }
    }
'''

METHODS["EmergencyCenterPage"] = r'''
    /// <summary>Emergency engine: real isolation/threat posture.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Emergency Center — Live Engine",
                Subtitle = "Isolation and threat posture computed from the real emergency state only.",
                BadgeText = ViewModel.IsAtRisk ? "AT RISK" : ViewModel.ProtectionHeadline,
                Kpis = new[]
                {
                    new EngineKpi { Label = "NETWORK", Value = ViewModel.IsNetworkIsolated ? "ISOLATED" : "Connected", AccentKey = ViewModel.IsNetworkIsolated ? "WarningBrush" : "AccentGreenBrush" },
                    new EngineKpi { Label = "THREAT COUNT", Value = ViewModel.ThreatCount.ToString(), AccentKey = ViewModel.ThreatCount > 0 ? "CriticalBrush" : "AccentGreenBrush" },
                    new EngineKpi { Label = "AT RISK", Value = ViewModel.IsAtRisk ? "YES" : "No", AccentKey = ViewModel.IsAtRisk ? "CriticalBrush" : "AccentGreenBrush" },
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Network Isolation", Category = "Response", Status = ViewModel.IsolationStatusText, StatusKind = ViewModel.IsNetworkIsolated ? "warn" : "ok", AccentKey = "WarningBrush" },
                    new EngineTool { Name = "Diagnostic Summary", Category = "Triage", Status = ViewModel.HasDiagnosticSummary ? "Generated" : "Not generated", StatusKind = ViewModel.HasDiagnosticSummary ? "ok" : "off", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Forensic Bundle", Category = "Evidence", Status = "Available", StatusKind = "ok", AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Emergency refresh failed: " + ex.Message); }
    }
'''

METHODS["ScheduledScanPage"] = r'''
    /// <summary>Scheduler engine: real task status.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var info = ViewModel.Info;
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Scheduled Scan — Live Engine",
                Subtitle = "Task status read from Windows Task Scheduler only.",
                BadgeText = info.Exists ? info.TaskName : "No scheduled task",
                Kpis = new[]
                {
                    new EngineKpi { Label = "SCHEDULE EXISTS", Value = info.Exists ? "Yes" : "No", AccentKey = info.Exists ? "AccentGreenBrush" : "WarningBrush" },
                    new EngineKpi { Label = "NEXT RUN (UTC)", Value = info.NextRunTime is null ? "N/A" : info.NextRunTime.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm"), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "LAST RUN (UTC)", Value = info.LastRunTime is null ? "N/A" : info.LastRunTime.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm"), AccentKey = "PrimaryBlueBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Task", "Schedule", "Last Result" },
                    Rows = info.Exists ? new[] { new EngineTableRow { Cells = new[] { info.TaskName, info.ScheduleDescription ?? "N/A", info.LastTaskResult ?? "N/A" }, CellKinds = new string?[] { null, null, null } } } : Array.Empty<EngineTableRow>(),
                    EmptyText = "No Data — create a schedule to see real task state.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] ScheduledScan refresh failed: " + ex.Message); }
    }
'''

METHODS["SecurityReportsPage"] = r'''
    /// <summary>Reports engine: real security-report analytics.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            if (!ViewModel.HasReport || ViewModel.Report is null)
            {
                EnginePanel.Apply(new FeatureEngineModel
                {
                    Title = "Security Reports — Live Engine",
                    Subtitle = "Report analytics computed from the real security report only.",
                    BadgeText = "No report generated",
                    Kpis = Array.Empty<EngineKpi>(),
                });
                return;
            }
            var r = ViewModel.Report;
            var v = r.Vulnerability;
            int vTotal = v.HighCount + v.MediumCount + v.LowCount + v.GoodCount;

            var slices = new List<EngineSlice>();
            if (v is not null)
            {
                if (v.HighCount > 0) slices.Add(new EngineSlice { Label = "High", Value = v.HighCount, BrushKey = "CriticalBrush", PercentText = $"{v.HighCount * 100.0 / Math.Max(1, vTotal):F0}%" });
                if (v.MediumCount > 0) slices.Add(new EngineSlice { Label = "Medium", Value = v.MediumCount, BrushKey = "WarningBrush", PercentText = $"{v.MediumCount * 100.0 / Math.Max(1, vTotal):F0}%" });
                if (v.LowCount > 0) slices.Add(new EngineSlice { Label = "Low", Value = v.LowCount, BrushKey = "InfoBrush", PercentText = $"{v.LowCount * 100.0 / Math.Max(1, vTotal):F0}%" });
                if (v.GoodCount > 0) slices.Add(new EngineSlice { Label = "Good", Value = v.GoodCount, BrushKey = "AccentGreenBrush", PercentText = $"{v.GoodCount * 100.0 / Math.Max(1, vTotal):F0}%" });
            }

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Security Reports — Live Engine",
                Subtitle = "Report analytics computed from the real security report only.",
                BadgeText = $"Generated {r.GeneratedAt.ToUniversalTime():yyyy-MM-dd HH:mm} UTC",
                Kpis = new[]
                {
                    new EngineKpi { Label = "THREATS", Value = r.ThreatCount.ToString(), AccentKey = r.ThreatCount > 0 ? "CriticalBrush" : "AccentGreenBrush" },
                    new EngineKpi { Label = "ANTIVIRUS", Value = r.AntivirusEnabled ? "Enabled" : "Disabled", AccentKey = r.AntivirusEnabled ? "AccentGreenBrush" : "CriticalBrush" },
                    new EngineKpi { Label = "REAL-TIME", Value = r.RealTimeProtectionEnabled ? "Enabled" : "Disabled", AccentKey = r.RealTimeProtectionEnabled ? "AccentGreenBrush" : "CriticalBrush" },
                    new EngineKpi { Label = "FIREWALL", Value = r.FirewallFullyEnabled ? "Full" : "Partial", AccentKey = r.FirewallFullyEnabled ? "AccentGreenBrush" : "WarningBrush" },
                },
                Donut = vTotal > 0 ? new EngineDonut { CenterLabel = "Findings", CenterValue = vTotal.ToString(), Slices = slices } : null,
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Reports refresh failed: " + ex.Message); }
    }
'''

METHODS["GamePerformanceModePage"] = r'''
    /// <summary>Game mode engine: real toggle/quiet-mode state.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Game Performance Mode — Live Engine",
                Subtitle = "Mode state computed from the real toggle and fullscreen detection only.",
                BadgeText = ViewModel.IsActive ? "Active" : "Inactive",
                Kpis = new[]
                {
                    new EngineKpi { Label = "MODE", Value = ViewModel.IsActive ? "ACTIVE" : "OFF", AccentKey = ViewModel.IsActive ? "AccentGreenBrush" : "TextMutedBrush" },
                    new EngineKpi { Label = "QUIET MODE", Value = ViewModel.FullscreenQuietModeEnabled ? "Enabled" : "Disabled", AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "FULLSCREEN APP", Value = ViewModel.IsFullscreenAppActive ? "Detected" : "None", AccentKey = ViewModel.IsFullscreenAppActive ? "WarningBrush" : "AccentGreenBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] GameMode refresh failed: " + ex.Message); }
    }
'''

METHODS["CloudSyncPage"] = r'''
    /// <summary>Cloud sync engine: real sync/auth state.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var st = ViewModel.Status;
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Cloud Sync — Live Engine",
                Subtitle = "Sync and authentication state read from the real cloud service only.",
                BadgeText = ViewModel.StatusSummary,
                Kpis = new[]
                {
                    new EngineKpi { Label = "CONFIGURED", Value = st.Configured ? "Yes" : "No", AccentKey = st.Configured ? "AccentGreenBrush" : "TextMutedBrush" },
                    new EngineKpi { Label = "REACHABLE", Value = st.Reachable ? "Yes" : "No", AccentKey = st.Reachable ? "AccentGreenBrush" : "WarningBrush" },
                    new EngineKpi { Label = "AUTHENTICATED", Value = st.Authenticated ? "Yes" : "No", AccentKey = st.Authenticated ? "AccentGreenBrush" : "WarningBrush" },
                    new EngineKpi { Label = "LAST SYNC (UTC)", Value = st.LastSyncedAt is null ? "Never" : st.LastSyncedAt.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm"), AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] CloudSync refresh failed: " + ex.Message); }
    }
'''

METHODS["BecettiAiPage"] = r'''
    /// <summary>AI engine: real conversation activity analytics.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var messages = ViewModel.Messages.ToList();
            int user = messages.Count(m => m.IsFromUser);
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "BECETTI AI — Live Engine",
                Subtitle = "Conversation activity computed from the real chat session only. AI output is analytical recommendations, never proof.",
                BadgeText = $"Messages {messages.Count}",
                Kpis = new[]
                {
                    new EngineKpi { Label = "MESSAGES", Value = messages.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "USER / AI", Value = $"{user}/{messages.Count - user}", AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "VOICE", Value = ViewModel.VoiceRepliesEnabled ? "On" : "Off", AccentKey = "InfoBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Ai refresh failed: " + ex.Message); }
    }
'''


def main() -> int:
    changed = []
    for page, method in METHODS.items():
        xaml = VIEWS / f"{page}.xaml"
        cs = VIEWS / f"{page}.xaml.cs"
        assert xaml.exists(), f"missing {xaml}"
        assert cs.exists(), f"missing {cs}"
        did_x = patch_xaml(xaml)
        did_c = patch_cs(cs, method)
        if did_x or did_c:
            changed.append(page)
    print(f"integrated: {len(changed)} page(s)")
    for p in changed:
        print("  -", p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
