using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class SocOperationsPage : Page
{
    public SocOperationsViewModel ViewModel { get; }

    public SocOperationsPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<SocOperationsViewModel>();
        DataContext = ViewModel;
        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    /// <summary>
    /// Builds the shared engine console model from this page's REAL SIEM / ETW /
    /// Sigma / SOAR data. Counts and severities come only from live collections;
    /// the readiness score uses the documented formula stated in its own insight
    /// text. Nothing here is decorative.
    /// </summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var alerts = ViewModel.SiemIncidents.ToList();
            var matches = ViewModel.SigmaMatches.ToList();

            int critical = alerts.Count(a => string.Equals(a.Severity, "Critical", StringComparison.OrdinalIgnoreCase))
                         + matches.Count(m => string.Equals(m.Level, "critical", StringComparison.OrdinalIgnoreCase));
            int high = alerts.Count(a => string.Equals(a.Severity, "High", StringComparison.OrdinalIgnoreCase))
                     + matches.Count(m => string.Equals(m.Level, "high", StringComparison.OrdinalIgnoreCase));
            int medium = alerts.Count(a => string.Equals(a.Severity, "Medium", StringComparison.OrdinalIgnoreCase))
                       + matches.Count(m => string.Equals(m.Level, "medium", StringComparison.OrdinalIgnoreCase));
            int low = alerts.Count(a => string.Equals(a.Severity, "Low", StringComparison.OrdinalIgnoreCase))
                    + matches.Count(m => string.Equals(m.Level, "low", StringComparison.OrdinalIgnoreCase));
            int total = critical + high + medium + low;

            double readiness = Math.Clamp(1.0 - (critical * 0.10 + high * 0.05 + medium * 0.02), 0, 1) * 100;

            var donutSlices = new List<EngineSlice>();
            if (total > 0)
            {
                if (critical > 0) donutSlices.Add(new EngineSlice { Label = "Critical", Value = critical, BrushKey = "CriticalBrush", PercentText = $"{critical * 100.0 / total:F0}%" });
                if (high > 0) donutSlices.Add(new EngineSlice { Label = "High", Value = high, BrushKey = "MajorBrush", PercentText = $"{high * 100.0 / total:F0}%" });
                if (medium > 0) donutSlices.Add(new EngineSlice { Label = "Medium", Value = medium, BrushKey = "WarningBrush", PercentText = $"{medium * 100.0 / total:F0}%" });
                if (low > 0) donutSlices.Add(new EngineSlice { Label = "Low", Value = low, BrushKey = "InfoBrush", PercentText = $"{low * 100.0 / total:F0}%" });
            }

            var topRules = matches
                .GroupBy(m => m.RuleTitle)
                .Select(g => new EngineBar
                {
                    Label = g.Key,
                    ValueText = g.Count().ToString(),
                    Ratio = matches.Count == 0 ? 0 : (double)g.Count() / matches.Count,
                    BrushKey = "PrimaryBlueBrush",
                })
                .OrderByDescending(b => double.Parse(b.ValueText))
                .Take(6)
                .ToList();

            var feed = new List<EngineFeedItem>();
            feed.AddRange(alerts.OrderByDescending(a => a.DetectedAt).Take(5).Select(a => new EngineFeedItem
            {
                Title = a.Title,
                Subtitle = string.IsNullOrEmpty(a.MitreTechniqueId) ? a.RuleId : $"MITRE {a.MitreTechniqueId} · {a.RuleId}",
                Badge = a.Severity,
                BadgeKind = a.Severity.ToLowerInvariant() switch
                {
                    "critical" => "critical",
                    "high" => "high",
                    "medium" => "medium",
                    _ => "low",
                },
                TimeText = a.DetectedAt.ToUniversalTime().ToString("HH:mm:ss 'UTC'"),
                IconGlyph = "\uE730",
            }));
            feed.AddRange(matches.OrderByDescending(m => m.Timestamp).Take(5).Select(m => new EngineFeedItem
            {
                Title = m.RuleTitle,
                Subtitle = $"Event {m.EventId} · {m.LogName}",
                Badge = m.Level,
                BadgeKind = m.Level.ToLowerInvariant() switch
                {
                    "critical" => "critical",
                    "high" => "high",
                    "medium" => "medium",
                    _ => "low",
                },
                TimeText = m.Timestamp.ToUniversalTime().ToString("HH:mm:ss 'UTC'"),
                IconGlyph = "\uE945",
            }));

            var tableRows = alerts.OrderByDescending(a => a.DetectedAt).Take(12).Select(a => new EngineTableRow
            {
                Cells = new[]
                {
                    a.DetectedAt.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss"),
                    a.Severity,
                    string.IsNullOrEmpty(a.MitreTechniqueId) ? "—" : a.MitreTechniqueId,
                    a.Title,
                    a.EventCount.ToString(),
                },
                CellKinds = new string?[]
                {
                    null,
                    a.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" },
                    null, null, null,
                },
            }).ToList();

            // SOC-page archetype (reference "صور مشروع"): security-events heat
            // grid (sigma matches by hour of day), 7-day alert gauges and the
            // dual-line analytics (matches vs correlated incidents per UTC day).
            var heat = new double[24];
            foreach (var m in matches)
                heat[m.Timestamp.ToUniversalTime().Hour] += 1;
            double heatMax = heat.DefaultIfEmpty(0).Max();
            var heatCells = heatMax <= 0 ? Array.Empty<double>() : heat.Select(h => h / heatMax).ToList();

            var matchDays = matches.GroupBy(m => m.Timestamp.UtcDateTime.Date).ToDictionary(g => g.Key, g => g.Count());
            var alertDays = alerts.GroupBy(a => a.DetectedAt.UtcDateTime.Date).ToDictionary(g => g.Key, g => g.Count());
            var dayBuckets = matchDays.Keys.Union(alertDays.Keys)
                .OrderBy(d => d)
                .TakeLast(7)
                .Select(d => (label: d.ToString("MM-dd"),
                              matches: matchDays.GetValueOrDefault(d),
                              incidents: alertDays.GetValueOrDefault(d)))
                .ToList();

            var alertGaps = alerts.OrderBy(a => a.DetectedAt).Select(a => a.DetectedAt).ToList();
            double meanGapMin = alertGaps.Count < 2 ? -1 :
                alertGaps.Zip(alertGaps.Skip(1), (a, b) => (b - a).TotalMinutes).Average();
            string lastCorrelation = alerts.Count == 0 ? "N/A" :
                alerts.Max(a => a.DetectedAt).ToUniversalTime().ToString("MM-dd HH:mm");

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "SOC Operations — Live Engine",
                Subtitle = "Local SIEM correlation · Sigma detections · ETW telemetry · SOAR containment — computed from this machine's live data only.",
                BadgeText = total > 0 ? $"Correlated Alerts {total}" : "No correlated alerts",
                Pills = new[]
                {
                    new EnginePill { Label = "Critical", Count = critical.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "High", Count = high.ToString(), AccentKey = "MajorBrush" },
                    new EnginePill { Label = "Medium", Count = medium.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Low", Count = low.ToString(), AccentKey = "InfoBrush" },
                    new EnginePill { Label = "Sigma Matches", Count = matches.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "SIEM INCIDENTS", Value = alerts.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "SIGMA MATCHES", Value = matches.Count.ToString(), AccentKey = "MajorBrush" },
                    new EngineKpi { Label = "ETW EVENTS", Value = ViewModel.EtwEvents.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "SIGMA RULES", Value = ViewModel.SigmaRules.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "PROCESSES TRACKED", Value = ViewModel.Processes.Count.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "EMAIL FINDINGS", Value = ViewModel.EmlFindings.Count.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "MEAN ALERT GAP (MIN)", Value = meanGapMin < 0 ? "N/A" : meanGapMin.ToString("F1"), AccentKey = "InfoBrush", DeltaText = "computed between consecutive SIEM detections" },
                    new EngineKpi { Label = "LAST CORRELATION (UTC)", Value = lastCorrelation, AccentKey = "ElectricBlueBrush" },
                },
                Donut = total > 0 ? new EngineDonut { CenterLabel = "Alert severity", CenterValue = total.ToString(), Slices = donutSlices } : null,
                Trend = dayBuckets.Count > 1 ? new EngineTrend
                {
                    Series = new[]
                    {
                        new EngineSeries { Name = "Sigma matches", BrushKey = "WarningBrush", Points = dayBuckets.Select(d => (double)d.matches).ToList(), Fill = true },
                        new EngineSeries { Name = "Correlated incidents", BrushKey = "CriticalBrush", Points = dayBuckets.Select(d => (double)d.incidents).ToList(), Fill = true },
                    },
                    XLabels = dayBuckets.Select(d => d.label).ToList(),
                } : null,
                GaugesTitle = "Correlated alerts — last 7 days",
                Gauges = dayBuckets.Select(d => new EngineGaugeColumn
                {
                    Label = d.label,
                    ValueText = d.incidents.ToString(),
                    Ratio = Math.Clamp(d.incidents / Math.Max(1.0, dayBuckets.Max(x => x.incidents)), 0, 1),
                    BrushKey = d.incidents > 0 ? "CriticalBrush" : "AccentGreenBrush",
                }).ToList(),
                HeatCells = heatCells,
                Bars = topRules,
                Feed = feed.OrderBy(f => f.TimeText, StringComparer.Ordinal).Reverse().ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Time (UTC)", "Severity", "MITRE", "Title", "Events" },
                    Rows = tableRows,
                    EmptyText = "No Data — no SIEM incident has been correlated yet on this machine.",
                },
                AiCard = new EngineAiCard
                {
                    Title = "AI Analyst — Security Score actions",
                    Text = total == 0
                        ? "No correlated alerts on this machine right now. Recommendation: keep ETW tracing and Sigma rules active to maintain detection coverage."
                        : $"Our analysis found {crit + high} high-priority action(s): review {crit} critical and {high} high correlated alert(s). Score formula: 100% − 10%×critical − 5%×high − 2%×medium. Recommendations only — not proof of security.",
                    ActionText = total > 0 ? "Improve Security Score" : string.Empty,
                },
                Tools = new[]
                {
                    new EngineTool { Name = "SIEM Correlation", Category = "Detection", Status = alerts.Count > 0 ? $"{alerts.Count} alert(s)" : "Idle — monitoring", StatusKind = alerts.Count > 0 ? "warn" : "ok", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "ETW Tracing", Category = "Telemetry", Status = ViewModel.IsEtwRunning ? "Running" : "Stopped", StatusKind = ViewModel.IsEtwRunning ? "ok" : "off", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Sigma Rules", Category = "Ruleset", Status = $"{ViewModel.SigmaRules.Count} loaded", StatusKind = ViewModel.SigmaRules.Count > 0 ? "ok" : "info", AccentKey = "InfoBrush" },
                    new EngineTool { Name = "SOAR Containment", Category = "Response", Status = $"{ViewModel.SoarExecutionLogs.Count} execution(s)", StatusKind = "info", AccentKey = "WarningBrush" },
                    new EngineTool { Name = "Process Tree", Category = "Visibility", Status = $"{ViewModel.Processes.Count} node(s)", StatusKind = "info", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Email Forensics", Category = "Analysis", Status = $"{ViewModel.EmlFindings.Count} finding(s)", StatusKind = "info", AccentKey = "MajorBrush" },
                    new EngineTool { Name = "Root CA Audit", Category = "Trust", Status = $"{ViewModel.RootCerts.Count} certificate(s)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                },
                Score = new EngineScore
                {
                    Label = "Operational Readiness",
                    ValueText = readiness.ToString("F1"),
                    MaxText = "/ 100",
                    Ratio = readiness / 100.0,
                    InsightText = $"Computed with the documented formula: 100% − 10%×critical({critical}) − 5%×high({high}) − 2%×medium({medium}). AI advice is an analytical recommendation, not proof of security.",
                    ActionText = total > 0 ? "Review correlated alerts below" : string.Empty,
                },
            });
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine("[EnginePanel] SocOperations refresh failed: " + ex.Message);
        }
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        try
        {
            await ViewModel.InitializeAsync();
        }
        catch (Exception ex)
        {
            ViewModel.ErrorMessage = ex.Message;
        }
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        ViewModel.Deactivate();
        base.OnNavigatedFrom(e);
    }

    private async void OnImportSigmaYamlClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var picker = new FileOpenPicker();
            picker.FileTypeFilter.Add(".yml");
            picker.FileTypeFilter.Add(".yaml");
            if (App.MainWindow is not null)
                InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));

            var file = await picker.PickSingleFileAsync();
            if (file is not null)
                await ViewModel.ImportSigmaYamlAsync(file.Path);
        }
        catch (Exception ex)
        {
            ViewModel.ErrorMessage = ex.Message;
        }
    }

    private async void OnOpenEmlFileClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var picker = new FileOpenPicker();
            picker.FileTypeFilter.Add(".eml");
            picker.FileTypeFilter.Add(".txt");
            if (App.MainWindow is not null)
                InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));

            var file = await picker.PickSingleFileAsync();
            if (file is not null)
                await ViewModel.AnalyzeEmlFileAsync(file.Path);
        }
        catch (Exception ex)
        {
            ViewModel.ErrorMessage = ex.Message;
        }
    }
}
