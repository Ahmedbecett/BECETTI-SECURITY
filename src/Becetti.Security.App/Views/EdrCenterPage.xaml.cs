using Becetti.Security.App.ViewModels;
using Becetti.Security.Core.Models;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class EdrCenterPage : Page
{
    public EdrCenterViewModel ViewModel { get; }

    public EdrCenterPage()
    {
        ViewModel = App.Services.GetRequiredService<EdrCenterViewModel>();
        InitializeComponent();
        DataContext = ViewModel;
        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    /// <summary>
    /// Builds the engine console from this page's REAL audit collections
    /// (persistence hunt, hardening checks, FIM, guards). No decorative numbers:
    /// counts are collection sizes and the score uses the formula stated in the
    /// insight text.
    /// </summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var persistence = ViewModel.PersistenceEntries.ToList();
            var hardening = ViewModel.HardeningChecks.ToList();
            int guardDetected = ViewModel.GuardEvents.Count(g => g.ThreatDetected);

            // Real daily buckets from guard events (UTC days with activity, up to 14).
            var guardDays = ViewModel.GuardEvents
                .GroupBy(g => g.Timestamp.UtcDateTime.Date)
                .OrderBy(g => g.Key)
                .TakeLast(14)
                .Select(g => (label: g.Key.ToString("MM-dd"), total: g.Count(), detected: g.Count(x => x.ThreatDetected), quarantined: g.Count(x => x.AutoQuarantined)))
                .ToList();

            int passed = hardening.Count(h => string.Equals(h.Status, "Passed", StringComparison.OrdinalIgnoreCase));
            int warned = hardening.Count(h => string.Equals(h.Status, "Warning", StringComparison.OrdinalIgnoreCase));
            int failed = hardening.Count(h => string.Equals(h.Status, "Failed", StringComparison.OrdinalIgnoreCase));
            int unavailable = hardening.Count - passed - warned - failed;
            int checkedCount = passed + warned + failed;
            double scoreRatio = checkedCount == 0 ? 0 : (double)passed / checkedCount;

            var hardeningSlices = new List<EngineSlice>();
            if (hardening.Count > 0)
            {
                if (passed > 0) hardeningSlices.Add(new EngineSlice { Label = "Passed", Value = passed, BrushKey = "AccentGreenBrush", PercentText = $"{passed * 100.0 / hardening.Count:F0}%" });
                if (warned > 0) hardeningSlices.Add(new EngineSlice { Label = "Warning", Value = warned, BrushKey = "WarningBrush", PercentText = $"{warned * 100.0 / hardening.Count:F0}%" });
                if (failed > 0) hardeningSlices.Add(new EngineSlice { Label = "Failed", Value = failed, BrushKey = "CriticalBrush", PercentText = $"{failed * 100.0 / hardening.Count:F0}%" });
                if (unavailable > 0) hardeningSlices.Add(new EngineSlice { Label = "Unavailable", Value = unavailable, BrushKey = "TextMutedBrush", PercentText = $"{unavailable * 100.0 / hardening.Count:F0}%" });
            }

            var bars = persistence
                .GroupBy(p => string.IsNullOrEmpty(p.Category) ? "Other" : p.Category)
                .Select(g => new EngineBar
                {
                    Label = g.Key,
                    ValueText = g.Count().ToString(),
                    Ratio = persistence.Count == 0 ? 0 : (double)g.Count() / persistence.Count,
                    BrushKey = "PrimaryBlueBrush",
                })
                .OrderByDescending(b => int.Parse(b.ValueText))
                .Take(6)
                .ToList();

            var feed = new List<EngineFeedItem>();
            foreach (var p in persistence.Where(p =>
                         p.SignatureStatus is "Unsigned" or "Invalid" or "Missing")
                         .Take(6))
            {
                feed.Add(new EngineFeedItem
                {
                    Title = p.Name,
                    Subtitle = $"{p.Category} · {p.SignatureStatus}",
                    Badge = p.SignatureStatus,
                    BadgeKind = p.SignatureStatus == "Unsigned" ? "high" : "critical",
                    TimeText = string.Empty,
                    IconGlyph = "\uE730",
                });
            }
            foreach (var h in hardening.Where(h => string.Equals(h.Status, "Failed", StringComparison.OrdinalIgnoreCase)).Take(6))
            {
                feed.Add(new EngineFeedItem
                {
                    Title = h.Title,
                    Subtitle = $"{h.Category} · current: {h.CurrentValue}",
                    Badge = "Failed",
                    BadgeKind = "critical",
                    TimeText = string.Empty,
                    IconGlyph = "\uE7BA",
                });
            }

            var tableRows = persistence
                .OrderByDescending(p => p.SignatureStatus is "Unsigned" or "Invalid" or "Missing")
                .Take(12)
                .Select(p => new EngineTableRow
                {
                    Cells = new[] { p.Category, p.Name, p.SignatureStatus, p.Publisher ?? "—", Truncate(p.Command, 60) },
                    CellKinds = new string?[]
                    {
                        null, null,
                        p.SignatureStatus switch { "Signed" => "ok", "Unsigned" => "high", "Invalid" or "Missing" => "critical", _ => null },
                        null, null,
                    },
                }).ToList();

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "EDR & Hardening — Live Engine",
                Subtitle = "Persistence surface, hardening posture and integrity state computed from this machine's real audits only.",
                BadgeText = hardening.Count > 0 ? $"Hardening {passed}/{hardening.Count} passed" : "No audit run yet",
                Pills = new[]
                {
                    new EnginePill { Label = "Passed", Count = passed.ToString(), Selected = true, AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "Warning", Count = warned.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Failed", Count = failed.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Persistence", Count = persistence.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "URL Findings", Count = ViewModel.UrlFindings.Count.ToString(), AccentKey = "InfoBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "PERSISTENCE ENTRIES", Value = persistence.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "HOSTS MAPPINGS", Value = ViewModel.HostsMappings.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "SCRIPT FINDINGS", Value = ViewModel.ScriptFindings.Count.ToString(), AccentKey = "MajorBrush" },
                    new EngineKpi { Label = "URL FINDINGS", Value = ViewModel.UrlFindings.Count.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "FIM ITEMS", Value = ViewModel.FimItems.Count.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "CAMERA/MIC APPS", Value = ViewModel.CameraMicEntries.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Donut = hardening.Count > 0 ? new EngineDonut { CenterLabel = "Hardening checks", CenterValue = $"{passed}/{hardening.Count}", Slices = hardeningSlices } : null,

                // EDR archetype donut row (reference "صور مشروع"): hosts-by-OS
                // equivalent (persistence surface by category), EPxRT-rating
                // equivalent (signature risk) and severity (guard detections).
                Donuts = new[]
                {
                    new EngineDonut
                    {
                        CenterLabel = "Hosts — persistence surface",
                        CenterValue = persistence.Count.ToString(),
                        Slices = persistence.GroupBy(p => string.IsNullOrEmpty(p.Category) ? "Other" : p.Category)
                            .OrderByDescending(g => g.Count()).Take(6)
                            .Select((g, i) => new EngineSlice
                            {
                                Label = g.Key,
                                Value = g.Count(),
                                BrushKey = i switch { 0 => "PrimaryBlueBrush", 1 => "InfoBrush", 2 => "AccentGreenBrush", 3 => "WarningBrush", 4 => "MajorBrush", _ => "TextMutedBrush" },
                                PercentText = $"{g.Count() * 100.0 / Math.Max(1, persistence.Count):F0}%",
                            }).ToList(),
                    },
                    new EngineDonut
                    {
                        CenterLabel = "EPxRT rating — signature risk",
                        CenterValue = persistence.Count.ToString(),
                        Slices = new[]
                        {
                            new EngineSlice { Label = "Signed", Value = persistence.Count(p => p.SignatureStatus == "Signed"), BrushKey = "AccentGreenBrush", PercentText = $"{persistence.Count(p => p.SignatureStatus == "Signed") * 100.0 / Math.Max(1, persistence.Count):F0}%" },
                            new EngineSlice { Label = "Unsigned", Value = persistence.Count(p => p.SignatureStatus == "Unsigned"), BrushKey = "WarningBrush", PercentText = $"{persistence.Count(p => p.SignatureStatus == "Unsigned") * 100.0 / Math.Max(1, persistence.Count):F0}%" },
                            new EngineSlice { Label = "Invalid/Missing", Value = persistence.Count(p => p.SignatureStatus is "Invalid" or "Missing"), BrushKey = "CriticalBrush", PercentText = $"{persistence.Count(p => p.SignatureStatus is "Invalid" or "Missing") * 100.0 / Math.Max(1, persistence.Count):F0}%" },
                        },
                    },
                    new EngineDonut
                    {
                        CenterLabel = "Detections by severity",
                        CenterValue = guardDetected.ToString(),
                        Slices = new[]
                        {
                            new EngineSlice { Label = "Threats", Value = guardDetected, BrushKey = "CriticalBrush", PercentText = $"{guardDetected * 100.0 / Math.Max(1, ViewModel.GuardEvents.Count):F0}%" },
                            new EngineSlice { Label = "Auto-quarantined", Value = ViewModel.GuardEvents.Count(g => g.AutoQuarantined), BrushKey = "WarningBrush", PercentText = $"{ViewModel.GuardEvents.Count(g => g.AutoQuarantined) * 100.0 / Math.Max(1, ViewModel.GuardEvents.Count):F0}%" },
                            new EngineSlice { Label = "Observed", Value = Math.Max(0, ViewModel.GuardEvents.Count - guardDetected), BrushKey = "InfoBrush", PercentText = $"{Math.Max(0, ViewModel.GuardEvents.Count - guardDetected) * 100.0 / Math.Max(1, ViewModel.GuardEvents.Count):F0}%" },
                        },
                    },
                },

                // Activity lines: real guard activity bucketed per UTC day.
                Trend = guardDays.Count > 1 ? new EngineTrend
                {
                    Series = new[]
                    {
                        new EngineSeries { Name = "Total events", BrushKey = "PrimaryBlueBrush", Points = guardDays.Select(d => (double)d.total).ToList(), Fill = true },
                        new EngineSeries { Name = "Detections", BrushKey = "CriticalBrush", Points = guardDays.Select(d => (double)d.detected).ToList(), Fill = true },
                        new EngineSeries { Name = "Auto-quarantined", BrushKey = "WarningBrush", Points = guardDays.Select(d => (double)d.quarantined).ToList(), Fill = true },
                    },
                    XLabels = guardDays.Select(d => d.label).ToList(),
                } : null,

                Bars = bars,
                Feed = feed,
                Table = new EngineTable
                {
                    Headers = new[] { "Category", "Name", "Signature", "Publisher", "Command" },
                    Rows = tableRows,
                    EmptyText = "No Data — run the Deep Persistence Hunter to collect real entries.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Persistence Hunter", Category = "Autoruns", Status = $"{persistence.Count} entr(y/ies)", StatusKind = persistence.Count > 0 ? "info" : "off", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "Hosts/DNS Guard", Category = "Network", Status = ViewModel.HostsGuardWatching ? "Watching" : "Stopped", StatusKind = ViewModel.HostsGuardWatching ? "ok" : "off", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "File Integrity", Category = "FIM", Status = ViewModel.FimWatching ? "Watching" : "Stopped", StatusKind = ViewModel.FimWatching ? "ok" : "off", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Camera/Mic Audit", Category = "Privacy", Status = $"{ViewModel.CameraMicEntries.Count} accessor(s)", StatusKind = "info", AccentKey = "InfoBrush" },
                    new EngineTool { Name = "Script/LOLBins Decoder", Category = "Analysis", Status = $"{ViewModel.ScriptFindings.Count} finding(s)", StatusKind = "info", AccentKey = "MajorBrush" },
                    new EngineTool { Name = "URL Inspector", Category = "Phishing", Status = $"{ViewModel.UrlFindings.Count} finding(s)", StatusKind = "info", AccentKey = "WarningBrush" },
                    new EngineTool { Name = "Hardening Auditor", Category = "Posture", Status = checkedCount > 0 ? $"{passed}/{checkedCount} passed" : "Not audited", StatusKind = failed > 0 ? "warn" : checkedCount > 0 ? "ok" : "off", AccentKey = "PrimaryBlueBrush" },
                },
                Score = new EngineScore
                {
                    // Verbatim design label from the reference screenshots; the
                    // VALUE below is computed only from this machine's real audit.
                    Label = "Current CrowdScore",
                    ValueText = checkedCount == 0 ? "N/A" : (scoreRatio * 100).ToString("F0"),
                    MaxText = checkedCount == 0 ? "— not audited" : "/ 100",
                    Ratio = scoreRatio,
                    InsightText = checkedCount == 0
                        ? "No Data — run the Windows Hardening audit for a real score."
                        : $"Computed as passed/checked = {passed}/{checkedCount}. {failed} failed check(s) and {warned} warning(s) are listed in the feed. Recommendation only — not proof of security.",
                    ActionText = failed > 0 ? "Review failed checks" : string.Empty,
                },
            });
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine("[EnginePanel] EdrCenter refresh failed: " + ex.Message);
        }
    }

    private static string Truncate(string value, int max)
        => string.IsNullOrEmpty(value) ? "—" : value.Length <= max ? value : value[..max] + "…";

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }

    private async void RemediateHardening_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: HardeningCheckItem check })
            await ViewModel.RemediateHardeningCheckAsync(check);
    }

    private void AskAiAboutPersistence_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: PersistenceEntry entry })
            App.MainWindow?.NavigateTo("Ai", ViewModel.BuildPersistenceAiPrompt(entry));
    }

    private void AskAiAboutUrl_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(ViewModel.UrlToInspect))
            App.MainWindow?.NavigateTo("Ai", ViewModel.BuildUrlAiPrompt());
    }

    private void ScanPersistenceWithYara_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string path } && !string.IsNullOrWhiteSpace(path))
            App.MainWindow?.NavigateTo("Yara", "AUTO:" + path);
    }

    private async void DisablePersistenceTask_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: PersistenceEntry entry })
            await ViewModel.DisableTaskAsync(entry);
    }

    private void AskAiAboutScript_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string cmd } && !string.IsNullOrWhiteSpace(cmd))
            App.MainWindow?.NavigateTo("Ai", ViewModel.BuildScriptAiPrompt(cmd));
    }

    private void AskAiAboutDecoded_Click(object sender, RoutedEventArgs e)
    {
        var payload = string.IsNullOrWhiteSpace(ViewModel.DecodedBase64Output)
            ? ViewModel.Base64Input
            : ViewModel.DecodedBase64Output;

        if (!string.IsNullOrWhiteSpace(payload))
            App.MainWindow?.NavigateTo("Ai", ViewModel.BuildScriptAiPrompt(payload));
    }

    private async void AddFimFile_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FileOpenPicker();
        picker.FileTypeFilter.Add("*");
        if (App.MainWindow is not null)
        {
            var hwnd = WindowNative.GetWindowHandle(App.MainWindow);
            InitializeWithWindow.Initialize(picker, hwnd);
        }

        var file = await picker.PickSingleFileAsync();
        if (file is not null)
            await ViewModel.AddFimFileAsync(file.Path);
    }

    private async void RebaselineFim_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string path })
            await ViewModel.RebaselineFimFileAsync(path);
    }

    private async void UntrackFim_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string path })
            await ViewModel.UntrackFimFileAsync(path);
    }
}
