using Becetti.Security.App.ViewModels;
using Becetti.Security.Core.Models;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class YaraScannerPage : Page
{
    public YaraScannerViewModel ViewModel { get; }

    public YaraScannerPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<YaraScannerViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        bool autoScan = false;
        if (e.Parameter is string prefillPath && !string.IsNullOrWhiteSpace(prefillPath))
        {
            if (prefillPath.StartsWith("AUTO:", StringComparison.Ordinal))
            {
                autoScan = true;
                ViewModel.TargetPath = prefillPath["AUTO:".Length..];
            }
            else
            {
                ViewModel.TargetPath = prefillPath;
            }
        }

        await ViewModel.InitializeAsync();
        if (autoScan && !string.IsNullOrWhiteSpace(ViewModel.TargetPath))
            await ViewModel.ScanTargetAsync();
    }

    private async void BrowseFileButton_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FileOpenPicker
        {
            ViewMode = PickerViewMode.List,
            SuggestedStartLocation = PickerLocationId.Desktop
        };
        picker.FileTypeFilter.Add("*");
        InitializePicker(picker);

        var file = await picker.PickSingleFileAsync();
        if (file is not null)
            ViewModel.TargetPath = file.Path;
    }

    private async void BrowseFolderButton_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FolderPicker
        {
            ViewMode = PickerViewMode.List,
            SuggestedStartLocation = PickerLocationId.Desktop
        };
        picker.FileTypeFilter.Add("*");
        InitializePicker(picker);

        var folder = await picker.PickSingleFolderAsync();
        if (folder is not null)
            ViewModel.TargetPath = folder.Path;
    }

    private async void ImportRuleButton_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FileOpenPicker
        {
            ViewMode = PickerViewMode.List,
            SuggestedStartLocation = PickerLocationId.DocumentsLibrary
        };
        picker.FileTypeFilter.Add(".yar");
        picker.FileTypeFilter.Add(".yara");
        InitializePicker(picker);

        var file = await picker.PickSingleFileAsync();
        if (file is not null)
            await ViewModel.ImportRuleFileAsync(file.Path);
    }

    private async void ToggleRuleButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: YaraRuleFileInfo rule })
            await ViewModel.ToggleRuleEnabledAsync(rule);
    }

    private async void RemoveRuleButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: YaraRuleFileInfo rule })
            await ViewModel.RemoveRuleFileAsync(rule);
    }

    private async void SaveTextReport_Click(object sender, RoutedEventArgs e)
    {
        var text = ViewModel.GetTextReport();
        if (text is null)
            return;

        var picker = new FileSavePicker
        {
            SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
            SuggestedFileName = $"BECETTI-YARA-Report-{DateTime.Now:yyyyMMdd-HHmmss}"
        };
        picker.FileTypeChoices.Add("Text Report", new List<string> { ".txt" });
        InitializePicker(picker);

        var file = await picker.PickSaveFileAsync();
        if (file is not null)
        {
            await FileIO.WriteTextAsync(file, text);
            ViewModel.StatusMessage = $"Saved YARA text report to {file.Path}";
        }
    }

    private async void SaveJsonReport_Click(object sender, RoutedEventArgs e)
    {
        var json = ViewModel.GetJsonReport();
        if (json is null)
            return;

        var picker = new FileSavePicker
        {
            SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
            SuggestedFileName = $"BECETTI-YARA-Report-{DateTime.Now:yyyyMMdd-HHmmss}"
        };
        picker.FileTypeChoices.Add("JSON Report", new List<string> { ".json" });
        InitializePicker(picker);

        var file = await picker.PickSaveFileAsync();
        if (file is not null)
        {
            await FileIO.WriteTextAsync(file, json);
            ViewModel.StatusMessage = $"Saved YARA JSON report to {file.Path}";
        }
    }

    private async void SavePdfReport_Click(object sender, RoutedEventArgs e)
    {
        var pdfBytes = ViewModel.GetPdfReportBytes();
        if (pdfBytes is null)
            return;

        var picker = new FileSavePicker
        {
            SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
            SuggestedFileName = $"BECETTI-YARA-Report-{DateTime.Now:yyyyMMdd-HHmmss}"
        };
        picker.FileTypeChoices.Add("PDF Document", new List<string> { ".pdf" });
        InitializePicker(picker);

        var file = await picker.PickSaveFileAsync();
        if (file is not null)
        {
            await FileIO.WriteBytesAsync(file, pdfBytes);
            ViewModel.StatusMessage = $"Saved YARA PDF report to {file.Path}";
        }
    }

    private void AskAiAboutYara_Click(object sender, RoutedEventArgs e)
    {
        var prompt = ViewModel.BuildAiExplainPrompt();
        if (prompt is not null)
            App.MainWindow?.NavigateTo("Ai", prompt);
    }

    private async void QuarantineMatchButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: YaraRuleMatch match })
            await ViewModel.QuarantineMatchAsync(match);
    }

    private async void AddFalsePositiveExclusionButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: YaraRuleMatch match })
            return;

        var reasonBox = new TextBox
        {
            PlaceholderText = "Why have you verified this exact file as benign?",
            MaxLength = 240,
            AcceptsReturn = true,
            TextWrapping = TextWrapping.Wrap,
            MinHeight = 64
        };
        var content = new StackPanel { Spacing = 10 };
        content.Children.Add(new TextBlock
        {
            Text = $"This will exempt only the current content of {Path.GetFileName(match.FilePath)}. The app records its full path, size, timestamp, and SHA-256; if the file changes, it will be scanned again. Do not use this for a file you have not independently verified.",
            TextWrapping = TextWrapping.Wrap
        });
        content.Children.Add(reasonBox);

        var dialog = new ContentDialog
        {
            Title = "Confirm exact-file false positive",
            Content = content,
            PrimaryButtonText = "Save exact-file exception",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.None,
            XamlRoot = XamlRoot
        };

        if (await dialog.ShowAsync() == ContentDialogResult.Primary)
        {
            if (string.IsNullOrWhiteSpace(reasonBox.Text))
            {
                ViewModel.ErrorMessage = "Enter a short reason before saving the exception.";
                return;
            }
            await ViewModel.AddFalsePositiveExclusionAsync(match.FilePath, reasonBox.Text);
        }
    }

    private async void RemoveFalsePositiveExclusionButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: YaraFalsePositiveExclusion exclusion })
            await ViewModel.RemoveFalsePositiveExclusionAsync(exclusion);
    }

    private async void InvestigateMatchWithAi_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: YaraRuleMatch match })
        {
            var prompt = await ViewModel.BuildDeepAiInvestigatorPromptAsync(match);
            App.MainWindow?.NavigateTo("Ai", prompt);
        }
    }

    private static void InitializePicker(object picker)
    {
        if (App.MainWindow is not null)
            InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));
    }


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
}
