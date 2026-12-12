using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class SecurityReportsPage : Page
{
    public SecurityReportsViewModel ViewModel { get; }

    public SecurityReportsPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<SecurityReportsViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }

    private async void SaveAsPdf_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FileSavePicker
        {
            SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
            SuggestedFileName = $"BecettiSecurity-Report-{DateTimeOffset.Now:yyyyMMdd-HHmm}"
        };
        picker.FileTypeChoices.Add("PDF Document", new List<string> { ".pdf" });

        if (App.MainWindow is not null)
            InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));

        var file = await picker.PickSaveFileAsync();
        if (file is null)
            return;

        try
        {
            var bytes = ViewModel.RenderPdf();
            await System.IO.File.WriteAllBytesAsync(file.Path, bytes);
            ViewModel.StatusMessage = $"Report saved to {file.Path}.";
        }
        catch (Exception ex)
        {
            ViewModel.ErrorMessage = $"Could not save the PDF: {ex.Message}";
        }
    }

    private async void SaveAsText_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FileSavePicker
        {
            SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
            SuggestedFileName = $"BecettiSecurity-Report-{DateTimeOffset.Now:yyyyMMdd-HHmm}"
        };
        picker.FileTypeChoices.Add("Text File", new List<string> { ".txt" });

        if (App.MainWindow is not null)
            InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));

        var file = await picker.PickSaveFileAsync();
        if (file is null)
            return;

        try
        {
            var text = ViewModel.RenderText();
            await System.IO.File.WriteAllTextAsync(file.Path, text);
            ViewModel.StatusMessage = $"Report saved to {file.Path}.";
        }
        catch (Exception ex)
        {
            ViewModel.ErrorMessage = $"Could not save the report: {ex.Message}";
        }
    }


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
            int vTotal = v is null ? 0 : v.HighCount + v.MediumCount + v.LowCount + v.GoodCount;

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
}
