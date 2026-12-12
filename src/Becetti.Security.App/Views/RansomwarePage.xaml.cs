using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class RansomwarePage : Page
{
    public RansomwareViewModel ViewModel { get; }

    public RansomwarePage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<RansomwareViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }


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
}
