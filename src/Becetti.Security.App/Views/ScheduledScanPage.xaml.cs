using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class ScheduledScanPage : Page
{
    public ScheduledScanViewModel ViewModel { get; }

    public ScheduledScanPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<ScheduledScanViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }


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
}
