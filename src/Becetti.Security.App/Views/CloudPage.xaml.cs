using Becetti.Security.App.ViewModels;
using Becetti.Security.Core.Models;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class CloudPage : Page
{
    public CloudViewModel ViewModel { get; }

    public CloudPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<CloudViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.InitializeAsync();
    }

    private void PasswordBox_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (sender is PasswordBox box)
            ViewModel.Password = box.Password;
    }

    private async void RemoveDeviceButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: DeviceSummary device })
            await ViewModel.RemoveDeviceAsync(device);
    }

    private async void BrowseButton_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FileOpenPicker
        {
            ViewMode = PickerViewMode.List,
            SuggestedStartLocation = PickerLocationId.Desktop
        };
        picker.FileTypeFilter.Add("*");

        if (App.MainWindow is not null)
            InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));

        var file = await picker.PickSingleFileAsync();
        if (file is not null)
            ViewModel.ReputationFilePath = file.Path;
    }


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
}
