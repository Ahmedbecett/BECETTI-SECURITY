using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class FileShredderPage : Page
{
    public FileShredderViewModel ViewModel { get; }

    public FileShredderPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<FileShredderViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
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
            ViewModel.SelectedFilePath = file.Path;
    }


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
}
