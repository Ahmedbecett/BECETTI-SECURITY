using Becetti.Security.App.ViewModels;
using Becetti.Security.Core.Models;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class SecureVaultPage : Page
{
    public SecureVaultViewModel ViewModel { get; }

    public SecureVaultPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<SecureVaultViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.InitializeAsync();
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
            ViewModel.PendingFilePath = file.Path;
    }

    private async void ExtractButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: VaultItemInfo item })
            return;

        var picker = new FileSavePicker
        {
            SuggestedStartLocation = PickerLocationId.Desktop,
            SuggestedFileName = item.OriginalFileName
        };
        var extension = System.IO.Path.GetExtension(item.OriginalFileName);
        picker.FileTypeChoices.Add(
            string.IsNullOrEmpty(extension) ? "File" : extension.TrimStart('.').ToUpperInvariant() + " file",
            new List<string> { string.IsNullOrEmpty(extension) ? "." : extension });

        if (App.MainWindow is not null)
            InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));

        var file = await picker.PickSaveFileAsync();
        if (file is null)
            return;

        var result = await ViewModel.ExtractAsync(item.Id, file.Path);
        ViewModel.StatusMessage = result.Message;
        if (!result.Success)
            ViewModel.ErrorMessage = result.Message;
    }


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
}
