using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class EnterpriseLabPage : Page
{
    public EnterpriseLabViewModel ViewModel { get; }

    public EnterpriseLabPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<EnterpriseLabViewModel>();
        DataContext = ViewModel;
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }

    private async void BrowseSandbox_Click(object sender, RoutedEventArgs e)
    {
        // Let user pick either a file or a folder via a file picker first; fallback to folder picker.
        var picker = new FileOpenPicker
        {
            ViewMode = PickerViewMode.List,
            SuggestedStartLocation = PickerLocationId.Downloads
        };
        picker.FileTypeFilter.Add("*");
        InitializePicker(picker);
        var file = await picker.PickSingleFileAsync();
        if (file is not null)
        {
            ViewModel.SandboxPath = file.Path;
            return;
        }
    }

    private async void CheckSandbox_Click(object sender, RoutedEventArgs e) => await ViewModel.CheckSandboxAsync();
    private async void LaunchSandbox_Click(object sender, RoutedEventArgs e) => await ViewModel.LaunchSandboxAsync();

    private async void BrowseAmsi_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FileOpenPicker
        {
            ViewMode = PickerViewMode.List,
            SuggestedStartLocation = PickerLocationId.DocumentsLibrary
        };
        picker.FileTypeFilter.Add(".ps1");
        picker.FileTypeFilter.Add(".vbs");
        picker.FileTypeFilter.Add(".js");
        picker.FileTypeFilter.Add(".bat");
        picker.FileTypeFilter.Add(".cmd");
        picker.FileTypeFilter.Add(".txt");
        picker.FileTypeFilter.Add("*");
        InitializePicker(picker);
        var file = await picker.PickSingleFileAsync();
        if (file is not null)
            ViewModel.AmsiPath = file.Path;
    }

    private async void ScanAmsiFile_Click(object sender, RoutedEventArgs e) => await ViewModel.ScanAmsiFileAsync();
    private async void ScanAmsiText_Click(object sender, RoutedEventArgs e) => await ViewModel.ScanAmsiTextAsync();
    private async void ScanMemory_Click(object sender, RoutedEventArgs e) => await ViewModel.ScanMemoryAsync();
    private async void SyslogTest_Click(object sender, RoutedEventArgs e) => await ViewModel.SendSyslogTestAsync();
    private async void SyslogExport_Click(object sender, RoutedEventArgs e) => await ViewModel.ExportSyslogAsync();
    private async void StartWatch_Click(object sender, RoutedEventArgs e) => await ViewModel.StartWatchAsync();
    private async void StopWatch_Click(object sender, RoutedEventArgs e) => await ViewModel.StopWatchAsync();
    private async void RefreshWatch_Click(object sender, RoutedEventArgs e) => await ViewModel.RefreshWatchAsync();

    private static void InitializePicker(object picker)
    {
        if (App.MainWindow is not null)
            InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));
    }
}
