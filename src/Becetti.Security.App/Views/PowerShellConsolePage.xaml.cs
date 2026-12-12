using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class PowerShellConsolePage : Page
{
    public PowerShellConsoleViewModel ViewModel { get; }

    public PowerShellConsolePage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<PowerShellConsoleViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
        DataContext = ViewModel;
        OutputBox.TextChanged += OutputBox_TextChanged;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        CommandInput.Focus(FocusState.Programmatic);
    }

    private void CommandInput_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == Windows.System.VirtualKey.Enter)
        {
            e.Handled = true;
            if (ViewModel.RunCommand.CanExecute(null))
                ViewModel.RunCommand.Execute(null);
        }
        else if (e.Key == Windows.System.VirtualKey.Up)
        {
            e.Handled = true;
            ViewModel.CommandText = ViewModel.HistoryUp();
            CommandInput.SelectionStart = CommandInput.Text?.Length ?? 0;
        }
        else if (e.Key == Windows.System.VirtualKey.Down)
        {
            e.Handled = true;
            ViewModel.CommandText = ViewModel.HistoryDown();
            CommandInput.SelectionStart = CommandInput.Text?.Length ?? 0;
        }
    }

    private void OutputBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        // Auto-scroll to end
        try
        {
            OutputBox.SelectionStart = OutputBox.Text?.Length ?? 0;
            OutputBox.SelectionLength = 0;
            // Scroll by focusing caret position via ScrollViewer if available
            var scroll = FindScrollViewer(OutputBox);
            scroll?.ChangeView(null, scroll.ScrollableHeight, null, disableAnimation: true);
        }
        catch
        {
            // Best-effort scroll
        }
    }

    private static ScrollViewer? FindScrollViewer(DependencyObject root)
    {
        if (root is ScrollViewer sv) return sv;
        int count = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            var child = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetChild(root, i);
            var found = FindScrollViewer(child);
            if (found is not null) return found;
        }
        return null;
    }


    /// <summary>Terminal engine: command-history analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var history = ViewModel.CommandHistory.ToList();
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "PowerShell Console — Live Engine",
                Subtitle = "Command activity computed from the real console history only.",
                BadgeText = $"Commands {history.Count}",
                Kpis = new[]
                {
                    new EngineKpi { Label = "COMMANDS RUN", Value = history.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Command" },
                    Rows = history.Take(12).Select(c => new EngineTableRow { Cells = new[] { c.Length > 90 ? c[..90] + "…" : c }, CellKinds = new string?[] { null } }).ToList(),
                    EmptyText = "No Data — commands appear here as they are executed.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Terminal refresh failed: " + ex.Message); }
    }
}
