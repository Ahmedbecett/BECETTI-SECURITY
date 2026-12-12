using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Microsoft.UI.Xaml.Navigation;
using System.Runtime.InteropServices.WindowsRuntime;
using Windows.ApplicationModel.DataTransfer;
using Windows.Graphics.Imaging;
using Windows.Storage;
using Windows.Storage.Streams;
using Windows.UI;

namespace Becetti.Security.App.Views;

public sealed partial class PrivacyPage : Page
{
    public PrivacyViewModel ViewModel { get; }

    public PrivacyPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<PrivacyViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);

        // Show the privacy score immediately on arrival (once per navigation
        // unless a run is already in progress).
        if (!ViewModel.IsBusy && ViewModel.Score is null)
            await ViewModel.RunChecksAsync();
    }

    /// <summary>
    /// Renders the current score as a standalone PNG card, saves it to the
    /// user's Pictures folder and puts the file on the clipboard so it can be
    /// shared anywhere. The card is rendered behind the live page content to
    /// avoid any visible flicker.
    /// </summary>
    private async void ShareScoreButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (ViewModel.Score is null)
            {
                ViewModel.StatusMessage = "Run the privacy checks first, then share the score card.";
                return;
            }

            var summary = string.IsNullOrWhiteSpace(ViewModel.ScoreSummary)
                ? "Measured privacy posture."
                : ViewModel.ScoreSummary;

            var card = BuildScoreCard(ViewModel.ScoreText, ViewModel.Grade, summary);

            // Temporarily host the card in the page so theme resources and
            // fonts resolve, with the current content stacked on top so the
            // card is never visible.
            var originalContent = Content;
            var host = new Grid();
            host.Children.Add(card);
            host.Children.Add((UIElement)originalContent);
            Content = host;
            host.UpdateLayout();

            var render = new RenderTargetBitmap();
            await render.RenderAsync(card);

            var width = render.PixelWidth;
            var height = render.PixelHeight;
            Content = originalContent;

            if (width == 0 || height == 0)
            {
                ViewModel.StatusMessage = "Could not render the score card on this device.";
                return;
            }

            var pixels = (await render.GetPixelsAsync()).ToArray();

            var folder = Environment.GetFolderPath(Environment.SpecialFolder.MyPictures);
            if (string.IsNullOrEmpty(folder))
                folder = AppContext.BaseDirectory;
            Directory.CreateDirectory(folder);
            var path = Path.Combine(folder, $"BECETTI-PrivacyScore-{DateTime.Now:yyyyMMdd-HHmm}.png");

            // Create the file first, then encode through the WinRT stream API —
            // BitmapEncoder requires an IRandomAccessStream, which only
            // StorageFile.OpenAsync provides (System.IO.FileStream does not
            // implement it).
            using (File.Create(path)) { }
            var file = await StorageFile.GetFileFromPathAsync(path);
            using (var stream = await file.OpenAsync(FileAccessMode.ReadWrite))
            {
                var encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, stream);
                encoder.SetPixelData(
                    BitmapPixelFormat.Bgra8,
                    BitmapAlphaMode.Premultiplied,
                    (uint)width,
                    (uint)height,
                    96,
                    96,
                    pixels);
                await encoder.FlushAsync();
            }

            var package = new DataPackage();
            package.SetStorageItems(new List<IStorageFile> { file });
            Clipboard.SetContent(package);

            ViewModel.StatusMessage = $"Score card saved to {path} and copied to the clipboard.";
        }
        catch (Exception ex)
        {
            ViewModel.StatusMessage = $"Could not create the score card: {ex.Message}";
        }
    }

    private static Border BuildScoreCard(string score, string grade, string summary)
    {
        var accent = new SolidColorBrush(Color.FromArgb(255, 64, 132, 255));
        var white = new SolidColorBrush(Color.FromArgb(255, 240, 243, 248));
        var muted = new SolidColorBrush(Color.FromArgb(255, 160, 170, 186));

        var panel = new StackPanel { Spacing = 10 };

        panel.Children.Add(new TextBlock
        {
            Text = "BECETTI SECURITY — Privacy Score",
            FontSize = 20,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            Foreground = white
        });

        var scoreRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 16 };
        scoreRow.Children.Add(new TextBlock
        {
            Text = score,
            FontSize = 72,
            FontWeight = Microsoft.UI.Text.FontWeights.Bold,
            Foreground = accent
        });
        scoreRow.Children.Add(new TextBlock
        {
            Text = $"Grade {grade}",
            FontSize = 24,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            Foreground = white,
            VerticalAlignment = VerticalAlignment.Bottom,
            Margin = new Thickness(0, 0, 0, 12)
        });
        panel.Children.Add(scoreRow);

        panel.Children.Add(new TextBlock
        {
            Text = summary,
            FontSize = 15,
            Foreground = muted,
            TextWrapping = TextWrapping.Wrap,
            MaxWidth = 540
        });

        panel.Children.Add(new TextBlock
        {
            Text = $"{DateTime.Now:yyyy-MM-dd HH:mm} · measured on this device",
            FontSize = 12,
            Foreground = muted,
            Margin = new Thickness(0, 8, 0, 0)
        });

        return new Border
        {
            Width = 640,
            Padding = new Thickness(36),
            CornerRadius = new CornerRadius(18),
            Background = new SolidColorBrush(Color.FromArgb(255, 16, 20, 28)),
            BorderBrush = accent,
            BorderThickness = new Thickness(2),
            Child = panel
        };
    }


    /// <summary>Privacy engine: permission-state analytics over the REAL audit.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var perms = ViewModel.Permissions.ToList();
            int allowed = perms.Count(p => p.Allowed == true);
            int denied = perms.Count(p => p.Allowed == false);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Privacy — Live Engine",
                Subtitle = "Permission-state analytics computed from the real privacy audit only.",
                BadgeText = $"Permissions {perms.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "Allowed", Count = allowed.ToString(), Selected = true, AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Denied", Count = denied.ToString(), AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "Recommendations", Count = ViewModel.Recommendations.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "PERMISSIONS", Value = perms.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "ALLOWED", Value = allowed.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "DENIED", Value = denied.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "RECOMMENDATIONS", Value = ViewModel.Recommendations.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Permission", "State" },
                    Rows = perms.Take(12).Select(p => new EngineTableRow
                    {
                        Cells = new[] { p.Name, string.IsNullOrEmpty(p.StateText) ? (p.Allowed == true ? "Allowed" : p.Allowed == false ? "Denied" : "Unknown") : p.StateText },
                        CellKinds = new string?[] { null, p.Allowed == true ? "high" : p.Allowed == false ? "ok" : null },
                    }).ToList(),
                    EmptyText = "No Data — run the privacy audit to collect real permission states.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Privacy refresh failed: " + ex.Message); }
    }
}
