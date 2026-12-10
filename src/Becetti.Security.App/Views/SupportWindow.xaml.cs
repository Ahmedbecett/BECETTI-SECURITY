using Becetti.Security.Core.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Windows.Graphics;

namespace Becetti.Security.App.Views;

/// <summary>
/// Single-instance floating host for the shared support chat. Opening it
/// activates the existing window rather than creating duplicate sessions.
/// </summary>
public sealed partial class SupportWindow : Window
{
    private static SupportWindow? _instance;
    private readonly LocalizationService _localization;

    private SupportWindow()
    {
        InitializeComponent();
        _localization = App.Services.GetRequiredService<LocalizationService>();
        ApplyLocalizedChrome();
        _localization.LanguageChanged += OnLanguageChanged;
        Closed += OnClosed;

        try
        {
            AppWindow.Resize(new SizeInt32(620, 760));
        }
        catch
        {
            // Window sizing can be unavailable during platform startup; the
            // default WinUI size remains usable.
        }
    }

    public static void OpenOrActivate()
    {
        if (_instance is not null)
        {
            try
            {
                _instance.Activate();
                return;
            }
            catch
            {
                _instance = null;
            }
        }

        _instance = new SupportWindow();
        _instance.Activate();
    }

    private void ApplyLocalizedChrome()
    {
        Title = _localization.Get("TitleSupport.Text", "Support & Live Assistant");
        WindowRoot.FlowDirection = _localization.IsRtl ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
    }

    private void OnLanguageChanged(object? sender, EventArgs args)
    {
        DispatcherQueue.TryEnqueue(ApplyLocalizedChrome);
    }

    private void OnClosed(object sender, WindowEventArgs args)
    {
        _localization.LanguageChanged -= OnLanguageChanged;
        Closed -= OnClosed;
        if (ReferenceEquals(_instance, this))
            _instance = null;
    }
}
