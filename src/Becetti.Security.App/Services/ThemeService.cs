using Becetti.Security.Core.Services;

namespace Becetti.Security.App.Services;

/// <summary>
/// Live theme switching between the Obsidian (dark) and Light palettes.
///
/// The palette is defined once in App.xaml / tokens.css. Every element in the
/// app resolves its brushes by reference, so mutating the Color of the shared
/// brush instances repaints the whole UI immediately — no page reload, no
/// DynamicResource migration. The console mirrors the same switch with
/// <c>data-theme</c> on &lt;html&gt;.
/// </summary>
public sealed class ThemeService
{
    private readonly ISettingsService _settings;

    public ThemeService(ISettingsService settings)
    {
        _settings = settings;
    }

    public string Current { get; private set; } = "dark";

    public event EventHandler<string>? ThemeChanged;

    /// <summary>Called at startup: applies the persisted preference without re-saving it.</summary>
    public void SyncFromSettings()
    {
        var theme = string.Equals(_settings.Current.Theme, "light", StringComparison.OrdinalIgnoreCase)
            ? "light" : "dark";
        ApplyCore(theme);
    }

    /// <summary>Header toggle: flips the theme and persists the choice.</summary>
    public void Toggle()
    {
        var next = Current == "dark" ? "light" : "dark";
        _settings.Current.Theme = next;
        try { _settings.Save(); } catch { /* persistence is best-effort */ }
        ApplyCore(next);
    }

    private void ApplyCore(string theme)
    {
        Current = theme;
        if (theme == "light")
        {
            // Light palette — same values as tokens.css [data-theme="light"].
            Set("AppBackgroundBrush", "#F1F5F9");
            Set("PanelBackgroundBrush", "#FFFFFF");
            Set("FooterBackgroundBrush", "#E2E8F0");
            Set("CardBackgroundBrush", "#FFFFFF");
            Set("CardElevatedBrush", "#F8FAFC");
            Set("SurfaceInputBrush", "#F1F5F9");
            Set("ShellDividerBrush", "#E2E8F0");
            Set("GlowBorderBrush", "#E2E8F0");
            Set("ElevatedBorderBrush", "#CBD5E1");
            Set("TextPrimaryBrush", "#0F172A");
            Set("TextSecondaryBrush", "#334155");
            Set("TextMutedBrush", "#64748B");
        }
        else
        {
            // Obsidian & Cyber Sapphire — the canonical dark palette.
            Set("AppBackgroundBrush", "#0B1120");
            Set("PanelBackgroundBrush", "#111827");
            Set("FooterBackgroundBrush", "#0B1120");
            Set("CardBackgroundBrush", "#111827");
            Set("CardElevatedBrush", "#162032");
            Set("SurfaceInputBrush", "#162032");
            Set("ShellDividerBrush", "#1E293B");
            Set("GlowBorderBrush", "#1E293B");
            Set("ElevatedBorderBrush", "#2A3A54");
            Set("TextPrimaryBrush", "#F1F5F9");
            Set("TextSecondaryBrush", "#94A3B8");
            Set("TextMutedBrush", "#64748B");
        }

        ThemeChanged?.Invoke(this, theme);
    }

    private static void Set(string brushKey, string hex)
    {
        if (Microsoft.UI.Xaml.Application.Current?.Resources is not { } resources)
            return;
        if (resources.TryGetValue(brushKey, out var value) &&
            value is Microsoft.UI.Xaml.Media.SolidColorBrush brush)
        {
            brush.Color = Windows.UI.Color.FromArgb(
                255,
                Convert.ToByte(hex.Substring(1, 2), 16),
                Convert.ToByte(hex.Substring(3, 2), 16),
                Convert.ToByte(hex.Substring(5, 2), 16));
        }
    }
}
