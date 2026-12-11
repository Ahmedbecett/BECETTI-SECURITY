using Microsoft.UI.Xaml.Data;
using Microsoft.UI.Xaml.Media;

namespace Becetti.Security.App.Converters;

/// <summary>
/// Resolves a resource key ("CriticalBrush") to the shared brush instance, so
/// chart/table templates can pick a semantic brush from a plain string without
/// leaking UI objects into the view-model layer.
/// </summary>
public sealed class ResourceKeyToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        if (value is string key &&
            Microsoft.UI.Xaml.Application.Current?.Resources is { } resources &&
            resources.TryGetValue(key, out var brush) &&
            brush is SolidColorBrush solid)
        {
            return solid;
        }
        return new SolidColorBrush(Microsoft.UI.Colors.Gray);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) =>
        throw new NotSupportedException();
}
