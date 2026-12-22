using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using AditCleaner.Core.Models;

namespace AditCleaner.App.Converters;

/// <summary>Green = safe, yellow = warning, orange = suspicious, red = critical.</summary>
public sealed class RiskToBrushConverter : IValueConverter
{
    public static readonly SolidColorBrush Safe = Freeze(Color.FromRgb(0x22, 0xC5, 0x5E));
    public static readonly SolidColorBrush Warning = Freeze(Color.FromRgb(0xEA, 0xB3, 0x08));
    public static readonly SolidColorBrush Suspicious = Freeze(Color.FromRgb(0xF9, 0x73, 0x16));
    public static readonly SolidColorBrush Critical = Freeze(Color.FromRgb(0xEF, 0x44, 0x44));
    public static readonly SolidColorBrush Unknown = Freeze(Color.FromRgb(0x64, 0x74, 0x8B));

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        RiskLevel r => ForRisk(r),
        Verdict v => v switch
        {
            Verdict.Clean => Safe,
            Verdict.Informational => Warning,
            Verdict.Suspicious => Suspicious,
            _ => Critical,
        },
        bool b => b ? Safe : Critical,
        null => Unknown,
        _ => Unknown,
    };

    public static SolidColorBrush ForRisk(RiskLevel r) => r switch
    {
        RiskLevel.None => Safe,
        RiskLevel.Low or RiskLevel.Medium => Warning,
        RiskLevel.High => Suspicious,
        _ => Critical,
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;

    private static SolidColorBrush Freeze(Color c) { var b = new SolidColorBrush(c); b.Freeze(); return b; }
}

public sealed class RiskToTextConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        RiskLevel.None => "Aman",
        RiskLevel.Low => "Rendah",
        RiskLevel.Medium => "Sedang",
        RiskLevel.High => "Tinggi",
        RiskLevel.Critical => "Kritis",
        Verdict.Clean => "Bersih",
        Verdict.Informational => "Informasi",
        Verdict.Suspicious => "Mencurigakan",
        Verdict.Malicious => "Berbahaya",
        UserAction.None => "—",
        UserAction.Ignored => "Diabaikan",
        UserAction.Quarantined => "Dikarantina",
        UserAction.Restored => "Dipulihkan",
        UserAction.DeletedPermanently => "Dihapus",
        _ => value?.ToString() ?? "",
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class NullToVisibilityConverter : IValueConverter
{
    public bool Invert { get; set; }
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        bool visible = value is not null && (value is not string s || s.Length > 0);
        if (Invert) visible = !visible;
        return visible ? Visibility.Visible : Visibility.Collapsed;
    }
    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public bool Invert { get; set; }
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        bool b = value is true;
        if (Invert) b = !b;
        return b ? Visibility.Visible : Visibility.Collapsed;
    }
    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class BytesConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is long l ? AditCleaner.Windows.SystemInfoProvider.Bytes((ulong)Math.Max(0, l)) : "";
    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Visible only when every bound boolean is false (e.g. "not running and no result yet").</summary>
public sealed class BothFalseToVisibleConverter : IMultiValueConverter
{
    public object Convert(object?[] values, Type targetType, object? parameter, CultureInfo culture) =>
        values.All(v => v is false) ? Visibility.Visible : Visibility.Collapsed;
    public object[] ConvertBack(object? value, Type[] targetTypes, object? parameter, CultureInfo culture) => [];
}
