using System.Management;

namespace AditCleaner.Windows;

/// <summary>Small, defensive WMI helper: every query has a timeout and failures return empty results.</summary>
internal static class Wmi
{
    public static List<ManagementBaseObject> Query(string scope, string wql, int timeoutSeconds = 15)
    {
        var list = new List<ManagementBaseObject>();
        try
        {
            var ms = new ManagementScope(scope);
            ms.Connect();
            var options = new System.Management.EnumerationOptions { Timeout = TimeSpan.FromSeconds(timeoutSeconds), ReturnImmediately = false };
            using var searcher = new ManagementObjectSearcher(ms, new ObjectQuery(wql), options);
            foreach (var o in searcher.Get()) list.Add(o);
        }
        catch (ManagementException) { }
        catch (UnauthorizedAccessException) { }
        catch (System.Runtime.InteropServices.COMException) { }
        return list;
    }

    public static List<ManagementBaseObject> Cimv2(string wql) => Query(@"\\.\root\cimv2", wql);

    public static string? Str(ManagementBaseObject o, string prop)
    {
        try { return o[prop]?.ToString()?.Trim(); } catch (ManagementException) { return null; }
    }

    public static IReadOnlyList<string> StrArray(ManagementBaseObject o, string prop)
    {
        try { return o[prop] is string[] a ? a.Where(s => !string.IsNullOrWhiteSpace(s)).ToList() : []; }
        catch (ManagementException) { return []; }
    }

    public static T? Val<T>(ManagementBaseObject o, string prop) where T : struct
    {
        try
        {
            var v = o[prop];
            return v is null ? null : (T)Convert.ChangeType(v, typeof(T), System.Globalization.CultureInfo.InvariantCulture);
        }
        catch (Exception e) when (e is ManagementException or InvalidCastException or FormatException or OverflowException)
        {
            return null;
        }
    }

    public static DateTime? Date(ManagementBaseObject o, string prop)
    {
        var s = Str(o, prop);
        if (string.IsNullOrEmpty(s)) return null;
        try { return ManagementDateTimeConverter.ToDateTime(s); } catch (ArgumentOutOfRangeException) { return null; }
    }
}
