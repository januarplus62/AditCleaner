using System.Text.Json;
using AditCleaner.Core.Models;

namespace AditCleaner.Core.Monitoring;

/// <summary>One thing that can be compared between two points in time (a startup entry, an installed app, a listening port …).</summary>
public sealed record SnapshotItem(string Category, string Key, string Label, string Detail, RiskLevel RiskIfAdded);

public sealed class SystemSnapshot
{
    public DateTimeOffset At { get; init; } = DateTimeOffset.Now;
    public List<SnapshotItem> Items { get; init; } = new();
    /// <summary>Categories that could not be read this time (their absence must not look like removals).</summary>
    public List<string> Unreadable { get; init; } = new();

    public string ToJson() => JsonSerializer.Serialize(this);
    public static SystemSnapshot? FromJson(string json)
    {
        try { return JsonSerializer.Deserialize<SystemSnapshot>(json); } catch (JsonException) { return null; }
    }

    public static class Categories
    {
        public const string Startup = "Startup";
        public const string Software = "Software";
        public const string Port = "Port terbuka";
        public const string Service = "Layanan";
        public const string Task = "Task terjadwal";
        public const string RootCert = "Sertifikat root";
        public static readonly string[] All = [Startup, Software, Port, Service, Task, RootCert];
    }
}

public enum ChangeKind { Added, Removed, Changed }

public sealed record ChangeItem(string Category, ChangeKind Kind, string Label, string? Before, string? After, RiskLevel Risk)
{
    public string KindText => Kind switch { ChangeKind.Added => "Baru", ChangeKind.Removed => "Hilang", _ => "Berubah" };
    public string DetailText => Kind switch
    {
        ChangeKind.Added => After ?? "",
        ChangeKind.Removed => Before ?? "",
        _ => $"{Before} → {After}",
    };
}

public static class SnapshotComparer
{
    public static List<ChangeItem> Compare(SystemSnapshot previous, SystemSnapshot current)
    {
        var changes = new List<ChangeItem>();
        var skip = previous.Unreadable.Concat(current.Unreadable).ToHashSet();
        foreach (var cat in SystemSnapshot.Categories.All.Where(c => !skip.Contains(c)))
        {
            var oldItems = previous.Items.Where(i => i.Category == cat).GroupBy(i => i.Key, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
            var newItems = current.Items.Where(i => i.Category == cat).GroupBy(i => i.Key, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
            foreach (var (k, n) in newItems)
            {
                if (!oldItems.TryGetValue(k, out var o)) changes.Add(new(cat, ChangeKind.Added, n.Label, null, n.Detail, n.RiskIfAdded));
                else if (!string.Equals(o.Detail, n.Detail, StringComparison.OrdinalIgnoreCase))
                {
                    // A changed command line of an autostart/service/task is as interesting as a new one; a version change is just an update.
                    var risk = cat == SystemSnapshot.Categories.Software ? RiskLevel.None : n.RiskIfAdded;
                    changes.Add(new(cat, ChangeKind.Changed, n.Label, o.Detail, n.Detail, risk));
                }
            }
            foreach (var (k, o) in oldItems)
                if (!newItems.ContainsKey(k)) changes.Add(new(cat, ChangeKind.Removed, o.Label, o.Detail, null, RiskLevel.None));
        }
        return changes.OrderByDescending(c => c.Risk).ThenBy(c => c.Category).ThenBy(c => c.Label).ToList();
    }

    public static string Summary(IReadOnlyList<ChangeItem> changes)
    {
        if (changes.Count == 0) return "Tidak ada perubahan sejak snapshot sebelumnya.";
        var parts = changes.GroupBy(c => c.Category).Select(g =>
            $"{g.Key}: {g.Count(c => c.Kind == ChangeKind.Added)} baru, {g.Count(c => c.Kind == ChangeKind.Changed)} berubah, {g.Count(c => c.Kind == ChangeKind.Removed)} hilang");
        return string.Join(" • ", parts);
    }
}
