using System.Text.Json;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Hardware;
using AditCleaner.Core.Models;
using AditCleaner.Core.Monitoring;
using AditCleaner.Windows;

namespace AditCleaner.App.Services;

/// <summary>
/// The three "compare with last time" checks, shared by the pages, the scheduled jobs and the background monitor.
/// Each call stores the new reading, so a change is reported once.
/// </summary>
public static class MonitoringTasks
{
    public const string KindHardware = "hardware", KindNetwork = "network", KindSystem = "system";

    // ---------------------------------------------------------------- hardware

    public sealed record HardwareResult(HardwareSnapshot Snapshot, List<SecurityIndicator> Findings, List<BatteryHistoryPoint> History);

    public static async Task<HardwareResult> CheckHardwareAsync(AppServices s, CancellationToken ct = default)
    {
        var snap = await new HardwareCollector(s.Log).CollectAsync(ct);
        await s.Store.AddSnapshotAsync(KindHardware, JsonSerializer.Serialize(snap), keep: 400, ct);
        var history = await BatteryHistoryAsync(s, ct);
        return new(snap, HardwareAnalyzer.Analyze(snap, history), history);
    }

    /// <summary>One point per day (the last reading of the day) for the first battery.</summary>
    public static async Task<List<BatteryHistoryPoint>> BatteryHistoryAsync(AppServices s, CancellationToken ct = default)
    {
        var rows = await s.Store.GetSnapshotsAsync(KindHardware, 400, ct);
        var points = new List<BatteryHistoryPoint>();
        foreach (var r in rows)
        {
            HardwareSnapshot? h;
            try { h = JsonSerializer.Deserialize<HardwareSnapshot>(r.Json); } catch (JsonException) { continue; }
            var b = h?.Batteries.FirstOrDefault(x => x.DesignCapacityMWh is > 0 && x.FullChargeCapacityMWh is > 0);
            if (b is null) continue;
            points.Add(new BatteryHistoryPoint(r.At, b.DesignCapacityMWh!.Value, b.FullChargeCapacityMWh!.Value, b.CycleCount));
        }
        return points.GroupBy(p => p.At.Date).Select(g => g.MaxBy(p => p.At)!).OrderBy(p => p.At).ToList();
    }

    // ---------------------------------------------------------------- network interception

    public sealed record NetworkResult(NetworkState Current, NetworkState? Previous, List<SecurityIndicator> Changes, List<SecurityIndicator> RootAudit);

    public static async Task<NetworkResult> CheckNetworkAsync(AppServices s, CancellationToken ct = default)
    {
        var current = await MonitoringCollectors.ReadNetworkStateAsync(s.Log, ct);
        var prevRow = (await s.Store.GetSnapshotsAsync(KindNetwork, 1, ct)).FirstOrDefault();
        var previous = prevRow is null ? null : NetworkState.FromJson(prevRow.Json);
        var changes = previous is null ? [] : NetworkStateAnalyzer.Compare(previous, current);
        await s.Store.AddSnapshotAsync(KindNetwork, current.ToJson(), keep: 200, ct);
        foreach (var c in changes.Where(c => c.Risk >= RiskLevel.Medium))
            await s.Store.AddAuditAsync("NetworkChange", c.Id, c.Title, ct);
        return new(current, previous, changes, RootCertificateAuditor.WithoutDuplicates(RootCertificateAuditor.Audit(current.RootCerts, DateTime.Now), changes));
    }

    // ---------------------------------------------------------------- system snapshot

    public sealed record SystemResult(SystemSnapshot Current, SystemSnapshot? Previous, List<ChangeItem> Changes);

    public static async Task<SystemResult> CheckSystemAsync(AppServices s, CancellationToken ct = default)
    {
        var current = await MonitoringCollectors.ReadSystemSnapshotAsync(s.Log, ct);
        var prevRow = (await s.Store.GetSnapshotsAsync(KindSystem, 1, ct)).FirstOrDefault();
        var previous = prevRow is null ? null : SystemSnapshot.FromJson(prevRow.Json);
        var changes = previous is null ? [] : SnapshotComparer.Compare(previous, current);
        await s.Store.AddSnapshotAsync(KindSystem, current.ToJson(), keep: 60, ct);
        return new(current, previous, changes);
    }

    public static string Bullets(IEnumerable<string> lines, int max = 4)
    {
        var l = lines.ToList();
        return string.Join(" • ", l.Take(max)) + (l.Count > max ? $" • dan {l.Count - max} lainnya" : "");
    }
}
