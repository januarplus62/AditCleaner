using AditCleaner.Core.Audit;
using AditCleaner.Core.Models;

namespace AditCleaner.Core.Hardware;

/// <summary>One physical disk. Every value is optional: Windows only reports what the drive and driver expose.</summary>
public sealed record DiskHealth
{
    public required string Name { get; init; }
    public string? Model { get; init; }
    public string? Serial { get; init; }
    /// <summary>SSD, HDD or Tidak diketahui.</summary>
    public string MediaType { get; init; } = "Tidak diketahui";
    public string? BusType { get; init; }
    public long? SizeBytes { get; init; }
    /// <summary>Windows Storage health: Healthy, Warning, Unhealthy, Unknown.</summary>
    public string? HealthStatus { get; init; }
    public string? OperationalStatus { get; init; }
    /// <summary>SMART "predict failure" flag from the drive (root\wmi, needs administrator).</summary>
    public bool? PredictFailure { get; init; }
    public int? TemperatureC { get; init; }
    public int? TemperatureMaxC { get; init; }
    /// <summary>SSD wear in percent of rated endurance used (0 = new, 100 = worn out).</summary>
    public int? WearPercent { get; init; }
    public long? PowerOnHours { get; init; }
    public long? ReadErrorsUncorrected { get; init; }
    public long? WriteErrorsUncorrected { get; init; }
    public long? ReallocatedSectors { get; init; }
    public long? PendingSectors { get; init; }

    public string SizeText => SizeBytes is { } b ? Optimization.PerformanceAnalyzer.Fmt(b) : "-";
    public string TemperatureText => TemperatureC is { } t ? $"{t} °C" : "Tidak tersedia";
    public string WearText => WearPercent is { } w ? $"{w}% terpakai" : "Tidak tersedia";
    public string PowerOnText => PowerOnHours is { } h ? $"{h:N0} jam ({h / 24.0:N0} hari)" : "Tidak tersedia";
    public string SmartText => PredictFailure switch
    {
        true => "SMART memperkirakan disk akan rusak",
        false => "SMART: tidak ada peringatan",
        _ => "SMART tidak terbaca (butuh Administrator atau tidak didukung)",
    };
}

public sealed record ThermalReading(string Source, string Name, double Celsius)
{
    public string Text => $"{Celsius:N0} °C";
}

public sealed record BatteryHealth
{
    public required string Name { get; init; }
    public long? DesignCapacityMWh { get; init; }
    public long? FullChargeCapacityMWh { get; init; }
    public int? CycleCount { get; init; }
    public int? ChargePercent { get; init; }
    public bool? OnAc { get; init; }

    /// <summary>Full-charge capacity as a percent of design capacity.</summary>
    public double? HealthPercent => DesignCapacityMWh is > 0 && FullChargeCapacityMWh is > 0
        ? Math.Round(100.0 * FullChargeCapacityMWh.Value / DesignCapacityMWh.Value, 1)
        : null;

    public string HealthText => HealthPercent is { } p ? $"{p:N1}% dari kapasitas desain" : "Tidak tersedia";
    public string CapacityText => FullChargeCapacityMWh is { } f && DesignCapacityMWh is { } d ? $"{f:N0} / {d:N0} mWh" : "-";
}

public sealed record BatteryHistoryPoint(DateTimeOffset At, long DesignCapacityMWh, long FullChargeCapacityMWh, int? CycleCount)
{
    public double HealthPercent => DesignCapacityMWh > 0 ? Math.Round(100.0 * FullChargeCapacityMWh / DesignCapacityMWh, 1) : 0;
}

public sealed class HardwareSnapshot
{
    public DateTimeOffset At { get; init; } = DateTimeOffset.Now;
    public List<DiskHealth> Disks { get; init; } = new();
    public List<ThermalReading> Thermals { get; init; } = new();
    public List<BatteryHealth> Batteries { get; init; } = new();
    public List<string> Unavailable { get; init; } = new();
}

/// <summary>Turns hardware readings into findings. Thresholds are conservative and explained in each finding.</summary>
public static class HardwareAnalyzer
{
    public static List<SecurityIndicator> Analyze(HardwareSnapshot s, IReadOnlyList<BatteryHistoryPoint>? history = null)
    {
        var list = new List<SecurityIndicator>();
        foreach (var d in s.Disks)
        {
            string who = $"{d.Model ?? d.Name} ({d.MediaType})";
            if (d.PredictFailure == true)
                list.Add(Ind("HW-SMART-FAIL", "Disk", RiskLevel.Critical, $"SMART memperkirakan {who} akan rusak",
                    "Firmware disk sendiri melaporkan bahwa kegagalan kemungkinan besar terjadi. Cadangkan data penting sekarang dan siapkan penggantian disk.",
                    "Segera backup data, lalu ganti disk.", [who]));
            if (string.Equals(d.HealthStatus, "Unhealthy", StringComparison.OrdinalIgnoreCase))
                list.Add(Ind("HW-DISK-UNHEALTHY", "Disk", RiskLevel.Critical, $"Windows menandai {who} tidak sehat",
                    "Storage Management Windows menilai disk dalam kondisi tidak sehat.", "Segera backup data dan periksa disk.", [who, $"Status operasional: {d.OperationalStatus}"]));
            else if (string.Equals(d.HealthStatus, "Warning", StringComparison.OrdinalIgnoreCase))
                list.Add(Ind("HW-DISK-WARNING", "Disk", RiskLevel.High, $"Windows memberi peringatan untuk {who}",
                    "Storage Management Windows melaporkan status Warning untuk disk ini.", "Backup data penting dan pantau disk.", [who, $"Status operasional: {d.OperationalStatus}"]));

            if (d.WearPercent is { } w)
            {
                if (w >= 90) list.Add(Ind("HW-SSD-WEAR", "Disk", RiskLevel.High, $"SSD {who} hampir mencapai batas umur tulis ({w}%)",
                    "Indikator keausan SSD menunjukkan sebagian besar daya tahan tulis sudah terpakai.", "Rencanakan penggantian SSD dan pastikan backup rutin.", [who]));
                else if (w >= 70) list.Add(Ind("HW-SSD-WEAR", "Disk", RiskLevel.Medium, $"Keausan SSD {who} {w}%",
                    "Lebih dari 70% daya tahan tulis SSD sudah terpakai.", "Pastikan backup rutin.", [who]));
            }

            if (d.TemperatureC is { } t)
            {
                bool ssd = d.MediaType == "SSD";
                int high = ssd ? 70 : 55, med = ssd ? 60 : 50;
                if (t >= high) list.Add(Ind("HW-DISK-TEMP", "Disk", RiskLevel.High, $"Suhu {who} tinggi: {t} °C",
                    $"Suhu di atas {high} °C mempercepat kerusakan dan bisa membuat disk menurunkan kecepatan.", "Periksa aliran udara/kipas dan debu.", [who]));
                else if (t >= med) list.Add(Ind("HW-DISK-TEMP", "Disk", RiskLevel.Low, $"Suhu {who} agak tinggi: {t} °C",
                    $"Suhu di atas {med} °C masih dalam batas, tetapi lebih panas dari ideal.", "Pastikan ventilasi tidak terhalang.", [who]));
            }

            if (d.ReallocatedSectors is { } r && r > 0)
                list.Add(Ind("HW-DISK-REALLOC", "Disk", r > 100 ? RiskLevel.High : RiskLevel.Medium, $"{who} punya {r:N0} sektor yang dipindahkan",
                    "Sektor rusak sudah diganti oleh cadangan disk. Jumlah yang terus naik adalah tanda kerusakan fisik.", "Backup data dan pantau angka ini.", [who]));
            if (d.PendingSectors is { } p && p > 0)
                list.Add(Ind("HW-DISK-PENDING", "Disk", RiskLevel.High, $"{who} punya {p:N0} sektor tidak stabil",
                    "Sektor yang tidak terbaca menunggu dipindahkan. Data pada sektor ini bisa hilang.", "Segera backup data.", [who]));
            long uncorrected = (d.ReadErrorsUncorrected ?? 0) + (d.WriteErrorsUncorrected ?? 0);
            if (uncorrected > 0)
                list.Add(Ind("HW-DISK-ERRORS", "Disk", RiskLevel.Medium, $"{who} mencatat {uncorrected:N0} kesalahan baca/tulis yang tidak terkoreksi",
                    "Disk gagal membaca atau menulis data walaupun sudah mencoba memperbaiki.", "Backup data; jalankan chkdsk jika berulang.", [who]));
        }

        foreach (var th in s.Thermals)
        {
            if (th.Celsius >= 90)
                list.Add(Ind("HW-TEMP", "Suhu", RiskLevel.High, $"{th.Name}: {th.Celsius:N0} °C", "Suhu sangat tinggi dapat menyebabkan throttling atau mati mendadak.",
                    "Bersihkan debu, periksa kipas dan pasta termal.", [th.Source]));
            else if (th.Celsius >= 80)
                list.Add(Ind("HW-TEMP", "Suhu", RiskLevel.Medium, $"{th.Name}: {th.Celsius:N0} °C", "Suhu tinggi saat ini. Wajar sebentar saat beban berat, tidak wajar bila terus-menerus.",
                    "Pantau suhu saat komputer tidak sibuk.", [th.Source]));
        }

        foreach (var b in s.Batteries)
        {
            if (b.HealthPercent is { } hp)
            {
                var (risk, text) = hp < 50 ? (RiskLevel.High, "sangat menurun") : hp < 70 ? (RiskLevel.Medium, "menurun") : hp < 80 ? (RiskLevel.Low, "mulai menurun") : (RiskLevel.None, "");
                if (risk > RiskLevel.None)
                    list.Add(Ind("HW-BATTERY", "Baterai", risk, $"Kapasitas baterai {text}: {hp:N1}% dari desain",
                        "Baterai kini menyimpan lebih sedikit energi dibanding saat baru, sehingga waktu pakai lebih pendek.",
                        hp < 50 ? "Pertimbangkan mengganti baterai." : "Hindari panas berlebih dan pengisian 100% terus-menerus bila perangkat mendukung batas pengisian.",
                        [b.Name, b.CapacityText, b.CycleCount is { } c ? $"{c} siklus" : ""]));
            }
        }

        // Fast battery decline: more than 5 points within the last 90 days of history.
        if (history is { Count: >= 2 })
        {
            var recent = history.Where(h => h.At >= history.Max(x => x.At).AddDays(-90)).OrderBy(h => h.At).ToList();
            if (recent.Count >= 2)
            {
                double drop = recent[0].HealthPercent - recent[^1].HealthPercent;
                if (drop >= 5)
                    list.Add(Ind("HW-BATTERY-TREND", "Baterai", RiskLevel.Medium, $"Kapasitas baterai turun {drop:N1} poin dalam {(recent[^1].At - recent[0].At).TotalDays:N0} hari",
                        "Penurunan cepat bisa disebabkan panas, baterai tua, atau baterai yang mulai rusak (kadang menggembung).",
                        "Perhatikan apakah casing terangkat atau baterai terasa panas; hentikan pemakaian bila menggembung.",
                        [$"{recent[0].At:dd MMM yyyy}: {recent[0].HealthPercent:N1}%", $"{recent[^1].At:dd MMM yyyy}: {recent[^1].HealthPercent:N1}%"]));
            }
        }
        return list;
    }

    private static SecurityIndicator Ind(string id, string module, RiskLevel risk, string title, string expl, string rec, IEnumerable<string> evidence) => new()
    {
        Id = id, Module = module, Risk = risk, Title = title, Explanation = expl, Recommendation = rec,
        Evidence = evidence.Where(e => !string.IsNullOrWhiteSpace(e)).ToList(), Kind = IndicatorKind.Observation,
    };

    /// <summary>
    /// Parses the 512-byte ATA SMART data block (MSStorageDriver_FailurePredictData.VendorSpecific):
    /// two version bytes, then 30 attributes of 12 bytes: id, flags(2), current, worst, raw(6), reserved.
    /// </summary>
    public static Dictionary<int, long> ParseSmartAttributes(byte[] data)
    {
        var result = new Dictionary<int, long>();
        for (int i = 0; i < 30; i++)
        {
            int o = 2 + i * 12;
            if (o + 12 > data.Length) break;
            int id = data[o];
            if (id == 0) continue;
            long raw = 0;
            for (int b = 5; b >= 0; b--) raw = (raw << 8) | data[o + 5 + b];
            result[id] = raw;
        }
        return result;
    }

    public const int SmartReallocated = 5, SmartPowerOnHours = 9, SmartTemperature = 194, SmartPending = 197, SmartUncorrectable = 198;

    /// <summary>Overall 0–100 score for the dashboard tile.</summary>
    public static int Score(IReadOnlyList<SecurityIndicator> findings) =>
        Math.Max(0, 100 - findings.Sum(f => f.Risk switch { RiskLevel.Critical => 50, RiskLevel.High => 25, RiskLevel.Medium => 10, RiskLevel.Low => 3, _ => 0 }));
}
