using System.Diagnostics;
using System.Management;
using System.Runtime.Versioning;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Hardware;
using AditCleaner.Core.Platform;

namespace AditCleaner.Windows;

/// <summary>
/// Reads disk health (Windows Storage + SMART), temperatures and battery capacity through WMI. Read-only.
/// Many values need administrator rights or are simply not exposed by a given drive/firmware; those are reported as unavailable.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class HardwareCollector(IAppLogger? log = null)
{
    private readonly IAppLogger _log = log ?? NullLogger.Instance;
    private const string StorageNs = @"\\.\root\Microsoft\Windows\Storage";
    private const string WmiNs = @"\\.\root\wmi";

    public Task<HardwareSnapshot> CollectAsync(CancellationToken ct = default) => Task.Run(Collect, ct);

    public HardwareSnapshot Collect()
    {
        var snap = new HardwareSnapshot();
        try { snap.Disks.AddRange(ReadDisks(snap.Unavailable)); }
        catch (Exception ex) { _log.Warn("Disk health read failed", new { ex.Message }); snap.Unavailable.Add("Kesehatan disk"); }
        try { snap.Thermals.AddRange(ReadThermals(snap.Unavailable)); }
        catch (Exception ex) { _log.Warn("Thermal read failed", new { ex.Message }); snap.Unavailable.Add("Suhu"); }
        try { snap.Batteries.AddRange(ReadBatteries()); }
        catch (Exception ex) { _log.Warn("Battery read failed", new { ex.Message }); snap.Unavailable.Add("Baterai"); }
        return snap;
    }

    // ------------------------------------------------------------------ disks

    private List<DiskHealth> ReadDisks(List<string> unavailable)
    {
        var physical = Wmi.Query(StorageNs, "SELECT DeviceId, FriendlyName, SerialNumber, MediaType, BusType, Size, HealthStatus, OperationalStatus FROM MSFT_PhysicalDisk");
        var counters = Wmi.Query(StorageNs, "SELECT DeviceId, Temperature, TemperatureMax, Wear, PowerOnHours, ReadErrorsUncorrected, WriteErrorsUncorrected FROM MSFT_StorageReliabilityCounter")
            .ToDictionary(o => Wmi.Str(o, "DeviceId") ?? "", o => o);
        if (physical.Count > 0 && counters.Count == 0)
            unavailable.Add("Penghitung keandalan disk (suhu, keausan, jam pakai) — perlu hak Administrator");

        // SMART (ATA/NVMe via storport) — instance names identify the drive model.
        var predict = Wmi.Query(WmiNs, "SELECT InstanceName, PredictFailure FROM MSStorageDriver_FailurePredictStatus");
        var data = Wmi.Query(WmiNs, "SELECT InstanceName, VendorSpecific FROM MSStorageDriver_FailurePredictData")
            .ToDictionary(o => Wmi.Str(o, "InstanceName") ?? "", o => o, StringComparer.OrdinalIgnoreCase);
        if (predict.Count == 0) unavailable.Add("Status SMART — perlu hak Administrator atau tidak didukung disk/driver");

        var disks = new List<DiskHealth>();
        var usedSmart = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in physical)
        {
            string id = Wmi.Str(d, "DeviceId") ?? "";
            string model = Wmi.Str(d, "FriendlyName") ?? $"Disk {id}";
            counters.TryGetValue(id, out var c);
            var smart = MatchSmart(model, predict, physical.Count);
            bool? predictFailure = null;
            Dictionary<int, long>? attrs = null;
            if (smart is not null)
            {
                string inst = Wmi.Str(smart, "InstanceName") ?? "";
                usedSmart.Add(inst);
                predictFailure = Wmi.Val<bool>(smart, "PredictFailure");
                if (data.TryGetValue(inst, out var sd) && sd["VendorSpecific"] is byte[] bytes) attrs = HardwareAnalyzer.ParseSmartAttributes(bytes);
            }
            int? temp = c is null ? null : Positive(Wmi.Val<int>(c, "Temperature"));
            if (temp is null && attrs?.TryGetValue(HardwareAnalyzer.SmartTemperature, out var t) == true && (t & 0xFF) is > 0 and < 120) temp = (int)(t & 0xFF);
            long? poh = c is null ? null : Wmi.Val<long>(c, "PowerOnHours");
            if (poh is null or 0 && attrs?.TryGetValue(HardwareAnalyzer.SmartPowerOnHours, out var h) == true) poh = h & 0xFFFFFFFF;

            disks.Add(new DiskHealth
            {
                Name = $"Disk {id}",
                Model = model,
                Serial = Wmi.Str(d, "SerialNumber"),
                MediaType = Wmi.Val<int>(d, "MediaType") switch { 3 => "HDD", 4 => "SSD", 5 => "SCM", _ => "Tidak diketahui" },
                BusType = BusName(Wmi.Val<int>(d, "BusType")),
                SizeBytes = Wmi.Val<long>(d, "Size"),
                HealthStatus = Wmi.Val<int>(d, "HealthStatus") switch { 0 => "Healthy", 1 => "Warning", 2 => "Unhealthy", _ => "Unknown" },
                OperationalStatus = OpStatus(d),
                PredictFailure = predictFailure,
                TemperatureC = temp,
                TemperatureMaxC = c is null ? null : Positive(Wmi.Val<int>(c, "TemperatureMax")),
                WearPercent = c is null ? null : Wmi.Val<int>(c, "Wear") is { } w and >= 0 and <= 100 && (w > 0 || Wmi.Val<int>(d, "MediaType") == 4) ? w : null,
                PowerOnHours = poh is > 0 ? poh : null,
                ReadErrorsUncorrected = c is null ? null : Wmi.Val<long>(c, "ReadErrorsUncorrected"),
                WriteErrorsUncorrected = c is null ? null : Wmi.Val<long>(c, "WriteErrorsUncorrected"),
                ReallocatedSectors = attrs?.TryGetValue(HardwareAnalyzer.SmartReallocated, out var r) == true ? r & 0xFFFFFFFF : null,
                PendingSectors = attrs?.TryGetValue(HardwareAnalyzer.SmartPending, out var p) == true ? p & 0xFFFFFFFF : null,
            });
        }

        // SMART instances that could not be matched to a disk are still shown (a failure warning must never be lost).
        foreach (var s in predict.Where(s => !usedSmart.Contains(Wmi.Str(s, "InstanceName") ?? "")))
            disks.Add(new DiskHealth
            {
                Name = "SMART",
                Model = ProductFromInstance(Wmi.Str(s, "InstanceName")) ?? "Disk",
                PredictFailure = Wmi.Val<bool>(s, "PredictFailure"),
            });
        return disks;
    }

    private static int? Positive(int? v) => v is > 0 and < 150 ? v : null;

    private static ManagementBaseObject? MatchSmart(string model, List<ManagementBaseObject> predict, int diskCount)
    {
        if (predict.Count == 0) return null;
        if (predict.Count == 1 && diskCount == 1) return predict[0];
        string m = Squash(model);
        return predict.FirstOrDefault(p =>
        {
            var prod = ProductFromInstance(Wmi.Str(p, "InstanceName"));
            if (prod is null) return false;
            var sp = Squash(prod);
            return sp.Length >= 4 && (m.Contains(sp) || sp.Contains(m));
        });
    }

    private static string Squash(string s) => new(s.Where(char.IsLetterOrDigit).Select(char.ToUpperInvariant).ToArray());

    /// <summary>"SCSI\Disk&amp;Ven_NVMe&amp;Prod_Samsung_SSD_970\4&amp;…_0" → "Samsung SSD 970".</summary>
    public static string? ProductFromInstance(string? inst)
    {
        if (inst is null) return null;
        int i = inst.IndexOf("Prod_", StringComparison.OrdinalIgnoreCase);
        if (i < 0) return null;
        var rest = inst[(i + 5)..];
        int end = rest.IndexOfAny(['\\', '&']);
        return (end < 0 ? rest : rest[..end]).Replace('_', ' ').Trim();
    }

    private static string? BusName(int? b) => b switch
    {
        1 => "SCSI", 3 => "ATA", 6 => "Fibre Channel", 7 => "USB", 8 => "RAID", 10 => "SAS", 11 => "SATA", 12 => "SD", 13 => "MMC", 15 => "File-backed virtual", 16 => "Storage Spaces", 17 => "NVMe",
        null => null, _ => $"Bus {b}",
    };

    private static string? OpStatus(ManagementBaseObject d)
    {
        try
        {
            if (d["OperationalStatus"] is not ushort[] arr || arr.Length == 0) return null;
            return string.Join(", ", arr.Select(v => v switch
            {
                2 => "OK", 3 => "Degraded", 5 => "Predictive Failure", 6 => "Error", 10 => "Stopped", 11 => "In Service", 13 => "Lost Communication",
                0xD00D => "Starting", 0xD012 => "Transient Error", 0xD013 => "Failed Media", 0xD015 => "Threshold Exceeded", _ => $"0x{v:X}",
            }));
        }
        catch (ManagementException) { return null; }
    }

    // ------------------------------------------------------------------ temperature

    private List<ThermalReading> ReadThermals(List<string> unavailable)
    {
        var list = new List<ThermalReading>();
        // Performance counter class: readable without administrator rights.
        foreach (var o in Wmi.Cimv2("SELECT Name, Temperature FROM Win32_PerfFormattedData_Counters_ThermalZoneInformation"))
        {
            var k = Wmi.Val<double>(o, "Temperature");
            if (k is > 200 and < 420) list.Add(new ThermalReading("Thermal zone (ACPI)", ZoneName(Wmi.Str(o, "Name")), Math.Round(k.Value - 273.15, 1)));
        }
        if (list.Count == 0)
            foreach (var o in Wmi.Query(WmiNs, "SELECT InstanceName, CurrentTemperature FROM MSAcpi_ThermalZoneTemperature"))
            {
                var t = Wmi.Val<double>(o, "CurrentTemperature");
                if (t is > 2000 and < 4200) list.Add(new ThermalReading("Thermal zone (ACPI)", ZoneName(Wmi.Str(o, "InstanceName")), Math.Round(t.Value / 10 - 273.15, 1)));
            }
        if (list.Count == 0) unavailable.Add("Suhu CPU/motherboard — firmware tidak menyediakan sensor ACPI yang bisa dibaca Windows");

        var gpu = ReadNvidia();
        if (gpu.Count > 0) list.AddRange(gpu);
        else unavailable.Add("Suhu GPU — hanya tersedia untuk GPU NVIDIA dengan driver resmi (nvidia-smi)");
        return list;
    }

    private static string ZoneName(string? raw)
    {
        if (string.IsNullOrEmpty(raw)) return "Zona termal";
        var n = raw.Split('\\', '.').LastOrDefault(s => s.Length > 0) ?? raw;
        return $"Zona termal {n}";
    }

    /// <summary>Asks NVIDIA's own signed tool for GPU temperatures. Runs only a Microsoft/NVIDIA-signed binary from a fixed location.</summary>
    private List<ThermalReading> ReadNvidia()
    {
        var list = new List<ThermalReading>();
        string[] candidates =
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "nvidia-smi.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "NVIDIA Corporation", "NVSMI", "nvidia-smi.exe"),
        ];
        var exe = candidates.FirstOrDefault(File.Exists);
        if (exe is null) return list;
        if (Authenticode.Check(exe) is not (SignatureStatus.Signed or SignatureStatus.SystemCatalog)) { _log.Warn("nvidia-smi not signed; skipped", new { exe }); return list; }
        try
        {
            var psi = new ProcessStartInfo(exe, "--query-gpu=name,temperature.gpu --format=csv,noheader,nounits")
            {
                UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true,
            };
            using var p = Process.Start(psi);
            if (p is null) return list;
            var output = p.StandardOutput.ReadToEndAsync();
            if (!p.WaitForExit(5000)) { try { p.Kill(); } catch (InvalidOperationException) { } return list; }
            foreach (var line in output.Result.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var parts = line.Split(',');
                if (parts.Length >= 2 && double.TryParse(parts[^1].Trim(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var c))
                    list.Add(new ThermalReading("NVIDIA (nvidia-smi)", "GPU " + string.Join(",", parts[..^1]).Trim(), c));
            }
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            _log.Warn("nvidia-smi failed", new { ex.Message });
        }
        return list;
    }

    // ------------------------------------------------------------------ battery

    private static List<BatteryHealth> ReadBatteries()
    {
        var design = Wmi.Query(WmiNs, "SELECT InstanceName, DesignedCapacity, DeviceName FROM BatteryStaticData");
        var full = Wmi.Query(WmiNs, "SELECT InstanceName, FullChargedCapacity FROM BatteryFullChargedCapacity").ToDictionary(o => Wmi.Str(o, "InstanceName") ?? "", o => o);
        var cycles = Wmi.Query(WmiNs, "SELECT InstanceName, CycleCount FROM BatteryCycleCount").ToDictionary(o => Wmi.Str(o, "InstanceName") ?? "", o => o);
        var status = Wmi.Query(WmiNs, "SELECT InstanceName, RemainingCapacity, PowerOnline FROM BatteryStatus").ToDictionary(o => Wmi.Str(o, "InstanceName") ?? "", o => o);
        var winBat = Wmi.Cimv2("SELECT Name, EstimatedChargeRemaining, BatteryStatus FROM Win32_Battery");

        var list = new List<BatteryHealth>();
        foreach (var d in design)
        {
            string inst = Wmi.Str(d, "InstanceName") ?? "";
            full.TryGetValue(inst, out var f);
            cycles.TryGetValue(inst, out var c);
            status.TryGetValue(inst, out var s);
            long? designCap = Wmi.Val<long>(d, "DesignedCapacity"), fullCap = f is null ? null : Wmi.Val<long>(f, "FullChargedCapacity");
            long? remaining = s is null ? null : Wmi.Val<long>(s, "RemainingCapacity");
            list.Add(new BatteryHealth
            {
                Name = Wmi.Str(d, "DeviceName") is { Length: > 0 } n ? n : "Baterai",
                DesignCapacityMWh = designCap is > 0 ? designCap : null,
                FullChargeCapacityMWh = fullCap is > 0 ? fullCap : null,
                CycleCount = c is null ? null : Wmi.Val<int>(c, "CycleCount") is { } cc and > 0 ? cc : null,
                ChargePercent = remaining is > 0 && fullCap is > 0 ? (int)Math.Min(100, Math.Round(100.0 * remaining.Value / fullCap.Value)) : null,
                OnAc = s is null ? null : Wmi.Val<bool>(s, "PowerOnline"),
            });
        }
        if (list.Count == 0)
            foreach (var b in winBat)
                list.Add(new BatteryHealth { Name = Wmi.Str(b, "Name") ?? "Baterai", ChargePercent = Wmi.Val<int>(b, "EstimatedChargeRemaining") });
        return list;
    }
}
