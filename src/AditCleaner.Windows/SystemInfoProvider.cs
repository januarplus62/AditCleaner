using System.Runtime.Versioning;
using Microsoft.Win32;

namespace AditCleaner.Windows;

public sealed record InfoItem(string Group, string Name, string Value);

public sealed record DriverInfo(string Device, string? Provider, string? Version, DateTime? Date, string Status, bool IsProblem);

/// <summary>
/// Collects OS, hardware, storage, battery, identity and driver information via WMI.
/// Values that Windows does not expose on a given machine are shown as "Tidak tersedia" rather than guessed.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class SystemInfoProvider
{
    private const string NA = "Tidak tersedia";

    public Task<List<InfoItem>> CollectAsync(CancellationToken ct = default) => Task.Run(() => Collect(ct), ct);

    private List<InfoItem> Collect(CancellationToken ct)
    {
        var items = new List<InfoItem>();
        void Add(string g, string n, string? v) => items.Add(new InfoItem(g, n, string.IsNullOrWhiteSpace(v) ? NA : v));

        // ---------- Operating system ----------
        const string OS = "Sistem Operasi";
        var os = Wmi.Cimv2("SELECT Caption, Version, BuildNumber, OSArchitecture, InstallDate, LastBootUpTime, OSLanguage, CSName FROM Win32_OperatingSystem").FirstOrDefault();
        if (os is not null)
        {
            Add(OS, "Edisi Windows", Wmi.Str(os, "Caption"));
            Add(OS, "Versi", Wmi.Str(os, "Version"));
            Add(OS, "Build", Wmi.Str(os, "BuildNumber") + "." + ReadUbr());
            Add(OS, "Display version", ReadDisplayVersion());
            Add(OS, "Arsitektur OS", Wmi.Str(os, "OSArchitecture"));
            Add(OS, "Tanggal instalasi", Wmi.Date(os, "InstallDate")?.ToString("dd MMM yyyy HH:mm"));
            var boot = Wmi.Date(os, "LastBootUpTime");
            Add(OS, "Boot terakhir", boot?.ToString("dd MMM yyyy HH:mm"));
            if (boot is not null) Add(OS, "Uptime", FormatUptime(DateTime.Now - boot.Value));
            var lcid = Wmi.Val<uint>(os, "OSLanguage");
            Add(OS, "Bahasa sistem", lcid is null ? null : SafeCulture((int)lcid.Value));
        }
        Add(OS, "Zona waktu", TimeZoneInfo.Local.DisplayName);
        Add(OS, "Status aktivasi", ActivationStatus());
        ct.ThrowIfCancellationRequested();

        // ---------- Device identity ----------
        const string ID = "Identitas Perangkat";
        Add(ID, "Nama komputer", Environment.MachineName);
        Add(ID, "Pengguna Windows", $@"{Environment.UserDomainName}\{Environment.UserName}");
        var cs = Wmi.Cimv2("SELECT Manufacturer, Model, TotalPhysicalMemory, SystemType FROM Win32_ComputerSystem").FirstOrDefault();
        if (cs is not null)
        {
            Add(ID, "Produsen", Wmi.Str(cs, "Manufacturer"));
            Add(ID, "Model", Wmi.Str(cs, "Model"));
        }
        var prod = Wmi.Cimv2("SELECT UUID, IdentifyingNumber FROM Win32_ComputerSystemProduct").FirstOrDefault();
        if (prod is not null)
        {
            Add(ID, "System UUID", Wmi.Str(prod, "UUID"));
            Add(ID, "Nomor seri", Wmi.Str(prod, "IdentifyingNumber"));
        }
        ct.ThrowIfCancellationRequested();

        // ---------- CPU / memory / GPU ----------
        const string HW = "Perangkat Keras";
        foreach (var cpu in Wmi.Cimv2("SELECT Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed, Architecture FROM Win32_Processor"))
        {
            Add(HW, "CPU", Wmi.Str(cpu, "Name"));
            Add(HW, "Core / Thread", $"{Wmi.Str(cpu, "NumberOfCores")} core / {Wmi.Str(cpu, "NumberOfLogicalProcessors")} thread");
            Add(HW, "Clock maks", Wmi.Str(cpu, "MaxClockSpeed") + " MHz");
            Add(HW, "Arsitektur CPU", Wmi.Val<ushort>(cpu, "Architecture") switch
            {
                0 => "x86", 5 => "ARM", 9 => "x64", 12 => "ARM64", null => null, var a => a.ToString(),
            });
        }
        if (cs is not null && Wmi.Val<ulong>(cs, "TotalPhysicalMemory") is { } ram) Add(HW, "RAM total", Bytes(ram));
        var mem = AditCleaner.Core.Platform.WindowsPlatform.GetMemory();
        if (mem is not null) Add(HW, "RAM tersedia", $"{Bytes(mem.AvailableBytes)} ({100 - mem.LoadPercent}% bebas)");
        var sticks = Wmi.Cimv2("SELECT Capacity, Speed, ConfiguredClockSpeed, Manufacturer FROM Win32_PhysicalMemory");
        if (sticks.Count > 0)
        {
            var speed = sticks.Select(s => Wmi.Val<uint>(s, "ConfiguredClockSpeed") ?? Wmi.Val<uint>(s, "Speed")).FirstOrDefault(v => v > 0);
            Add(HW, "Kecepatan RAM", speed is null ? null : $"{speed} MT/s");
            Add(HW, "Modul RAM", $"{sticks.Count} keping");
        }
        foreach (var gpu in Wmi.Cimv2("SELECT Name, AdapterRAM, DriverVersion FROM Win32_VideoController"))
        {
            Add(HW, "GPU", Wmi.Str(gpu, "Name"));
            // AdapterRAM is a 32-bit field and caps at 4 GB; the registry holds the real 64-bit value.
            Add(HW, "Memori GPU", GpuMemory(Wmi.Str(gpu, "Name")) ?? (Wmi.Val<uint>(gpu, "AdapterRAM") is { } ar ? Bytes(ar) + " (dilaporkan WMI)" : null));
            Add(HW, "Driver GPU", Wmi.Str(gpu, "DriverVersion"));
        }
        var bios = Wmi.Cimv2("SELECT SMBIOSBIOSVersion, Manufacturer, ReleaseDate FROM Win32_BIOS").FirstOrDefault();
        if (bios is not null)
            Add(HW, "BIOS", $"{Wmi.Str(bios, "Manufacturer")} {Wmi.Str(bios, "SMBIOSBIOSVersion")} ({Wmi.Date(bios, "ReleaseDate"):dd MMM yyyy})");
        var board = Wmi.Cimv2("SELECT Manufacturer, Product, Version FROM Win32_BaseBoard").FirstOrDefault();
        if (board is not null) Add(HW, "Motherboard", $"{Wmi.Str(board, "Manufacturer")} {Wmi.Str(board, "Product")} {Wmi.Str(board, "Version")}".Trim());
        ct.ThrowIfCancellationRequested();

        // ---------- Storage ----------
        const string ST = "Penyimpanan";
        var phys = Wmi.Query(@"\\.\root\Microsoft\Windows\Storage", "SELECT FriendlyName, MediaType, BusType, Size, HealthStatus FROM MSFT_PhysicalDisk");
        foreach (var d in phys)
        {
            string media = Wmi.Val<ushort>(d, "MediaType") switch { 3 => "HDD", 4 => "SSD", 5 => "SCM", _ => "Tidak diketahui" };
            string bus = Wmi.Val<ushort>(d, "BusType") switch { 17 => "NVMe", 11 => "SATA", 7 => "USB", 8 => "RAID", 10 => "SAS", _ => "" };
            string health = Wmi.Val<ushort>(d, "HealthStatus") switch { 0 => "Sehat", 1 => "Peringatan", 2 => "Tidak sehat", _ => "Tidak diketahui" };
            Add(ST, Wmi.Str(d, "FriendlyName") ?? "Disk", $"{media} {bus} • {Bytes(Wmi.Val<ulong>(d, "Size") ?? 0)} • Kesehatan: {health}");
        }
        foreach (var drive in DriveInfo.GetDrives().Where(d => d.IsReady))
        {
            Add(ST, $"Partisi {drive.Name}",
                $"{drive.DriveFormat} • {drive.DriveType} • {Bytes((ulong)drive.AvailableFreeSpace)} bebas dari {Bytes((ulong)drive.TotalSize)}");
        }
        ct.ThrowIfCancellationRequested();

        // ---------- Battery ----------
        const string BT = "Baterai";
        var full = Wmi.Query(@"\\.\root\WMI", "SELECT FullChargedCapacity FROM BatteryFullChargedCapacity").FirstOrDefault();
        var design = Wmi.Query(@"\\.\root\WMI", "SELECT DesignedCapacity FROM BatteryStaticData").FirstOrDefault();
        var bat = Wmi.Cimv2("SELECT EstimatedChargeRemaining, BatteryStatus FROM Win32_Battery").FirstOrDefault();
        if (bat is null && full is null)
        {
            Add(BT, "Baterai", "Tidak ada baterai terdeteksi");
        }
        else
        {
            if (bat is not null) Add(BT, "Muatan", Wmi.Str(bat, "EstimatedChargeRemaining") + "%");
            var f = full is null ? null : Wmi.Val<uint>(full, "FullChargedCapacity");
            var dsg = design is null ? null : Wmi.Val<uint>(design, "DesignedCapacity");
            if (f is > 0 && dsg is > 0)
            {
                double pct = 100.0 * f.Value / dsg.Value;
                Add(BT, "Kesehatan baterai", $"{pct:0}% ({f:N0} / {dsg:N0} mWh){(pct < 70 ? " — pertimbangkan penggantian" : "")}");
            }
            else Add(BT, "Kesehatan baterai", null);
        }

        return items;
    }

    /// <summary>Drivers, flagging devices whose ConfigManagerErrorCode indicates a problem.</summary>
    public Task<List<DriverInfo>> CollectDriversAsync(CancellationToken ct = default) => Task.Run(() =>
    {
        var list = new List<DriverInfo>();
        var problems = Wmi.Cimv2("SELECT Name, DeviceID, ConfigManagerErrorCode FROM Win32_PnPEntity WHERE ConfigManagerErrorCode <> 0")
            .Select(p => Wmi.Str(p, "DeviceID")).Where(id => id is not null).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var d in Wmi.Cimv2("SELECT DeviceName, DeviceID, DriverProviderName, DriverVersion, DriverDate FROM Win32_PnPSignedDriver"))
        {
            ct.ThrowIfCancellationRequested();
            string? name = Wmi.Str(d, "DeviceName");
            if (string.IsNullOrEmpty(name)) continue;
            bool problem = Wmi.Str(d, "DeviceID") is { } id && problems.Contains(id);
            list.Add(new DriverInfo(name, Wmi.Str(d, "DriverProviderName"), Wmi.Str(d, "DriverVersion"),
                Wmi.Date(d, "DriverDate"), problem ? "Bermasalah" : "OK", problem));
        }
        foreach (var p in Wmi.Cimv2("SELECT Name, DeviceID, ConfigManagerErrorCode FROM Win32_PnPEntity WHERE ConfigManagerErrorCode = 28"))
            list.Add(new DriverInfo(Wmi.Str(p, "Name") ?? "Perangkat tidak dikenal", null, null, null, "Driver tidak terpasang", true));
        return list.OrderByDescending(x => x.IsProblem).ThenBy(x => x.Device).ToList();
    }, ct);

    /// <summary>Physical disk health as reported by Windows Storage Management (MSFT_PhysicalDisk).</summary>
    public List<(string Name, string Health)> DiskHealth() =>
        Wmi.Query(@"\\.\root\Microsoft\Windows\Storage", "SELECT FriendlyName, HealthStatus FROM MSFT_PhysicalDisk")
            .Select(d => (Wmi.Str(d, "FriendlyName") ?? "Disk", Wmi.Val<ushort>(d, "HealthStatus") switch
            {
                0 => "Sehat",
                1 => "Peringatan",
                2 => "Tidak sehat",
                _ => "Tidak diketahui",
            }))
            .ToList();

    public static string ActivationStatus()
    {
        // Windows' own ApplicationID for the OS licence.
        var lic = Wmi.Cimv2("SELECT LicenseStatus FROM SoftwareLicensingProduct WHERE ApplicationID = '55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL").FirstOrDefault();
        if (lic is null) return NA;
        return Wmi.Val<uint>(lic, "LicenseStatus") switch
        {
            1 => "Aktif (licensed)",
            0 => "Tidak berlisensi",
            2 => "Masa tenggang OOB",
            3 => "Masa tenggang OOT",
            4 => "Non-genuine grace",
            5 => "Notifikasi (belum aktif)",
            6 => "Extended grace",
            _ => "Tidak diketahui",
        };
    }

    private static string? ReadUbr() =>
        Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR", null)?.ToString();

    private static string? ReadDisplayVersion() =>
        Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion", null)?.ToString();

    private static string? GpuMemory(string? gpuName)
    {
        try
        {
            using var cls = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}");
            if (cls is null) return null;
            foreach (var sub in cls.GetSubKeyNames().Where(n => n.All(char.IsDigit)))
            {
                using var k = cls.OpenSubKey(sub);
                if (k?.GetValue("DriverDesc")?.ToString() != gpuName) continue;
                if (k?.GetValue("HardwareInformation.qwMemorySize") is long q && q > 0) return Bytes((ulong)q);
                if (k?.GetValue("HardwareInformation.MemorySize") is byte[] b && b.Length >= 4) return Bytes(BitConverter.ToUInt32(b, 0));
            }
        }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException) { }
        return null;
    }

    private static string SafeCulture(int lcid)
    {
        try { return System.Globalization.CultureInfo.GetCultureInfo(lcid).DisplayName; }
        catch (System.Globalization.CultureNotFoundException) { return lcid.ToString(); }
    }

    public static string FormatUptime(TimeSpan t) => $"{(int)t.TotalDays} hari {t.Hours} jam {t.Minutes} menit";

    public static string Bytes(ulong b)
    {
        string[] u = ["B", "KB", "MB", "GB", "TB"];
        double v = b;
        int i = 0;
        while (v >= 1024 && i < u.Length - 1) { v /= 1024; i++; }
        return $"{v:0.##} {u[i]}";
    }
}
