using System.Security;
using System.Text;

namespace AditCleaner.Core.Scheduling;

public enum ScheduledJob { QuickScan, FullScan, SecurityAudit, JunkScan, Updates, NetworkWatch, SystemChanges, HardwareHealth }
public enum ScheduleFrequency { Daily, Weekly }

public sealed record ScheduleDefinition
{
    public required ScheduledJob Job { get; init; }
    public ScheduleFrequency Frequency { get; init; } = ScheduleFrequency.Weekly;
    public DayOfWeek Day { get; init; } = DayOfWeek.Sunday;
    public TimeOnly Time { get; init; } = new(10, 0);
    /// <summary>Run with the highest available privileges (only offered when the app runs as administrator).</summary>
    public bool Highest { get; init; }
    public bool SkipOnBattery { get; init; } = true;
}

public static class ScheduleInfo
{
    public const string TaskFolder = "AditCleaner";

    public static string TaskName(ScheduledJob j) => j.ToString();

    public static string Title(ScheduledJob j) => j switch
    {
        ScheduledJob.QuickScan => "Quick Scan",
        ScheduledJob.FullScan => "Full Scan",
        ScheduledJob.SecurityAudit => "Hacking Detection (audit 7 hari)",
        ScheduledJob.JunkScan => "Cek file sampah (tanpa menghapus)",
        ScheduledJob.NetworkWatch => "Deteksi penyadapan (ARP/DNS/gateway/sertifikat)",
        ScheduledJob.SystemChanges => "Perbandingan sistem (startup, software, port, layanan, task)",
        ScheduledJob.HardwareHealth => "Hardware Health (disk, suhu, baterai)",
        _ => "Update Center (aturan YARA, hash & aplikasi)",
    };

    public static string Description(ScheduledJob j) => j switch
    {
        ScheduledJob.QuickScan => "Memindai lokasi penting. Notifikasi muncul bila ada temuan mencurigakan atau berbahaya.",
        ScheduledJob.FullScan => "Memindai semua drive. Bisa memakan waktu lama; sebaiknya saat laptop tidak dipakai.",
        ScheduledJob.SecurityAudit => "Memeriksa tanda peretasan. Notifikasi muncul bila risiko sedang atau lebih tinggi.",
        ScheduledJob.JunkScan => "Menghitung file sampah dan memberi tahu bila lebih dari 1 GB. Tidak ada file yang dihapus otomatis.",
        ScheduledJob.NetworkWatch => "Membandingkan gateway, DNS, proxy, adapter dan sertifikat root dengan pemeriksaan sebelumnya. Notifikasi bila ada tanda penyadapan.",
        ScheduledJob.SystemChanges => "Mengambil snapshot sistem dan memberi tahu bila ada program startup, layanan, task, port atau sertifikat baru.",
        ScheduledJob.HardwareHealth => "Membaca kesehatan disk (SMART), suhu dan kapasitas baterai, lalu menyimpan riwayatnya. Notifikasi bila ada masalah.",
        _ => "Mengunduh aturan YARA dan hash malware terbaru dari sumber yang Anda aktifkan, dan memeriksa versi baru Adit Cleaner bila repositori rilis diatur.",
    };

    public static string CommandLineArgument(ScheduledJob j) => $"--scheduled {j}";

    public const string MonitorTaskName = "RealtimeMonitor";
    public const string MonitorArgument = "--monitor";

    /// <summary>Logon-triggered task that starts the background real-time monitor for the current user. No time limit.</summary>
    public static string BuildMonitorTaskXml(string exePath, string userSid)
    {
        string E(string s) => SecurityElement.Escape(s) ?? "";
        return "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n"
            + "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n"
            + "  <RegistrationInfo><Author>Adit Cleaner</Author><Description>Adit Cleaner — perlindungan real-time (memindai file baru dan memantau perubahan massal serta jaringan).</Description>"
            + $"<URI>\\{TaskFolder}\\{MonitorTaskName}</URI></RegistrationInfo>\n"
            + $"  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{E(userSid)}</UserId><Delay>PT30S</Delay></LogonTrigger></Triggers>\n"
            + $"  <Principals><Principal id=\"Author\"><UserId>{E(userSid)}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>\n"
            + "  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"
            + "<AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>true</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>"
            + "<IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden>"
            + "<RunOnlyIfIdle>false</RunOnlyIfIdle><WakeToRun>false</WakeToRun><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>7</Priority>"
            + "<RestartOnFailure><Interval>PT5M</Interval><Count>3</Count></RestartOnFailure></Settings>\n"
            + $"  <Actions Context=\"Author\"><Exec><Command>{E(exePath)}</Command><Arguments>{MonitorArgument}</Arguments><WorkingDirectory>{E(Path.GetDirectoryName(exePath) ?? "")}</WorkingDirectory></Exec></Actions>\n"
            + "</Task>\n";
    }

    public static bool TryParseArgs(string[] args, out ScheduledJob job)
    {
        job = default;
        int i = Array.FindIndex(args, a => a.Equals("--scheduled", StringComparison.OrdinalIgnoreCase));
        return i >= 0 && i + 1 < args.Length && Enum.TryParse(args[i + 1], ignoreCase: true, out job);
    }

    /// <summary>
    /// Builds Task Scheduler 1.2 XML. The task runs as the current user (interactive token, no stored password),
    /// starts when available after a missed run, never runs two instances, and is limited to 4 hours.
    /// </summary>
    public static string BuildTaskXml(ScheduleDefinition d, string exePath, string userSid, DateTime now)
    {
        // First run: the next occurrence of the chosen time (and day for weekly).
        var start = now.Date + d.Time.ToTimeSpan();
        if (d.Frequency == ScheduleFrequency.Weekly)
            while (start.DayOfWeek != d.Day || start <= now) start = start.AddDays(1);
        else if (start <= now) start = start.AddDays(1);

        string E(string s) => SecurityElement.Escape(s) ?? "";
        string schedule = d.Frequency == ScheduleFrequency.Daily
            ? "<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>"
            : $"<ScheduleByWeek><DaysOfWeek><{d.Day} /></DaysOfWeek><WeeksInterval>1</WeeksInterval></ScheduleByWeek>";

        var sb = new StringBuilder();
        sb.Append("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n");
        sb.Append("<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n");
        sb.Append("  <RegistrationInfo>\n");
        sb.Append("    <Author>Adit Cleaner</Author>\n");
        sb.Append($"    <Description>{E("Adit Cleaner — " + Title(d.Job) + ". " + Description(d.Job))}</Description>\n");
        sb.Append($"    <URI>\\{TaskFolder}\\{TaskName(d.Job)}</URI>\n");
        sb.Append("  </RegistrationInfo>\n");
        sb.Append("  <Triggers>\n    <CalendarTrigger>\n");
        sb.Append($"      <StartBoundary>{start:yyyy-MM-ddTHH:mm:ss}</StartBoundary>\n");
        sb.Append("      <Enabled>true</Enabled>\n");
        sb.Append($"      {schedule}\n");
        sb.Append("    </CalendarTrigger>\n  </Triggers>\n");
        sb.Append("  <Principals>\n    <Principal id=\"Author\">\n");
        sb.Append($"      <UserId>{E(userSid)}</UserId>\n");
        sb.Append("      <LogonType>InteractiveToken</LogonType>\n");
        sb.Append($"      <RunLevel>{(d.Highest ? "HighestAvailable" : "LeastPrivilege")}</RunLevel>\n");
        sb.Append("    </Principal>\n  </Principals>\n");
        sb.Append("  <Settings>\n");
        sb.Append("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n");
        sb.Append($"    <DisallowStartIfOnBatteries>{(d.SkipOnBattery ? "true" : "false")}</DisallowStartIfOnBatteries>\n");
        sb.Append($"    <StopIfGoingOnBatteries>{(d.SkipOnBattery ? "true" : "false")}</StopIfGoingOnBatteries>\n");
        sb.Append("    <AllowHardTerminate>true</AllowHardTerminate>\n");
        sb.Append("    <StartWhenAvailable>true</StartWhenAvailable>\n");
        sb.Append($"    <RunOnlyIfNetworkAvailable>{(d.Job is ScheduledJob.Updates ? "true" : "false")}</RunOnlyIfNetworkAvailable>\n");
        sb.Append("    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>\n");
        sb.Append("    <AllowStartOnDemand>true</AllowStartOnDemand>\n");
        sb.Append("    <Enabled>true</Enabled>\n");
        sb.Append("    <Hidden>false</Hidden>\n");
        sb.Append("    <RunOnlyIfIdle>false</RunOnlyIfIdle>\n");
        sb.Append("    <WakeToRun>false</WakeToRun>\n");
        sb.Append("    <ExecutionTimeLimit>PT4H</ExecutionTimeLimit>\n");
        sb.Append("    <Priority>7</Priority>\n");
        sb.Append("  </Settings>\n");
        sb.Append("  <Actions Context=\"Author\">\n    <Exec>\n");
        sb.Append($"      <Command>{E(exePath)}</Command>\n");
        sb.Append($"      <Arguments>{E(CommandLineArgument(d.Job))}</Arguments>\n");
        sb.Append($"      <WorkingDirectory>{E(Path.GetDirectoryName(exePath) ?? "")}</WorkingDirectory>\n");
        sb.Append("    </Exec>\n  </Actions>\n</Task>\n");
        return sb.ToString();
    }

    /// <summary>Reads back the schedule from a task's XML (as returned by Task Scheduler).</summary>
    public static ScheduleDefinition? ParseTaskXml(ScheduledJob job, string xml)
    {
        try
        {
            var x = System.Xml.Linq.XElement.Parse(xml);
            System.Xml.Linq.XElement? El(string n) => x.Descendants().FirstOrDefault(e => e.Name.LocalName == n);
            var startText = El("StartBoundary")?.Value;
            if (startText is null || !DateTime.TryParse(startText, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var start)) return null;
            var week = El("ScheduleByWeek");
            DayOfWeek day = DayOfWeek.Sunday;
            if (week is not null)
            {
                var d = El("DaysOfWeek")?.Elements().FirstOrDefault()?.Name.LocalName;
                if (d is not null) Enum.TryParse(d, out day);
            }
            return new ScheduleDefinition
            {
                Job = job,
                Frequency = week is null ? ScheduleFrequency.Daily : ScheduleFrequency.Weekly,
                Day = day,
                Time = TimeOnly.FromDateTime(start),
                Highest = El("RunLevel")?.Value == "HighestAvailable",
                SkipOnBattery = El("DisallowStartIfOnBatteries")?.Value != "false",
            };
        }
        catch (System.Xml.XmlException) { return null; }
    }
}
