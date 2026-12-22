using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.Versioning;
using System.Xml.Linq;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Platform;
using Microsoft.Win32;

namespace AditCleaner.Windows;

/// <summary>
/// Gathers the raw inputs for <see cref="SecurityAuditAnalyzer"/>: event logs, local accounts, remote-access
/// configuration, services, scheduled tasks, autostart locations, Defender exclusions and firewall state.
/// Read-only. Sources that cannot be read (usually because the app is not elevated) are reported, not skipped silently.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class SecurityAuditCollector(IAppLogger? log = null)
{
    private readonly IAppLogger _log = log ?? NullLogger.Instance;

    public sealed record Progress(string Step, int Done, int Total);

    public async Task<AuditReport> RunAsync(int days, IProgress<Progress>? progress = null, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var report = new AuditReport();
        var unreadable = report.UnreadableSources;
        var checkedSrc = report.CheckedSources;
        const int total = 9;
        int step = 0;
        void P(string s) => progress?.Report(new Progress(s, step++, total));

        var inputs = await Task.Run(async () =>
        {
            P("Membaca event log login");
            var logons = ReadLogons(days, unreadable, checkedSrc, ct);
            P("Membaca event log akun, service dan Defender");
            var events = ReadSecurityEvents(days, unreadable, checkedSrc, ct);
            P("Memeriksa akun lokal");
            var accounts = ReadAccounts(unreadable, checkedSrc);
            P("Memeriksa akses jarak jauh");
            var remote = ReadRemoteAccess();
            var (installedTools, runningTools) = ReadRemoteTools();
            checkedSrc.Add("Konfigurasi Remote Desktop & software remote access");
            P("Memeriksa service");
            var services = ReadServices();
            checkedSrc.Add("Daftar service");
            P("Memeriksa scheduled task");
            var tasks = ReadTasks(unreadable, checkedSrc);
            P("Memeriksa lokasi autostart");
            var autostarts = ReadAutostarts();
            checkedSrc.Add("Autostart (Run, Winlogon, IFEO, AppInit_DLLs)");
            P("Memeriksa pengaturan Defender & Firewall");
            var exclusions = ReadDefenderExclusions(unreadable, checkedSrc);
            var status = await new SecurityStatusProvider().GetAsync(ct);
            checkedSrc.Add("Windows Firewall");
            return new AuditInputs
            {
                Logons = logons,
                Events = events,
                Accounts = accounts,
                RemoteAccess = remote,
                InstalledRemoteTools = installedTools,
                RunningRemoteTools = runningTools,
                Services = services,
                Tasks = tasks,
                Autostarts = autostarts,
                DefenderExclusions = exclusions,
                FirewallProfiles = status.Firewall.Select(f => (f.Name, f.Enabled)).ToList(),
                WindowsDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            };
        }, ct);

        report.Indicators.AddRange(new SecurityAuditAnalyzer().Analyze(inputs));

        P("Memeriksa koneksi jaringan");
        try
        {
            var snap = await new NetworkCollector().CollectAsync(checkSignatures: true, ct);
            var assessed = NetworkAnalyzer.AssessConnections(snap.Connections, inputs.WindowsDirectory);
            report.Indicators.AddRange(NetworkAnalyzer.SummarizeConnections(assessed).Where(i => i.Risk >= Core.Models.RiskLevel.Medium));
            report.Indicators.AddRange(NetworkAnalyzer.AnalyzeConfiguration(snap));
            checkedSrc.Add("Koneksi jaringan, proxy, DNS, file hosts, tabel ARP");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            unreadable.Add("Koneksi jaringan: " + ex.Message);
        }

        report.Duration = sw.Elapsed;
        progress?.Report(new Progress("Selesai", total, total));
        _log.Info("Security audit finished", new { Indicators = report.Indicators.Count, report.Overall, Unreadable = unreadable.Count });
        return report;
    }

    // ------------------------------------------------------------------ event logs

    private static string TimeFilter(int days) => $"TimeCreated[timediff(@SystemTime) <= {(long)days * 86_400_000}]";

    /// <summary>Reads events as (record time, name→value data) by parsing each record's XML (robust across Windows versions).</summary>
    private static IEnumerable<(DateTimeOffset Time, int Id, Dictionary<string, string> Data, EventRecord Rec)> Query(
        string logName, string xpath, int max, CancellationToken ct)
    {
        var q = new EventLogQuery(logName, PathType.LogName, xpath) { ReverseDirection = true };
        using var reader = new EventLogReader(q);
        int n = 0;
        for (EventRecord? r = reader.ReadEvent(); r is not null && n < max; r = reader.ReadEvent(), n++)
        {
            ct.ThrowIfCancellationRequested();
            using (r)
            {
                var data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    var x = XElement.Parse(r.ToXml());
                    foreach (var d in x.Descendants().Where(e => e.Name.LocalName == "Data" && e.Attribute("Name") is not null))
                        data[d.Attribute("Name")!.Value] = d.Value;
                    var userData = x.Elements().FirstOrDefault(e => e.Name.LocalName == "UserData");
                    if (userData is not null)
                        foreach (var leaf in userData.Descendants().Where(e => !e.HasElements))
                            data[leaf.Name.LocalName] = leaf.Value;
                }
                catch (System.Xml.XmlException) { }
                var time = r.TimeCreated is { } tc ? new DateTimeOffset(tc) : DateTimeOffset.MinValue;
                yield return (time, r.Id, data, r);
            }
        }
    }

    private static string Get(Dictionary<string, string> d, string key) =>
        d.TryGetValue(key, out var v) && !string.IsNullOrWhiteSpace(v) && v != "-" ? v : "-";

    private List<LogonEvent> ReadLogons(int days, List<string> unreadable, List<string> checkedSrc, CancellationToken ct)
    {
        var list = new List<LogonEvent>();
        string tf = TimeFilter(days);
        var queries = new[]
        {
            ($"*[System[EventID=4625 and {tf}]]", 5000),
            ($"*[System[EventID=4624 and {tf}] and EventData[Data[@Name='LogonType']='10']]", 500),
            ($"*[System[EventID=4624 and {tf}] and EventData[Data[@Name='LogonType']='3']]", 3000),
        };
        try
        {
            foreach (var (xp, max) in queries)
            foreach (var (time, id, d, _) in Query("Security", xp, max, ct))
            {
                int.TryParse(Get(d, "LogonType"), out int lt);
                string ip = Get(d, "IpAddress");
                // Skip local/self network logons, which are very common and not interesting.
                if (id == 4624 && lt == 3 && (ip is "-" or "127.0.0.1" or "::1")) continue;
                list.Add(new LogonEvent(id, time, Get(d, "TargetUserName"), Get(d, "TargetDomainName"), lt,
                    ip == "-" ? null : ip, Get(d, "WorkstationName") is var w && w != "-" ? w : null));
            }
            checkedSrc.Add($"Event log Security: login ({days} hari)");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or EventLogException)
        {
            unreadable.Add("Event log Security (login) — perlu hak Administrator");
            _log.Warn("Security log unreadable", new { ex.Message });
        }
        return list;
    }

    private List<SecurityEvent> ReadSecurityEvents(int days, List<string> unreadable, List<string> checkedSrc, CancellationToken ct)
    {
        var list = new List<SecurityEvent>();
        string tf = TimeFilter(days);

        void Read(string log, string ids, int max, string label, Func<int, Dictionary<string, string>, EventRecord, SecurityEvent?> map)
        {
            try
            {
                string xp = $"*[System[({ids}) and {tf}]]";
                foreach (var (time, id, d, rec) in Query(log, xp, max, ct))
                {
                    var e = map(id, d, rec);
                    if (e is not null) list.Add(e with { Time = time });
                }
                checkedSrc.Add($"{label} ({days} hari)");
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or EventLogException)
            {
                unreadable.Add(label + (log == "Security" ? " — perlu hak Administrator" : $" — {ex.Message}"));
            }
        }

        Read("Security", "EventID=4720 or EventID=4726 or EventID=4728 or EventID=4732 or EventID=4756 or EventID=1102 or EventID=4697 or EventID=4698",
            1000, "Event log Security: akun, service, task", (id, d, rec) =>
            {
                var data = new Dictionary<string, string>();
                switch (id)
                {
                    case 4720 or 4726:
                        data["Target"] = Get(d, "TargetUserName");
                        data["Actor"] = Get(d, "SubjectUserName");
                        break;
                    case 4728 or 4732 or 4756:
                        string member = Get(d, "MemberName");
                        data["Member"] = member != "-" ? member : Get(d, "MemberSid");
                        data["Group"] = Get(d, "TargetUserName");
                        data["GroupSid"] = Get(d, "TargetSid");
                        data["Actor"] = Get(d, "SubjectUserName");
                        break;
                    case 1102:
                        data["Actor"] = Get(d, "SubjectUserName");
                        break;
                    case 4697:
                        data["Service"] = Get(d, "ServiceName");
                        data["ImagePath"] = Get(d, "ServiceFileName");
                        data["Account"] = Get(d, "ServiceAccount");
                        break;
                    case 4698:
                        data["Task"] = Get(d, "TaskName");
                        data["Actor"] = Get(d, "SubjectUserName");
                        data["Command"] = TaskCommandFromXml(Get(d, "TaskContent"));
                        break;
                }
                string summary = id == 1102 ? $"Log Security dihapus oleh {Get(d, "SubjectUserName")}" : "";
                return new SecurityEvent(id, "Security", default, summary, data);
            });

        Read("System", "EventID=7045 or EventID=104", 500, "Event log System: service & penghapusan log", (id, d, rec) =>
        {
            if (id == 7045)
            {
                // 7045 is logged by the Service Control Manager only.
                if (!string.Equals(rec.ProviderName, "Service Control Manager", StringComparison.OrdinalIgnoreCase)) return null;
                return new SecurityEvent(7045, "System", default, "", new Dictionary<string, string>
                {
                    ["Service"] = Get(d, "ServiceName"),
                    ["ImagePath"] = Get(d, "ImagePath"),
                    ["Account"] = Get(d, "AccountName"),
                });
            }
            if (!string.Equals(rec.ProviderName, "Microsoft-Windows-Eventlog", StringComparison.OrdinalIgnoreCase)) return null;
            return new SecurityEvent(104, "System", default,
                $"Log '{Get(d, "Channel")}' dihapus oleh {Get(d, "SubjectUserName")}", new Dictionary<string, string>());
        });

        Read("Microsoft-Windows-Windows Defender/Operational", "EventID=1116 or EventID=1117 or EventID=5001 or EventID=5010 or EventID=5012",
            300, "Event log Microsoft Defender", (id, d, rec) =>
            {
                string summary = id is 1116 or 1117
                    ? $"{Get(d, "Threat Name")} • {Get(d, "Path")} • {Get(d, "Action Name")}"
                    : FirstLine(SafeDescription(rec));
                return new SecurityEvent(id, "Microsoft Defender", default, summary, new Dictionary<string, string>());
            });

        return list;
    }

    private static string SafeDescription(EventRecord r)
    {
        try { return r.FormatDescription() ?? ""; } catch (EventLogException) { return ""; }
    }

    private static string FirstLine(string s)
    {
        var l = s.Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim() ?? "";
        return l.Length > 200 ? l[..200] + "…" : l;
    }

    private static string TaskCommandFromXml(string xml)
    {
        if (xml == "-") return "-";
        try
        {
            var x = XElement.Parse(xml);
            var exec = x.Descendants().FirstOrDefault(e => e.Name.LocalName == "Exec");
            if (exec is null) return "-";
            string cmd = exec.Elements().FirstOrDefault(e => e.Name.LocalName == "Command")?.Value ?? "";
            string args = exec.Elements().FirstOrDefault(e => e.Name.LocalName == "Arguments")?.Value ?? "";
            return (cmd + " " + args).Trim();
        }
        catch (System.Xml.XmlException) { return "-"; }
    }

    // ------------------------------------------------------------------ accounts

    public static List<LocalAccount> ReadLocalAccounts() => ReadAccounts([], []);

    private static List<LocalAccount> ReadAccounts(List<string> unreadable, List<string> checkedSrc)
    {
        var list = new List<LocalAccount>();
        var adminSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var group = Wmi.Cimv2($"SELECT Name, Domain FROM Win32_Group WHERE LocalAccount = TRUE AND SID = '{SecurityAuditAnalyzer.AdministratorsSid}'").FirstOrDefault();
        if (group is not null)
        {
            string gName = Wmi.Str(group, "Name") ?? "Administrators", gDomain = Wmi.Str(group, "Domain") ?? Environment.MachineName;
            foreach (var m in Wmi.Cimv2($"ASSOCIATORS OF {{Win32_Group.Domain='{gDomain}',Name='{gName}'}} WHERE AssocClass = Win32_GroupUser Role = GroupComponent"))
                if (Wmi.Str(m, "SID") is { } sid) adminSids.Add(sid);
        }

        foreach (var u in Wmi.Cimv2("SELECT Name, SID, Disabled, PasswordRequired FROM Win32_UserAccount WHERE LocalAccount = TRUE"))
        {
            string sid = Wmi.Str(u, "SID") ?? "";
            list.Add(new LocalAccount(Wmi.Str(u, "Name") ?? "?", sid, Wmi.Val<bool>(u, "Disabled") != true,
                Wmi.Val<bool>(u, "PasswordRequired") != false, adminSids.Contains(sid)));
        }
        if (list.Count == 0) unreadable.Add("Daftar akun lokal (WMI)");
        else checkedSrc.Add("Akun lokal & grup Administrators");
        return list;
    }

    // ------------------------------------------------------------------ remote access

    private static RemoteAccessConfig ReadRemoteAccess()
    {
        object? V(string key, string name) => Registry.GetValue(@"HKEY_LOCAL_MACHINE\" + key, name, null);
        int? I(object? o) => o is int i ? i : null;
        var deny = I(V(@"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections"));
        var nla = I(V(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication"));
        var port = I(V(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "PortNumber"));
        var ra = I(V(@"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp"));
        return new RemoteAccessConfig(deny is null ? null : deny == 0, nla is null ? null : nla == 1, port, ra is null ? null : ra == 1);
    }

    private static (List<string> Installed, List<string> Running) ReadRemoteTools()
    {
        var names = NetworkAnalyzer.RemoteTools.Values.Distinct().ToList();
        var installed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (hive, view) in new[] { (RegistryHive.LocalMachine, RegistryView.Registry64), (RegistryHive.LocalMachine, RegistryView.Registry32), (RegistryHive.CurrentUser, RegistryView.Default) })
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var un = root.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall");
                if (un is null) continue;
                foreach (var sub in un.GetSubKeyNames())
                {
                    using var k = un.OpenSubKey(sub);
                    if (k?.GetValue("DisplayName") is not string dn) continue;
                    var hit = names.FirstOrDefault(n => dn.Contains(n.Split(' ')[0], StringComparison.OrdinalIgnoreCase));
                    if (hit is not null) installed.Add(dn);
                }
            }
            catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException) { }
        }

        var running = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Process.GetProcesses())
        {
            using (p)
                if (NetworkAnalyzer.RemoteToolName(p.ProcessName) is { } tool) running.Add(tool);
        }
        return (installed.ToList(), running.ToList());
    }

    // ------------------------------------------------------------------ services

    private static List<ServiceEntry> ReadServices()
    {
        var list = new List<ServiceEntry>();
        using var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        if (root is null) return list;
        foreach (var name in root.GetSubKeyNames())
        {
            try
            {
                using var k = root.OpenSubKey(name);
                if (k is null) continue;
                int type = k.GetValue("Type") is int t ? t : 0;
                int start = k.GetValue("Start") is int s ? s : 3;
                string? image = k.GetValue("ImagePath") as string;
                if (type == 0 || image is null) continue;
                bool driver = (type & 0x3) != 0; // 1 = kernel driver, 2 = file-system driver
                list.Add(new ServiceEntry(name, k.GetValue("DisplayName") as string is { } dn && !dn.StartsWith('@') ? dn : name,
                    Environment.ExpandEnvironmentVariables(image), start, driver));
            }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException) { }
        }
        return list;
    }

    // ------------------------------------------------------------------ scheduled tasks

    private List<ScheduledTaskEntry> ReadTasks(List<string> unreadable, List<string> checkedSrc)
    {
        try
        {
            var list = ReadTasksCom();
            checkedSrc.Add($"Scheduled task ({list.Count} aksi)");
            return list;
        }
        catch (Exception ex)
        {
            _log.Warn("Task Scheduler COM failed, falling back to task files", new { ex.Message });
        }
        var files = ReadTaskFiles(out bool denied);
        if (denied) unreadable.Add("Sebagian scheduled task — perlu hak Administrator");
        checkedSrc.Add($"Scheduled task dari file ({files.Count} aksi)");
        return files;
    }

    /// <summary>All exec actions of all scheduled tasks (COM). Throws when Task Scheduler cannot be read.</summary>
    public static List<ScheduledTaskEntry> ReadScheduledTasks() => ReadTasksCom();

    private static List<ScheduledTaskEntry> ReadTasksCom()
    {
        var list = new List<ScheduledTaskEntry>();
        var type = Type.GetTypeFromProgID("Schedule.Service") ?? throw new InvalidOperationException("Task Scheduler tidak tersedia");
        dynamic svc = Activator.CreateInstance(type)!;
        svc.Connect();
        int seen = 0, failed = 0;
        Walk(svc.GetFolder("\\"), list, 0, ref seen, ref failed);
        // If the COM binder could read the counts but not a single task, fall back to the task files.
        if (seen > 0 && failed == seen) throw new InvalidOperationException("Task Scheduler COM: tidak ada task yang terbaca");
        return list;

        static void Walk(dynamic folder, List<ScheduledTaskEntry> acc, int depth, ref int seen, ref int failed)
        {
            if (depth > 12) return;
            dynamic tasks = folder.GetTasks(1); // TASK_ENUM_HIDDEN
            int count = tasks.Count;
            for (int i = 1; i <= count; i++)
            {
                seen++;
                try
                {
                    dynamic task = tasks[i];
                    string path = task.Path;
                    bool enabled = task.Enabled;
                    dynamic def = task.Definition;
                    string? author = null;
                    try { author = def.RegistrationInfo.Author; } catch { }
                    dynamic actions = def.Actions;
                    int ac = actions.Count;
                    for (int a = 1; a <= ac; a++)
                    {
                        dynamic action = actions[a];
                        if ((int)action.Type != 0) continue; // TASK_ACTION_EXEC
                        string cmd = Environment.ExpandEnvironmentVariables((string)action.Path ?? "");
                        string? args = action.Arguments;
                        acc.Add(new ScheduledTaskEntry(path, cmd, args, enabled, author));
                    }
                }
                catch (Exception) { failed++; /* a single unreadable task must not stop the walk */ }
            }
            dynamic folders = folder.GetFolders(0);
            int fc = folders.Count;
            for (int f = 1; f <= fc; f++)
            {
                try { Walk(folders[f], acc, depth + 1, ref seen, ref failed); } catch (Exception) { }
            }
        }
    }

    private static List<ScheduledTaskEntry> ReadTaskFiles(out bool denied)
    {
        denied = false;
        var list = new List<ScheduledTaskEntry>();
        string root = Path.Combine(Environment.SystemDirectory, "Tasks");
        var stack = new Stack<string>([root]);
        while (stack.Count > 0)
        {
            string dir = stack.Pop();
            string[] files, dirs;
            try { files = Directory.GetFiles(dir); dirs = Directory.GetDirectories(dir); }
            catch (UnauthorizedAccessException) { denied = true; continue; }
            foreach (var d in dirs) stack.Push(d);
            foreach (var f in files)
            {
                try
                {
                    var x = XElement.Load(f);
                    bool enabled = x.Descendants().FirstOrDefault(e => e.Name.LocalName == "Enabled")?.Value != "false";
                    string? author = x.Descendants().FirstOrDefault(e => e.Name.LocalName == "Author")?.Value;
                    foreach (var exec in x.Descendants().Where(e => e.Name.LocalName == "Exec"))
                    {
                        string cmd = exec.Elements().FirstOrDefault(e => e.Name.LocalName == "Command")?.Value ?? "";
                        string? args = exec.Elements().FirstOrDefault(e => e.Name.LocalName == "Arguments")?.Value;
                        list.Add(new ScheduledTaskEntry(f[root.Length..], Environment.ExpandEnvironmentVariables(cmd), args, enabled, author));
                    }
                }
                catch (UnauthorizedAccessException) { denied = true; }
                catch (Exception) { }
            }
        }
        return list;
    }

    // ------------------------------------------------------------------ autostarts

    private static List<AutostartEntry> ReadAutostarts()
    {
        var list = WindowsPlatform.ReadRunKeys().Select(r => new AutostartEntry(r.Location, r.Name, r.Command)).ToList();

        const string winlogon = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
        foreach (var (hive, label) in new[] { (Registry.LocalMachine, "HKLM"), (Registry.CurrentUser, "HKCU") })
        {
            try
            {
                using var k = hive.OpenSubKey(winlogon);
                foreach (var name in new[] { "Shell", "Userinit" })
                    if (k?.GetValue(name) is string v && (label == "HKLM" || name == "Shell"))
                        list.Add(new AutostartEntry($@"{label}\{winlogon}", name, v));
            }
            catch (System.Security.SecurityException) { }
        }

        foreach (var ifeoPath in new[] { @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
                                         @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" })
        {
            try
            {
                using var ifeo = Registry.LocalMachine.OpenSubKey(ifeoPath);
                if (ifeo is null) continue;
                foreach (var img in ifeo.GetSubKeyNames())
                {
                    using var k = ifeo.OpenSubKey(img);
                    if (k?.GetValue("Debugger") is string dbg && !string.IsNullOrWhiteSpace(dbg))
                        list.Add(new AutostartEntry($@"HKLM\{ifeoPath}\{img}", img, dbg));
                }
            }
            catch (System.Security.SecurityException) { }
        }

        foreach (var winPath in new[] { @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows" })
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(winPath);
                if (k?.GetValue("LoadAppInit_DLLs") is int load && load == 1 && k.GetValue("AppInit_DLLs") is string dlls)
                    list.Add(new AutostartEntry($@"HKLM\{winPath}", "AppInit_DLLs", dlls));
            }
            catch (System.Security.SecurityException) { }
        }
        return list;
    }

    // ------------------------------------------------------------------ Defender

    private static List<string> ReadDefenderExclusions(List<string> unreadable, List<string> checkedSrc)
    {
        var pref = Wmi.Query(@"\\.\root\Microsoft\Windows\Defender", "SELECT ExclusionPath, ExclusionProcess, ExclusionExtension FROM MSFT_MpPreference").FirstOrDefault();
        if (pref is null)
        {
            unreadable.Add("Pengecualian Microsoft Defender (Defender tidak aktif atau tidak dapat dibaca)");
            return [];
        }
        var all = new List<string>();
        foreach (var prop in new[] { "ExclusionPath", "ExclusionProcess", "ExclusionExtension" })
            all.AddRange(Wmi.StrArray(pref, prop));
        if (all.Any(a => a.StartsWith("N/A", StringComparison.OrdinalIgnoreCase)))
        {
            unreadable.Add("Pengecualian Microsoft Defender — perlu hak Administrator");
            return [];
        }
        checkedSrc.Add("Pengecualian Microsoft Defender");
        return all;
    }
}
