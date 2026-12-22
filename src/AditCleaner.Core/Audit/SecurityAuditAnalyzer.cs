using System.Net;
using AditCleaner.Core.Models;
using AditCleaner.Core.Scripts;

namespace AditCleaner.Core.Audit;

/// <summary>
/// Looks for signs that a computer may have been compromised: logon patterns, account changes, remote access,
/// persistence and weakened protection. Pure logic over collected inputs, so every rule is unit-tested.
/// Every indicator carries the evidence it was based on.
/// </summary>
public sealed class SecurityAuditAnalyzer
{
    private readonly ScriptAnalyzer _scripts = new();

    /// <summary>Failed logons within this window that count as a burst.</summary>
    public static readonly TimeSpan BurstWindow = TimeSpan.FromMinutes(60);
    public const int BurstThreshold = 10;

    public const string AdministratorsSid = "S-1-5-32-544";

    public List<SecurityIndicator> Analyze(AuditInputs i)
    {
        var list = new List<SecurityIndicator>();
        AnalyzeLogons(i, list);
        AnalyzeEvents(i, list);
        AnalyzeAccounts(i, list);
        AnalyzeRemoteAccess(i, list);
        AnalyzeServices(i, list);
        AnalyzeTasks(i, list);
        AnalyzeAutostarts(i, list);
        AnalyzeDefender(i, list);
        AnalyzeFirewall(i, list);
        return list.OrderByDescending(x => x.Risk).ThenBy(x => x.Module).ToList();
    }

    // ----------------------------------------------------------------------------- logons

    private static string LogonTypeName(int t) => t switch
    {
        2 => "interaktif (keyboard)",
        3 => "jaringan (SMB/berbagi file)",
        4 => "batch",
        5 => "service",
        7 => "membuka kunci layar",
        8 => "jaringan (teks biasa)",
        9 => "kredensial baru (RunAs)",
        10 => "Remote Desktop",
        11 => "kredensial tersimpan (offline)",
        _ => $"tipe {t}",
    };

    private static bool IsExternalIp(string? ip) =>
        ip is not null && IPAddress.TryParse(ip, out var a) && IpClassifier.IsExternal(a);

    private static void AnalyzeLogons(AuditInputs i, List<SecurityIndicator> list)
    {
        var failed = i.Logons.Where(l => l.EventId == 4625).OrderBy(l => l.Time).ToList();
        if (failed.Count > 0)
        {
            // Largest number of failures inside any sliding window.
            int maxBurst = 0;
            DateTimeOffset burstStart = default;
            for (int a = 0, b = 0; b < failed.Count; b++)
            {
                while (failed[b].Time - failed[a].Time > BurstWindow) a++;
                if (b - a + 1 > maxBurst) { maxBurst = b - a + 1; burstStart = failed[a].Time; }
            }

            var remote = failed.Where(f => f.LogonType is 3 or 10 && IsExternalIp(f.SourceIp)).ToList();
            var evidence = failed.GroupBy(f => (f.Account, f.SourceIp, f.LogonType))
                .OrderByDescending(g => g.Count()).Take(10)
                .Select(g => $"{g.Count()}× akun '{g.Key.Account}' • {LogonTypeName(g.Key.LogonType)} • dari {g.Key.SourceIp ?? "-"} • terakhir {g.Max(x => x.Time):dd MMM HH:mm}")
                .ToList();

            if (remote.Count > 0)
                list.Add(new SecurityIndicator
                {
                    Id = "LOGON-FAIL-EXTERNAL",
                    Module = "Login",
                    Title = $"{remote.Count} percobaan login gagal dari alamat internet",
                    Explanation = "Ada percobaan login lewat jaringan/Remote Desktop dari IP publik. Artinya komputer ini dapat dijangkau dari internet dan sedang dicoba dibobol.",
                    Risk = RiskLevel.High,
                    Kind = IndicatorKind.Observation,
                    Evidence = remote.Select(r => r.SourceIp!).Distinct().Take(10).Select(ip => $"Sumber: {ip}").Concat(evidence).ToList(),
                    Recommendation = "Matikan Remote Desktop jika tidak dipakai, pastikan Windows Firewall aktif, dan gunakan password yang kuat.",
                });

            if (maxBurst >= BurstThreshold)
                list.Add(new SecurityIndicator
                {
                    Id = "LOGON-BRUTEFORCE",
                    Module = "Login",
                    Title = $"Kemungkinan serangan brute-force: {maxBurst} login gagal dalam 1 jam",
                    Explanation = "Banyak percobaan password salah dalam waktu singkat, dimulai " + burstStart.ToString("dd MMM yyyy HH:mm") + ".",
                    Risk = RiskLevel.High,
                    Kind = IndicatorKind.PossibleIndicator,
                    Evidence = evidence,
                    Recommendation = "Jika bukan Anda yang salah memasukkan password, ganti password akun dan periksa siapa yang punya akses fisik/jaringan.",
                });
            else if (remote.Count == 0)
                list.Add(new SecurityIndicator
                {
                    Id = "LOGON-FAIL",
                    Module = "Login",
                    Title = $"{failed.Count} login gagal dalam periode yang diperiksa",
                    Explanation = "Jumlahnya tidak menunjukkan serangan; biasanya karena salah ketik password.",
                    Risk = failed.Count >= 5 ? RiskLevel.Low : RiskLevel.None,
                    Kind = IndicatorKind.Observation,
                    Evidence = evidence,
                });
        }

        var success = i.Logons.Where(l => l.EventId == 4624).ToList();
        var rdp = success.Where(s => s.LogonType == 10).ToList();
        var externalNet = success.Where(s => s.LogonType is 3 or 10 && IsExternalIp(s.SourceIp)).ToList();
        if (externalNet.Count > 0)
            list.Add(new SecurityIndicator
            {
                Id = "LOGON-OK-EXTERNAL",
                Module = "Login",
                Title = $"Login BERHASIL dari alamat internet ({externalNet.Count}×)",
                Explanation = "Seseorang berhasil login ke komputer ini melalui jaringan dari IP publik.",
                Risk = RiskLevel.High,
                Kind = IndicatorKind.Observation,
                Evidence = externalNet.OrderByDescending(e => e.Time).Take(10)
                    .Select(e => $"{e.Time:dd MMM yyyy HH:mm} • {e.Account} • {LogonTypeName(e.LogonType)} • dari {e.SourceIp}").ToList(),
                Recommendation = "Jika ini bukan Anda, segera ganti password semua akun, matikan Remote Desktop dan putuskan komputer dari internet sampai diperiksa.",
            });
        else if (rdp.Count > 0)
            list.Add(new SecurityIndicator
            {
                Id = "LOGON-RDP",
                Module = "Login",
                Title = $"{rdp.Count} login Remote Desktop berhasil",
                Explanation = "Ada sesi Remote Desktop dari jaringan lokal. Pastikan Anda mengenalinya.",
                Risk = RiskLevel.Medium,
                Kind = IndicatorKind.Observation,
                Evidence = rdp.OrderByDescending(e => e.Time).Take(10)
                    .Select(e => $"{e.Time:dd MMM yyyy HH:mm} • {e.Account} • dari {e.SourceIp ?? e.Workstation ?? "-"}").ToList(),
            });
    }

    // ----------------------------------------------------------------------------- events

    private void AnalyzeEvents(AuditInputs i, List<SecurityIndicator> list)
    {
        string D(SecurityEvent e, string key) => e.Data.TryGetValue(key, out var v) ? v : "-";

        var created = i.Events.Where(e => e.EventId == 4720).ToList();
        if (created.Count > 0)
            list.Add(new SecurityIndicator
            {
                Id = "ACCT-CREATED",
                Module = "Akun",
                Title = $"{created.Count} akun pengguna baru dibuat",
                Explanation = "Penyerang sering membuat akun tersembunyi untuk kembali masuk. Wajar jika Anda sendiri yang membuatnya.",
                Risk = RiskLevel.Medium,
                Kind = IndicatorKind.Observation,
                Evidence = created.Select(e => $"{e.Time:dd MMM yyyy HH:mm} • akun '{D(e, "Target")}' dibuat oleh '{D(e, "Actor")}'").ToList(),
                Recommendation = "Periksa Settings → Accounts → Other users. Hapus akun yang tidak Anda kenal.",
            });

        var adminAdds = i.Events.Where(e => e.EventId is 4732 or 4728 or 4756 &&
                                            (D(e, "GroupSid") == AdministratorsSid || D(e, "Group").Contains("Admin", StringComparison.OrdinalIgnoreCase))).ToList();
        if (adminAdds.Count > 0)
            list.Add(new SecurityIndicator
            {
                Id = "ACCT-ADMIN-ADDED",
                Module = "Akun",
                Title = $"Akun ditambahkan ke grup Administrators ({adminAdds.Count}×)",
                Explanation = "Memberi hak administrator penuh. Penyerang melakukannya untuk mengendalikan komputer sepenuhnya.",
                Risk = RiskLevel.High,
                Kind = IndicatorKind.Observation,
                Evidence = adminAdds.Select(e => $"{e.Time:dd MMM yyyy HH:mm} • '{D(e, "Member")}' → {D(e, "Group")} oleh '{D(e, "Actor")}'").ToList(),
                Recommendation = "Jika bukan Anda, cabut hak admin akun tersebut dan ganti password akun administrator.",
            });

        var deleted = i.Events.Where(e => e.EventId == 4726).ToList();
        if (deleted.Count > 0)
            list.Add(new SecurityIndicator
            {
                Id = "ACCT-DELETED",
                Module = "Akun",
                Title = $"{deleted.Count} akun pengguna dihapus",
                Explanation = "Informasi perubahan akun.",
                Risk = RiskLevel.Low,
                Kind = IndicatorKind.Observation,
                Evidence = deleted.Select(e => $"{e.Time:dd MMM yyyy HH:mm} • '{D(e, "Target")}' oleh '{D(e, "Actor")}'").ToList(),
            });

        var cleared = i.Events.Where(e => e.EventId is 1102 or 104).ToList();
        if (cleared.Count > 0)
            list.Add(new SecurityIndicator
            {
                Id = "LOG-CLEARED",
                Module = "Anti-forensik",
                Title = "Log peristiwa Windows dihapus",
                Explanation = "Menghapus log adalah cara umum penyerang menghilangkan jejak. Kadang juga dilakukan oleh tools pembersih.",
                Risk = RiskLevel.High,
                Kind = IndicatorKind.Observation,
                Evidence = cleared.Select(e => $"{e.Time:dd MMM yyyy HH:mm} • {e.Log} • {e.Summary}").ToList(),
                Recommendation = "Jika Anda tidak membersihkan log, anggap ini tanda serius dan pertimbangkan pemeriksaan menyeluruh.",
            });

        // Newly installed services (System 7045 / Security 4697).
        foreach (var e in i.Events.Where(e => e.EventId is 7045 or 4697))
        {
            string path = D(e, "ImagePath");
            var (risk, why) = JudgeCommand(path, i.WindowsDirectory, strict: true);
            list.Add(new SecurityIndicator
            {
                Id = "SVC-INSTALLED",
                Module = "Persistensi",
                Title = $"Service baru dipasang: {D(e, "Service")}",
                Explanation = "Service berjalan otomatis dengan hak tinggi. " + (why ?? "Installer software sah juga memasang service."),
                Risk = risk == RiskLevel.None ? RiskLevel.Low : risk,
                Kind = IndicatorKind.Observation,
                Evidence = [$"{e.Time:dd MMM yyyy HH:mm}", $"Program: {path}", $"Akun: {D(e, "Account")}"],
            });
        }

        // Scheduled tasks created (4698) — only reported when the command is questionable.
        foreach (var e in i.Events.Where(e => e.EventId == 4698))
        {
            var (risk, why) = JudgeCommand(D(e, "Command"), i.WindowsDirectory, strict: false);
            if (risk < RiskLevel.Medium) continue;
            list.Add(new SecurityIndicator
            {
                Id = "TASK-CREATED",
                Module = "Persistensi",
                Title = $"Scheduled task mencurigakan dibuat: {D(e, "Task")}",
                Explanation = why ?? "",
                Risk = risk,
                Kind = IndicatorKind.Observation,
                Evidence = [$"{e.Time:dd MMM yyyy HH:mm} oleh '{D(e, "Actor")}'", $"Perintah: {D(e, "Command")}"],
            });
        }

        // Microsoft Defender operational events.
        var detections = i.Events.Where(e => e.EventId is 1116 or 1117 && e.Log.Contains("Defender")).ToList();
        if (detections.Count > 0)
            list.Add(new SecurityIndicator
            {
                Id = "DEF-DETECTIONS",
                Module = "Defender",
                Title = $"Microsoft Defender mendeteksi ancaman ({detections.Count} peristiwa)",
                Explanation = "Defender menemukan dan (biasanya) menangani malware dalam periode ini. Ini bukti nyata ada file berbahaya yang pernah masuk.",
                Risk = RiskLevel.Medium,
                Kind = IndicatorKind.Observation,
                Evidence = detections.OrderByDescending(e => e.Time).Take(10).Select(e => $"{e.Time:dd MMM HH:mm} • {e.Summary}").ToList(),
                Recommendation = "Lihat Windows Security → Protection history. Jalankan Full Scan.",
            });

        var rtpOff = i.Events.Where(e => e.EventId is 5001 or 5010 or 5012 && e.Log.Contains("Defender")).ToList();
        if (rtpOff.Count > 0)
            list.Add(new SecurityIndicator
            {
                Id = "DEF-DISABLED",
                Module = "Defender",
                Title = "Perlindungan Microsoft Defender pernah dimatikan",
                Explanation = "Malware sering mematikan perlindungan real-time sebelum beraksi. Wajar jika Anda sendiri mematikannya sementara, atau jika ada antivirus lain.",
                Risk = RiskLevel.High,
                Kind = IndicatorKind.Observation,
                Evidence = rtpOff.OrderByDescending(e => e.Time).Take(10).Select(e => $"{e.Time:dd MMM HH:mm} • event {e.EventId} • {e.Summary}").ToList(),
            });
    }

    // ----------------------------------------------------------------------------- accounts

    private static void AnalyzeAccounts(AuditInputs i, List<SecurityIndicator> list)
    {
        foreach (var a in i.Accounts.Where(a => a.Enabled))
        {
            if (a.Sid.EndsWith("-500"))
                list.Add(Acct("ACCT-BUILTIN-ADMIN", $"Akun Administrator bawaan aktif ('{a.Name}')",
                    "Akun bawaan ini sering menjadi sasaran tebak-password karena namanya mudah ditebak. Windows menonaktifkannya secara default.",
                    RiskLevel.Medium, a));
            else if (a.Sid.EndsWith("-501"))
                list.Add(Acct("ACCT-GUEST", "Akun Guest aktif",
                    "Akun tamu memungkinkan siapa pun masuk tanpa akun sendiri.", RiskLevel.Medium, a));

            if (!a.PasswordRequired)
                list.Add(Acct("ACCT-NOPASS", $"Akun '{a.Name}' boleh tanpa password",
                    "Akun yang tidak diwajibkan memakai password mudah disalahgunakan, terutama jika berbagi file atau RDP aktif.",
                    a.IsAdmin ? RiskLevel.High : RiskLevel.Medium, a));
        }

        var admins = i.Accounts.Where(a => a.Enabled && a.IsAdmin).ToList();
        if (admins.Count > 2)
            list.Add(new SecurityIndicator
            {
                Id = "ACCT-MANY-ADMINS",
                Module = "Akun",
                Title = $"{admins.Count} akun aktif memiliki hak administrator",
                Explanation = "Semakin banyak akun admin, semakin besar peluang salah satunya disalahgunakan.",
                Risk = RiskLevel.Low,
                Kind = IndicatorKind.Observation,
                Evidence = admins.Select(a => a.Name).ToList(),
            });

        static SecurityIndicator Acct(string id, string title, string expl, RiskLevel r, LocalAccount a) => new()
        {
            Id = id, Module = "Akun", Title = title, Explanation = expl, Risk = r, Kind = IndicatorKind.Observation,
            Evidence = [$"Akun: {a.Name}", $"SID: {a.Sid}", $"Admin: {(a.IsAdmin ? "ya" : "tidak")}"],
            Recommendation = "Nonaktifkan akun ini jika tidak dipakai (Computer Management → Local Users and Groups).",
        };
    }

    // ----------------------------------------------------------------------------- remote access

    private static void AnalyzeRemoteAccess(AuditInputs i, List<SecurityIndicator> list)
    {
        if (i.RemoteAccess is { } r)
        {
            if (r.RdpEnabled == true)
                list.Add(new SecurityIndicator
                {
                    Id = r.NetworkLevelAuth == false ? "RDP-NO-NLA" : "RDP-ON",
                    Module = "Akses jarak jauh",
                    Title = r.NetworkLevelAuth == false ? "Remote Desktop aktif TANPA Network Level Authentication" : "Remote Desktop aktif",
                    Explanation = r.NetworkLevelAuth == false
                        ? "Tanpa NLA, layar login dapat diakses sebelum autentikasi — lebih rentan terhadap serangan dan exploit."
                        : "Komputer menerima koneksi Remote Desktop. Aman jika memang Anda pakai dan terlindungi firewall.",
                    Risk = r.NetworkLevelAuth == false ? RiskLevel.High : RiskLevel.Medium,
                    Kind = IndicatorKind.Observation,
                    Evidence = [$"fDenyTSConnections = 0", $"NLA = {(r.NetworkLevelAuth?.ToString() ?? "?")}", $"Port = {r.RdpPort?.ToString() ?? "?"}"],
                    Recommendation = "Matikan di Settings → System → Remote Desktop jika tidak dipakai.",
                });
            if (r.RemoteAssistance == true)
                list.Add(new SecurityIndicator
                {
                    Id = "RA-ON",
                    Module = "Akses jarak jauh",
                    Title = "Remote Assistance diizinkan",
                    Explanation = "Memungkinkan orang lain mengendalikan layar setelah undangan. Penipu \"tech support\" sering memanfaatkannya.",
                    Risk = RiskLevel.Low,
                    Kind = IndicatorKind.Observation,
                    Recommendation = "Matikan di System Properties → Remote jika tidak dipakai.",
                });
        }

        var tools = i.InstalledRemoteTools.Concat(i.RunningRemoteTools).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (tools.Count > 0)
            list.Add(new SecurityIndicator
            {
                Id = "REMOTE-TOOLS",
                Module = "Akses jarak jauh",
                Title = "Software remote access terpasang: " + string.Join(", ", tools),
                Explanation = "Software ini memungkinkan orang lain mengendalikan komputer dari jarak jauh. Sah bila Anda memasangnya sendiri; "
                              + "sering dipasang penipu atau penyerang.",
                Risk = i.RunningRemoteTools.Count > 0 ? RiskLevel.Medium : RiskLevel.Low,
                Kind = IndicatorKind.Observation,
                Evidence = i.InstalledRemoteTools.Select(t => $"Terpasang: {t}")
                    .Concat(i.RunningRemoteTools.Select(t => $"Sedang berjalan: {t}")).ToList(),
                Recommendation = "Uninstall jika Anda tidak menggunakannya atau tidak ingat memasangnya.",
            });
    }

    // ----------------------------------------------------------------------------- persistence

    /// <summary>Judges a command line used by a service, task or autostart.</summary>
    public (RiskLevel Risk, string? Why) JudgeCommand(string? command, string windowsDir, bool strict)
    {
        if (string.IsNullOrWhiteSpace(command)) return (RiskLevel.None, null);
        var analysis = _scripts.AnalyzeText(command, ScriptLanguage.ShortcutCommand);
        if (analysis.Verdict >= Verdict.Suspicious)
            return (analysis.Risk >= RiskLevel.High ? analysis.Risk : RiskLevel.High,
                "Perintah memicu aturan analisis script: " + string.Join(", ", analysis.Findings.Select(f => f.Title).Distinct().Take(4)) + ".");

        string? exe = Platform.WindowsPlatform.ExtractExecutable(command);
        if (exe is not null && NetworkAnalyzer.UserWritableLocation(exe) is { } loc)
        {
            bool bad = loc is "Temp" or "Downloads" or "Public";
            return (bad ? RiskLevel.High : strict ? RiskLevel.Medium : RiskLevel.Low,
                $"Program dijalankan dari folder {loc} (folder yang bisa ditulisi pengguna biasa).");
        }
        if (analysis.Verdict == Verdict.Informational)
            return (RiskLevel.Low, "Perintah memuat pola yang perlu diketahui: " + string.Join(", ", analysis.Findings.Select(f => f.Title).Distinct().Take(3)) + ".");
        return (RiskLevel.None, null);
    }

    private void AnalyzeServices(AuditInputs i, List<SecurityIndicator> list)
    {
        foreach (var s in i.Services.Where(s => !s.IsDriver && s.StartType <= 2 && !string.IsNullOrWhiteSpace(s.ImagePath)))
        {
            var (risk, why) = JudgeCommand(s.ImagePath, i.WindowsDirectory, strict: true);
            if (risk >= RiskLevel.Medium)
                list.Add(new SecurityIndicator
                {
                    Id = "SVC-SUSPICIOUS",
                    Module = "Persistensi",
                    Title = $"Service mencurigakan: {s.DisplayName ?? s.Name}",
                    Explanation = "Service berjalan otomatis dengan hak SYSTEM. " + why,
                    Risk = risk,
                    Kind = IndicatorKind.Observation,
                    Evidence = [$"Nama: {s.Name}", $"Program: {s.ImagePath}", $"Start: {StartName(s.StartType)}"],
                    Recommendation = "Pindai file programnya. Jika tidak dikenal, nonaktifkan service melalui services.msc.",
                });
            else if (IsUnquotedWithSpaces(s.ImagePath!) && !NetworkAnalyzer.IsUnder(s.ImagePath!.Trim('"'), i.WindowsDirectory))
                list.Add(new SecurityIndicator
                {
                    Id = "SVC-UNQUOTED",
                    Module = "Persistensi",
                    Title = $"Path service tanpa tanda kutip: {s.DisplayName ?? s.Name}",
                    Explanation = "Path berisi spasi tanpa tanda kutip bisa disalahgunakan untuk menjalankan program lain dengan hak SYSTEM (celah konfigurasi, bukan tanda infeksi).",
                    Risk = RiskLevel.Low,
                    Kind = IndicatorKind.Observation,
                    Evidence = [$"Program: {s.ImagePath}"],
                    Recommendation = "Perbarui software terkait; vendor biasanya sudah memperbaikinya.",
                });
        }
    }

    private void AnalyzeTasks(AuditInputs i, List<SecurityIndicator> list)
    {
        foreach (var t in i.Tasks.Where(t => t.Enabled))
        {
            string cmd = string.IsNullOrWhiteSpace(t.Arguments) ? t.Command : $"{t.Command} {t.Arguments}";
            var (risk, why) = JudgeCommand(cmd, i.WindowsDirectory, strict: false);
            // Built-in Windows tasks under \Microsoft\ only reported for strong evidence.
            bool builtIn = t.Path.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase);
            if (risk >= RiskLevel.High || (!builtIn && risk >= RiskLevel.Medium))
                list.Add(new SecurityIndicator
                {
                    Id = "TASK-SUSPICIOUS",
                    Module = "Persistensi",
                    Title = $"Scheduled task mencurigakan: {t.Path}",
                    Explanation = why ?? "",
                    Risk = risk,
                    Kind = IndicatorKind.Observation,
                    Evidence = [$"Perintah: {Trunc(cmd, 400)}", $"Pembuat: {t.Author ?? "-"}"],
                    Recommendation = "Periksa di Task Scheduler. Nonaktifkan task jika Anda tidak mengenalinya.",
                });
        }
    }

    private void AnalyzeAutostarts(AuditInputs i, List<SecurityIndicator> list)
    {
        foreach (var a in i.Autostarts)
        {
            if (a.Location.Contains("Winlogon", StringComparison.OrdinalIgnoreCase))
            {
                string v = a.Value.Trim().TrimEnd(',').Trim();
                bool ok = a.Name.Equals("Shell", StringComparison.OrdinalIgnoreCase)
                    ? v.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase)
                    : a.Name.Equals("Userinit", StringComparison.OrdinalIgnoreCase)
                        && (v.Equals(i.WindowsDirectory.TrimEnd('\\') + @"\system32\userinit.exe", StringComparison.OrdinalIgnoreCase)
                            || v.Equals("userinit.exe", StringComparison.OrdinalIgnoreCase));
                if (!ok)
                    list.Add(new SecurityIndicator
                    {
                        Id = "AUTO-WINLOGON",
                        Module = "Persistensi",
                        Title = $"Winlogon {a.Name} dimodifikasi",
                        Explanation = "Nilai ini menentukan program yang dijalankan saat login. Mengubahnya adalah teknik persistensi malware yang dikenal.",
                        Risk = RiskLevel.High,
                        Kind = IndicatorKind.Observation,
                        Evidence = [$"{a.Location}\\{a.Name} = {a.Value}"],
                    });
                continue;
            }

            if (a.Location.Contains("Image File Execution Options", StringComparison.OrdinalIgnoreCase))
            {
                list.Add(new SecurityIndicator
                {
                    Id = "AUTO-IFEO",
                    Module = "Persistensi",
                    Title = $"Program '{a.Name}' dialihkan lewat IFEO Debugger",
                    Explanation = "Setiap kali program ini dibuka, Windows menjalankan program lain sebagai gantinya. Dipakai malware untuk persistensi "
                                  + "atau memblokir alat keamanan; kadang dipakai tools seperti Process Explorer.",
                    Risk = a.Value.Contains("procexp", StringComparison.OrdinalIgnoreCase) ? RiskLevel.Low : RiskLevel.High,
                    Kind = IndicatorKind.Observation,
                    Evidence = [$"Debugger = {a.Value}"],
                });
                continue;
            }

            if (a.Name.Equals("AppInit_DLLs", StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(a.Value))
                    list.Add(new SecurityIndicator
                    {
                        Id = "AUTO-APPINIT",
                        Module = "Persistensi",
                        Title = "AppInit_DLLs berisi DLL",
                        Explanation = "DLL ini dimuat ke banyak program secara otomatis — teknik injeksi lama yang dipakai malware.",
                        Risk = RiskLevel.High,
                        Kind = IndicatorKind.Observation,
                        Evidence = [$"{a.Location} = {a.Value}"],
                    });
                continue;
            }

            var (risk, why) = JudgeCommand(a.Value, i.WindowsDirectory, strict: false);
            if (risk >= RiskLevel.Medium)
                list.Add(new SecurityIndicator
                {
                    Id = "AUTO-RUN",
                    Module = "Persistensi",
                    Title = $"Program startup mencurigakan: {a.Name}",
                    Explanation = "Dijalankan otomatis setiap login. " + why,
                    Risk = risk,
                    Kind = IndicatorKind.Observation,
                    Evidence = [$"{a.Location}\\{a.Name}", $"Perintah: {Trunc(a.Value, 400)}"],
                    Recommendation = "Pindai programnya. Nonaktifkan di Task Manager → Startup apps jika tidak dikenal.",
                });
        }
    }

    // ----------------------------------------------------------------------------- protection

    private static void AnalyzeDefender(AuditInputs i, List<SecurityIndicator> list)
    {
        if (i.DefenderExclusions.Count == 0) return;
        var risky = i.DefenderExclusions.Where(IsRiskyExclusion).ToList();
        list.Add(new SecurityIndicator
        {
            Id = risky.Count > 0 ? "DEF-EXCL-RISKY" : "DEF-EXCL",
            Module = "Defender",
            Title = risky.Count > 0 ? "Pengecualian Defender yang berbahaya" : $"{i.DefenderExclusions.Count} pengecualian Microsoft Defender",
            Explanation = risky.Count > 0
                ? "Ada pengecualian yang mencakup seluruh drive, folder pengguna, folder unduhan/temp, atau jenis file program. "
                  + "Malware menambahkan pengecualian seperti ini agar tidak dipindai."
                : "File di lokasi ini tidak dipindai oleh Defender. Pastikan Anda yang menambahkannya.",
            Risk = risky.Count > 0 ? RiskLevel.High : RiskLevel.Low,
            Kind = IndicatorKind.Observation,
            Evidence = i.DefenderExclusions.Select(e => (risky.Contains(e) ? "⚠ " : "") + e).ToList(),
            Recommendation = "Windows Security → Virus & threat protection → Manage settings → Exclusions.",
        });
    }

    public static bool IsRiskyExclusion(string e)
    {
        string v = e.Trim().TrimEnd('\\');
        if (v.Length <= 2 && v.EndsWith(':')) return true;                       // whole drive
        if (v.Length == 3 && v[1] == ':' && v[2] == '\\') return true;
        if (v.StartsWith('.') || v.StartsWith("*.")) v = v.TrimStart('*');
        if (v is ".exe" or ".dll" or ".ps1" or ".bat" or ".cmd" or ".vbs" or ".js" or ".scr" or "exe" or "dll" or "ps1") return true;
        if (NetworkAnalyzer.UserWritableLocation(v + "\\") is "Temp" or "Downloads" or "Public") return true;
        if (System.Text.RegularExpressions.Regex.IsMatch(v, @"^[A-Za-z]:\\Users(\\[^\\]+)?$", System.Text.RegularExpressions.RegexOptions.IgnoreCase)) return true;
        if (v.Contains(@"\AppData", StringComparison.OrdinalIgnoreCase) && v.Split('\\').Length <= 5) return true;
        if (v.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) || v.Equals("cmd.exe", StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static void AnalyzeFirewall(AuditInputs i, List<SecurityIndicator> list)
    {
        var off = i.FirewallProfiles.Where(f => !f.Enabled).Select(f => f.Profile).ToList();
        if (off.Count > 0)
            list.Add(new SecurityIndicator
            {
                Id = "FW-OFF",
                Module = "Firewall",
                Title = "Windows Firewall mati: " + string.Join(", ", off),
                Explanation = "Tanpa firewall, layanan di komputer ini dapat dijangkau langsung oleh perangkat lain di jaringan.",
                Risk = off.Any(o => o.Equals("Public", StringComparison.OrdinalIgnoreCase)) ? RiskLevel.High : RiskLevel.Medium,
                Kind = IndicatorKind.Observation,
                Evidence = i.FirewallProfiles.Select(f => $"{f.Profile}: {(f.Enabled ? "aktif" : "MATI")}").ToList(),
                Recommendation = "Aktifkan di Windows Security → Firewall & network protection.",
            });
    }

    // ----------------------------------------------------------------------------- helpers

    private static string StartName(int s) => s switch { 0 => "Boot", 1 => "System", 2 => "Automatic", 3 => "Manual", 4 => "Disabled", _ => s.ToString() };

    private static bool IsUnquotedWithSpaces(string imagePath)
    {
        string p = imagePath.Trim();
        if (p.StartsWith('"')) return false;
        int exe = p.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        string exePath = exe > 0 ? p[..(exe + 4)] : p;
        return exePath.Contains(' ');
    }

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..n] + "…";
}
