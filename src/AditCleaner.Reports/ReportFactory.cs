using AditCleaner.Core.Audit;
using AditCleaner.Core.Cleaning;
using AditCleaner.Core.Hardware;
using AditCleaner.Core.Monitoring;
using AditCleaner.Core.Models;
using AditCleaner.Core.Optimization;
using AditCleaner.Core.Privacy;
using AditCleaner.Core.Reporting;
using AditCleaner.Core.Software;

namespace AditCleaner.Reports;

/// <summary>Builds the ten report types from the data each module produces.</summary>
public sealed class ReportFactory(IReadOnlyList<KeyValuePair<string, string>> device, string appVersion)
{
    public static string Risk(RiskLevel r) => r switch
    {
        RiskLevel.None => "Aman",
        RiskLevel.Low => "Rendah",
        RiskLevel.Medium => "Sedang",
        RiskLevel.High => "Tinggi",
        _ => "Kritis",
    };

    public static string VerdictText(Verdict v) => v switch
    {
        Verdict.Clean => "Bersih",
        Verdict.Informational => "Informasi",
        Verdict.Suspicious => "Mencurigakan",
        _ => "Berbahaya",
    };

    private static string ActionText(UserAction a) => a switch
    {
        UserAction.Ignored => "Diabaikan",
        UserAction.Quarantined => "Dikarantina",
        UserAction.Restored => "Dipulihkan",
        UserAction.DeletedPermanently => "Dihapus permanen",
        _ => "Belum ditangani",
    };

    private static IReadOnlyList<string> Row(params string?[] cells) => cells.Select(c => c ?? "").ToList();

    // ------------------------------------------------------------------ scans

    public Report FullScan(ScanSession s) => FromSession(s, ReportKind.FullScan, s.Detections);

    public Report Malware(ScanSession s) =>
        FromSession(s, ReportKind.Malware, s.Detections.Where(d => d.DetectedLanguage is null).ToList());

    public Report Scripts(ScanSession s) =>
        FromSession(s, ReportKind.ScriptAnalysis, s.Detections.Where(d => d.DetectedLanguage is not null).ToList());

    private Report FromSession(ScanSession s, ReportKind kind, IReadOnlyList<FileScanResult> detections)
    {
        int threats = detections.Count(d => d.Verdict >= Verdict.Suspicious);
        var actions = detections.Where(d => d.Action != UserAction.None)
            .GroupBy(d => d.Action).Select(g => $"{ActionText(g.Key)}: {g.Count()}").ToList();
        var r = new Report
        {
            Kind = kind,
            Title = Report.KindTitle(kind) + $" ({s.Mode} Scan)",
            ApplicationVersion = appVersion,
            Device = device,
            ScanStartedAt = s.StartedAt,
            Duration = s.Duration,
            Coverage = s.CoverageStatement,
            FilesInspected = s.FilesInspected.ToString("N0"),
            FilesSkipped = s.Skipped.Count.ToString("N0"),
            ThreatsDetected = $"{threats} mencurigakan/berbahaya, {detections.Count - threats} informasi",
            ActionsPerformed = actions,
            Recommendations = ScanRecommendations(s, detections),
        };

        r.Sections.Add(new ReportSection("Lokasi yang diperiksa")
        {
            Bullets = s.Roots.Take(40).Concat(s.Roots.Count > 40 ? [$"… dan {s.Roots.Count - 40} lokasi lain"] : []).ToList(),
            Text = $"Mode {s.Mode}. Status: {s.Status}. {(s.RanWithoutElevation ? "Berjalan tanpa hak Administrator." : "Berjalan sebagai Administrator.")} "
                   + (s.DefenderAvailable ? "Microsoft Defender dipakai sebagai pemeriksa kedua." : "Microsoft Defender tidak tersedia."),
        });

        r.Sections.Add(new ReportSection("Temuan")
        {
            Table = new ReportTable(
                ["Risiko", "Vonis", "File", "Temuan utama", "Kategori", "Lokasi", "SHA-256", "Microsoft Defender", "Tindakan"],
                detections.OrderByDescending(d => d.Verdict).ThenByDescending(d => d.Risk).Select(d => Row(
                    Risk(d.Risk), VerdictText(d.Verdict), d.FileName, d.Summary, d.PrimaryCategory, d.Path, d.Sha256,
                    d.SecondOpinion ?? "-", ActionText(d.Action))).ToList()),
        });

        r.Sections.Add(new ReportSection("Bukti deteksi")
        {
            Table = new ReportTable(["File", "Aturan", "Sumber", "Risiko", "Baris", "Penjelasan", "Kutipan"],
                detections.SelectMany(d => d.Findings.Select(f => Row(d.FileName, f.RuleId, f.Source.ToString(), Risk(f.Risk),
                    f.Line?.ToString() ?? "-", f.Explanation, f.Excerpt ?? "-"))).Take(1000).ToList()),
        });

        r.Sections.Add(new ReportSection("Item yang tidak dapat diperiksa")
        {
            Text = s.Skipped.Count == 0 ? "Semua item pada cakupan scan berhasil diperiksa."
                : "Item berikut tidak diperiksa; hasil scan tidak menjamin item ini bersih.",
            Table = new ReportTable(["Alasan", "Jumlah", "Contoh lokasi"],
                s.Skipped.GroupBy(k => k.Reason).OrderByDescending(g => g.Count())
                    .Select(g => Row(g.Key.ToString(), g.Count().ToString("N0"), string.Join("\n", g.Take(3).Select(x => x.Path)))).ToList()),
        });
        return r;
    }

    private static List<string> ScanRecommendations(ScanSession s, IReadOnlyList<FileScanResult> d)
    {
        var list = new List<string>();
        if (d.Any(x => x.Verdict == Verdict.Malicious && x.Action == UserAction.None)) list.Add("Karantina file yang divonis Berbahaya.");
        if (d.Any(x => x.Verdict == Verdict.Suspicious && x.Action == UserAction.None)) list.Add("Tinjau file Mencurigakan beserta buktinya; karantina bila asalnya tidak dikenal.");
        if (s.RanWithoutElevation) list.Add("Jalankan ulang scan sebagai Administrator untuk cakupan folder sistem.");
        if (s.Mode == ScanMode.Quick) list.Add("Lakukan Full Scan secara berkala (mis. mingguan).");
        if (!s.DefenderAvailable) list.Add("Pastikan ada antivirus aktif; Microsoft Defender tidak ditemukan.");
        list.Add("Perbarui Windows dan aplikasi secara rutin.");
        return list;
    }

    // ------------------------------------------------------------------ audit / network

    public Report Hacking(AuditReport a, int days) => FromIndicators(ReportKind.HackingIndicators, a.Indicators, a.StartedAt, a.Duration,
        $"Audit {days} hari terakhir. Diperiksa: {string.Join("; ", a.CheckedSources)}. "
        + (a.UnreadableSources.Count > 0 ? $"Tidak dapat dibaca: {string.Join("; ", a.UnreadableSources)}." : "Semua sumber dapat dibaca."),
        a.Assessment + " " + a.Disclaimer, a.CheckedSources.Count, a.UnreadableSources.Count);

    public Report Sniffing(IReadOnlyList<SecurityIndicator> configIndicators, IReadOnlyList<AdapterInfo> adapters)
    {
        var r = FromIndicators(ReportKind.SniffingIndicators, configIndicators, DateTimeOffset.Now, null,
            "Konfigurasi proxy, DNS, file hosts dan tabel ARP pada adapter aktif.",
            "Penyadapan pasif di jaringan (mis. Wi-Fi publik) tidak dapat dideteksi dari perangkat yang disadap. "
            + "Laporan ini membedakan pengamatan pasti dari kemungkinan indikator.", 4, 0);
        r.Sections.Add(AdapterSection(adapters));
        return r;
    }

    public Report Network(IReadOnlyList<ConnectionAssessment> connections, IReadOnlyList<SecurityIndicator> indicators, IReadOnlyList<AdapterInfo> adapters)
    {
        var shown = connections.Where(c => c.Connection.IsExternal || c.Connection.IsListening || c.Risk > RiskLevel.None).ToList();
        var r = FromIndicators(ReportKind.Network, indicators, DateTimeOffset.Now, null,
            $"{connections.Count} koneksi/port aktif; {shown.Count(c => c.Connection.IsExternal)} ke internet; {shown.Count(c => c.Connection.IsListening)} port mendengarkan.",
            "Snapshot tabel koneksi saat laporan dibuat.", connections.Count, 0);
        r.Sections.Add(new ReportSection("Koneksi ke internet dan port yang mendengarkan")
        {
            Table = new ReportTable(["Risiko", "Program", "PID", "Proto", "Lokal", "Tujuan", "Status", "Alasan", "Lokasi program"],
                shown.OrderByDescending(c => c.Risk).Select(c => Row(Risk(c.Risk), c.Connection.ProcessName ?? "?", c.Connection.Pid.ToString(),
                    c.Connection.Protocol, $"{IpClassifier.Normalize(c.Connection.LocalAddress)}:{c.Connection.LocalPort}",
                    c.Connection.RemoteAddress is null ? "-" : $"{IpClassifier.Normalize(c.Connection.RemoteAddress)}:{c.Connection.RemotePort}",
                    c.Connection.State, c.ReasonText, c.Connection.ExecutablePath ?? "-")).ToList()),
        });
        r.Sections.Add(AdapterSection(adapters));
        return r;
    }

    private static ReportSection AdapterSection(IReadOnlyList<AdapterInfo> adapters) => new("Adapter jaringan")
    {
        Table = new ReportTable(["Adapter", "Status", "Tipe", "MAC", "Alamat IP", "Gateway", "DNS"],
            adapters.Select(a => Row(a.Name, a.Status, a.Type, a.Mac ?? "-", string.Join("\n", a.Addresses),
                string.Join("\n", a.Gateways), string.Join("\n", a.DnsServers))).ToList()),
    };

    private Report FromIndicators(ReportKind kind, IReadOnlyList<SecurityIndicator> ind, DateTimeOffset at, TimeSpan? duration,
        string coverage, string intro, int checkedCount, int skippedCount)
    {
        var r = new Report
        {
            Kind = kind,
            Title = Report.KindTitle(kind),
            ApplicationVersion = appVersion,
            Device = device,
            ScanStartedAt = at,
            Duration = duration,
            Coverage = coverage,
            FilesInspected = $"{checkedCount} sumber/objek diperiksa",
            FilesSkipped = $"{skippedCount} sumber tidak dapat dibaca",
            ThreatsDetected = $"{ind.Count(i => i.Risk >= RiskLevel.High)} tinggi/kritis, {ind.Count(i => i.Risk == RiskLevel.Medium)} sedang, {ind.Count(i => i.Risk <= RiskLevel.Low)} rendah/info",
            Recommendations = ind.Where(i => i.Recommendation is not null && i.Risk >= RiskLevel.Low)
                .OrderByDescending(i => i.Risk).Select(i => i.Recommendation!).Distinct().Take(15).ToList(),
        };
        r.Sections.Add(new ReportSection("Penilaian") { Text = intro });
        r.Sections.Add(new ReportSection("Temuan dan bukti")
        {
            Table = new ReportTable(["Risiko", "Area", "Jenis", "Temuan", "Bukti", "Waktu"],
                ind.OrderByDescending(i => i.Risk).Select(i => Row(Risk(i.Risk), i.Module, i.KindText, i.Title,
                    string.Join("\n", i.Evidence.Take(10)), i.ObservedAt.ToString("dd MMM yyyy HH:mm"))).ToList()),
        });
        return r;
    }

    // ------------------------------------------------------------------ v0.5 modules

    public Report Hardware(HardwareSnapshot s, IReadOnlyList<SecurityIndicator> findings, IReadOnlyList<BatteryHistoryPoint> history)
    {
        var r = FromIndicators(ReportKind.HardwareHealth, findings, s.At, null,
            $"{s.Disks.Count} disk, {s.Thermals.Count} sensor suhu, {s.Batteries.Count} baterai. "
            + (s.Unavailable.Count > 0 ? $"Tidak tersedia: {string.Join("; ", s.Unavailable)}." : "Semua sumber terbaca."),
            $"Skor hardware {HardwareAnalyzer.Score(findings)}/100. Nilai yang tidak dilaporkan oleh disk, firmware atau driver ditulis \"-\"; Adit Cleaner tidak menebaknya.",
            s.Disks.Count + s.Thermals.Count + s.Batteries.Count, s.Unavailable.Count);
        string N<T>(T? v) where T : struct => v?.ToString() ?? "-";
        r.Sections.Add(new ReportSection("Disk")
        {
            Table = new ReportTable(["Disk", "Model", "Jenis", "Bus", "Ukuran", "Status Windows", "SMART", "Suhu", "Keausan", "Jam pakai", "Sektor dipindahkan", "Sektor tidak stabil", "Error baca/tulis tak terkoreksi"],
                s.Disks.Select(d => Row(d.Name, d.Model, d.MediaType, d.BusType ?? "-", d.SizeText, d.HealthStatus ?? "-",
                    d.PredictFailure switch { true => "PREDIKSI RUSAK", false => "OK", _ => "-" }, d.TemperatureC is { } t ? $"{t} °C" : "-",
                    d.WearPercent is { } w ? $"{w}%" : "-", N(d.PowerOnHours), N(d.ReallocatedSectors), N(d.PendingSectors),
                    $"{N(d.ReadErrorsUncorrected)} / {N(d.WriteErrorsUncorrected)}")).ToList()),
        });
        r.Sections.Add(new ReportSection("Suhu")
        {
            Text = s.Thermals.Count == 0 ? "Tidak ada sensor suhu yang dapat dibaca." : null,
            Table = s.Thermals.Count == 0 ? null : new ReportTable(["Sensor", "Suhu", "Sumber"], s.Thermals.Select(t => Row(t.Name, t.Text, t.Source)).ToList()),
        });
        r.Sections.Add(new ReportSection("Baterai")
        {
            Text = s.Batteries.Count == 0 ? "Tidak ada baterai terdeteksi." : null,
            Table = s.Batteries.Count == 0 ? null : new ReportTable(["Baterai", "Kesehatan", "Kapasitas penuh / desain", "Siklus", "Isi saat ini"],
                s.Batteries.Select(b => Row(b.Name, b.HealthText, b.CapacityText, N(b.CycleCount), b.ChargePercent is { } c ? $"{c}%" : "-")).ToList()),
        });
        if (history.Count > 0)
            r.Sections.Add(new ReportSection("Riwayat kapasitas baterai")
            {
                Table = new ReportTable(["Tanggal", "Kapasitas penuh (mWh)", "Desain (mWh)", "Kesehatan", "Siklus"],
                    history.Select(h => Row(h.At.ToString("dd MMM yyyy"), h.FullChargeCapacityMWh.ToString("N0"), h.DesignCapacityMWh.ToString("N0"), $"{h.HealthPercent:N1}%", N(h.CycleCount))).ToList()),
            });
        return r;
    }

    public Report Interception(NetworkState current, NetworkState? previous, IReadOnlyList<SecurityIndicator> changes, IReadOnlyList<SecurityIndicator> rootAudit)
    {
        var all = changes.Concat(RootCertificateAuditor.WithoutDuplicates(rootAudit, changes)).ToList();
        var r = FromIndicators(ReportKind.Interception, all, current.At, null,
            $"{current.Gateways.Count} gateway, {current.DnsServers.Count} server DNS, {current.Adapters.Count(a => a.Status == "Up")} adapter aktif, {current.RootCerts.Count} sertifikat root"
            + (current.RootCertsRead ? "." : " (sebagian penyimpanan sertifikat tidak terbaca)."),
            (previous is null
                ? "Belum ada pemeriksaan sebelumnya untuk dibandingkan; laporan ini berisi kondisi saat ini dan audit sertifikat root."
                : $"Kondisi {current.At:dd MMM yyyy HH:mm} dibandingkan dengan {previous.At:dd MMM yyyy HH:mm}.")
            + " Penyadapan pasif di jaringan tidak selalu meninggalkan jejak di perangkat yang disadap; laporan ini memuat tanda yang dapat diamati dari komputer ini.",
            current.Gateways.Count + current.DnsServers.Count + current.Adapters.Count + current.RootCerts.Count, current.RootCertsRead ? 0 : 1);
        r.Sections.Add(new ReportSection("Gateway, DNS dan proxy")
        {
            Bullets = [$"DNS: {(current.DnsServers.Count == 0 ? "-" : string.Join(", ", current.DnsServers))}", $"Proxy: {current.Proxy ?? "tidak memakai proxy"}"],
            Table = new ReportTable(["Gateway", "MAC", "Adapter", "MAC sebelumnya"],
                current.Gateways.Select(g => Row(g.Address, g.Mac ?? "-", g.Adapter,
                    previous?.Gateways.FirstOrDefault(p => p.Address == g.Address)?.Mac ?? "-")).ToList()),
        });
        r.Sections.Add(new ReportSection("Adapter jaringan")
        {
            Table = new ReportTable(["Nama", "Deskripsi", "Tipe", "Status", "MAC"],
                current.Adapters.Select(a => Row(a.Name, a.Description, a.Type, a.Status, a.Mac ?? "-")).ToList()),
        });
        r.Sections.Add(new ReportSection("Sertifikat root yang dipercaya")
        {
            Table = new ReportTable(["Nama", "Kategori", "Disimpan di", "Berlaku", "Thumbprint"],
                current.RootCerts.Select(c => (c, cat: RootCertificateAuditor.Classify(c).Category))
                    .OrderBy(x => x.cat is RootCategory.PublicCa or RootCategory.Microsoft).ThenBy(x => x.c.SimpleName)
                    .Select(x => Row(x.c.SimpleName, CategoryText(x.cat), x.c.StoreText, $"{x.c.NotBefore:dd MMM yyyy} – {x.c.NotAfter:dd MMM yyyy}", x.c.Thumbprint)).ToList()),
        });
        return r;
    }

    public static string CategoryText(RootCategory c) => c switch
    {
        RootCategory.PublicCa => "CA publik",
        RootCategory.Microsoft => "Microsoft",
        RootCategory.SecurityProduct => "Produk keamanan",
        RootCategory.InterceptionTool => "Alat penyadap HTTPS",
        RootCategory.KnownMalicious => "Berbahaya (dikenal)",
        _ => "Tidak dikenal",
    };

    public Report SystemChanges(SystemSnapshot current, SystemSnapshot? previous, IReadOnlyList<ChangeItem> changes)
    {
        int important = changes.Count(c => c.Risk >= RiskLevel.Medium);
        var r = new Report
        {
            Kind = ReportKind.SystemChanges,
            Title = Report.KindTitle(ReportKind.SystemChanges),
            ApplicationVersion = appVersion,
            Device = device,
            ScanStartedAt = current.At,
            Coverage = string.Join("; ", SystemSnapshot.Categories.All.Select(c =>
                current.Unreadable.Contains(c) ? $"{c}: tidak terbaca" : $"{c}: {current.Items.Count(i => i.Category == c):N0}")),
            FilesInspected = $"{current.Items.Count:N0} item dalam snapshot",
            FilesSkipped = current.Unreadable.Count == 0 ? "0 kategori" : $"{current.Unreadable.Count} kategori tidak terbaca: {string.Join(", ", current.Unreadable)}",
            ThreatsDetected = previous is null ? "Tidak berlaku (snapshot pertama)" : $"{important} perubahan perlu ditinjau dari {changes.Count} perubahan",
            Recommendations = important == 0 ? [] :
            [
                "Periksa setiap program startup, layanan, task terjadwal atau port baru yang tidak Anda kenali.",
                "Jalankan Quick Scan atau Hacking Detection bila ada perubahan yang tidak Anda lakukan sendiri.",
            ],
        };
        r.Sections.Add(new ReportSection("Pembanding")
        {
            Text = previous is null
                ? $"Snapshot pertama ({current.At:dd MMM yyyy HH:mm}); belum ada pembanding."
                : $"Snapshot {current.At:dd MMM yyyy HH:mm} dibandingkan dengan {previous.At:dd MMM yyyy HH:mm}. {SnapshotComparer.Summary(changes)}",
        });
        r.Sections.Add(new ReportSection("Perubahan")
        {
            Table = new ReportTable(["Perhatian", "Kategori", "Perubahan", "Nama", "Sebelumnya", "Sekarang"],
                changes.Select(c => Row(Risk(c.Risk), c.Category, c.KindText, c.Label, c.Before ?? "-", c.After ?? "-")).ToList()),
        });
        return r;
    }

    public sealed record RealtimeEntry(DateTimeOffset At, RiskLevel Risk, string Source, string Title, string? Detail);

    public Report Realtime(bool running, string autoStart, IReadOnlyList<string> scanFolders, IReadOnlyList<string> behaviourFolders,
        IReadOnlyList<RealtimeEntry> events, int days)
    {
        var r = FromIndicators(ReportKind.Realtime, [], DateTimeOffset.Now, null,
            $"Folder dipindai: {string.Join("; ", scanFolders)}. Folder dipantau untuk pola ransomware: {string.Join("; ", behaviourFolders)}.",
            $"Status saat laporan dibuat: {(running ? "AKTIF" : "TIDAK AKTIF")}. {autoStart} "
            + "Monitor memeriksa dan memberi peringatan; tidak memblokir program dan tidak menghapus atau mengarantina file secara otomatis.",
            scanFolders.Count + behaviourFolders.Count, 0);
        r.Sections.RemoveAll(x => x.Heading == "Temuan dan bukti");
        var flagged = events.Count(e => e.Risk >= RiskLevel.Medium);
        r.Sections.Add(new ReportSection($"Peringatan {days} hari terakhir")
        {
            Text = events.Count == 0 ? "Tidak ada peringatan pada periode ini." : $"{events.Count} peringatan, {flagged} di antaranya risiko sedang atau lebih tinggi.",
            Table = events.Count == 0 ? null : new ReportTable(["Waktu", "Risiko", "Sumber", "Peringatan", "Detail"],
                events.Select(e => Row(e.At.ToString("dd MMM yyyy HH:mm:ss"), Risk(e.Risk), e.Source, e.Title, e.Detail ?? "")).ToList()),
        });
        return new Report
        {
            Kind = r.Kind, Title = r.Title, ApplicationVersion = r.ApplicationVersion, Device = r.Device, ScanStartedAt = r.ScanStartedAt,
            Coverage = r.Coverage, FilesInspected = $"{scanFolders.Count + behaviourFolders.Count} folder dipantau", FilesSkipped = "Tidak berlaku",
            ThreatsDetected = $"{flagged} peringatan risiko sedang/tinggi dalam {days} hari",
            Recommendations = running ? ["Aktifkan juga Controlled folder access di Windows Security untuk mencegah (bukan hanya mendeteksi) ransomware."]
                : ["Nyalakan Perlindungan Real-time dan aktifkan 'Mulai otomatis saat login'.", "Aktifkan Controlled folder access di Windows Security."],
        }.WithSections(r.Sections);
    }

    // ------------------------------------------------------------------ software / system / cleaning / privacy

    public Report Software(IReadOnlyList<AppAssessment> apps)
    {
        var flagged = apps.Where(a => a.Risk > RiskLevel.None).ToList();
        var r = new Report
        {
            Kind = ReportKind.SoftwareInventory,
            Title = Report.KindTitle(ReportKind.SoftwareInventory),
            ApplicationVersion = appVersion,
            Device = device,
            Coverage = "Aplikasi terdaftar di Windows (registry Uninstall: 64-bit, 32-bit, per pengguna). Status versi berdasarkan daftar bawaan, tanpa pemeriksaan online.",
            FilesInspected = $"{apps.Count} aplikasi",
            ThreatsDetected = $"{apps.Count(a => a.Pup)} berpotensi tidak diinginkan, {apps.Count(a => a.Outdated)} usang/rentan, {apps.Count(a => a.Duplicate)} duplikat",
            Recommendations = [
                .. apps.Any(a => a.Pup) ? new[] { "Uninstall program yang berpotensi tidak diinginkan." } : [],
                .. apps.Any(a => a.Outdated && a.Risk >= RiskLevel.Medium) ? new[] { "Perbarui atau hapus software usang yang memiliki celah keamanan." } : [],
                "Uninstall aplikasi yang tidak lagi dipakai untuk mengurangi permukaan serangan.",
            ],
        };
        r.Sections.Add(new ReportSection("Aplikasi yang perlu perhatian")
        {
            Table = new ReportTable(["Risiko", "Nama", "Versi", "Penerbit", "Catatan"],
                flagged.OrderByDescending(a => a.Risk).Select(a => Row(Risk(a.Risk), a.App.Name, a.App.Version, a.App.Publisher, a.FlagText)).ToList()),
        });
        r.Sections.Add(new ReportSection("Inventaris lengkap")
        {
            Table = new ReportTable(["Nama", "Versi", "Penerbit", "Tanggal instal", "Ukuran", "Arsitektur", "Tanda tangan", "Lokasi"],
                apps.OrderBy(a => a.App.Name).Select(a => Row(a.App.Name, a.App.Version, a.App.Publisher, a.App.InstallDate?.ToString("dd MMM yyyy"),
                    a.App.SizeBytes is { } b ? PerformanceAnalyzer.Fmt(b) : "-", a.App.Architecture, a.App.Signature.ToString(), a.App.InstallLocation)).ToList()),
        });
        return r;
    }

    public Report SystemHealth(IReadOnlyList<(string Group, string Name, string Value)> info, IReadOnlyList<SecurityIndicator> perf,
        IReadOnlyList<KeyValuePair<string, string>> status)
    {
        var r = new Report
        {
            Kind = ReportKind.SystemHealth,
            Title = Report.KindTitle(ReportKind.SystemHealth),
            ApplicationVersion = appVersion,
            Device = device,
            Coverage = "Sistem operasi, perangkat keras, penyimpanan, baterai, status perlindungan dan performa.",
            ThreatsDetected = $"{perf.Count} rekomendasi performa",
            Recommendations = perf.Where(p => p.Recommendation is not null).Select(p => p.Recommendation!).Distinct().ToList(),
        };
        r.Sections.Add(new ReportSection("Status perlindungan & sumber daya") { Table = new ReportTable(["Item", "Nilai"], status.Select(k => Row(k.Key, k.Value)).ToList()) });
        foreach (var g in info.GroupBy(i => i.Group))
            r.Sections.Add(new ReportSection(g.Key) { Table = new ReportTable(["Item", "Nilai"], g.Select(i => Row(i.Name, i.Value)).ToList()) });
        r.Sections.Add(new ReportSection("Rekomendasi performa")
        {
            Table = new ReportTable(["Risiko", "Temuan", "Penjelasan", "Bukti"],
                perf.Select(p => Row(Risk(p.Risk), p.Title, p.Explanation, string.Join("\n", p.Evidence))).ToList()),
        });
        return r;
    }

    public Report Cleaning(IReadOnlyList<JunkCategoryResult> scanned, CleanResult? cleaned, IReadOnlyList<string> cleanedCategories, TimeSpan? duration)
    {
        long total = scanned.Sum(s => s.TotalBytes);
        var r = new Report
        {
            Kind = ReportKind.Cleaning,
            Title = Report.KindTitle(ReportKind.Cleaning),
            ApplicationVersion = appVersion,
            Device = device,
            ScanStartedAt = DateTimeOffset.Now,
            Duration = duration,
            Coverage = string.Join(", ", scanned.Select(s => s.Category.Name)),
            FilesInspected = $"{scanned.Sum(s => s.ItemCount):N0} file sampah ({PerformanceAnalyzer.Fmt(total)})",
            FilesSkipped = $"{scanned.Sum(s => s.Inaccessible):N0} tidak dapat diakses, {scanned.Sum(s => s.ProtectedSkipped):N0} dilindungi",
            ThreatsDetected = Report.NotApplicable,
            ActionsPerformed = cleaned is null ? [] :
            [
                $"{cleaned.Deleted:N0} file dihapus ({PerformanceAnalyzer.Fmt(cleaned.BytesFreed)})",
                $"{cleaned.Failed:N0} gagal (terkunci/akses ditolak)",
                $"{cleaned.ChangedSinceScan:N0} dilewati karena berubah setelah scan",
                .. cleanedCategories.Select(c => "Kategori dibersihkan: " + c),
            ],
            Recommendations = ["Tutup browser sebelum membersihkan cache.", "Bersihkan file sampah sebulan sekali."],
        };
        r.Sections.Add(new ReportSection("Kategori")
        {
            Table = new ReportTable(["Kategori", "Jumlah file", "Ukuran", "Tidak dapat diakses", "Dilindungi", "Keterangan"],
                scanned.Select(s => Row(s.Category.Name, s.ItemCount.ToString("N0"), PerformanceAnalyzer.Fmt(s.TotalBytes),
                    s.Inaccessible.ToString("N0"), s.ProtectedSkipped.ToString("N0"), s.Category.Description)).ToList()),
        });
        if (cleaned is { Errors.Count: > 0 })
            r.Sections.Add(new ReportSection("Contoh file yang gagal dihapus") { Bullets = cleaned.Errors.Take(30).ToList() });
        return r;
    }

    public Report Privacy(IReadOnlyList<PrivacyCheck> checks, IReadOnlyList<CapabilityApp> apps)
    {
        var r = new Report
        {
            Kind = ReportKind.PrivacyAudit,
            Title = Report.KindTitle(ReportKind.PrivacyAudit),
            ApplicationVersion = appVersion,
            Device = device,
            ScanStartedAt = DateTimeOffset.Now,
            Coverage = "Izin kamera/mikrofon/lokasi, telemetri, kunci layar, akun, UAC, SmartScreen, Defender, firewall, enkripsi drive.",
            FilesInspected = $"{checks.Count} pengaturan",
            FilesSkipped = $"{checks.Count(c => c.IsUnknown)} pengaturan tidak terbaca",
            ThreatsDetected = $"{checks.Count(c => c.Risk >= RiskLevel.High)} tinggi, {checks.Count(c => c.Risk == RiskLevel.Medium)} sedang, {checks.Count(c => c.Risk == RiskLevel.Low)} rendah",
            Recommendations = checks.Where(c => c.Recommendation is not null && c.Risk > RiskLevel.None).OrderByDescending(c => c.Risk)
                .Select(c => c.Recommendation!).Distinct().ToList(),
        };
        r.Sections.Add(new ReportSection("Pengaturan privasi & keamanan")
        {
            Table = new ReportTable(["Risiko", "Area", "Pengaturan", "Nilai", "Rekomendasi"],
                checks.OrderByDescending(c => c.Risk).Select(c => Row(Risk(c.Risk), c.Area, c.Setting, c.Value, c.Recommendation ?? "-")).ToList()),
        });
        r.Sections.Add(new ReportSection("Aplikasi dengan izin kamera, mikrofon dan lokasi")
        {
            Text = "Adit Cleaner tidak pernah membaca password, cookie atau token yang tersimpan.",
            Table = new ReportTable(["Izin", "Aplikasi", "Diizinkan", "Terakhir dipakai"],
                apps.OrderBy(a => a.Capability).ThenByDescending(a => a.LastUsedUtc).Select(a => Row(a.Capability, a.App, a.Allowed ? "Ya" : "Tidak",
                    a.LastUsedUtc?.ToLocalTime().ToString("dd MMM yyyy HH:mm") ?? "-")).ToList()),
        });
        return r;
    }
}
