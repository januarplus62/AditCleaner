# Developer Manual — Arsitektur Adit Cleaner

## 1. Lapisan

```
┌──────────────────────── AditCleaner.App (WPF, net10.0-windows) ────────────────────────┐
│ Views (XAML)  ⇄  ViewModels (MVVM, tanpa library)  →  AppServices (composition root)   │
└───────────────┬──────────────────────────────┬──────────────────────────┬──────────────┘
                │                              │                          │
   AditCleaner.Core (net10.0, BCL saja)   AditCleaner.Data (SQLite)   AditCleaner.Windows (WMI)
   ├ Scanning: ScanEngine, ScanTargets,    ├ SqliteStore               ├ SystemInfoProvider
   │  ArchiveInspector                     └ Schema.sql (embedded)     └ SecurityStatusProvider
   ├ Detection: SignatureDatabase/Detector,
   │  HeuristicDetector, PeFile, DetectionPipeline
   ├ Scripts: ScriptAnalyzer, ScriptRules
   ├ Quarantine: QuarantineManager, CriticalPathGuard
   ├ Platform: DefenderScanner (MpCmdRun), WindowsPlatform (P/Invoke), DPAPI, NetworkSampler
   ├ Risk: RiskEvaluator, SecurityScore
   └ Logging: FileLogger (JSON lines + rotasi)
```

Core sengaja tanpa dependensi NuGet supaya bisa dikompilasi dan diuji di OS mana pun (CI). Fungsi khusus Windows memakai P/Invoke dan dijaga `OperatingSystem.IsWindows()`.

## 2. Alur scan

1. `ScanTargets.For(request)` → daftar `ScanRoot` (path + kedalaman maks).
2. Producer menelusuri folder secara iteratif (tanpa mengikuti junction/symlink, folder akses-ditolak dicatat) → `Channel<string>` berkapasitas 2048.
3. N worker: buka file **read-only + share**, baca ≤ `MaxContentAnalysisBytes` ke memori, hitung SHA-256.
4. Semua `IFileDetector` dijalankan pada `FileContext` (tidak ada yang mengeksekusi file).
5. `RiskEvaluator` → `Verdict` + `RiskLevel`. Bila ≥ Suspicious dan Defender tersedia → `DefenderScanner` (MpCmdRun `-Scan -ScanType 3 -File … -DisableRemediation`).
6. Arsip ZIP diproses rekursif di memori oleh `ArchiveInspector` (batas kedalaman, jumlah entri, ukuran, rasio kompresi; ukuran header tidak dipercaya).
7. `ScanSession` berisi deteksi, item yang dilewati, dan `CoverageStatement` yang jujur → disimpan ke SQLite.

## 3. Aturan vonis

| Sumber | Bisa memberi vonis |
|---|---|
| Hash, ContentSignature, MicrosoftDefender, Yara | **Malicious** |
| Heuristic, ScriptRule | paling tinggi **Suspicious** (skor ≥ 6 atau ada temuan Critical), selain itu **Informational** |

Bobot: Low 1, Medium 3, High 6, Critical 10 (+ maks 2 untuk pengulangan aturan yang sama). Tiga kategori berbeda bertingkat Medium+ menaikkan risiko satu tingkat.

## 4. Menambah aturan

**Script rule** — tambahkan `ScriptRule` di `ScriptRules.All`: `Id` unik, `Languages` (flags), regex (IgnoreCase, timeout 250 ms), `Risk`, `Category`, judul & penjelasan (Bahasa Indonesia), `Tags` opsional untuk aturan kombinasi (`download`, `execute`, `write-file`, `obfuscation`, `stealth`, `credential`, `exfil`, …). Tambahkan tes positif **dan** tes false-positive di SelfTest.

**Signature** — tambahkan ke `rules/signatures.json`:
```json
{ "sha256": "<64 hex>", "name": "Nama", "category": "Trojan", "risk": "High" }
{ "id": "SIG-XXX", "name": "Nama", "category": "Trojan", "risk": "High",
  "patternBase64": "<pola byte base64, min 8 byte>", "maxOffset": null, "maxFileSize": null }
```

## 5. YARA, hash feed & Update Center (v0.4)
- `Detection/YaraXEngine.cs` — P/Invoke langsung ke C API YARA-X (`yara_x_capi`, biner native dari paket NuGet YaraXSharp). Sumber yang gagal compile divalidasi di compiler terpisah lalu ditambah per-aturan. Meta `score` → risiko (≥80 Critical, ≥70 High, ≥50 Medium); `RiskEvaluator.IsConclusive` hanya menganggap YARA pasti bila ≥High.
- `Detection/HashStore.cs` — store SHA-256 terurut (binary search), parser teks/CSV MalwareBazaar, `SwitchableYaraEngine` untuk hot-swap aturan.
- `Updates/UpdateManager.cs` — unduh HTTPS-only (redirect ke HTTP ditolak, batas ukuran), validasi isi, versi `yyyyMMdd-HHmmss-sha8` di `%LOCALAPPDATA%\AditCleaner\AditCleaner.Updates`, `active.json`, rollback, cache aturan ter-compile. Auth-Key tidak pernah ditulis ke manifest dan disensor dari pesan error.
- Aturan bawaan: `rules/yara/adit-builtin.yar`.

## 6. Karantina
- File: `<guid>.adq` = 32 byte kunci acak + data XOR. Mencegah eksekusi dan deteksi ulang oleh AV lain (obfuscation, bukan kerahasiaan).
- Metadata: `<guid>.adqm` (JSON) + HMAC-SHA256 atas field yang tidak berubah. Kunci HMAC disimpan di `quarantine.key`, dilindungi DPAPI (CurrentUser).
- Folder: `%LOCALAPPDATA%\AditCleaner\AditCleaner.Quarantine`, ACL tanpa pewarisan (user, Administrators, SYSTEM), atribut Hidden, dan dikecualikan dari scan.
- `CriticalPathGuard` menolak path di `%WINDIR%` (kecuali `Windows\Temp`) dan file boot di root drive, kecuali deteksi konklusif **dan** konfirmasi ganda pengguna.

## 6b. Network Security & Hacking Detection (v0.2)
- `Core/Audit`: model (`SecurityIndicator`, `AuditReport`, input DTO), `IpClassifier`, `NetworkAnalyzer` (penilaian per koneksi + konfigurasi proxy/DNS/hosts/ARP), `SecurityAuditAnalyzer` (login, akun, RDP, remote tools, service, task, autostart, Defender, firewall). Semua logika murni → diuji di SelfTest.
- `Core/Platform/Authenticode`: WinVerifyTrust tanpa cek revokasi online; file di %WINDIR% tanpa tanda tangan tertanam = `SystemCatalog`.
- `Windows/NetworkCollector`: `GetExtendedTcpTable`/`GetExtendedUdpTable` (IPv4+IPv6, owner PID), `QueryFullProcessImageName`, `GetIpNetTable`, registry proxy, file hosts.
- `Windows/SecurityAuditCollector`: `EventLogReader` (XML per record → nama field, tahan beda versi Windows) untuk Security 4624/4625/4720/4726/4728/4732/4756/1102/4697/4698, System 7045/104, Defender 1116/1117/5001/5010/5012; WMI akun & grup Administrators (SID S-1-5-32-544); registry RDP/Remote Assistance/service/Winlogon/IFEO/AppInit; Task Scheduler via COM (fallback ke file XML); `MSFT_MpPreference` untuk eksklusi.
- Hasil audit disimpan di `audit_runs` + `security_alerts`; skor dashboard ikut memperhitungkan audit terakhir.

## 6c. Modul v0.3
- `Core/Cleaning/JunkCleaner`: `JunkCatalog` (8 kategori dari `JunkEnvironment`), `Scan` (tanpa mengikuti reparse point, batas umur, pola, `ProtectDocuments`), `Clean` (cek ulang root + `IsDeletable` + ukuran/waktu tidak berubah, tidak memaksa file terkunci, hapus folder kosong di bawah root). Recycle Bin lewat `SHQueryRecycleBin`/`SHEmptyRecycleBin`.
- `Core/Optimization`: `StartupApproved` (format biner Task Manager: byte pertama genap = aktif), `PerformanceAnalyzer`.
- `Core/Software/SoftwareAnalyzer`: daftar PUP/activator, aturan EOL & versi rentan (regex + versi minimum), duplikat (nama dinormalisasi, runtime dikecualikan), `ParseUninstall` (tanpa cmd.exe; MsiExec /I → /X{GUID}).
- `Core/Privacy/PrivacyAnalyzer`: `PrivacyInputs` → `PrivacyCheck` (area, pengaturan, nilai, risiko, rekomendasi).
- `Core/Reporting` + `AditCleaner.Reports`: model `Report` dengan ringkasan wajib; `ReportFactory` (10 jenis), `PdfReportWriter` (QuestPDF, landscape otomatis untuk tabel lebar), `HtmlReportWriter` (mandiri, ter-escape), `CsvReportWriter` (RFC 4180 + pencegahan formula injection), `JsonReportWriter`.
- `Windows/OptimizationCollectors`: startup (Run HKCU/HKLM 64/32, folder Startup + resolusi .lnk), sampling CPU proses, `ServiceController`, inventaris Uninstall, peluncur uninstaller. `Windows/PrivacyCollector`: ConsentStore, kebijakan telemetri, kunci layar, UAC, SmartScreen, `MSFT_MpPreference`, `Win32_EncryptableVolume`.

## 6d. Penjadwalan (v0.4)
- `Core/Scheduling/ScheduleModels.cs` membangun XML Task Scheduler 1.2 (InteractiveToken, LeastPrivilege/HighestAvailable, IgnoreNew, StartWhenAvailable, batas 4 jam).
- `Windows/ScheduledTaskService.cs` mendaftarkan task via COM `Schedule.Service` di folder `\AditCleaner`.
- `App/App.xaml.cs` — argumen `--scheduled <job>` menjalankan `ScheduledRunner` tanpa UI; exit code 0 = bersih, 1 = ada temuan, 2 = error. `Notifier` menyimpan ke tabel `notifications` dan menampilkan toast WinRT.

## 6e. Modul v0.5
- `Core/Hardware/HardwareHealth.cs`: model disk/suhu/baterai, `HardwareAnalyzer` (ambang batas, parser blok SMART 512 byte, tren baterai). Collector: `Windows/HardwareCollector.cs` (MSFT_PhysicalDisk, MSFT_StorageReliabilityCounter, MSStorageDriver_FailurePredict*, ThermalZoneInformation, Battery* di root\wmi, `nvidia-smi` bertanda tangan).
- `Core/Monitoring/NetworkBaseline.cs`: `NetworkState` (gateway+MAC, DNS, proxy, adapter, root), `NetworkStateAnalyzer.Compare`, `RootCertificateAuditor`.
- `Core/Monitoring/SystemSnapshot.cs`: `SnapshotItem`, `SnapshotComparer`. Collector: `Windows/MonitoringCollectors.cs`.
- `Core/Protection/RealtimeGuard.cs`: `FileSystemWatcher` + antrean, tunggu file stabil, scan dengan `ScanEngine.ScanSingleFileAsync`; `MassChangeDetector` untuk pola ransomware.
- `Core/Updates/AppUpdater.cs`: GitHub Releases API, `SHA256SUMS.txt`, HTTPS-only, tolak bila hash tidak cocok.
- App: `Services/BackgroundMonitor.cs` (proses `--monitor`, mutex `Local\AditCleaner.Monitor`, event stop), `Services/MonitoringTasks.cs` (dipakai halaman, jadwal dan monitor), tabel `snapshots(kind, taken_at, json)`.
- Installer: `installer/AditCleaner.nsi` (NSIS 3). Rilis: `.github/workflows/build.yml` (Ubuntu, makensis, osslsigncode opsional, GitHub Release saat tag `v*`).

## 7. Skema database (SQLite, `%LOCALAPPDATA%\AditCleaner\aditcleaner.db`)

| Tabel | Isi |
|---|---|
| `schema_info` | versi skema |
| `scan_sessions` | mode, waktu, status, jumlah diperiksa/dilewati/ancaman, elevasi, pernyataan cakupan |
| `detections` | per file: path, arsip induk, SHA-256, vonis, risiko, kategori, bahasa, ringkasan, Defender, tindakan pengguna |
| `detection_findings` | bukti per deteksi: aturan, sumber, risiko, baris, kutipan |
| `skipped_items` | item yang tidak diperiksa + alasan (maks 5.000/sesi) |
| `quarantine_records` | cermin metadata karantina + status (Quarantined/Restored/Deleted) |
| `audit_log` | setiap tindakan pengguna (scan, karantina, restore, hapus, pengaturan) |
| `app_settings` | pengaturan (JSON) |
| `audit_runs` | riwayat audit Hacking Detection (waktu, periode, risiko, jumlah temuan, sumber tak terbaca) |
| `security_alerts`, `system_snapshots`, `network_events`, `software_inventory`, `cleaning_history`, `update_history` | disiapkan untuk fase 5–7 |

WAL mode, foreign keys aktif. Backup online harian (`SqliteConnection.BackupDatabase`), simpan 5 terakhir; `PRAGMA integrity_check` saat start.

## 8. Konvensi
- Semua operasi panjang `async` + `CancellationToken`; UI tidak pernah membeku.
- Semua tindakan destruktif melewati `Dialogs.Confirm` dan dicatat di `audit_log`.
- Tidak ada status keamanan yang di-hardcode; nilai yang tidak terbaca ditampilkan sebagai tidak diketahui.
- Teks UI Bahasa Indonesia; identifier kode Bahasa Inggris.

## 9. Langkah berikutnya yang disarankan
1. Build & uji di Windows 11; perbaiki error compile XAML/WPF bila ada.
2. Tambah xUnit untuk `SqliteStore` dan provider WMI (butuh Windows).
3. Fase 5: Network Monitor (`GetExtendedTcpTable`), Security Audit (Event Log 4624/4625/4720/4732), Privacy Audit (CapabilityAccessManager registry).
4. Fase 6–7: Junk Cleaner, Startup/Software Manager, laporan PDF/HTML/CSV/JSON, Update Center dengan signature file bertanda tangan.
