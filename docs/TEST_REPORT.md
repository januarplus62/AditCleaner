# Laporan Pengujian — Adit Cleaner v0.6.0

Tanggal: 22 Desember 2026 · Lingkungan: Ubuntu 24.04 x64, .NET SDK 10.0.116 · Runner: `tests/AditCleaner.SelfTest`

## Ringkasan

| Area | Hasil |
|---|---|
| Self-test (engine, analyzer, SQLite, laporan, YARA-X, hash feed, Update Center, jadwal, hardware, penyadapan, sertifikat, snapshot, ransomware, real-time, pembaruan aplikasi) dan laporan modul baru — 80 tes | **80 lulus, 0 gagal** |
| YARA Forge Core asli | 5.088 aturan ter-compile, 0 dilewati; tidak ada aturan skor ≥70 yang cocok dengan DLL Adit Cleaner sendiri |
| Build seluruh solusi (6 proyek + XAML) | 0 error, 0 warning |
| `dotnet publish` win-x64 self-contained | ✅ AditCleaner.exe dibuat |
| Installer NSIS 3.09 | ✅ AditCleanerSetup.exe dibuat; isi diperiksa dengan 7-Zip (exe, font, rules, yara, docs, uninstaller) |
| v0.1–v0.5 di Windows 11 | ✅ Dicoba pengguna, berjalan |
| Laporan v0.6 di Windows 11 | ❌ Belum diuji di Windows — lihat checklist di bawah |

## Cakupan tes engine
- **Signature**: EICAR via hash, via pola konten, tidak cocok bila tertanam di file besar (batas offset/ukuran), EICAR di dalam ZIP, validasi DB signature.
- **Script**: script admin aman → Bersih; script yang hanya mengunduh → Informasi (kontrol false positive); download cradle PowerShell dengan nomor baris; `-EncodedCommand` UTF-16 di-decode & dianalisis ulang; dropper VBS; batch penghapus shadow copy; mematikan Defender via registry; `schtasks /query` tidak ditandai; webshell PHP; `exec(base64…)` Python; infostealer (Login Data + webhook Discord); obfuskasi backtick; decoding UTF-16 BOM.
- **Heuristik**: ekstensi ganda `invoice.pdf.exe`; PE rusak hanya Informasi; DLL .NET asli tidak Suspicious; PDF `/OpenAction` + JavaScript (nama hex-escaped); shortcut `.lnk` berisi PowerShell tersembunyi.
- **Arsip**: zip bomb dilewati; entri terenkripsi dilaporkan; batas kedalaman bersarang; nama entri `../../` tidak pernah menyentuh disk; RAR/7z dilaporkan tidak diperiksa.
- **Engine**: scan folder penuh (jumlah file, jumlah ancaman, pernyataan cakupan) dan **verifikasi SHA-256 semua file tidak berubah** setelah scan; pembatalan.
- **Karantina**: file asli terhapus, data tersimpan ter-obfuscate, restore identik byte & timestamp; catatan yang diubah ditolak; restore tidak menimpa file yang sudah ada; hapus permanen.
- **Network analyzer**: klasifikasi IP (privat/CGNAT/IPv6/mapped); koneksi browser normal tidak ditandai; PowerShell ke internet → Tinggi; program tanpa tanda tangan dari Temp ke port 4444; AnyDesk, RDP dan port backdoor yang mendengarkan; proxy, DNS tak dikenal, pembajakan file hosts, ARP spoofing; konfigurasi bersih → tanpa indikator.
- **Hacking Detection analyzer**: brute-force vs beberapa salah ketik; login gagal/berhasil dari IP publik; akun baru, ditambah ke Administrators, log dihapus; Administrator/Guest aktif, admin tanpa password; RDP tanpa NLA & remote tools; service/task/Run/Winlogon/IFEO berbahaya ditandai sedangkan yang normal tidak; eksklusi Defender berbahaya & firewall Public mati; audit bersih → tanpa indikator dan disclaimer cakupan.
- **Junk Cleaner**: batas umur, pola file, dokumen dilindungi, folder Documents tidak disentuh, item palsu di luar root ditolak, file yang berubah setelah scan dilewati, root dan folder berisi tidak dihapus; katalog default hanya menargetkan lokasi cache/temp.
- **Startup & performa**: format biner StartupApproved (aktif/nonaktif + timestamp); rekomendasi dari angka nyata dan sistem sehat tanpa rekomendasi.
- **Software**: PUP, activator, Flash EOL, WinRAR/7-Zip rentan vs versi aman, Java 8/17 tidak salah ditandai, duplikat Python, runtime VC++ dikecualikan; parsing uninstall string tanpa shell dan sanitasi MsiExec.
- **Privasi**: pengaturan lemah ditandai dengan tingkat yang tepat, penggunaan kamera oleh program desktop; pengaturan aman tanpa temuan.
- **Laporan**: sesi scan nyata → PDF/HTML/CSV/JSON dengan semua kolom ringkasan wajib, HTML ter-escape, CSV tahan formula injection; 7 jenis laporan lain menghasilkan PDF valid.
- **SQLite**: skema idempoten, simpan/muat sesi scan lengkap dengan bukti, hitungan ancaman terbuka, audit, riwayat pembersihan, inventaris, pengaturan, integrity check, backup.
- **Lainnya**: skor keamanan, parsing command-line autorun, semua 48 aturan regex valid & unik, rotasi log.

Belum diuji otomatis (butuh Windows): pengumpul data Privacy/Startup/Software (registry, ConsentStore, ServiceController, WScript.Shell), Recycle Bin, pengumpul data Network/Hacking Detection (iphlpapi, Event Log, Task Scheduler COM, WinVerifyTrust), DPAPI, ACL folder karantina, MpCmdRun, WMI, UI, file terkunci (sharing violation), UAC.

## Output lengkap

Dijalankan dengan paket YARA Forge Core asli: 5.088 aturan ter-compile, 0 dilewati.

```
Adit Cleaner self-test — 80 tests, signature DB 2026.12.22.1
  PASS  EICAR exact file is detected by SHA-256 hash → Malicious
  PASS  EICAR with trailing CRLF is detected by content signature
  PASS  EICAR string embedded inside a large file is NOT matched (signature offset/size limits)
  PASS  EICAR inside a ZIP is found as an archive entry
  PASS  Signature DB rejects malformed hash entries
  PASS  Benign admin PowerShell script → Clean
  PASS  Installer-style script that only downloads → Informational, not Suspicious (false-positive control)
  PASS  PowerShell download cradle → Suspicious, combo rule, correct line number
  PASS  EncodedCommand payload is decoded (UTF-16LE) and re-analyzed without execution
  PASS  VBScript dropper (XMLHTTP + ADODB.Stream + Run) → Suspicious
  PASS  Batch deleting shadow copies → Critical
  PASS  Batch disabling Defender via registry → Critical
  PASS  Read-only schtasks /query is not flagged
  PASS  PHP webshell → Critical
  PASS  Python exec(base64.b64decode(...)) → High obfuscation
  PASS  Infostealer pattern (browser Login Data + Discord webhook) → Critical combo
  PASS  Backtick-obfuscated PowerShell keyword is flagged
  PASS  Script text decoding handles UTF-16LE with BOM
  PASS  Double extension 'invoice.pdf.exe' with MZ header → Suspicious
  PASS  Malformed PE is only Informational (heuristics never say Malicious)
  PASS  A real, well-formed PE (this test's own Core DLL) is not Suspicious
  PASS  PDF with /OpenAction + /JavaScript (hex-escaped name) → Medium
  PASS  Shortcut (.lnk) launching hidden PowerShell is flagged and its command analyzed
  PASS  Zip bomb entry (extreme compression ratio) is skipped, not decompressed
  PASS  Encrypted ZIP entries are reported as skipped
  PASS  Nested archives beyond depth limit are reported; path-traversal names never touch disk
  PASS  RAR/7z are honestly reported as not inspected
  PASS  Full engine run over a folder: counts, coverage, and files are not modified
  PASS  Cancellation stops the scan and the coverage statement says so
  PASS  Quarantine → original removed, stored data not plain; restore → identical bytes and timestamps
  PASS  Tampered quarantine record is refused on restore
  PASS  Restore never overwrites an existing file by default
  PASS  Permanent delete removes quarantined data
  PASS  Security score: healthy machine scores high; disabled AV and threats score low; unknowns are counted
  PASS  Autorun command-line parsing
  PASS  Every built-in script rule compiles and has metadata
  PASS  File logger writes JSON lines and rotates
  PASS  IP classification: private, loopback, CGNAT, IPv6 ULA and mapped addresses
  PASS  Normal browser connection to the internet is not flagged
  PASS  PowerShell connected to an internet address → High
  PASS  Unsigned program from Temp talking to port 4444 → flagged with several reasons
  PASS  Remote-access tool and listening RDP/backdoor ports are reported
  PASS  Network configuration: proxy, unknown DNS, hosts hijack and ARP spoofing
  PASS  Clean network configuration produces no indicators
  PASS  Burst of failed logons → brute-force indicator; a few failures → low
  PASS  Failed and successful logons from public IPs → High
  PASS  Account events: new account, added to Administrators, log cleared
  PASS  Accounts: built-in admin/guest enabled, admin without password
  PASS  Remote access: RDP without NLA and remote tools
  PASS  Persistence: malicious service/task/run key flagged; normal ones not
  PASS  Defender exclusions: risky ones detected; firewall off
  PASS  Clean audit → no indicators and an honest assessment
  PASS  Junk scan honours age limits, protected documents and patterns; cleaning stays inside roots
  PASS  Empty sub-folders are removed but the root is kept
  PASS  Default junk catalog only targets cache/temp locations
  PASS  StartupApproved enable/disable bytes round-trip (Task Manager format)
  PASS  Performance recommendations from real-looking measurements
  PASS  Software analyzer: PUP, activator, end-of-life, vulnerable versions, duplicates
  PASS  Uninstall strings are parsed without a shell; MSI /I becomes /X
  PASS  Privacy analyzer flags weak settings and recent desktop camera use; clean settings are fine
  PASS  Reports: a real scan session exports to PDF, HTML, CSV and JSON with the required summary fields
  PASS  Reports: audit, network, sniffing, software, system, cleaning and privacy reports render
  PASS  SQLite: schema, scan session round-trip, counts, audit, cleaning history, inventory, settings, integrity, backup
  PASS  YARA-X native library loads and built-in rules compile
  PASS  YARA: broken rule is skipped without duplicating good rules; metadata (score/description) is read
  PASS  YARA in the scan pipeline: EICAR found by YARA, own binaries and rule files are not flagged
  PASS  Hash store: MalwareBazaar CSV and plain text parse; sorted store save/load and lookup
  PASS  Update Center: HTTPS only, validation, versions, up-to-date, rollback, auth key redaction, YARA + hash build
        (5,093 aturan YARA aktif)
  PASS  Update Center against the real YARA Forge package (when available locally)
  PASS  Scheduled task XML: next run, weekly/daily trigger, least privilege, escaping, round-trip
  PASS  Hardware: SMART attribute block parses; failing disk, wear, heat, battery health and trend are reported
  PASS  Root certificates: interception tools, adware, AV filters, user-only unknown roots are classified; public CAs stay silent
  PASS  Network baseline: gateway MAC change, rogue DNS, proxy, capture adapter and new roots are reported once
  PASS  System snapshot comparison: new autostart/task/port flagged, updates are info, unreadable categories are not 'removed'
  PASS  Ransomware detector: mass renames to one extension, ransom notes and bulk changes alert; normal activity does not; cooldown holds
  PASS  Real-time guard: a new EICAR file in a watched folder is scanned and flagged; clean files and partial downloads are not
  PASS  App updater: release parsing, version compare, checksum lookup, verified download and tamper rejection
  PASS  Scheduler: new jobs have titles; monitor task XML is a logon trigger without time limit
  PASS  SQLite snapshots: stored per kind, newest first, pruned to the limit
  PASS  Reports v0.5: hardware, interception, system changes and real-time reports render to PDF/HTML/CSV/JSON

80 passed, 0 failed
```

## Checklist uji manual di Windows 11 (sebelum rilis)
1. `build.ps1` sukses; `AditCleaner.exe` berjalan di PC tanpa .NET terpasang.
2. Dashboard: status Defender/Firewall/antivirus sesuai Windows Security; matikan Firewall profil Public → tile merah, skor turun.
3. Quick Scan sebagai user standar dan sebagai Admin; bandingkan jumlah "Tidak diperiksa".
4. Simpan file EICAR (dari eicar.org) di Downloads → terdeteksi *Berbahaya*; Defender kemungkinan memblokir lebih dulu → muncul sebagai "BlockedBySecurityProduct".
5. Karantina → file hilang, muncul di Karantina, status *Terverifikasi*; Pulihkan → file kembali dengan timestamp asli.
6. Script Analyzer: buka script uji dari self-test; baris tersorot dan klik temuan melompat ke baris.
7. Coba karantina file di `C:\Windows\System32` yang hanya ditandai heuristik → ditolak.
8. Install/uninstall via `AditCleanerSetup.exe`; data `%LOCALAPPDATA%\AditCleaner` tetap ada.

### Tambahan v0.4.0
- [ ] Update Center: Perbarui semua → YARA Forge Core terunduh, Dashboard menunjukkan ±5.093 aturan.
- [ ] Rollback setelah dua kali update mengembalikan versi sebelumnya.
- [ ] MalwareBazaar dengan Auth-Key valid terunduh; Auth-Key salah memberi pesan 401/403 tanpa menampilkan key.
- [ ] Quick Scan pada file EICAR → terdeteksi oleh YARA (ADIT_EICAR_Test_File).
- [ ] Jadwal: simpan Quick Scan harian → muncul di Task Scheduler folder AditCleaner; "Jalankan sekarang" memunculkan notifikasi bila ada temuan; hapus jadwal menghapus task.
- [ ] Kartu Notifikasi di Dashboard hilang setelah "Tandai sudah dibaca".

### Tambahan v0.5.0
- [ ] Installer: pasang, buka dari Start Menu, uninstall (jadwal terhapus; data tetap ada kecuali dipilih).
- [ ] Real-time: nyalakan, salin file EICAR ke Downloads → notifikasi dalam beberapa detik; karantina dari daftar peringatan.
- [ ] Real-time: "Mulai otomatis saat login" → logout/login → status AKTIF.
- [ ] Ransomware: buat 25 file uji lalu ganti nama semuanya ke `.locked` dalam folder Dokumen (skrip PowerShell) → peringatan Kritis.
- [ ] Hardware Health sebagai Administrator: disk, suhu, keausan SSD terbaca; di laptop: kapasitas baterai.
- [ ] Deteksi Penyadapan: pemeriksaan pertama menyimpan acuan; pasang proxy uji → pemeriksaan kedua melaporkan perubahan proxy.
- [ ] Perubahan Sistem: snapshot, pasang program kecil, snapshot lagi → software baru (dan startup bila ada) muncul.
- [ ] Update Center → Pembaruan aplikasi dengan repositori GitHub uji yang memiliki rilis berisi SHA256SUMS.txt.

### Tambahan v0.6.0
- [ ] Reports: buat keempat laporan baru (Kesehatan Hardware, Deteksi Penyadapan, Perubahan Sistem, Perlindungan Real-time) dalam PDF dan HTML; buka dan periksa isinya.
- [ ] Update Center → Pembaruan aplikasi dari v0.5.0 terpasang ke rilis v0.6.0 di GitHub.
