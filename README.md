# ADIT CLEANER — Professional System Security & Optimization

Aplikasi desktop Windows 11 (C# / .NET 10 / WPF) yang menggabungkan pemindai malware, analis script, karantina aman, dashboard keamanan, dan informasi sistem.

> **Status: v0.3.0 — semua modul utama: scan, Network Security, Hacking Detection, Privacy Audit, Junk Cleaner, Startup & Performance, Software Manager, Reports.**
> Seluruh solusi ter-compile; 83/83 self-test lulus (termasuk YARA-X dengan 5.088 aturan YARA Forge asli dan monitor real-time pada file sungguhan). v0.1–v0.5 sudah dicoba di Windows 11; laporan baru v0.6.0 belum — lihat [Status verifikasi](#status-verifikasi).

## Fitur yang sudah ada

| Modul | Isi |
|---|---|
| **Dashboard** | Skor keamanan 0–100 dari data nyata, CPU/RAM/disk/jaringan langsung, status antivirus (Security Center), Microsoft Defender, Firewall, kesehatan disk, aktivasi Windows, uptime, jam & tanggal, jumlah ancaman/karantina/script mencurigakan |
| **Quick / Full / Deep / Custom Scan** | Multi-thread, dapat dibatalkan, progres langsung, laporan cakupan yang jujur (item yang tidak bisa diperiksa selalu dilaporkan) |
| **Deteksi** | SHA-256 + signature pola byte, heuristik statis (PE, LNK, PDF, Office macro, nama file menyamar), 48 aturan script + deteksi obfuskasi + decode payload Base64, second opinion Microsoft Defender (MpCmdRun) |
| **Arsip** | ZIP/JAR/DOCX/XLSX dll., bersarang hingga 3 tingkat, batas anti zip-bomb, dibaca di memori (tanpa ekstraksi ke disk). RAR/7z/ISO dilaporkan sebagai *tidak diperiksa* |
| **Script Analyzer** | PowerShell, JS, VBS, Batch, Python, PHP, HTML/HTA/WSF — viewer kode read-only dengan baris mencurigakan disorot, penjelasan dan rekomendasi per temuan |
| **Karantina** | File di-obfuscate (tidak bisa dijalankan), catatan ditandatangani HMAC (kunci dilindungi DPAPI), verifikasi SHA-256 sebelum restore, transaksi copy-verify-delete dengan rollback, menolak file sistem Windows bila deteksi hanya heuristik |
| **Network Security Monitor** | Koneksi TCP/UDP (IPv4/IPv6) per program + PID + tanda tangan digital, port yang mendengarkan, adapter/IP/gateway/DNS/MAC, proxy, file hosts, tabel ARP. Menandai interpreter (PowerShell, mshta, …) yang terhubung ke internet, software remote access, program dari Temp/Downloads, port backdoor/Tor, RDP/VNC terbuka, proxy/DNS/hosts mencurigakan, dan indikasi ARP spoofing. Tindakan: buka lokasi, pindai program, hentikan proses (dengan konfirmasi; proses penting Windows ditolak) |
| **Hacking Detection** | Audit 1–30 hari: login gagal/berhasil (brute-force, login dari IP internet, RDP), akun baru, penambahan ke grup Administrators, log yang dihapus, service/task baru, deteksi & pematian Defender, akun Administrator/Guest aktif, akun tanpa password, RDP tanpa NLA, Remote Assistance, software remote access, service/task/autostart mencurigakan (Run, Winlogon, IFEO, AppInit_DLLs), pengecualian Defender berbahaya, firewall mati, plus koneksi jaringan. Penilaian Aman/Rendah/Sedang/Tinggi/Kritis dengan bukti, dan daftar sumber yang tidak dapat dibaca |
| **Privacy Audit** | Izin kamera/mikrofon/lokasi per aplikasi (termasuk program desktop yang baru memakainya), telemetri, Advertising ID, kunci layar, akun tanpa password, UAC, SmartScreen, Defender (real-time, cloud, PUA, Tamper Protection, anti-ransomware), firewall, BitLocker. Tidak pernah membaca password/cookie/token |
| **Junk Cleaner** | 8 kategori: Temp pengguna & Windows (>24 jam), Recycle Bin, cache browser (Chrome/Edge/Brave/Vivaldi/Firefox — hanya cache), crash dump & WER, thumbnail cache, unduhan Windows Update, log lama. Pratinjau file, ukuran per kategori, konfirmasi; dokumen/foto, profil browser, folder Documents/Desktop dan restore point tidak disentuh; file yang berubah sejak dipindai dilewati |
| **Startup & Performance** | Program startup (Run + folder Startup) dengan penerbit, tanda tangan dan risiko; aktif/nonaktif memakai mekanisme Task Manager (reversibel); proses teratas CPU/RAM dengan hentikan proses; daftar service (hanya baca); rekomendasi performa |
| **Software Manager** | Inventaris aplikasi (64/32-bit/per pengguna), tanda tangan program, PUP/adware & activator ilegal, software end-of-life/rentan (Flash, QuickTime, Java 6/7, WinRAR < 6.23, 7-Zip < 24.09, …), versi ganda, uninstall resmi dengan konfirmasi |
| **Reports** | 10 jenis laporan (scan, malware, script, jaringan, peretasan, sniffing, software, kesehatan sistem, pembersihan, privasi) dalam PDF, HTML, CSV dan JSON |
| **Informasi Sistem** | OS, build, aktivasi, CPU, RAM, GPU, BIOS, motherboard, disk (SSD/HDD, kesehatan), partisi, baterai, UUID, driver + perangkat bermasalah |
| **Database & log** | SQLite (riwayat scan, deteksi, karantina, audit trail, pengaturan, + tabel untuk fase berikutnya), log JSON dengan rotasi, backup harian otomatis, cek integritas |

Belum ada (peta jalan di menu *Tentang*): Update Center, Sniffing Detection lanjutan, Real-time & Ransomware protection, Hardware Health (SMART/suhu).

## Build cepat

Tanpa alat apa pun: push ke GitHub, dan workflow Actions membuat installer (lihat [docs/INSTALL.md](docs/INSTALL.md)). Di Windows 11:

```powershell
# Butuh .NET 10 SDK; NSIS 3 opsional untuk installer
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Hasil: `publish\AditCleaner.exe` (self-contained, tanpa perlu install .NET) dan `dist\AditCleanerSetup.exe`.
Detail di [docs/INSTALL.md](docs/INSTALL.md). Alternatif tanpa PC dev: push ke GitHub — workflow `.github/workflows/build.yml` mem-build keduanya di runner Windows.

### Baru di v0.7.0
- **Lisensi Professional & VVIP (klien)**: halaman **Lisensi** untuk masuk dengan akun pembelian, mengaktifkan ID lisensi di perangkat ini (satu perangkat aktif), melihat status, sisa hari, dan masa tenggang offline, plus melepaskan/meminta penggantian perangkat.
- Token entitlement **Ed25519** diverifikasi secara lokal; masa tenggang offline 72 jam dan deteksi clock rollback berjalan tanpa internet. ID perangkat & token disimpan terenkripsi (DPAPI).
- **Fitur premium** (memerlukan lisensi aktif): Perlindungan Real-time, Jadwal, Update Center, Hardware Health, Deteksi Penyadapan, dan Perubahan Sistem. Scan, karantina, audit, pembersih dan modul lain tetap gratis. Tanpa lisensi, monitor yang sedang berjalan berhenti dengan notifikasi; jadwal lama tetap bisa dihapus.
- **Validasi otomatis** di latar belakang (paling cepat tiap 12 jam) oleh aplikasi dan monitor, jadi masa tenggang 72 jam hanya terpakai saat benar-benar offline. Akun baru bisa didaftarkan dari halaman Lisensi.
- Tanda manipulasi lisensi (token diubah, token milik perangkat lain, jam sistem dimundurkan) dilaporkan ke server, maksimal sekali sehari per jenis. Yang dikirim hanya jenis kejadian, ID lisensi, ID instalasi acak dan versi aplikasi.
- Alamat server dan kunci publiknya ditanam di `TrustedKeys.cs`, jadi lisensi selalu berlaku. Backend-nya ada di repo privat **AditCleaner-Server**.

### Baru di v0.6.0
- **Laporan untuk modul baru** (PDF, HTML, CSV, JSON): Kesehatan Hardware (disk, SMART, suhu, baterai dan riwayatnya), Deteksi Penyadapan (perubahan gateway/DNS/proxy/adapter dan daftar sertifikat root), Perubahan Sistem, dan Perlindungan Real-time (status, folder, peringatan 30 hari).
- Laporan Penyadapan dan Perubahan Sistem memakai dua pemeriksaan terakhir yang tersimpan, sehingga membuat laporan tidak "menghabiskan" perubahan yang belum Anda lihat.
- Sertifikat root yang baru muncul tidak lagi dilaporkan dua kali (sebagai perubahan dan sebagai temuan audit).

### Baru di v0.5.0
- **Perlindungan Real-time**: file baru di Downloads, Desktop dan folder Startup langsung diperiksa (YARA, hash, signature, heuristik, opsional Defender). Perubahan file massal dipantau untuk pola ransomware: rename massal ke ekstensi baru, catatan tebusan, dan perubahan ratusan file. Monitor berjalan di latar belakang (`--monitor`), bisa dimulai otomatis saat login, dan hanya memberi peringatan tanpa menghapus apa pun.
- **Hardware Health**: status disk Windows, SMART (prediksi kerusakan, sektor rusak), suhu, keausan SSD, jam pakai, suhu CPU (zona ACPI) dan GPU NVIDIA, kapasitas baterai beserta riwayat dan grafiknya.
- **Deteksi Penyadapan**: perubahan MAC gateway (ARP spoofing), DNS, proxy dan adapter baru (mis. Npcap) dibandingkan dari waktu ke waktu, plus audit sertifikat root (Fiddler/mitmproxy/Burp, Superfish dan sejenisnya, root tidak dikenal).
- **Perubahan Sistem**: snapshot startup, software, port TCP terbuka, layanan, task terjadwal dan sertifikat root, lalu dibandingkan dengan snapshot sebelumnya.
- **Jadwal baru**: Deteksi penyadapan, Perbandingan sistem, Hardware Health.
- **Pembaruan aplikasi**: memeriksa GitHub Releases milik Anda, memverifikasi SHA-256 dan tanda tangan digital, lalu memasang setelah Anda setujui.
- **Installer** `AditCleanerSetup.exe` (NSIS) dengan Start Menu, shortcut Desktop, uninstaller, dan opsi menghapus jadwal saat uninstall. Workflow GitHub Actions membuat installer dan rilis tanpa perlu alat apa pun di PC Anda. Lihat [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md).

### Baru di v0.4.0
- **Update Center** — unduh aturan YARA dari YARA Forge (core/extended, ±5.000 aturan) dan database hash MalwareBazaar (butuh Auth-Key gratis, disimpan terenkripsi DPAPI). Hanya HTTPS, isi divalidasi (aturan harus ter-compile, hash harus valid) sebelum aktif, riwayat versi, rollback.
- **Mesin YARA-X** terintegrasi di semua scan; aturan dengan skor ≥70 dianggap deteksi pasti, di bawahnya hanya indikator.
- **Jadwal** — Quick/Full Scan, Audit Keamanan, Analisis Junk, dan Update terjadwal lewat Windows Task Scheduler (harian/mingguan), hasil dikirim sebagai notifikasi Windows + kartu notifikasi di Dashboard. Tidak ada yang dihapus/dikarantina otomatis.

## Struktur

```
AditCleaner.sln
├─ src/AditCleaner.Core      Engine (hanya BCL .NET, lintas-OS, teruji): scanner, detektor, script analyzer, arsip, karantina, Defender, logger
├─ src/AditCleaner.Data      SQLite (Microsoft.Data.Sqlite): skema, riwayat, audit, pengaturan, backup
├─ src/AditCleaner.Windows   WMI (System.Management): info sistem, Security Center, Defender, Firewall, driver
├─ src/AditCleaner.Reports   Laporan PDF (QuestPDF, lisensi Community), HTML, CSV, JSON
├─ src/AditCleaner.App       WPF + MVVM: UI, tema gelap navy/cyan, ikon & splash
├─ tests/AditCleaner.SelfTest  83 tes (EICAR, script, arsip, karantina, YARA, update, real-time, hardware, jaringan, …)
├─ rules/signatures.json     Database signature (pola base64 agar file ini tidak ditandai AV lain)
├─ installer/AditCleaner.nsi Installer NSIS
└─ docs/                     INSTALL, USER_GUIDE, DEVELOPER (arsitektur + skema DB), TEST_REPORT
```

## Prinsip keamanan

- Tidak pernah menjalankan file yang dipindai; file dibuka read-only.
- Tidak pernah menghapus/karantina otomatis — semua tindakan destruktif butuh konfirmasi.
- Heuristik tidak pernah memvonis "Berbahaya"; hanya signature/hash/Defender yang bisa.
- Tidak mematikan atau mengubah Microsoft Defender / Firewall; Defender dipanggil dengan `-DisableRemediation`.
- Least privilege: berjalan sebagai pengguna standar (`asInvoker`), tombol "Mulai ulang sebagai Admin" untuk cakupan penuh.
- Lokal: tidak ada unggahan file atau telemetri. Akses jaringan hanya untuk cek konektivitas (bisa dimatikan), unduhan aturan dari sumber Update Center yang Anda aktifkan, dan pemeriksaan GitHub Releases bila Anda mengisi repositorinya.
- Perlindungan real-time dan semua jadwal hanya memeriksa dan memberi tahu; tidak ada penghapusan atau karantina otomatis.

## Status verifikasi

| Bagian | Status |
|---|---|
| Self-test (83, termasuk lisensi, YARA-X, Update Center, monitor real-time, pembaruan aplikasi) | ✅ Lulus semua (.NET SDK 10.0.116) |
| Seluruh solusi (6 proyek + XAML) | ✅ Build Release 0 error, 0 warning |
| `AditCleaner.exe` + `AditCleanerSetup.exe` v0.6.0 | ✅ Dibuat (`dotnet publish` + NSIS 3.09) |
| v0.1–v0.5 di Windows 11 | ✅ Dicoba pengguna, berjalan |
| Laporan baru v0.6.0 di Windows 11 | ❌ Belum diuji di Windows |
| Lisensi v0.7.0: pustaka klien terhadap server asli | ✅ Lulus (server + PostgreSQL uji) |
| Lisensi v0.7.0: halaman Lisensi, penguncian fitur, monitor di Windows 11 | ❌ Belum diuji di Windows |

Komponen pihak ketiga: YARA-X (BSD-3) melalui YaraXSharp (MIT), Microsoft.Data.Sqlite, System.Management, System.Diagnostics.EventLog, System.ServiceProcess.ServiceController (MIT), QuestPDF (lisensi Community — gratis untuk individu dan organisasi dengan pendapatan < USD 1 juta/tahun).

Lihat [docs/TEST_REPORT.md](docs/TEST_REPORT.md).
