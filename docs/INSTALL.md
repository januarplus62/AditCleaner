# Panduan Build & Instalasi

## A. Untuk pengguna akhir

### Installer (disarankan)
1. Jalankan `AditCleanerSetup.exe`. Karena belum ditandatangani, Windows SmartScreen bisa menampilkan "Windows protected your PC". Pilih **More info → Run anyway** (lihat [CODE_SIGNING.md](CODE_SIGNING.md)).
2. Ikuti wizard. Instalasi ke `C:\Program Files\Adit Cleaner` butuh hak Administrator.
3. Buka **Adit Cleaner** dari Start Menu (atau shortcut Desktop bila dipilih).
4. Bila sebelumnya Anda membuat **Jadwal** atau **mulai otomatis real-time** dari versi portabel, buka halaman tersebut dan simpan ulang agar task menunjuk ke lokasi baru.

Uninstall lewat **Settings → Apps → Installed apps → Adit Cleaner**. Di wizard uninstall Anda bisa memilih:
- **Hapus jadwal & perlindungan real-time** (aktif bawaan): menghapus task di Task Scheduler folder `\AditCleaner`.
- **Hapus juga data saya** (tidak aktif bawaan): menghapus `%LOCALAPPDATA%\AditCleaner`, termasuk karantina.

Instal senyap: `AditCleanerSetup.exe /S`. Uninstall senyap: `"C:\Program Files\Adit Cleaner\Uninstall.exe" /S`.

### Versi portabel
`AditCleaner.exe` bisa dijalankan langsung asalkan folder `rules\` (termasuk `rules\yara\`) dan `questpdf_fonts_lato.br` berada di samping exe.

Data aplikasi ada di `%LOCALAPPDATA%\AditCleaner\` (database, log, backup, karantina, aturan yang diunduh).

## B. Build dari source

### Tanpa menginstal apa pun: GitHub Actions
1. Buat repository GitHub (boleh private) dan push source code ini.
2. Tab **Actions** → workflow **build** berjalan otomatis. Hasilnya (installer, zip portabel, SHA256SUMS.txt) ada di bagian **Artifacts** run tersebut.
3. Untuk rilis resmi, buat tag yang sama dengan versi di `Directory.Build.props`:
   ```
   git tag v0.6.0
   git push origin v0.6.0
   ```
   Workflow membuat **GitHub Release** berisi `AditCleanerSetup-0.6.0.exe`, `AditCleaner_v0.6.0_win-x64.zip`, dan `SHA256SUMS.txt`.
4. Di Adit Cleaner → **Update Center → Pembaruan aplikasi**, isi `pemilik/nama-repo` Anda. Aplikasi akan menemukan rilis baru, memverifikasi SHA-256, lalu menawarkan pemasangan.

### Di Windows
Prasyarat: [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0), dan opsional [NSIS 3](https://nsis.sourceforge.io) (`winget install NSIS.NSIS`) untuk installer.
```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```
Skrip ini menjalankan build, self-test (berhenti jika gagal), `dotnet publish` self-contained single-file, lalu NSIS ke `dist\AditCleanerSetup.exe`.

### Di Linux/macOS (cross-compile)
```bash
dotnet build AditCleaner.sln -c Release
dotnet run -c Release --project tests/AditCleaner.SelfTest
dotnet publish src/AditCleaner.App/AditCleaner.App.csproj -c Release -r win-x64 -o publish
mkdir -p dist && makensis -DVERSION=0.6.0 installer/AditCleaner.nsi
```

### Catatan Microsoft Defender saat build
Self-test membuat file EICAR sementara di folder Temp. Defender bisa memblokirnya, dan itu normal. Jika tes EICAR gagal karena itu, jalankan self-test di folder yang dikecualikan sementara.
