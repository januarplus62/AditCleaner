# Panduan Tanda Tangan Digital (Code Signing) & SmartScreen

## Ringkasnya dulu (penting)

- **Tanpa tanda tangan**, Windows menampilkan "Windows protected your PC / Publisher: Unknown publisher". Pengguna masih bisa menjalankannya lewat **More info → Run anyway**.
- **Dengan tanda tangan**, nama penerbit Anda tampil dan file terlindung dari modifikasi (Windows mendeteksi bila file diubah).
- **Tetapi**: sejak 2024 tidak ada jenis sertifikat yang langsung menghilangkan peringatan SmartScreen, termasuk sertifikat EV. Peringatan hilang setelah file/penerbit Anda membangun *reputasi* (cukup banyak orang mengunduh dan menjalankannya tanpa masalah). Jangan membayar mahal untuk EV hanya demi SmartScreen.
- Reputasi melekat pada identitas penerbit dan hash file, jadi pakai **satu sertifikat yang sama** untuk semua versi.

## Pilihan sertifikat

| Pilihan | Cocok untuk | Catatan |
|---|---|---|
| **Azure Artifact Signing** (dulu *Trusted Signing*) | Organisasi/individu di wilayah yang didukung | Layanan Microsoft, ±USD 9,99/bulan (Basic). Ketersediaan validasi identitas dibatasi per negara. Cek di portal Azure apakah identitas Indonesia sudah bisa didaftarkan. |
| **Sertifikat OV dari CA** (Sectigo, DigiCert, GlobalSign, SSL.com, Certum, dll.) | Individu & perusahaan di Indonesia | Sejak 2023 kunci privat wajib disimpan di token USB/HSM atau HSM cloud milik CA (misalnya SSL.com eSigner, Certum SimplySign). Tidak lagi berupa file .pfx biasa. Beberapa CA punya paket murah untuk pengembang open-source. |
| **Sertifikat EV** | Driver kernel/portal Hardware Dev Center | Untuk SmartScreen tidak lebih baik dari OV. |
| **Self-signed** | Hanya komputer Anda sendiri / uji coba | Tidak dipercaya komputer lain dan tidak menghilangkan SmartScreen. Perlu memasang sertifikatnya sebagai Trusted Publisher secara manual. |

## Cara menandatangani

### A. Otomatis di GitHub Actions (file .pfx)
Bila CA Anda memberi file `.pfx` (sertifikat lama atau self-signed untuk uji):
1. Ubah file menjadi base64: `certutil -encode sign.pfx sign.b64` (lalu buang baris BEGIN/END), atau di PowerShell `[Convert]::ToBase64String([IO.File]::ReadAllBytes("sign.pfx"))`.
2. Di repository GitHub → **Settings → Secrets and variables → Actions**, buat secret `SIGN_PFX_BASE64` (isi base64) dan `SIGN_PFX_PASSWORD`.
3. Push. Workflow `.github/workflows/build.yml` otomatis menandatangani `AditCleaner.exe` **sebelum** dikemas ke installer, lalu menandatangani `AditCleanerSetup.exe`, keduanya dengan timestamp.

### B. Token USB / HSM cloud (sertifikat OV baru)
Kunci tidak bisa diekspor, jadi tanda tangan dilakukan dengan alat dari CA:
- **Token USB**: di Windows Anda, setelah `build.ps1`:
  ```powershell
  signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a publish\AditCleaner.exe
  # lalu buat ulang installer agar berisi exe bertanda tangan:
  & "C:\Program Files (x86)\NSIS\makensis.exe" -DVERSION=0.6.0 installer\AditCleaner.nsi
  signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a dist\AditCleanerSetup.exe
  ```
  `signtool` ada di Windows SDK.
- **HSM cloud** (eSigner, SimplySign, dll.): CA menyediakan CLI/GitHub Action sendiri. Ganti dua langkah "Sign … (optional)" di workflow dengan perintah CA tersebut, dengan urutan yang sama: exe dulu, lalu installer.

### C. Azure Artifact Signing
Gunakan action resmi Microsoft (`azure/artifact-signing-action`) pada runner `windows-latest`, dengan urutan yang sama: exe → buat installer → installer. Ikuti dokumentasi Microsoft untuk membuat *Artifact Signing account*, validasi identitas, dan *certificate profile*.

## Memeriksa hasilnya
- Klik kanan file → **Properties → Digital Signatures**: harus ada tanda tangan dengan timestamp.
- PowerShell: `Get-AuthenticodeSignature .\AditCleanerSetup.exe` → `Status: Valid`.
- Adit Cleaner sendiri memeriksa tanda tangan installer saat **Update Center → Pembaruan aplikasi**. Installer dengan tanda tangan rusak ditolak, sedangkan installer tanpa tanda tangan hanya dijalankan setelah Anda konfirmasi.

## Mempercepat reputasi SmartScreen
- Tandatangani setiap rilis dengan sertifikat yang sama.
- Jangan mengubah file setelah ditandatangani.
- Bila ada laporan positif palsu, kirim file ke Microsoft Security Intelligence (submission portal) sebagai "incorrectly detected / unrecognized app".
- Distribusi yang konsisten dari satu alamat (GitHub Releases) membantu reputasi terbangun.
