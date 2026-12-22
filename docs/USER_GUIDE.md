# Panduan Pengguna — Adit Cleaner

## Dashboard
Menampilkan **skor keamanan** (0–100) beserta alasannya, sumber daya sistem secara langsung, dan status perlindungan.
Warna: **hijau** aman · **kuning** perlu diketahui · **oranye** mencurigakan · **merah** kritis · **abu-abu** tidak dapat dibaca.
Status yang tidak dapat dibaca tidak dianggap aman — jumlahnya disebutkan di bawah skor.

## Jenis scan
| Mode | Cakupan | Kapan dipakai |
|---|---|---|
| **Quick Scan** | Downloads, Desktop, Temp, folder Startup, AppData/ProgramData (2 tingkat), program yang sedang berjalan, entri autorun registry | Rutin, beberapa menit |
| **Full Scan** | Semua drive lokal & removable; menganalisis executable, script, dokumen, shortcut, arsip | Mingguan, atau setelah curiga |
| **Deep Scan** | Seperti Full Scan, tetapi **setiap** file dianalisis; opsional semua executable dikirim ke Defender | Investigasi menyeluruh |
| **Custom Scan** | Folder/file/drive pilihan Anda; semua file di target dianalisis | Flashdisk, folder unduhan tertentu |

Jalankan sebagai Administrator untuk cakupan penuh. Item yang tidak bisa dibaca muncul di tab **Tidak diperiksa** — hasil scan tidak menjamin item tersebut bersih.

## Membaca hasil
- **Vonis**: *Berbahaya* (cocok signature/hash atau Microsoft Defender) · *Mencurigakan* (beberapa indikator kuat) · *Informasi* (indikator lemah, sering juga muncul pada software sah).
- Klik temuan untuk melihat **bukti**: aturan yang terpicu, penjelasan, potongan isi file, nomor baris (untuk script), SHA-256, dan pendapat Microsoft Defender.

## Tindakan
| Tindakan | Efek |
|---|---|
| **Karantina** | Memindahkan file ke karantina terenkripsi. Bisa dipulihkan. Untuk item di dalam arsip, seluruh arsip yang dikarantina. |
| **Abaikan** | Menandai temuan sebagai sudah ditinjau; file tidak diubah. |
| **Buka lokasi** | Membuka Explorer dengan file terpilih (file tidak dibuka/dijalankan). |
| **Analisis script** | Membuka file di Script Analyzer. |
| **Hapus permanen** | Menghapus file tanpa bisa dipulihkan. Selalu meminta konfirmasi. Ditolak untuk folder Windows. |

Adit Cleaner **tidak pernah** menghapus atau mengarantina file secara otomatis, dan menolak mengarantina file di folder Windows bila deteksinya hanya heuristik.

## Script Analyzer
Pilih file script → lihat daftar temuan di kiri dan kode di kanan. Baris mencurigakan disorot; klik temuan untuk melompat ke barisnya. Script hanya dibaca sebagai teks, tidak pernah dijalankan. Payload Base64 (misalnya `powershell -enc …`) di-decode dan ikut dianalisis.

## Network Security
Menampilkan semua koneksi jaringan beserta program pemiliknya (diperbarui tiap 5 detik). Filter **Internet** menampilkan koneksi ke alamat publik; **Mendengarkan** menampilkan port yang terbuka; **Berisiko** hanya yang ditandai.
- Kolom *Tanda tangan*: *Bertanda tangan* (penerbit terverifikasi), *Windows* (file sistem), *Tanpa tanda tangan*, atau *TIDAK VALID*.
- Pilih koneksi untuk melihat **mengapa ditandai**, lalu **Buka lokasi**, **Pindai program**, atau **Hentikan proses** (selalu dengan konfirmasi; proses penting Windows tidak bisa dihentikan).
- Tab **Indikator** berisi temuan konfigurasi: proxy, DNS, file hosts, ARP spoofing.
- Adit Cleaner tidak pernah memblokir koneksi secara otomatis.
- Jalankan sebagai Administrator agar program pemilik semua koneksi bisa diketahui.

## Hacking Detection
Pilih periode (1–30 hari) lalu **Jalankan audit**. Hasilnya berupa penilaian keseluruhan dan daftar temuan dengan **bukti** (waktu, akun, IP, perintah, lokasi registry) serta rekomendasi.
- *Pengamatan* = fakta yang terlihat langsung (mis. RDP aktif). *Kemungkinan indikator* = tanda yang bisa berarti serangan tetapi juga bisa wajar (mis. banyak login gagal).
- Tab **Tidak dapat dibaca** menyebut sumber yang gagal diperiksa. Tanpa hak Administrator, event log Security dan pengecualian Defender tidak bisa dibaca.
- Audit lokal tidak bisa memastikan 100% apakah komputer pernah diretas; gunakan temuan sebagai petunjuk untuk diperiksa.

## Privacy Audit
Menampilkan pengaturan privasi & keamanan dengan nilai saat ini, tingkat risiko, dan rekomendasinya. Tab kedua berisi aplikasi yang punya izin kamera, mikrofon, dan lokasi beserta waktu terakhir dipakai. Tombol pintasan membuka halaman Settings Windows yang terkait. Adit Cleaner hanya membaca pengaturan; pengubahan dilakukan lewat Settings Windows.

## Junk Cleaner
1. Saat halaman dibuka, semua kategori langsung dipindai (tanpa menghapus).
2. Klik kategori untuk melihat **pratinjau** 500 file terbesar beserta lokasinya.
3. Centang kategori yang ingin dibersihkan, lalu klik **Bersihkan** dan konfirmasi.
- File sementara di bawah 24 jam, dokumen/foto/video, folder Documents/Desktop, profil/password/cookie browser, dan restore point tidak pernah dihapus.
- File yang sedang dipakai dilewati. Tutup browser agar cache-nya ikut bersih.
- Kategori bertanda *Perlu hak Administrator* aktif setelah *Mulai ulang sebagai Admin*.

## Startup & Performance
- **Rekomendasi**: ruang disk, RAM, program ber-CPU tinggi, jumlah program startup, lama sejak restart.
- **Startup apps**: aktif/nonaktifkan program startup (sama seperti Task Manager — program tidak dihapus).
- **Proses**: 80 proses teratas; bisa dihentikan dengan konfirmasi (proses penting Windows ditolak).
- **Service**: hanya baca.

## Software Manager
Daftar semua aplikasi terpasang dengan filter *Perlu perhatian*, *Berpotensi tidak diinginkan*, *Usang / rentan*, dan *Duplikat*. **Uninstall…** menjalankan uninstaller resmi program setelah konfirmasi. Status versi berdasarkan daftar bawaan (tanpa cek online); penerbit yang tidak dikenal tidak dianggap malware.

## Reports
Pilih jenis laporan dan format (PDF, HTML, CSV, JSON), lalu **Buat laporan…** dan pilih lokasi penyimpanan. Laporan scan memakai hasil scan terakhir; laporan jaringan, software, sistem, dan privasi diambil saat itu juga; laporan peretasan memakai audit terakhir (atau menjalankannya bila belum ada).

## Karantina
Daftar file yang dikarantina beserta alasan, lokasi asal, dan status integritas.
- **Pulihkan**: hash diverifikasi dulu; bila lokasi asal sudah berisi file lain, file dipulihkan dengan nama `… (restored).ext`.
- **Hapus permanen**: menghapus data karantina.
- Catatan yang dimodifikasi pihak lain ditandai *RUSAK* dan tidak dapat dipulihkan.

## Informasi Sistem
OS, build, aktivasi, perangkat keras, disk & kesehatannya, baterai, identitas perangkat, dan daftar driver (perangkat bermasalah di atas). Nilai yang tidak tersedia di perangkat Anda ditampilkan sebagai *Tidak tersedia*.

## Lisensi (Professional & VVIP)
Buka halaman **Lisensi**. Masuk dengan akun pembelian Anda, atau isi email dan kata sandi lalu tekan **Daftar akun baru**. Masukkan **ID lisensi**, lalu **Aktifkan**. Satu lisensi aktif di satu perangkat; untuk pindah perangkat gunakan **Lepaskan dari perangkat ini** atau ajukan penggantian (disetujui admin). Status, sisa hari, dan masa tenggang offline 72 jam ditampilkan di halaman ini dan di Dashboard.

Fitur yang memerlukan lisensi: Perlindungan Real-time, Jadwal, Update Center, Hardware Health, Deteksi Penyadapan, dan Perubahan Sistem (termasuk laporannya). Fitur lain tetap gratis.

Lisensi divalidasi otomatis selama komputer tersambung internet. Sesi akun berlaku 30 hari; setelah itu masuk kembali di halaman Lisensi agar validasi berlanjut.

## Perlindungan Real-time
Tekan **Nyalakan** untuk menjalankan monitor di latar belakang. Monitor tetap berjalan walau jendela Adit Cleaner ditutup. **Mulai otomatis saat login** membuat task `RealtimeMonitor` di Task Scheduler, berjalan tanpa hak Administrator.
- File baru di Downloads, Desktop dan Startup diperiksa setelah selesai ditulis. Unduhan yang belum selesai (`.crdownload`, `.part`) baru diperiksa setelah browser mengganti namanya.
- Dokumen, Gambar, Video, Musik dan Desktop dipantau untuk pola ransomware.
- Peringatan muncul sebagai notifikasi Windows dan di daftar **Peringatan terbaru**. Pilih peringatan file lalu **Karantina file terpilih**: file diperiksa ulang dulu, lalu Anda diminta konfirmasi.
- Monitor tidak dapat memblokir program yang sedang berjalan. Untuk pencegahan ransomware, aktifkan *Controlled folder access* lewat tombol **Buka perlindungan ransomware Windows**.

## Hardware Health
Menampilkan kondisi disk, suhu dan baterai. Jalankan sebagai Administrator untuk data SMART, keausan dan suhu disk yang lengkap. Data yang tidak tersedia di komputer Anda tercantum di tab **Tidak tersedia**; Adit Cleaner tidak menebaknya. Riwayat baterai terbentuk dari pemeriksaan harian, jadi jadwalkan **Hardware Health** di halaman Jadwal.

## Deteksi Penyadapan
Pemeriksaan pertama menyimpan kondisi jaringan sebagai acuan. Pemeriksaan berikutnya, baik manual, terjadwal, maupun oleh monitor real-time tiap 15 menit, melaporkan perubahan: MAC router berubah, DNS ke server publik tak dikenal, proxy baru, adapter penangkap paket, atau sertifikat root baru. Tab **Sertifikat root** menandai sertifikat alat penyadap HTTPS, sertifikat berbahaya yang dikenal, dan sertifikat tidak dikenal. Adit Cleaner tidak menghapus sertifikat; gunakan `certmgr.msc` bila Anda yakin.

## Perubahan Sistem
**Ambil snapshot & bandingkan** mencatat startup, software, port TCP terbuka, layanan, task terjadwal dan sertifikat root, lalu menampilkan apa yang baru, berubah atau hilang. Anda juga bisa membandingkan dengan snapshot yang lebih lama lewat pilihan **Bandingkan snapshot terbaru dengan**.

## Pembaruan aplikasi
Di **Update Center → Pembaruan aplikasi**, isi repositori GitHub rilis Anda (`pemilik/nama`). Adit Cleaner mengunduh installer hanya bila SHA-256-nya cocok dengan `SHA256SUMS.txt`, menolak installer dengan tanda tangan rusak, dan meminta konfirmasi untuk installer tanpa tanda tangan.

## Update Center
Centang sumber yang ingin dipakai lalu **Simpan pengaturan**, kemudian **Perbarui semua sekarang**. YARA Forge Core aktif secara bawaan (±5.000 aturan, unduhan ±1–3 MB). Untuk MalwareBazaar, daftar gratis di auth.abuse.ch, salin Auth-Key ke kolomnya lalu **Simpan Auth-Key** (disimpan terenkripsi untuk akun Windows Anda). Jika versi baru bermasalah, tekan **Kembalikan versi sebelumnya**. Penerbit sumber-sumber ini tidak menandatangani filenya; Adit Cleaner menjamin integritas lewat HTTPS, pencatatan SHA-256, dan validasi isi sebelum dipakai.

## Jadwal
Untuk setiap tugas pilih frekuensi (harian/mingguan), hari, jam, lalu **Simpan jadwal** (ada konfirmasi). Task dibuat di Task Scheduler folder *AditCleaner* dan menjalankan `AditCleaner.exe --scheduled <tugas>` tanpa membuka jendela. Hasil muncul sebagai notifikasi Windows (hanya bila ada temuan atau kegagalan) dan di kartu **Notifikasi** di Dashboard. "Hak tertinggi" hanya bisa dipilih saat aplikasi dibuka sebagai Administrator. Jika Anda memindahkan AditCleaner.exe, simpan ulang jadwalnya.

## Pengaturan
Inspeksi arsip, batas ukuran analisis, jumlah thread, second opinion Defender, cek konektivitas, backup & cek integritas database, folder log/data.

## Batasan penting
Tidak ada antivirus yang mendeteksi 100% malware. Database signature Adit Cleaner masih kecil; Microsoft Defender tetap menjadi perlindungan utama Anda terhadap malware yang dikenal. Adit Cleaner melengkapinya dengan analisis heuristik, analisis script, dan bukti yang transparan.
