# Penyimpanan Universal Memory 2B

Basis main `5055f7d`. Kontrak [2A](MEMORY-2A.md) tetap berlaku. [Kriteria B-01 sampai B-06](SLICE-2.md) membatasi tahap ini pada lapisan data Rust. [Laporan pengujian](SLICE-2B-TEST-REPORT.md) memisahkan bukti lokal dari pekerjaan yang belum dilakukan.

## Aktivasi dan kompatibilitas

Instalasi baru tetap memulai dengan 0001, tujuh tabel dan bootstrap Axell. Aktivasi 0002 bersifat eksplisit dan hanya melalui Core Rust. Tidak ada migrasi otomatis saat menjalankan CLI atau daemon. Tidak ada endpoint memori, pencarian, SDK, adaptor, koneksi model atau perubahan biaya. Tidak ada dependensi baru pada aplikasi AI. Fitur backup diaktifkan pada rusqlite yang sudah terkunci.

1. Gunakan lokasi lokal privat dengan ACL OS terbatas. Hentikan daemon. Core memanggil `database::activate_memory(&config, &owner)`. Mutex instance dan BEGIN IMMEDIATE menolak persaingan writer. Mode WAL dan synchronous FULL diatur di luar transaksi. Periksa riwayat migrasi, integritas, FK, audit dan identitas Owner. Pemeriksaan kapasitas menganggarkan tiga kali ukuran logis database ditambah 8 MiB.
2. SQLite Backup API menyalin snapshot dari reader terpisah saat writer memegang reservasi. Verifikasi file baru dan pulihkan ke database terpisah di memori. Bandingkan fingerprint nilai bertipe dari tabel lama, termasuk ID dan hash. Fungsi mengembalikan lokasi backup versi 1 setelah aktivasi sukses. Lindungi backup setara dengan database aktif.
3. Terapkan [0002](migrations/0002_memory.sql) tanpa mengubah 0001. Bandingkan seluruh tabel lama sebelum menambahkan baris versi dan peristiwa audit. Verifikasi DDL terhadap SQLite referensi berurutan, checksum, FK, audit dan katalog sebelum commit serta saat membuka ulang. Checksum 0001 menerima LF dan CRLF. Untuk 0002 gunakan LF kanonis.
4. Kegagalan sebelum commit membatalkan transaksi. Jika hasil commit meragukan, hentikan akses dan buka ulang melalui jalur verifikasi. Jangan mengulangi mutasi secara buta. Jangan memakai binary versi 1 pada data versi 2. Jangan menimpa lokasi aktif atau menjalankan downgrade.

## Struktur data

Versi 2 memiliki 18 tabel aplikasi. Tujuh tabel lama dipertahankan sepenuhnya.

| Tabel tambahan | Tanggung jawab |
|---|---|
| memory_catalog | Owner, penghitung generasi dan epoch kebijakan |
| memory_projects, memory_bindings | Registrasi proyek saat enrollment, ikatan aktor, Client dan proyek, rute serta hash kedua bukti |
| memory_spaces, memory_sources | Namespace dan kelas unik, pemilik, epoch, daftar sumber per proyek |
| memory_grants | Aturan per binding, ruang, objek opsional, operasi, efek dan batas waktu |
| memory_entries, memory_revisions | Kepala entri, status efektif, tenggat, induk dalam entri sama, urutan unik dan metadata provenance imutabel |
| memory_content | Isi per revisi yang bisa dipurge |
| memory_receipts, memory_tombstones | Deduplikasi operasi append dan bukti pencabutan atau purge tanpa badan respons |

ID disimpan sebagai UUID. Nilai bertipe menggunakan JSON internal. Kolom konteks, jenis, kelas, bukti dan masa berlaku pada metadata revisi mengikuti kontrak Rust. Perubahan encoding membutuhkan migrasi berikutnya. FK komposit menolak kepala atau induk lintas entri. Trigger mencegah perubahan revisi, receipt, tombstone dan pembaruan langsung isi. Indeks hanya untuk metadata. Tidak ada indeks isi.

## Jalur keputusan

- Core tepercaya memanggil `WriterHandle::memory(Operation)`. Satu thread writer memproses antrean Tokio bersama operasi Slice 1. Tidak ada SQLite untuk Client atau plugin. Operasi baru membaca ulang kebijakan dan kedua bukti di bawah BEGIN IMMEDIATE, tanpa menggunakan snapshot dari reader lain. Penyesuaian Policy khusus writer tidak tersedia lewat konstruktor publik 2A.
- Configure memerlukan autentikasi Owner. Enrollment juga memerlukan token aktor. Client menerima satu token acak. Rotasi binding menghilangkan aturan binding lama. Rotasi token atau disable akun pada 0002 mencabut semua binding akun, menaikkan epoch dan mencatat tombstone dalam transaksi identitas yang sama. DENY mengalahkan ALLOW. Penetapan ulang ALLOW mengganti expiry, DENY mempertahankan batas terpanjang. Withdraw hanya menarik ALLOW.
- Append memerlukan Write, sumber sah, klasifikasi dan batas waktu. Usulan Agent tetap Proposed. Input eksplisit Owner menjadi aktif. Koreksi Owner memerlukan ID dasar aktif, Read dan Update. Kunci retry unik per aktor, ruang dan operasi, sesuai spesifikasi 2B. Dua Client milik aktor yang sama perlu memakai kunci berbeda untuk mutasi independen. Replay kunci sama mengharuskan otorisasi ulang, digest dan kepala yang sama. Digest memasukkan binding dan parameter. Operasi lain belum mempunyai protokol idempotensi layanan.
- Read memeriksa status, tenggat dan Read untuk tampilan lokal. Riwayat juga memerlukan History. Client Forwarding tidak mendapat isi lokal. Persetujuan sensitif memerlukan bukti terpisah Owner yang hanya ditangani Core dan menghasilkan Approval sekali pakai dalam transaksi. Jangan memberikan token Owner kepada Client. API ini tidak mengirimkan ekspor.
- Retire mengharuskan persetujuan Owner terikat ID dasar serta Admin untuk membatasi visibilitas atau Delete untuk purge. Transisi ke archived atau revoked dapat dilakukan setelah kedaluwarsa tanpa mengembalikan isi. Purge menghilangkan badan seluruh revisi, mempertahankan metadata dan bukti minimum. Tidak ada penghapusan otomatis, pemusnahan fisik WAL atau rotasi backup otomatis.
- Semua teks berupa UntrustedText. Filter menolak pola kredensial, rangkaian panjang yang menyerupai token dan referensi .env. Pemeriksaan pola dapat salah menolak atau melewatkan data tersamarkan. Core wajib menolak sumber mentah dan klasifikasi meragukan sebelum memanggil storage. Tidak ada eksekusi perintah dari isi.
- Perubahan, receipt dan audit sukses berada dalam satu transaksi. Penolakan mengembalikan savepoint lalu mencatat operasi dan keputusan generik tanpa teks. Jika audit gagal, tidak ada hasil atau mutasi yang dilepas. Audit sukses memuat ID dan fingerprint gabungan, tanpa isi, token atau query. Validasi ulang seluruh riwayat dan snapshot memprioritaskan integritas dengan biaya linier terhadap ukuran data. Skala produksi belum diuji.

Startup dan pemeriksaan sebelum operasi memverifikasi konsistensi metadata, rantai revisi, isi serta receipt terhadap urutan peristiwa audit. Status saat penulisan tetap imutabel. Status efektif mengikuti kepala dan transisi yang diaudit. Lihat [audit ulang](SLICE-2B-INDEPENDENT-AUDIT-RESPONSE.md) untuk hasil uji dan batas validasi.

## Pemulihan dan batas kepercayaan

Berkas `singularity.memory-head` di samping database mengikat path kanonis dan hash peristiwa MEMORY_COMMIT terbaru. Sebelum commit, Core menulis kedua kemungkinan hasil ke file baru, melakukan sync lalu mengganti penanda. Sesudah commit hanya hasil baru dipertahankan. Startup hanya menuntaskan pasangan tertunda bila sisi baru cocok dengan snapshot terverifikasi dan sisi lama cocok dengan peristiwa MEMORY_COMMIT sebelumnya atau basis v1 pada aktivasi. Jika SQLite masih memuat sisi lama setelah interupsi, Core mengarantina akses sampai rekonsiliasi tepercaya. Jika COMMIT gagal dan ROLLBACK eksplisit berhasil di proses yang sama, Core dapat mengembalikan penanda lama. Jangan mengedit atau memindahkan penanda. File ini berada di luar backup SQLite tetapi masih dalam domain keamanan OS yang sama.

`backup_memory` memerlukan mutex, bukti Owner dan tujuan baru. `restore_quarantined` memverifikasi salinan 0002 tanpa menerbitkan penanda. `reconcile_memory` memerlukan sumber aktif tepercaya, token Owner aktif, bukti bahwa audit salinan adalah prefiks sumber, dan tujuan baru. Core mengambil snapshot terkini dari sumber tersebut, sehingga pencabutan, purge dan rotasi tidak ditimpa oleh nilai lama. Tidak ada penggabungan cabang sejarah. Jika sumber terkini hilang, pertahankan karantina untuk keputusan pemulihan Axell. Jangan menjalankan dua salinan sebagai otoritas paralel.

Kebijakan ini tidak melindungi dari administrator yang menulis ulang database beserta semua penanda. Snapshot dan backup tidak terenkripsi oleh modul. Batasi akses OS. Penolakan akses, data rusak atau kehilangan penanda tidak memicu pengosongan otomatis. Tinjauan, promosi usulan Agent, ekspor, pemeriksaan akhir sebelum pengiriman serta orkestrasi pemulihan produksi tetap di luar tahap ini.
