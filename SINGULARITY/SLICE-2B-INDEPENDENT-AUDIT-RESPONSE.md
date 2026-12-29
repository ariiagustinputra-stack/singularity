# Respons audit independen Slice 2B

Audit lokal branch `feature/slice-2b-persistent-memory` pada checkpoint `3831575d01e249e6bb8637782ad6c9106424794c`, parent main `5055f7dd47b1d6de7c59c902667a5c6252b8f2e4`. Kedua SHA cocok dengan GitHub sebelum pekerjaan. Bukti berasal dari database sementara, Core Rust asli dan uji kegagalan khusus build test. Tidak ada aktivasi pada data Axell. [Kontrak](SLICE-2.md) dan kedua migrasi tetap sama.

## Matriks keputusan

| ID | Kesimpulan | Dampak dan tindakan |
|---|---|---|
| F-01 | CONFIRMED untuk konflik kunci, NOT REPRODUCED untuk kebocoran receipt | Perilaku sesuai kontrak. Pertahankan primary key dan digest. Tambah uji dua Client, revoke dan rotasi. |
| F-02 | CONFIRMED | Pemeriksaan semantik diperlukan saat startup dan sebelum operasi. 17 variasi dengan snapshot dihitung ulang diterima sebelum perbaikan. Sekarang seluruhnya ditolak. |
| F-03 | CONFIRMED | Risiko akses kembali setelah kegagalan penggantian penanda final disertai rollback database. Validasi pasangan penanda, karantina hasil ambigu dan pemulihan setelah rollback eksplisit. |
| F-04 | ACCEPTED RESIDUAL RISK untuk rollback bersama | Reproduksi berhasil bila kedua bukti lama dipulihkan bersamaan. Rollback database saja dengan penanda final terkini ditolak. Untuk penanda tertunda lihat F-03. |
| F-05 | CONFIRMED untuk kenaikan biaya pengukuran | Validasi lengkap lebih mahal. Tidak ada pengurangan kontrol, cache baru atau perubahan arsitektur. |

## Reproduksi dan keputusan

### F-01 · Batas retry

Bagian 4 spesifikasi menetapkan keunikan per aktor, ruang, operasi dan key. Binding Client termasuk digest. Dua Client berizin dengan aktor, ruang, teks dan key sama menghasilkan satu receipt. Client kedua menerima kesalahan generik. Key baru menghasilkan ID entri dan revisi berbeda. Menambahkan Client pada primary key akan memungkinkan dua mutasi untuk key aktor yang sama, sehingga perlu perubahan kontrak tersendiri. Tidak ada pengecualian untuk aplikasi tertentu.

Uji sebelum dan sesudah memperlihatkan token lama gagal sesudah revoke maupun rotasi. Binding yang didaftarkan ulang tanpa grant juga gagal. Setelah pemberian hak eksplisit pada binding logis yang sama, retry identik mengembalikan ID semula tanpa insert kedua. Client lain tetap ditolak. Kemungkinan menyimpulkan bahwa suatu key telah digunakan dari keberhasilan atau kegagalan operasi tetap ada dalam namespace aktor tersebut. Uji ini tidak mengukur side channel waktu.

### F-02 · Semantik revisi

Uji membangun tiga revisi asli. Tiap kasus memakai salinan sendiri. Trigger proteksi dilepas sementara dalam transaksi uji lalu DDL persis dipulihkan. Uji mensyaratkan FK valid, fingerprint baru cocok serta rantai audit valid. Fixture menambahkan seal sintetis memakai fungsi internal. Ini mengisolasi pemeriksaan semantik dan tidak menunjukkan bahwa Client dapat menulis SQLite atau memalsukan audit.

Kasus mencakup ID revisi, ID entri, parent JSON, celah ordinal, cabang dengan parent SQL dan JSON yang sama-sama salah, author, timestamp, status, kepala, expiry, perubahan isi, isi hilang, receipt salah sasaran, aktor receipt, digest receipt, operasi dan scope. Sebelum perbaikan 17 kasus lolos setidaknya satu jalur pemeriksaan. Sesudah perbaikan 0 lolos startup maupun verifikasi state.

[Validator](src/memory/storage/integrity.rs) membangun urutan append dari audit historis dan memeriksa rantai induk, scope, kepemilikan, waktu SQL dan metadata, transisi dan kepala. Status asal revisi dipertahankan. Validator memeriksa tepat satu receipt per revisi, aktor, ruang, operasi, format key dan digest dengan binding saat penulisan. Kode penulisan dan verifikasi berbagi fungsi digest yang sama. Sesudah purge harus tidak ada badan. Digest berbasis isi yang sudah dihapus tidak dapat dihitung ulang. Key retry asli tidak dicatat di audit sehingga substitusi UUID valid yang disertai penulisan ulang seluruh bukti tidak dapat dibuktikan secara independen. Uji positif mencakup dua revisi, archive, revoke, purge dan pencabutan binding.

### F-03 · Pemulihan

Sebelum perbaikan, parser menerima pasangan terpotong bila salah satu sisi cocok. Dengan kegagalan rename final setelah revoke committed, penanda masih memuat pasangan lama dan baru. Mengembalikan hanya database sebelumnya lalu membuka ulang diterima. Kedua tes negatif gagal pada implementasi awal. Kegagalan I/O biasa tanpa rollback tambahan tidak memperlihatkan kebangkitan grant.

Sesudah perbaikan, [protokol](src/database/memory_schema.rs) tetap menggunakan file sementara, write, sync_all dan rename dalam direktori yang sama. Penanda tunggal wajib cocok. Pasangan tertunda baru diselesaikan bila kedua sisi tepat sesuai urutan hash audit, path dan snapshot baru. Jika COMMIT gagal dan transaksi masih aktif, lakukan ROLLBACK eksplisit sebelum mengembalikan penanda lama. Kegagalan yang tidak pasti tidak memberi izin untuk memilih state lama.

Konsekuensi operasional penting bagi Axell. Crash setelah persiapan penanda tetapi sebelum commit meninggalkan keadaan yang tidak bisa dibedakan dari rollback database sesudah revoke committed. Data lama tetap diperiksa sebagai snapshot atomik melalui reader, tetapi startup layanan dikarantina. Pengujian B-03 tetap menjalankan 11 penghentian proses pada titik yang sama, memeriksa isi lama atau baru dan memperketat ekspektasi akses untuk kasus ambigu. Jangan memulihkan penanda secara manual. Gunakan bukti terkini yang tepercaya dan prosedur rekonsiliasi. Jika bukti tidak tersedia, jangan buka akses.

Uji fault injection menghentikan jalur sebelum create, write, sync dan rename, masing-masing pada tahap persiapan dan finalisasi. Uji mengulangi restart tiga kali dan menyuntikkan kegagalan rename saat recovery. Uji COMMIT memakai FK deferred yang sungguh ditolak SQLite. Penanda rusak dan percobaan rollback ditolak berulang kali. Kegagalan I/O disimulasikan pada batas operasi. Ini tidak membuktikan ketahanan perangkat terhadap kehilangan daya, write parsial di media atau durabilitas metadata direktori sesudah rename. Tidak ada fsync direktori tambahan.

### F-04 · Domain kepercayaan

Dalam salinan sementara, revoke membuat pembacaan Agent gagal. Memulihkan database lama saja ditolak dua kali dengan marker stabil. Setelah database dan marker lama sama-sama dikembalikan ke path asal, pembacaan Agent berhasil lagi. Sesuai batas eksplisit di spesifikasi bagian 5 dan [implementasi 2B](MEMORY-2B.md), administrator yang dapat mengubah seluruh bukti lokal berada di luar jaminan. Perlindungan terhadap hal itu memerlukan bukti independen di luar domain rollback dan persetujuan Axell.

### F-05 · Pengukuran sintetis

Windows 11 x64, Rust MSVC 1.99.0 profil test, satu thread pengujian, WAL lokal, isi 1.000 byte per entri, satu revisi per entri, data bertambah dalam DB yang sama. Setiap angka adalah median tujuh pengukuran setelah satu pemanasan menggunakan Instant. Pembuatan data tidak termasuk. Angka dalam milidetik dengan urutan sebelum → sesudah. State mencakup pemeriksaan schema, FK, audit, validasi katalog dan snapshot serta marker, sehingga kolom tidak boleh dijumlahkan.

| Entri | Baris audit | Isi (byte) | Fingerprint | Rantai audit | State lengkap |
|---:|---:|---:|---:|---:|---:|
| 8 | 19 | 8.000 | 1,188 → 1,220 | 0,325 → 0,380 | 5,223 → 8,663 |
| 32 | 43 | 32.000 | 2,003 → 3,213 | 0,738 → 1,188 | 6,948 → 19,542 |
| 128 | 139 | 128.000 | 7,307 → 10,890 | 3,705 → 3,051 | 14,214 → 41,002 |

Satu seri per versi, variasi beban mesin dan cache tidak dikendalikan. Tidak ada klaim throughput atau SLA produksi. Verifikasi membaca riwayat dan menyimpan peta revisi sementara. Penggunaan memori tumbuh bersama jumlah revisi. Perubahan menuju pemeriksaan inkremental atau titik kepercayaan baru membutuhkan desain dan persetujuan tersendiri.

## Bukti pengujian

[Regresi audit](src/database/reaudit.rs) dijalankan dengan `cargo test --offline --locked --lib reaudit -- --nocapture --test-threads=1`. [Uji penerimaan](src/database/memory_tests.rs) dan gate sebelumnya tetap berlaku.

| Gate lokal | Hasil VERIFIED |
|---|---|
| B-01 | Kedua format newline 0001, tujuh tabel dan manifest 0002 lulus |
| B-02 | Prefiks audit, ID, hash dan nol grant implisit lulus |
| B-03 | 11 penghentian subprocess, state atomik dan karantina kasus ambigu lulus |
| B-04 | Drift skema, checksum, FK, counter, audit, versi dan kerusakan ditolak |
| B-05 | Reader tidak bisa menulis. Kegagalan audit membatalkan mutasi, indeks dan receipt |
| B-06 | Backup WAL committed, restore terpisah, penolakan 0001 dan rekonsiliasi lulus |
| Format, Clippy dan build | cargo fmt, rustfmt helper, Clippy semua target dan fitur dengan -D warnings, release locked lulus |
| Rust | 71/71, 0 diabaikan. 47 pustaka termasuk 21 tes 2A dan 23 tes penyimpanan, 18 acceptance Slice 1 dan 6 Windows native. Doctest 1/1 terpisah |
| SQLite dan workflow | 15/15 pemeriksaan SQLite 0001 dan pemeriksaan statis urutan workflow lulus |
| CLI dan HTTP | Binary release lokal pada 0001 dan 0002, masing-masing dua siklus daemon, 16 request, restart, revoke, replay, audit, WAL, FK dan pemeriksaan token lulus |
| Offline | WSAEACCES 10013 dikonfirmasi, CLI dan gateway::offline_handler_lifecycle lulus |

Log utama lokal `slice2b-reaudit-1.log` di luar repo dibuat oleh scripts/verify_release.py. SHA-256 log `8D641BE5DB5835757733DF1CD24E1678829DCE04BADEF8496CBC7CDA4CA7FF46`. SHA-256 binary `79A3B8B800298C37449A89C63B34C7D67C22B0397F5C7A9A02B9DCC6ED651A48`. Pengukuran, doctest, verifikasi native --memory-schema dan sandbox offline dijalankan terpisah. NOT TESTED untuk CI remote, instalasi produksi, putus daya fisik, skala produksi dan pengulangan manual semua 101 kriteria Slice 1. Tidak ada implementasi layanan 2C.
