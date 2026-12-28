# Audit pra-merge Slice 2A

Basis main `73258a75b0f9412179ae3471430823e7e5940263`. Checkpoint diaudit `538211b239472b739b9907a13fb5601586c0e92c`. Periksa diff dari main termasuk blueprint, spesifikasi, kontrak, laporan, lib.rs, seluruh modul memory dan tesnya. Hasil di bawah mencakup perbaikan lokal. Kriteria resmi [A-01 sampai A-05](SLICE-2.md) tetap sama.

## Temuan dan bukti

Tidak ditemukan CRITICAL. Tingkat dampak menilai keputusan yang kelak dipakai layanan. Slice 2A belum mengirim atau menyimpan memori. Pada eksekusi awal lima kasus tambahan, tiga gagal dan dua lulus. Setelah perbaikan seluruh delapan [tes audit](src/memory/audit_tests.rs) lulus.

| Tingkat | Temuan pada checkpoint | Perbaikan terverifikasi |
|---|---|---|
| HIGH | Kursor aktif dapat mempertahankan snapshot lama walaupun autocommit aktif. Policy masih mengizinkan baca | Tolak koneksi dengan statement aktif. Dua koneksi WAL membuktikan autentikasi lama masih melihat akun yang dinonaktifkan writer. Policy menolak selama dan setelah kursor aktif |
| HIGH | Persetujuan ekspor masih berlaku setelah token Owner diganti | Ikat persetujuan ke hash penerbit. Periksa status, peran dan bukti Owner serta aktor dalam satu pembacaan SQLite. Uji rotasi dan penonaktifan terpisah. Batasi umur memakai UTC dan durasi monoton |
| MEDIUM | Forwarding dengan Read dan Update dapat membedakan status entri melalui ProposeUpdate tanpa Export | Batasi pembaruan ke Local. Usulan baru tetap hanya untuk penulis sendiri tanpa induk |
| LOW | Tes ekspor sensitif meminta Metadata tanpa Search. Penolakan bisa memiliki lebih dari satu sebab. Uji grant kedaluwarsa hanya menolak aturan yang sudah lewat saat ditambahkan | Beri Search dalam tes, periksa penolakan saat penerbitan. Tambahkan kontrol positif metadata, bukti unverified, digest hilang, grant dan persetujuan hidup yang kemudian kedaluwarsa |

## Matriks bukti

VERIFIED berarti diuji atau diperiksa langsung sesuai lingkup yang disebutkan. PARTIALLY VERIFIED berarti hanya sebagian rantai memiliki bukti. NOT TESTED berarti tidak ada eksekusi untuk klaim itu.

| Kriteria | Status kontrak 2A | Bukti |
|---|---|---|
| A-01 | VERIFIED | Dua UUID berlabel sama, tujuh Client, empat aktor, pertukaran bukti, binding lintas proyek dan matriks tanpa izin |
| A-02 | VERIFIED | Token salah, DISABLED, role palsu, wildcard, DENY dua arah objek dan ruang, batas waktu aktual, pencabutan, rotasi, transaksi dan snapshot lama |
| A-03 | VERIFIED | Binding hanya memuat UUID aktor, Client dan proyek. Uji perubahan label akun dan penolakan alias sebagai ID. Model, provider, sesi dan cwd tidak menjadi masukan otorisasi. Perpindahan klien memerlukan autentikasi dan persetujuan baru |
| A-04 | VERIFIED | Kontrak menolak pelepasan semua tampilan tanpa izin, consent lama atau salah binding, kuota nol, biaya dan perubahan envelope. Batas byte persis lulus. Doctest compile-fail memeriksa konsumsi Approval. Tidak ada masukan model nyata di 2A |
| A-05 | VERIFIED | Persetujuan Axell atas sumber, aktor, klasifikasi, retensi, batas biaya dan pemulihan dalam [paket kebijakan](MEMORY-2A.md). Tidak ada DDL |

## Gate lokal Windows 11 x64

- VERIFIED melalui `py -3.12 scripts/verify_release.py ../../slice2a-audit1.log` dengan Cargo offline dan Rust 1.99.0. Format, Clippy semua target dan fitur dengan -D warnings, parity 48/48 tanpa ignore, build release locked, SQLite 15/15, pemeriksaan statis workflow dan native CLI/HTTP lulus. Pustaka 24 termasuk 21 memori, acceptance Slice 1 sebanyak 18 dan native Windows 6. Native mencakup 16 request, restart, replay, revoke, audit, WAL, FK dan pemindaian token untuk Slice 1.
- VERIFIED terpisah melalui cargo test --locked --doc --all-features (1/1) dan scripts/verify_offline.rs (WSAEACCES 10013, CLI dan lifecycle gateway). Binary SHA-256 `84765DBDAB10412F4BF6D8C1EFAC7555F8DD7C2C3C1FF0066224D283CD2F60E6`. Log SHA-256 `747FABD51FAC430C68BF76062A5B7C8E539A252DFF2170FB27AB4DDA8EF06F01`.
- VERIFIED untuk dependensi. Tidak ada perubahan manifest, lockfile, migration, tujuh tabel, resolver, runtime, gateway atau konfigurasi AI. Satu deklarasi modul ditambahkan ke lib.rs. Tidak ada SDK vendor wajib. UntrustedText membungkus data tanpa peran dan tidak masuk ke pengambil keputusan.
- PARTIALLY VERIFIED untuk atomicity menyeluruh. Mutasi eksklusif Policy dan konsumsi satu Approval berlaku pada satu instance. Keputusan tidak menjamin atomicity pengiriman, revokasi setelah keputusan, pemakaian lintas proses atau kuota kumulatif. Core tepercaya menentukan metadata, rute dan isi envelope. Wajib verifikasi ulang sebelum efek nyata serta audit melalui writer di tahap terkait. Aplikasi lain bisa meneruskan data di luar kendali Core.
- PARTIALLY VERIFIED untuk regresi Slice 1 secara keseluruhan. Seluruh gate otomatis lokal lulus. Tidak mengulang 101 butir manual beserta sesi vendor.
- NOT TESTED untuk sebelas gate interoperabilitas masa depan termasuk penghapusan aplikasi, pertukaran protokol dan integrasi Universal Memory nyata. Tidak ada bukti ketahanan model terhadap prompt injection, pengiriman eksternal, pemulihan produksi atau penyimpanan persisten di tahap ini.
