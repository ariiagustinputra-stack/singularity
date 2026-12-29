# Slice 2B · LOCAL PASS

Baseline lokal dan origin/main yang diperiksa sebelum perubahan adalah `5055f7dd47b1d6de7c59c902667a5c6252b8f2e4`. Working tree awal bersih. Branch lokal `feature/slice-2b-persistent-memory`. Semua database uji dibuat sementara. Tidak ada migrasi instalasi Axell, penggunaan layanan AI, perubahan aplikasi, push atau release.

## Kriteria resmi

Lihat [spesifikasi asli](SLICE-2.md), [kode pengujian](src/database/memory_tests.rs), [migrasi](migrations/0002_memory.sql) dan [keputusan desain](MEMORY-2B.md). Label VERIFIED berlaku untuk cakupan dan platform yang dijelaskan.

| ID | Status | Bukti aktual |
|---|---|---|
| B-01 | VERIFIED | b01_b02_both_legacy_variants_and_audit_prefix membangun 0001 dari DDL LF dan CRLF beserta checksum masing-masing. Tepat tujuh tabel praaktivasi. Kedua manifest 0002 identik setelah normalisasi. Tes Slice 1 asli tetap lulus. |
| B-02 | VERIFIED | Tes yang sama membandingkan fingerprint tabel lama dengan backup, selisih baris dan jumlah per tabel. Hash tip lama menjadi prev_hash migrasi. Token Agent lama tetap valid. Nol grant, binding dan entri implisit. |
| B-03 | VERIFIED | b03_crash_before_and_after_commit menjalankan 11 subprocess dengan exit 73 tanpa destructor. Sebelum dan sesudah commit migrasi, revoke, append, audit penolakan serta rotasi, ditambah di tengah append. Buka ulang memeriksa versi dan audit, konsistensi receipt, revisi, isi, binding dan token sesuai operasi. |
| B-04 | VERIFIED | b04_reject_corruption_without_repair dan rejects_damaged_audit_and_missing_fence menolak trigger atau indeks hilang, checksum salah, FK rusak, counter sqlite_sequence dan katalog berubah, versi asing, audit diubah walaupun trigger dipulihkan, database rusak serta penanda hilang. Byte salinan rusak dibandingkan sebelum dan sesudah kegagalan startup. |
| B-05 | VERIFIED | b05_reader_and_failed_audit_are_atomic menguji reader query_only dan trigger TEMP yang menggagalkan INSERT audit. Snapshot tabel memori tetap identik, hasil pemindaian indeks, receipt dan isi kosong. Restart mengonfirmasi WAL, synchronous FULL, FK dan penulisan berikutnya. |
| B-06 | VERIFIED | b06_wal_backup_quarantine_revocation_and_purge memulai dari checkpoint TRUNCATE, menonaktifkan autocheckpoint pada koneksi penulis dan memastikan WAL berisi transaksi committed. Backup memiliki isi dan kedua binding. Restore tanpa penanda ditolak. Rekonsiliasi memerlukan Owner, prefiks valid dan lokasi baru. Sebelum akses pertama, tidak ada badan data atau binding yang dicabut. Salinan 0001 ditolak untuk pemulihan 0002. Uji tambahan dengan binary lama dijelaskan di bawah. |

## Verifikasi akhir

Windows 11 x64, Rust 1.99.0 MSVC, Cargo offline dan Python 3.12. Perintah dari direktori crate. Gunakan nama log baru saat mengulang skrip karena skrip menolak menimpa log.

| Pemeriksaan | Hasil VERIFIED |
|---|---|
| cargo fmt --all -- --check dan rustfmt helper | Lulus |
| cargo clippy --locked --all-targets --all-features -- -D warnings | Lulus, nol warning |
| cargo test --locked --all-targets --all-features | 62 ditemukan, 62 lulus, 0 diabaikan. 38 tes pustaka termasuk 14 tes 2B, 18 acceptance Slice 1 dan 6 Windows native |
| cargo test --locked --offline --doc --all-features | 1/1 compile-fail untuk Approval sekali pakai |
| cargo build --release --locked | Lulus |
| py -3.12 scripts/verify_release.py ../../slice2b-final.log | Lulus termasuk 15/15 pemeriksaan SQLite 0001, urutan workflow dan native CLI/HTTP pada 0001 |
| py -3.12 scripts/verify_native.py --memory-schema | Lulus sesudah upgrade 0002, termasuk checksum dua versi, rotasi, mutex, 16 permintaan, restart, replay, pencabutan, audit, FK, integritas dan pemindaian token. Endpoint yang diuji milik Slice 1 |
| scripts/verify_offline.rs dan cargo test --offline --locked --lib database::memory_schema::tests | Sandbox mengonfirmasi WSAEACCES 10013, CLI init/register/grant/audit dan lifecycle gateway lulus. Uji ulang 14/14 penyimpanan lulus |

SHA-256 binary lokal `AB287020AA4DF5C455CA7B495E16F5E44225CA9C5FA727E7CD1C37CE75DC73D0`. SHA-256 log utama `D27065FDC8C9D2AFAD8688EFEBFE48647449678F65A149A15927F5D70F8AB0ED`. Doctest, native 0002 dan sandbox dijalankan terpisah dari log utama.

## Audit mandiri dan perbaikan

- HIGH. Rotasi kredensial dapat meninggalkan penanda lama valid sampai operasi memori berikutnya. Rotasi atau disable sekarang mencabut binding dan grant, menulis tombstone serta memperbarui penanda dalam protokol commit identitas 0002. backup_rollback_cannot_revive_rotated_agent menguji penggantian database sementara dengan backup pra-rotasi. Startup menolak.
- MEDIUM. Tenggat baca ikut memblokir pengarsipan record kedaluwarsa. Retire mengizinkan hanya perubahan pembatasan oleh Owner dengan persetujuan dan Admin, tanpa hasil isi. Delete tetap perlu grant tersendiri. Tes retensi memverifikasi pembacaan ditolak, archive dan purge berurutan.
- MEDIUM. Penggabungan expiry maksimum pada semua aturan berpotensi memperpanjang ALLOW. Penetapan ulang ALLOW memakai expiry baru, DENY mempertahankan batas terpanjang. Uji shorter_grant_cannot_extend_access_or_shorten_deny lulus.
- LOW. Uji awal hanya mengubah checksum versi CRLF. Uji final memakai kedua variasi DDL sebenarnya. Helper native awal gagal link LNK1181 lalu LNK2019/LNK1136. Jalur native dari Cargo dan thin LTO menyelesaikannya. Tidak ada pelemahan gate.
- Pengujian lain mencakup tiga retry serentak pada actor asli, snapshot WAL lama, penolakan transaksi terbuka, riwayat dan provenance, pemisahan proyek, token silang, sumber dicabut, pergantian Client, replay sesudah withdraw, persetujuan sensitif, kapasitas tidak cukup, mutex, pola kredensial dan pemisahan data dari log.

## Investigasi checksum 2A secara read-only

**VERIFIED**. Tree Git HEAD PR #2 dan merge identik. Hash pramerge tercatat `84765DBDAB10412F4BF6D8C1EFAC7555F8DD7C2C3C1FF0066224D283CD2F60E6`. Sebelum build 2B, binary lokal di target/release dan deps keduanya berhash pascamerge `2883DC45BDB6357B5290FA5B6F8A9328A7C53D2DF0B24155A10E9FF1A4FE9228`. Header PE mencantumkan 28 Desember 2026 22.54.36 UTC, sesuai waktu tulis binary dan sesudah log pramerge selesai pukul 22.42.23 UTC.

**PARTIALLY VERIFIED**. Timestamp linker merupakan kandidat penyebab. Binary lokal pramerge yang berbeda tidak tersedia untuk membandingkan byte header dan bagian lainnya. Penyebab spesifik belum terbukti. Tidak ada perubahan linker atau upaya build reproducible.

**VERIFIED terpisah untuk kompatibilitas mundur**. Sebelum build baru, tes lokal sekali jalan memeriksa hash binary pascamerge 2A di atas, lalu menjalankan init pada root sementara yang memiliki Owner. Pada 0001 hasilnya menolak pembuatan Owner kedua. Pada salinan yang diaktifkan ke 0002 binary itu menolak application table set mismatch. Integritas database diperiksa ulang. Uji tambahan ini tidak termasuk hitungan 62 dan tidak memerlukan binary lama dalam rangkaian reguler.

## Risiko tersisa

**PARTIALLY VERIFIED** untuk ketahanan crash secara umum. Uji penghentian proses nyata tidak menyimulasikan putus daya perangkat, kerusakan sensor penyimpanan, manipulasi jam atau rollback bersama database dan penanda oleh administrator. Rekonsiliasi memerlukan sumber terkini yang masih tepercaya. Tanpa sumber tersebut salinan tetap dikarantina. Filter pola tidak menjamin penemuan semua rahasia. Biaya pemindaian penuh per transaksi belum diukur pada skala besar.

**NOT TESTED** untuk data produksi Axell, GitHub Actions branch ini, pengulangan manual seluruh 101 kriteria Slice 1, layanan memori eksternal, SDK dan integrasi nyata lintas aplikasi AI. Tidak ada klaim kompatibilitas universal produksi.
