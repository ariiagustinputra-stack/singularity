# Verifikasi lokal 28 Desember 2026

Slice 1 belum diterima penuh. 90 PASS, 0 FAIL, 10 BLOCKED (KILO-001 sampai KILO-010), 1 NOT TESTED (RUN-001).

Baseline privat main 00ba7a964f4649daa7ba7fbc23b8da774b657cd7 sama dengan commit audit. Clone bersih, branch takeover/slice-1. Kode teruji fca1b37. Git 2.56.1.windows.2, Windows build 26100 x64, VS 2022 Build Tools, Rust 1.99.0 MSVC, Python 3.12.10. Cargo.lock dan migration 0001 dipertahankan. Toolchain lokal di D:\Project\.slice-rust dan cache offline D:\Project\.offline. PATH hanya untuk proses pengujian.

## Hasil

- fmt check, Clippy -D warnings, test semua fitur dan target, release --locked lulus. Discovery 23/23, integrasi 17, Windows 6, gagal 0, diabaikan 0. SQLite 15/15 dan skrip urutan workflow lulus. GitHub Actions tidak dijalankan ulang.
- Uji sandbox awal terhalang socket 10013 dan akses direktori. Pengulangan final memakai akun Windows biasa dan CARGO_NET_OFFLINE=true. Database sementara, init, Owner, rotasi Agent, grant, health, mutex, penolakan token lama dan akses tanpa izin, register, authorize, resolve CLI dan HTTP, 16 request bersamaan, hash Python, konflik versi PE, revoke, replay tanpa path, Ctrl+Break, restart, WAL, integrity_check, foreign_key_check dan audit lulus.
- Python 3.12.10 memiliki PE 3.12.10150.1013 pada mesin ini. Klaim uji memakai tiga komponen awal versi PE. Probe Rust mencatat eksekusi hanya pada kontrol positif. INT-004 memakai share mode eksklusif. Cakupan token meliputi database uji dan audit, tanpa pemeriksaan forensik semua media.
- RUN-001 membutuhkan uji jaringan dinonaktifkan pada host terisolasi. Kilo belum terdeteksi. OpenCode terpasang, belum ditemukan model lokal yang tersedia. Belum ada sesi klien AI nyata, termasuk Friday. Verifikasi HTTP dilakukan oleh Python dan CLI. Tidak ada klaim pengujian Kilo.
- Jalankan dari crate dengan py -3.12 scripts/verify_release.py <jalur-log-baru> setelah Rust, MSVC, SDK dan cache siap. Log final menyertai paket sebagai TEST-OUTPUT.txt. Lihat ACCEPTANCE-TESTS.md untuk pemetaan.

## Temuan dan koreksi

- Binding windows-sys 0.59 tidak mengekspor FILE_CASE_SENSITIVE_INFO di modul yang diimpor. Buffer Flags mengikuti ABI ULONG. Binding operator yang tidak digunakan diganti starts_with, superseded_id dibuat pada cabang yang membutuhkan. Clippy juga menemukan dua rentang manual PE, pemotongan prefiks dan indentasi dokumentasi.
- Pemeriksaan direktori sebelum dan sesudah canonicalization menolak junction dan kegagalan inspeksi. Host harus tunggal dan valid. Token interaktif yang sebelumnya bisa terlihat ditolak. Deadline dan semaphore berada di middleware sebelum ekstraksi body. Penutupan tes melepas semua pengirim sebelum join. Kegagalan join writer dan pencatatan replay diteruskan.
- Startup membandingkan DDL aktif dengan database referensi dalam memori, termasuk trigger, indeks dan constraints. Checksum baru mengikuti LF Git, checksum CRLF lama tetap diterima dengan verifikasi DDL tanpa rewrite. Pencarian administratif menolak ID yang ambigu dengan nama. Tes audit mengembalikan trigger sebelum startup agar benar-benar menguji rantai.
- Risiko tersisa ada di SECURITY.md. Pemeriksaan terarah dan pengujian ini belum membuktikan ketiadaan seluruh race, kebocoran atau kesalahan pada tiap jalur kode.
