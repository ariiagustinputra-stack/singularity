# Laporan verifikasi lokal Slice 2A

Hasil historis checkpoint `538211b`. Gunakan [audit final pra-merge](SLICE-2A-AUDIT.md) untuk hasil setelah perbaikan.

Branch `feature/slice-2a-memory-foundation` dari main `73258a75b0f9412179ae3471430823e7e5940263`. Windows 11 24H2 build 26100, x86_64-pc-windows-msvc, Rust 1.99.0, Python 3.12. Paket kebijakan disetujui Axell hanya untuk 2A. [Kontrak, matriks izin dan ancaman](MEMORY-2A.md) serta [kriteria resmi](SLICE-2.md).

## Hasil 5 dari 5

| ID | Hasil | Bukti dan batas |
|---|---|---|
| A-01 | LULUS | two_same_name_projects_seven_clients_and_zero_implicit_access. Dua UUID proyek berlabel demo. Semua binding awalnya ditolak. Pada proyek pertama enam menerima Read eksplisit, satu tetap ditolak. Ketujuhnya ditolak pada proyek kedua. Seluruh pertukaran bukti Client ditolak. |
| A-02 | LULUS | invalid_tokens_role_spoofing_wildcard_and_disabled_accounts, deny_dominates_in_both_orders_and_expired_grants_fail. Akun SQLite Slice 1, token salah, DISABLED, pemalsuan peran, wildcard, aturan kedaluwarsa dan DENY objek di kedua urutan. |
| A-03 | LULUS | model_session_cwd_and_provider_are_not_identity_and_client_transfer_requires_consent dan same_client_different_projects_and_stale_evidence. Variasi label model, cwd, alias dan Crew ditolak sebagai ID. Mengganti nama tampilan akun tidak mengubah hak. Binding baru tetap memerlukan izin. |
| A-04 | LULUS | forwarding_requires_exact_zero_cost_envelope_and_live_consent dan sensitive_local_consent_is_revision_specific_and_export_forbidden. Uji envelope sintetis dengan judul, jumlah, kutipan dan bukti. Tanpa Export atau persetujuan valid tidak ada keputusan pelepasan. Kuota nol, ukuran berlebih, biaya, tujuan salah, perubahan byte dan persetujuan lama ditolak. Tidak ada pengiriman model nyata di 2A. |
| A-05 | LULUS | Persetujuan eksplisit Axell dalam percakapan proyek atas paket A-05 untuk 2A. Sumber, klasifikasi, aktor, retensi, biaya nol dan karantina tercatat dalam kontrak. Tidak ada izin DDL atau purge otomatis. |

## Verifikasi yang dijalankan

Jalankan dari direktori crate dengan cache Cargo offline dan file log baru di luar repo, misalnya `py -3.12 scripts/verify_release.py ../../slice2a-final1.log`. Skrip berhenti saat gagal. Seluruh langkah akhir lulus.

| Pemeriksaan | Hasil aktual |
|---|---|
| cargo fmt --all -- --check | Lulus |
| cargo clippy --locked --all-targets --all-features -- -D warnings | Lulus tanpa peringatan |
| cargo test --locked --all-targets --all-features | 40 ditemukan dan 40 lulus, 0 gagal, 0 diabaikan. Pustaka 16 termasuk 13 tes 2A, acceptance Slice 1 sebanyak 18, Windows native 6. Binary 0 |
| cargo test --doc --locked --offline --all-features | Tidak ada doctest |
| cargo build --release --locked | Lulus, artefak lokal saja |
| verify_sqlite.py | 15/15. Pelanggaran constraint yang diharapkan terdeteksi |
| verify_workflow_order.py | Seluruh pemeriksaan statis lulus. GitHub Actions tidak dijalankan |
| verify_native.py | Binary release pada loopback, bootstrap, rotasi, akses, hash, mutex, replay, 16 permintaan, restart, persistence, revoke, shutdown, audit, WAL, integrity, FK dan pemindaian token lulus |
| scripts/verify_offline.rs | Dijalankan terpisah dalam sandbox. Koneksi ditolak WSAEACCES 10013, init, register, grant, audit dan gateway::offline_handler_lifecycle lulus |

SHA-256 binary lokal `4395A52F8C2E5A50912C55D4A1225380A4E10C84B44AF5B265BFEA3DBBADEBA0`. SHA-256 log lokal slice2a-final1.log `6E7EA5B652BB63868EB8AB8EF0B247ADAF89FC032ED43AED54EF4E6110322BCB`. Hasil build lokal bukan paket distribusi.

## Regresi dan cakupan

Tidak ada regresi pada rangkaian yang dijalankan. Tes kompatibilitas memeriksa kedua arah antara wildcard resource dan izin memori, tujuh tabel dan total perubahan SQLite yang tetap selama evaluasi. Perubahan kode lama terbatas pada deklarasi modul di lib.rs. Tidak ada perubahan migration 0001, DDL baru, dependensi, endpoint, konfigurasi klien atau kredensial nyata.

Pengujian ini tidak mengulang seluruh 101 butir penerimaan manual Slice 1 atau sesi vendor. Bukti native mencakup layanan Slice 1. Tes memori memakai metadata sintetis, akun SQLite sementara dan policy asli di dalam proses. Sebelas uji interoperabilitas masa depan tetap belum dijalankan. Audit keputusan memori persisten, penyaringan payload, integrasi klien dan pemulihan produksi belum tersedia.
