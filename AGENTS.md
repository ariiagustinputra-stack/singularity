# SINGULARITY · aturan kerja repository

Baca MASTER-BLUEPRINT.md, kontrak tahap terkait, EXECUTION-LEDGER.md dan instruksi bersarang sebelum mengubah berkas. SINGULARITY/AGENTS.md tetap berlaku di crate Rust. Pertahankan 101 kriteria Slice 1, seluruh ID Slice 2 dan manifest independen 30 tes layanan. Bedakan dokumen historis, kontrak yang disetujui dan bukti eksekusi.

## Kewenangan

- **Axell** memutuskan arsitektur, keamanan, migrasi, akses produksi, kriteria penerimaan, merge dan rilis. Tahan tindakan yang memerlukan izin terpisah. Sampaikan pilihan, konsekuensi dan rekomendasi paling aman. Lanjutkan pekerjaan independen yang sudah diizinkan.
- **Codex** memimpin implementasi, diagnosis, pengujian, dokumentasi teknis dan pencatatan bukti di branch fitur. Buat checkpoint dan PR per milestone siap tinjau. Dilarang merge, auto-merge, force push, reset pekerjaan orang lain atau menerbitkan release. Jangan mengubah arsitektur yang disetujui, migrasi terkunci, acceptance criteria atau workflow tanpa izin eksplisit Axell.
- **ChatGPT** meninjau source, diff, arsitektur, keamanan, kebenaran dan regresi secara independen. Sertakan severity dan bukti reproduksi lalu verifikasi perbaikan terhadap temuan awal. Laporan Codex saja tidak cukup untuk persetujuan.

## Siklus review

1. Cocokkan SHA lokal, remote, parent dan base. Pertahankan semua perubahan yang belum ditinjau. Implementasikan sesuai urutan dependensi dan periksa seluruh diff.
2. Jalankan format, Clippy tanpa warning, discovery dan eksekusi Rust, doctest, build serta gate khusus tahap. Gunakan DB sintetis terisolasi dan bukti teredaksi. Catat hasil aktual, batas dan risiko di ledger. Pindai rahasia sebelum publikasi.
3. Buat PR. Periksa Codex Automatic Review saat PR dibuka dan pada setiap push, serta Automatic Security Review saat PR dibuka. Catat jika konfigurasi atau hasil tidak dapat dibuktikan. Jangan mengubah pengaturan atau biaya.
4. Siapkan diff dan bukti per SHA untuk independent review ChatGPT. Review otomatis Codex tidak mewakili persetujuan ChatGPT. Tindak lanjuti temuan dan ulangi gate serta review otomatis. ChatGPT memverifikasi perbaikan. Keputusan akhir merge tetap pada Axell.
5. Sinkronkan hanya setelah memeriksa status aktual. Lanjutkan milestone yang dependensinya terpenuhi. Pisahkan PASS, FAIL, BLOCKED dan NOT TESTED. Jangan menyimpulkan kelulusan transport dari model, SQL atau tes Core.

## Batas keamanan

Pertahankan Rust, Tokio, Axum loopback, Single Writer Actor, SQLite WAL dengan synchronous FULL, transaksi atomik dan audit append-only. Semua klien termasuk GUI dan MCP harus melewati Core. Pisahkan Actor, Client dan Project. Terapkan default-deny, prioritas DENY, consent spesifik, minimum privilege, waktu tepercaya, karantina pemulihan dan penolakan saat bukti ambigu. Konten memori tidak tepercaya. Disclosure privat Agent tetap dinonaktifkan.

Jangan membuka atau memigrasikan DB produksi tanpa mandat khusus. Jangan menerbitkan kredensial, mengubah keamanan Windows, billing atau konfigurasi aplikasi pihak lain. Hindari layanan berbayar, SDK vendor wajib dan instalasi klien historis. Uji setiap integrasi nyata secara terpisah.
