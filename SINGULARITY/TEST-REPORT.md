# Hasil final Slice 1

Slice 1 terverifikasi lokal pada Windows 11 x64. 101/101 kriteria lulus setelah migrasi yang disetujui Axell. Rust 27/27, SQLite 15/15, Friday Crew dan OpenCode masing-masing 3/3. Lihat TEST-REPORT.md dan FRIDAY-OPENCODE.md.

Baseline 49ed7dc pada takeover/slice-1. Kode rilis cb62531. Integrasi 8807623. Git lokal dipertahankan. Windows build 26100, VS 2022 Build Tools, Rust 1.99.0 MSVC dan Python 3.12.10.

| Bukti | Hasil |
|---|---|
| TEST-OUTPUT.txt | fmt dan Clippy -D warnings lulus. Discovery 27/27, unit 3, integrasi 18, Windows 6, gagal 0, diabaikan 0. Build release terkunci lulus. |
| SQLite dan workflow | 15/15 DDL, pemeriksaan urutan workflow lokal lulus. GitHub Actions tidak dijalankan. |
| Native | Dua siklus daemon, rotasi, mutex, 16 request serentak, HTTP dan CLI, PE konflik, hash, pencabutan, restart, WAL, audit, FK dan integrity_check lulus. |
| OFFLINE-OUTPUT.txt | Sandbox Windows menolak koneksi socket dengan 10013. CLI release tanpa environment pengguna dan handler asli dalam proses lulus. Transport TCP loopback diuji terpisah di akun biasa. Jaringan host tidak dinonaktifkan. |
| CLIENT-OUTPUT.txt | Enam sesi AI dengan ID sesuai audit. Lihat FRIDAY-OPENCODE.md. |
| ACCEPTANCE-TESTS.md | 101 PASS, 0 FAIL, 0 BLOCKED, 0 NOT TESTED. Satu tes dapat mendukung beberapa kriteria. |

## Audit per modul

- main, lib dan config mempertahankan exit status, root eksplisit dan bind IPv4 loopback. Root data harus privat dan tepercaya. Tidak ada jaminan terhadap penggantian folder database oleh akun lokal.
- authentication dan authorization memakai token acak, hash, pembandingan konstan setelah lookup, role Owner, status aktif dan DENY dominan. Uji rotasi dan akses silang lulus. Timing lookup indeks dan salinan rahasia di memori tetap terbatas perlindungannya.
- database dan audit memakai WAL, reader query_only, antrean writer dan transaksi atomik. Verifikasi sekarang membaca satu snapshot dan memeriksa urutan dari 1 hingga sqlite_sequence. Counter invalid, overflow atau penghapusan suffix dengan counter utuh ditolak. Tidak ada pemulihan destruktif.
- registry dan resolver menjaga status CURRENT dan AUTHORIZED, memeriksa kembali fakta sebelum commit, membatasi replay setelah pencabutan dan mengendalikan duplikasi per Agent. Limit tunggu duplikat dapat menghasilkan konflik sementara. Replay adalah bukti historis.
- canonical, policy dan version mempertahankan JSON ketat, penolakan field dan key ganda, kebijakan terkompilasi, urutan numerik dan preferensi sesudah batas versi. Dua titik asumsi internal adalah serialisasi kebijakan statis dan grup registry yang baru dimasukkan sebelum last_mut.
- platform dan integrity memvalidasi volume, indeks, jumlah link dan atribut handle yang dibaca. Hash dan PE memakai satu handle dengan share read saja. Uji pergantian identitas meskipun byte sama dan penolakan writer lulus. File masih bisa berubah setelah handle ditutup. DLL dan konfigurasi berada di luar cakupan.
- gateway dan CLI menerapkan deadline dan sanitasi. Kegagalan database otorisasi kini menghasilkan HTTP 500 generik. Parser chunk mengolah byte sebelum UTF-8 dan memeriksa batas panjang. Pekerjaan blocking dan transaksi yang telah dikirim dapat selesai setelah timeout. Kontrol shutdown diuji dengan Ctrl+Break.
- Script native dan AI memakai database sementara. Uji offline menggunakan program Rust karena kebijakan PowerShell melarang skrip lokal. Tidak ada perubahan kebijakan sistem.

Audit mencakup semua modul Rust Slice 1. Pengujian tidak mengukur cakupan setiap cabang, semua interleaving thread, seluruh kondisi I/O gagal, semua konfigurasi Windows atau jalur Unix. Belum ada pengujian instalasi pada mesin bersih. Paket adalah hasil lokal, tanpa tanda tangan penerbit.
