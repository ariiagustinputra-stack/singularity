# Slice 2C P6 · Transport memori lokal

Status pengembangan pada branch feature/slice-2c-p6, dari main 0ffaa29. Kontrak yang mengikat ada di [MEMORY-2C](MEMORY-2C.md). Dokumen ini mencatat perilaku dan batas bukti lokal. Kriteria resmi tetap di [SLICE-2](SLICE-2.md) dan inventaris 30 identitas tetap di [keputusan](SLICE-2C-DECISIONS.md).

## Pemakaian

Gunakan instance uji privat, terpisah dari data produksi. Daemon mendengarkan di 127.0.0.1. Setiap operasi HTTP di bawah /api/v1/memory/ mengharuskan satu Host loopback, satu Authorization Bearer milik Actor, satu Singularity-Client-Token milik binding dan satu Singularity-Memory-Versions dengan versi 1.0 yang didukung. GET tanpa body dan POST application/json mengikuti DTO 1.0. Hindari query string, origin browser, transfer encoding dan kompresi. Respons tanpa cache. Data berlabel untrusted_data tidak memberi kewenangan menjalankan tool.

CLI memakai `singularity memory <operasi> --json`. Masukkan satu objek JSON UTF-8 melalui stdin. Gunakan {} untuk capabilities. Operasi get menerima entry_id, history menerima entry_id dan revision_id, proposal menerima proposal_id. Review menambahkan proposal_id ke DTO, archive dan purge menambahkan entry_id. Perintah lain menerima DTO langsung sesuai kontrak. Jalur biasa memakai token dari environment proses tersendiri SINGULARITY_TOKEN dan SINGULARITY_CLIENT_TOKEN. Jangan mewariskan environment itu ke proses lain. Token tidak dimasukkan ke argumen, JSON, audit atau konfigurasi proyek. Client harus mempercayai daemon pada port loopback tujuannya. Port loopback sendiri tidak membuktikan identitas server.

Online menghubungi daemon tanpa fallback. Opsi --offline membuka satu sesi Core dengan mutex eksklusif dan menunggu writer berhenti sebelum melepasnya. Input dibatasi 64 KiB. Batas respons CLI 4 MiB. Kesalahan aplikasi dari server mempertahankan operation_id yang lolos validasi. Status CLI 2 untuk input, 3 untuk akses, 4 untuk konflik, 5 untuk layanan yang belum tersedia atau sibuk dan 1 untuk kegagalan internal.

## Konfirmasi lokal

Default tanpa dialog. Hanya startup `serve --owner-prompts` atau CLI eksplisit `memory <operasi> --offline --owner-prompts --json` yang memilih dialog lokal. Tidak ada field transport untuk menyalakannya. Konfirmasi manual di Windows memerlukan desktop pribadi tepercaya. Masukkan token SINGULARITY sesuai peran pada dialog khusus saat memulai tindakan sendiri. Batalkan permintaan yang tidak dikenal. Jangan masukkan kata sandi Windows atau token penyedia AI. Input memakai [CredUIPromptForCredentialsW](https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-creduipromptforcredentialsw) dengan larangan penyimpanan. Pendaftaran meminta bukti aktor tujuan secara terpisah. Rahasia Client baru hanya ditampilkan sekali di desktop lokal. Lindungi layar dari rekaman, clipboard dan pengguna lain. Jika token hilang, jangan mengandalkan retry untuk mendapatkannya lagi.

Konfirmasi berlaku untuk satu operasi, binding, parameter, sasaran, epoch dan batas waktu. Label tidak menampilkan isi memori atau komentar. Konfirmasi baca sensitif mengunci selector dan versi kebijakan pada snapshot, lalu writer memeriksa kembali Owner dan izin pembaca sebelum membaca payload. Perubahan kebijakan membatalkan konfirmasi. Permintaan berikutnya memerlukan konfirmasi baru. Metadata objek privat Agent tetap tidak tersedia bagi Owner. Jalur interaktif menolak operasi sensitif privat Agent yang akan mengungkap selector ke Owner. Pengiriman ke model eksternal tetap tertutup.

## Pemeliharaan offline

Perintah ini memerlukan --json --offline --owner-prompts dan konfirmasi Owner tersendiri. Tidak ada endpoint HTTP untuk pemeliharaan. Jangan menjalankannya terhadap produksi tanpa mandat terpisah.

| Perintah | Objek input | Efek |
|---|---|---|
| activate | {} | Aktivasi eksplisit v1 ke v2 dengan backup. |
| bootstrap | target_actor_id, client_id, project_id | Binding Owner Local pertama pada v2, memerlukan bukti Owner dan aktor serta tidak memberikan grant. |
| upgrade | {} | Upgrade v2 ke v3 hanya dengan binding Owner aktif yang cocok. |
| backup | {} | Mengembalikan archive_id dari salinan tervalidasi. |
| restore-quarantined | archive_id | Memeriksa prefix audit dan membuat salinan karantina dari backup. |
| reconcile | archive_id karantina | Memverifikasi leluhur lalu menyalin snapshot otoritas terkini ke karantina baru. |

Nama arsip dibuat Core di direktori database privat dan bukan input path bebas. Salinan karantina tidak memiliki marker aktif. Kehilangan otoritas terkini, ancestry berbeda atau marker meragukan menutup jalur pemulihan. Tidak ada penimpaan, promosi otomatis atau pemulihan token lama. Backup lama dapat memuat data yang sudah dihapus dari database aktif. Proteksi direktori, kebijakan retensi backup dan pemusnahan fisik tetap tanggung jawab operator.

## Bukti dan batas

Generasi keluaran berubah sebelum setiap giliran writer yang berpotensi mengubah visibilitas. Akibatnya operasi yang rollback pun dapat menggugurkan respons lain. Tiket tidak dapat digunakan dua kali. Pada poll terminal, Core memeriksa clock, generasi, deadline dan horizon sambil mencoba memperoleh kunci tanpa menunggu. Penerimaan amplop lengkap adalah H. Byte TCP atau stdout dapat diterima kemudian. Audit keputusan tidak menjamin penerimaan di sisi penerima.

- loopback_publication_races menguji lima jadwal pada listener TCP nyata dengan fungsi transport CLI online. Instrumen khusus build tes memasang barrier pada antrean dan penyerahan. Cakupan urutan rinci r4 dan r5 masih memerlukan pemeriksaan terpisah.
- loopback_failure_before_handoff mencakup disconnect, deadline, sink sibuk, gagal audit, 128 slot writer terpesan, 32 izin aktif terpesan serta kegagalan rename marker setelah COMMIT. Reservasi kapasitas menguji kondisi jenuh secara deterministik. Uji beban fisik 33 koneksi adalah bukti terpisah.
- c07::strict_input memanggil memory_http.rs dengan klien TCP dan executable CLI terpisah. Tes barrier memakai fungsi transport yang sama di dalam proses tes.
- Uji konfirmasi Core memakai kredensial sintetis. Hasil tersebut tidak membuktikan UX dialog Windows, kemampuan manusia menyelesaikan dua dialog dalam 15 detik, penyerahan kredensial fisik, keamanan desktop bersama atau integrasi aplikasi nyata.
- Kriteria layanan, CI, uji beban, installer dan penerimaan rilis tetap memerlukan bukti masing-masing. Tidak ada perubahan DDL, akses database produksi atau konfigurasi Agent.
