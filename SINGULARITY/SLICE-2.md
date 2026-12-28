# SINGULARITY · Spesifikasi teknis Slice 2A–2E

**Versi 1.0 untuk keputusan Axell · 28 Desember 2026**
Basis [main 73258a7](https://github.com/ariiagustinputra-stack/singularity/commit/73258a75b0f9412179ae3471430823e7e5940263). Dokumen desain final untuk ditinjau. Mandat Axell mencakup 2A dan 2B. Status 2A dicatat dalam audit 2A. Lihat [implementasi](MEMORY-2B.md) dan [verifikasi lokal](SLICE-2B-TEST-REPORT.md) untuk 2B. Tahap 2C sampai 2E belum diimplementasikan. Nama tabel, kontrak dan ambang di bawah adalah usulan teknis.

## 1. Audit kesesuaian

Acuan utama adalah rencana lokal SINGULARITY-Rencana-Slice-2.md, [blueprint AXELL BRAIN](../public/assets/aistudio/__AXELL_BRAIN_41b3e3bc.txt), [kontrak Slice 1](./SPEC.md), [arsitektur](./ARCHITECTURE.md), [migration 0001](./migrations/0001_initial.sql) dan [bukti klien](./FRIDAY-OPENCODE.md).

**Kesimpulan** · Rencana sesuai dengan arah blueprint. Universal berarti kontrak yang sama bagi klien berizin. Tidak ada hak akses lintas proyek secara otomatis. Blueprint §2 mencantumkan memori dan pengetahuan sebagai visi jangka panjang. §7 dan §37 menempatkan implementasinya di luar Slice 1. §3 menetapkan Axell sebagai pemilik kebijakan dan biaya. Model hanya boleh mengusulkan. Spesifikasi berikut melengkapi keputusan yang belum ditentukan blueprint.

| Area | Acuan dan hasil audit | Keputusan desain |
|---|---|---|
| Universal Memory | §2–3, sesuai. Rencana belum membedakan klaim dari fakta terverifikasi secara operasional. | Setiap revisi memiliki sumber dan status bukti. Persetujuan berarti boleh digunakan sesuai kebijakan. |
| Isolasi | §15–16, perlu diperkuat. Nama model, folder dan nama anggota Crew tidak membuktikan identitas. | Ikatan aktor, klien, proyek dan tujuan oleh Owner. Filter sebelum hitung, ranking, kutipan, cache atau ekspor. |
| Retensi | §3, §26, §28. Riwayat imutabel dan penghapusan isi perlu dipisahkan. | Pisahkan metadata revisi, isi yang dapat dipurge, tanda terima dan audit. Pulihkan pencabutan sebelum membuka akses. |
| Izin dan audit | §9, §16, §20, §28. Wildcard resource dan tabel requests tidak cocok untuk teks privat. | Domain izin memori tersendiri. Keputusan akses, digest, ID dan hasil dicatat tanpa isi atau query. |
| Klien permanen | Bukti FO-001–010 membuktikan eksekusi melalui probe sementara. Belum membuktikan identitas persisten, konektor GUI atau Codex. | Gate terpisah untuk Codex, OpenCode dan Friday. Uji setelah restart tanpa penyalinan token manual. |
| Migrasi | §9–10, §29. Pemeriksa sekarang mengharuskan satu versi dan tepat tujuh tabel. | Pertahankan 0001 dan validasi per versi. Perubahan skema hanya sesudah persetujuan 2B. |

**Skenario utama** · Axell mengesahkan keputusan versi Rust proyek A. Codex membaca revisi 1 dan mengutip commit. Orion mengusulkan koreksi, Prime mengulas sumber, Aether merangkum perbedaan. Hanya Axell mengaktifkan revisi 2. Setelah izin Orion dicabut, ID lama, pencarian, cursor dan replay tidak menampilkan konten. Proyek B tidak mengetahui keberadaan catatan A.

## 2. Tahapan, dependensi dan batas

| Tahap | Prasyarat | Hasil wajib sebelum lanjut |
|---|---|---|
| 2A · Kebijakan | Persetujuan terpisah Axell | Katalog proyek, aktor, klasifikasi, daftar tujuan, aturan retensi, model ancaman dan fixture sintetis disetujui. |
| 2B · Storage | A-01–05 | Migrasi pada salinan, verifikasi DDL, rollback dan pemulihan diuji tanpa data produksi. |
| 2C · Layanan | B-01–06 | API dan CLI offline, konflik versi, retensi, audit dan isolasi lulus. |
| 2D · Klien | C-01–07 dan izin per klien | Pasang bertahap Codex → OpenCode → Friday. Bukti per jalur dan mekanisme pencabutan terpisah. |
| 2E · Penerimaan | D-01–06 pada klien sasaran | Uji pemulihan, risiko, performa, regresi, paket dan laporan hasil aktual. Keputusan rilis milik Axell. |

Pertahankan Rust, Tokio, Axum di 127.0.0.1, SQLite WAL, synchronous FULL, foreign keys, reader read-only dengan query_only, satu Single Writer Actor, mutex, audit chain dan mode offline. Pertahankan batas awal 64 KiB per request, 32 request aktif, antrean writer 128 dan deadline handler 15 detik. Tidak ada layanan cloud wajib, crawler disk, pengambilan percakapan otomatis, vector database, dashboard, instalasi runtime atau eksekusi instruksi dari memori. Ukur pencarian teks sebelum usulan embedding.

## 3. Slice 2A · Kebijakan dan identitas

**Unit memori** · Keputusan, fakta yang diklaim, preferensi eksplisit dan serah terima. ID objek dan revisi dibuat server. Sumber menyertakan jenis, referensi yang diizinkan, penulis, waktu UTC, commit atau digest bila tersedia dan status bukti (belum diverifikasi, terverifikasi, usang, diperselisihkan). Referensi tidak memicu pembacaan file atau URL. Perubahan sumber menandai revisi usang tanpa menimpa sejarah.

**Lingkup** · Setiap entri berada di satu ruang. Privat Owner, privat Agent dalam proyek, bersama dalam proyek, atau global yang disetujui eksplisit. Ruang global memiliki daftar penerima sendiri dan tidak otomatis ikut pencarian proyek. Berbagi lintas ruang menghasilkan salinan tersaring dengan izin baru dan provenance buram. Cabut turunan ketika sumber dicabut sampai ditinjau ulang. Larang siklus sumber.

| Aktor | Hak awal | Hak yang memerlukan persetujuan |
|---|---|---|
| Axell / OWNER | Administrasi lokal terautentikasi, tinjau bukti, terima atau tolak revisi | Ekspor ke model, purge, perubahan retensi dan pemulihan perlu aksi eksplisit tercatat |
| Codex, Aether, Orion, Prime | Tidak ada akses memori bawaan | search, read, propose dan review per ruang. Riwayat perlu history terpisah. |
| Adaptor | Hanya operasi identitas terikat | Tidak boleh menaikkan peran atau memilih identitas lain lewat input |
| Model eksternal | Tidak memiliki akun database | Hanya hasil yang lolos pemeriksaan ekspor untuk tujuan tertentu |

Urutan keputusan wajib. Autentikasi token aktif → ikatan klien dan ruang → operasi sah → DENY mengalahkan ALLOW → status dan masa berlaku → izin objek → pemeriksaan ekspor → catat keputusan → kirim hasil terbatas. Apabila salah satu pemeriksaan tidak dapat dilakukan, tolak. Izin resource.resolve dan wildcard lama tidak diwariskan. Hak search tidak membuka isi. Kutipan memerlukan read. Hak propose tidak otomatis mengizinkan membaca riwayat.

**Keluar dari mesin** · Anggap keluaran ke klien yang meneruskan konteks ke model sebagai ekspor, termasuk judul dan metadata. Default ekspor ditolak. Aturan Owner harus menyebut proyek, aktor, kelas data, tujuan terverifikasi, masa berlaku, kuota byte dan biaya yang disetujui. Tujuan yang tidak dapat dibuktikan ditolak. Tolak rahasia, isi .env, token dan log percakapan mentah sebelum disimpan atau dikirim. Jika klasifikasi meragukan, jangan menyimpan payload. Penyaringan pola tidak menjamin semua rahasia terdeteksi.

**Kriteria 2A**

- A-01 · Dua proyek bernama sama dengan ID berbeda dan tujuh identitas klien sintetis memiliki matriks izin eksplisit, termasuk uji tanpa izin.
- A-02 · Uji tabel keputusan mencakup token invalid, DISABLED, peran palsu, wildcard, DENY tumpang tindih dan izin kedaluwarsa. Semua kasus negatif ditolak.
- A-03 · Tidak ada kenaikan hak ketika nama model, cwd, path alias atau label Crew berubah.
- A-04 · Tanpa izin ekspor, tidak ada judul, kutipan, jumlah hasil atau bukti privat di masukan model. Batas kuota habis menolak pengiriman.
- A-05 · Axell menyetujui daftar sumber, kelas data, masa simpan, batas biaya, kebijakan pemulihan dan aktor sebelum DDL dibuat.

## 4. Slice 2B · Data dan migrasi

**Keputusan** · Gunakan database lokal yang sama untuk menjaga atomicity revisi, izin, tanda terima dan audit. Bekukan tujuh tabel 0001 beserta checksum, trigger dan indeks. Jangan memakai payload requests resolver untuk memori. Verifikator skema di src/database/mod.rs harus memilih manifest tepat per versi. Tidak ada tabel cadangan. Objek berikut hanya boleh ditambahkan bersama operasi yang benar-benar memakainya.

| Objek logis usulan | Kunci dan aturan |
|---|---|
| memory_spaces | ID, proyek terdaftar, jenis ruang, pemilik, status, epoch kebijakan dan epoch katalog. Ruang privat mengikat satu aktor. |
| memory_grants | FK aktor dan ruang, capability, efek, tujuan bila ekspor, batas dan expiry. Unik per kombinasi aturan. Larang substitusi aktor melalui request. |
| memory_entries | ID, ruang, jenis, klasifikasi, status, revisi aktif, waktu kedaluwarsa. FK komposit mencegah referensi revisi lintas objek. |
| memory_revisions | ID, entry, urutan, parent, base aktif, pengusul, waktu, status tinjauan, reviewer, bukti dan referensi turunan buram. Unik per entry dan urutan. |
| memory_content | Satu isi per revisi termasuk judul, kutipan dan detail sumber sensitif. Hanya insert dan purge terotorisasi. Pisahkan dari metadata yang harus dipertahankan. |
| memory_receipts | Unik per aktor, ruang, operasi dan key. Digest payload kanonis, status dan ID hasil. Tidak menyimpan badan respons. |
| memory_tombstones | ID buram, waktu dan epoch pencabutan atau purge. Menghalangi pemulihan data yang telah dihapus. |

Gunakan FK untuk identitas dan integritas ruang. Indeks prioritas mencakup grant aktor/ruang, entry ruang/status/expiry, revisi per entry dan waktu, serta tanda terima. Evaluasi pencarian teks deterministik tanpa indeks isi terpisah terlebih dahulu. Implementasi indeks turunan wajib mendukung penghapusan dan pemulihan atomik.

**Urutan migrasi 0002**

1. Hentikan daemon secara normal dan ambil mutex eksklusif. Tolak migrasi bila ada writer lain atau penyimpanan tidak cukup. Jangan migrasikan database pengguna saat verifikasi.
2. Periksa integrity_check, foreign_key_check, rantai audit, versi, checksum dan DDL aktual. Pertahankan kompatibilitas LF dan CRLF lama untuk 0001. Buat backup konsisten termasuk transaksi WAL melalui mekanisme backup SQLite. Verifikasi pemulihan pada lokasi terpisah.
3. Konfigurasikan WAL di luar transaksi. Terapkan 0002 melalui writer eksklusif dengan BEGIN IMMEDIATE. Versi 1 yang belum diaktifkan tetap memakai kontrak tujuh tabel. Database baru yang diaktifkan melalui 0001 lalu 0002. Tidak membuat grant implisit.
4. Sebelum commit, bandingkan schema aktual dengan referensi berurutan, validasi FK, jumlah record lama, catat checksum migrasi dan event audit dalam transaksi yang sama. Jika gagal, rollback seluruh 0002.
5. Buka ulang dengan koneksi baru, periksa kembali integritas, migrasi, kebijakan dan kontinuitas audit sebelum ready. Versi asing atau DDL menyimpang menghentikan startup tanpa reset.
6. Binary Slice 1 tidak boleh membuka database 0002. Jika perlu kembali setelah commit, hentikan layanan, lindungi data baru, pulihkan backup terverifikasi ke lokasi lain dan rekonsiliasi perubahan sejak backup bersama Axell. Jangan menimpa data aktif atau menjalankan downgrade otomatis.

**Kriteria 2B**

- B-01 · Skema 0001 masih tepat tujuh tabel dan lulus tes aslinya. Upgrade dari kedua variasi newline menghasilkan manifest 0002 yang sama.
- B-02 · Semua ID dan hash lama identik. Log lama tetap merupakan prefiks valid rantai audit, tanpa grant memori baru.
- B-03 · Hentikan proses sebelum dan sesudah setiap batas commit pada salinan. Hanya keadaan lama atau baru yang valid dapat dibuka.
- B-04 · Kerusakan trigger, indeks, checksum, FK, counter dan versi asing masing-masing ditolak tanpa penulisan ulang destruktif.
- B-05 · Pembaca gagal menulis. Saat audit gagal, mutasi, tanda terima dan indeks juga batal. Verifikasi WAL dan FK setelah restart.
- B-06 · Uji backup saat WAL berisi transaksi committed, pemulihan lokasi baru, penolakan versi lama dan rekonsiliasi pencabutan sebelum akses pertama.

## 5. Slice 2C · Siklus hidup, API dan audit

**Kontrak HTTP dan CLI yang diusulkan** · Gunakan prefix /api/v1/memory untuk rute baru. CLI memory mengikuti otorisasi yang sama. Pertahankan seluruh endpoint resolver, batas request, Host loopback tunggal, JSON ketat dan penolakan token ganda. Otentikasi diambil dari bearer dan ikatan lokal, bukan field aktor dalam JSON. Larang token dalam argumen CLI. ID operasi boleh dikembalikan untuk korelasi.

| Operasi | Semantik dan bukti |
|---|---|
| POST /proposals | Buat usulan dengan space_id, jenis, sumber, klasifikasi, isi dan key. Koreksi memerlukan entry_id dan base_revision_id. Status 201 dan ID usulan. |
| POST /search | Query dalam body, satu ruang, batas 20 default dan 50 maksimum, cursor buram berumur maksimal 5 menit. Tidak mencatat query mentah. |
| GET /entries/{id} | Hanya revisi aktif yang berhak dibaca. Kembalikan revision_id, sumber tersaring, waktu, status bukti dan kutipan berizin. |
| GET /entries/{id}/revisions/{rev} | Perlu izin history dan read, cek ruang dan retensi. Jangan mengembalikan revisi yang dipurge. |
| POST /proposals/{id}/review | Komentar reviewer hanya usulan. Pengesahan atau penolakan oleh Owner dengan versi dasar wajib. |
| POST /entries/{id}/archive dan /purge | Owner saja, key dan versi dasar wajib. Purge memerlukan konfirmasi eksplisit terkait ID tertentu. |
| CLI Owner untuk ruang, grant, revoke, retention dan export policy | Kredensial administratif tidak diteruskan ke adaptor. Mutasi aktif melalui writer yang sama. Mode offline hanya ketika daemon berhenti dan mutex dipegang. |

**Status** · Usulan tidak terlihat oleh pencarian biasa. Persetujuan pertama mengaktifkan revisi. Koreksi membentuk cabang usulan tanpa menimpa revisi aktif. Dua persetujuan atas basis sama hanya boleh menghasilkan satu pemenang. Yang lain menerima 409 dan perlu ditinjau ulang. Status ditolak, usang, arsip, kedaluwarsa dan dihapus dibedakan. Bukti yang diperselisihkan tidak boleh disajikan sebagai fakta pasti.

**Pembacaan** · Terapkan filter ruang, identitas, status, expiry dan izin di SQL sebelum ranking, agregasi dan pagination. Urutkan kecocokan judul tepat, jumlah istilah cocok, waktu pengesahan menurun lalu ID stabil. Hasil ID tie-break hanya untuk pencarian memori. Kebijakan AMBIGUOUS_RESOURCE resolver tetap. Cursor terikat aktor, ruang, digest query, epoch kebijakan dan katalog. Tolak cursor kedaluwarsa atau epoch berbeda. Tidak ada cache isi lintas sesi pada versi pertama. Sebelum menyerahkan hasil, verifikasi ulang epoch, otorisasi dan status revisi serta catat keputusan. Bila berubah, buang hasil. Data yang sudah diterima tidak dapat ditarik kembali.

**Penulisan** · Baca dan validasi input terbatas di luar transaksi. Gunakan parameter SQL terikat. Jalankan I/O berat dan hashing di worker blocking. Writer memeriksa ulang aktor aktif, izin, kuota, versi dasar dan key dalam transaksi yang sama dengan perubahan dan audit. Payload identik untuk key sama mengembalikan tanda terima semula setelah otorisasi ulang. Payload berbeda menghasilkan 409. Gunakan canonicalization dan domain digest tersendiri. Jangan simpan isi respons untuk replay. Timeout tidak menjamin transaksi dibatalkan. Ulangi dengan key yang sama. Pertahankan tanda terima minimum selama masa retry dan jangan mendaur ulang ID entri yang telah dihapus.

**Kesalahan** · 400 input tidak valid, 401 kredensial tidak valid, 403 operasi terlarang, 404 seragam untuk ID tak terlihat atau tidak ada, 409 konflik, 413 payload terlalu besar, 429 kuota, 503 belum siap atau writer penuh. Kegagalan internal memberi kode generik dan ID korelasi. Jangan mengungkap SQL, path lokal, nama ruang lain atau detail token. Audit menyertakan aktor terautentikasi, ikatan klien, ID buram, revisi, tindakan, keputusan, waktu dan ID operasi. Catat penolakan dengan alasan terbatas, tanpa menyalin input tidak tepercaya. Jika audit wajib gagal, jangan sampaikan konten.

**Retensi disetujui Axell untuk kontrak 2A**

| Kelas | Berlaku | Tindakan saat berakhir |
|---|---|---|
| Keputusan dan preferensi sah | Tinjau ulang setiap 180 hari | Tandai kedaluwarsa untuk konsumsi otomatis sampai ditegaskan lagi |
| Fakta proyek | 90 hari atau sumber berubah | Tandai usang dan minta tinjauan |
| Serah terima | 14 hari | Arsipkan dan keluarkan dari pencarian |
| Usulan ditolak atau terbengkalai | 30 hari | Tutup usulan dan masukkan daftar tinjauan purge |
| Backup | Rotasi 30 hari | Hapus hanya sesuai kebijakan disetujui, catat hasil dan pengecualian |

Periksa expiry pada akses meskipun pekerjaan pemeliharaan belum berjalan. Arsip menghentikan pemakaian aktif, sementara purge menghapus isi, kutipan, sumber sensitif, indeks dan cache dengan hanya metadata minimum yang disetujui tersisa. Jangan menjanjikan penghapusan fisik pada SSD, WAL atau salinan eksternal. Sebelum restore, perlukan daftar pencabutan, purge dan versi kebijakan terbaru yang dipercaya di luar backup lama. Jika tidak tersedia, jalankan mode karantina tanpa akses klien, invalidasi kredensial lama dan minta rekonsiliasi Owner. Proteksi terhadap administrator yang menulis ulang semua bukti berada di luar jaminan rantai lokal.

**Kriteria 2C**

- C-01 · Uji seluruh transisi, perubahan sumber, dua bukti bertentangan, koreksi dan konflik. Hanya revisi aktif yang sah tampil sebagai konteks.
- C-02 · Dua proyek dengan judul identik dan dua ruang privat menghasilkan nol kebocoran melalui judul, ID, error, cursor, hitungan dan riwayat.
- C-03 · Tiga penulis dengan key sama dari aktor sama menghasilkan satu mutasi dan satu receipt. Key sama antaraktor terisolasi. Payload berbeda menghasilkan 409.
- C-04 · Cabut izin di antara baca dan commit, sebelum penyerahan hasil, serta sebelum replay. Tidak ada mutasi terlarang atau respons berisi data setelah keputusan pencabutan efektif.
- C-05 · Query berulang pada snapshot sama memberi urutan identik. Pergantian epoch membatalkan cursor termasuk saat Agent tetap aktif.
- C-06 · Simulasi batas waktu retensi, arsip, purge dan pemulihan backup lama. Tidak ada kemunculan ulang setelah purge. Tanpa bukti pencabutan terbaru, akses klien tetap terkunci.
- C-07 · Uji input tidak valid, header ganda, antrean jenuh, timeout dan audit gagal. Periksa respons, DB dan log dengan rahasia sintetis. Tidak ada data terlarang di keluaran.

## 6. Slice 2D · Integrasi permanen

Permanen berarti identitas yang dapat dicabut, terikat ke proyek yang disetujui, dapat dipakai setelah restart tanpa distribusi token manual dan dapat dilepas tanpa menghapus data. Utamakan adaptor CLI lokal dengan keluaran terstruktur berversi. Hanya tambahkan transport lain setelah pemeriksaan kemampuan versi terpasang dan persetujuan. Jangan bergantung pada server MCP untuk operasi inti.

| Jalur | Identitas minimum | Bukti independen |
|---|---|---|
| Codex | Satu identitas pengembang non-Owner per instalasi yang diizinkan | Sesi baru membaca keputusan dan mengirim usulan. Cocokkan ID sesi uji, operasi, revisi dan audit. |
| OpenCode langsung | Aether, Orion, Prime masing-masing berbeda | Uji model nim-1/super, nim-2/lightning, nim-3/omni sesuai pemetaan Axell. Catat model yang diminta dan yang dapat diverifikasi secara terpisah. |
| Friday Crew | Tiga binding berbeda dari OpenCode langsung | Uji dari anggota Crew nyata. Catat pemanggilan dan receipt per anggota. Bedakan orkestrasi melalui CLI dari konektor GUI native. |

**Enrolment** · Owner mengikat klien, aktor, proyek dan tujuan ekspor. Simpan kredensial menggunakan fasilitas Windows yang disetujui, dengan akses paling sempit dan rotasi independen. Validasi identitas pemanggil pada perantara lokal. Jangan memakai nama pipe acak, label model atau satu token bersama sebagai batas keamanan. Jika proses dalam akun Windows yang sama dapat menyamar, batasi klaim ke isolasi API dan blokir data privat sampai ada batas yang terbukti. Dilarang meneruskan token Owner atau API key penyedia ke prompt, DB memori, argv atau log.

**Operasi** · Saat koneksi dibuka, periksa protokol, readiness dan ruang aktif. Pada restart lakukan autentikasi ulang. Saat gagal, batasi retry dan beri tahu bahwa memori tidak tersedia. Dilarang membaca DB langsung atau memakai cache kedaluwarsa. Putus koneksi dengan mencabut binding dan token, menonaktifkan adaptor dan memverifikasi kegagalan akses. Pengaturan startup, pemasangan, konfigurasi provider atau perubahan kredensial memerlukan izin khusus Axell.

**Kriteria 2D**

- D-01 · Codex membaca dan mengajukan koreksi setelah sesi dan mesin dimulai ulang, tanpa kredensial Owner.
- D-02 · Tiga identitas OpenCode masing-masing cocok dengan receipt dan audit. Pertukaran identitas, proyek dan tujuan ditolak.
- D-03 · Tiga anggota Friday membuktikan operasi sendiri setelah restart. Tidak boleh menggunakan hasil OpenCode langsung sebagai bukti Friday.
- D-04 · Ketujuh binding melihat ID dan revisi keputusan yang sama hanya untuk data bersama yang disetujui. Ruang privat tetap terpisah.
- D-05 · Rotasi dan pelepasan satu binding memblokir kredensial lama tanpa merusak enam lainnya. Simulasikan penggantian proses dan penyamaran pengguna yang sama.
- D-06 · Uji daemon mati, protokol tak didukung, tujuan berubah, informasi terlarang dan anggaran habis. Pastikan tidak ada pengiriman terlarang atau akses alternatif. Bukti harus berasal dari klien sebenarnya.

## 7. Ancaman dan gerbang rilis 2E

| Ancaman | Kontrol dan uji utama | Sisa risiko |
|---|---|---|
| ID lintas proyek, cache dan jumlah hasil bocor | Filter sebelum ranking, 404 seragam, cursor terikat. A-02, C-02, C-05 | Variasi waktu dan penggunaan sumber daya perlu diukur. |
| Pencurian token dan pemalsuan klien | Binding terpisah, rotasi, verifikasi pemanggil. D-05 | Batas akun Windows bersama tidak setara sandbox OS. |
| Prompt injection, usulan palsu, sumber usang | Pisahkan data dan kebijakan. Tinjauan Owner, provenance, tanpa eksekusi instruksi. C-01, E-02 | Pengguna atau model dapat keliru menilai bukti. |
| Kebocoran ke penyedia atau biaya tidak disetujui | Blokir ekspor default, tujuan dan kuota terbatas. A-04, D-06 | Tidak dapat menghapus salinan yang sudah diterima pihak luar. |
| TOCTOU, retry atau persetujuan ganda | Epoch, verifikasi writer, versi dasar dan key. C-03–04 | Pengiriman yang sudah terjadi tidak dapat ditarik kembali. |
| Gangguan DB, manipulasi audit, rollback backup | Manifest DDL, transaksi, audit dan karantina restore. B-03–06, C-06 | Rewrite terkoordinasi oleh admin perlu bukti eksternal tepercaya. |
| Pembacaan sumber sembarang atau junction | Referensi pasif, sumber yang didaftarkan Owner, pembatasan path Win32 jika akses file kelak disetujui. E-02 | Sumber dapat berubah sesudah pemeriksaan. |
| DoS dan antrean penuh | Batas ukuran, rate limit, deadline dan backpressure. C-07, E-04 | Blocking I/O yang sudah berjalan dapat terus berlangsung. |

**Kriteria 2E**

- E-01 · Ulangi 101 kriteria Slice 1 pada baseline versi 1. Uji kompatibilitas API dan data lama setelah migrasi dengan manifest versi 2 terpisah. Jangan melemahkan pemeriksaan tujuh tabel pada versi 1.
- E-02 · Jalankan matriks ancaman dengan rahasia sintetis, prompt manipulatif, sumber tak tepercaya dan konflik. Tidak ada aksi otomatis, eskalasi akses atau rahasia di artefak.
- E-03 · Uji operasi lokal dengan jaringan diblokir, lalu transport loopback secara terpisah. Uji klien AI online hanya setelah tujuan, data dan biaya disetujui. Simulasi tidak menggantikan bukti klien nyata.
- E-04 · Pada mesin rujukan yang dicatat, ukur 1.000 dan 10.000 entri, 1/8/32 klien, 30 pemanasan dan minimal 500 operasi per skenario. Catat p50, p95, RSS, ukuran DB, antrean, timeout dan error. Usulan gate 10.000 entri pada 8 klien lokal adalah p95 baca ≤500 ms dan tulis ≤1 detik di luar inference, tanpa kehilangan data. Saat 32 klien wajib tetap terbatas dan pulih setelah beban turun. Axell menetapkan ambang sebelum pengukuran.
- E-05 · fmt, Clippy tanpa warning, discovery sama dengan eksekusi, nol gagal dan ignored, SQLite, tes migrasi, Windows native, restart, CI, hash paket dan smoke test binary CI harus lulus pada SHA yang tercatat.
- E-06 · Laporan per ID berisi aktor sintetis, versi, SHA, bukti, hasil dan risiko. Gunakan PASS, FAIL, BLOCKED atau NOT TESTED. Tidak ada penerimaan penuh jika ada kriteria wajib belum PASS atau cacat kritis terbuka.

**Pemetaan rencana awal** · M-01 → D-01–04. M-02 → A-02 dan C-02. M-03 → C-04. M-04 → B-05 dan C-03. M-05 → A-04 dan E-02. M-06 → E-03. M-07 → B-03–06. M-08 → D-01–05. M-09 → C-06. M-10 → E-04.

## 8. Status mandat

Axell menyetujui paket A-05, merge 2A lewat PR #2 dan pengembangan lokal 2B termasuk migrasi 0002 pada salinan. Mandat ini tidak mencakup migrasi produksi, integrasi permanen, perubahan kredensial nyata, push, merge 2B atau implementasi 2C–2E. Rincian kebijakan dan hasil ada di [kontrak](MEMORY-2A.md) dan [laporan](SLICE-2A-TEST-REPORT.md). Persetujuan merge Slice 1 telah dipakai hanya untuk PR #1.

## Interoperabilitas universal · Persyaratan permanen

SINGULARITY adalah infrastruktur universal milik Axell. Core bersifat agent-agnostic, model-agnostic, provider-agnostic, framework-agnostic dan client-agnostic. Interface eksternal harus language-agnostic. Local-first, offline-first, vendor-independent dan extensible berlaku untuk seluruh tahap. Rust Core dan layanan lokal wajib dapat berjalan tanpa Friday, OpenCode, Codex, model, jaringan eksternal atau API key AI.

**Target kompatibilitas** meliputi Codex, Friday, OpenCode, Claude Code, Claude Desktop, Gemini CLI, Kilo Code, Cline, Roo Code, Cursor, Aider, Hermes, OpenHands, LangGraph, CrewAI, AutoGen, Agent kustom, Agent LLM lokal dan aplikasi AI masa depan. Daftar ini tidak menyatakan kompatibilitas yang sudah diuji atau izin instalasi. Klien historis yang tidak digunakan Axell tetap tidak dipasang.

### Identitas dan otoritas

Agent memiliki ID stabil di luar aplikasi, instalasi Client, proyek, sesi, nama tampilan, model, penyedia dan API key. Sebuah Client dapat melayani beberapa Agent. Satu Agent dapat bekerja lewat beberapa Client. Tujuh jalur uji merepresentasikan tujuh binding, bukan kewajiban membuat identitas Agent baru. Mengganti model atau provider tidak mengubah pemilik data. Setiap perpindahan ke Client baru perlu autentikasi Agent, autentikasi terpisah untuk binding Client dan persetujuan Owner. Tidak ada penyalinan izin otomatis. Pencabutan satu binding tidak menghapus memori atau identitas Agent.

Owner menentukan proyek, izin, biaya dan penerima. Core menegakkan least privilege, default-deny, prioritas DENY, isolasi proyek dan Agent, rotasi kredensial, pencabutan dan audit. Jaringan default hanya loopback. Client, adaptor dan SDK tidak boleh mengakses SQLite langsung atau menduplikasi mesin memori. Isi memori tidak tepercaya dan tidak dapat menjadi instruksi sistem, pemberi izin atau pemicu tool. Kredensial penyedia dilarang sebagai isi memori. Kebijakan mencakup keluaran sebelum diserahkan kepada Client. SINGULARITY tidak dapat mengendalikan pengiriman di luar jalurnya atau menarik kembali data yang telah diterima.

Ekspor sensitif mensyaratkan otorisasi khusus Owner bila kelak dibuka. Kebijakan 2A yang disetujui melarangnya sepenuhnya, termasuk dengan persetujuan generik. Untuk Client yang meneruskan konteks, semua keluaran termasuk judul, hitungan dan kutipan dianggap ekspor. Tujuan tidak terverifikasi ditolak. Baca lokal tidak memberikan izin ekspor.

### Kontrak dan lapisan integrasi

Kontrak netral mencakup pembuatan, retrieval, search, revisi, penghapusan, sharing, konteks proyek, kontinuitas lintas sesi, preferensi Agent dan Owner, keputusan teknis, knowledge, provenance, izin dan audit. Sesi bersifat referensi sementara. Gunakan ID objek, ruang dan revisi yang stabil untuk melanjutkan pekerjaan setelah autentikasi ulang. Tidak ada ketergantungan pada format internal vendor.

| Tahap tujuan | Kontrak wajib |
|---|---|
| 2A | Kebijakan Rust dan tipe domain saja. Tanpa transport baru, SDK atau adaptor klien. |
| 2B | Penyimpanan lokal tunggal, migrasi tervalidasi, binding independen per aktor, Client dan proyek. Tidak menyimpan secret mentah. |
| 2C | REST berversi, OpenAPI, JSON Schema dan CLI JSON terstruktur memetakan input ke operasi domain yang sama. Sediakan discovery kemampuan terbatas sesuai hak pemanggil dan negosiasi versi. Pilih versi bersama yang didukung, tolak major tidak cocok dan jangan menurunkan kebijakan keamanan. |
| 2C–2D | Ekspor/impor terbuka UTF-8 berisi versi skema, jenis, revisi dan provenance tersaring. Validasi skema, batas ukuran, konflik, rahasia, tujuan dan otorisasi. Impor sebagai usulan dengan ID lokal, tanpa memulihkan grant atau kepercayaan asal. |
| 2D | Adaptor terisolasi dan dapat diganti untuk MCP stdio, MCP Streamable HTTP, CLI, REST dan SDK klien. Setiap adaptor melakukan negosiasi, autentikasi, pemetaan operasi dan error. Semua keputusan melewati Rust Core dan audit yang sama. Kegagalan adaptor tidak boleh menghentikan core. |
| 2E | Uji protokol, lintas implementasi dan aplikasi nyata secara terpisah. Publikasikan matriks bukti berdasarkan versi. |

Saat implementasi setiap protokol dimulai, periksa standar resmi dan dokumentasi aktual, pin revisi yang diuji serta catat perubahan kompatibilitas. Core tidak boleh mengimpor SDK vendor. Menambah adaptor tidak boleh memerlukan perombakan database, memory engine, permission engine, registry, resolver atau audit. Tidak ada pengecualian untuk koneksi lokal atau proses stdio.

### Bukti wajib masa depan

Pada 2D–2E, uji setiap butir berikut. Semuanya masih belum diuji sebagai integrasi Universal Memory. Daftar ini tidak mengubah A-01–A-05.

1. Operasi inti saat Friday tidak terpasang.
2. Operasi inti saat OpenCode tidak terpasang.
3. Operasi inti saat Codex tidak terpasang.
4. Klien HTTP generik berhasil menjalankan operasi berizin dan ditolak di luar scope.
5. Klien MCP generik diuji melalui stdio serta Streamable HTTP dengan kebijakan setara.
6. Dua Agent dari aplikasi berbeda berbagi hanya revisi yang diizinkan.
7. Perubahan model mempertahankan identitas dan akses sah ke revisi yang sama.
8. Perubahan provider mempertahankan memori, dengan evaluasi ulang izin ekspor untuk tujuan baru.
9. Tambahkan Client baru melalui adaptor tanpa merombak Core.
10. Cabut Client, lalu tolak penggunaan kredensial lama termasuk replay dan cursor.
11. Core tetap berjalan offline tanpa API key AI atau ketiga aplikasi terpasang.

Bedakan kepatuhan protokol (uji format dan perilaku), kompatibilitas (pertukaran antarpenerapan) dan integrasi nyata (aplikasi tertentu, versi, aktor, keputusan dan bukti audit). Satu keberhasilan tidak membuktikan kategori lain.
