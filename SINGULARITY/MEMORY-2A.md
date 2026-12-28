# Kontrak Rust Universal Memory 2A

Pemilik kebijakan adalah Axell. Acuan berlaku bersama [Master Blueprint](../MASTER-BLUEPRINT.md) dan [spesifikasi](SLICE-2.md). Implementasi berada di [tipe domain](src/memory/mod.rs) dan [mesin otorisasi](src/memory/policy.rs). Modul ini hanya mengevaluasi metadata di dalam proses tepercaya. Belum ada penyimpanan memori, pembacaan isi, transport atau pengiriman model.

## API dan batas kepercayaan

1. Core tepercaya memanggil `Policy::new(db, owner)` memakai koneksi autentikasi Slice 1 dalam autocommit. Gunakan satu instance aktif. Status awal kosong. Objek Policy tidak boleh diserahkan ke plugin. Transaksi terbuka, kursor SQLite aktif, kegagalan autentikasi dan karantina menutup akses.
2. Core menentukan UUID v4 untuk proyek dan Client. ID aktor berasal dari akun aktif Slice 1. `enroll(owner, actor, binding, delivery)` mengikat aktor, Client dan proyek, memerlukan kedua bukti serta menerbitkan token Client acak. Simpan token di pengelola rahasia milik Client. Hanya hash berada di Policy. Klien tidak menerima token Owner. Model, provider, sesi, label Crew, cwd dan alias tidak dapat dipakai sebagai ID. ID proyek tetap ketika folder berpindah.
3. Axell memilih Local hanya untuk proses tepercaya yang tidak meneruskan data. Forwarding mengikat satu ID tujuan yang diverifikasi di luar modul. Unknown ditolak. Owner hanya Local. Pindah aplikasi memerlukan pendaftaran baru dengan ID aktor lama. Perubahan provider harus memeriksa ulang tujuan. Rotasi token aktor memerlukan pendaftaran ulang. Rotasi binding menghapus seluruh aturan binding termasuk deny, sehingga kembali ke default-deny.
4. Axell mengelola daftar referensi melalui `set_source` dan izin melalui `add_rule`, `withdraw`, `revoke`. Aturan mencocokkan binding, namespace, kelas, operasi, opsional ID entri dan kedaluwarsa eksklusif UTC milidetik. DENY aktif selalu menang. Withdraw menghapus semua ALLOW operasi dalam scope binding. Revoke mencabut satu binding. Untuk mencabut instalasi lintas proyek, cabut setiap binding terkait.
5. Core menentukan revisi otoritatif, status bukti, klasifikasi dan rute. Jangan deserialisasi Request, Revision atau identitas tepercaya langsung dari klien. `authorize(Credentials, Request, Option<Approval>)` mengautentikasi ulang kedua token. Hasil hanya Decision atau Denied. Jangan menyimpan hasil sebagai kapabilitas. Ulangi pemeriksaan sebelum efek nyata.
6. `approve` memerlukan token Axell dan menghasilkan persetujuan sekali pakai maksimal 300 detik untuk pasangan binding dan permintaan persis. Setiap perubahan kebijakan membatalkan persetujuan lama. Saat digunakan, bukti Owner penerbit dan aktor harus masih cocok dan aktif dalam satu snapshot SQLite. Periksa waktu UTC serta durasi monoton. Approval dikonsumsi bahkan pada kegagalan. Decision hanya hasil pemeriksaan dan tidak boleh menjadi tiket pengiriman. Untuk ekspor, buat `Export::screened` dari byte final yang telah diperiksa termasuk semua metadata. Kuota adalah batas sekali kirim dari Axell. Periksa `matches_payload` lagi sebelum pelepasan. Perubahan satu byte, revisi atau tujuan memerlukan persetujuan baru. Tidak ada kuota kumulatif atau pengirim di 2A.

## Matriks izin

Semua sel mensyaratkan izin eksplisit. Hak administrasi konfigurasi Policy memakai autentikasi Owner terpisah dari Admin pada entri. Tidak ada izin dari wildcard resource, nama aplikasi atau jabatan Agent.

| Operasi | Prasyarat | Pembatasan |
|---|---|---|
| Local Metadata | Search | Aktif, lokal. Tidak termasuk kutipan |
| Local Content | Read | Aktif, lokal |
| Local History | Read + History | Aktif atau superseded, lokal, per revisi |
| Propose | Write | Penulis sendiri, proposed, tanpa induk |
| ProposeUpdate | Read + Update | Lokal saja untuk revisi aktif. Preferensi Owner hanya oleh Axell |
| Review | Read + Review | Proposed, lokal. Tidak mengaktifkan revisi |
| Share | Read + Share sumber, Write ruang tujuan | Axell lokal dan persetujuan khusus. Project aktif ke Shared baru, akses penerima terpisah |
| Delete | Delete | Axell dan persetujuan khusus, hanya archived, rejected atau revoked |
| Admin | Admin | Axell lokal dan persetujuan khusus |
| Export | Izin tampilan + Export | Forwarding, tujuan cocok, persetujuan khusus, bukti terverifikasi dan digest, biaya nol |

Owner privat hanya untuk Axell. Agent privat memerlukan kecocokan aktor, penulis dan proyek. Keduanya menerima kelas private atau sensitive. Project menerima project atau sensitive pada ID proyek yang sama. Shared hanya menerima shared dengan ID ruang dan binding penerima eksplisit. Sensitive selalu perlu persetujuan khusus bahkan untuk akses lokal. Private dan sensitive dilarang diekspor. Bukti stale atau disputed dikeluarkan dari pencarian, baca biasa, sharing dan ekspor. Riwayat memerlukan hak tersendiri.

## Paket A-05 yang disetujui Axell

- Sumber terbatas pada input eksplisit Axell, usulan Agent dan referensi proyek yang diizinkan. Simpan pencipta, waktu UTC, jenis sumber, ID referensi bila relevan, digest bila tersedia dan status bukti. Kepemilikan tetap pada Axell. Referensi tidak memicu akses jaringan atau file.
- Tujuh jalur Client mencakup Codex serta Aether, Orion dan Prime masing-masing melalui Friday dan OpenCode. Empat aktor logis selain Axell. Ini katalog pengujian, tanpa pemberian akses nyata. Tidak ada tujuan eksternal bawaan.
- Tinjau keputusan dan preferensi setelah 180 hari, fakta dan pengetahuan setelah 90 hari, serah terima setelah 14 hari, usulan ditolak atau terbengkalai setelah 30 hari. Batas eksplisit yang lebih pendek menang. Tinjauan tidak memicu penghapusan otomatis. Rotasi backup 30 hari. Biaya diizinkan nol.
- `Revision::can_transition` menguji ID dasar dan transisi status. Hanya Axell dapat mengesahkan usulan pada tahap layanan. Revisi baru wajib mempertahankan induk dan sejarah. Purge menghilangkan isi dan mempertahankan penanda penghapusan. `quarantine` menutup instance sampai dibuang. Pemulihan wajib memeriksa kebijakan terbaru, pencabutan, penghapusan dan turunan sebelum membentuk instance baru.

## Model ancaman dan risiko tersisa

| Ancaman | Kontrol 2A | Kewajiban sebelum pemakaian produksi |
|---|---|---|
| Pemalsuan identitas atau perpindahan proyek | Dua bukti, UUID bertipe, pemeriksaan akun aktif, deny dominan | Proteksi token per proses, inventaris binding dan pencabutan persisten |
| Prompt injection dan kebocoran rahasia | UntrustedText membungkus teks sebagai data tanpa peran atau alat. Policy tidak menerima prompt | Pisahkan data dari instruksi sistem. Tolak token, kredensial provider, .env, chat mentah dan klasifikasi meragukan sebelum penyimpanan atau ekspor. Pembungkus JSON tidak menjamin kepatuhan model |
| Kebocoran melalui jumlah, judul, cache dan kutipan | Hak Search terpisah, Forwarding tidak dapat membaca lokal | Filter sebelum agregasi, ranking, cursor dan cache. Verifikasi rute dan kuota di batas pengiriman. Aplikasi yang sudah menerima data dapat mengirim sendiri di luar kendali Core |
| Replay, TOCTOU, rollback waktu dan pemulihan lama | Epoch acak, persetujuan sekali pakai, autocommit, karantina, tenggat diperiksa saat akses | Single Writer Actor mengecek ulang versi, jam, status, epoch dan izin secara atomik. Sinkronkan perubahan akun dan pemulihan. Perubahan lintas koneksi setelah keputusan tetap memerlukan validasi ulang sebelum efek nyata |
| Provenance palsu atau salinan bocor | Referensi terdaftar per proyek, validasi penulis, ekspor terbatas | Validasi bukti di Core, revisi imutabel, salinan tersaring ber-ID baru, larang siklus dan cabut turunan |
| Bypass audit atau database | Policy hanya membaca autentikasi. Akses ke koneksi khusus Core | Sebelum melepas hasil, catat keputusan dan penolakan lewat writer dalam rantai audit. Gunakan ID korelasi, aktor, Client, proyek, operasi, versi kebijakan, ID revisi, tujuan, waktu dan hasil minimal. Jangan catat token, query, isi atau prompt. Tolak bila audit gagal |

Katalog kebijakan ini volatil. Tidak ada perubahan schema, tabel permissions, audit Slice 1, WAL, resolver atau Single Writer Actor. Pemeriksaan ini tidak melindungi terhadap proses Core yang telah dikuasai, pembacaan database langsung oleh administrator OS atau kebijakan palsu dari kode tepercaya. Tahap berikutnya membutuhkan persetujuan terpisah.
