# MEMORY-2C · Kontrak P0 yang disetujui untuk Universal Memory

**P1 · K1–K6 APPROVED BY OWNER (Axell)** — ChatGPT memberikan independent technical review PASS pada tingkat desain. Axell secara eksplisit menyetujui K1–K6 sesuai P0 `552836c4b35744304af3e3ffb9443e55604ca5f2` dan mengizinkan implementasi P1 saja. Persetujuan ini tidak mengaktifkan disclosure privat, migrasi, rute, perubahan CI atau tahap P2 dan seterusnya. Hasil runtime C-01–C-07 belum diuji.

**Amendemen P2A.** Axell mengizinkan [ArchiveRevision](SLICE-2C-P2A-CONTRACT-AMENDMENT.md) setelah persetujuan desain teknis independen ChatGPT. Hanya kontrak dan decoder. Layanan, otorisasi aktual dan purge multi-revisi end-to-end belum tersedia.

| Acuan | Nilai yang dikunci untuk review |
|---|---|
| [Arsitektur](SLICE-2C-IMPLEMENTATION-PLAN.md) | `1014ac2013b946f9e03c905c500500395b9309b9` |
| Implementasi | `64ed72c67e1ecf32cb277fc2e9cfa33fc71f8111` |
| Otoritas | [Master Blueprint](../MASTER-BLUEPRINT.md), [SPEC](SPEC.md), [keamanan](SECURITY.md), [2A](MEMORY-2A.md), [2B](MEMORY-2B.md), [SLICE-2 §5](SLICE-2.md) |

C-01–C-07 tetap berlaku verbatim di sumber resmi. Bila ada konflik, tahan operasi dan minta keputusan Axell. Kontrak HTTP v1, format audit dan versi DB adalah sumbu versi terpisah. Rust Core, Tokio, Axum loopback, SQLite WAL/FULL, FK, reader query_only dan Single Writer Actor tetap dipertahankan. HTTP dan CLI memakai keputusan domain yang sama. Tidak ada akses DB dari Client, adaptor atau UI. Model, provider, aplikasi dan sesi tidak menentukan identitas atau izin.

## 1. K1 · Migrasi dan validasi sejarah

Rujukan implementasi [database](src/database/mod.rs) baris 178–320, [schema](src/database/memory_schema.rs) baris 34–137, 161–295 dan 350–447, [validator 2B](src/memory/storage/integrity.rs) baris 9–168. Pilih manifest dari seluruh urutan versi dan checksum, bukan hanya nilai maksimum. Bandingkan tabel, indeks dan trigger secara persis dengan referensi berurutan. Tolak versi asing, duplikat, celah, checksum salah, FK gagal dan basis tak dikenal tanpa reset. Hanya init eksplisit di root baru tanpa marker dapat membuat v1.

| Riwayat | Syarat buka | Operasi dan kompatibilitas |
|---|---|---|
| 0001 | 7 tabel. Pertahankan checksum LF dan CRLF yang sah serta validasi audit lama. | Resource v1. Layanan 2C memberi 503. Aktivasi eksplisit offline 1→2. Backup praaktivasi v1 tidak memenuhi restore memori. |
| 0001+0002 | 18 tabel, 0002 LF, metadata, receipt, seal dan marker v2 valid. | Core 2B tetap berlaku. HTTP 2C memberi 503. Hanya upgrade offline 2→3 yang diotorisasi. |
| 0001+0002+0003 | Manifest v3 dan checksum LF harus disahkan sebelum uji. Satu transisi sah, replay dan seal v3 lengkap. | Buka layanan setelah verifikasi ulang. Tidak ada append baru yang langsung mengaktifkan input Owner. Binary 2B harus menolak v3. |

**Urutan upgrade yang diizinkan untuk rancangan.** Hanya salinan uji terisolasi setelah mandat terpisah. Hentikan daemon, drain, ambil mutex, autentikasi Owner, periksa kapasitas, integritas, DDL, FK, rantai, validator dan marker. Backup SQLite konsisten termasuk WAL, buktikan restore di lokasi lain. Kunci snapshot sumber dengan BEGIN IMMEDIATE dan cocokkan ulang dengan bukti asal. Dalam satu transaksi catat transisi, proyeksi, manifest, audit dan seal. Tanpa grant implisit. Prepare marker lama/baru terikat path, sync dan ganti atomik, COMMIT, finalisasi marker, tutup lalu buka ulang sebelum ready. Verifikasi versi yang sama pada preflight, startup, setiap operasi, perubahan identitas, backup, restore dan reconcile. Tidak ada perubahan 0001/0002 atau migrasi diam-diam.

**Invarian validator.** Setiap kegagalan menutup akses.

1. Sebelum transisi, validasi v2 utuh dengan aturan asli. Event transisi unik mengikat versi, checksum, sequence dan hash ujung audit, hash MEMORY_COMMIT terakhir, generation, fingerprint asal serta komitmen atas ID dan digest bukti imutabel dalam urutan dan encoding kanonis. Kepala audit umum bisa berbeda dari kepala MEMORY_COMMIT. Jangan menyimpan isi tambahan. Tolak batas ganda atau data v3 sebelum batas.
2. Verifikasi seluruh rantai. Rekonstruksi awalan v2 dari append, retry dan retire dengan identitas historis. Pertahankan ID, binding, penulis, recorded_ms, metadata awal, parent, ordinal, evidence awal, satu receipt append per revisi dan keterkaitan digest. Uji scope dan source pada saat pencatatan. Jangan menilai kepenulisan lama dengan ACL hari ini. Bandingkan dengan bukti keadaan batas, bukan kepala setelah promosi. Seal v2 penuh hanya dapat dihitung ulang jika snapshot asal masih ada.
3. Setelah batas, replay hanya event memori v3 yang dikenal. Pertahankan kontrak audit Slice 1. Pisahkan keputusan efektif dari metadata lama. Validasi relasi dua arah antara usulan, calon, pengusul, keputusan, penerbitan, sumber dan receipt. Tolak duplikasi, orphan, siklus, lintas ruang, ordinal melompat atau keputusan tanpa bukti. Cocokkan keadaan hasil replay dengan kepala, ACL, binding, epoch, tenggat, status, bukti, generation dan tombstone aktual. Fingerprint v3 berdomain sendiri meliputi seluruh tabel memori baru. Uji perubahan semantik dengan snapshot yang dihitung ulang.
4. Sebelum purge, verifikasi digest isi dan digest append lama bila berlaku. Sesudah purge, buktikan keputusan sah, urutan, tombstone, digest dan receipt minimum serta ketiadaan seluruh payload terkait. Digest teks yang sudah dihapus tidak dapat dihitung ulang. Tidak boleh merekonstruksi isi dari backup untuk memenuhi pemeriksaan ini.

**Rollback dan pemulihan.** Sebelum prepare, rollback hanya ke keadaan lama terverifikasi. Jika COMMIT gagal, hanya rollback eksplisit yang sukses dalam proses sama boleh mengembalikan marker lama. Pada restart, pasangan pending hanya boleh diselesaikan jika sisi baru cocok dengan snapshot tervalidasi dan sisi lama cocok dengan MEMORY_COMMIT sebelumnya. Sisi lama yang pending, kehilangan marker aktif, finalisasi gagal atau hasil ambigu menutup akses sampai verifikasi tepercaya. Tidak ada downgrade otomatis atau overwrite DB aktif.

Pasangan (backup, sumber aktif) yang diizinkan hanya (2,2), (2,3), (3,3). Validasi backup berdasarkan versinya dalam karantina tanpa marker dan tanpa akses Client. Wajib Owner aktif, mutex sumber dan tujuan, tujuan baru, prefix audit sama sampai sequence dan hash backup serta batas 2→3 yang sah bila lintas versi. Ambil snapshot **sumber terkini**, termasuk purge, rotasi, turunan dan pencabutan. Jangan menggabungkan baris lama. Tulis marker terikat tujuan, verifikasi reopen, batalkan cursor, sesi dan consent, serahkan otoritas tunggal setelah sumber lama berhenti. Tanpa bukti terkini, tetap karantina. Administrator yang mengganti semua bukti di luar jaminan lokal.

## 2. K2 · Identitas, izin dan consent

Satu bearer akun aktif dan satu bukti Client independen. Core mencari binding (actor_id, client_id, project_id) dari hash bukti unik dan mencocokkan kedua token, role, status dan delivery pada snapshot yang sama. Selector space_id tidak memindahkan proyek. Owner hanya Local. Unknown dan Forwarding ditolak untuk keluaran 2C termasuk metadata. Rotasi akun atau disable membatalkan seluruh binding akun. Re-enrolment satu binding tidak mewarisi grant. Withdraw hanya menarik ALLOW. DENY aktif pada ruang atau objek selalu menang. Tanpa ALLOW eksplisit, tolak. Tidak ada pewarisan izin resource.

Owner privat hanya untuk Owner. Agent privat terikat actor, author dan project. Keduanya hanya private/sensitive. Project hanya project/sensitive untuk proyek cocok. Shared hanya shared dengan penerima eksplisit per binding, tanpa perluasan otomatis. AgentPreference dan OwnerPreference tetap dalam namespace masing-masing. Tidak ada ACL wildcard baru.

| Jalur | Otorisasi dan hasil |
|---|---|
| Konfigurasi | Owner autentik sesuai 2B dapat mengelola binding, grant dan sumber. Tanpa hak membaca entri otomatis. |
| Administrasi tanpa isi | Owner Local dengan tindakan, target buram dan basis spesifik. Admin untuk membatasi, Delete untuk purge, konfirmasi sekali pakai. Hanya receipt buram. Tanpa judul, digest isi, hitungan, daftar identitas atau bukti keberadaan tersembunyi. Untuk privat Agent, perluasan tingkat objek tetap ditolak sampai ada otorisasi khusus yang disetujui dan dapat dipenuhi tanpa bypass 2A. |
| Pengungkapan privat Agent kepada Owner | **DISABLED**. Tidak ada endpoint atau grant implisit. [Policy::in_scope](src/memory/policy.rs) tetap berlaku. Desain masa depan memerlukan mandat tersendiri, persetujuan Agent dan Axell, hak tampilan tepat, revisi, field, tujuan lokal, expiry, audit dan DENY dominan. Tidak ada impersonasi, ekspor atau pengesahan buta. Bila review memerlukan isi, calon tetap tertutup. |

Consent terpisah dari ACL dan dari keputusan approve proposal. Core memverifikasi konfirmasi Axell pada kanal Owner tepercaya, terikat Owner aktif, binding tujuan, operasi, target, base, digest parameter, epoch, batas keluaran dan tujuan. Durasi usulan 30 detik, tidak pernah melebihi 300 detik 2A. Status issued → consumed pada percobaan pertama termasuk gagal, atau invalid karena waktu, perubahan kebijakan, rotasi atau restart. Konsumsi tidak boleh pulih lewat rollback operasi. Tidak ada token Owner atau approval dalam DTO. Bila tidak tersedia, tolak. Sensitive selalu memerlukan consent spesifik termasuk metadata. Tidak ada persetujuan batch generik. Baca lokal tidak mengizinkan ekspor.

## 3. K3 · Proposal, revisi dan retry

### Mesin keadaan

| Dari dan pemicu | Prasyarat tambahan | Hasil atomik |
|---|---|---|
| Belum ada → propose baru | Write, sumber terdaftar bila relevan, jenis dan kelas sesuai, entry dan base null | Core mencadangkan entry_id baru, proposal_id dan candidate_revision_id berbeda, proposal_version 1, Proposed, Unverified. Belum ada kepala publik atau ordinal. Berlaku juga untuk Owner. |
| Active → propose koreksi | Write + Read + Update lokal, entry dan base persis kepala, jenis/ruang tetap | Calon terpisah, basis tetap. Banyak calon boleh menunjuk basis sama. Kepala tidak berubah. |
| Proposed → comment | Read + Review lokal, CAS calon dan versi | Komentar imutabel, versi +1, tetap Proposed. Tidak mengubah isi, basis atau status bukti. Perubahan isi memerlukan usulan baru. |
| Proposed → approve | Read + Review + Admin, Owner Local, consent, sumber, bukti dan kedua tenggat sah, CAS publikasi | Satu keputusan final, versi +1. Hasil keputusan approved mengacu ke revisi Active. Tidak membuat nilai State baru untuk approved. |
| Proposed → reject | Hak keputusan sama, CAS calon, versi dan basis yang direkam | Rejected, versi +1, tanpa penerbitan. Boleh menutup calon yang basisnya sudah kalah. |
| Proposed → Revoked | Owner Local, Admin, consent dan CAS tepat | Tutup tanpa publikasi dan catat tombstone. |
| Active → Superseded | Hanya saat koreksi lain menang | Pindah kepala dan tutup revisi terdahulu dalam transaksi yang sama. |
| Active/Superseded → Archived atau Revoked, Archived → Revoked | Otoritas administratif, consent dan CAS target | Hentikan visibilitas terkait. Untuk non-head perlu selector revisi tepat, tidak memindahkan kepala. |
| Archived/Rejected/Revoked → Purged | Delete, Owner Local, konfirmasi sekali pakai atas ID, jenis target dan basis | Hilangkan payload sesuai §6. Purged terminal. |

Semua pasangan lain ditolak. Status kedaluwarsa dan konflik basis adalah kondisi efektif. Evidence merupakan dimensi terpisah. Perubahan sumber berizin menandai Stale dan menahan turunan. Bukti bertentangan menandai Disputed. Hanya keputusan bukti terpisah yang diaudit boleh menetapkan Verified. Approval tidak membuktikan kebenaran. Stale/Disputed tidak masuk konteks, ranking, kutipan atau publikasi. History berlabel memerlukan hak dan sumber masih sah. Reaktivasi sumber tidak menghidupkan bukti lama.

**CAS.** Writer memuat ulang target dan hak di bawah BEGIN IMMEDIATE. Cocokkan space, proposal_id, candidate_revision_id, proposal_version, status Proposed dan basis yang tersimpan. Untuk approval baru, entry yang dicadangkan belum punya kepala. Untuk koreksi, current_id = base_revision_id dan status Active. Satu perubahan bersyarat harus menang tepat sekali. Buat revision_id publik baru, ordinal 1 dan parent null atau ordinal sebelumnya +1 dan parent = base. Hubungkan satu calon ke satu hasil, pertahankan pengusul dan waktu asal, rekam pengesah terpisah. Dua approval berbeda pada basis sama menghasilkan satu pemenang dan satu 409 bagi pemanggil berhak. Calon kalah tetap Proposed dengan basis tidak berlaku, harus ditutup atau diajukan ulang tanpa rebase otomatis. CAS gagal tidak menerbitkan event sukses/receipt.

**Pengecualian legacy.** Proyeksi tepat satu proposal versi 1 per kepala Proposed 2B dengan ID proposal baru, candidate_revision_id sama dengan ID revisi lama. Pada persetujuan, CAS kepala Proposed yang sama. Promosikan lewat event efektif tanpa insert revisi, ordinal, perubahan author, receipt append kedua atau penulisan ulang metadata. Kepala Active lama tetap aktif. Tanpa judul gunakan nilai kosong, tanpa waktu pengesahan gunakan recorded_ms berlabel legacy hanya untuk ranking. Tidak ada proyeksi atas entri yang telah ditutup.

### Mesin receipt

**Profil kanonis kandidat v1.0.** Susun tuple berurutan [binding (actor, client, project), scope ID atau penanda administratif, versi, nama operasi, selector path terurut, payload]. retry_key berada dalam kunci lookup, tidak di dalam payload digest. Untuk setiap objek, urutkan nama field ASCII menaik, sertakan nama dan nilai. Emit hanya field yang diizinkan setelah default diterapkan. Field opsional absen berbeda dari null eksplisit. Tiap elemen memakai satu byte tipe ASCII (n null, s string termasuk ID dan enum, i integer, o objek, a tuple), panjang isi byte u64 big-endian dan isi. Null panjang nol. Objek berisi pasangan nama bertipe string dan nilai bertipe, tuple berisi konkatenasi elemen bertipe. Teks tidak dinormalisasi untuk digest. Gunakan satu nama operasi review untuk seluruh action sehingga perubahan action dengan key sama tetap konflik. Tambahkan vektor lintas bahasa untuk urutan key JSON, karakter multibyte, spasi signifikan, null dan substitusi binding sebelum membekukan schema implementasi.

- Mutasi layanan menggunakan UUID v4 retry_key. Kunci unik (aktor, ruang, operasi berversi, key), bukan per Client. Konfigurasi tanpa ruang memakai lingkup Owner khusus. Pertahankan append v2 terpisah. Digest SHA-256 berdomain SINGULARITY-MEMORY-SERVICE-V1 dengan pemisah NUL, urutan bidang DTO tetap, tipe eksplisit, tiap nilai diprefiks panjang byte u64 big-endian, integer desimal kanonis, string UTF-8 tepat, penanda null terpisah. Ikat binding, operasi, target termasuk path, versi, base dan seluruh payload tervalidasi. Urutan properti input tidak relevan. Jangan masukkan token, waktu server atau ID respons.
- Absent → pemeriksaan izin → pending dalam transaksi saja → committed bersama perubahan, audit, epoch dan seal. Tidak ada reservasi permanen bila rollback. Validasi payload sebelum transaksi. Cek hak terkini sebelum lookup dan cek replay sebelum CAS mutasi. Tiga permintaan identik yang tetap berhak menghasilkan satu mutasi dan satu receipt. Aktor berbeda independen.
- Committed + digest sama → otorisasi ulang atas hasil dan visibilitas sekarang, tanpa menjalankan mutasi lagi. Kembalikan ID receipt dan hasil minimal asli, operation_id baru. Tanpa isi historis. Bila hasil tak lagi boleh terlihat, tolak. Untuk retire/purge gunakan tombstone dan otorisasi administratif terkini. Replay enrollment tidak menerbitkan token kedua. Akses sensitif tetap memerlukan consent baru.
- Digest berbeda pada namespace sah → 409 generik tanpa ID hasil sebelumnya, termasuk benturan antar-Client aktor sama. Kredensial dicabut selalu ditolak sebelum konflik. Rebind memerlukan pemberian izin baru. Simpan receipt minimal selama umur ID, tanpa reuse. Timeout → outcome tidak diketahui, retry dengan key sama setelah verifikasi. Commit ambigu mengunci layanan sampai recovery.

## 4. K4 · Titik linearitas C-04

Urutan observasi berlaku per instance dan mencakup header, status yang mengungkap objek, ID, isi, cursor dan receipt. [WriterHandle](src/database/mod.rs) baris 793–802 dan 865–880 mengirim hasil internal. Oneshot itu belum membuktikan H.

| Peristiwa | Definisi dan bukti |
|---|---|
| A | Keputusan otorisasi pada snapshot writer. Sementara, tidak dapat digunakan sebagai tiket. |
| W | Commit SQLite mutasi. Cek hak dan expiry terakhir sebelum commit. |
| R | Commit SQLite yang mencabut visibilitas. Efektif sejak commit walau Owner belum mendapat balasan. Publikasi lain ditahan sampai epoch dan marker final sah. |
| H | Sink lokal tepercaya menerima kepemilikan **satu amplop lengkap** secara atomik, sinkron dan nonblocking di batas terakhir Core. Nomor urut di titik penerimaan menjadi bukti. Menyiapkan DTO, membuat Response atau mengirim ke worker internal belum cukup. |
| Dst | Pengiriman OS dan penerimaan pembaca setelah H. Tidak dapat ditarik. Bukan bukti urutan otorisasi. |

Reservasi kapasitas terbatas tanpa data, tutup reader lama, lalu serialkan R dan giliran publikasi pada writer. Periksa ulang binding, status, epoch, revisi, ACL, consent dan waktu. Commit audit sebelum H. Periksa lagi horizon waktu, epoch dan pembatalan tepat di sink. Jangan menunggu network, stdout, slot antrean atau client dalam giliran ini. Tidak ada streaming atau publikasi header lebih awal. Jika ada jeda hingga giliran baru, ulangi A dengan consent sah baru bila diperlukan. Jika sink menolak, drop seluruh amplop. Catatan otorisasi tidak membuktikan H. Crash di antara keduanya berarti hasil penyerahan tidak diketahui.

HTTP memerlukan sink akhir respons lengkap sebelum header keluar. CLI online memakai H HTTP sebagai batas layanan, stdout berikutnya dianggap Dst. CLI offline memakai sink keluaran lokal sendiri di bawah Core eksklusif. Jika transport hanya menjamin enqueue internal atau Axell mensyaratkan kendali hingga penerimaan fisik, K4 dan rilis jalur itu tetap BLOCKED.

### Jadwal race wajib

Terapkan setiap baris pada HTTP dan CLI online. Untuk CLI offline gunakan barrier internal writer serta uji mutex yang menolak writer eksternal. Jangan mengklaim dua writer aktif. Gunakan kanal barrier terkontrol, penghitung urutan monoton yang sama untuk A/W/R/H, jejak sink dan audit tersanitasi. Jangan menggunakan sleep. Jangan menunggu commit pesaing saat transaksi aktif. Cocokkan hasil dengan DB sementara, header, byte pertama dan stdout.

| Kasus | Urutan dipaksakan | Syarat lulus |
|---|---|---|
| r1 | kandidat dibaca → R → otorisasi writer | Tidak ada W terlarang, receipt sukses atau H sensitif. |
| r2 | A awal → R → giliran publikasi | Buang hasil lama termasuk header, metadata dan cursor. |
| r3 | W → R → H tertunda dan replay | W asli tepat sekali. Tidak ada H berdasarkan izin lama. |
| r4 | A final → revoke mengantre → H → R → Dst | H boleh menang sekali. Tahan Dst sampai setelah R. Semua permintaan berikutnya ditolak. |
| r5 | Revoke mendapat giliran dahulu → R → publikasi | H terlarang mustahil. Tidak ada R yang menyela antara validasi final dan H dalam giliran yang sama. |
| r6 | Tercapai tenggat, disconnect, audit gagal, commit ambigu atau sink penuh sebelum H | Uji tiap kegagalan terpisah. Nol H sensitif. Antrean pulih atau karantina eksplisit. |

Variasikan withdraw, DENY baru, pencabutan binding, rotasi, disable akun, perubahan sumber dan retire. Bila rotasi akun hanya tersedia offline, buktikan drain dan penolakan setelah restart, serta urutan internal lewat harness. Tandai jalur yang belum bisa dibuktikan.

## 5. K5 · DTO v1.0 pada P1

P1 menyediakan [kontrak Rust](src/memory/service.rs), [DTO](src/memory/service/dto.rs), [OpenAPI](api/memory-v1.openapi.yaml), [JSON Schema](api/schemas/memory-v1.json) dan [contoh uji](api/schemas/examples.json). Acuan format adalah [OpenAPI 3.1.1](https://spec.openapis.org/oas/v3.1.1.html) dan [JSON Schema 2020-12](https://json-schema.org/draft/2020-12/json-schema-validation). Berkas YAML memakai sintaks JSON agar dapat dibaca dengan serde_json yang sudah ada. Seluruh paths hanya spesifikasi. Angka port adalah nilai bawaan AppConfig.

Gunakan fragmen bernama di $defs sesuai operasi. Root pustaka sengaja menolak validasi tanpa pemilihan tipe. Properti x-max-utf8-bytes dan x-max-unique-terms mendokumentasikan batas tambahan yang diperiksa Rust. JSON Schema sendiri tidak melihat key duplikat, ukuran byte request, asal identitas, izin, klasifikasi rahasia atau waktu tepercaya. Jalur input P1 adalah dto::decode dengan tipe konkret. Memakai Deserialize langsung melewati sebagian pemeriksaan. Tidak ada konversi otomatis ke tipe domain tepercaya.

ObjectContext::prerequisites hanya memeriksa prasyarat ACL pada metadata tepercaya, memakai predikat scope dan aturan yang sama dengan 2A. Hasilnya bukan izin pelepasan data. Review perubahan merupakan model CAS setelah validasi identitas dan sumber. Horizon memerlukan waktu dan batas perubahan yang dipercaya. Release hanya memeriksa urutan peristiwa. P1 tidak menyediakan clock persisten, consent channel, filter rahasia runtime, transaksi, sink atomik atau handler. Kontrak perilaku berikut tetap mengikat implementasi tahap terkait.

### Framing dan autentikasi

- Prefix /api/v1/memory di 127.0.0.1. Satu Host loopback, satu Authorization Bearer dan satu Singularity-Client-Token. Tolak duplikasi, penggabungan dengan koma, whitespace ilegal dan framing ambigu. Tanpa query string, body GET, redirect, CORS permisif, cache atau logging payload. CLI memory dengan opsi --json membaca satu objek stdin, bukti dari kanal privat terpisah, tanpa kredensial, query atau teks di argv. CLI offline hanya eksplisit saat daemon berhenti dan mutex eksklusif diperoleh. Tidak ada fallback DB.
- Singularity-Memory-Versions wajib sekali, daftar versi mayor.minor desimal unik dipisah koma. Satu-satunya pilihan P0 adalah 1.0. Pilih versi bersama tertinggi sesuai major rute. Tanpa kecocokan, 400 tanpa downgrade. Balas Singularity-Memory-Version setelah negosiasi. CLI lokal memakai kontrak yang sama. Discovery selalu diautentikasi dan tidak menjanjikan akses.
- JSON UTF-8, application/json, satu objek tertutup, tanpa properti asing atau nama ganda pada kedalaman mana pun. Maksimum 64 KiB body, kedalaman 8, 32 permintaan aktif, antrean writer 128, deadline handler 15 detik. Batas CLI 30 detik dan 4 MiB respons. Usulan batas field diukur dalam byte UTF-8 setelah decoding. Tolak NUL dan teks wajib kosong. Tolak log mentah, kredensial, .env dan klasifikasi meragukan sebelum persistensi. Jangan memuat referensi file/URL.
- Notasi berikut hanya dokumentasi. Semua field wajib kecuali akhiran ?. Tanda | memisahkan alternatif. ID = string UUID v4 kanonis huruf kecil. N = integer positif sampai 9007199254740991. Time = N milidetik UTC. Text(n) = string hingga n byte. Data = objek {type tetap untrusted_data, text}. Semua teks bebas keluar sebagai Data tanpa peran, perintah atau tool. Code dan enum memakai nilai persis yang didaftarkan. Tidak menerima Proof, Approval, binding otoritatif, role, keputusan ACL atau provenance penulis dari pemanggil.
- Envelope sukses {version,operation_id:ID,data} dan gagal {version,operation_id:ID,code}. version adalah string 1.0 atau null jika belum dinegosiasikan. operation_id selalu dari Core. CLI mengeluarkan satu envelope stdout, stderr generik. GET tanpa body mengirim selector melalui path HTTP, CLI memakai field stdin yang setara. Mutasi JSON selalu menambah retry_key:ID. Default tanpa status eksplisit adalah 200. Replay sah mempertahankan status sukses awal.

### Tipe bersama

| Nama | Bentuk tertutup |
|---|---|
| Kind / Class | decision, fact, knowledge, agent_preference, owner_preference, handoff / private, project, shared, sensitive |
| Source | {type=owner_input} atau {type=agent_proposal} sesuai akun atau {type=project_reference,source_id:ID} pada proyek binding terdaftar. Referensi keluar hanya bila diizinkan, selain itu hanya type. |
| Evidence | unverified, verified, stale, disputed |
| Receipt | {receipt_id:ID}. Tambahan hanya yang disebut per operasi. Jangan kembalikan digest. |
| Item | {entry_id:ID,revision_id:ID,kind:Kind,title:Data,evidence:Evidence,excerpt?:Data}. Kutipan maksimum 512 byte utuh UTF-8 dengan Read. |
| Entry | Item tanpa excerpt ditambah {body:Data,source:Source tersaring,recorded_ms:Time,approved_ms:Time atau null,state:active atau superseded}. |
| Candidate | {proposal_id:ID,candidate_revision_id:ID,proposal_version:N,entry_id:ID,base_revision_id:ID atau null}. |
| Page(X) | {items:daftar X,next_cursor:string buram atau null}. Tanpa total. Input halaman menambah limit? 1–50 default 20 dan cursor? string hex 64 huruf kecil. |

| HTTP relatif dan CLI | Input | Izin dan data sukses |
|---|---|---|
| GET /capabilities · capabilities | Tidak ada | {versions:daftar versi,operations:daftar nama CLI efektif terurut}. Tanpa nama ruang, aktor, jumlah atau versi DB. |
| POST /proposals · propose | {space_id:ID,kind:Kind,classification:Class,source:Source,title:Text(512),body:Text(61440),expires_ms:Time atau null,entry_id:ID atau null,base_revision_id:ID atau null}. Pasangan ID keduanya null atau keduanya terisi. | §3. Kelas harus cocok dengan Core. 201 Receipt + Candidate tanpa isi. |
| POST /proposals/inbox · inbox | {space_id:ID} + input halaman | Read + Review lokal. Page(Candidate), waktu pengajuan turun lalu proposal_id naik. |
| GET /proposals/{proposal_id} · proposal | ID path | Read + Review. Candidate + {title:Data,body:Data,source:Source tersaring,evidence:Evidence}. Hanya calon yang dapat ditinjau. |
| POST /proposals/{proposal_id}/review · review | {candidate_revision_id:ID,proposal_version:N,base_revision_id:ID atau null,action:comment atau approve atau reject,comment?:Text(4096)}. comment wajib hanya untuk action comment dan dilarang selain itu. | §3. Receipt + {proposal_version:N,revision_id:ID atau null}. Hanya publikasi mengisi revision_id. |
| POST /search · search | {space_id:ID,query:Text(1024)} + input halaman | Search lokal. Page(Item). Tanpa Read tidak boleh ada kutipan atau kecocokan isi. |
| GET /entries/{entry_id} · get | ID path | Read pada kepala aktif. Entry. |
| GET /entries/{entry_id}/revisions/{revision_id} · history | Dua ID path | Read + History. Entry yang terikat pada ruang dan entri sama, kepala masih aktif, kedua tenggat berlaku. |
| POST /entries/{entry_id}/archive atau /purge · archive, purge | {base_revision_id:ID}. Konfirmasi terpisah dari JSON. | §2–3. Receipt saja. Purge entri mencakup semua revisinya. |

**Administrasi.** POST /admin/{aksi} memakai daftar tertutup berikut. CLI bernama sama. Semua mutasi mengembalikan Receipt kecuali tambahan eksplisit. Selector administratif menunjuk target, tidak mengganti identitas pemanggil. Target binding adalah ID buram yang dipetakan Core ke tuple 2A. Enrolment pertama hanya offline dengan autentikasi Owner dan aktor. Token baru diserahkan sekali melalui kanal privat terpisah, tidak dicatat dalam receipt.

| Aksi | Field selain retry_key |
|---|---|
| space | namespace owner/agent/project/shared, classification, project_id dan agent_id nullable sesuai §2, shared_id hanya untuk shared. Resolusi scope unik, tanpa grant implisit. Kembalikan space_id. |
| bind | target_actor_id, client_id, project_id berupa ID dan delivery local. Perlu bukti aktor terpisah. Kembalikan binding_id. |
| grant / withdraw | binding_id, space_id, permission dari enum 2A. Grant menambah entry_id nullable, effect allow/deny dan expires_ms. Withdraw menarik seluruh ALLOW operasi di ruang sesuai 2B. |
| revoke | Salah satu bentuk bertanda target binding dengan binding_id, entry dengan entry_id dan base_revision_id, atau proposal dengan proposal_id, candidate_revision_id dan proposal_version. |
| source / evidence | source memakai source_id dan action register/change/withdraw pada proyek terikat. evidence memakai entry_id, revision_id, expected_evidence dan next_evidence, dengan referensi source_id terdaftar. Keputusan Owner Local + Admin terkonfirmasi, tanpa akses isi tersirat. |
| retention | Target entry dengan entry_id, base_revision_id dan action shorten/archive, atau proposal dengan proposal_id, candidate_revision_id, proposal_version dan action close/purge. shorten wajib expires_ms lebih awal. close hanya untuk calon kedaluwarsa dan memetakan ke Revoked. Purge calon hanya sesudah penutupan yang memenuhi §3. Alternatif ketiga ArchiveRevision di bawah hanya untuk S3. |
| export-policy | mode deny saja. Tidak ada kemampuan mengirim data. |

**ArchiveRevision (S3).** POST /api/v1/memory/admin/retention atau stdin CLI memory retention --json. Satu objek tertutup wajib {target:"revision", entry_id:ID, base_revision_id:ID, revision_id:ID, action:"archive", retry_key:ID}. Tidak boleh null. Decoder §5 menolak revision_id sama dengan base_revision_id. Server 1.0 lama dapat menolak bentuk ini. Jangan fallback ke archive entri. Tidak ada selector tambahan untuk revoke atau purge.

- Hanya Owner Local, binding aktif, in_scope 2A, Admin eksplisit dan consent §2 baru setiap percobaan termasuk replay. DENY menang. Kedua ID harus sudah diketahui secara sah, tanpa enumerasi atau akses privat Agent. Ikat consent ke intent, binding, ruang, entri, kedua revisi, retry_key terpisah dari digest, epoch, state, changed_seq tepercaya dan keluaran Receipt saja. Konsumsi tetap berlaku saat rollback.
- Otorisasi ulang sebelum lookup K3, replay sebelum CAS. Digest 1.0/retention mencakup discriminator, kedua ID revisi dan aksi. Hanya mutasi baru memerlukan S1 dan S2 committed. Di bawah lock, CAS kepala yang sama dengan base_revision_id (Archived atau Revoked, efek dan deadline konsisten), tanpa proposal terbuka. CAS pula satu leluhur publik terverifikasi dari entri dan ruang sama pada Superseded dengan changed_seq terikat consent. Tolak bukti ambigu. Jangan memindahkan kepala.
- Satu efek menjadi Archived, satu slot baru. Ikuti [manifest](SLICE-2C-P2A-SCHEMA-MANIFEST.md) dan [urutan transaksi](SLICE-2C-P2A-CONTRACT-AMENDMENT.md#satu-transaksi-s3) untuk bukti, validator dua arah dan rollback. Hanya Receipt, tanpa isi atau metadata lain. S4 tetap terpisah dengan Delete dan consent baru.

Seluruh field berakhiran _id bertipe ID kecuali null dinyatakan. Untuk operasi CAS target non-head administratif, tidak ada selector publik v1 selain yang tercantum. Tolak operasi yang tidak terwakili. Backup, restore-quarantined dan reconcile hanya CLI Owner offline pada lokasi privat baru melalui Core. Jalur pemeliharaan memakai pemeriksaan sumber/tujuan §1, tanpa retry otomatis atas hasil ambigu. Tidak ada path di respons.

### Error bertipe dan prioritas

| HTTP | Code | Exit CLI |
|---|---|---|
| 400 | INVALID_REQUEST, UNSUPPORTED_VERSION, INVALID_CURSOR | 2 |
| 401 / 403 / 404 | INVALID_CREDENTIALS / FORBIDDEN / NOT_FOUND | 3 |
| 409 | CONFLICT | 4 |
| 413 | PAYLOAD_TOO_LARGE | 2 |
| 429 | QUOTA_EXCEEDED | 5 |
| 503 | NOT_READY, WRITER_BUSY, REQUEST_TIMEOUT, AUDIT_UNAVAILABLE | 5 |
| 500 | INTERNAL_ERROR | 1 |

Validasi framing dan batas sebelum autentikasi. Sesudah autentikasi, cek operasi sebelum lookup objek. Untuk ID tersembunyi dan hilang, samakan 404, header dan bentuk respons. Konflik hanya setelah otorisasi. Semua kegagalan cursor pascaautentikasi memakai INVALID_CURSOR. Tanpa SQL, path, token, isi, query, digest, detail ACL atau sebab privat. Gagal audit wajib menutup keluaran. Penolakan awal dicatat minimal bila writer tersedia. Bila tidak tersedia, indikator operasional terbatas tanpa klaim audit persisten.

### Search dan cursor

CLI online meneruskan cursor daemon. Dalam CLI offline, kontinuitas cursor hanya tersedia selama satu instance Core tepercaya masih memegang mutex. Antarproses, cursor lama tidak valid. Jangan menyimpan cache cursor di disk untuk mengatasi restart. Jika CLI sekali jalan tidak mampu menyelesaikan pagination offline, uji keterbatasan ini dan tahan klaim paritas sampai ada mode sesi yang disetujui.

Filter satu ruang lewat SQL berparameter sebelum ranking, hitungan, kutipan dan limit. Uji kesetaraan dengan Policy Rust. Tolak query kosong. Gunakan lowercase Unicode sesuai versi toolchain terkunci, trim, lipat whitespace, pisahkan maksimum 32 istilah unik, cocok substring literal tanpa wildcard. Urutkan judul tepat turun, jumlah istilah berbeda cocok turun, waktu pengesahan turun lalu UUID entri biner naik. Legacy memakai recorded_ms bila approved_ms null. Keyset memakai seluruh tuple dan satu baris berizin ekstra. Aturan resolver tetap.

Handle cursor acak 256 bit, simpan hanya hash dan state internal terbatas per binding dan global tanpa cache isi. Ikat operasi, versi, binding, proyek, space, digest query normal dan limit, versi ranking, tuple, policy_epoch global/ruang dan catalog_epoch ruang. Jangan gunakan generation yang ikut naik saat read. Saat kapasitas habis tolak penerbitan dengan 429, tanpa halaman parsial. Setiap akses dan H melakukan autentikasi serta pemeriksaan ulang.

Untuk jam awal UTC t0 dan monoton m0, T = minimum t0 + 300000 ms dan seluruh perubahan visibilitas mendatang di scope, M = m0 + (T − t0). Periksa overflow. Sertakan ALLOW dan DENY termasuk objek tersembunyi, Read yang mengubah skor, retensi, expiry, consent, sumber, calon, baris sebelum cursor dan di luar halaman. Pertahankan batas asal sepanjang rantai. Wajib UTC < T dan monoton < M. Jam mundur, perubahan epoch, binding, status, sumber, rotasi, restore atau restart membatalkan cursor. Jika horizon tidak aman atau invalidasi mengungkap objek tersembunyi, gunakan batas konservatif seragam yang terbukti aman atau blokir paging. Tidak boleh membocorkan T atau alasan.

## 6. K6 · Retensi, audit dan batas pengungkapan

Satu hari = 86400000 ms. Batas eksklusif adalah minimum expiry eksplisit dan recorded_ms + umur untuk keadaan yang berlaku. null berarti tanpa batas tambahan. Saat approval periksa tenggat Proposed dan jenis aktif. Jangan menggeser waktu pencatatan. Periksa pada akses, keputusan, retry, paging dan H meski maintenance terhenti. Gunakan jam monoton serta batas tertinggi UTC tepercaya lintas restart. Bila waktu mundur atau bukti hilang, tahan akses berbasis waktu sampai rekonsiliasi Axell. Jangan menghidupkan izin lama.

| Jenis | Horizon A-05 | Efek |
|---|---|---|
| Decision, preferensi Owner/Agent | 180 hari | Hentikan konsumsi otomatis. Penegasan baru melalui revisi sah, tanpa edit waktu. |
| Fact, knowledge | 90 hari atau perubahan sumber lebih awal | Stale, perlu tinjauan. |
| Handoff | 14 hari | Arsip efektif, keluar dari konteks. |
| Proposed terbengkalai atau Rejected | 30 hari sejak pencatatan | Tutup akses dan antrekan tinjauan purge. |
| Backup | 30 hari sejak pembuatan | Tinjau rotasi, catat hasil dan pengecualian. |

**Kedaluwarsa konten dan penutupan.** Pada atau setelah deadline, tutup akses isi termasuk history, search, replay isi dan handoff. Tetap izinkan pemeriksaan administratif tanpa isi untuk menutup kepala dan mengarsipkan leluhur Superseded melalui S3 jika seluruh prasyaratnya sah. Gunakan metadata tepercaya dan status tersimpan, tanpa membaca isi atas nama Owner. Kedaluwarsa konten tidak mengubah status tersimpan menjadi bukti S1/S3, tidak menggeser deadline atau memulihkan akses. Izin, binding, sumber kewenangan, consent dan waktu tepercaya tetap diperiksa pada setiap percobaan. Jangan memakai jalur ini untuk mengabaikan expiry hak, DENY atau persyaratan §2. Uji T−1, T, T+1 dengan dan tanpa Admin aktif, serta visibilitas isi sebelum dan setelah commit/restart.

Tidak ada penghapusan otomatis. Purge menghapus body, judul, kutipan, komentar, bukti privat, calon terkait, indeks dan cursor dalam lingkup target. Tahan turunan hingga ditinjau. Purge calon kalah tidak menghapus kepala. Pertahankan bukti minimum §1. Tidak menjanjikan pemusnahan fisik SSD, WAL atau salinan eksternal.

Audit mutasi, receipt, epoch dan seal atomik. Gunakan savepoint untuk membatalkan efek operasi ditolak lalu audit denial tanpa input mentah. Catat operation_id, UTC, tindakan, keputusan, kategori terbatas, versi kebijakan dan hanya ID terverifikasi yang diperlukan. Pisahkan audit keputusan dari bukti serah. Akses audit Owner tetap memerlukan audit.read dan pemeriksaan kebocoran metadata.

Format pertukaran masa depan berisi versi, jenis, revisi dan provenance tersaring UTF-8. Impor kelak hanya proposal ber-ID lokal tanpa pemulihan grant atau provenance tepercaya. Tidak ada impor produksi atau ekspor eksternal 2C. Private dan sensitive tetap dilarang diekspor. Tidak ada biaya model, SDK wajib atau integrasi nyata.
