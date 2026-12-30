# P2A · Manifest fisik 0003 untuk review Axell

**P2A CONDITIONAL PASS · DDL sintetis saja.** Baseline `b209e97d547451787b0f72e539139c43fa380aeb`. Run02 pada draft f58fd96 menghasilkan 73 PASS di tingkat SQL. Amendemen hanya menambahkan kontrak dan decoder. Tidak ada migrator v3, validator layanan, writer v3 atau transport. F-P2A-04 end-to-end BLOCKED. Seluruh 30 tes layanan C-01–C-07 NOT TESTED.

- [DDL](migrations/0003_memory_service.sql) berupa UTF-8 tanpa BOM, LF termasuk newline akhir. SHA-256 atas seluruh byte LF `4ba7f1e5a7666e0b701d3fc30554ff076e5ea531412c55992c8fa12d713280cb`. Aturan Git hanya untuk file ini.
- [Kontrak](MEMORY-2C.md) §§1–6, [K1–K6](SLICE-2C-DECISIONS.md), [rencana](SLICE-2C-IMPLEMENTATION-PLAN.md) §4 dan [kriteria resmi](SLICE-2.md). Keputusan fisik di bawah menunggu review tersendiri.
- Blob Git [0001](migrations/0001_initial.sql) `10f6ef6f8ef573df70b7eb67bbad016f17c5b716` dan [0002](migrations/0002_memory.sql) `be8f66cdcab1b21552a25f8aa42aac082d30610b` tetap. Keduanya berbeda dari checksum SHA-256 runtime.

| Urutan | Tabel aplikasi | Indeks eksplisit | Trigger efektif |
|---|---:|---:|---:|
| 0001 | 7 | 2 | 4 |
| + 0002 | 18 | 5 | 12 |
| + draft 0003 | 27 | 12 | 55 |

Angka berasal dari teks DDL. Delta 9 tabel STRICT, 7 indeks, 44 CREATE TRIGGER dan satu DROP TRIGGER untuk mengganti [memory_body_guard v2](migrations/0002_memory.sql#L96) dalam skema v3 saja. Semua constraint lama tetap berlaku. Objek internal SQLite dan autoindex PK/UNIQUE tidak dihitung sebagai objek eksplisit. Identitas logis autoindex mengikuti kunci di definisi tabel. Kolom Asal menunjukkan nomor migrasi. Referensi baris mengarah ke definisi normatif di dalam checkpoint ini.

## Remediasi kedua atas e4eb98c

Baris asal mengacu ke [SQL e4eb98c](https://github.com/ariiagustinputra-stack/singularity/blob/e4eb98cb644fcb89f83c4e74f978b5d73a7acd20/SINGULARITY/migrations/0003_memory_service.sql). Semua aturan berikut masih rancangan. Bagian ini memperjelas urutan §1 dan batas wewenang di MEMORY-2C §§2, 3 dan 6.

### F-P2A-04 HIGH · Purge dengan riwayat

**Akar masalah.** Baris 234–252 mewajibkan changed_seq meningkat dan hanya mengizinkan Purged dari Archived, Rejected atau Revoked. Baris 326–355 dan 496–540 mewajibkan bukti lengkap pada seal. Menutup lalu menghapus satu revisi Superseded pada sequence yang sama mustahil. Dilarang menghapus syarat urutan itu, menambahkan lompatan state atau memalsukan nomor audit.

**Prasyarat terpisah.** Sebelum menerima mutasi purge, pastikan kepala sudah ditutup secara sah dan seluruh riwayat serta calon sudah memenuhi syarat. Bila belum, tolak permintaan tanpa mengubah status, menghapus data atau menyimpan receipt sukses. Jangan mengubah permintaan purge menjadi rangkaian operasi administratif otomatis. Setiap penutupan yang dibutuhkan adalah tindakan Owner tersendiri dengan otorisasi, CAS, konfirmasi, retry key, receipt, generation, epoch, audit, seal dan commit sendiri. Penutupan terdahulu tetap sah jika purge berikutnya gagal. Tidak ada pembukaan kembali untuk menyelesaikan purge.

**Contoh urutan legal untuk dua revisi.** S0 sampai S4 adalah slot MEMORY_COMMIT yang berbeda dan meningkat. Event umum dapat menyela antartransaksi. Setiap baris mengasumsikan bukti sah untuk tepat target tersebut.

| Slot | Keadaan atau operasi | Hasil |
|---|---|---|
| S0 | Koreksi sudah terbit | r1 Superseded, r2 kepala Active. Calon kalah q mungkin masih Proposed. |
| S1 | Tutup kepala r2 dengan archive atau revoke | Kepala tetap r2 dalam keadaan Archived atau Revoked. Tutup akses konten dan invalidasi cursor. |
| S2 | Tutup q jika masih terbuka dan kewenangannya terpenuhi | Reject atau Revoke final, termasuk close yang memenuhi syarat. Jika perlu pengungkapan terlarang, berhenti. |
| S3 | Penutupan tersendiri r1 dengan selector revisi tepat | Superseded → Archived atau Revoked, kepala dan efek r2 tidak berubah. Ulangi dengan slot baru untuk setiap non-head lain yang masih Superseded. |
| S4 | Purge seluruh entri setelah semua prasyarat terverifikasi ulang | Satu transaksi mengubah masing-masing efek yang tersisa tepat sekali ke Purged. r1 dan r2 boleh memakai S4 bersama karena barisnya berlainan. |

**Batas selector.** [ArchiveRevision](MEMORY-2C.md) adalah satu-satunya bentuk S3 v1.0. Hanya retention target revision, aksi archive, CAS kepala base_revision_id dan satu leluhur revision_id berbeda. S1 dan S2 harus lebih dahulu committed. Dukungan SQL untuk revoke atau archive melalui operasi lain tidak memberi jalur publik tambahan. Kedaluwarsa konten tidak menghalangi penutupan administratif sah. Pertahankan deadline dan blokir isi, termasuk sesudah reopen. Admin dan consent harus masih berlaku. Tanpa sumber ID sah, tolak. F-P2A-04 tetap BLOCKED sampai ada bukti layanan aktual.

**SQL.** memory_history_close meminta receipt Owner pada ruang dan entri yang sama untuk perubahan Superseded. memory_history_seal mencocokkan delta.revision_id dan delta.action (archive atau revoke). Nomor perubahan efek tetap menunjuk seal berikutnya. memory_purge_ready memeriksa sebelum INSERT receipt purge bahwa kepala dan efek sudah tertutup dengan deadline sama, semua revisi memiliki efek tertutup yang menunjuk audit terdahulu dan setiap proposal memiliki keputusan final terdahulu. Rejected hanya untuk kepala, Purged terdahulu memerlukan marker revisi dan tidak ditulis kembali. Seal lama membuktikan slot ada, bukan batas COMMIT fisik. Aturan target, penghapusan dan pemeriksaan residu F-P2A-02 tetap berlaku.

**Rust wajib.** Di setiap transaksi gunakan satu writer, satu slot mutasi dan satu seal terakhir. Verifikasi keadaan awal yang sudah committed beserta marker. Cek bukti penutupan per ID lewat replay, termasuk locator non-head, otorisasi Admin, intent, perubahan epoch, status kepala yang tidak bergerak dan tombstone Revoked. Jangan menerima efek palsu yang menunjuk sembarang seal lama. Di S4, hitung ulang seluruh cakupan dari snapshot terkunci sebelum receipt. Periksa Delete dan consent baru, digest, head CAS, calon paralel dan turunan. Tutup akses sampai commit, marker dan validasi state selesai. Bukti lama yang masih sah dipertahankan. Cocokkan daftar perubahan dan ketiadaan seluruh payload setelah seal, dengan satu receipt S4 untuk seluruh himpunan. Jika satu baris saja gagal, rollback seluruh S4 termasuk marker SQL, receipt dan audit sukses. Audit denial sesuai kontrak. Commit ambigu atau bukti hilang memerlukan karantina. Retry melakukan otorisasi ulang sebelum lookup dan tidak mengulang transisi untuk hasil committed.

### F-P2A-05 MEDIUM · Finalitas legacy dua arah

**Akar masalah.** Baris 234–252 mengizinkan perubahan efek Proposed tanpa bukti keputusan. Baris 412–438 hanya mencari keputusan pada perubahan kepala tanpa mengunci slot. Baris 460–492 memeriksa hasil Approve dan komentar, tanpa kewajiban akibat Reject/Revoke yang sepadan.

| Keputusan | Receipt dan delta.action | Entry = effect = delta.state | delta.result | Kewajiban lain |
|---|---|---|---|---|
| Approve | 1.0/review, approve | Active | ID revisi legacy | Body masih ada, tenggat valid, tidak ada revisi atau receipt append baru. |
| Reject | 1.0/review, reject | Rejected | null eksplisit | Tanpa publikasi. Tenggat penutupan tidak memperpanjang akses. |
| Revoke | 1.0/revoke, revoke atau 1.0/retention, close | Revoked | null eksplisit | Marker Revoked dengan target proposal:<id> pada generation yang sama. Close hanya bila syarat expiry dipenuhi. |

**SQL.** Kepala dan efek awal proyeksi harus sesuai. memory_legacy_basis memerlukan keadaan Proposed yang sama sebelum keputusan, dengan evidence dan deadline cocok. Setelah receipt, insert keputusan, perbarui status entri dan efek pada ID legacy yang sama, tulis marker bila wajib lalu seal. Kedua jalur perubahan dari Proposed memerlukan keputusan sesuai pada slot berjalan. memory_legacy_seal memeriksa receipt, entry_id, candidate_revision_id, proposal_version **hasil**, action dan, untuk keputusan final, state serta result eksplisit. Entry, effect, deadline, evidence dan changed_seq harus selaras. Target receipt tetap proposal_id. Comment tidak menutup calon. Indeks memory_final_decision dan pemeriksaan versi tetap mengunci satu keputusan akhir. Pemeriksaan slot berlaku pada saat keputusan. Perubahan lifecycle sah setelahnya tidak mengubah sejarah.

**Rust wajib.** Buktikan keadaan awal dari prefix v2 dan replay. Periksa versi masukan dan hasil berurutan, identitas pengusul dan pengesah, sumber, kebijakan, waktu, consent dan kedua CAS. Verifikasi setiap perubahan final dari Proposed mempunyai satu keputusan pada slot itu dan sebaliknya. Pastikan komentar tidak mengubah state, keputusan tidak menaikkan evidence dan hanya approval menerbitkan. Periksa tipe dan field JSON secara ketat, penanda revoke, generation, digest dan relasi dua arah pada snapshot akhir termasuk setelah restart. Tolak perubahan di luar cakupan receipt atau setelah seal.

**Validator layanan wajib · NOT TESTED.** [Regresi R1–R3 dan kontrol positif](SLICE-2C-P2A-CONTRACT-AMENDMENT.md) harus mencapai validasi semantik setelah seal dan sebelum COMMIT meskipun snapshot dan hash dihitung ulang. R1 menolak Revoke proposal native tanpa tombstone Revoked yang cocok dengan target dan generation. R2 menolak receipt archive tanpa perubahan wajib. R3 menolak perubahan entri lain baik menggantikan maupun menambah perubahan sah. Bandingkan seluruh delta dua arah termasuk objek di luar target. Buktikan rollback tanpa sukses, consent tidak pulih, karantina saat replay bukti cacat. Ulangi archive kepala dan S3 termasuk target kedaluwarsa. Hasil SQL sintetis tidak membuktikan validasi layanan.

## Remediasi review d7af8f1

Rujukan baris di tabel ini memakai [draft yang direview](https://github.com/ariiagustinputra-stack/singularity/blob/d7af8f1175fef6c02d4dcfdb1a14cff885ddbedf/SINGULARITY/migrations/0003_memory_service.sql) dan manifest pada commit yang sama. Nomor baris di inventaris §2 mengikuti revisi lokal.

| Temuan | Akar masalah draft lama | Batas pengecekan baru |
|---|---|---|
| F-P2A-01 HIGH | SQL 223–262, 328–364 dan manifest 50–52. FK hasil langsung memaksa revisi dibuat dahulu. Calon yang sekadar terbuka cukup untuk insert. Review tidak memaksa perpindahan kepala. | Keputusan lebih dahulu, FK hasil deferred, pemeriksaan dua arah saat insert dan seal. |
| F-P2A-02 HIGH | SQL 281–324 dan manifest 57–61. Guard DELETE hanya mengizinkan penghapusan. Tombstone bisa ada walau body dan komentar belum dihapus. | Penghapusan bertarget di trigger dan pemeriksaan kelengkapan saat seal, dilanjutkan validasi snapshot akhir oleh Rust. |
| F-P2A-03 MEDIUM | SQL 44–76, 90–114 dan manifest 30–42. Pemeriksaan satu arah hanya membandingkan aktor, ID receipt dan operasi. | Slot berikutnya unik, perbandingan dua arah, scope, target, binding historis dan digest. |

### F-P2A-01 · Publikasi

**Kontrak SQL.** Satu mutasi layanan per slot audit. Untuk approval, tulis receipt lalu review yang sudah menetapkan result. FK (entry,result) deferred mengharuskan pasangan itu ada saat commit. Indeks parsial membatasi satu keputusan final. UNIQUE(result) mencegah satu revisi disahkan dua kali. Trigger revisi baru menuntut approval untuk ID tepat di slot berjalan dan payload calon yang sama. Approval native tidak boleh menunjuk revisi lama. Saat seal, kepala harus Active, efek dan deadline harus cocok serta evidence sama dengan keputusan. Basis koreksi harus Superseded di slot yang sama. Untuk legacy, efek awal wajib sudah diproyeksikan. Approval merujuk kepala Proposed lama dengan body utuh.

**Kewajiban Rust.** Di bawah BEGIN IMMEDIATE, verifikasi hak Owner Local, consent terikat, sumber, evidence, waktu, pemisahan peran dan CAS atas tuple ruang, entri, proposal, calon, versi, state dan base dari request. Minta tepat satu baris terpengaruh untuk setiap CAS. Periksa ulang sebelum commit dan saat replay. Setiap revisi native harus punya tepat satu approval, setiap approval tepat satu hasil dari calon dan provenance yang dibuktikan. Bandingkan metadata kanonis, digest isi, author, recorded, kind, parent dan ordinal. Legacy harus cocok dengan komitmen batas dan receipt append asli. Rekonstruksi kepala di setiap slot sebelum membandingkan kepala terkini. Tolak keputusan tanpa akibat, efek ganda, orphan, loncatan dan modifikasi setelah seal. Konflik terotorisasi membatalkan seluruh mutasi dan menghasilkan 409 tanpa receipt sukses.

### F-P2A-02 · Penutupan purge

**Kontrak SQL.** Untuk purge entri, kunci scope dan entry pada receipt. Untuk retention purge, target adalah proposal tertutup Reject/Revoke. Hanya proposal legacy boleh ikut menghapus revisi identiknya. Calon native kalah tidak mengikuti base ke revisi pemenang. Trigger setelah insert marker menghapus payload dengan ID tepat dan membatalkan statement bila masih ada sisa. Trigger insert menolak pemulihan setelah penutupan. Saat seal, purge entri menuntut seluruh revisi dan proposal terkait bertombstone, efek revisi Purged dan tidak ada body legacy, data calon atau komentar. Target lama yang sudah dipurge tetap memakai marker lama.

**Kewajiban Rust.** Bekukan himpunan ID target dan seluruh turunannya sebelum mengubah baris. Validasi kelayakan, basis, status awal, urutan, consent dan digest sebelum penghapusan. Sesudah seal dan sebelum commit bandingkan himpunan awal dengan tombstone lama dan baru, generation, waktu, receipt, event serta efek akhir. Buktikan nol payload dengan penelusuran dari kedua arah, termasuk baris yatim, field metadata, bukti privat, indeks dan cache. Buktikan target lain tidak berubah, terutama kepala dan isi pemenang ketika calon kalah dipurge. Simpan hanya komitmen isi, identitas, basis, provenance, keputusan, target, receipt dan marker minimum. Replay memeriksa komitmen tersebut serta ketiadaan payload pada snapshot akhir dan reopen. Jangan memulihkan teks untuk menghitung hash ulang.

### F-P2A-03 · Receipt dan audit

**Kontrak SQL.** Insert receipt sesudah autentikasi dan sebelum mutasi binding. Cocokkan handle aktif dengan actor, client, project. Simpan tuple historis tanpa FK ke handle hidup agar rotasi tidak menghapus sejarah. Slot unik tepat max(sequence)+1 harus terisi MEMORY_COMMIT melalui FK deferred dan guard audit. Event dengan awalan `1.0/` dan keberadaan delta.receipt_id harus sama-sama ekuivalen dengan keberadaan receipt slot itu. Actor berasal dari audit_log.actor_id, operation dari event. Delta wajib memuat receipt_id, scope, target, binding_id, client_id, project_id dan digest SHA-256 hex lowercase. Bandingkan semuanya dengan receipt. Event retry memakai nama tersendiri dan referensi prior_receipt_id setelah otorisasi. Jangan gunakan delta.receipt_id untuk hasil lama. Snapshot meliputi baris receipt dengan nomor sequence yang sudah dialokasikan. Hash audit baru dihitung setelah snapshot. Tidak ada FK balik dari receipt ke hash seal.

| Operasi | Target buram yang harus dibuktikan oleh replay |
|---|---|
| propose, review | ID proposal. Ikat candidate, entry, versi, base, aksi dan result di delta sesuai operasi. |
| archive, purge, evidence | ID entri. Ikat revisi tepat, bukti atau basis dan sumber sesuai aksi. |
| retention | ID entri untuk shorten/archive termasuk S3, atau proposal untuk close/purge. delta.action wajib. Untuk S3, delta.target tetap ID entri, delta.target_kind="revision", delta.base_revision_id dan delta.revision_id berbeda, action archive. Ikat state lama/baru dan changed_seq sebelumnya. Hanya satu efek historis berubah pada slot baru. |
| grant, withdraw, revoke | ID binding tujuan untuk grant/withdraw. Revoke memakai ID binding, entri atau proposal sesuai discriminator di delta. Pisahkan binding pemanggil dan tujuan. |
| space, bind, source, export-policy | ID ruang baru, handle tujuan, ID sumber atau ID Owner untuk kebijakan deny. Gunakan scope @owner. Revoke binding juga memakai @owner. |

**Kewajiban Rust.** Validasi tipe JSON, tolak key duplikat dan field asing, periksa ID kanonis, target dan selector lengkap terhadap tindakan nyata, termasuk perubahan admin tanpa review. Buktikan tepat satu receipt per mutasi berhasil dan sebaliknya. Hitung digest dari input tervalidasi menurut MEMORY-2C §3 sebelum penulisan dan ketika retry. Membandingkan dua salinan digest tidak membuktikan kebenaran payload. Saat replay verifikasi ulang bagian yang masih tersedia dan bukti historis terikat chain untuk bagian yang dibuang. Jangan menyimpan parameter sensitif mentah. Autentikasi dan evaluasi ACL terkini sebelum lookup, verifikasi binding dan otorisasi hasil sebelum pengembalian, termasuk consent baru bila diperlukan. Tidak ada reuse ID atau token kedua. Tanpa binding aktif, bootstrap offline tetap di luar receipt layanan. Jangan membuka pengecualian untuk mutasi online.

**Batas adversarial.** Semua jaminan DDL mengasumsikan FK aktif, recursive_triggers aktif, satu writer, tanpa REPLACE, tanpa penundaan FK global dan seal sebagai penulisan terakhir. Trigger AFTER INSERT memeriksa keadaan pada saat seal saja. SQLite tidak menyediakan trigger COMMIT untuk memeriksa seluruh keadaan akhir. Setelah seal, writer wajib memverifikasi snapshot dan semantik ulang tanpa write lanjutan, lalu commit atau rollback penuh. Lakukan pemeriksaan yang sama sebelum ready, saat pemulihan dan sebelum akses. Kasus negatif yang wajib diuji kelak mencakup approval tanpa hasil, hasil tanpa kepala, dua pemenang satu basis, payload tertinggal atau disisipkan ulang, purge lintas target, receipt tanpa event atau sebaliknya, penggantian binding dan digest yang diubah serentak. Semuanya **NOT TESTED**.

## 1. Urutan yang harus bisa dibuktikan sebelum aktivasi

### K1 · Transisi dan replay

1. Hanya pada mandat berikutnya, gunakan salinan privat dengan backup yang terbukti dapat dibuka ulang. Kunci instance, autentikasi Owner, hentikan daemon, verifikasi seluruh v2 termasuk DDL, FK, audit, receipt, seal dan marker. Pertahankan penerimaan checksum lama sesuai kontrak. Wajib FK dan recursive_triggers aktif **sebelum** BEGIN IMMEDIATE. Larang REPLACE, penonaktifan constraint dan penulis lain. Jangan terapkan sebagian DDL.
2. Setelah pemeriksaan ulang, pasang seluruh DDL dalam transaksi. Catat satu memory_transition sebelum menambah audit. audit_seq dan commit_seq merujuk ujung audit umum dan MEMORY_COMMIT terakhir secara terpisah. manifest_hash mengikat daftar terurut (versi, checksum aktual) 1–3. old_snapshot ialah nilai biner dari hex seal v2. history_root mengikat bukti imutabel terurut beserta keadaan tepat di batas, termasuk kepala, status, ordinal, parent, metadata asal, receipt, binding historis, digest, tombstone, ACL, epoch dan komitmen atas hash kredensial tanpa menyalin rahasia ke audit.
3. Proyeksikan satu efek per revisi. Kepala menggunakan status efektif di batas. Non-head sah sebelumnya menjadi Superseded, kecuali cakupan purge terdahulu yang wajib tetap Purged. Jangan anggap semua non-head boleh dibaca. Proyeksikan hanya kepala Proposed menjadi proposal versi 1 dengan ID proposal baru, calon ber-ID revisi lama, tanpa receipt layanan dan tanpa body kedua. Untuk setiap binding hidup buat satu handle buram baru tanpa grant tambahan. Snapshot v2 yang tidak memungkinkan rekonstruksi terpercaya harus tetap dikarantina.
4. Ikat changed_seq awal ke transition_seq. Catat versi 3 dan tingkatkan generation sekali. Event pertama tepat audit_seq + 1. Verifikasi seluruh hasil termasuk relasi balik, slot audit, jumlah dan fingerprint sebelum prepare marker. Commit dan finalisasi marker terikat path sesuai §1. Verifikasi ulang setelah reopen. Bila ambigu, hentikan akses. Hanya rollback yang terbukti sah dalam proses sama boleh mengembalikan marker lama. Jangan downgrade atau memulihkan grant dari salinan lama.
5. Untuk format fingerprint usulan gunakan SHA-256 dengan domain terpisah `SINGULARITY-MANIFEST-V3`, `SINGULARITY-HISTORY-V2`, `SINGULARITY-STORAGE-V3` masing-masing diakhiri byte NUL. Susun versi numerik menaik, tabel menurut nama ASCII, baris menurut PK lengkap dengan kolasi BINARY, kolom menurut DDL. Gunakan penanda tipe, hitungan dan panjang u64 big-endian, integer i64 big-endian, teks UTF-8 asli, BLOB mentah, null berbeda dari kosong. Bekukan vektor kanonis dan format history_root sebelum digunakan. Jangan mengganti algoritme v2. Fingerprint v3 meliputi **semua 20 tabel memory_**, termasuk transisi dan semua proyeksi, tanpa audit_log atau marker yang memuat hasil hash itu sendiri. Marker eksternal mengikat hash seal dalam rantai audit.
6. history_root adalah komitmen, bukan salinan yang dapat dibalik. Rekonstruksi prefix dari audit sampai audit_seq, receipt append, metadata tetap dan bukti transisi. Simpan delta batas minimum dalam audit untuk fakta yang tidak dapat disimpulkan kembali, misalnya pemetaan handle awal dan epoch. Jangan menyalin token, hash kredensial mentah, teks atau query. Jika bukti minimum tidak cukup untuk memeriksa fakta tertentu, tolak migrasi. Setelah purge jangan mengklaim dapat menghitung ulang isi atau snapshot asal yang sudah hilang.

### K1/K4/K5/K6 · Kontrak frame audit

Gunakan audit_log yang sudah append-only. sequence menentukan urutan, prev_hash dan hash tetap mengikuti Slice 1. action MEMORY_COMMIT membawa objek tertutup dengan format memory-v3, generation berikutnya, policy_epoch global, utc_floor, snapshot hex lowercase, event dan delta. Slot sequence direncanakan writer di bawah lock seperti [append_audit_in_tx](src/audit/mod.rs#L85). FK deferred menunjuk nomor tersebut. Tulis seal setelah proyeksi selesai. Tidak ada insert audit lain di tengah slot yang dicadangkan.

| Kelas | Isi minimum delta yang harus diautentikasi dan diputar ulang |
|---|---|
| transition | Versi, manifest_hash, history_root, dua ujung asal, generation, snapshot lama dan komitmen proyeksi awal. |
| Mutasi dengan receipt | event persis operation berversi. operation_id, receipt_id, binding historis, target terverifikasi, basis, hasil buram dan versi hasil. Untuk review sertakan aksi, evidence dan referensi keputusan. |
| Identitas, ACL dan sumber | Tuple dan handle, tindakan, scope, objek, permission, effect, expiry, versi sumber serta epoch sebelum dan sesudah. Rotasi membatalkan handle dan grant lama. |
| Evidence dan lifecycle | Revisi tepat, asal dan versi sumber, pelaku, status bukti lama/baru, tenggat, tombstone dan ID turunan yang harus ditahan. |
| Read, retry, denial dan handoff | operation_id, kategori, kebijakan, bukti keputusan dan hasil penyerahan terpisah jika diketahui. Tanpa receipt mutasi baru. Gunakan audit biasa bila state memori tidak berubah. |

Setiap perubahan state membutuhkan seal dengan generation berikutnya. Pertahankan policy_epoch global di memory_catalog dan policy_epoch serta catalog_epoch di memory_spaces. Perubahan visibilitas membatalkan cursor terkait. Read tidak menggeser epoch halaman. utc_floor tidak boleh mundur. Penolakan, timeout atau jam tidak tepercaya tidak membuka izin. R tetap commit pencabutan, H tetap penyerahan lokal terakhir. Tidak ada bukti H dari keberadaan seal. Cursor, consent dan sesi tetap sementara. Tidak ada tabel untuk ketiganya.

Trigger audit memeriksa bentuk minimum, slot dan keterkaitan receipt. Core masih wajib memeriksa daftar event dan field tertutup, delta lengkap, waktu, chain, hash, generation, kebijakan, urutan, serta konsistensi dua arah. Semua kegagalan menutup akses. Bukti administrasi tidak memberi akses konten privat Agent.

### K2/K3/K5 · Penulisan dan CAS yang dimaksud

- Periksa bukti akun dan Client, proyek, ruang, kelas, delivery Local, peran, sumber, DENY, tenggat, consent dan visibilitas terkini sebelum lookup. Handle hanya selector. Re-enrolment selalu memakai ID baru. Status privat tetap tertutup. Jangan menyimpulkan izin dari FK atau receipt.
- Gunakan PK (actor, scope, operation, retry_key) lintas Client. Scope memakai ID ruang hasil resolusi, termasuk untuk objek, atau `@owner` untuk administrasi tanpa ruang. Digest mengikat tuple binding dan pesan sesuai §3. Satu namespace review untuk comment/approve/reject. Collision beda digest menghasilkan 409 generik hanya setelah otorisasi. Pending hanya di transaksi. ID hasil konfigurasi berasal dari delta, ID proposal dan review dari relasi dengan receipt. Replay mengotorisasi ulang dan tidak mengeluarkan token kedua. Receipt tidak menyimpan respons atau isi. Pertahankan tombstone dan receipt selama umur ID.
- Proposal native dimulai dengan receipt, proposal, calon dan payload dalam transaksi yang sama. FK balik proposal → calon deferred. Belum ada ordinal atau kepala. Kelas dari scope imutabel. Author, client, project dan recorded menunjuk pengusul awal. Waktu proposal sekaligus recorded calon. Evidence awal Unverified. Source ProjectReference mengikat sequence event pendaftaran atau perubahan yang sah ketika dikirim. Perubahan berikut menahan turunan melalui replay versi sumber, rantai parent dan basis calon. Jangan menghidupkan evidence lama ketika sumber aktif kembali.
- Versi = 1 jika belum ada review, selain itu versi terakhir. Comment menaikkan versi, memerlukan tepat satu teks dengan digest yang cocok. Keputusan final tunggal menutup review. Revoke termasuk close yang memenuhi syarat. Purge sesudah penutupan tercermin melalui tombstone, tanpa keputusan final kedua. Approval tidak mempromosikan evidence. Evidence publik berubah lewat aksi terpisah yang mengikat revisi, sumber dan pemeriksa di audit.
- Publikasi pertama memerlukan CAS reservasi tanpa kepala. Setelah receipt dan approval, sisipkan memory_entries yang menunjuk result baru lalu memory_revisions ordinal 1 dan efek Active. FK balik kepala dan FK hasil deferred, FK revisi ke entri langsung. Untuk koreksi pertahankan kepala lama Active selama insert approval dan revisi baru. Parent wajib basis dan ordinal lama + 1. Baru kemudian pindahkan kepala dengan CAS, perbarui efek basis dan hasil di slot yang sama. Calon kalah tetap Proposed tanpa rebase. Periksa hasil sebelum seal dan ulangi sebelum commit.
- Approval legacy cukup merekam review yang menunjuk ID lama lalu CAS kepala Proposed dan efek pada ID sama. Tidak ada revisi, ordinal atau receipt append baru. Reject atau revoke juga menutup kepala legacy. Gunakan author dan recorded asli, reviewer dan waktu approve dari review. Legacy tanpa judul memakai string kosong. Waktu approve historis yang tidak diketahui tetap null.
- Metadata revisi baru menyimpan provenance asal tanpa teks. Gunakan representasi v3 terpisah untuk expiry nullable. Jangan memaksa metadata lama mengikuti tipe baru. Pastikan jenis, scope, digest dan identitas tersambung dua arah. Data native dibaca melalui hasil approval → proposal → calon → payload. Body legacy hanya di memory_content. Calon kalah tidak pernah menjadi history. Validasi tepat satu asal setiap revisi, satu receipt untuk tiap mutasi sukses, dan tidak ada entri sementara yang tersisa saat commit.

### K6 · Retensi dan purge

Hitung deadline efektif dari recorded asli menurut §6, minimum dengan expiry dan pemendekan yang sah. Masa Proposed/Rejected 30 hari, keputusan dan preferensi 180, fakta dan knowledge 90, handoff 14. Batas eksklusif. Simpan deadline efektif per revisi dan cerminkan kepala di memory_entries. Untuk calon native hitung dari proposal dan kandidat. Periksa perubahan waktu walau epoch tetap. Tidak ada penghapusan otomatis.

1. Wajib Delete, konfirmasi spesifik, CAS dan verifikasi digest sebelum purge. Target harus sudah ditutup dalam transaksi terdahulu sesuai §3 dan F-P2A-04. Purge entri mencakup seluruh revisi dan seluruh calon terkait. Jika ada calon terbuka yang belum bisa ditutup secara sah atau status ambigu, tolak seluruh operasi. S3 tidak dapat dimulai oleh purge.
2. Tulis receipt dan tingkatkan generation sekali. Untuk purge entri, tandai kepala Purged terlebih dahulu. Untuk purge proposal legacy, tutup kepala identik ke Purged. Lewati target yang sudah terbukti Purged beserta marker sah. Untuk setiap revisi lain yang memenuhi syarat, ubah efek sekali menjadi Purged, buat tombstone `revision:<id>`. Untuk calon pemenang atau proyeksi lama, buat juga `proposal:<id>` sesudah tombstone revisi. Calon native kalah yang telah Rejected atau Revoked cukup memakai tombstone proposal sendiri. Purge entri juga meninggalkan tombstone ID entri dan status Purged. Semua memakai kind Purged dan generation operasi. Tombstone lama 2B tetap utuh, tanpa memalsukan event baru.
3. Trigger marker menghapus body legacy atau payload native serta komentar tepat pada target. Verifikasi kelengkapan seluruh himpunan sebelum commit. Jangan menghapus kepala ketika membersihkan calon kalah. Hilangkan materi turunan, invalidasi cursor, tahan turunan yang memerlukan review. Kutipan dihitung saat baca, bukti privat mentah tidak dipersistenkan. Tidak ada indeks teks. Simpan hanya bukti minimum untuk replay. Pastikan payload tidak tersisa atau muncul kembali. Tidak ada jaminan penghapusan fisik SSD, WAL dan backup.
4. Seluruh penghapusan final harus satu transaksi bersama audit, receipt, epoch dan seal setelah prasyarat penutupan terpisah terpenuhi. Buktikan negatif terhadap orphan, konflik basis, siklus, lompatan ordinal, tombstone lintas target, reinsert, pemulihan snapshot usang dan kegagalan sebelum/sesudah commit pada tahap yang diotorisasi kemudian.

## 2. Manifest objek efektif

| Asal | Tabel | Kontrak |
|---|---|---|
| 1 | [schema_migrations](migrations/0001_initial.sql#L1) | K1 · urutan versi, checksum dan waktu aktivasi. |
| 1 | [agents](migrations/0001_initial.sql#L8) | K2 · akun dan status tanpa salinan token. |
| 1 | [resources](migrations/0001_initial.sql#L20) | K2 · registry resource terpisah. |
| 1 | [resource_installations](migrations/0001_initial.sql#L29) | K2 · instalasi resource tetap terisolasi. |
| 1 | [permissions](migrations/0001_initial.sql#L127) | K2 · tidak memberi hak memori. |
| 1 | [requests](migrations/0001_initial.sql#L155) | K3 · retry resolver lama tetap terpisah. |
| 1 | [audit_log](migrations/0001_initial.sql#L218) | K1/4/6 · rantai bukti, replay, UTC dan seal v3. |
| 2 | [memory_catalog](migrations/0002_memory.sql#L2) | K1/5 · Owner, generation dan policy_epoch global. |
| 2 | [memory_projects](migrations/0002_memory.sql#L8) | K2 · cakupan proyek. |
| 2 | [memory_bindings](migrations/0002_memory.sql#L11) | K2 · tuple aktif dan hash kredensial. |
| 2 | [memory_spaces](migrations/0002_memory.sql#L20) | K2/5 · scope, kelas, policy_epoch dan catalog_epoch per ruang. |
| 2 | [memory_sources](migrations/0002_memory.sql#L29) | K3 · sumber aktif menurut proyek. |
| 2 | [memory_grants](migrations/0002_memory.sql#L34) | K2 · ACL eksplisit, expiry dan DENY. |
| 2 | [memory_entries](migrations/0002_memory.sql#L47) | K3/6 · kepala efektif dan batas entri, termasuk kepala legacy. |
| 2 | [memory_revisions](migrations/0002_memory.sql#L57) | K1/3 · metadata imutabel, ID, author, ordinal dan parent publik serta sejarah 2B. |
| 2 | [memory_content](migrations/0002_memory.sql#L70) | K1/6 · body 2B saja, hapus hanya per target. |
| 2 | [memory_receipts](migrations/0002_memory.sql#L74) | K1/3 · receipt append 2B dibekukan. |
| 2 | [memory_tombstones](migrations/0002_memory.sql#L86) | K2/6 · pencabutan dan bukti purge bertipe. |
| 3 | [memory_transition](migrations/0003_memory_service.sql#L8) | K1 · batas tunggal antara replay v2 dan v3. |
| 3 | [memory_binding_handles](migrations/0003_memory_service.sql#L91) | K2/5 · selector buram untuk binding aktif. |
| 3 | [memory_service_receipts](migrations/0003_memory_service.sql#L102) | K3/5 · hasil mutasi v1.0 dikaitkan ke audit v3, tanpa payload. |
| 3 | [memory_proposals](migrations/0003_memory_service.sql#L140) | K3 · reservasi entri, basis tetap, atau proyeksi legacy. |
| 3 | [memory_candidates](migrations/0003_memory_service.sql#L180) | K3 · identitas calon, provenance dan komitmen isi. |
| 3 | [memory_revision_effects](migrations/0003_memory_service.sql#L214) | K1/3/6 · keadaan, evidence dan tenggat efektif per revisi. |
| 3 | [memory_reviews](migrations/0003_memory_service.sql#L316) | K2/3 · riwayat versi dan satu hasil publikasi per keputusan. |
| 3 | [memory_candidate_data](migrations/0003_memory_service.sql#L381) | K3/6 · satu salinan judul dan body native yang dapat dipurge. |
| 3 | [memory_review_data](migrations/0003_memory_service.sql#L386) | K3/6 · teks komentar terpisah dari keputusan. |

### Indeks eksplisit

| Asal | Indeks | Definisi | Kebutuhan |
|---|---|---|---|
| 1 | [ux_current_installation_path](migrations/0001_initial.sql#L116) | `resource_installations(path_key) WHERE lifecycle_status = 'CURRENT'` unik | K2 · path aktif |
| 1 | [ix_installations_resource](migrations/0001_initial.sql#L120) | `resource_installations( resource_id, lifecycle_status, authorization_status )` | K2 · instalasi |
| 2 | [memory_rules](migrations/0002_memory.sql#L46) | `memory_grants(actor,space,expires)` | K2 · ACL |
| 2 | [memory_visibility](migrations/0002_memory.sql#L56) | `memory_entries(space,status,expires)` | K5 · visibilitas |
| 2 | [memory_chronology](migrations/0002_memory.sql#L69) | `memory_revisions(entry,recorded)` | K3 · riwayat |
| 3 | [memory_reserved_entry](migrations/0003_memory_service.sql#L158) | `memory_proposals(entry) WHERE base IS NULL` unik | K3 · satu reservasi awal |
| 3 | [memory_inbox](migrations/0003_memory_service.sql#L159) | `memory_proposals(space,recorded DESC,id)` | K5 · urutan inbox |
| 3 | [memory_parallel](migrations/0003_memory_service.sql#L160) | `memory_proposals(entry,base)` | K3 · calon paralel |
| 3 | [memory_candidate_source](migrations/0003_memory_service.sql#L197) | `memory_candidates(project,source_id,source_seq) WHERE source_id IS NOT NULL` | K3 · invalidasi sumber |
| 3 | [memory_effect_deadline](migrations/0003_memory_service.sql#L221) | `memory_revision_effects(state,deadline)` | K6 · retensi |
| 3 | [memory_final_decision](migrations/0003_memory_service.sql#L334) | `memory_reviews(proposal) WHERE action<>'Comment'` unik | K3 · satu keputusan akhir |
| 3 | [memory_target_purge](migrations/0003_memory_service.sql#L396) | `memory_tombstones(target) WHERE kind='Purged' AND (target GLOB 'proposal:*' OR target GLOB 'revision:*')` unik | K6 · purge per target |

### Trigger

| Asal | Trigger | Waktu, operasi, tabel | Kontrak |
|---|---|---|---|
| 1 | [audit_no_update](migrations/0001_initial.sql#L239) | BEFORE UPDATE ON audit_log | K1 · audit tetap |
| 1 | [audit_no_delete](migrations/0001_initial.sql#L248) | BEFORE DELETE ON audit_log | K1 · audit tetap |
| 1 | [requests_no_update](migrations/0001_initial.sql#L257) | BEFORE UPDATE ON requests | K1 · request tetap |
| 1 | [requests_no_delete](migrations/0001_initial.sql#L266) | BEFORE DELETE ON requests | K1 · request tetap |
| 2 | [memory_revision_fixed](migrations/0002_memory.sql#L93) | BEFORE UPDATE ON memory_revisions | K1 · revisi tetap |
| 2 | [memory_revision_keep](migrations/0002_memory.sql#L94) | BEFORE DELETE ON memory_revisions | K1 · revisi tetap |
| 2 | [memory_body_fixed](migrations/0002_memory.sql#L95) | BEFORE UPDATE ON memory_content | K1 · body tetap |
| 2 | [memory_receipt_fixed](migrations/0002_memory.sql#L100) | BEFORE UPDATE ON memory_receipts | K1 · receipt lama tetap |
| 2 | [memory_receipt_keep](migrations/0002_memory.sql#L101) | BEFORE DELETE ON memory_receipts | K1 · receipt lama tetap |
| 2 | [memory_marker_fixed](migrations/0002_memory.sql#L102) | BEFORE UPDATE ON memory_tombstones | K6 · tombstone tetap |
| 2 | [memory_marker_keep](migrations/0002_memory.sql#L103) | BEFORE DELETE ON memory_tombstones | K6 · tombstone tetap |
| 3 | [memory_transition_heads](migrations/0003_memory_service.sql#L23) | BEFORE INSERT ON memory_transition | K1 · cocokkan kedua kepala, generation dan snapshot v2 |
| 3 | [memory_audit_slot](migrations/0003_memory_service.sql#L38) | AFTER INSERT ON audit_log | K1 · cegah pengisian slot seal dengan aksi lain |
| 3 | [memory_seal_frame](migrations/0003_memory_service.sql#L44) | AFTER INSERT ON audit_log | K1/4/5/6 · format, epoch, waktu dan kecocokan receipt dua arah |
| 3 | [memory_service_scope](migrations/0003_memory_service.sql#L123) | BEFORE INSERT ON memory_service_receipts | K3 · scope, binding aktif dan slot seal berikutnya |
| 3 | [memory_append_closed](migrations/0003_memory_service.sql#L135) | BEFORE INSERT ON memory_receipts | K1 · blok append 2B |
| 3 | [memory_proposal_basis](migrations/0003_memory_service.sql#L161) | BEFORE INSERT ON memory_proposals | K3 · receipt, reservasi, kepala atau proyeksi pada batas |
| 3 | [memory_candidate_origin](migrations/0003_memory_service.sql#L199) | BEFORE INSERT ON memory_candidates | K3 · identitas, pengusul, umur dan asal calon |
| 3 | [memory_purge_ready](migrations/0003_memory_service.sql#L224) | BEFORE INSERT ON memory_service_receipts | K3/6 · seluruh efek dan keputusan telah ditutup sebelum purge |
| 3 | [memory_history_close](migrations/0003_memory_service.sql#L251) | BEFORE UPDATE ON memory_revision_effects | K3/6 · receipt penutupan non-head terpisah |
| 3 | [memory_history_seal](migrations/0003_memory_service.sql#L261) | AFTER INSERT ON audit_log | K3/6 · selector revisi dan aksi tepat |
| 3 | [memory_effect_origin](migrations/0003_memory_service.sql#L275) | BEFORE INSERT ON memory_revision_effects | K1/3 · proyeksi saat transisi atau hasil native aktif |
| 3 | [memory_effect_step](migrations/0003_memory_service.sql#L288) | BEFORE UPDATE ON memory_revision_effects | K3/6 · transisi, waktu dan terminal purge |
| 3 | [memory_legacy_basis](migrations/0003_memory_service.sql#L337) | BEFORE INSERT ON memory_reviews | K3 · kepala dan efek Proposed sebelum keputusan |
| 3 | [memory_review_step](migrations/0003_memory_service.sql#L347) | BEFORE INSERT ON memory_reviews | K2/3 · versi berikut, reviewer, receipt dan finalitas |
| 3 | [memory_publication](migrations/0003_memory_service.sql#L361) | BEFORE INSERT ON memory_reviews | K3 · periksa basis, umur, freshness dan pengecualian legacy sebelum revisi |
| 3 | [memory_purge_target](migrations/0003_memory_service.sql#L398) | BEFORE INSERT ON memory_tombstones | K6 · target purge memenuhi prasyarat |
| 3 | [memory_purge_payload](migrations/0003_memory_service.sql#L430) | AFTER INSERT ON memory_tombstones | K6 · hapus payload tepat dan tolak residu |
| 3 | [memory_candidate_insert](migrations/0003_memory_service.sql#L443) | BEFORE INSERT ON memory_candidate_data | K3/6 · payload native sebelum review |
| 3 | [memory_comment_insert](migrations/0003_memory_service.sql#L450) | BEFORE INSERT ON memory_review_data | K3/6 · komentar sah sebelum final |
| 3 | [memory_candidate_delete](migrations/0003_memory_service.sql#L457) | BEFORE DELETE ON memory_candidate_data | K6 · perlu tombstone proposal |
| 3 | [memory_comment_delete](migrations/0003_memory_service.sql#L461) | BEFORE DELETE ON memory_review_data | K6 · perlu tombstone proposal |
| 3 | [memory_body_guard](migrations/0003_memory_service.sql#L468) | BEFORE DELETE ON memory_content | K1/6 · pengganti guard v2, perlu efek dan tombstone revisi |
| 3 | [memory_body_closed](migrations/0003_memory_service.sql#L473) | BEFORE INSERT ON memory_content | K1/6 · larang pemulihan body lama |
| 3 | [memory_entry_reservation](migrations/0003_memory_service.sql#L477) | BEFORE INSERT ON memory_entries | K3 · reservasi native dengan keputusan Approve yang tepat |
| 3 | [memory_entry_identity](migrations/0003_memory_service.sql#L484) | BEFORE UPDATE ON memory_entries | K3/6 · identitas dan pergantian kepala, status dan expiry |
| 3 | [memory_revision_fresh](migrations/0003_memory_service.sql#L515) | BEFORE INSERT ON memory_revisions | K3 · wajib approval tepat, payload, provenance, parent dan ordinal |
| 3 | [memory_legacy_seal](migrations/0003_memory_service.sql#L534) | AFTER INSERT ON audit_log | K3 · konsistensi tiga keputusan final legacy dan audit |
| 3 | [memory_result_seal](migrations/0003_memory_service.sql#L567) | AFTER INSERT ON audit_log | K3 · periksa kepala, efek dan hasil layanan |
| 3 | [memory_purge_seal](migrations/0003_memory_service.sql#L603) | AFTER INSERT ON audit_log | K6 · verifikasi cakupan purge dan ketiadaan payload |
| 3 | [memory_transition_fixed](migrations/0003_memory_service.sql#L650) | BEFORE UPDATE ON memory_transition | K1 · tolak ubah |
| 3 | [memory_transition_keep](migrations/0003_memory_service.sql#L652) | BEFORE DELETE ON memory_transition | K1 · tolak hapus |
| 3 | [memory_service_receipts_fixed](migrations/0003_memory_service.sql#L654) | BEFORE UPDATE ON memory_service_receipts | K3/5 · tolak ubah |
| 3 | [memory_service_receipts_keep](migrations/0003_memory_service.sql#L656) | BEFORE DELETE ON memory_service_receipts | K3/5 · tolak hapus |
| 3 | [memory_binding_handles_fixed](migrations/0003_memory_service.sql#L658) | BEFORE UPDATE ON memory_binding_handles | K2/5 · tolak ubah |
| 3 | [memory_proposals_fixed](migrations/0003_memory_service.sql#L660) | BEFORE UPDATE ON memory_proposals | K3 · tolak ubah |
| 3 | [memory_proposals_keep](migrations/0003_memory_service.sql#L662) | BEFORE DELETE ON memory_proposals | K3 · tolak hapus |
| 3 | [memory_candidates_fixed](migrations/0003_memory_service.sql#L664) | BEFORE UPDATE ON memory_candidates | K3 · tolak ubah |
| 3 | [memory_candidates_keep](migrations/0003_memory_service.sql#L666) | BEFORE DELETE ON memory_candidates | K3 · tolak hapus |
| 3 | [memory_reviews_fixed](migrations/0003_memory_service.sql#L668) | BEFORE UPDATE ON memory_reviews | K2/3 · tolak ubah |
| 3 | [memory_reviews_keep](migrations/0003_memory_service.sql#L670) | BEFORE DELETE ON memory_reviews | K2/3 · tolak hapus |
| 3 | [memory_revision_effects_keep](migrations/0003_memory_service.sql#L672) | BEFORE DELETE ON memory_revision_effects | K1/3/6 · tolak hapus |
| 3 | [memory_entries_keep](migrations/0003_memory_service.sql#L674) | BEFORE DELETE ON memory_entries | K3/6 · tolak hapus |
| 3 | [memory_candidate_data_fixed](migrations/0003_memory_service.sql#L676) | BEFORE UPDATE ON memory_candidate_data | K3/6 · tolak ubah |
| 3 | [memory_review_data_fixed](migrations/0003_memory_service.sql#L678) | BEFORE UPDATE ON memory_review_data | K3/6 · tolak ubah |

## 3. Constraint fisik tambahan

Semua tabel baru STRICT. PK non-null, UNIQUE memperbolehkan beberapa NULL. Setiap referensi langsung kecuali yang ditandai deferred. Aksi FK default NO ACTION kecuali satu cascade handle. Satu komponen FK komposit null menonaktifkan pemeriksaan tersebut, sehingga trigger basis, origin dan publication dibutuhkan. Semua constraint 0001/0002 diwarisi persis melalui blob dan tautan tabel di §2. Berikut setiap klausa kolom dan constraint tabel 0003 setelah normalisasi whitespace. Indeks unik parsial dan trigger di §2 juga mengikat.

### memory_transition

- `singleton INTEGER PRIMARY KEY CHECK(singleton=1)`
- `from_version INTEGER NOT NULL CHECK(from_version=2)`
- `to_version INTEGER NOT NULL CHECK(to_version=3)`
- `manifest_hash BLOB NOT NULL CHECK(length(manifest_hash)=32)`
- `audit_seq INTEGER NOT NULL REFERENCES audit_log(sequence)`
- `audit_hash BLOB NOT NULL REFERENCES audit_log(hash)`
- `commit_seq INTEGER NOT NULL REFERENCES audit_log(sequence)`
- `commit_hash BLOB NOT NULL REFERENCES audit_log(hash)`
- `old_generation INTEGER NOT NULL CHECK(old_generation>0)`
- `old_snapshot BLOB NOT NULL CHECK(length(old_snapshot)=32)`
- `history_root BLOB NOT NULL CHECK(length(history_root)=32)`
- `transition_seq INTEGER NOT NULL REFERENCES audit_log(sequence) DEFERRABLE INITIALLY DEFERRED`
- `CHECK(commit_seq>0 AND commit_seq<=audit_seq AND transition_seq=audit_seq+1)`

### memory_binding_handles

- `id TEXT PRIMARY KEY`
- `actor TEXT NOT NULL`
- `client TEXT NOT NULL`
- `project TEXT NOT NULL`
- `UNIQUE(actor,client,project)`
- `FOREIGN KEY(actor,client,project) REFERENCES memory_bindings(actor,client,project) ON DELETE CASCADE`

### memory_service_receipts

- `actor TEXT NOT NULL REFERENCES agents(id)`
- `binding TEXT NOT NULL`
- `client TEXT NOT NULL`
- `project TEXT NOT NULL REFERENCES memory_projects(id)`
- `target TEXT NOT NULL CHECK(length(target)>0 AND instr(target,char(0))=0)`
- `scope TEXT NOT NULL`
- `operation TEXT NOT NULL CHECK(operation IN ( '1.0/propose','1.0/review','1.0/archive','1.0/purge','1.0/space', '1.0/bind','1.0/grant','1.0/withdraw','1.0/revoke','1.0/source', '1.0/evidence','1.0/retention','1.0/export-policy'))`
- `retry_key TEXT NOT NULL CHECK(length(retry_key)=36 AND instr(retry_key,char(0))=0 AND substr(retry_key,9,1)='-' AND substr(retry_key,14,2)='-4' AND substr(retry_key,19,1)='-' AND substr(retry_key,20,1) IN ('8','9','a','b') AND substr(retry_key,24,1)='-' AND length(replace(retry_key,'-',''))=32 AND replace(retry_key,'-','') NOT GLOB '*[^0-9a-f]*')`
- `digest BLOB NOT NULL CHECK(length(digest)=32)`
- `id TEXT NOT NULL UNIQUE`
- `audit_seq INTEGER NOT NULL UNIQUE REFERENCES audit_log(sequence) DEFERRABLE INITIALLY DEFERRED`
- `PRIMARY KEY(actor,scope,operation,retry_key)`

### memory_proposals

- `id TEXT PRIMARY KEY`
- `space TEXT NOT NULL REFERENCES memory_spaces(id)`
- `entry TEXT NOT NULL`
- `base TEXT`
- `candidate TEXT NOT NULL UNIQUE`
- `legacy_revision TEXT UNIQUE`
- `receipt TEXT UNIQUE REFERENCES memory_service_receipts(id)`
- `recorded INTEGER NOT NULL CHECK(recorded>0)`
- `UNIQUE(id,entry)`
- `CHECK(id<>candidate AND id<>entry AND candidate<>entry)`
- `CHECK((legacy_revision IS NULL AND receipt IS NOT NULL) OR (legacy_revision IS NOT NULL AND legacy_revision=candidate AND receipt IS NULL AND base IS NULL))`
- `CHECK(base IS NULL OR (base<>candidate AND base<>id))`
- `FOREIGN KEY(entry,base) REFERENCES memory_revisions(entry,id)`
- `FOREIGN KEY(entry,legacy_revision) REFERENCES memory_revisions(entry,id)`
- `FOREIGN KEY(id,candidate) REFERENCES memory_candidates(proposal,id) DEFERRABLE INITIALLY DEFERRED`

### memory_candidates

- `id TEXT PRIMARY KEY`
- `proposal TEXT NOT NULL UNIQUE REFERENCES memory_proposals(id)`
- `author TEXT NOT NULL REFERENCES agents(id)`
- `client TEXT NOT NULL`
- `project TEXT NOT NULL REFERENCES memory_projects(id)`
- `kind TEXT NOT NULL CHECK(kind IN ('Decision','Fact','AgentPreference','OwnerPreference','Handoff','Knowledge'))`
- `source_kind TEXT NOT NULL CHECK(source_kind IN ('OwnerInput','AgentProposal','ProjectReference'))`
- `source_id TEXT`
- `source_seq INTEGER REFERENCES audit_log(sequence)`
- `expires INTEGER CHECK(expires>0)`
- `body_hash BLOB NOT NULL CHECK(length(body_hash)=32)`
- `title_hash BLOB CHECK(length(title_hash)=32)`
- `UNIQUE(proposal,id)`
- `CHECK((source_kind='ProjectReference' AND source_id IS NOT NULL AND source_seq IS NOT NULL) OR (source_kind<>'ProjectReference' AND source_id IS NULL AND source_seq IS NULL))`

### memory_revision_effects

- `revision TEXT PRIMARY KEY REFERENCES memory_revisions(id)`
- `state TEXT NOT NULL CHECK(state IN ('Proposed','Active','Superseded','Archived','Rejected','Revoked','Purged'))`
- `evidence TEXT NOT NULL CHECK(evidence IN ('Unverified','Verified','Stale','Disputed'))`
- `deadline INTEGER NOT NULL CHECK(deadline>0)`
- `changed_seq INTEGER NOT NULL REFERENCES audit_log(sequence) DEFERRABLE INITIALLY DEFERRED`

### memory_reviews

- `proposal TEXT NOT NULL`
- `entry TEXT NOT NULL`
- `version INTEGER NOT NULL CHECK(version BETWEEN 2 AND 9007199254740991)`
- `action TEXT NOT NULL CHECK(action IN ('Comment','Approve','Reject','Revoke'))`
- `reviewer TEXT NOT NULL REFERENCES agents(id)`
- `recorded INTEGER NOT NULL CHECK(recorded>0)`
- `evidence TEXT NOT NULL CHECK(evidence IN ('Unverified','Verified','Stale','Disputed'))`
- `receipt TEXT NOT NULL UNIQUE REFERENCES memory_service_receipts(id)`
- `comment_hash BLOB CHECK(length(comment_hash)=32)`
- `result TEXT UNIQUE`
- `PRIMARY KEY(proposal,version)`
- `FOREIGN KEY(proposal,entry) REFERENCES memory_proposals(id,entry)`
- `FOREIGN KEY(entry,result) REFERENCES memory_revisions(entry,id) DEFERRABLE INITIALLY DEFERRED`
- `CHECK((action='Comment')=(comment_hash IS NOT NULL))`
- `CHECK((action='Approve')=(result IS NOT NULL))`
- `CHECK(action<>'Approve' OR evidence IN ('Unverified','Verified'))`

### memory_candidate_data

- `candidate TEXT PRIMARY KEY REFERENCES memory_candidates(id)`
- `title TEXT NOT NULL CHECK(length(CAST(title AS BLOB)) BETWEEN 1 AND 512 AND instr(title,char(0))=0)`
- `body TEXT NOT NULL CHECK(length(CAST(body AS BLOB)) BETWEEN 1 AND 61440 AND instr(body,char(0))=0)`

### memory_review_data

- `proposal TEXT NOT NULL`
- `version INTEGER NOT NULL`
- `comment TEXT NOT NULL CHECK(length(CAST(comment AS BLOB)) BETWEEN 1 AND 4096 AND instr(comment,char(0))=0)`
- `PRIMARY KEY(proposal,version)`
- `FOREIGN KEY(proposal,version) REFERENCES memory_reviews(proposal,version)`

## 4. Gerbang review dan batas bukti

- Pemeriksaan teks mencakup inventaris, kecocokan FK dengan PK/UNIQUE, target trigger dan indeks, keseimbangan tanda kurung, checksum dan diff. Ini tidak membuktikan bahwa SQLite dapat mempersiapkan atau menjalankan DDL. Tidak ada database yang dibuka untuk pemeriksaan tersebut.
- Review khusus diperlukan untuk format komitmen batas, urutan proyeksi, metadata minimum setelah purge, cakupan digest, keterkaitan audit dan slot deferred. Digest teks dapat mengungkap kecocokan melalui tebakan. Jangan mengekspornya.
- Identitas lintas tabel, UUID selain retry_key, teks UTF-8 nonblank, filter kredensial, semantik metadata, satu perubahan CAS, kelengkapan replay, bukti grant historis serta ketiadaan payload pascapurge tetap tanggung jawab validator dan Single Writer. RAISE(ABORT) membatalkan statement. Writer wajib membatalkan keseluruhan mutasi yang gagal. Tidak ada akses SQLite untuk Client.
- Verifikasi migrasi, rollback, restart, crash, concurrency, rotasi, perubahan sumber, retensi, restore dan transport **NOT TESTED**. Tidak ada izin implementasi lanjutan dari dokumen ini.
