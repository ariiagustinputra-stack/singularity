# P2A · Usulan amendemen penutupan satu revisi historis

**DESIGN APPROVED · ChatGPT sebagai reviewer teknis independen. Axell mengotorisasi implementasi kontrak dan decoder saja.** P2A tetap CONDITIONAL PASS. F-P2A-04 tetap BLOCKED. Kontrak berlaku di MEMORY-2C.md mencakup bentuk input ini. Belum ada operasi layanan aktif. Baseline main `b209e97d547451787b0f72e539139c43fa380aeb`, draft `f58fd96eb49cac9e9bd14f35b79014e5043164a5`.

Catatan penerapan P2A mengikuti [MEMORY-2C §5–6](MEMORY-2C.md). Tenggat konten yang telah lewat tetap mengizinkan penutupan administratif sah tanpa pemulihan akses. Tenggat kewenangan tetap mengikat. Teks usulan berikut dipertahankan sebagai rekam desain.

## Keputusan yang diminta

1. Setujui satu alternatif input administratif v1.0 untuk **mengarsipkan satu Superseded non-head** pada S3. Gunakan operasi retention yang sudah ada. Archive cukup untuk prasyarat S4. Tidak menambah revoke historis, purge per revisi, batch, pencarian ID, grant, kelas izin atau rute. Semua bentuk lama tetap bermakna sama.
2. Setujui prasyarat ketat S1–S2, CAS ganda dan sumber ID terbatas di bawah. Jika salah satu tidak dapat dipenuhi, operasi tetap tertutup. Khususnya, tanpa cara sah memperoleh kedua ID, tidak ada jalan pintas administratif.
3. Wajibkan pembuktian perubahan dua arah dan tiga regresi sebelum penerimaan validator. Persetujuan desain tidak memberi mandat implementasi. Bila ditolak atau ditunda, pertahankan penolakan selector asing sesuai P0.

Dasar keputusan ada di [MEMORY-2C §2–3 dan §5](MEMORY-2C.md), [urutan S0–S4 dan kontrak receipt](SLICE-2C-P2A-SCHEMA-MANIFEST.md#L25) serta [trigger historis](migrations/0003_memory_service.sql#L249). P0 mengizinkan transisi tetapi mensyaratkan selector persis. Bentuk entry saat ini hanya menyebut basis kepala. Menafsirkan ulang basis sebagai target akan menghilangkan salah satu pemeriksaan CAS.

## Teks usulan untuk §5 dan batas §2–3

Pada `POST /api/v1/memory/admin/retention` dan padanan CLI `memory retention --json` lewat stdin, tambahkan **hanya** alternatif berikut. Contoh sintetis, bukan permintaan yang dieksekusi.

```json
{
  "target": "revision",
  "entry_id": "00000000-0000-4000-8000-000000000101",
  "base_revision_id": "00000000-0000-4000-8000-000000000902",
  "revision_id": "00000000-0000-4000-8000-000000000901",
  "action": "archive",
  "retry_key": "00000000-0000-4000-8000-000000000801"
}
```

Keenam field wajib dan non-null. Dua literal persis seperti contoh, empat ID sesuai tipe Id P1 (UUID v4 kanonis lowercase). Basis ialah kepala yang diharapkan, target ialah revisi publik historis yang berbeda. Tidak menerima ordinal, latest, wildcard, array, status tujuan bebas, expires_ms, space, identitas, bukti atau consent di JSON. Tolak duplikasi sebelum deserialisasi, field asing, bentuk campuran dan ID basis sama dengan target. Gunakan satu decode tepercaya HTTP/CLI, batas dan negosiasi P0. Tanpa dukungan bentuk baru, tolak permintaan. Dilarang mencoba ulang sebagai archive kepala atau menghapus field yang tidak dikenal.

**Otorisasi.** Autentikasi akun Owner aktif dan bukti Client independen, binding aktif dengan delivery Local. Core menurunkan proyek, ruang dan relasi objek dari snapshot tepercaya. Wajib in_scope 2A dan ALLOW Admin eksplisit yang berlaku pada seluruh cakupan tindakan. DENY aktif yang relevan selalu menang. Tidak ada delegasi, hak Read, Review, Delete atau ekspor dari Admin. Hak atas kepala saja tidak membuktikan cakupan revisi. Objek privat Agent tetap tertutup bagi Owner sesuai §2, termasuk metadata. Tanpa kewenangan objek yang sah, tolak meski ID diketahui. Tidak ada pengesahan buta atau impersonasi.

Pemanggil hanya boleh memakai ID buram yang sudah diperoleh secara sah. Tidak ada enumerasi, daftar riwayat tambahan, pengambilan ID lewat SQL, log atau kanal consent. Jika penutupan kepala membuat ID tidak lagi tersedia secara sah, hentikan S3. Sebelum aktivasi, buktikan satu jalur sah memperoleh dan mempertahankan ID pada objek yang diizinkan tanpa perubahan visibilitas. Uji juga kegagalan bila bukti itu tidak ada.

**Consent.** Konfirmasi Axell melalui kanal Owner tepercaya, satu kali per revisi dan percobaan, termasuk retry. Ikat Owner, binding, proyek, ruang, operasi berversi, aksi, jenis target, entri, kedua ID revisi, retry_key secara terpisah, digest kanonis, state awal dan changed_seq teramati, epoch, tujuan lokal dan batas keluaran receipt. Untuk replay ikat intent asli dan keadaan terkini tanpa mensyaratkan target masih Superseded. Terapkan horizon §2, konsumsi pada percobaan pertama termasuk gagal, tanpa pemulihan akibat rollback. Rotasi, restart, perubahan kebijakan atau waktu tak tepercaya membatalkan. Jika kanal tidak tersedia, tolak.

**Keluaran.** Hanya envelope sukses 200 dengan data `{receipt_id:ID}`. Tidak mengembalikan ID target, keberadaan, judul, hitungan, digest atau status. Terapkan urutan error §5, termasuk 400 INVALID_REQUEST untuk bentuk salah, 401 untuk bukti tidak sah, 403 untuk operasi terlarang sebelum lookup, 404 seragam untuk objek tersembunyi, hilang atau relasi yang tak boleh diketahui. Hanya konflik yang boleh diketahui setelah otorisasi lengkap mendapat 409 CONFLICT. Tidak ada rincian internal pada kegagalan integritas. K4 tetap berlaku sampai handoff lokal.

## Satu transaksi S3

1. Single Writer memverifikasi marker dan state committed, lalu memuat ulang hak, waktu, sumber, binding, consent dan target di bawah BEGIN IMMEDIATE. Gunakan kunci K3 (aktor, ruang teresolusi, 1.0/retention, retry_key), lintas Client. Digest §3 mengikat tuple binding, scope, versi, operasi, selector path dan seluruh input kanonis termasuk discriminator, aksi dan kedua ID revisi, kecuali retry_key. Jangan menambah namespace idempotensi.
2. Otorisasi terkini mendahului lookup. Replay sah mendahului CAS mutasi. Digest berbeda pada key sama memberi konflik hanya bila berhak. Digest identik membutuhkan bukti keputusan lama, hak hasil dan consent baru. Kembalikan hanya receipt asli dengan operation_id baru, tanpa perubahan lifecycle atau receipt baru. Audit retry memakai prior_receipt_id, tanpa menyamar sebagai slot sukses baru. Bila hak dicabut atau bukti ambigu, tolak.
3. Untuk mutasi baru, buktikan S1 dan S2 committed. Entri yang tepat pada proyek dan ruang itu masih menunjuk base_revision_id. Kepala dan efeknya konsisten, Archived atau Revoked, deadline cocok. Tidak ada usulan terbuka. Target merupakan leluhur terverifikasi pada rantai entri yang sama, bukan kepala, calon atau revisi dari entri lain. Efeknya Superseded tanpa marker penutupan yang bertentangan. CAS membandingkan kepala, state dan versi efek historis (changed_seq dari snapshot terikat consent). Tidak mempercayai nilai versi dari Client. Tidak boleh melompati S1/S2 atau menutupnya otomatis.
4. Cadangkan satu receipt sebelum efek, scope ruang, target **ID entri**, operasi 1.0/retention. Tepat satu efek berubah Superseded → Archived dengan changed_seq sama dengan slot audit baru dan lebih besar dari sebelumnya. Pertahankan deadline, evidence, kepala beserta efeknya, payload, provenance, ordinal, proposal, receipt legacy dan seluruh objek lain. Tidak ada tombstone Revoked atau Purged untuk archive. Hanya perubahan administratif wajib yang diperbolehkan di luar efek itu, termasuk generation berikutnya, epoch dan invalidasi sesuai kontrak.
5. Satu MEMORY_COMMIT dengan event 1.0/retention. Delta mengikat receipt_id, scope, target entri, binding_id, client_id, project_id, digest, discriminator revisi yang tidak menimpa target, base_revision_id, revision_id, action archive, state lama/baru dan versi efek sebelumnya. Actor dari audit, slot baru dari sequence. Validasi JSON tertutup dan relasi dua arah. Hitung snapshot termasuk receipt sebelum hash seal. Tulis seal terakhir, validasi lagi sebelum COMMIT. Jangan memasukkan hash seal ke receipt. Tidak ada mutasi setelah seal.
6. Jika ada selisih, rollback seluruh slot termasuk receipt, efek, perubahan epoch, marker SQL dan audit sukses. Consent tetap terpakai. Catat penolakan terpisah sesuai P0. Jika commit ambigu atau rekonstruksi gagal, karantina. Ulangi pembuktian saat replay dan reopen terhadap keadaan pada masing-masing slot. S3 berikutnya memerlukan transaksi sendiri. S4 tetap memerlukan Delete, konfirmasi baru, CAS dan verifikasi seluruh cakupan. Gagal S4 tidak membatalkan S3 yang sudah committed.

## Dampak bila disetujui

| Artefak | Perubahan yang diusulkan untuk mandat mendatang |
|---|---|
| [DTO Rust](src/memory/service/dto.rs#L453) | Tambahkan varian tertutup ArchiveRevision ke Retention dengan target literal revision dan OnlyArchive. Pertahankan Archive bertarget entry dan Revoke. Validasi lintas field di boundary yang sama, tanpa jalur deserialize langsung. |
| [JSON Schema 2020-12](api/schemas/memory-v1.json) | Tambah satu definisi objek dengan enam required, additionalProperties false, dua const dan empat referensi Id. Tambah satu cabang oneOf pada Retention. Ketidaksamaan dua ID dan relasi DB wajib diperiksa oleh Core. Tambah contoh positif dan negatif pada [fixtures](api/schemas/examples.json). |
| [OpenAPI 3.1.1](api/memory-v1.openapi.yaml#L458) | Pertahankan operationId retention, route, autentikasi, versi 1.0, referensi Retention serta respons. Dokumentasikan bentuk aditif, batas dukungan server lama, contoh dan konflik. Tidak menambah endpoint atau menjanjikan dukungan melalui negosiasi versi saja. |
| Migration | Tidak perlu DDL tambahan untuk proposal ini. [0003](migrations/0003_memory_service.sql#L251) sudah menerima receipt retention atas entri dan memeriksa revision_id serta action saat seal. Bentuk delta dan kecocokan efek lengkap wajib diperiksa layanan. Pertahankan 0001–0003 identik, SHA-256 0003 `4ba7f1e5a7666e0b701d3fc30554ff076e5ea531412c55992c8fa12d713280cb`. |
| Kontrak dan tes | Jika disetujui, selaraskan §5, batas selector pada manifest dan dokumentasi contoh. Tidak mengubah matriks transisi, K1–K6, C-01–C-07 atau 30 identitas resmi. |

## Regresi wajib untuk validator layanan · seluruhnya NOT TESTED

Tiga temuan berasal dari independent review ChatGPT. Ini spesifikasi reproduksi, bukan hasil eksekusi ulang. Keberadaan seal atau kecocokan digest antarsalinan tidak cukup. [memory_legacy_seal](migrations/0003_memory_service.sql#L534) berfokus pada legacy. Guard efek historis yang memeriksa baris berubah tidak membuktikan bahwa receipt selalu menghasilkan efek yang dimaksud.

**Metode bersama.** Gunakan fixture sintetis sah, dengan kontrol positif berpasangan. Sisipkan cacat di antara perencanaan dan validasi final pada transaksi uji layanan, tanpa mematikan FK atau trigger. Pertahankan identitas, hak, CAS awal, urutan, digest permintaan dan slot yang valid. Hitung ulang snapshot dan seal atas keadaan cacat agar pengujian mencapai pemeriksaan semantik. Bandingkan perubahan aktual terhadap himpunan perubahan wajib yang diturunkan secara independen dari intent tervalidasi dan snapshot awal. Tuntut kesetaraan dua arah atas kunci, jumlah, nilai dan slot. Periksa juga objek di luar target. Catat titik penolakan internal di harness tanpa mengeksposnya ke Client. Jika gagal lebih awal oleh SQL atau hash, itu belum membuktikan validator layanan.

| Subkasus wajib | Manipulasi tunggal dan kontrol | Ekspektasi sebelum commit |
|---|---|---|
| R1 · Native revoke tanpa tombstone | Proposal native Proposed, keputusan Revoke final sah dan receipt 1.0/revoke. Hilangkan marker Revoked untuk proposal:<id> pada generation operasi. Kontrol menyertakan tepat satu marker yang cocok. Ulangi dengan target atau generation salah, serta retention close yang sah saat expiry. | Tolak keputusan tanpa marker tepat walaupun review dan seal cocok. Tidak boleh menerbitkan revisi atau mengubah kepala. Periksa juga jalur revoke entri native secara terpisah dengan marker target entri sesuai kontraknya, tanpa menerima marker proposal sebagai pengganti. |
| R2 · Archive tanpa efek | Entri A Active. Buat receipt 1.0/archive dan audit A yang valid tetapi biarkan kepala dan efek Active. Kontrol mengarsipkan status entri dan efek kepala A dalam slot yang sama tanpa mengganti ID. | Tolak perubahan kosong, perubahan satu sisi atau efek pada slot lama. Ulangi untuk retention archive kepala dan S3 dengan efek historis yang hilang. |
| R3 · Archive mengubah entri lain | A dan B sama-sama sah, Active dalam satu ruang. Receipt dan delta menunjuk A. Ubah hanya B, lalu variasi A sekaligus B. Kontrol hanya mengubah A. | Tolak substitusi dan efek ekstra meski jumlah perubahan pada variasi pertama benar. Ulangi lintas ruang dan untuk S3 dengan saudara historis yang salah. |

Untuk setiap negatif, buktikan validator menolak **sebelum COMMIT**, tidak ada sukses atau handoff, snapshot domain kembali identik setelah rollback dan reopen, tanpa receipt sukses, seal sukses, marker baru atau pergeseran kepala. Pisahkan bukti konsumsi consent dan audit penolakan. Replay atas bukti cacat yang sudah ada harus mengarantina. Retry tidak boleh mengubah kegagalan menjadi sukses tanpa validasi baru. Kontrol positif wajib lulus jalur yang sama agar penolakan global tidak dianggap bukti.

## Pemetaan ke [manifest tetap](SLICE-2C-DECISIONS.md)

| Kriteria | Subkasus yang harus dibuktikan di bawah identitas yang ada |
|---|---|
| C-01 | c01::transition_matrix dan c01::proposal_cas mencakup R1–R3, urutan S1–S3, dua penulis dengan key berbeda dan satu pemenang, kepala berubah, target salah atau sudah tertutup. |
| C-02 | c02::private_authority, c02::history_disclosure dan c02::binding_substitution menguji Owner tanpa Admin, DENY, privat Agent, ID tersembunyi, lintas proyek, ruang dan Client. Bandingkan respons dengan objek hilang. |
| C-03 | c03::three_writers, c03::retry_isolation dan c03::digest_conflict menguji satu efek untuk retry berhak, perbedaan binding, basis, selector dan bentuk entry versus revision. |
| C-04 | Pertahankan keenam jadwal r1–r6 HTTP dan CLI. Cabut sebelum mutasi, replay atau handoff. Verifikasi consent sekali pakai bahkan setelah rollback. |
| C-05 | c05::epoch_change dan c05::acl_horizon memeriksa invalidasi cursor dan perubahan hak saat waktu berjalan. |
| C-06 | c06::purge_scope, c06::retention_edges dan c06::marker_recovery membuktikan R1–R3, S0–S4 dengan beberapa non-head melalui jalur sah, S4 prematur ditolak, rollback, restart dan tidak ada kebangkitan payload. |
| C-07 | c07::strict_input, c07::audit_atomicity dan c07::secret_scan mencakup kesetaraan DTO/schema/HTTP/CLI, field ganda, null, bentuk campuran, R1–R3, kegagalan seal dan keluaran tanpa rahasia. |

**Batas penerimaan.** Bukti SQL langsung tidak menutup F-P2A-04. Diperlukan mandat layanan terpisah, bukti jalur selector yang sah, kontrol positif dan negatif, trace transaksi tersanitasi, pemeriksaan replay serta uji layanan HTTP/CLI aktual. Sampai itu tersedia, jangan nyatakan purge multi-revisi end-to-end atau C-01–C-07 lulus.
