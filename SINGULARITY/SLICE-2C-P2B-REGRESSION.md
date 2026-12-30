# P2B · Checkpoint implementasi lokal dan bukti regresi

Branch `feature/slice-2c-p2`, parent `3eecbbe74138f5f244e8005914c28a93eb294486`, main lokal `b209e97d547451787b0f72e539139c43fa380aeb`. Mandat Axell mencakup mutasi lifecycle di Core. Penerimaan penuh Slice 2C masih **BLOCKED**. Tidak ada aktivasi otomatis, handler memori HTTP, CLI, aplikasi Agent, perubahan CI atau akses DB produksi.

## Perubahan dan batas kepercayaan

- [Schema dan recovery](src/database/memory_schema.rs) memeriksa checksum dan DDL sesuai versi, memerlukan lock offline dan autentikasi Owner untuk upgrade eksplisit v2. Backup SQLite dan pembukaan salinan validasi mendahului transaksi transisi. Marker terikat path menggunakan protokol 2B. Startup dan operasi menolak state yang tidak dapat dibuktikan. Quarantine berupa penolakan akses, tanpa perbaikan atau downgrade otomatis. Restore v2/v3 ke lokasi baru memerlukan sumber mutakhir yang sah untuk rekonsiliasi.
- [Writer](src/database/mod.rs) menerima Command dari [Core](src/memory/storage/service_store/mod.rs) melalui antrean terbatas. Kontrak preparasi sinkron memerlukan pembacaan SQLite terisolasi. Jangan menjalankan pekerjaan blocking di thread async transport. Dua kredensial diverifikasi terhadap akun dan binding, dengan pengikatan ke sesi writer. Konfirmasi Owner diterima secara terpisah dari DTO oleh Core tepercaya. Perintah tidak Clone, hanya satu percobaan dalam 30 detik, diuji kembali terhadap epoch, intent, binding dan efek pada writer. Kanal interaktif konfirmasi belum tersedia. Tidak ada bukti persetujuan manusia dari kredensial saja.
- [Lifecycle](src/memory/storage/service_store/lifecycle.rs) memakai decoder P1, ALLOW eksplisit, DENY dominan, otorisasi ulang sebelum lookup dan CAS. Satu receipt per aktor, ruang, operasi berversi dan key, dengan digest berbeda lintas binding. Input kanonis memakai domain SINGULARITY-MEMORY-SERVICE-V1 diikuti NUL. Vektor tetap diturunkan dengan encoder Python terpisah. Audit menyimpan komitmen atas judul, isi dan komentar. Penolakan awal hanya mengantrekan kategori konstan bila tersedia, tanpa jaminan persistensi bila antrean atau writer gagal. Kegagalan audit tidak mengizinkan sukses.
- [Prefix](src/memory/storage/service_store/prefix.rs) merekonstruksi enrollment, grant, withdrawal, sumber dan hak saat append. [Replay](src/memory/storage/service_store/replay.rs) membangun SQLite in-memory dari bukti v2 dan urutan intent v3, memeriksa slot, keputusan dan proyeksi aktual per kolom, termasuk kunci ekstra atau hilang. Snapshot memuat 20 tabel memori menurut PK. History root mengikat baris batas, komitmen kredensial dan proyeksi legacy, dengan metadata yang tidak berubah. Salinan bayangan memakai penanda sementara untuk payload yang terbukti dibuang. Penanda harus ikut hilang saat replay purge. Tidak ada pengambilan isi dari backup untuk memulihkan digest.
- ArchiveRevision membatasi S3 pada satu leluhur Superseded setelah S1 dan S2, memakai CAS kepala dan changed_seq. S4 memerlukan Delete dan transaksi lain. Kedaluwarsa konten tidak memulihkan visibilitas atau membatalkan persyaratan Admin. F-P2A-04 terbukti di Core pada contoh sintetis yang ID-nya berasal dari hasil proposal dan approval. Jalur pengguna end-to-end masih **BLOCKED**.

## Bukti pengujian

Windows 11 x64 build 26100, Cargo 1.99.0, rusqlite bundled. Database di TempDir sintetis. Migrasi 0001–0003 identik terhadap parent. SHA-256 0003 `4ba7f1e5a7666e0b701d3fc30554ff076e5ea531412c55992c8fa12d713280cb`.

Perintah lokal memakai Cargo offline dan locked. Format memakai cargo fmt --all -- --check. Clippy memakai --all-targets --all-features -- -D warnings. Run utama memakai cargo test --all-features --no-fail-fast -- --test-threads=4. Doctest dan injeksi fault dijalankan lagi secara terpisah tanpa menambah jumlah total. Build memakai --all-targets --all-features pada profil dev. Tidak ada pengujian melalui GitHub Actions.

### Injeksi semantik

[Fault test](src/database/service_tests.rs) memakai database nyata dan writer. Kontrol negatif meniadakan marker Revoke proposal native (R1), memulihkan hanya bagian perubahan archive sesudah receipt (R2), mengganti efek A dengan B (R3) atau menambahkan efek B. Setiap skenario menulis snapshot aktual baru dan seal, memeriksa FK, rantai audit dan kesamaan snapshot sebelum memeriksa kewajiban semantik slot. Ekspektasi tepat `memory semantic replay mismatch`. Penolakan SQL atau checksum tidak memenuhi assertion. Setelah rollback, buka ulang, cocokkan snapshot semua tabel, jumlah audit dan hash seal. Kontrol positif memakai key sama dengan konfirmasi baru, satu efek nyata dan retry berizin tanpa mutasi ganda.

### Temuan selama pengembangan

- Insert receipt pertama memiliki sepuluh placeholder untuk sebelas kolom. Diperbaiki pada query Rust.
- Uji canary menemukan error berbeda antara objek tersembunyi dan tidak ada. Preparasi kini mengembalikan penolakan yang sama.
- Pemeriksaan balik audit retry sempat gagal karena kurung penutup SQL terlewat. Perbaikan diuji ulang termasuk konflik digest, restart dan konkurensi.
- Audit internal menambahkan pemeriksaan domain digest, konsumsi command per sesi, batas waktu akhir, denial teredaksi, validasi ACL historis, epoch pencabutan dan pembandingan baris di luar selector. Tidak ada perubahan DDL atau pelonggaran assertion lama.

### Batas verifikasi

[Manifest 30 identitas](SLICE-2C-DECISIONS.md) tetap menjadi acuan independen. [Target memory_service](tests/integration/memory_service.rs) hanya berisi subkasus yang benar-benar dieksekusi. Tidak ada stub sukses atau ignored. PASS pada kolom Core hanya berlaku untuk subkasus yang disebutkan. Semua subkasus transport memori HTTP/CLI **NOT TESTED**, termasuk H dan Dst. Tidak ada kriteria C-01–C-07 yang dinyatakan lulus penuh.

| Kriteria | Nama libtest | Subkasus Core | Bukti atau batas |
|---|---|---|---|
| C-01 | `c01::proposal_cas` | PASS | Dua calon pada basis sama, satu approval dan penutupan calon kalah. |
| C-01 | `c01::legacy_projection` | PASS | Promosi, reject, revoke legacy, koreksi dan purge dengan ID v2. |
| C-01 | `c01::evidence_conflict` | NOT TESTED | Belum ada operasi mutasi evidence atau sumber v3. |
| C-01 | `c01::transition_matrix` | PASS | Komentar, versi lama, approve, revoke, penolakan ulang dan purge. |
| C-02 | `c02::namespace_canaries` | PASS | DENY pada ruang dan selector hilang memberi error identik. |
| C-02 | `c02::binding_substitution` | PASS | Pertukaran bukti, proyek palsu, rotasi dan pembatalan retry. |
| C-02 | `c02::private_authority` | PASS | Owner tidak dapat memutuskan usulan privat Agent. |
| C-02 | `c02::history_disclosure` | PASS | Receipt S3 tanpa data, selector salah dan consent hilang. |
| C-03 | `c03::three_writers` | PASS | Tiga pemanggil serentak dengan barrier menghasilkan satu receipt. |
| C-03 | `c03::retry_isolation` | PASS | Key antar-Client bentrok, aktor lain independen. |
| C-03 | `c03::digest_conflict` | PASS | Unicode, perubahan whitespace isi dan framing. |
| C-03 | `c03::timeout_recovery` | PASS | Retry setelah restart dan penolakan command sesi lama. Bukan uji timeout jaringan. |
| C-04 | `c04::r1_revoke_before_write` | PASS | Disable aktor setelah preparasi, sebelum writer. |
| C-04 | `c04::r2_revoke_before_handoff` | NOT TESTED | Memerlukan sink transport. |
| C-04 | `c04::r3_revoke_before_retry` | PASS | Pencabutan sebelum retry yang sudah dipersiapkan. |
| C-04 | `c04::r4_handoff_first` | NOT TESTED | Memerlukan sink transport. |
| C-04 | `c04::r5_revoke_first` | NOT TESTED | Memerlukan sink transport. |
| C-04 | `c04::r6_fail_closed` | PASS | Sesi asing dan kegagalan audit tanpa mutasi. |
| C-05 | `c05::stable_keyset` | NOT TESTED | Search dan cursor di luar jalur mutasi P2B. |
| C-05 | `c05::epoch_change` | NOT TESTED | Search dan cursor di luar jalur mutasi P2B. |
| C-05 | `c05::acl_horizon` | NOT TESTED | Search dan cursor di luar jalur mutasi P2B. |
| C-05 | `c05::clock_anomaly` | NOT TESTED | Search dan cursor di luar jalur mutasi P2B. |
| C-06 | `c06::retention_edges` | PASS | Shorten, archive setelah expiry, approve kedaluwarsa ditolak, close diterima. |
| C-06 | `c06::purge_scope` | PASS | S0–S4, calon kalah, penolakan S3 dan S4 prematur, CAS kepala. |
| C-06 | `c06::restore_matrix` | PASS | Karantina dan rekonsiliasi dari backup v2/v3 terhadap sumber v3 setelah purge. |
| C-06 | `c06::marker_recovery` | PASS | Marker lama ditolak dan pembukaan ulang dengan bukti benar. |
| C-07 | `c07::strict_input` | PASS | Field asing dan kunci ganda ditolak tanpa receipt. |
| C-07 | `c07::queue_timeout` | PASS | Backpressure writer di bawah lock SQLite. Timeout handler belum diuji. |
| C-07 | `c07::audit_atomicity` | PASS | R1 via trigger sementara. Injeksi R1–R3 lengkap di tes library terpisah. |
| C-07 | `c07::secret_scan` | PASS | Penolakan pola kredensial sintetis, canary isi tidak muncul di audit. |

## Hasil akhir dan risiko residual

- 68 library, 0 bin, 22 memory_service, 18 slice1_acceptance, 6 windows_native. Total 114 lulus dan 0 gagal. Dua doctest lulus terpisah. Format, Clippy tanpa warning, build offline, foreign_key_check dan integrity_check lulus di cakupan yang dijalankan. Tidak ada penambahan dependency. Tiga migrasi dan manifest resmi tetap identik.
- 22/30 identitas ditemukan dan lulus untuk subkasus Core, 8/30 belum dieksekusi. Gate discovery lengkap masih BLOCKED. Transport belum tersedia, sehingga nama yang ditemukan juga tidak menyatakan semua subkasus identitas itu lulus.
- Replay membuat ulang database sementara dan memindai state per event. Biaya bertambah menurut panjang riwayat dan volume data. Belum ada benchmark produksi. Setelah purge/rotasi hanya bukti historis yang masih ada dapat diperiksa. Konten yang sudah dihapus, snapshot historis yang membutuhkan byte tersebut dan bukti manusia di luar Core tidak dapat dihitung ulang. Tidak ada jaminan terhadap administrator yang mengganti semua bukti bersama marker.
- Replay memakai fungsi transisi yang juga dipakai writer, dengan pemeriksaan independen atas kewajiban archive/revoke, key dan isi relasional. Kesalahan bersama tetap mungkin dan memerlukan review independen. Pengujian crash lintas proses yang ada mencakup mekanisme marker 2B. Belum ada matriks crash fisik lengkap khusus v3.
- P2B memakai konfigurasi ruang, grant, Client dan sumber yang sudah disiapkan pada v2. Operasi konfigurasi v2 diblokir setelah transisi. Rotasi dan disable akun mencabut binding. Tidak ada enrollment baru, perubahan ACL atau resolusi konflik bukti melalui API v3. Jangan mengaktifkan pada produksi.
- Hasil scan pola kredensial terbatas pada file checkpoint. Tidak ada klaim deteksi semua jenis rahasia.
