# SINGULARITY · ledger eksekusi

Pemilik keputusan akhir adalah Axell. Dokumen ini mencatat bukti per checkpoint dan urutan kerja. [Master Blueprint](MASTER-BLUEPRINT.md), [kriteria Slice 1](SINGULARITY/ACCEPTANCE-TESTS.md), [Slice 2](SINGULARITY/SLICE-2.md) dan [keputusan K1–K6](SINGULARITY/SLICE-2C-DECISIONS.md) tetap menjadi acuan. PASS terbatas pada kasus yang dijalankan. BLOCKED menandakan dependensi yang belum terpenuhi. NOT TESTED berarti tidak ada bukti eksekusi pada checkpoint itu.

## Rekonsiliasi awal · 30 Desember 2026

- GitHub dan main lokal berada pada `b209e97d547451787b0f72e539139c43fa380aeb`. Parent kedua adalah P1 `55eea37195494656a8e66f52967c5984610dac2d`. Slice 1, 2A, 2B dan P1 berada di main. Status historis tidak menggantikan regresi pada SHA baru.
- Branch `feature/slice-2c-p2` memiliki urutan linear dari main melalui `d7af8f1`, `e4eb98c`, `f58fd96`, amendemen P2A `3eecbbe74138f5f244e8005914c28a93eb294486`, lalu checkpoint P2B `b22d0ef0a47bd50deb2c2fd2184ea2c68cebf939`. Saat rekonsiliasi, remote masih di amendemen, P2B hanya lokal, working tree bersih dan tidak ada PR P2.
- Inventaris awal mencakup instruksi di crate, kontrak, laporan, migrasi, source dan tes Rust, schema, serta workflow. Pemeriksaan struktur dan diff tidak menggantikan review independen. Lima berkas workflow yang tersimpan hanya mendefinisikan pemicu manual. Workflow Windows di root membatasi tes pada lib, slice1_acceptance dan windows_native. CI layanan 2C **BLOCKED** sampai ada persetujuan Axell atas perubahan workflow dan hasil aktual.
- Rencana P2 mencakup migrasi eksplisit di salinan terisolasi, prefix 2B, mutasi, validasi dan recovery. Lihat [manifest fisik](SINGULARITY/SLICE-2C-P2A-SCHEMA-MANIFEST.md), [amendemen](SINGULARITY/SLICE-2C-P2A-CONTRACT-AMENDMENT.md) dan [bukti P2B per identitas](SINGULARITY/SLICE-2C-P2B-REGRESSION.md). Daftar berkas awal dapat direproduksi dengan `git diff --name-status b209e97 b22d0ef` (23 berkas). Tidak ada aktivasi produksi.
- Regresi awal b22d0ef pada Windows x64 menunjukkan PASS untuk format, Clippy, build release, 114 tes Rust dan dua doctest. Discovery cocok dengan eksekusi per nama. Dari 30 identitas, 22 baru dijalankan di Core. Dua tes injeksi tambahan terhadap validator retry kemudian menunjukkan FAIL. Bukti dan tindak lanjut dicatat terpisah dari baseline.

## Urutan eksekusi dan syarat kelulusan

| Tahap | Implementasi dan bukti yang masih diperlukan | Dependensi dan status |
|---|---|---|
| P2 | Review diff DDL, upgrade, mutasi dan validator. Ulang R1–R3, replay, recovery marker dan regresi native. Pisahkan persetujuan desain dari pemeriksaan source. | P1 di main. P2 menunggu review per SHA dan keputusan merge Axell. |
| P3 | Lengkapi admission, autentikasi ulang, jalur consent sekali pakai, typed errors, pencabutan dan serialisasi R/H. Uji C-03 serta C-04 r1–r6 dengan sink akhir dan barrier. | Bergantung P2. H transport NOT TESTED. |
| P4 | Perubahan sumber, bukti bertentangan, trusted time, expiry, retensi, purge dan backup. Buktikan C-01, C-06, termasuk riwayat yang tidak memulihkan data. | Bergantung P3. Bukti konflik NOT TESTED. |
| P5 | Filter berizin sebelum ranking, keyset stabil, clock, epoch, horizon ACL dan cursor tanpa kebocoran. Sertakan kontrol lintas ruang dan Client C-02, C-05. | Bergantung P4. Search NOT TESTED. |
| P6 | REST loopback, CLI JSON, discovery terfilter, versi, satu decoder tepercaya, sink nyata. Bandingkan implementasi dengan OpenAPI dan JSON Schema. Uji jalur online dan offline, termasuk penolakan serta redaksi C-07. | Bergantung P3–P5. Transport memori NOT TESTED. |
| P7 | Bukti per subkasus semua 30 identitas C, regresi 101 kriteria, A dan B. Discovery per target, CI, checksum dan smoke binary CI. | Bergantung P6. Penerimaan C-01–C-07 BLOCKED. |
| 2D | Adaptor terisolasi, MCP stdio dan Streamable HTTP, REST, CLI, SDK opsional dan pertukaran data tersaring. Pin standar resmi saat implementasi. D-01–06 perlu bukti nyata, terpisah untuk setiap binding dan aplikasi. | Bergantung pada kontrak Core yang lulus. NOT TESTED. |
| Desktop Windows 11 x64 | Aplikasi Rust mandiri melalui Core. Dashboard, Agent, Client/binding, eksplorasi memori, approval, revisi, izin/consent, proyek/namespace, audit, pencarian, registry, adaptor/MCP, konfigurasi, backup/recovery dan keamanan. Uji aksesibilitas, tata letak, konfirmasi destruktif dan larangan SQLite langsung. | API tepercaya dan kebijakan operasional wajib tersedia. NOT TESTED. |
| 2E dan distribusi | E-01–06, pengujian ancaman, klien nyata lintas sesi/model/provider, offline, beban, pemulihan, release x64, installer dan portable, upgrade konfigurasi, uninstall yang menjaga data, SHA-256, panduan dan catatan rilis. | Ambang E-04 ditetapkan Axell sebelum pengukuran. Release memerlukan review independen dan otorisasi akhir. NOT TESTED. |

Matriks kompatibilitas wajib meliputi Codex, Friday, OpenCode, Claude Code, Claude Desktop, Gemini CLI, Kilo Code, Cline, Roo Code, Cursor, Aider, Hermes, OpenHands, LangGraph, CrewAI, AutoGen dan klien lokal/kustom. Semua integrasi Universal Memory tersebut **NOT TESTED** pada P2. Pisahkan versi protokol, implementasi lain dan bukti aplikasi nyata. Jangan pasang klien historis. Biarkan cakupan terkait tertahan bila tidak ada lingkungan yang diizinkan.

## Kendali berkelanjutan

Simpan SHA, diff berkas, fixture, discovery, eksekusi, temuan dan risiko per milestone. Gunakan [aturan review](AGENTS.md). Jangan membuka DB produksi, memperluas otorisasi, mengaktifkan disclosure privat Agent, mengubah workflow atau billing, merge atau merilis. Jangan menganggap akun Owner atau tes SQL sebagai bukti konfirmasi manusia. Tidak ada penerimaan final selama masih ada gate wajib tanpa bukti, cacat kritis/tinggi, risiko yang belum diterima, atau keputusan Axell yang belum diberikan.

## P2 · penguatan validator dan recovery

Checkpoint kode `e4f32948c29f827cbcd099d1471626591b38f70f` di atas `b22d0ef`. [Bukti per nama dan checksum](SINGULARITY/SLICE-2C-P2-EVIDENCE.json) merekam hasil pada tree kode ini. Perubahan berikutnya pada ledger dan bukti tidak mengubah binary.

| Berkas | Perubahan |
|---|---|
| AGENTS.md | Pemisahan kewenangan dan siklus review. |
| SINGULARITY/src/memory/storage/service_store/mod.rs | Guard memakai waktu event sukses terakhir, termasuk retry. |
| SINGULARITY/src/memory/storage/service_store/replay.rs | Rekonstruksi hak pada slot retry, verifikasi binding historis, tenggat, visibilitas kepala dan keunikan operation_id. |
| SINGULARITY/src/database/service_tests.rs | Tiga injeksi retry dan satu tes dengan enam penghentian proses. |
| SINGULARITY/scripts/verify_service.py, test_verify_service.py | Pemeriksa lokal dan empat kontrol. Tidak ada perubahan GitHub Actions. |

### Reproduksi dan temuan

- **MEDIUM · replay historis**. Pada validator b22d0ef, setelah approval, injeksi event MEMORY_RETRY berantai sah dengan waktu approval dikurangi 1 ms, atau setelah archive, lolos pemeriksaan. Dua tes awal FAIL dengan pesan `semantically invalid retry accepted`. Reproduksi menggunakan API audit internal di transaksi sintetis. Kanal umum writer menolak nama MEMORY_* sehingga tidak terbukti ada injeksi dari klien. Sekarang tes `replay_refuses_backdated_retry` dan `replay_refuses_invisible_approval_retry` menuntut kegagalan semantik spesifik setelah chain dan FK lulus. Tes `replay_refuses_duplicate_operation_id` memeriksa pemakaian ID operasi dua kali. Ketiganya menerima kontrol positif retry sebelum fault, lalu rollback dan verifikasi state. **PASS**.
- **Crash**. `v3_crash_upgrade_revoke_and_purge` mengharuskan exit 73 dari child sebelum dan setelah COMMIT untuk tiga operasi. Periksa dua pembukaan ulang, chain, versi atau status, jumlah audit, receipt, tombstone dan calon sesuai operasi. Marker transisi dengan DB lama menahan akses, DB yang sudah commit harus dapat dibuka. **PASS**. Ini simulasi penghentian proses, tidak mencakup hilangnya daya fisik.
- **Risiko bersama**. Replay dan writer masih berbagi pemeriksaan ACL, retry dan sebagian mutasi. Query terpisah memeriksa kepala dan deadline approval saat retry. Pertahankan injeksi R1–R3, kontrol lintas-binding dan review eksternal. Bukti setelah purge tidak merekonstruksi byte yang sudah dibuang. Waktu event dalam database belum membuktikan sumber waktu eksternal atau tahan rollback seluruh bukti oleh admin. Consent manusia dan penyerahan respons belum dibuktikan.

### Cara verifikasi dari crate SINGULARITY

Gunakan Windows 11 x64 build 26100, toolchain Rust 1.99.0 dan data sementara. Ganti `python` dengan interpreter Python lokal yang tersedia. Jangan gunakan database operasional.

```text
cargo fmt --all -- --check
cargo clippy --offline --locked --all-targets --all-features -- -D warnings
cargo test --offline --locked --all-features -- --list
cargo test --offline --locked --all-features --no-fail-fast -- --test-threads=4
cargo test --offline --locked --doc
cargo build --offline --locked --release
python -B scripts/test_verify_service.py
python -I -B scripts/verify_service.py
python -I -B scripts/verify_sqlite.py
python -I -B scripts/verify_workflow_order.py
python -I -B scripts/verify_native.py
python -I -B scripts/verify_native.py --memory-schema
```

- **PASS** format, Clippy tanpa warning, build release offline, 72 library, 0 binary, 22 memory_service, 18 slice1_acceptance, 6 windows_native dan dua doctest compile-fail. Total 118 tes Rust dan dua doctest, nol gagal, ignored atau filtered. Discovery sama per nama dan target, tanpa menghitung proses anak atau rerun. Empat tes pemeriksa PASS. Perbandingan doctest mengabaikan hanya sufiks tampilan compile fail.
- **PASS** SQLite DDL v1 15/15, pemeriksaan statis urutan workflow, probe scripts/verify_offline.rs di sandbox yang menolak koneksi dengan WSAEACCES 10013, CLI dan HTTP loopback v1 serta v2 pada fixture terpisah. Smoke menguji resource, bukan transport memori. Hash binary lokal di JSON hanya mengidentifikasi build ini.
- **BLOCKED** gate penuh memory_service. Pemeriksa lokal keluar dengan 2 saat 22 identitas ditemukan dan lulus namun delapan belum tersedia. Exit 1 untuk kesalahan verifier, Cargo atau bukti tidak konsisten. Exit 0 kelak hanya membuktikan kecocokan nama dan hasil, bukan kelengkapan subkasus. **NOT TESTED** c01::evidence_conflict, c04::r2_revoke_before_handoff, c04::r4_handoff_first, c04::r5_revoke_first dan keempat c05. Seluruh bukti transport memori, CI pada SHA ini, integrasi aplikasi dan simulasi kehilangan daya fisik masih terbuka.
- P2 siap untuk tinjauan source dan diff terhadap b209e97. Verifikasi ulang temuan awal pada kode aktual, periksa semantik replay di luar jalur writer, perlindungan bukti historis dan batas karantina. Persetujuan desain lama tidak mencakup checkpoint ini. Tidak ada klaim penerimaan penuh C atau otorisasi produksi.

Axell menyetujui penambahan pemeriksaan target memory_service pada tahap validasi CI saat 30 identitas tersedia. Izin terbatas pada discovery dan eksekusi tersebut. Pemicu otomatis dan billing tidak berubah. Workflow belum diubah dalam checkpoint P2.

## P2 · proyeksi audit HTTP dan verifikasi kontrak

[PR #5](https://github.com/ariiagustinputra-stack/singularity/pull/5) dibuka pada `9416e918bb3a49d5a18ddc4e42d53500ee92ee3b`. Code Review dan Security Review otomatis terpicu pada SHA tersebut. Security Review dilaporkan completed. Status ini tidak mencakup commit baru atau membuktikan persetujuan ChatGPT independen.

- **HIGH · metadata di audit resource**. Pada SHA pembukaan PR, permintaan HTTP loopback GET /api/v1/audit dengan kredensial Owner dan audit.read saja mengembalikan metadata event memori, termasuk ID ruang dan receipt. Bukti awal FAIL pada `audit_http_keeps_memory_commitments_internal` dengan pesan `private memory evidence in audit response`. Tidak ada demonstrasi akses anonim atau paparan isi mentah.
- **Perbaikan** `288ea3bcf22825edda54973cbaad865aa4b0edea`. SINGULARITY/src/audit/mod.rs memproyeksikan seluruh aksi MEMORY_* sebagai MEMORY_REDACTED tanpa actor_id atau payload asli, sebelum deserialisasi halaman. Nomor urut, waktu dan hash rantai masih terlihat oleh Owner yang berhak memeriksa audit. Aktivitas agregat tetap bisa disimpulkan. Verifikasi internal memakai baris asli, sehingga hash halaman tersamarkan tidak bisa dihitung ulang dari proyeksi saja. Tidak ada perubahan SQL migrasi atau rewriting riwayat.
- **Bukti**. SINGULARITY/src/database/service_tests.rs memeriksa respons HTTP 200 pada v3 sintetis, kontrol bootstrap, retry, proyeksi setiap event, canary dan integritas sebelum/sesudah. PASS. [Inventaris per nama dan hash lokal](SINGULARITY/SLICE-2C-P2-AUDIT-EVIDENCE.json). Format, Clippy, build offline, 119 tes Rust (73/0/22/18/6), dua doctest, native v1/v2, probe offline, SQLite v1 15/15, pengujian verifier dan urutan workflow PASS. Gate manifest tetap **BLOCKED** dengan 22/30 pada Core. HTTP yang diperiksa di sini adalah endpoint audit Slice 1.
- **Kontrak offline**. Jalankan `python -I -B scripts/verify_memory_contract.py PATH_TO_PINNED_OAS_SCHEMA` dalam lingkungan QA yang menyediakan jsonschema 4.25.1, dengan salinan [skema resmi 3.1](https://spec.openapis.org/oas/3.1/schema/2025-09-15) ber-SHA-256 `d0a3955182364c7b5fdebfd0583ecad259a870b4a2fe86a1b0fe8785f8224fed`. Skrip tidak mengunduh referensi. Struktur 3.1.1, dialect JSON Schema 2020-12, 19 operasi, 45 referensi berbeda di OpenAPI, 145 fixture (49 diterima dan 96 ditolak) dan dua kontrol negatif OpenAPI PASS. [Batas pemeriksaan skema](https://spec.openapis.org/oas/) tetap berlaku. Ini belum membuktikan seluruh semantik spesifikasi, penerapan endpoint memori atau kompatibilitas aplikasi nyata.

## P2 · tanggapan Code Review otomatis PR #5

Review atas `9416e918bb3a49d5a18ddc4e42d53500ee92ee3b` menghasilkan tiga temuan. Reproduksi pada parent `386b1f0880ce79b6af68432521b5bcf84a744348` dengan tes tambahan menghasilkan **6 PASS dan 3 FAIL** pada modul database::memory_schema::tests::memory_service. Perbaikan di `740c17722687943247528420f9f5881ced849ed9` mengubah src/database/mod.rs, src/database/service_tests.rs serta lifecycle.rs, mod.rs, prefix.rs dan replay.rs di src/memory/storage/service_store. Semua jalur relatif terhadap SINGULARITY. Tidak ada perubahan DDL.

| Review | Bukti sebelum perbaikan | Perbaikan dan bukti ulang |
|---|---|---|
| [P1 waktu](https://github.com/ariiagustinputra-stack/singularity/pull/5#discussion_r5096404360) | denial_floor_survives_restart_and_blocks_earlier_retry gagal dengan `writer ignored denial floor`. Dua penolakan sintetis berturut pada UTC +600.000 ms dan waktu awal. | Pemeriksaan preparasi dan writer memakai maksimum waktu event MEMORY_*, termasuk denial. Antrean denial menyertakan waktu observasi server. Replay memakai batas maksimum prefix dan setiap penolakan, meski denial berikut lebih awal. Uji command tertunda, buka ulang dan retry yang disisipkan dengan hash sah. |
| [P2 sumber](https://github.com/ariiagustinputra-stack/singularity/pull/5#discussion_r5096404368) | withdrawn_source_survives_projection_but_cannot_publish gagal saat upgrade v2 valid dengan `memory operation unavailable`. | Prefix mengikat tiap revisi ke sequence registrasi sah saat append. Tidak lagi menunjuk slot transisi yang saat insert belum ada. Uji setelah withdrawal, dengan dan tanpa registrasi ulang. ID calon lama tetap, persetujuan lama ditolak, revoke administratif sah. Kontrol positif proposal baru pada registrasi baru. |
| [P2 crash retry](https://github.com/ariiagustinputra-stack/singularity/pull/5#discussion_r5096404382) | v3_crash_upgrade_revoke_and_purge dengan retry archive membuat pembukaan ulang gagal dengan `verification or reconciliation required`. Marker pending memuat kepala identik. | Retry memakai transaksi SQLite audit saja sesudah verifikasi ulang, tanpa penulisan marker yang menyatakan transisi fiktif. Mutasi tetap memakai protokol marker. Uji sebelum dan sesudah COMMIT pada upgrade, revoke, purge dan retry, dua reopen per kasus, validasi audit dan receipt tanpa duplikasi. |

Iterasi pertama setelah reproduksi masih gagal pada FK sumber dan penguncian DB sintetis. Sumber kini diikat ke registrasi historis. Tes injeksi menyelesaikan transaksi sebelum memicu antrean denial asinkron. Tidak ada perubahan timeout atau pelonggaran ekspektasi. Pengujian terarah setelah perbaikan **9 PASS, 0 FAIL**. Jalankan `cargo test --locked --offline --lib database::memory_schema::tests::memory_service:: -- --test-threads=3`.

Batas keamanan yang tersisa mencakup hilangnya bukti bila seluruh salinan dan marker diganti bersamaan, observasi waktu yang belum sempat dipersistenkan, dan biaya replay seluruh riwayat. Marker tetap mengikat MEMORY_COMMIT. Tidak ada bukti eksternal atas ekor audit yang hanya berisi retry atau denial. Tidak ada klaim clock tepercaya lengkap. Sumber v3 yang kelak berubah harus ikut mengikat versi dan membatasi seluruh turunan. Database eksperimental yang sebelumnya memakai nomor transisi untuk ProjectReference dapat ditolak ketika replay tidak cocok. Tidak ada perbaikan riwayat otomatis. Gunakan fixture baru untuk verifikasi.

Regresi penuh pertama gagal pada satu vektor kanonis karena penyuntingan dengan encoding lokal mengubah karakter é pada input uji. Byte input dipulihkan dan seluruh fungsi tes dibandingkan dengan blob parent. Tidak ada perubahan expected hash atau assertion. Percobaan awal pemantau build juga membaca log sebelum tersedia. Smoke baru dijalankan sesudah build berhasil.

[Hasil final per nama dan checksum](SINGULARITY/SLICE-2C-P2-REVIEW-EVIDENCE.json). PASS pada format, Clippy, build release offline, 75 library, 0 binary, 22 memory_service, 18 slice1_acceptance, 6 windows_native dan dua doctest. Total 121 tes Rust ditambah dua doctest, discovery identik per nama. Probe offline, CLI/HTTP resource v1 dan v2, tes SQLite 15/15, urutan workflow statis dan empat tes verifier PASS. Manifest 2C tetap BLOCKED, kode keluar 2, delapan identitas dan subkasus transport memori tetap NOT TESTED. Tidak ada hasil review independen atau keputusan merge yang diasumsikan.

## P2 · merge dan pemeriksaan setelah merge

Atas izin terbaru Axell, [PR #5](https://github.com/ariiagustinputra-stack/singularity/pull/5) digabungkan melalui merge commit `0c0d46797f385ccaceca7ffb056990c166582841`. Parent pertama `b209e97`, kedua `6b7e519`. Tree identik dengan parent kedua. Branch P2 tetap ada. main lokal disinkronkan fast-forward. Review otomatis pada 6b7e519 selesai tanpa temuan baru. Security Review hanya tercatat pada 9416e91. Tidak ada run Actions pada HEAD P2 dan tidak ada bukti review independen ChatGPT atas perbaikan tersebut saat merge.

Uji tambahan P2 dari blob Git di direktori Windows baru mencocokkan 121 tes Rust dan dua doctest per nama. Dua build membuka dua database sintetis kosong dengan urutan build bergantian dari v1 sampai v3. Seluruh 12 verifikasi startup lulus. SQL 0001 dan 0002 sama setelah normalisasi LF. SQL 0003 identik. SHA-256 binary lokal berbeda. Lihat deskripsi PR untuk kedua nilai dan batas pengujian.

## P3 · penerimaan perintah dan pemeriksaan sebelum pengembalian receipt

- Baseline `0c0d467`, branch `feature/slice-2c-p3`. Berkas di bawah SINGULARITY meliputi src/database/{mod,service_tests}.rs, src/memory/storage/service_store/{mod,delivery}.rs dan tests/integration/memory_service.rs. Tidak mengubah migration, definisi layanan, workflow atau kriteria.
- WriterHandle membagi semaphore 32 slot di antara semua clone. Reservasi dilakukan sebelum parsing dan pembacaan DB. Antrean writer dibatasi 128 atau kapasitas awal yang lebih rendah. Perintah memiliki deadline monoton 15 detik dan batas waktu consent UTC. Pembatalan diperiksa sebelum eksekusi dan sebelum commit. Jika W sudah terjadi, kehilangan balasan tidak membatalkan W. Gunakan retry terotorisasi dengan key yang sama.
- Challenge memegang perintah imutabel yang belum dapat dikirim. Konfirmasi memakai bukti Owner terpisah yang diverifikasi ulang terhadap sesi, target, binding, digest, retry key, epoch dan efek revisi. Nilai Rust dikonsumsi meski gagal. prepare_memory tetap kompatibel dengan pemanggil Core tepercaya. Transport tidak boleh menganggap autentikasi Owner sebagai persetujuan manusia. Antarmuka manusia dan pembuktian persetujuan di luar proses masih diperlukan.
- Jalur lama dan submit_memory melewati writer yang sama. Setelah commit audit, Core membuat satu hasil, mengambil transaksi IMMEDIATE baru, memeriksa state, binding, epoch pascacommit, hak, receipt dan deadline sebelum mengirim hasil satu kali. Tidak ada operasi jaringan atau stdout di writer. Pengiriman kanal internal hanya bukti urutan Core. H HTTP dan CLI harus dibuktikan di batas transport asli pada P6.
- C-04 r2 menolak perintah tertunda setelah revoke. r4 dan r5 menggunakan lock SQLite untuk menetapkan dua posisi FIFO sebelum melepas writer. Hasil dikonsumsi setelah revoke. Jejak audit, jumlah receipt, tombstone dan bentuk hasil diperiksa. Uji library menyisipkan rotasi kredensial antara W dan pemeriksaan akhir serta memeriksa hilangnya seluruh respons. Kontrol lain memeriksa kapasitas bersama, pembatalan, konfirmasi yang kedaluwarsa akibat perubahan efek, bukti Owner salah dan pergantian sesi.
- Uji awal baru menghasilkan 10 PASS, 1 FAIL. Assertion menyamakan ID calon native dengan ID publik. Kontrak K3 mewajibkan ID publik baru. Tes kini memeriksa perbedaan kedua ID serta kecocokan hasil dengan current_id Active di SQLite. Perilaku publikasi dan tes lama tidak diubah untuk kasus ini.

[Bukti per nama](SINGULARITY/SLICE-2C-P3-EVIDENCE.json) pada `ebf55e4060856d46047f73a2e76d326da837e68f`. Format, Clippy -D warnings, build offline terkunci, 78 library, 0 binary, 25 memory_service, 18 slice1_acceptance, 6 windows_native, 3 doctest, empat kontrol pemeriksa, 15 pemeriksaan SQLite dan smoke CLI/HTTP resource v1 dan v2 PASS. Probe jaringan ditolak WSAEACCES 10013 dan handler offline PASS. Pemeriksaan workflow hanya statis. Tidak ada bukti CI P3.

**BLOCKED** untuk penerimaan penuh. scripts/verify_service.py mengembalikan 2. **NOT TESTED** untuk c01::evidence_conflict dan empat identitas c05 serta seluruh subkasus transport C-04. Belum ada endpoint memori yang memakai hasil ini. P4 menangani bukti dan sumber, P5 menangani pencarian dan cursor, P6 harus mengikat sink akhir dan konfirmasi tepercaya. Risiko tersisa meliputi biaya verifikasi state pada setiap keputusan dan keterbatasan waktu lokal. Tidak ada migrasi produksi.

## P3 · merge dan pemeriksaan setelah merge

[PR #6](https://github.com/ariiagustinputra-stack/singularity/pull/6) digabungkan atas mandat lanjutan Axell. SHA `3add6cc2291bef4752b338567c68d6e9bb26b06a`, parent `0c0d467` dan `def297a`. Tree identik dengan HEAD fitur. main lokal dan origin/main cocok. Code Review otomatis selesai tanpa temuan. Security Review otomatis berstatus completed untuk HEAD tersebut, tanpa detail temuan dalam ringkasan publik. Tidak ada bukti CI atau persetujuan independen ChatGPT yang diasumsikan.

## P4 · siklus bukti dan sumber di Core

Implementasi `d43732828104ced99ac69713306b1471aebe556a` di feature/slice-2c-p4. Perubahan di SINGULARITY mencakup src/database/mod.rs, src/memory/service.rs, src/memory/service/clock.rs, src/memory/storage/service_store/{mod,lifecycle,evidence,delivery,replay}.rs dan tests/integration/memory_service.rs. Tree dasar saat pengujian identik dengan merge P3. Tidak mengubah DDL, manifest, workflow, izin atau aplikasi eksternal.

- Operasi source memerlukan Owner Local, Admin eksplisit di ruang proyek, binding sesuai dan konfirmasi. DENY Admin yang masih berlaku di binding itu menahan operasi lintas objek. Receipt memakai scope @owner sesuai 0003. Change dan withdraw menahan turunan melalui status efektif dan invalidasi epoch. Reaktivasi tidak memperbarui nomor registrasi yang terikat pada calon lama.
- Operasi evidence membutuhkan Admin dan konfirmasi. CAS pada entri, revisi dan status, dengan rujukan ke sequence sumber. Approval sendiri tetap menghasilkan Unverified. Konflik eksplisit menandai Disputed dan menahan turunannya. Keputusan ini mempertahankan metadata asli. Stale dan Disputed tetap ditahan. Tidak ada penetapan kebenaran otomatis.
- Replay membangun ulang registry 2B dari event konfigurasi sebelum batas transisi. Pemeriksaan tip dan bukti historis berjalan pada DB terisolasi. Waktu diambil dari host dengan pemeriksaan UTC dan elapsed monoton pada satu instance, ditambah batas UTC persisten audit. Tidak ada jaminan jam eksternal atau perlindungan rollback bersama semua bukti.
- **FAIL lalu PASS**. Tes tambahan semula membuktikan receipt Disputed bisa diputar ulang setelah sumber dicabut. Status Disputed tetap sama sehingga memeriksa changed_seq saja tidak cukup. Writer dan replay kini memeriksa sequence registrasi aktif dan expiry. Ulang dengan `cargo test --locked --offline --test memory_service c01::evidence_conflict -- --exact`. Tes mencakup pendaftaran ulang, dua sumber, CAS gagal, turunan, koreksi tertunda, restart dan kontrol positif. Batas penggunaan fungsi bersama writer dan replay tetap perlu review independen.
- [Bukti per nama](SINGULARITY/SLICE-2C-P4-EVIDENCE.json). **PASS** 79 library, 0 binary, 26 memory_service, 18 slice1_acceptance, 6 windows_native, tiga doctest. Format, Clippy tanpa warning, release offline, SQLite 15/15, empat kontrol verifier, smoke native resource v1/v2 dan probe offline lulus. Regresi C-06 mencakup retention_edges, purge_scope, restore_matrix dan marker_recovery.
- **BLOCKED** untuk penerimaan penuh. Pemeriksa manifest exit 2. Keempat identitas C-05 dan seluruh bukti transport H **NOT TESTED**. Tidak ada klaim integrasi aplikasi, penyerahan akhir, CI atau produksi. P5 memerlukan filter izin sebelum ranking, cursor dengan horizon tetap dan history berlabel. P6 harus memasang kanal konfirmasi manusia tepercaya.

## P4 · koreksi kompatibilitas riwayat v2

[Temuan Code Review PR #7](https://github.com/ariiagustinputra-stack/singularity/pull/7#discussion_r5103914764) pada bf9f8ec terkonfirmasi. Reproduksi melalui `cargo test --locked --offline --lib projection_preserves_absent` semula FAIL pada upgrade_service dengan memory operation unavailable. Fixture memakai operasi sumber v2 withdraw sebelum register, register, withdraw, withdraw ulang. SQLite mencatat tiga tombstone dan tidak menyisakan sumber.

Pada e82ba11135b845cd7bb8083920b90f97997f8ef5, restore_registry hanya mengizinkan DELETE historis v2 mengubah nol atau satu baris. INSERT v2 tetap wajib satu baris. Uji membuktikan upgrade dan reopen sukses, jumlah tombstone terpelihara, withdrawal v3 terhadap sumber absen tetap CONFLICT dan tidak menciptakan receipt. Perubahan hanya di src/database/service_tests.rs dan src/memory/storage/service_store/evidence.rs dalam crate.

[Regresi pascaperbaikan](SINGULARITY/SLICE-2C-P4-REVIEW-EVIDENCE.json). Format, Clippy, release offline, 130 tes Rust dan tiga doctest PASS. Discovery cocok per nama. Gate resmi tetap BLOCKED di branch P4 karena belum mencakup empat identitas P5. Tidak ada perubahan DDL atau klaim bukti transport.

## P4 | Verifikasi merge PR #7

Merge e1ad7a0b3dde5fc2e05833b1f5e17138dcc49f5e memiliki parent 3add6cc dan fbe7b98. Tree sama persis dengan HEAD fitur setelah perbaikan kompatibilitas sumber v2. Main dan origin/main cocok, branch dipertahankan. Code Review otomatis pada HEAD akhir selesai tanpa temuan baru. Security Review otomatis selesai pada bf9f8ec, tidak diulang pada fbe7b98. Tidak ada status CI untuk HEAD akhir. Review independen ChatGPT belum terbukti.

## P5 | Pembacaan, pencarian dan pagination

Implementasi 72badb4372497fae54ceb62def5c4ba37ed3bbba pada feature/slice-2c-p5. Berkas di SINGULARITY meliputi src/database/mod.rs, src/memory/storage/service_store/{cursor,lookup,delivery,lifecycle,mod,replay}.rs dan tests/integration/memory_service.rs. Tidak mengubah kontrak, DDL atau workflow.

- Single Writer Actor melayani Search, Inbox, Get, History dan Proposal. ACL diperiksa sebelum ranking. Search tanpa Read tidak mengambil isi untuk pencocokan atau kutipan. History memerlukan Read dan History. Isi berlabel untrusted_data. Data sensitif tetap ditahan. Catatan MEMORY_READ mencatat ID operasi, binding dan jenis operasi. Replay memeriksa bentuk, identitas, waktu dan ID unik. Ini tidak membuktikan penerimaan respons.
- Urutan pencarian memakai judul tepat, jumlah istilah berbeda, waktu persetujuan atau waktu legacy dan UUID. Cursor acak sekali pakai hanya tersimpan sebagai hash dan posisi di instance writer. Maksimal 32 per binding dan 512 global. Jendela tidak diperpanjang. Epoch, pencabutan, expiry termasuk DENY, konteks dan waktu diperiksa kembali. Perubahan yang tidak relevan bisa membatalkan cursor secara konservatif.
- Fixture awal untuk batas 511 byte memakai satu rentang karakter yang ditolak filter rahasia. Fixture akhir memakai kata berjarak sepanjang 511 byte lalu karakter multibyte. Assertion batas UTF-8 tetap diuji. Pemindaian kredensial menemukan satu kecocokan semu pada assignment pages.reserve di tes cursor.
- [Bukti per identitas](SINGULARITY/SLICE-2C-P5-EVIDENCE.json). Discovery dan hasil PASS sama untuk 81 library, 0 binary, 30 memory_service, 18 slice1_acceptance, 6 windows_native dan 3 doctest. Verifier exit 0 tanpa extra atau missing. Format, Clippy, build release offline, SQLite 15/15, empat kontrol verifier, pemeriksaan workflow statis, smoke resource native v1/v2 serta probe offline WSAEACCES 10013 lulus.
- Risiko tersisa meliputi biaya replay dan evaluasi kandidat, serta pemeriksaan bersama SQL dan Rust yang masih memerlukan review independen. 30/30 di Core tidak menutup C-01 sampai C-07. Penerimaan penuh BLOCKED. H HTTP dan CLI, kanal consent tepercaya, CI dan integrasi aplikasi masih NOT TESTED. P6 harus membuktikan penyerahan di sink akhir dan penolakan deterministik saat pencabutan mendahului penyerahan.

## P5 | Tanggapan review PR #8

Perbaikan 4d016508e41cf568168199c2fae5e326adead533 pada feature/slice-2c-p5. Berkas di SINGULARITY meliputi src/memory/service.rs, src/memory/storage/service_store/{lookup,mod}.rs dan tests/integration/memory_service.rs. Reproduksi pada fixture sintetis. Temuan menunjukkan bahwa 30 nama tes yang lulus pada 8541ab5 belum mencakup seluruh kondisi keamanan.

- [Proyek sumber](https://github.com/ariiagustinputra-stack/singularity/pull/8#discussion_r5104050115) · FAIL lalu PASS. Binding proyek B dengan grant Shared bisa membaca referensi proyek A. Get kini mengembalikan NotFound. History, Search, Proposal dan Inbox juga membedakan konten bersama biasa dari referensi terikat proyek. Pemilik proyek sumber tetap bisa membaca. Penyiapan komentar dan koreksi lintas proyek juga terbukti menerima dua permintaan yang tidak sah. Keduanya kini ditolak. Kontrol positif untuk data bersama biasa diterima. Guard yang sama dijalankan saat pemeriksaan ulang writer. Hak administrasi tanpa isi tidak diperluas.
- [Kerahasiaan cursor](https://github.com/ariiagustinputra-stack/singularity/pull/8#discussion_r5104050112) · FAIL lalu PASS. Kedaluwarsa objek dengan DENY Search sebelumnya menghasilkan InvalidCursor bagi pembaca yang tidak berhak melihatnya. Pada snapshot sama, sekarang cursor pembaca berizin atas objek itu batal saat kedaluwarsa, sedangkan pembaca dengan DENY menerima halaman berikutnya. Horizon ACL seragam untuk binding dan ruang, termasuk DENY yang dapat berakhir. Batas isi hanya memperpendek horizon untuk hasil sah yang cocok, termasuk sebelum keyset dan di luar halaman. Batas dasar UTC dan monoton tidak diperpanjang. Deadline calon koreksi juga dibatasi kepala.
- Jalankan dari crate dengan cargo test --locked --offline --test memory_service -- c02::namespace_canaries c05::acl_horizon --exact. Tidak ada pengurangan assertion maupun perubahan manifest, DDL, workflow atau kriteria.
- [Bukti per nama](SINGULARITY/SLICE-2C-P5-REVIEW-EVIDENCE.json). PASS lokal untuk 135 tes Rust dan 3 doctest. Verifier 30/30 tanpa tambahan atau kekurangan. Format, Clippy, release, SQLite 15/15, empat kontrol verifier, smoke native resource v1/v2 dan probe offline lulus.
- Batas pengujian meliputi variasi waktu komputasi, invalidasi konservatif saat perubahan epoch dan biaya replay. Penerimaan C-01 sampai C-07 tetap BLOCKED. Sink P6, uji aplikasi dan CI untuk perubahan ini NOT TESTED. Review otomatis tidak menggantikan verifikasi independen.

## P5 · sinkronisasi main

[PR #8](https://github.com/ariiagustinputra-stack/singularity/pull/8) masuk main melalui merge commit 0ffaa29df8028fc4502fe0f54956fa0641ddcce0 dengan parent e1ad7a0 dan 7985e4b. Pemeriksaan setelah merge mencocokkan tree. Branch sumber dipertahankan.

## P6 · HTTP dan CLI memori

Implementasi [970dca8](https://github.com/ariiagustinputra-stack/singularity/commit/970dca8a73bfd4afbd5da745da6444a1e87f23d0) pada feature/slice-2c-p6. [Panduan dan batas](SINGULARITY/SLICE-2C-P6.md) serta [hasil per identitas](SINGULARITY/SLICE-2C-P6-EVIDENCE.json). Daftar 26 berkas dapat diperiksa dengan git diff --name-status 0ffaa29 970dca8. Perubahan mencakup Cargo.toml, main, cli, gateway, database, memory/service, memory/storage/service_store, platform, tes integrasi dan panduan. Migration, kriteria dan workflow tidak berubah.

- PASS lokal untuk format, Clippy semua target dan fitur tanpa warning, 88 tes pustaka, 30 layanan, 18 penerimaan Slice 1, 6 native Windows, 3 doctest. Discovery dan eksekusi cocok tepat 145/145. Verifier independen terhadap manifest 30/30 dan empat kontrol negatif lulus. SQLite 15/15. Kontrak offline 19 operasi, 45 referensi, 145 fixture dan dua kontrol negatif dengan schema OAS terpaku. Pemeriksaan workflow hanya statis.
- Release Windows x64 offline SHA-256 3b0a4f84d7450ca6cd484652bf329d356196edca2c066b9330d3c048eec48bae. Smoke resource v1/v2 lulus dengan SQLite sementara. Probe offline mengonfirmasi penolakan jaringan Windows 10013, CLI resource dan handler. Cakupan v3 melalui pustaka, loopback nyata dan subprocess CLI build tes.
- FAIL lalu PASS pada bind_requires_actor_and_retry_never_reissues_token. Revoke setelah retry pendaftaran menyebabkan perhitungan ulang hash atas komitmen yang sudah mengganti kredensial. Rekonstruksi bukti hanya di slot pendaftaran awal. Retry mengecek ulang hak serta handle pada slot historisnya. Token lama ditolak, token kedua tidak terbit saat retry dan izin lama tidak diwariskan. LLVM pernah kehabisan memori. Pengulangan satu job tanpa simbol debug profil tes dan dengan assertion aktif berhasil.
- PASS lokal untuk jadwal race pada respons loopback dan pengujian r6 dengan kegagalan nyata serta injeksi khusus tes. Saat marker gagal sesudah commit, penyerahan batal dan akses ditolak sampai startup tervalidasi. Kontrol consent memakai akun sintetis pada batas Core.
- NOT TESTED untuk dialog interaktif dengan manusia, klien AI nyata pada Universal Memory, CI P6 dan distribusi. Penerimaan menyeluruh C-01 sampai C-07 tetap BLOCKED sampai P7, verifikasi lebih rinci urutan race, tes eksternal yang relevan serta review. Risiko mencakup desktop bersama, masa dialog pendek, autentisitas proses pada port loopback, hilangnya token sesudah commit, biaya replay dan pemulihan dengan bukti lokal yang dapat diganti administrator. Tidak ada akses produksi.
