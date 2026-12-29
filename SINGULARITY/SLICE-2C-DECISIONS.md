# Slice 2C · P0 · Catatan keputusan dan manifest penerimaan

**P0 READY FOR OWNER APPROVAL** · Pemilik keputusan Axell. Review independen F-2C-01 sampai F-2C-06 dinyatakan PASS pada tingkat desain oleh Axell. Tidak ada persetujuan K atau izin P1 yang disimpulkan dari hasil tersebut. Keputusan di bawah membekukan kandidat untuk dinilai, belum menjadi kebijakan aktif.

- Referensi [rencana yang direview](SLICE-2C-IMPLEMENTATION-PLAN.md) pada `1014ac2013b946f9e03c905c500500395b9309b9`. SHA-256 dokumen `fb130aa9aabd658473775a1aa2582e7b9988fa047d74ca115e7fac18acc2e39b`.
- Baseline implementasi main `64ed72c67e1ecf32cb277fc2e9cfa33fc71f8111`. Git lokal dan kedua ref remote cocok saat pemeriksaan P0. Selisih commit hanya rencana arsitektur.
- [Kontrak kandidat](MEMORY-2C.md) memuat aturan operasional, DTO v1.0 dan jadwal race. Nomor K berlaku lintas kedua dokumen. Seluruh tes baru **NOT TESTED**. Tidak ada kode, migrasi atau workflow baru.

## 1. Keputusan terbuka

| ID dan status | Kontrak rekomendasi dan alasan | Pertanyaan untuk Axell | Kesiapan dan dependensi |
|---|---|---|---|
| K1 · RECOMMENDED / AWAITING OWNER APPROVAL | §1. Migrasi tambahan 0003 eksplisit pada salinan, prefix 2B utuh, dua segmen replay dan seal terpisah. Validator v2 menganggap revisi linear dan hanya mengenal receipt append. | Apakah batas replay, proyeksi dan metadata minimum pascapurge diterima? | Siap review. K3 dan K6 harus selaras sebelum DDL. Manifest fisik dan checksum final menunggu desain skema. |
| K2 · RECOMMENDED / AWAITING OWNER APPROVAL | §2. Pisahkan administrasi yang hanya membatasi akses dari pengungkapan. Pertahankan penolakan 2A atas ruang privat Agent. | Apakah pengungkapan privat dan kewenangan objek privat baru tetap ditutup sampai mandat kebijakan tersendiri? | Siap dengan default tertutup. Review privat yang membutuhkan isi tertahan. Tidak ada persetujuan buta. |
| K3 · RECOMMENDED / AWAITING OWNER APPROVAL | §3. Semua proposal baru pending, CAS calon dan kepala, satu pemenang, pengusul terpisah dari pengesah, receipt per aktor/ruang/operasi/key. Mempertahankan F-01. | Apakah promosi tanpa ID baru untuk legacy, konflik 409 dan penutupan calon kalah diterima? | Siap review bersama K1/K2. Perlu pembuktian transaksi, konkurensi dan restart. |
| K4 · RECOMMENDED / AWAITING OWNER APPROVAL | §4. R efektif pada commit. H memindahkan satu amplop lengkap ke sink lokal terakhir. Byte sesudah H tidak dapat ditarik kembali. | Apakah H cukup sebagai batas jaminan termasuk CLI online yang menerima lewat HTTP? | Siap untuk keputusan batas. Prototipe dan bukti observasi wajib sebelum jalur dibuka. Jika harus menjamin sampai Dst, desain tertahan. |
| K5 · RECOMMENDED / AWAITING OWNER APPROVAL | §5. REST v1.0 dan CLI memakai DTO sama, dua bukti, typed errors, discovery terfilter, ranking deterministik dan TTL cursor terikat visibilitas. | Apakah versi, bentuk pesan, batas input dan aturan invalidasi diterima? | Siap review. Validasi schema, pemilihan kapasitas cursor dan bukti kanal rahasia perlu review sebelum implementasi transport. Perubahan CI terpisah. |
| K6 · RECOMMENDED / AWAITING OWNER APPROVAL | §§1,6. A-05 tetap, jam tidak tepercaya menutup akses, hanya snapshot terkini untuk pemulihan. Tidak menghapus otomatis atau mengirim ke model. | Apakah karantina tanpa sumber terkini dan batas retensi berbasis recorded_ms disetujui? | Siap review. Mekanisme sumber waktu persisten dan prosedur kehilangan semua bukti perlu keputusan sebelum operasional. |

Catat keputusan berikutnya per ID beserta versi dokumen, syarat, tanggal dan pemberi izin. Tanpa persetujuan eksplisit, status tidak berubah. Bila ada amandemen, tunjukkan delta, dampak gate dan kebutuhan review ulang. Tidak ada izin implisit atas DB produksi, branch, perubahan CI atau P1.

## 2. Kriteria resmi

Salinan verbatim dari [SLICE-2 §5](SLICE-2.md). Sumber resmi tetap mengendalikan penerimaan.

- C-01 · Uji seluruh transisi, perubahan sumber, dua bukti bertentangan, koreksi dan konflik. Hanya revisi aktif yang sah tampil sebagai konteks.
- C-02 · Dua proyek dengan judul identik dan dua ruang privat menghasilkan nol kebocoran melalui judul, ID, error, cursor, hitungan dan riwayat.
- C-03 · Tiga penulis dengan key sama dari aktor sama menghasilkan satu mutasi dan satu receipt. Key sama antaraktor terisolasi. Payload berbeda menghasilkan 409.
- C-04 · Cabut izin di antara baca dan commit, sebelum penyerahan hasil, serta sebelum replay. Tidak ada mutasi terlarang atau respons berisi data setelah keputusan pencabutan efektif.
- C-05 · Query berulang pada snapshot sama memberi urutan identik. Pergantian epoch membatalkan cursor termasuk saat Agent tetap aktif.
- C-06 · Simulasi batas waktu retensi, arsip, purge dan pemulihan backup lama. Tidak ada kemunculan ulang setelah purge. Tanpa bukti pencabutan terbaru, akses klien tetap terkunci.
- C-07 · Uji input tidak valid, header ganda, antrean jenuh, timeout dan audit gagal. Periksa respons, DB dan log dengan rahasia sintetis. Tidak ada data terlarang di keluaran.

## 3. Manifest statis P0 v1

Daftar ini ditetapkan dari kontrak sebelum runtime discovery. Tidak dibangkitkan dari Cargo, source tes, daftar CI atau hasil run. Usulan satu target integrasi Rust bernama `memory_service` pada `tests/integration/memory_service.rs`, didaftarkan eksplisit di masa depan. Identitas mengikat target dan nama lengkap libtest pada tabel. Nomor kasus bukan kriteria baru. Semua nama di bawah wajib ada pada Windows x64 profil test terkunci dengan fitur default. Perubahan nama, penghapusan atau pemindahan memerlukan review manifest tersendiri.

| Gate | Target | Nama tes lengkap wajib |
|---|---|---|
| C-01 | memory_service | `c01::proposal_cas` |
| C-01 | memory_service | `c01::legacy_projection` |
| C-01 | memory_service | `c01::evidence_conflict` |
| C-01 | memory_service | `c01::transition_matrix` |
| C-02 | memory_service | `c02::namespace_canaries` |
| C-02 | memory_service | `c02::binding_substitution` |
| C-02 | memory_service | `c02::private_authority` |
| C-02 | memory_service | `c02::history_disclosure` |
| C-03 | memory_service | `c03::three_writers` |
| C-03 | memory_service | `c03::retry_isolation` |
| C-03 | memory_service | `c03::digest_conflict` |
| C-03 | memory_service | `c03::timeout_recovery` |
| C-04 | memory_service | `c04::r1_revoke_before_write` |
| C-04 | memory_service | `c04::r2_revoke_before_handoff` |
| C-04 | memory_service | `c04::r3_revoke_before_retry` |
| C-04 | memory_service | `c04::r4_handoff_first` |
| C-04 | memory_service | `c04::r5_revoke_first` |
| C-04 | memory_service | `c04::r6_fail_closed` |
| C-05 | memory_service | `c05::stable_keyset` |
| C-05 | memory_service | `c05::epoch_change` |
| C-05 | memory_service | `c05::acl_horizon` |
| C-05 | memory_service | `c05::clock_anomaly` |
| C-06 | memory_service | `c06::retention_edges` |
| C-06 | memory_service | `c06::purge_scope` |
| C-06 | memory_service | `c06::restore_matrix` |
| C-06 | memory_service | `c06::marker_recovery` |
| C-07 | memory_service | `c07::strict_input` |
| C-07 | memory_service | `c07::queue_timeout` |
| C-07 | memory_service | `c07::audit_atomicity` |
| C-07 | memory_service | `c07::secret_scan` |

**Total 30 identitas** dengan distribusi 4/4/4/6/4/4/4. Setiap identitas harus memiliki kontrol positif dan negatif serta bukti mencapai jalur yang dituju. Nama tes saja tidak cukup. Tiap identitas layanan harus mencatat subkasus HTTP, CLI online dan CLI offline yang didukung. Pada operasi eksklusif offline, uji juga penolakan jalur online. Untuk kasus internal, catat efek yang teramati melalui kedua antarmuka. Subkasus wajib yang dilewati memblokir gate meski runner menampilkan PASS.

| Gate | Fixture dan bukti minimum menurut urutan nama di atas |
|---|---|
| C-01 | Dua calon satu basis → satu publikasi, satu 409. Promosi legacy menjaga ID/ordinal/receipt/author. Perubahan sumber dan dua bukti bertentangan menghentikan konteks. Enumerasi semua pasangan state × peran, komentar, reject dan status efektif setelah restart. |
| C-02 | Dua proyek bernama sama, dua ruang privat, Owner dan Shared, canary tersembunyi sebelum/sesudah. Tukar bukti, aktor dan proyek pada tujuh binding sintetis. Uji admin saja, permintaan disclosure saja, keduanya, tanpa hak dan DENY. Bandingkan 404, judul, ID, jumlah, kutipan, ranking, history, cursor, discovery dan audit. |
| C-03 | Tiga penulis identik mulai pada barrier. Hitung tepat satu mutasi dan receipt. Pisahkan aktor, uji benturan dua Client aktor sama dan rebind tanpa hak. Ubah satu field untuk 409. Hilangkan balasan sesudah commit, ulang key setelah restart dan revoke. Ulangi pada tiap kelas mutasi. |
| C-04 | Nama r1–r6 mengikuti persis [jadwal §4](MEMORY-2C.md). Rekam urutan A/W/R/H/Dst, sink, audit, state dan receipt. Cek semua variasi pencabutan, interleaving dan kegagalan §4. HTTP dan CLI diuji secara terpisah. Tidak menerima sleep atau hasil mock sebagai bukti. |
| C-05 | Tie lengkap, Unicode, literal, limit 0/1/20/50/51, pagination stabil tanpa duplikasi. Ubah epoch saat Agent aktif dan pertahankan epoch saat read. Uji ALLOW, DENY tersembunyi, Read serta retensi pada T−1/T/T+1 tanpa write, termasuk di antara ranking dan H. Uji TTL 299999/300000 ms, jam mundur, lompatan dan restart. |
| C-06 | Batas 14/30/90/180 hari dan expiry lebih pendek. Arsip, purge entri dan calon kalah. Semua pasangan backup/sumber v1–v3, sumber hilang dan divergen. Crash sebelum/sesudah marker dan commit, rollback DB saja, restart berulang, kerusakan semantik meski fingerprint diperbarui. Tidak ada kebangkitan akses atau isi. |
| C-07 | JSON duplikat nested, header ganda, versi salah, framing, ukuran 65536/65537 dan field asing. 33 request, slot writer 128 penuh, timeout di kedua sisi commit. Audit/marker gagal, rollback dan karantina. Rahasia sintetis pada tiap bidang dan instruksi palsu, periksa respons, stdout/stderr, log, DB, WAL dan artefak tanpa menyalin nilai rahasia. |

## 4. Penerimaan dan bukti

1. **P0** — cocokkan SHA, dokumen dan kriteria, cek nama manifest unik, tautan dan ruang lingkup diff. Berhenti untuk persetujuan. Semua langkah berikut adalah gate masa depan.
2. **Praimplementasi** — bekukan keputusan, kanal Owner, DTO dan contoh positif/negatif. Petakan ke OpenAPI/JSON Schema setelah persetujuan, periksa standar dan revisi aktual. Tidak ada migrasi sampai K1 dan otorisasi pelaksanaan tersendiri. Tidak ada rilis bila R/H tidak dapat dibuktikan.
3. **Storage** — hanya salinan uji sementara. Verifikasi migrasi, checksum DDL, chain, seal, marker, crash, FK dan reopen. Ulangi B-01–06 dan F-01–05 termasuk biaya validasi. Simpan bukti rollback yang aman dan refusal saat ambigu. Jangan melemahkan validator.
4. **Discovery independen** — jika perubahan CI kelak disetujui, cocokkan target dan fitur melalui metadata Cargo. Daftar dan jalankan target yang sama dengan konfigurasi terkunci. Wajib setiap nama manifest muncul sekali di discovery dan lulus sekali pada run acuan. Set hasil aktual harus sama dengan discovery, termasuk tambahan. Periksa per nama, exit code asli dan ringkasan. Tolak kosong, duplikat, gagal, ignored, filtered out, cfg hilang, parser ambigu atau log terpotong. Jangan hitung ulang proses anak tes crash. Uji verifier dengan target hilang, substitusi nama pada jumlah tetap, pipeline gagal dan summary hilang.
5. **Regresi** — pertahankan lib, slice1_acceptance, windows_native, tes bin, doctest dan suite penuh tanpa menghitung ganda. Lacak 101 kriteria Slice 1, A-01–05 dan B-01–06 tersendiri. Format, Clippy tanpa warning, seluruh Rust tests, SQLite v1–v3, native Windows 11 x64, CLI/HTTP, jaringan diblokir dan release build terkunci. Bukti aplikasi nyata terpisah. Workflow awal hanya menghitung tiga target. Tanpa izin dan bukti target baru, CI 2C tetap BLOCKED.
6. **Penutupan** — per SHA simpan OS, toolchain, fitur, digest manifest, versi DB, target, nama, subkasus, fixture sintetis, trace urutan, hasil DB dan log teredaksi. AUD-07 dan laporan AUD-08 harus mencakup target baru sebelum packaging dan FIX-01/FIX-02. Gate per ID bernilai PASS, FAIL, BLOCKED atau NOT TESTED. Wajib tujuh PASS dengan bukti, tanpa kegagalan keamanan terbuka. Dilarang menurunkan gate lewat perubahan manifest.

## 5. Register risiko

| Risiko dan prioritas | Pencegahan dan bukti | Batas residual / keputusan |
|---|---|---|
| F-2C-01 HIGH · publikasi ganda atau sejarah rusak | K1/K3, replay tersegmentasi, CAS, C-01/03/06 | Pasca-purge hanya bukti minimum bertahan. Review metadata dan risiko tebakan digest. |
| F-2C-02 HIGH · disclosure tersirat | K2, deny default, audit metadata, C-02/07 | Batas API tidak menggantikan isolasi proses OS. Disclosure privat tetap tertutup. |
| F-2C-03 HIGH · respons setelah revoke | K4, sink atomik dan barrier C-04 | Dst sesudah H tidak dapat dikendalikan. Persetujuan batas dan prototipe wajib. |
| F-2C-04 MEDIUM · rollback bersama | K1/K6, karantina, prefix audit, C-06 | Admin dapat mengganti semua bukti. Tidak ada bypass jika sumber tepercaya hilang. |
| F-2C-05 MEDIUM · kanal metadata dan waktu | K5/K6, horizon semua kandidat, C-02/05 | Horizon bisa mengungkap keberadaan tersembunyi. Tutup paging bila mitigasi belum terbukti. |
| F-2C-06 MEDIUM · hijau palsu | K5, manifest independen, perbandingan per nama dan subkasus | Perubahan dan run CI membutuhkan izin terpisah. |
| Operasional MEDIUM · biaya validasi dan backlog | K4/K5, admission, timeout, pengukuran C-07 | Tidak menetapkan SLA produksi. Jangan melewati audit atau seal demi throughput. |

**Titik berhenti** — P0 READY FOR OWNER APPROVAL. P1 tidak dimulai otomatis.
