# SINGULARITY · Master Blueprint

Pemilik proyek adalah Axell. Dokumen ini menetapkan prinsip lintas tahap bersama [blueprint AXELL BRAIN asli](public/assets/aistudio/__AXELL_BRAIN_41b3e3bc.txt). Pertahankan Rust, Tokio, Axum loopback, SQLite WAL, Single Writer Actor, reader read-only, keputusan deterministik dan audit append-only. Owner menetapkan batas. Agent mengajukan kebutuhan. Model tidak menentukan keputusan keamanan.

[Kontrak Slice 1](SINGULARITY/SPEC.md) dan migration 0001 tetap berlaku. [Spesifikasi Slice 2](SINGULARITY/SLICE-2.md) mencakup kontrak 2A dan [penyimpanan 2B](SINGULARITY/MEMORY-2B.md) yang disetujui Axell. Tahap 2C dan seterusnya perlu persetujuan terpisah.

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
