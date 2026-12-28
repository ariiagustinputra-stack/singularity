# Integrasi Friday dan OpenCode

Axell menyetujui migrasi satu per satu dari KILO-001 sampai KILO-010 ke FO-001 sampai FO-010 karena klien lama telah dihentikan. Semua tujuan lama tetap berlaku. Setiap tujuan sekarang memerlukan bukti dua jalur dan isolasi tiga identitas. Status Kilo historis tetap BLOCKED. Tidak ada pemasangan atau eksekusi Kilo, Pi atau CodexHost.

## Hasil per permintaan tool

| Agent | Model pada OpenCode langsung | ID OpenCode | ID Friday Crew |
|---|---|---|---|
| Aether | nim-1/super | e80c5c24-d0ca-4a91-ac07-e3b0832dbd92 | ecf398d5-76ea-4b03-a660-99306e18a9a8 |
| Orion | nim-2/lightning | e18bc496-bba3-4f50-bece-b6d1693a99cd | 6b0a197f-36c2-4727-91c3-a0b63cfbb856 |
| Prime | nim-3/omni | e83955ce-1bc9-42e8-87bc-bbc06c30dabd | 1a798330-1d08-4b12-8ca8-c0f53fe7c7d8 |

OpenCode 2.6.7 menjalankan tiga sesi standalone dengan model eksplisit. Label mengacu pada pemetaan model Axell dan identitas SINGULARITY, bukan pembuatan profil baru. Friday 0.4.25 mengenali tiga anggota Crew melalui list_teammates. Antarmuka lokal resmi outside-mcp.mjs mengirim ask_teammate kepada masing-masing anggota. Setiap anggota menjalankan probe lokal melalui shell dan mengembalikan ID. Jalur ini membuktikan orkestrasi Friday nyata, tanpa klaim plugin HTTP bawaan GUI, profil inference internal tertentu atau verifikasi isi tiga API key. Tidak ada server MCP yang ditambahkan ke SINGULARITY.

Setiap jalur memakai database sementara sendiri. Tiga sesi dimulai paralel. Owner lokal mendaftarkan identitas dan memberi akses runtime:python serta tool khusus masing-masing. Probe memakai HTTP loopback langsung dan token sementara lewat named pipe unik. Probe menolak respons yang salah, menghitung ulang SHA-256, menjalankan hasil resolusi dengan environment minimal dan menunggu pencabutan oleh Owner. ID keluaran harus cocok dengan database dan event audit. CLIENT-OUTPUT.txt memuat ID aktor dan keputusan. Uji direct adalah kontrol lokal tanpa AI. Konkurensi 16 permintaan HTTP diuji terpisah, tanpa mengasumsikan model menjawab bersamaan.

## Reproduksi terbatas

Gunakan checkout privat, Python 3.12, Git, Node, rustc, executable release dan tiga endpoint yang telah diizinkan. Periksa scripts/fo_probe.py dan scripts/verify_clients.py sebelum menjalankan. Gunakan direktori lokal tepercaya tanpa spasi untuk probe. Jalankan dari crate dengan py -3.12 scripts/verify_clients.py direct, lalu ganti direct dengan opencode dan friday hanya dengan izin pengiriman prompt sintetis dan biaya. Jalur langsung mengharapkan instalasi npm @opencode/cli. Friday memerlukan sesi Crew aktif dan akses agen eksternal yang sudah tersedia. Probe tidak mengubah konfigurasi. Jalur AI memakai jaringan untuk inference. SINGULARITY tetap lokal.

Batas keamanan mencakup pengguna OS yang dipercaya. Nama pipe acak mengurangi benturan tetapi tidak mengautentikasi identitas OS klien. Hanya gunakan token dan data uji sementara. Keluaran model dan kredensial mentah tidak disimpan dalam paket. Keberhasilan klien tidak berarti integrasi persisten sudah dipasang.

## Kesetaraan dengan kriteria historis

| Lama | Baru | Tujuan dan bukti wajib |
|---|---|---|
| KILO-001 BLOCKED | FO-001 PASS | Owner mendaftarkan Python dan tool nyata. HTTP 201 dan SHA-256 independen sama. |
| KILO-002 BLOCKED | FO-002 PASS | Owner mengotorisasi instalasi. Status AUTHORIZED untuk empat instalasi. |
| KILO-003 BLOCKED | FO-003 PASS | Identitas dan izin independen. Tiga ID dan token berbeda, hanya Python dan tool sendiri terlihat, akses silang 403. |
| KILO-004 BLOCKED | FO-004 PASS | Klien memanggil HTTP melalui probe lokal. Setiap sesi mengembalikan ID permintaan yang sesuai. |
| KILO-005 BLOCKED | FO-005 PASS | Keputusan RESOLVED. Python dan tool masing-masing RESOLVED tanpa replay. |
| KILO-006 BLOCKED | FO-006 PASS | Path dan bukti hash diterima. samefile serta hash aktual, registrasi dan respons cocok. |
| KILO-007 BLOCKED | FO-007 PASS | Eksekusi hasil resolusi. Python -I -S -V dan tool PROBE_OK dijalankan dari path hasil. |
| KILO-008 BLOCKED | FO-008 PASS | Audit per Agent. ID respons sama dengan baris requests dan event resolution.decided milik aktor, rantai valid. |
| KILO-009 BLOCKED | FO-009 PASS | Pencabutan memblokir permintaan baru. Key baru mendapat 404 RESOURCE_UNAVAILABLE tanpa path. |
| KILO-010 BLOCKED | FO-010 PASS | Replay setelah pencabutan. ID sama, DENIED dan AUTHORIZATION_REVOKED tanpa path, satu event replay_denied. |
