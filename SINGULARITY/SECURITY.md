# SECURITY — SINGULARITY Slice 1

## Trust Boundaries

SINGULARITY Slice 1 is a **cooperative local resource registry** on a single Windows workstation:

- **Owner** is the root of administrative trust (Trust On First Use with explicit authorization).
- **No OS-level execution enforcement**: SINGULARITY governs access to its own API/CLI. It cannot stop local processes with OS filesystem rights from running a known path directly.
- **Single-machine boundary**: Does not defend against a malicious Windows Administrator tampering with SQLite files, triggers, or rewriting the entire audit chain offline.

## Verified Safeguards

- **Authentication**: 256-bit OS CSPRNG tokens (`getrandom`), SHA-256 hashed before DB storage, `subtle::ConstantTimeEq` comparison, `SecretToken` redacts `Debug` and zeroizes on `Drop`, ASCII-graphic validation blocks CR/LF/whitespace header injection, `DISABLED` agents rejected immediately, rotation invalidates old token immediately.
- **Authorization**: Default `DENY`; explicit `DENY` overrides `ALLOW`; admin capabilities require role `OWNER`; registration never auto-authorizes; supersession never inherits authorization; forbidden resources are omitted from listings and errors.
- **Filesystem safety (Windows & Unix dev)**: Rejects relative paths, `..`, `.`, UNC/network paths, device paths, Alternate Data Streams (`:`), reserved DOS names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), trailing `.`/space aliases, reparse points/junctions/symlinks on target AND ancestor directories, hard-link aliases (`nNumberOfLinks > 1`), and NTFS per-directory case-sensitive mode. Resolver re-checks `canonicalize_installation_path` and `path_key` immediately before hashing.
- **HTTP Gateway**: Binds strictly to `127.0.0.1`, enforces loopback `Host` header (DNS rebinding mitigation), no wildcard CORS, `/health` leaks nothing, strict JSON parser rejects duplicate keys and unknown fields, internal DB errors sanitized on 500 responses, bounded body (64 KiB), concurrency (32), timeout (15s), writer queue (128).
- **CLI HTTP Client**: Validates bearer tokens and paths against CR/LF injection, decodes chunked responses, enforces 30s timeout and 4 MiB response cap.
- **Audit & Database**: Fail-closed startup (`integrity_check`, migration checksum, `foreign_key_check`, full audit chain check). Triggers block `UPDATE`/`DELETE` on `audit_log` and `requests`.

## Residual Risks & Honest Limitations

1. **`ENTRYPOINT_ONLY` hashing**: Does not hash DLLs, side-by-side libraries, or configs; does not detect pre-baseline malware.
2. **TOCTOU window**: Files can change between verification and agent execution. Agents should re-check `observed_hash` before launching to narrow (not eliminate) the window.
3. **Local audit chain**: Detects partial tampering, gaps, or reordering, but **cannot** detect full database rewrite or suffix truncation paired with a matching counter rewrite without an external trusted checkpoint (out of scope for Slice 1).
4. **SQLite index lookup timing**: `WHERE token_hash = ?` leverages the unique index; `constant_time_eq_32` runs on the fetched 32-byte hash. Local single-user loopback risk is minimal.
5. Batas waktu 15 detik meliputi handler dan body setelah header diterima. Thread blocking dan transaksi yang masuk antrean bisa selesai sesudah respons timeout. Batas 32 request tidak menjamin batas total pekerjaan yang tertinggal. Header lambat dan pengiriman balasan berada di luar deadline ini.
6. Token dicetak sekali saat penerbitan. Gunakan terminal privat tanpa perekaman. Input terminal terbuka ditolak. Environment dan pipe masih dapat terekspos melalui proses turunan, dump atau pengguna setempat. Jangan teruskan token Owner ke daemon.
7. Registry kooperatif tidak membatasi akses OS di luar API dan CLI. Mutex Local berlaku per sesi Windows. Gunakan satu sesi dan direktori privat. DDL dibandingkan secara ketat kecuali CRLF. Perubahan format DDL manual dapat menolak startup. Replay historis bukan pemeriksaan hash baru.


## Verifikasi akhir

Counter sqlite_sequence dan rantai diperiksa dalam snapshot yang sama. Perubahan terkoordinasi tetap membutuhkan checkpoint eksternal tepercaya untuk dideteksi. File dibuka dengan FILE_FLAG_OPEN_REPARSE_POINT dan FILE_SHARE_READ. Identitas handle dicocokkan ulang pada registrasi dan resolve. Periksa ulang hash tepat sebelum menjalankan tool. Jangan gunakan fixture integrasi atau named pipe pengujian sebagai pengelola kredensial produksi. Lihat TEST-REPORT.md untuk batas audit.
