# Pembaruan lokal 28 Desember 2026

Slice 1 terverifikasi lokal pada Windows 11 x64. 101/101 kriteria lulus setelah migrasi yang disetujui Axell. Rust 27/27, SQLite 15/15, Friday Crew dan OpenCode masing-masing 3/3. Lihat TEST-REPORT.md dan FRIDAY-OPENCODE.md. Lihat TEST-REPORT.md, INSTALL.md dan ACCEPTANCE-TESTS.md. Gunakan Cargo.lock yang dilacak dan py -3.12 scripts/verify_release.py <jalur-log-baru>. Jangan regenerasi lockfile. Tidak ada publikasi atau aktivasi permanen klien. Slice 2 menunggu persetujuan Axell.

Checkpoint 83e04be memperbaiki Win32, gateway dan startup. e110a12 menguji kompatibilitas checksum lintas checkout. 512b819 menambah uji CLI, probe dan ranking. fca1b37 menolak target Agent ambigu serta memperketat tes audit.

Checkpoint e166d2f memperkuat audit, decoder HTTP dan sanitasi error. cb62531 menguji runtime offline dan memeriksa identitas handle file. 8807623 menambah bukti per Agent. Baseline awal 49ed7dc. Gunakan scripts/offline-procedure.txt di sandbox tanpa jaringan dan ikuti FRIDAY-OPENCODE.md hanya untuk uji AI yang disetujui. Paket final juga memerlukan log offline, OpenCode dan Friday. Instruksi historis di bawah tidak berlaku untuk rilis ini.

## Arsip sebelum takeover, status historis

# PROGRESS — SINGULARITY Slice 1

## Completed in Workspace

- [x] Baseline audit of all 38 files and full project rename to **SINGULARITY**.
- [x] All 14 baseline security/hardening fixes preserved and re-verified in source.
- [x] **FIX-01**: Strict 10-step release ordering in `.github/workflows/windows-build.yml` (finalize -> zip -> compare -> `SHA256SUMS.txt` -> re-verify -> upload; no circular checksum reference; no post-hash writes).
- [x] **FIX-02**: Automated internal-vs-external SHA-256 verification of `BUILD-REPORT.txt`, `TEST-REPORT.txt`, `TEST-OUTPUT.txt`, and `singularity.exe` inside `windows-build.yml`.
- [x] **FIX-03**: Reproducible `scripts/verify_sqlite.py` added and executed (`SQL-01`..`SQL-15`: **15/15 PASS** on SQLite 3.40.1), explicitly distinguished from Rust integration tests.
- [x] **FIX-04**: Strict `Cargo.lock` bootstrap workflow (`bootstrap-lockfile.yml`) and strict `--locked` release gate (`windows-build.yml`) verified via `scripts/verify_workflow_order.py`.
- [x] **FIX-05**: Pinned `rust-toolchain.toml` to explicit `1.84.1` (provisional — verification pending) distinct from MSRV `1.80`, aligned across both workflows and docs.
- [x] **FIX-06**: Expanded `tests/integration/slice1_acceptance.rs` (5 new test functions including synthetic PE32+ header parse & `CON .exe`) and expanded `ACCEPTANCE-TESTS.md` to all 9 traceability columns across 101 unique criteria.
- [x] Additional regression fixes: concurrent rejection replay consistency in `src/resolver/mod.rs` (R1) and trailing-space-before-dot DOS check in `src/platform/mod.rs` (R2).
- [x] Offline runtime vs dependency acquisition vs build-time vs offline build clarified across docs.
- [x] Static Rust bracket check (18 `.rs` files, 0 issues) and rename cleanliness check (0 stray active legacy refs).
- [x] **AUD-07**: Mandatory per-target discovery and execution gates for `slice1_acceptance` and `windows_native` enforced in `.github/workflows/windows-build.yml` (dead `$hasAcceptance`/`$hasWindows` removed, per-target logs saved, silent-skip guard active).
- [x] **AUD-08**: `dist\TEST-REPORT.txt` generated dynamically from actual CI execution outputs before ZIP/FIX-02/FIX-01 hashing (never copied from pre-CI `TEST-REPORT.md`); `scripts/verify_workflow_order.py` expanded to 21/21 checks passing.
- [x] Official `rustfmt 1.84.1` patch (`fmt-changes.patch`, 12 `.rs` files, `+497/-253`, SHA-256 `5e92e39d...`) applied cleanly with zero conflicts and verified reversible (`git apply --check --reverse`).
- [x] Native CI run #3: Quality Gate 1 (`cargo fmt --all -- --check`) **PASS**; Quality Gate 2 (`cargo clippy --locked`) **FAIL** (`clap_builder-4.6.10` requires `edition2024`).
- [x] Pinned `rust-toolchain.toml` upgraded from `1.84.1` to explicit stable **`1.99.0`** (provisional — Edition 2024 + late-2026 transitive MSRVs, pre-`1.100.0` never-type `!` fallback flip).
- [x] Strict `discovered == executed + ignored` parity per target/aggregate and mandatory zero-ignore gate added to both root and standalone `windows-build.yml`; `scripts/verify_workflow_order.py` expanded to **24/24 PASS**.

## Pending (Requires External Environment)

- [x] Genuine `Cargo.lock` generated via GitHub Actions (`bootstrap-lockfile.yml`) and committed to `SINGULARITY/Cargo.lock` on GitHub (not stored in AI Studio sandbox; must be preserved on sync).
- [ ] Re-run `windows-build.yml` on Rust **`1.99.0`** (`cargo fmt --check`, `cargo clippy --locked`, `cargo test --locked`, `cargo build --release --locked`). If `rustfmt 1.99.0` reports new diffs, run `.github/workflows/format-rust-patch.yml` first. Clippy, compilation, and tests are NOT yet verified.
- [ ] Execute native Windows 11 tests (`tests/windows/windows_native.rs`) and smoke-test `singularity.exe`.
- [ ] Execute real Kilo Code integration (`KILO-001`..`KILO-010`) using `KILO-INTEGRATION.md` and `scripts/run-kilo-demo.ps1`.
- [ ] Submit real CI logs & Kilo results to auditor before advancing status to `ACCEPTANCE PASSED`.
