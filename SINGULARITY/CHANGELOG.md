# Pembaruan lokal 28 Desember 2026

Slice 1 terverifikasi lokal pada Windows 11 x64. 101/101 kriteria lulus setelah migrasi yang disetujui Axell. Rust 27/27, SQLite 15/15, Friday Crew dan OpenCode masing-masing 3/3. Lihat TEST-REPORT.md dan FRIDAY-OPENCODE.md. Lihat TEST-REPORT.md, INSTALL.md dan ACCEPTANCE-TESTS.md. Gunakan Cargo.lock yang dilacak dan py -3.12 scripts/verify_release.py <jalur-log-baru>. Jangan regenerasi lockfile. Tidak ada publikasi atau aktivasi permanen klien. Slice 2 menunggu persetujuan Axell.

Checkpoint 83e04be memperbaiki Win32, gateway dan startup. e110a12 menguji kompatibilitas checksum lintas checkout. 512b819 menambah uji CLI, probe dan ranking. fca1b37 menolak target Agent ambigu serta memperketat tes audit.

Checkpoint e166d2f memperkuat audit, decoder HTTP dan sanitasi error. cb62531 menguji runtime offline dan memeriksa identitas handle file. 8807623 menambah bukti per Agent. Baseline awal 49ed7dc. Gunakan scripts/offline-procedure.txt di sandbox tanpa jaringan dan ikuti FRIDAY-OPENCODE.md hanya untuk uji AI yang disetujui. Paket final juga memerlukan log offline, OpenCode dan Friday. Instruksi historis di bawah tidak berlaku untuk rilis ini.

## Arsip sebelum takeover, status historis

# CHANGELOG — SINGULARITY

## [0.1.4-slice1-toolchain-1.99] — 2026-12-27

### Fixed (Native CI Run #3 Toolchain Incompatibility & Deferred Test Parity Gate)
- **Actual CI Run #3 result**: Quality Gate 1 (`cargo fmt --all -- --check`) **PASS**; Quality Gate 2 (`cargo clippy --locked`) **FAIL** (`failed to parse manifest clap_builder-4.6.10/Cargo.toml: feature 'edition2024' is required` under Rust `1.84.1`).
- **Toolchain upgraded (`rust-toolchain.toml`)**: Changed provisional pin from `1.84.1` to explicit stable **`1.99.0`** (released `2026-10-01`, supports Edition 2024, satisfies `clap_builder 4.6.10` MSRV `1.85` and late-2026 transitive MSRVs like `tokio` w/ `parking_lot` `1.95`, and precedes Rust `1.100.0`'s never-type `!` fallback change). Remains provisional until confirmed by live CI against committed `SINGULARITY/Cargo.lock`. All root/standalone workflows and `format-rust-patch.yml` read `channel` dynamically from `rust-toolchain.toml`.
- **Strict test-count parity & mandatory zero-ignore enforcement** (both root and standalone `windows-build.yml`):
  - Enforces `discovered == executed + ignored` strictly for `lib`, `slice1_acceptance`, `windows_native`, and aggregate totals.
  - Fails hard if any test in mandatory targets (`slice1_acceptance` or `windows_native`) is ignored (ignored mandatory tests are never counted as `PASS` and require an explicit documented reason for any future exemption).
  - Updated dynamically generated `dist\TEST-REPORT.txt` to report `Count Parity` and `Mandatory Ignored Policy` explicitly.
- Extended `scripts/verify_workflow_order.py` with `WF-TOOLCHAIN-EDITION2024`, `WF-TEST-PARITY`, and `WF-MANDATORY-NOIGNORE` (**24/24 PASS**).
- Preserved genuine `SINGULARITY/Cargo.lock` on GitHub, Rust architecture, `Cargo.toml` MSRV (`1.80`), and all quality gates. Clippy, compilation, and tests are **NOT** yet verified.

## [0.1.3-slice1-rustfmt] — 2026-12-27

### Formatted (Official GitHub Actions rustfmt 1.84.1 Patch)
- Applied official `fmt-changes.patch` (`59,248` bytes, SHA-256 `5e92e39d0ff707ed407b822e0586e2a74fe09bbc17e83a647fcf9c5d2786feee`, pure LF) cleanly via `git apply` with zero conflicts and verified `git apply --check --reverse` passes:
  - 12 files formatted (`497 insertions(+), 253 deletions(-)`): `src/authentication/mod.rs`, `src/authorization/mod.rs`, `src/cli/mod.rs`, `src/database/mod.rs`, `src/gateway/mod.rs`, `src/integrity/mod.rs`, `src/platform/mod.rs`, `src/registry/mod.rs`, `src/resolver/mod.rs`, `src/resolver/version.rs`, `tests/integration/slice1_acceptance.rs`, `tests/windows/windows_native.rs`.
- Zero business logic, security policy, database schema, or test assertion changes.
- Genuine `SINGULARITY/Cargo.lock` remains untouched on GitHub (not present or fabricated in the AI Studio sandbox).
- All workflows and quality gates remain strictly enabled. Note: formatting shifted some line numbers inside the 12 formatted `.rs` files relative to pre-rustfmt `:L<n>` citations in `ACCEPTANCE-TESTS.md` (all citations remain within file bounds).
- Compilation, Clippy, and Rust tests have **NOT** been verified yet.

## [0.1.2-slice1-final-ci] — 2026-12-27

### Fixed (Final CI Corrections AUD-07 & AUD-08)
- **AUD-07**: Replaced unused `$hasAcceptance`/`$hasWindows` checks in `.github/workflows/windows-build.yml` with explicit `--locked -- --list` discovery and explicit `--locked --test` execution gates for both mandatory targets (`slice1_acceptance` and `windows_native`, plus `--lib`). Saves per-target discovery and execution logs (`logs\discovery-*.txt`, `logs\test-*.txt`) combined into `logs\TEST-OUTPUT.txt`, and fails hard on discovery errors, zero discovered tests, execution failures, zero executed/passed tests, any failure, or silent skips (`Executed < Discovered` with `Ignored == 0`).
- **AUD-08**: Stopped copying repository `TEST-REPORT.md` to `dist\TEST-REPORT.txt`. Generates `dist\TEST-REPORT.txt` dynamically from actual CI execution outputs before staging, ZIP creation, FIX-02 comparison, and FIX-01 checksum generation—recording Git commit SHA, pinned Rust toolchain (`1.84.1` provisional), per-target and aggregate test counts, actual quality gate results, native Windows 11 & Kilo verification status (`PENDING`), and an explicit notice that passing `cargo test` does not mark all 101 acceptance criteria as `PASS`. Preserved `TEST-REPORT.md` as historical pre-CI baseline.
- Hardened PowerShell parsing in `Get-TestSummaryCounts` (renamed `$matches` to `$summaryLines` to avoid shadowing automatic `$Matches`, and wrapped `Select-String` counts in `@(...).Count`).
- Extended `scripts/verify_workflow_order.py` with `WF-AUD07-DISCOVERY`, `WF-AUD07-EXECUTION`, `WF-AUD07-NODEAD`, `WF-AUD08-NOCOPY`, and `WF-AUD08-FIELDS` (21/21 checks passing).
- No Rust source architecture changes, no new features, no UI changes, no Slice 2 work.

## [0.1.1-slice1-auditor-fixes] — 2026-12-27

### Fixed (Auditor Corrections FIX-01 through FIX-06)
- **FIX-01**: Reordered `.github/workflows/windows-build.yml` so `BUILD-REPORT.txt` and `TEST-REPORT.txt` are finalized before ZIP creation, `SHA256SUMS.txt` is excluded from the ZIP (no circular reference) and never self-referenced, zero mutations occur after hashing, and every checksum line is re-verified immediately before upload. Added diagnostic log upload on `if: failure()`.
- **FIX-02**: Added automated `Expand-Archive` verification step comparing SHA-256 of internal vs external `BUILD-REPORT.txt`, `TEST-REPORT.txt`, `TEST-OUTPUT.txt`, and `singularity.exe`.
- **FIX-03**: Added reproducible `scripts/verify_sqlite.py` (`SQL-01`..`SQL-15`, **15/15 PASS** on SQLite 3.40.1) and updated `TEST-REPORT.md` to clearly distinguish SQLite DDL checks from Rust integration tests.
- **FIX-04**: Hardened `bootstrap-lockfile.yml` (refuses to overwrite existing `Cargo.lock`, verifies `Cargo.lock.sha256`) and strict `--locked` enforcement in `windows-build.yml`.
- **FIX-05**: Pinned `rust-toolchain.toml` to explicit `1.84.1` (provisional — verification pending) separate from MSRV `1.80`, aligned across both workflows and documentation.
- **FIX-06**: Expanded `tests/integration/slice1_acceptance.rs` with 5 new test functions (including synthetic PE32+ parse for `INT-007`, `RES-004/006/007/008/009/012/016/017/018`, `IDEM-001/004/007/008`, `AUTH-003/005/009`, `REG-003/005/006/010/012`, `DB-006/008/010`, `AUD-005/007`, `RUN-005/008`) and expanded `ACCEPTANCE-TESTS.md` to all 9 traceability columns across all 101 criteria.

### Additional Regression Fixes
- `src/resolver/mod.rs` (R1): `commit_and_return_rejection` now returns `Result<Option<ResolveApiResult>, DatabaseError>` and retries via `build_replay_response` on concurrent duplicate `AlreadyExists` with matching payload hash, guaranteeing historical response consistency.
- `src/platform/mod.rs` (R2): `is_reserved_dos_name` strips trailing spaces before the first `.` (rejecting `CON .exe`).
- Added `scripts/verify_workflow_order.py` to verify CI ordering, SHA pinning, toolchain pinning, and FIX-01/FIX-02 invariants.
- Clarified offline runtime vs dependency acquisition vs build-time vs offline build across docs; added GitHub Actions free-quota note to `BUILD-WINDOWS.md`.

## [0.1.0-slice1-hardened] — 2026-12-27

### Renamed
- Officially renamed project from legacy baseline name **AXELL BRAIN** to **SINGULARITY — Universal System Manager** (historical note retained solely here and in `AUDIT-RESPONSE.md`).
- Updated Cargo package/lib/bin to `singularity` (`singularity.exe`), default root to `D:\SINGULARITY\`, database to `singularity.sqlite3`, env vars to `SINGULARITY_ROOT` / `SINGULARITY_TOKEN`, Win32 mutex namespace to `Local\SINGULARITY-<sha256_prefix>`, and cryptographic domain tags to `SINGULARITY-*-V1\0`.

### Hardened & Fixed
- Graceful shutdown in `cmd_serve`: drop HTTP router/writer handle and join writer OS thread before releasing single-instance mutex.
- Loopback CLI HTTP/1.1 client: reject CR/LF/whitespace in tokens & paths, decode `Transfer-Encoding: chunked`, enforce 30s timeout and 4 MiB response cap.
- HTTP Gateway: added loopback `Host` header DNS-rebinding middleware; sanitized internal 500 error in `POST /api/v1/installations`.
- Resolver: re-verify `canonicalize_installation_path` and `path_key` immediately before entrypoint hashing; return `existing_request_id` with `replayed: true` on concurrent duplicate rejected requests.
- Platform path safety: reject reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), trailing dot/space segments, handle-level `FILE_ATTRIBUTE_DIRECTORY` check (Windows), and ancestor symlink checks (Unix dev).
- Integrity parser: bounded `pe_offset` and `num_rva`; validate `VS_FIXEDFILEINFO.dwStrucVersion == 0x00010000`.
- Version parser: reject leading zeros in numeric components (`03.12.10`).
- Authentication: enforce ASCII-graphic characters in `SecretToken::from_raw`.
- Audit: checked `u32::try_from` length prefix encoding.
- Database: move `verify_exact_application_tables` inside migration transaction; reject control characters in owner/agent names.
- GitHub Actions: split into `bootstrap-lockfile.yml` and `windows-build.yml` (refuses missing `Cargo.lock`, pins verified immutable commit SHAs for `actions/checkout` and `actions/upload-artifact`, uses runner-native `rustup`, enforces all 4 `--locked` quality gates, produces build/test reports and `SHA256SUMS.txt`).
- Documentation: consolidated 13 root docs and expanded `ACCEPTANCE-TESTS.md` to all 101 individual test IDs.
