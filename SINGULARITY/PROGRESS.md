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

## Pending (Requires External Environment)

- [ ] Run `bootstrap-lockfile.yml` (or `cargo generate-lockfile`) and commit genuine `Cargo.lock`.
- [ ] Run `windows-build.yml` (`cargo fmt`, `cargo clippy --locked`, `cargo test --locked`, `cargo build --release --locked`) and confirm `1.84.1` crate compatibility.
- [ ] Execute native Windows 11 tests (`tests/windows/windows_native.rs`) and smoke-test `singularity.exe`.
- [ ] Execute real Kilo Code integration (`KILO-001`..`KILO-010`) using `KILO-INTEGRATION.md` and `scripts/run-kilo-demo.ps1`.
- [ ] Submit real CI logs & Kilo results to auditor before advancing status to `ACCEPTANCE PASSED`.
