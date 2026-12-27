# HANDOVER — SINGULARITY Slice 1

## Actual Repository Structure (Synced AI Studio Workspace)

- **Repository:** `https://github.com/ariiagustinputra-stack/singularity`
- **Root `.github/workflows/`:** `bootstrap-lockfile.yml` & `windows-build.yml` (AI Studio Workspace Mode, `working-directory: SINGULARITY`)
- **Rust project root:** `SINGULARITY/` (`Cargo.toml`, `rust-toolchain.toml`, `src/`, `tests/`, `migrations/`, `scripts/`, docs)
- **Standalone ZIP (`SINGULARITY-Source.zip`):** Contains `SINGULARITY/` flat at archive root with standalone `.github/workflows/` (no `working-directory` offset) so it remains usable as an independent Rust repository.

## Next Actions for Project Owner

1. Confirm root `.github/workflows/bootstrap-lockfile.yml` and `.github/workflows/windows-build.yml` appear on GitHub (if AI Studio sync omits hidden `.github/`, upload those two files manually via GitHub UI/git).
2. Run **SINGULARITY Bootstrap Cargo.lock (AI Studio Workspace)** (`bootstrap-lockfile.yml`, `workflow_dispatch`) within your GitHub Actions free quota. Download `singularity-bootstrap-lockfile` (`Cargo.lock` and `Cargo.lock.sha256`), verify the SHA-256 locally, and commit `Cargo.lock` to **`SINGULARITY/Cargo.lock`**.
3. Run **SINGULARITY Windows x64 Verify & Release (AI Studio Workspace)** (`windows-build.yml`, `workflow_dispatch`) within your free quota. Confirm strict `--locked` quality gates, `AUD-07` mandatory targets (`slice1_acceptance` & `windows_native`), `AUD-08` dynamic `TEST-REPORT.txt`, `FIX-02` internal/external compare, and `FIX-01` checksum verification pass before downloading artifacts (`singularity.exe`, `SINGULARITY-Windows-x64.zip`, `SHA256SUMS.txt`, `BUILD-REPORT.txt`, `TEST-REPORT.txt`, `TEST-OUTPUT.txt`).
   - Note: `SINGULARITY/rust-toolchain.toml` pins `1.84.1` (provisional). If transitive crate resolution during `bootstrap-lockfile` requires a newer minor patch, bump the explicit pin only after documenting the compiler error.
   - Note: For a standalone repo created from `SINGULARITY-Source.zip`, use the standalone workflows at root and commit `Cargo.lock` at repo root.
4. Run real Windows 11 + Kilo Code integration (`KILO-001`..`KILO-010`) using `SINGULARITY/KILO-INTEGRATION.md` and `SINGULARITY/scripts/run-kilo-demo.ps1`.
5. Submit actual `TEST-OUTPUT.txt`, `BUILD-REPORT.txt`, `TEST-REPORT.txt`, `SHA256SUMS.txt`, and Kilo evidence to ChatGPT (auditor). Do **not** start Slice 2 until approved.

## Current Status

**IMPLEMENTATION COMPLETE — NATIVE VERIFICATION PENDING**
(Acceptance matrix: 101 total — 10 SQLite DDL `PASS`, 0 `FAIL`, 85 `BLOCKED`, 6 `NOT TESTED`.)
