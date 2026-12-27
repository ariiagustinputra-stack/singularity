# HANDOVER — SINGULARITY Slice 1

## Next Actions for Project Owner

1. Download `SINGULARITY-Source.zip` from the preview page, extract, and commit its contents to your `SINGULARITY` GitHub repository (confirm `.github/workflows/` is included).
2. Run **SINGULARITY Bootstrap Cargo.lock** (`bootstrap-lockfile.yml`, `workflow_dispatch`) within your GitHub Actions free quota. Download `Cargo.lock` and `Cargo.lock.sha256`, verify the SHA-256 locally, and commit `Cargo.lock` to repository root.
3. Run **SINGULARITY Windows x64 Verify & Release** (`windows-build.yml`, `workflow_dispatch`) within your free quota. Confirm all 4 `--locked` quality gates, `FIX-02` internal/external compare, and `FIX-01` checksum verification pass before downloading artifacts (`singularity.exe`, `SINGULARITY-Windows-x64.zip`, `SHA256SUMS.txt`, `BUILD-REPORT.txt`, `TEST-REPORT.txt`, `TEST-OUTPUT.txt`).
   - Note: `rust-toolchain.toml` pins `1.84.1` (provisional). If transitive crate resolution during `bootstrap-lockfile` requires a newer minor patch, bump the explicit pin only after documenting the compiler error.
4. Run real Windows 11 + Kilo Code integration (`KILO-001`..`KILO-010`) using `KILO-INTEGRATION.md` and `scripts/run-kilo-demo.ps1`.
5. Submit actual `TEST-OUTPUT.txt`, `BUILD-REPORT.txt`, `SHA256SUMS.txt`, and Kilo evidence to ChatGPT (auditor). Do **not** start Slice 2 until approved.

## Current Status

**IMPLEMENTATION COMPLETE — NATIVE VERIFICATION PENDING**
(Acceptance matrix: 101 total — 10 SQLite DDL `PASS`, 0 `FAIL`, 85 `BLOCKED`, 6 `NOT TESTED`.)
