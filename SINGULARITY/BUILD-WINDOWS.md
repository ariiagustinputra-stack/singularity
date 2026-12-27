# BUILD-WINDOWS — SINGULARITY Slice 1

## Runtime vs. Build-Time Requirements (Offline Claim Clarification)

- **Offline runtime:** Once compiled, `singularity.exe` requires **zero** internet access, **zero** cloud databases, and **zero** AI API keys to operate locally.
- **Dependency acquisition:** First-time `cargo generate-lockfile` / crate downloads require internet access to `crates.io` (unless using a pre-populated local Cargo cache).
- **Build-time requirements:** Windows 11 x64 MSVC build tools (`link.exe`, Windows SDK) plus the pinned Rust toolchain (needed because `rusqlite` uses the `bundled` feature to compile SQLite from C source).
- **Offline build:** Can only be claimed once `Cargo.lock` and all crate sources/toolchains are cached locally and `cargo build --release --locked --offline` succeeds.

## Rust Toolchain Pinning (FIX-05)

- **Minimum Supported Rust Version (MSRV):** `rust-version = "1.80"` in `Cargo.toml`.
- **Pinned CI Build Toolchain:** `channel = "1.84.1"` in `rust-toolchain.toml` (**PROVISIONAL — verification pending** until first `cargo generate-lockfile` + `windows-build.yml` run confirms transitive crate compatibility).
- Note: Pinning `rust-toolchain.toml` and `Cargo.lock` prevents version drift but does **not** guarantee bit-for-bit identical binaries across rebuilds.

## GitHub Actions Usage & Free-Quota Note

Both workflows use `workflow_dispatch` only, minimal `contents: read` permissions, zero secrets, and immutable 40-hex commit SHAs:
- `actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683` (`v4.2.2`)
- `actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02` (`v4.6.2`)

GitHub-hosted Windows runners consume GitHub Actions minutes at the Windows multiplier; **only run these manual workflows within your account's free quota** and do not enable paid overage spending.

## Reproducible Build Procedure (FIX-04)

Because `cargo` is unavailable in the AI Studio Linux sandbox, **`Cargo.lock` is intentionally not included** and must never be fabricated manually.

1. Sync/commit the contents of `SINGULARITY-Source.zip` to your `SINGULARITY` GitHub repository.
2. Manually run **SINGULARITY Bootstrap Cargo.lock** (`.github/workflows/bootstrap-lockfile.yml`).
3. Download artifact `singularity-bootstrap-lockfile` (`Cargo.lock` and `Cargo.lock.sha256`).
4. Verify the checksum locally (PowerShell):
   ```powershell
   Get-FileHash -Algorithm SHA256 Cargo.lock
   Get-Content Cargo.lock.sha256
   ```
5. Commit `Cargo.lock` to the repository root.
6. Manually run **SINGULARITY Windows x64 Verify & Release** (`.github/workflows/windows-build.yml`). It:
   - Fails immediately if `Cargo.lock` is missing (no silent dependency resolution).
   - Installs the pinned toolchain from `rust-toolchain.toml`.
   - Runs strict gates (`fmt`, `clippy --locked`, `test --locked`, `build --release --locked`) with **AUD-07** mandatory per-target discovery and execution enforcement for both `slice1_acceptance` and `windows_native` (plus `--lib`), saving per-target discovery/execution logs into `logs\`. Fails on discovery failure, 0 discovered, execution failure, 0 executed/passed, any failure, or silent skips.
   - Generates `BUILD-REPORT.txt` and actual CI `TEST-REPORT.txt` (**AUD-08** — generated dynamically from real CI outputs, never copied from repository `TEST-REPORT.md`) **before** creating `SINGULARITY-Windows-x64.zip`.
   - Extracts the ZIP and verifies internal vs external `BUILD-REPORT.txt`, `TEST-REPORT.txt`, `TEST-OUTPUT.txt`, and `singularity.exe` are byte-identical (FIX-02).
   - Computes and re-verifies `SHA256SUMS.txt` without self-referencing or post-hash mutations (FIX-01).
   - Uploads `singularity.exe`, `SINGULARITY-Windows-x64.zip`, `SHA256SUMS.txt`, `BUILD-REPORT.txt`, `TEST-REPORT.txt`, and `TEST-OUTPUT.txt` on success, or diagnostic `logs/` only on failure.

## Local Windows 11 x64 Commands

```powershell
cargo generate-lockfile
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo build --release --locked
Get-FileHash -Algorithm SHA256 target\release\singularity.exe
```
