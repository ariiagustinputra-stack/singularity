# Pembaruan lokal 28 Desember 2026

Slice 1 terverifikasi lokal pada Windows 11 x64. 101/101 kriteria lulus setelah migrasi yang disetujui Axell. Rust 27/27, SQLite 15/15, Friday Crew dan OpenCode masing-masing 3/3. Lihat TEST-REPORT.md dan FRIDAY-OPENCODE.md. Lihat TEST-REPORT.md, INSTALL.md dan ACCEPTANCE-TESTS.md. Gunakan Cargo.lock yang dilacak dan py -3.12 scripts/verify_release.py <jalur-log-baru>. Jangan regenerasi lockfile. Tidak ada publikasi atau aktivasi permanen klien. Slice 2 menunggu persetujuan Axell.

Checkpoint 83e04be memperbaiki Win32, gateway dan startup. e110a12 menguji kompatibilitas checksum lintas checkout. 512b819 menambah uji CLI, probe dan ranking. fca1b37 menolak target Agent ambigu serta memperketat tes audit.

Checkpoint e166d2f memperkuat audit, decoder HTTP dan sanitasi error. cb62531 menguji runtime offline dan memeriksa identitas handle file. 8807623 menambah bukti per Agent. Baseline awal 49ed7dc. Gunakan scripts/offline-procedure.txt di sandbox tanpa jaringan dan ikuti FRIDAY-OPENCODE.md hanya untuk uji AI yang disetujui. Paket final juga memerlukan log offline, OpenCode dan Friday. Instruksi historis di bawah tidak berlaku untuk rilis ini.

## Arsip sebelum takeover, status historis

# BUILD-WINDOWS — SINGULARITY Slice 1

## Runtime vs. Build-Time Requirements (Offline Claim Clarification)

- **Offline runtime:** Once compiled, `singularity.exe` requires **zero** internet access, **zero** cloud databases, and **zero** AI API keys to operate locally.
- **Dependency acquisition:** First-time `cargo generate-lockfile` / crate downloads require internet access to `crates.io` (unless using a pre-populated local Cargo cache).
- **Build-time requirements:** Windows 11 x64 MSVC build tools (`link.exe`, Windows SDK) plus the pinned Rust toolchain (needed because `rusqlite` uses the `bundled` feature to compile SQLite from C source).
- **Offline build:** Can only be claimed once `Cargo.lock` and all crate sources/toolchains are cached locally and `cargo build --release --locked --offline` succeeds.

## Rust Toolchain Pinning (FIX-05)

- **Minimum Supported Rust Version (MSRV):** `rust-version = "1.80"` in `Cargo.toml` (crate source uses `edition = "2021"`).
- **Pinned CI Build Toolchain:** `channel = "1.99.0"` in `rust-toolchain.toml` (released 2026-10-01, **PROVISIONAL — verification pending** until live CI validates full `SINGULARITY/Cargo.lock` compatibility).
  - *Why upgraded from `1.84.1`?* Native CI run #3 passed `cargo fmt` (`PASS`) and failed `cargo clippy --locked` because resolved dependency `clap_builder-4.6.10` requires `edition2024` (MSRV `1.85`). `1.99.0` was selected over bare `1.85.0` to accommodate late-2026 transitive MSRVs while preceding the Rust `1.100.0` never-type (`!`) fallback flip.
  - *Note:* If `rustfmt 1.99.0` introduces new formatting diffs, run `.github/workflows/format-rust-patch.yml` (which reads `1.99.0` dynamically from `SINGULARITY/rust-toolchain.toml`).
- Note: Pinning `rust-toolchain.toml` and `Cargo.lock` prevents version drift but does **not** guarantee bit-for-bit identical binaries across rebuilds.

## GitHub Actions Usage & Free-Quota Note

Both workflows use `workflow_dispatch` only, minimal `contents: read` permissions, zero secrets, and immutable 40-hex commit SHAs:
- `actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683` (`v4.2.2`)
- `actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02` (`v4.6.2`)

GitHub-hosted Windows runners consume GitHub Actions minutes at the Windows multiplier; **only run these manual workflows within your account's free quota** and do not enable paid overage spending.

## Repository Layouts (Workspace vs. Standalone)

Two repository layouts are supported without duplicating or altering the Rust source:

1. **AI Studio Synced Workspace** (e.g., `https://github.com/ariiagustinputra-stack/singularity`)
   - Root contains the AI Studio web download wrapper plus root-level `.github/workflows/bootstrap-lockfile.yml` and `.github/workflows/windows-build.yml` (configured with `defaults.run.working-directory: SINGULARITY`).
   - Rust project root is **`SINGULARITY/`** (`SINGULARITY/Cargo.toml`, `SINGULARITY/rust-toolchain.toml`, `SINGULARITY/src/`, `SINGULARITY/tests/`, `SINGULARITY/scripts/`).
   - Commit the generated `Cargo.lock` to **`SINGULARITY/Cargo.lock`**.
   - Artifact upload paths resolve from repository root (`SINGULARITY/Cargo.lock`, `SINGULARITY/dist/...`, `SINGULARITY/logs/`).

2. **Standalone Rust Repository** (`SINGULARITY-Source.zip` extracted directly to repository root)
   - Contains `Cargo.toml`, `rust-toolchain.toml`, and standalone `.github/workflows/` directly at repository root (no web wrapper).
   - Commit the generated `Cargo.lock` to **`Cargo.lock`** at repository root.

> **Important:** Do **not** mix the two workflow variants—use the root workflows with `working-directory: SINGULARITY` for the synced AI Studio workspace, and use the standalone workflows inside `SINGULARITY-Source.zip` for an independent Rust repository.

## Reproducible Build Procedure (FIX-04)

Because `cargo` is unavailable in the AI Studio Linux sandbox, **`Cargo.lock` is intentionally not included** and must never be fabricated manually.

### Option A — AI Studio Synced Workspace (`SINGULARITY/` subfolder)

1. Sync the workspace (including root `.github/workflows/`) to GitHub.
   - If the sync platform skips hidden directories like `.github/`, manually upload root `.github/workflows/bootstrap-lockfile.yml` and `.github/workflows/windows-build.yml` to your GitHub repository.
2. Manually run **SINGULARITY Bootstrap Cargo.lock (AI Studio Workspace)** (`.github/workflows/bootstrap-lockfile.yml`).
3. Download artifact `singularity-bootstrap-lockfile` (`Cargo.lock` and `Cargo.lock.sha256`).
4. Verify the checksum locally (PowerShell):
   ```powershell
   Get-FileHash -Algorithm SHA256 Cargo.lock
   Get-Content Cargo.lock.sha256
   ```
5. Commit `Cargo.lock` to **`SINGULARITY/Cargo.lock`**.
6. Manually run **SINGULARITY Windows x64 Verify & Release (AI Studio Workspace)** (`.github/workflows/windows-build.yml`).

### Option B — Standalone Repository (`SINGULARITY-Source.zip`)

1. Extract `SINGULARITY-Source.zip` directly into the root of your standalone Rust repository (confirm `.github/workflows/` and `.gitignore` are included).
2. Manually run **SINGULARITY Bootstrap Cargo.lock** (`.github/workflows/bootstrap-lockfile.yml`).
3. Download `singularity-bootstrap-lockfile`, verify `Cargo.lock` against `Cargo.lock.sha256`, and commit `Cargo.lock` to repository root.
4. Manually run **SINGULARITY Windows x64 Verify & Release** (`.github/workflows/windows-build.yml`).

### Common CI Gates (Both Layouts)

Each `windows-build.yml` variant:
- Fails immediately if `Cargo.lock` is missing (no silent dependency resolution).
- Installs the pinned toolchain from `rust-toolchain.toml` (`1.99.0` provisional).
- Runs strict gates (`fmt`, `clippy --locked`, `test --locked`, `build --release --locked`) with **AUD-07** mandatory per-target discovery and execution enforcement for both `slice1_acceptance` and `windows_native` (plus `--lib`), saving per-target discovery/execution logs into `logs\`. Enforces strict `discovered == executed + ignored` parity for every target and aggregate, and fails if any mandatory target test is ignored (ignored mandatory tests are never counted as `PASS`).
- Generates `BUILD-REPORT.txt` and actual CI `TEST-REPORT.txt` (**AUD-08** — generated dynamically from real CI outputs, never copied from repository `TEST-REPORT.md`) **before** creating `SINGULARITY-Windows-x64.zip`.
- Extracts the ZIP and verifies internal vs external `BUILD-REPORT.txt`, `TEST-REPORT.txt`, `TEST-OUTPUT.txt`, and `singularity.exe` are byte-identical (FIX-02).
- Computes and re-verifies `SHA256SUMS.txt` without self-referencing or post-hash mutations (FIX-01).
- Uploads `singularity.exe`, `SINGULARITY-Windows-x64.zip`, `SHA256SUMS.txt`, `BUILD-REPORT.txt`, `TEST-REPORT.txt`, and `TEST-OUTPUT.txt` on success, or diagnostic `logs/` only on failure.

## Local Windows 11 x64 Commands

Run inside the Rust project root (`SINGULARITY\` in the AI Studio workspace, or repo root in standalone mode):

```powershell
cargo generate-lockfile
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo build --release --locked
Get-FileHash -Algorithm SHA256 target\release\singularity.exe
```
