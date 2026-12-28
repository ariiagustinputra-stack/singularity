# SINGULARITY — Universal System Manager (Slice 1)

**One core. Everything connected.**

SINGULARITY Slice 1 is a deterministic local resource registry and resolver written in **Rust** (`Tokio`, `Axum`, `rusqlite` / SQLite WAL, `SHA-256`, and native Win32 bindings via `windows-sys`) with **offline runtime** (no cloud DB, AI API, or internet needed after compilation). See `BUILD-WINDOWS.md` for build-time dependency acquisition and toolchain requirements.

Core permanent principle:

> **Agents do not manage infrastructure. Agents declare requirements. SINGULARITY manages infrastructure.**

## Technical Identity

- **Project**: SINGULARITY — Universal System Manager
- **Rust package / library / CLI**: `singularity`
- **Windows executable**: `singularity.exe`
- **Default Windows root**: `D:\SINGULARITY\` (overridable via `--root` or `SINGULARITY_ROOT`)
- **Database**: `D:\SINGULARITY\database\singularity.sqlite3`
- **Token env var**: `SINGULARITY_TOKEN`
- **Source archive**: `SINGULARITY-Source.zip`

- **Rust MSRV**: `1.80` (`Cargo.toml`) | **Pinned CI build toolchain**: `1.99.0` (`rust-toolchain.toml`, provisional — verification pending)

## Windows 11 x64

Slice 1 terverifikasi lokal pada Windows 11 x64. 101/101 kriteria lulus setelah migrasi yang disetujui Axell. Rust 27/27, SQLite 15/15, Friday Crew dan OpenCode masing-masing 3/3. Lihat TEST-REPORT.md dan FRIDAY-OPENCODE.md. Gunakan INSTALL.md untuk instalasi, konfigurasi dan pemecahan masalah. Jalankan py -3.12 scripts/verify_release.py <jalur-log-baru> dari direktori Cargo.toml dengan Rust 1.99.0, rustfmt, Clippy, MSVC dan SDK. Pertahankan Cargo.lock. Lihat CLEANUP.md untuk aset lama.

## Documentation Index

- `SPEC.md` — Slice 1 contract, schema, API, policy, and scope freeze
- `AGENTS.md` — Agent authority boundaries and operating rules
- `ARCHITECTURE.md` — System diagram, modules, concurrency, and SQLite layout
- `SECURITY.md` — Security model, hardening safeguards, and residual risks
- `AUDIT-RESPONSE.md` — Independent audit findings, confirmed fixes, and remaining blockers
- `ACCEPTANCE-TESTS.md` — Complete 101-item acceptance test matrix
- `TEST-REPORT.md` — Real executed verification outputs and honest BLOCKED statuses
- `BUILD-WINDOWS.md` — Lockfile bootstrap and Windows x64 build instructions
- `FRIDAY-OPENCODE.md` — Prosedur Friday Crew dan OpenCode
- `PROGRESS.md` / `HANDOVER.md` / `CHANGELOG.md` — Project continuity notes
