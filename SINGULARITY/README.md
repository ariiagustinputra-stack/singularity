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

## Quick Start (Windows 11 x64)

```powershell
# 1. Generate Cargo.lock (first time only — requires internet or local cache; or run bootstrap-lockfile.yml)
cargo generate-lockfile

# 2. Verify quality gates
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo build --release --locked

# 3. Initialize runtime dirs, SQLite schema, and first OWNER (prints token once)
.\target\release\singularity.exe --root D:\SINGULARITY init

# 4. Register agent & grant permission (offline, daemon stopped)
$env:SINGULARITY_TOKEN = "<OWNER_TOKEN>"
.\target\release\singularity.exe --root D:\SINGULARITY agent register --name kilo
.\target\release\singularity.exe --root D:\SINGULARITY permission grant --agent kilo --capability resource.resolve --scope runtime:python --effect ALLOW

# 5. Start daemon bound strictly to 127.0.0.1:47891
.\target\release\singularity.exe --root D:\SINGULARITY serve

# 6. Register and authorize an executable (separate terminal, OWNER token)
$env:SINGULARITY_TOKEN = "<OWNER_TOKEN>"
.\target\release\singularity.exe --root D:\SINGULARITY resource register --type runtime --name python --claimed-version 3.12.10 --path "C:\Path\To\python.exe" --management-type EXTERNAL
.\target\release\singularity.exe --root D:\SINGULARITY resource authorize --installation-id "<INSTALLATION_ID>"

# 7. Verify audit chain and status
.\target\release\singularity.exe --root D:\SINGULARITY audit verify
.\target\release\singularity.exe --root D:\SINGULARITY status
```

## Documentation Index

- `SPEC.md` — Slice 1 contract, schema, API, policy, and scope freeze
- `AGENTS.md` — Agent authority boundaries and operating rules
- `ARCHITECTURE.md` — System diagram, modules, concurrency, and SQLite layout
- `SECURITY.md` — Security model, hardening safeguards, and residual risks
- `AUDIT-RESPONSE.md` — Independent audit findings, confirmed fixes, and remaining blockers
- `ACCEPTANCE-TESTS.md` — Complete 101-item acceptance test matrix
- `TEST-REPORT.md` — Real executed verification outputs and honest BLOCKED statuses
- `BUILD-WINDOWS.md` — Lockfile bootstrap and Windows x64 build instructions
- `KILO-INTEGRATION.md` — Real Windows 11 Kilo Code integration procedure
- `PROGRESS.md` / `HANDOVER.md` / `CHANGELOG.md` — Project continuity notes

## Honest Status

**IMPLEMENTATION COMPLETE — NATIVE VERIFICATION PENDING** (`rustc`, `cargo`, Windows 11, and Kilo Code are unavailable in this Linux sandbox; no fake `Cargo.lock` or fake `singularity.exe` is included). See `TEST-REPORT.md` for reproducible SQLite DDL (15/15 PASS) and workflow invariant checks.
