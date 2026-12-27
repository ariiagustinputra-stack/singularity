# TEST-REPORT — SINGULARITY Slice 1

## Build & Verification Environment

- OS: Linux x86_64 (`gvisor`)
- `rustc` / `cargo` / `rustfmt` / `clippy-driver`: **NOT INSTALLED**
- `x86_64-w64-mingw32-gcc`: **NOT INSTALLED**
- `sqlite3` CLI: **NOT INSTALLED**
- Python 3.11.2 / SQLite **3.40.1** (stdlib `sqlite3`): **AVAILABLE**
- `sha256sum`: **AVAILABLE**
- Windows 11 host & Kilo Code runtime: **NOT AVAILABLE**

## Native CI Run #3 Results (GitHub Actions `windows-latest`, Rust `1.84.1`)

| Gate | Command | Result |
|---|---|---|
| Format | `cargo fmt --all -- --check` | **`PASS`** (after applying official `rustfmt 1.84.1` patch) |
| Clippy | `cargo clippy --locked --all-targets --all-features -- -D warnings` | **`FAIL`** (`clap_builder-4.6.10/Cargo.toml`: `feature 'edition2024' is required` on Cargo `1.84.1`) |
| Tests | `cargo test --locked` | `NOT RUN` (blocked by Gate 2 failure) |
| Release Build | `cargo build --release --locked` | `NOT RUN` (blocked by Gate 2 failure) |

> **Toolchain updated to `1.99.0` (provisional):** Re-run CI after syncing `rust-toolchain.toml` and `windows-build.yml` (do NOT overwrite `SINGULARITY/Cargo.lock`). Clippy, compilation, and tests remain **UNVERIFIED**.

> **Important distinction:** Passing SQLite DDL checks below does **NOT** constitute passing Rust database integration tests (`cargo test --locked`).

## Executed Reproducible SQLite DDL Verification (`scripts/verify_sqlite.py`)

Command executed: `python3 SINGULARITY/scripts/verify_sqlite.py`
SQLite engine: **3.40.1** | Migration: `migrations/0001_initial.sql` (13 statements, SHA-256 `2c24be8d9b60a8d0efd522f8a2a574a83671b4c168d0f035215d2af783e19d4e`)

| Check ID | Procedure | Expected | Actual | Result |
|---|---|---|---|---|
| `SQL-01` | Apply migration 0001 in `BEGIN IMMEDIATE ... COMMIT` | Committed atomically | Committed cleanly | `PASS` |
| `SQL-02` | List non-`sqlite_*` tables from `sqlite_master` | Exact 7 tables | Exact 7 tables | `PASS` |
| `SQL-03` | Inspect `journal_mode`, `synchronous`, `foreign_keys` | `wal, 2, 1` | `wal, 2, 1` | `PASS` |
| `SQL-04` | Run `PRAGMA integrity_check;` | `['ok']` | `['ok']` | `PASS` |
| `SQL-05` | Run `PRAGMA foreign_key_check;` | `[]` | `[]` | `PASS` |
| `SQL-06` | Insert orphan `resource_installations.resource_id` | `IntegrityError` | `FOREIGN KEY constraint failed` | `PASS` |
| `SQL-07` | Insert duplicate `CURRENT` `path_key` | `IntegrityError` | `UNIQUE constraint failed: resource_installations.path_key` | `PASS` |
| `SQL-08` | Update `superseded_by = id` | `IntegrityError` | `CHECK constraint failed: superseded_by IS NULL OR superseded_by <> id` | `PASS` |
| `SQL-09` | Deferred-FK atomic supersession tx + `foreign_key_check` | Commit, `fkc=[]` | `committed, fkc=[]` | `PASS` |
| `SQL-10` | Insert non-`RESOLVED` request with `installation_id` | `IntegrityError` | `CHECK constraint failed` | `PASS` |
| `SQL-11` | `UPDATE` and `DELETE` on `requests` | Trigger abort on both | `'completed requests are immutable'` on both | `PASS` |
| `SQL-12` | `UPDATE` and `DELETE` on `audit_log` | Trigger abort on both | `'audit_log is append-only'` on both | `PASS` |
| `SQL-13` | `INSERT` on `mode=ro` + `query_only=ON` reader | `OperationalError` | `'attempt to write a readonly database'` | `PASS` |
| `SQL-14` | Force FK error on `audit_log` after `resources` insert & rollback | `count=0` | `count=0` | `PASS` |
| `SQL-15` | Verify stored `schema_migrations.checksum` equals file SHA-256 | Match | Match (`version=1, 2c24be8d9b60a8d0...`) | `PASS` |

**Total SQLite DDL checks:** **15** | **PASS:** **15** | **FAIL:** **0**

## Executed Workflow Invariant Verification (`scripts/verify_workflow_order.py`)

Command executed: `python3 SINGULARITY/scripts/verify_workflow_order.py`
Result: **ALL CHECKS PASSED (24/24)** (`workflow_dispatch`, `contents: read`, 5/5 actions pinned to 40-hex commit SHAs, explicit `rust-toolchain.toml` channel **`1.99.0`** provisional >= `1.85.0` Edition 2024, strict `--locked` gates, strict order `Finalize -> Status -> TEST-REPORT -> Zip -> Compare -> SHA256SUMS -> Upload`, zero post-checksum writes, zero circular ZIP self-reference, FIX-02 internal/external SHA-256 gate, **AUD-07** mandatory per-target discovery/execution, **AUD-08** dynamic CI `TEST-REPORT.txt`, **AUD-10** strict `discovered == executed + ignored` parity & zero-ignore mandatory gate).

> **Note:** This repository file (`TEST-REPORT.md`) is the **pre-CI historical baseline**. On GitHub Actions, `dist\TEST-REPORT.txt` is generated dynamically from actual CI test execution outputs (`AUD-08`).

## Static Source & Hygiene Checks

- **Rename cleanliness:** `0` stray active legacy references outside historical notes in `CHANGELOG.md` and `AUDIT-RESPONSE.md`.
- **Rust syntax bracket check (18 `.rs` files):** `18` checked, `0` unbalanced brackets (raw/byte-raw strings and comments handled properly). Does **NOT** prove compilation!
- **Dependency check (`Cargo.toml`):** Minimal runtime/dev crates; zero cloud/AI/HTTP-client crates; nested `[[test]]` targets `slice1_acceptance` and `windows_native` explicitly declared.

## Acceptance Test Totals (101)

- `PASS`: **10** (SQLite DDL only: `DB-001`, `DB-002`, `DB-003`, `DB-004`, `DB-007`, `DB-010`, `AUD-001`, `AUD-002`, `REG-007`, `REG-008`)
- `FAIL`: **0**
- `BLOCKED`: **85** (require `cargo`/`rustc`, Windows 11, or real Kilo Code)
- `NOT TESTED`: **6** (`INT-007`, `IDEM-005`, `RUN-001`, `RUN-002`, `RUN-007`, `RUN-011`)

## Final Status

**TOOLCHAIN COMPATIBILITY FIX — NATIVE CI VERIFICATION PENDING**
