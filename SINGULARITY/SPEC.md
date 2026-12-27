# SPEC — SINGULARITY Slice 1 (Deterministic Resource Registry)

## Scope

Slice 1 implements a local, deterministic registry and resolver for pre-installed executables (`runtime` and `tool`). Its **runtime** is fully offline (no cloud DB, AI API, or internet required). It does **not** install, download, uninstall, lease, or execute binaries.

## Locked Stack

- Rust `edition = "2021"` | MSRV `rust-version = "1.80"` (`Cargo.toml`) | pinned CI build toolchain `1.84.1` (`rust-toolchain.toml`, provisional — verification pending)
- `tokio`, `axum` 0.7, `rusqlite` 0.32 (`bundled` SQLite WAL), `serde`, `serde_json`, `sha2`, `uuid` v4, `getrandom`, `subtle`, `hex`, `clap` 4.5, `windows-sys` 0.59 (Windows only)
- Zero cloud databases, zero external AI/LLM APIs, zero network runtime calls. (First-time Cargo dependency acquisition requires internet or a local crate cache; see `BUILD-WINDOWS.md`.)

## Database Schema (Exactly 7 Application Tables)

1. `schema_migrations` — version, 32-byte SHA-256 checksum, `applied_at`
2. `agents` — `OWNER` / `AGENT`, 32-byte SHA-256 `token_hash`, `ACTIVE` / `DISABLED`
3. `resources` — `type` (`runtime` | `tool`), `name`, unique `(type, name)`
4. `resource_installations` — claimed version, architecture, `canonical_path`, `path_key`, `management_type`, 32-byte `baseline_hash`, `hash_scope='ENTRYPOINT_ONLY'`, `metadata_version`, `lifecycle_status`, `authorization_status`, deferred self-FK `superseded_by`
5. `permissions` — explicit `ALLOW`/`DENY` keyed by `(agent_id, capability, scope)`
6. `requests` — immutable decision records keyed by `(agent_id, idempotency_key)`
7. `audit_log` — append-only SHA-256 hash-chained log

Triggers enforce immutability (`audit_no_update`, `audit_no_delete`, `requests_no_update`, `requests_no_delete`). Partial unique index `ux_current_installation_path` allows at most one `CURRENT` row per `path_key`.

## HTTP API (`/api/v1`, bound strictly to `127.0.0.1`)

| Method | Path | Authorization |
|---|---|---|
| `GET` | `/health` | Public (`{"status":"ok"}` only when ready) |
| `POST` | `/api/v1/resolve` | `resource.resolve` |
| `GET` | `/api/v1/requests/:id` | Request owner or `OWNER` |
| `GET` | `/api/v1/resources` | `resource.resolve` |
| `POST` | `/api/v1/installations` | `OWNER` + `resource.register` |
| `POST` | `/api/v1/installations/:id/authorize` | `OWNER` + `resource.authorize` |
| `POST` | `/api/v1/installations/:id/revoke` | `OWNER` + `resource.authorize` |
| `GET` | `/api/v1/audit` | `OWNER` + `audit.read` |

## Compiled-In Policy v1

- Domain tags: `SINGULARITY-POLICY-V1\0`, `SINGULARITY-REQUEST-V1\0`, `SINGULARITY-AUDIT-V1\0`, `SINGULARITY-INSTANCE-MUTEX-V1\0`.
- Capabilities supported in Slice 1: `execute` only.
- Preferences supported: `managed_first` (default tie-breaker), `external_first`.
- Version grammar: numeric `major[.minor[.patch]][-prerelease]` (no leading zeros), operators `=`, `>`, `>=`, `<`, `<=` with comma-separated AND. Prereleases excluded unless explicitly requested.
- Unsupported syntax (`^`, `~`, `~=`, `==`, `!=`, `||`, `*`, `+build`, `!epoch`) returns `UNSUPPORTED_CONSTRAINT`. Malformed syntax returns `INVALID_CONSTRAINT`. Contradictory bounds return `CONSTRAINT_CONFLICT`.
- Ambiguity rule: equal top-ranked candidates always return `AMBIGUOUS_RESOURCE` even with identical hashes. UUIDs never pick winners.

## Scope Freeze

Forbidden in Slice 1: Slice 2, filesystem mutation engine, provisioning/downloading, uninstall/deletion, lease/session/TTL manager, AI administrator, MCP server, memory/skills/workflow engine, gaming mode, self-healing, product dashboard, Tauri app, Three.js visualizations.
