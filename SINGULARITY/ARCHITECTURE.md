# ARCHITECTURE — SINGULARITY Slice 1

```text
  Owner / Agent HTTP Clients (127.0.0.1 only)      Owner / Agent CLI (`singularity`)
                     │                                     │
                     ▼                                     ▼
        ┌─────────────────────────┐          ┌──────────────────────────┐
        │   Axum HTTP Gateway     │          │ Offline Admin Commands   │
        │  Host loopback guard    │          │ (init, agent, permission,│
        │  Auth + Strict JSON     │          │  audit verify)           │
        └────────────┬────────────┘          └────────────┬─────────────┘
                     │                                    │ (requires stopped daemon
                     ▼                                    │  & InstanceMutex)
        ┌─────────────────────────┐                       ▼
        │  Deterministic Resolver │          ┌──────────────────────────┐
        │  & Policy Engine (v1)   │          │  InstanceMutex           │
        │  Path re-verify + Hash  │          │  Win32: Local\SINGULARITY│
        │  (outside SQLite tx)    │          │  Unix dev: flock         │
        └───────┬─────────┬───────┘          └──────────────────────────┘
                │         │
   (blocking    │         │ (bounded mpsc: 128)
    read-only)  │         │
                ▼         ▼
┌───────────────────┐  ┌────────────────────────────────────────────────┐
│ Read-Only SQLite  │  │ Single Writer Actor (dedicated blocking thread)│
│ query_only = ON   │  │ PRAGMA journal_mode=WAL; synchronous=FULL;     │
│ foreign_keys = ON │  │ foreign_keys=ON; busy_timeout=5000;            │
└───────────────────┘  │ Graceful drain & join before mutex release     │
                       └────────────────────────┬───────────────────────┘
                                                │
                                                ▼
                                   ┌─────────────────────────┐
                                   │ singularity.sqlite3 WAL │
                                   │ 7 app tables + chain    │
                                   └─────────────────────────┘
```

## Module Layout

- `src/config/mod.rs`: `D:\SINGULARITY` root, `singularity.sqlite3`, `SINGULARITY_ROOT`, limits, loopback guard, UUID v4 / resource / scope validation.
- `src/platform/mod.rs`: Thread-affine Win32 Named Mutex (`Local\SINGULARITY-<sha256_prefix>`), native Windows path canonicalization, reparse/junction/symlink (target + ancestors), hard-link, case-sensitivity, ADS, UNC, device, reserved DOS name, and trailing dot/space rejection.
- `src/database/mod.rs`: WAL writer & `query_only` reader, `integrity_check`, `foreign_key_check`, atomic migration runner with exact 7-table check inside the transaction, owner bootstrap, agent/permission mutations, printable-name checks, bounded Single Writer Actor.
- `src/audit/mod.rs`: Domain-separated (`SINGULARITY-AUDIT-V1\0`) canonical binary SHA-256 hash chain with checked `u32` lengths, append-inside-tx, full chain verification, bounded pagination.
- `src/authentication/mod.rs`: 256-bit CSPRNG token issuance, SHA-256 storage, constant-time compare, ASCII-graphic validation, zeroizing `SecretToken`, `SINGULARITY_TOKEN` reader.
- `src/authorization/mod.rs`: Default `DENY`, `OWNER` role guard, `DENY` overrides `ALLOW`, `type:name` / `*` scope engine.
- `src/integrity/mod.rs`: Streaming buffered SHA-256 hashing, pure-Rust passive PE32/PE32+ machine & `VS_FIXEDFILEINFO` (`dwStrucVersion == 0x00010000`) parser, bounded `pe_offset`/`num_rva`, conservative metadata conflict detection.
- `src/registry/mod.rs`: Atomic registration, deferred-FK supersession (no auth inheritance), identical re-registration dedup, explicit authorize/revoke, visibility-filtered listing.
- `src/resolver/`: Strict duplicate-key-rejecting canonical JSON (`canonical.rs`), compiled-in policy v1 (`policy.rs`), numeric version parser rejecting leading zeros (`version.rs`), two-stage resolver re-verifying canonical path identity before hashing and returning `existing_request_id` on concurrent duplicate rejections (`mod.rs`).
- `src/gateway/mod.rs`: All 8 `/api/v1` endpoints + loopback `Host` header middleware + sanitized 500 errors + body/concurrency/timeout bounds.
- `src/cli/mod.rs`: All 14 CLI commands, graceful `writer_join.join()` shutdown, hardened loopback HTTP/1.1 client (header injection guard, chunked transfer decoding, 30s timeout, 4 MiB response cap).
