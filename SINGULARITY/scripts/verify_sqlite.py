#!/usr/bin/env python3
"""Reproducible SQLite DDL verification script for SINGULARITY Slice 1.

Tests `migrations/0001_initial.sql` directly against the system Python sqlite3
engine. This verifies SQLite schema/DDL, PRAGMAs, CHECK constraints, partial
unique index, deferred FK supersession, immutability triggers, and transactional
rollback behavior.

NOTE: This does NOT replace Rust database integration testing (`cargo test --locked`).
"""
from __future__ import annotations

import hashlib
import pathlib
import sqlite3
import sys
import tempfile
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
MIGRATION_PATH = ROOT / "migrations" / "0001_initial.sql"
EXPECTED_TABLES = sorted([
    "agents",
    "audit_log",
    "permissions",
    "requests",
    "resource_installations",
    "resources",
    "schema_migrations",
])


def split_sql_statements(sql: str) -> list[str]:
    """Split SQL DDL accurately without breaking CREATE TRIGGER ... BEGIN ... END; blocks."""
    stmts: list[str] = []
    buf: list[str] = []
    in_trigger = False
    for line in sql.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("--"):
            continue
        upper = stripped.upper()
        if upper.startswith("CREATE TRIGGER"):
            in_trigger = True
        buf.append(line)
        if in_trigger:
            if upper.endswith("END;"):
                stmts.append("\n".join(buf))
                buf = []
                in_trigger = False
        elif stripped.endswith(";"):
            stmts.append("\n".join(buf))
            buf = []
    if buf:
        leftover = "\n".join(buf).strip()
        if leftover:
            stmts.append(leftover)
    return stmts


def main() -> int:
    sql = MIGRATION_PATH.read_text(encoding="utf-8")
    mig_checksum = hashlib.sha256(sql.encode("utf-8")).digest()
    stmts = split_sql_statements(sql)
    results: list[tuple[str, str, str, str]] = []

    def record(cid: str, ok: bool, expected: str, actual: str) -> None:
        status = "PASS" if ok else "FAIL"
        results.append((cid, status, expected, actual))
        print(f"[{status}] {cid}: expected={expected} | actual={actual}")

    print(f"SQLite version: {sqlite3.sqlite_version}")
    print(f"Migration file: {MIGRATION_PATH.relative_to(ROOT)} ({len(stmts)} statements)")
    print(f"Migration SHA-256: {mig_checksum.hex()}")
    print()

    with tempfile.TemporaryDirectory() as tmp:
        db_path = pathlib.Path(tmp) / "singularity.sqlite3"
        conn = sqlite3.connect(str(db_path), isolation_level=None)
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = FULL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")

        # SQL-01: Apply migration atomically inside BEGIN IMMEDIATE ... COMMIT
        try:
            conn.execute("BEGIN IMMEDIATE;")
            for s in stmts:
                conn.execute(s)
            conn.execute(
                "INSERT INTO schema_migrations (version, checksum, applied_at) VALUES (1, ?, 1700000000000)",
                (mig_checksum,),
            )
            conn.execute("COMMIT;")
            record("SQL-01", True, "migration 0001 commits atomically", "committed cleanly")
        except Exception as exc:
            conn.execute("ROLLBACK;")
            record("SQL-01", False, "migration 0001 commits atomically", repr(exc))
            return 1

        # SQL-02: Exact 7 application tables (no sqlite_* internals, no speculative tables)
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC"
            ).fetchall()
        ]
        record("SQL-02", tables == EXPECTED_TABLES, str(EXPECTED_TABLES), str(tables))

        # SQL-03: WAL mode, synchronous=FULL (2), foreign_keys=ON (1)
        jmode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        sync_val = conn.execute("PRAGMA synchronous;").fetchone()[0]
        fk_val = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        ok_pragma = str(jmode).lower() == "wal" and sync_val == 2 and fk_val == 1
        record("SQL-03", ok_pragma, "wal, synchronous=2, foreign_keys=1", f"{jmode}, synchronous={sync_val}, foreign_keys={fk_val}")

        # SQL-04: PRAGMA integrity_check == ok
        ic = [r[0] for r in conn.execute("PRAGMA integrity_check;").fetchall()]
        record("SQL-04", ic == ["ok"], "['ok']", str(ic))

        # SQL-05: PRAGMA foreign_key_check empty
        fkc = conn.execute("PRAGMA foreign_key_check;").fetchall()
        record("SQL-05", fkc == [], "[]", str(fkc))

        # SQL-06: Foreign key violation rejected on orphan resource_installations insert
        owner_id = str(uuid.uuid4())
        res_id = str(uuid.uuid4())
        zero32 = b"\x00" * 32
        one32 = b"\x01" * 32
        two32 = b"\x02" * 32
        conn.execute(
            "INSERT INTO agents (id, name, role, token_hash, status, created_at) VALUES (?, 'owner', 'OWNER', ?, 'ACTIVE', 1)",
            (owner_id, zero32),
        )
        conn.execute(
            "INSERT INTO resources (id, type, name, created_at) VALUES (?, 'runtime', 'python', 1)",
            (res_id,),
        )
        try:
            conn.execute(
                """INSERT INTO resource_installations (
                    id, resource_id, claimed_version, architecture, canonical_path, path_key,
                    management_type, baseline_hash, hash_scope, metadata_version,
                    registered_by, registered_at, lifecycle_status, lifecycle_changed_at,
                    authorization_status, superseded_by
                ) VALUES (?, 'orphan-res', '3.12.4', 'x86_64', 'D:\\py.exe', 'win:orphan',
                    'EXTERNAL', ?, 'ENTRYPOINT_ONLY', NULL, ?, 1, 'CURRENT', 1, 'UNAUTHORIZED', NULL)""",
                (str(uuid.uuid4()), one32, owner_id),
            )
            record("SQL-06", False, "IntegrityError on orphan FK", "insert succeeded")
        except sqlite3.IntegrityError as exc:
            record("SQL-06", True, "IntegrityError on orphan FK", f"IntegrityError: {exc}")

        # Seed valid installation row inst1
        inst1 = str(uuid.uuid4())
        inst2 = str(uuid.uuid4())
        conn.execute(
            """INSERT INTO resource_installations (
                id, resource_id, claimed_version, architecture, canonical_path, path_key,
                management_type, baseline_hash, hash_scope, metadata_version,
                registered_by, registered_at, lifecycle_status, lifecycle_changed_at,
                authorization_status, superseded_by
            ) VALUES (?, ?, '3.12.4', 'x86_64', 'D:\\tools\\python.exe', 'win:1:1:d:\\tools\\python.exe',
                'EXTERNAL', ?, 'ENTRYPOINT_ONLY', NULL, ?, 1, 'CURRENT', 1, 'AUTHORIZED', NULL)""",
            (inst1, res_id, one32, owner_id),
        )

        # SQL-07: Partial unique index ux_current_installation_path rejects duplicate CURRENT path_key
        try:
            conn.execute(
                """INSERT INTO resource_installations (
                    id, resource_id, claimed_version, architecture, canonical_path, path_key,
                    management_type, baseline_hash, hash_scope, metadata_version,
                    registered_by, registered_at, lifecycle_status, lifecycle_changed_at,
                    authorization_status, superseded_by
                ) VALUES (?, ?, '3.12.5', 'x86_64', 'D:\\tools\\python.exe', 'win:1:1:d:\\tools\\python.exe',
                    'EXTERNAL', ?, 'ENTRYPOINT_ONLY', NULL, ?, 2, 'CURRENT', 2, 'UNAUTHORIZED', NULL)""",
                (str(uuid.uuid4()), res_id, two32, owner_id),
            )
            record("SQL-07", False, "IntegrityError on duplicate CURRENT path_key", "insert succeeded")
        except sqlite3.IntegrityError as exc:
            record("SQL-07", True, "IntegrityError on duplicate CURRENT path_key", f"IntegrityError: {exc}")

        # SQL-08: Self-supersession CHECK rejects superseded_by = id
        try:
            conn.execute(
                "UPDATE resource_installations SET lifecycle_status='SUPERSEDED', superseded_by=? WHERE id=?",
                (inst1, inst1),
            )
            record("SQL-08", False, "IntegrityError on self-supersession", "update succeeded")
        except sqlite3.IntegrityError as exc:
            record("SQL-08", True, "IntegrityError on self-supersession", f"IntegrityError: {exc}")

        # SQL-09: Deferred FK allows atomic supersession (old -> SUPERSEDED pointing to new, then insert new)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                "UPDATE resource_installations SET lifecycle_status='SUPERSEDED', lifecycle_changed_at=3, superseded_by=? WHERE id=?",
                (inst2, inst1),
            )
            conn.execute(
                """INSERT INTO resource_installations (
                    id, resource_id, claimed_version, architecture, canonical_path, path_key,
                    management_type, baseline_hash, hash_scope, metadata_version,
                    registered_by, registered_at, lifecycle_status, lifecycle_changed_at,
                    authorization_status, superseded_by
                ) VALUES (?, ?, '3.12.10', 'x86_64', 'D:\\tools\\python.exe', 'win:1:1:d:\\tools\\python.exe',
                    'EXTERNAL', ?, 'ENTRYPOINT_ONLY', NULL, ?, 3, 'CURRENT', 3, 'UNAUTHORIZED', NULL)""",
                (inst2, res_id, two32, owner_id),
            )
            conn.execute("COMMIT;")
            fkc_after = conn.execute("PRAGMA foreign_key_check;").fetchall()
            record("SQL-09", fkc_after == [], "atomic commit + empty foreign_key_check", f"committed, fkc={fkc_after}")
        except Exception as exc:
            conn.execute("ROLLBACK;")
            record("SQL-09", False, "atomic commit + empty foreign_key_check", repr(exc))

        # SQL-10: Non-RESOLVED CHECK rejects installation_id or checked_at on non-RESOLVED request
        try:
            conn.execute(
                """INSERT INTO requests (
                    id, agent_id, idempotency_key, payload_hash, payload, decision,
                    installation_id, decision_snapshot, policy_version, policy_hash, checked_at, created_at
                ) VALUES (?, ?, 'bad-non-res', ?, '{}', 'DENIED', ?, '{}', 1, ?, 1, 1)""",
                (str(uuid.uuid4()), owner_id, one32, inst2, two32),
            )
            record("SQL-10", False, "IntegrityError on non-RESOLVED with installation_id", "insert succeeded")
        except sqlite3.IntegrityError as exc:
            record("SQL-10", True, "IntegrityError on non-RESOLVED with installation_id", f"IntegrityError: {exc}")

        # Seed valid RESOLVED request
        req_id = str(uuid.uuid4())
        conn.execute(
            """INSERT INTO requests (
                id, agent_id, idempotency_key, payload_hash, payload, decision,
                installation_id, decision_snapshot, policy_version, policy_hash, checked_at, created_at
            ) VALUES (?, ?, 'ok-res', ?, '{}', 'RESOLVED', ?, '{}', 1, ?, 10, 10)""",
            (req_id, owner_id, one32, inst2, two32),
        )

        # SQL-11: requests_no_update and requests_no_delete triggers block mutation
        upd_err = del_err = ""
        try:
            conn.execute("UPDATE requests SET decision='DENIED' WHERE id=?", (req_id,))
        except sqlite3.IntegrityError as exc:
            upd_err = str(exc)
        try:
            conn.execute("DELETE FROM requests WHERE id=?", (req_id,))
        except sqlite3.IntegrityError as exc:
            del_err = str(exc)
        ok_req_trig = bool(upd_err) and bool(del_err)
        record("SQL-11", ok_req_trig, "UPDATE and DELETE aborted by trigger", f"upd={upd_err!r}, del={del_err!r}")

        # SQL-12: audit_no_update and audit_no_delete triggers block mutation
        conn.execute(
            "INSERT INTO audit_log (actor_id, action, payload, prev_hash, hash, created_at) VALUES (?, 'test', '{}', ?, ?, 10)",
            (owner_id, zero32, one32),
        )
        a_upd = a_del = ""
        try:
            conn.execute("UPDATE audit_log SET action='tamper' WHERE sequence=1")
        except sqlite3.IntegrityError as exc:
            a_upd = str(exc)
        try:
            conn.execute("DELETE FROM audit_log WHERE sequence=1")
        except sqlite3.IntegrityError as exc:
            a_del = str(exc)
        ok_aud_trig = bool(a_upd) and bool(a_del)
        record("SQL-12", ok_aud_trig, "UPDATE and DELETE aborted by trigger", f"upd={a_upd!r}, del={a_del!r}")

        # SQL-13: PRAGMA query_only=ON blocks writes on reader connection
        reader = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, isolation_level=None)
        reader.execute("PRAGMA foreign_keys = ON;")
        reader.execute("PRAGMA query_only = ON;")
        try:
            reader.execute(
                "INSERT INTO resources (id, type, name, created_at) VALUES (?, 'tool', 'bad', 1)",
                (str(uuid.uuid4()),),
            )
            record("SQL-13", False, "OperationalError on reader write", "insert succeeded")
        except sqlite3.OperationalError as exc:
            record("SQL-13", True, "OperationalError on reader write", f"OperationalError: {exc}")
        finally:
            reader.close()

        # SQL-14: Audit failure inside transaction rolls back preceding mutation
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                "INSERT INTO resources (id, type, name, created_at) VALUES (?, 'tool', 'rollback-me', 11)",
                (str(uuid.uuid4()),),
            )
            # Trigger FK failure on audit_log.actor_id
            conn.execute(
                "INSERT INTO audit_log (actor_id, action, payload, prev_hash, hash, created_at) VALUES ('missing-actor', 'test', '{}', ?, ?, 11)",
                (one32, two32),
            )
            conn.execute("COMMIT;")
        except sqlite3.IntegrityError:
            conn.execute("ROLLBACK;")
        cnt = conn.execute("SELECT COUNT(*) FROM resources WHERE name='rollback-me'").fetchone()[0]
        record("SQL-14", cnt == 0, "count=0 after rollback", f"count={cnt}")

        # SQL-15: Migration consistency check (stored checksum matches file SHA-256)
        row = conn.execute("SELECT version, checksum FROM schema_migrations WHERE version=1").fetchone()
        ok_mig = row is not None and row[0] == 1 and row[1] == mig_checksum
        record("SQL-15", ok_mig, f"version=1, sha256={mig_checksum.hex()[:16]}...", f"version={row[0] if row else None}, sha256={row[1].hex()[:16] if row else None}...")

        conn.close()

    passed = sum(1 for _, s, _, _ in results if s == "PASS")
    failed = sum(1 for _, s, _, _ in results if s == "FAIL")
    print(f"\nTotal SQLite DDL checks: {len(results)} | PASS: {passed} | FAIL: {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
