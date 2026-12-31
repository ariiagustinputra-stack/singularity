use crate::memory::storage::service_store as store;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use tokio::sync::{mpsc, oneshot};

use crate::audit::{append_audit_in_tx, verify_audit_chain, AuditVerificationReport};
use crate::authentication::{hash_token, owner_exists, AgentRole, AgentStatus, SecretToken};
use crate::authorization::{Capability, PermissionEffect};
use crate::config::{new_uuid_v4, now_unix_ms, validate_scope};
use crate::registry::{
    authorize_installation_in_tx, register_installation_in_tx, revoke_installation_in_tx,
    RegisterInstallationInput, RegisterInstallationOutcome,
};
use crate::resolver::{commit_resolution_in_tx, CommitResolutionInput, CommitResolutionOutcome};

pub(crate) mod memory_schema;
#[cfg(test)]
pub(crate) use memory_schema::crash_at;
pub use memory_schema::upgrade_service;
pub use memory_schema::{activate_memory, backup_memory, reconcile_memory, restore_quarantined};
pub(crate) use memory_schema::{commit_memory, seal, verify_state};
pub const MIGRATION_0001_VERSION: i64 = 1;
pub const MIGRATION_0001_SQL: &str = include_str!("../../migrations/0001_initial.sql");

pub const EXPECTED_APP_TABLES: [&str; 7] = [
    "agents",
    "audit_log",
    "permissions",
    "requests",
    "resource_installations",
    "resources",
    "schema_migrations",
];

#[derive(Debug, Clone)]
pub struct DatabaseError(pub String);

impl fmt::Display for DatabaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for DatabaseError {}

pub fn migration_0001_checksum() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MIGRATION_0001_SQL.replace("\r\n", "\n").as_bytes());
    hasher.finalize().into()
}

/// Applies required connection-specific PRAGMAs to a writer connection.
pub fn configure_writer_connection(conn: &Connection) -> Result<(), DatabaseError> {
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
        .map_err(|e| DatabaseError(format!("failed to enable WAL mode: {e}")))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(DatabaseError(format!(
            "SQLite refused WAL journal mode (got '{mode}')"
        )));
    }
    conn.pragma_update(None, "recursive_triggers", "ON")?;
    conn.pragma_update(None, "synchronous", "FULL")
        .map_err(|e| DatabaseError(format!("failed to set synchronous=FULL: {e}")))?;
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(|e| DatabaseError(format!("failed to enable foreign_keys: {e}")))?;
    conn.pragma_update(None, "busy_timeout", 5000)
        .map_err(|e| DatabaseError(format!("failed to set busy_timeout: {e}")))?;
    Ok(())
}

/// Applies required connection-specific PRAGMAs to a read-only connection.
pub fn configure_reader_connection(conn: &Connection) -> Result<(), DatabaseError> {
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(|e| DatabaseError(format!("failed to enable foreign_keys on reader: {e}")))?;
    conn.pragma_update(None, "busy_timeout", 5000)
        .map_err(|e| DatabaseError(format!("failed to set busy_timeout on reader: {e}")))?;
    conn.pragma_update(None, "query_only", "ON")
        .map_err(|e| DatabaseError(format!("failed to enable query_only on reader: {e}")))?;
    Ok(())
}

pub fn open_writer_connection(db_path: &Path) -> Result<Connection, DatabaseError> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
    )
    .map_err(|e| DatabaseError(format!("failed to open writer database: {e}")))?;
    configure_writer_connection(&conn)?;
    Ok(conn)
}

pub fn open_reader_connection(db_path: &Path) -> Result<Connection, DatabaseError> {
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| DatabaseError(format!("failed to open reader database: {e}")))?;
    configure_reader_connection(&conn)?;
    Ok(conn)
}

/// Runs `PRAGMA integrity_check` and rejects any result other than `ok`.
pub fn run_integrity_check(conn: &Connection) -> Result<(), DatabaseError> {
    let mut stmt = conn
        .prepare("PRAGMA integrity_check;")
        .map_err(|e| DatabaseError(format!("failed to run integrity_check: {e}")))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| DatabaseError(format!("failed to read integrity_check rows: {e}")))?;
    let mut messages = Vec::new();
    for r in rows {
        messages.push(r.map_err(|e| DatabaseError(e.to_string()))?);
    }
    if messages.len() == 1 && messages[0].eq_ignore_ascii_case("ok") {
        Ok(())
    } else {
        Err(DatabaseError(format!(
            "database integrity_check failed: {}",
            messages.join("; ")
        )))
    }
}

/// Runs `PRAGMA foreign_key_check` and rejects any violation.
pub fn run_foreign_key_check(conn: &Connection) -> Result<(), DatabaseError> {
    let mut stmt = conn
        .prepare("PRAGMA foreign_key_check;")
        .map_err(|e| DatabaseError(format!("failed to run foreign_key_check: {e}")))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| DatabaseError(format!("failed to read foreign_key_check: {e}")))?;
    if let Some(row) = rows
        .next()
        .map_err(|e| DatabaseError(format!("foreign_key_check iteration error: {e}")))?
    {
        let table: String = row.get(0).unwrap_or_default();
        let rowid: i64 = row.get(1).unwrap_or_default();
        let parent: String = row.get(2).unwrap_or_default();
        return Err(DatabaseError(format!(
            "foreign key inconsistency detected: table={table}, rowid={rowid}, parent={parent}"
        )));
    }
    Ok(())
}

/// Returns the sorted set of application table names (excluding internal `sqlite_*` tables).
pub fn list_application_tables(conn: &Connection) -> Result<BTreeSet<String>, DatabaseError> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master
             WHERE type = 'table' AND name NOT GLOB 'sqlite_*'
             ORDER BY name ASC",
        )
        .map_err(|e| DatabaseError(format!("failed to inspect sqlite_master: {e}")))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| DatabaseError(format!("failed to read tables: {e}")))?;
    let mut out = BTreeSet::new();
    for r in rows {
        out.insert(r.map_err(|e| DatabaseError(e.to_string()))?);
    }
    Ok(out)
}

pub fn verify_exact_application_tables(conn: &Connection) -> Result<(), DatabaseError> {
    let actual = list_application_tables(conn)?;
    let expected: BTreeSet<String> = EXPECTED_APP_TABLES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if actual != expected {
        return Err(DatabaseError(format!(
            "application table set mismatch: expected {expected:?}, found {actual:?}"
        )));
    }
    Ok(())
}

// Compare the live DDL with SQLite's own representation of the pinned migration.
fn verify_schema(conn: &Connection) -> Result<(), DatabaseError> {
    fn definitions(db: &Connection) -> rusqlite::Result<Vec<String>> {
        let mut stmt = db.prepare(
            "SELECT sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY type, name",
        )?;
        let rows = stmt.query_map([], |row| Ok(row.get::<_, String>(0)?.replace("\r\n", "\n")))?;
        rows.collect()
    }
    let inspect =
        |err: rusqlite::Error| DatabaseError(format!("schema verification failed: {err}"));
    let reference = Connection::open_in_memory().map_err(inspect)?;
    reference
        .execute_batch(MIGRATION_0001_SQL)
        .map_err(inspect)?;
    let versions: i64 = conn
        .query_row("SELECT count(*) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .map_err(inspect)?;
    match versions {
        1 => verify_exact_application_tables(conn)?,
        2 | 3 => {
            reference
                .execute_batch(memory_schema::SQL)
                .map_err(inspect)?;
            memory_schema::verify_version(conn)?;
            if versions == 3 {
                reference.execute_batch(memory_schema::V3)?;
                memory_schema::check_manifest(conn)?;
            }
        }
        _ => return Err(DatabaseError("unknown migration history".into())),
    }
    if definitions(conn).map_err(inspect)? != definitions(&reference).map_err(inspect)? {
        return Err(DatabaseError(
            "live schema differs from pinned migrations".into(),
        ));
    }
    Ok(())
}

/// Applies pending migration 0001 atomically or validates checksum if already applied.
/// Never performs destructive recovery or drops existing tables.
pub fn apply_or_verify_migrations(conn: &mut Connection) -> Result<(), DatabaseError> {
    let expected_checksum = migration_0001_checksum();

    let has_migrations_table: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| DatabaseError(format!("failed to check schema_migrations: {e}")))?;

    if has_migrations_table.is_some() {
        let existing: Option<Vec<u8>> = conn
            .query_row(
                "SELECT checksum FROM schema_migrations WHERE version = ?1",
                params![MIGRATION_0001_VERSION],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| DatabaseError(format!("failed to read migration checksum: {e}")))?;

        match existing {
            Some(stored) => {
                let stored_arr: [u8; 32] = stored.try_into().map_err(|_| {
                    DatabaseError("stored migration checksum is not 32 bytes".to_string())
                })?;
                // Earlier Windows checkouts embedded CRLF via include_str!.
                let legacy = MIGRATION_0001_SQL
                    .replace("\r\n", "\n")
                    .replace('\n', "\r\n");
                let legacy_checksum: [u8; 32] = Sha256::digest(legacy.as_bytes()).into();
                if stored_arr != expected_checksum && stored_arr != legacy_checksum {
                    return Err(DatabaseError(format!(
                        "migration {} checksum mismatch: refusing startup",
                        MIGRATION_0001_VERSION
                    )));
                }
                verify_schema(conn)?;
                return Ok(());
            }
            None => {
                return Err(DatabaseError(
                    "schema_migrations exists without version 1; refusing destructive recovery"
                        .to_string(),
                ));
            }
        }
    }

    // Refuse to initialize over an existing non-empty unknown database.
    let existing_tables = list_application_tables(conn)?;
    if !existing_tables.is_empty() {
        return Err(DatabaseError(format!(
            "database contains unexpected tables without schema_migrations: {existing_tables:?}"
        )));
    }

    // Apply migration 0001 and record checksum inside a single atomic transaction.
    // Note: WAL journal_mode was already configured outside this transaction.
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| DatabaseError(format!("failed to begin migration transaction: {e}")))?;

    tx.execute_batch(MIGRATION_0001_SQL)
        .map_err(|e| DatabaseError(format!("failed to execute migration 0001: {e}")))?;

    let applied_at = now_unix_ms();
    tx.execute(
        "INSERT INTO schema_migrations (version, checksum, applied_at) VALUES (?1, ?2, ?3)",
        params![
            MIGRATION_0001_VERSION,
            expected_checksum.as_slice(),
            applied_at
        ],
    )
    .map_err(|e| DatabaseError(format!("failed to record migration 0001: {e}")))?;

    verify_schema(&tx)?;

    tx.commit()
        .map_err(|e| DatabaseError(format!("failed to commit migration 0001: {e}")))?;

    Ok(())
}

/// Runs the complete startup database verification sequence:
/// integrity check -> migrations -> foreign_key_check -> audit chain verification.
pub fn open_and_verify_database(
    db_path: &Path,
) -> Result<(Connection, AuditVerificationReport), DatabaseError> {
    memory_schema::preflight(db_path)?;
    let mut conn = open_writer_connection(db_path)?;
    run_integrity_check(&conn)?;
    apply_or_verify_migrations(&mut conn)?;
    run_foreign_key_check(&conn)?;
    let report = verify_audit_chain(&conn)
        .map_err(|e| DatabaseError(format!("audit chain verification failed: {e}")))?;
    memory_schema::check_startup(&conn)?;
    Ok((conn, report))
}

/// Bootstraps the first OWNER agent atomically with all administrative permissions on `*`.
/// Refuses to create a second OWNER silently.
pub fn bootstrap_owner(
    conn: &mut Connection,
    owner_name: &str,
) -> Result<(String, SecretToken), DatabaseError> {
    let trimmed = owner_name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
        return Err(DatabaseError(
            "owner name must be 1..=64 printable characters".to_string(),
        ));
    }
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| DatabaseError(format!("failed to begin bootstrap tx: {e}")))?;

    if owner_exists(&tx).map_err(|e| DatabaseError(e.to_string()))? {
        return Err(DatabaseError(
            "an OWNER agent already exists; refusing to create a second owner".to_string(),
        ));
    }

    let owner_id = new_uuid_v4();
    let token = SecretToken::generate().map_err(|e| DatabaseError(e.to_string()))?;
    let token_hash = token.sha256();
    let now = now_unix_ms();

    tx.execute(
        "INSERT INTO agents (id, name, role, token_hash, status, created_at)
         VALUES (?1, ?2, 'OWNER', ?3, 'ACTIVE', ?4)",
        params![owner_id, trimmed, token_hash.as_slice(), now],
    )
    .map_err(|e| DatabaseError(format!("failed to create owner agent: {e}")))?;

    for cap in Capability::ALL {
        let perm_id = new_uuid_v4();
        tx.execute(
            "INSERT INTO permissions (id, agent_id, capability, scope, effect, created_at)
             VALUES (?1, ?2, ?3, '*', 'ALLOW', ?4)",
            params![perm_id, owner_id, cap.as_str(), now],
        )
        .map_err(|e| DatabaseError(format!("failed to grant owner permission: {e}")))?;
    }

    append_audit_in_tx(
        &tx,
        Some(&owner_id),
        "owner.bootstrapped",
        &serde_json::json!({
            "owner_id": owner_id,
            "name": trimmed,
            "role": "OWNER",
            "token_hash_recorded": true
        }),
        now,
    )
    .map_err(|e| DatabaseError(format!("audit error during bootstrap: {e}")))?;

    tx.commit()
        .map_err(|e| DatabaseError(format!("failed to commit owner bootstrap: {e}")))?;

    Ok((owner_id, token))
}

// Older databases may contain an agent named after another agent's UUID.
fn reject_ambiguous_agent(conn: &Connection, selector: &str) -> Result<(), DatabaseError> {
    let count: i64 = conn
        .query_row(
            "SELECT count(*) FROM agents WHERE id = ?1 OR name = ?1",
            [selector],
            |row| row.get(0),
        )
        .map_err(|e| DatabaseError(e.to_string()))?;
    if count > 1 {
        return Err(DatabaseError("ambiguous agent name or ID".into()));
    }
    Ok(())
}

pub fn register_agent(
    conn: &mut Connection,
    actor_id: &str,
    name: &str,
    role: AgentRole,
) -> Result<(String, SecretToken), DatabaseError> {
    if role == AgentRole::Owner {
        return Err(DatabaseError(
            "cannot register an additional OWNER via agent registration".to_string(),
        ));
    }
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
        return Err(DatabaseError(
            "agent name must be 1..=64 printable characters".to_string(),
        ));
    }
    let agent_id = new_uuid_v4();
    let token = SecretToken::generate().map_err(|e| DatabaseError(e.to_string()))?;
    let token_hash = token.sha256();
    let now = now_unix_ms();

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| DatabaseError(e.to_string()))?;

    let collision: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM agents WHERE id = ?1 OR name = ?2)",
            params![trimmed, agent_id],
            |row| row.get(0),
        )
        .map_err(|e| DatabaseError(e.to_string()))?;
    if collision {
        return Err(DatabaseError(
            "agent name and ID must be unambiguous".into(),
        ));
    }

    tx.execute(
        "INSERT INTO agents (id, name, role, token_hash, status, created_at)
         VALUES (?1, ?2, ?3, ?4, 'ACTIVE', ?5)",
        params![agent_id, trimmed, role.as_str(), token_hash.as_slice(), now],
    )
    .map_err(|e| DatabaseError(format!("failed to register agent: {e}")))?;

    append_audit_in_tx(
        &tx,
        Some(actor_id),
        "agent.registered",
        &serde_json::json!({
            "agent_id": agent_id,
            "name": trimmed,
            "role": role.as_str()
        }),
        now,
    )
    .map_err(|e| DatabaseError(e.to_string()))?;

    append_audit_in_tx(
        &tx,
        Some(actor_id),
        "agent.token_issued",
        &serde_json::json!({
            "agent_id": agent_id,
            "reason": "initial_registration"
        }),
        now,
    )
    .map_err(|e| DatabaseError(e.to_string()))?;

    tx.commit()
        .map_err(|e| DatabaseError(format!("failed to commit agent registration: {e}")))?;

    Ok((agent_id, token))
}

pub fn rotate_agent_token(
    conn: &mut Connection,
    actor_id: &str,
    agent_name_or_id: &str,
) -> Result<(String, SecretToken), DatabaseError> {
    let token = SecretToken::generate().map_err(|e| DatabaseError(e.to_string()))?;
    let new_hash = token.sha256();
    let now = now_unix_ms();

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| DatabaseError(e.to_string()))?;

    reject_ambiguous_agent(&tx, agent_name_or_id)?;
    let target: Option<(String, String)> = tx
        .query_row(
            "SELECT id, name FROM agents WHERE id = ?1 OR name = ?1",
            params![agent_name_or_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| DatabaseError(e.to_string()))?;

    let Some((target_id, target_name)) = target else {
        return Err(DatabaseError(format!(
            "agent '{agent_name_or_id}' not found"
        )));
    };

    tx.execute(
        "UPDATE agents SET token_hash = ?1 WHERE id = ?2",
        params![new_hash.as_slice(), target_id],
    )
    .map_err(|e| DatabaseError(format!("failed to rotate token: {e}")))?;

    append_audit_in_tx(
        &tx,
        Some(actor_id),
        "agent.token_rotated",
        &serde_json::json!({
            "agent_id": target_id,
            "name": target_name
        }),
        now,
    )
    .map_err(|e| DatabaseError(e.to_string()))?;

    memory_schema::commit_identity_change(tx, actor_id, &target_id)?;

    Ok((target_id, token))
}

pub fn disable_agent(
    conn: &mut Connection,
    actor_id: &str,
    agent_name_or_id: &str,
) -> Result<String, DatabaseError> {
    let now = now_unix_ms();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| DatabaseError(e.to_string()))?;

    reject_ambiguous_agent(&tx, agent_name_or_id)?;
    let target: Option<(String, String, String)> = tx
        .query_row(
            "SELECT id, name, role FROM agents WHERE id = ?1 OR name = ?1",
            params![agent_name_or_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| DatabaseError(e.to_string()))?;

    let Some((target_id, target_name, role_str)) = target else {
        return Err(DatabaseError(format!(
            "agent '{agent_name_or_id}' not found"
        )));
    };

    if role_str == AgentRole::Owner.as_str() {
        return Err(DatabaseError(
            "refusing to disable the OWNER agent".to_string(),
        ));
    }

    tx.execute(
        "UPDATE agents SET status = ?1 WHERE id = ?2",
        params![AgentStatus::Disabled.as_str(), target_id],
    )
    .map_err(|e| DatabaseError(format!("failed to disable agent: {e}")))?;

    append_audit_in_tx(
        &tx,
        Some(actor_id),
        "agent.disabled",
        &serde_json::json!({
            "agent_id": target_id,
            "name": target_name
        }),
        now,
    )
    .map_err(|e| DatabaseError(e.to_string()))?;

    memory_schema::commit_identity_change(tx, actor_id, &target_id)?;

    Ok(target_id)
}

pub fn set_permission(
    conn: &mut Connection,
    actor_id: &str,
    agent_name_or_id: &str,
    capability: Capability,
    scope: &str,
    effect: PermissionEffect,
) -> Result<String, DatabaseError> {
    validate_scope(scope).map_err(|e| DatabaseError(e.to_string()))?;
    let now = now_unix_ms();

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| DatabaseError(e.to_string()))?;

    reject_ambiguous_agent(&tx, agent_name_or_id)?;
    let target: Option<(String, String, String)> = tx
        .query_row(
            "SELECT id, name, role FROM agents WHERE id = ?1 OR name = ?1",
            params![agent_name_or_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| DatabaseError(e.to_string()))?;

    let Some((target_id, target_name, role_str)) = target else {
        return Err(DatabaseError(format!(
            "agent '{agent_name_or_id}' not found"
        )));
    };

    if capability.requires_owner() && role_str != AgentRole::Owner.as_str() {
        return Err(DatabaseError(format!(
            "capability '{}' may only be granted to OWNER",
            capability.as_str()
        )));
    }

    let existing_id: Option<String> = tx
        .query_row(
            "SELECT id FROM permissions
             WHERE agent_id = ?1 AND capability = ?2 AND scope = ?3",
            params![target_id, capability.as_str(), scope],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| DatabaseError(e.to_string()))?;

    let perm_id = match existing_id {
        Some(id) => {
            tx.execute(
                "UPDATE permissions SET effect = ?1 WHERE id = ?2",
                params![effect.as_str(), id],
            )
            .map_err(|e| DatabaseError(format!("failed to update permission: {e}")))?;
            id
        }
        None => {
            let id = new_uuid_v4();
            tx.execute(
                "INSERT INTO permissions (id, agent_id, capability, scope, effect, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    id,
                    target_id,
                    capability.as_str(),
                    scope,
                    effect.as_str(),
                    now
                ],
            )
            .map_err(|e| DatabaseError(format!("failed to insert permission: {e}")))?;
            id
        }
    };

    let action = match effect {
        PermissionEffect::Allow => "permission.granted",
        PermissionEffect::Deny => "permission.denied_rule_set",
    };
    append_audit_in_tx(
        &tx,
        Some(actor_id),
        action,
        &serde_json::json!({
            "permission_id": perm_id,
            "agent_id": target_id,
            "agent_name": target_name,
            "capability": capability.as_str(),
            "scope": scope,
            "effect": effect.as_str()
        }),
        now,
    )
    .map_err(|e| DatabaseError(e.to_string()))?;

    tx.commit()
        .map_err(|e| DatabaseError(format!("failed to commit permission change: {e}")))?;

    Ok(perm_id)
}

pub fn revoke_permission(
    conn: &mut Connection,
    actor_id: &str,
    agent_name_or_id: &str,
    capability: Capability,
    scope: &str,
) -> Result<bool, DatabaseError> {
    validate_scope(scope).map_err(|e| DatabaseError(e.to_string()))?;
    let now = now_unix_ms();

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| DatabaseError(e.to_string()))?;

    reject_ambiguous_agent(&tx, agent_name_or_id)?;
    let target: Option<(String, String)> = tx
        .query_row(
            "SELECT id, name FROM agents WHERE id = ?1 OR name = ?1",
            params![agent_name_or_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| DatabaseError(e.to_string()))?;

    let Some((target_id, target_name)) = target else {
        return Err(DatabaseError(format!(
            "agent '{agent_name_or_id}' not found"
        )));
    };

    let deleted = tx
        .execute(
            "DELETE FROM permissions WHERE agent_id = ?1 AND capability = ?2 AND scope = ?3",
            params![target_id, capability.as_str(), scope],
        )
        .map_err(|e| DatabaseError(format!("failed to revoke permission: {e}")))?;

    if deleted > 0 {
        append_audit_in_tx(
            &tx,
            Some(actor_id),
            "permission.revoked",
            &serde_json::json!({
                "agent_id": target_id,
                "agent_name": target_name,
                "capability": capability.as_str(),
                "scope": scope
            }),
            now,
        )
        .map_err(|e| DatabaseError(e.to_string()))?;
    }

    tx.commit()
        .map_err(|e| DatabaseError(format!("failed to commit permission revocation: {e}")))?;

    Ok(deleted > 0)
}

/// Helper used by tests and diagnostics to hash arbitrary token strings safely.
pub fn compute_token_hash(raw: &str) -> [u8; 32] {
    hash_token(raw)
}

/// Commands executed sequentially by the dedicated Single Writer Actor thread.
pub enum WriteCommand {
    #[cfg(test)]
    Inject(fn(&mut Connection), oneshot::Sender<()>),
    MemoryDenied(i64),
    Lookup {
        op: Box<store::QueryCommand>,
        reply: oneshot::Sender<Result<store::Envelope, crate::memory::service::Error>>,
    },
    Envelope {
        op: Box<store::Command>,
        reply: oneshot::Sender<std::result::Result<store::Envelope, crate::memory::service::Error>>,
    },
    Service {
        op: Box<crate::memory::storage::service_store::Command>,
        reply:
            oneshot::Sender<Result<crate::memory::storage::service_store::Receipt, DatabaseError>>,
    },
    Memory {
        op: Box<crate::memory::storage::Operation>,
        reply: oneshot::Sender<Result<crate::memory::storage::Outcome, DatabaseError>>,
    },
    RegisterInstallation {
        input: RegisterInstallationInput,
        reply: oneshot::Sender<Result<RegisterInstallationOutcome, DatabaseError>>,
    },
    AuthorizeInstallation {
        actor_id: String,
        installation_id: String,
        reply: oneshot::Sender<Result<(), DatabaseError>>,
    },
    RevokeInstallation {
        actor_id: String,
        installation_id: String,
        reply: oneshot::Sender<Result<(), DatabaseError>>,
    },
    CommitResolution {
        input: CommitResolutionInput,
        reply: oneshot::Sender<Result<CommitResolutionOutcome, DatabaseError>>,
    },
    RecordAuditEvent {
        actor_id: Option<String>,
        action: String,
        payload: serde_json::Value,
        reply: oneshot::Sender<Result<i64, DatabaseError>>,
    },
}

/// Handle to the Single Writer Actor running on a dedicated OS blocking thread.
/// Axum handlers send commands through a bounded channel and never call rusqlite directly.
#[derive(Clone)]
pub struct WriterHandle {
    tx: mpsc::Sender<WriteCommand>,
    pub(crate) session: uuid::Uuid,
    pub(crate) owner_prompts: bool,
    pub(crate) clock: std::sync::Arc<crate::memory::service::clock::InstanceClock>,
    pub(crate) admission: std::sync::Arc<tokio::sync::Semaphore>,
    db_path: PathBuf,
}

/// Offline transport has no database handle. Keep the instance mutex until
/// the last queued operation finishes, including cancellation and early return.
pub(crate) struct OfflineSession {
    worker: Option<(WriterHandle, std::thread::JoinHandle<()>)>,
    _lock: crate::platform::InstanceMutex,
}
impl OfflineSession {
    pub(crate) fn acquire(
        config: &crate::config::AppConfig,
        owner_prompts: bool,
    ) -> Result<Self, crate::memory::service::Error> {
        use crate::memory::service::Error;
        let lock = crate::platform::InstanceMutex::try_acquire(&config.root_dir)
            .map_err(|_| Error::WriterBusy)?;
        let path = config.database_path();
        if !path.is_file() {
            return Err(Error::NotReady);
        }
        let (db, _) = open_and_verify_database(&path).map_err(|_| Error::NotReady)?;
        let mut worker = WriterHandle::spawn(db, path, config.writer_queue_capacity)
            .map_err(|_| Error::NotReady)?;
        worker.0.owner_prompts = owner_prompts;
        Ok(Self {
            worker: Some(worker),
            _lock: lock,
        })
    }
    pub(crate) fn writer(&self) -> &WriterHandle {
        &self.worker.as_ref().expect("active offline session").0
    }
    fn drain(&mut self) -> Result<(), crate::memory::service::Error> {
        if let Some((writer, join)) = self.worker.take() {
            drop(writer);
            join.join()
                .map_err(|_| crate::memory::service::Error::NotReady)?;
        }
        Ok(())
    }
    pub(crate) fn close(mut self) -> Result<(), crate::memory::service::Error> {
        self.drain()
    }
}
impl Drop for OfflineSession {
    fn drop(&mut self) {
        let _ = self.drain();
    }
}
impl WriterHandle {
    // Early rejection can never produce success, even if admission is full.
    // Enqueue only the constant denial event. No caller metadata crosses here.
    pub(crate) fn reject_memory(&self, observed: i64) -> DatabaseError {
        let _ = self.tx.try_send(WriteCommand::MemoryDenied(observed));
        DatabaseError("memory operation unavailable".into())
    }
    /// Queue an immutable, already prepared operation without waiting for capacity.
    /// A cancelled receiver cannot be replaced or polled again.
    pub fn submit_memory(
        &self,
        op: store::Command,
    ) -> Result<store::Pending, crate::memory::service::Error> {
        use crate::memory::service::Error;
        if op.session != self.session {
            return Err(Error::Forbidden);
        }
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(WriteCommand::Envelope {
                op: Box::new(op),
                reply,
            })
            .map_err(|_| Error::WriterBusy)?;
        Ok(store::Pending(rx))
    }
    pub(crate) fn enqueue_query(
        &self,
        op: store::QueryCommand,
    ) -> Result<store::Pending, crate::memory::service::Error> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(WriteCommand::Lookup {
                op: Box::new(op),
                reply,
            })
            .map_err(|_| crate::memory::service::Error::WriterBusy)?;
        Ok(store::Pending(rx))
    }
    pub async fn service(
        &self,
        op: crate::memory::storage::service_store::Command,
    ) -> Result<crate::memory::storage::service_store::Receipt, DatabaseError> {
        if op.session != self.session {
            return Err(DatabaseError("memory operation unavailable".into()));
        }
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(WriteCommand::Service {
                op: Box::new(op),
                reply,
            })
            .map_err(|_| DatabaseError("memory writer unavailable".into()))?;
        rx.await
            .map_err(|_| DatabaseError("memory writer stopped".into()))?
    }
    pub fn spawn(
        mut conn: Connection,
        db_path: PathBuf,
        queue_capacity: usize,
    ) -> Result<(Self, std::thread::JoinHandle<()>), DatabaseError> {
        if queue_capacity == 0 {
            return Err(DatabaseError("empty writer queue".into()));
        }
        let (tx, mut rx) = mpsc::channel::<WriteCommand>(queue_capacity.min(128));

        let clock = std::sync::Arc::new(crate::memory::service::clock::InstanceClock::new());
        let worker_clock = clock.clone();
        let join = std::thread::Builder::new()
            .name("singularity-sqlite-writer".to_string())
            .spawn(move || {
                let mut pages = store::Pages::default();
                while let Some(cmd) = rx.blocking_recv() {
                    if matches!(
                        &cmd,
                        WriteCommand::Envelope { .. }
                            | WriteCommand::Service { .. }
                            | WriteCommand::Memory { .. }
                    ) && worker_clock.invalidate().is_err()
                    {
                        break;
                    }
                    match cmd {
                        #[cfg(test)]
                        WriteCommand::Inject(action, ack) => {
                            action(&mut conn);
                            let _ = ack.send(());
                        }
                        WriteCommand::Lookup { op, reply } => {
                            store::dispatch_query(&mut conn, &mut pages, *op, reply);
                        }
                        WriteCommand::MemoryDenied(observed) => {
                            let _ = crate::memory::storage::service_store::record_denial(
                                &mut conn, observed,
                            );
                        }
                        WriteCommand::Service { op, reply } => {
                            store::dispatch(&mut conn, *op, reply, |_, r| Ok(r), |e| e);
                            pages.reconcile(&conn);
                        }
                        WriteCommand::Envelope { op, reply } => {
                            store::dispatch(
                                &mut conn,
                                *op,
                                reply,
                                store::envelope,
                                store::public_error,
                            );
                            pages.reconcile(&conn);
                        }
                        WriteCommand::Memory { op, reply } => {
                            let _ = reply.send(crate::memory::storage::execute(&mut conn, *op));
                        }
                        WriteCommand::RegisterInstallation { input, reply } => {
                            let res = register_installation_in_tx(&mut conn, input);
                            let _ = reply.send(res);
                        }
                        WriteCommand::AuthorizeInstallation {
                            actor_id,
                            installation_id,
                            reply,
                        } => {
                            let res = authorize_installation_in_tx(
                                &mut conn,
                                &actor_id,
                                &installation_id,
                            );
                            let _ = reply.send(res);
                        }
                        WriteCommand::RevokeInstallation {
                            actor_id,
                            installation_id,
                            reply,
                        } => {
                            let res =
                                revoke_installation_in_tx(&mut conn, &actor_id, &installation_id);
                            let _ = reply.send(res);
                        }
                        WriteCommand::CommitResolution { input, reply } => {
                            let res = commit_resolution_in_tx(&mut conn, input);
                            let _ = reply.send(res);
                        }
                        WriteCommand::RecordAuditEvent {
                            actor_id,
                            action,
                            payload,
                            reply,
                        } => {
                            let res = (|| {
                                if action.starts_with("MEMORY_") {
                                    return Err(DatabaseError("reserved audit action".into()));
                                }
                                let now = now_unix_ms();
                                let tx = conn
                                    .transaction_with_behavior(TransactionBehavior::Immediate)
                                    .map_err(|e| DatabaseError(e.to_string()))?;
                                let seq = append_audit_in_tx(
                                    &tx,
                                    actor_id.as_deref(),
                                    &action,
                                    &payload,
                                    now,
                                )
                                .map_err(|e| DatabaseError(e.to_string()))?;
                                tx.commit().map_err(|e| DatabaseError(e.to_string()))?;
                                Ok(seq)
                            })();
                            let _ = reply.send(res);
                        }
                    }
                }
            })
            .map_err(|e| DatabaseError(format!("failed to spawn writer actor thread: {e}")))?;

        Ok((
            Self {
                tx,
                db_path,
                session: uuid::Uuid::new_v4(),
                clock,
                owner_prompts: false,
                admission: std::sync::Arc::new(tokio::sync::Semaphore::new(32)),
            },
            join,
        ))
    }

    pub async fn memory(
        &self,
        op: crate::memory::storage::Operation,
    ) -> Result<crate::memory::storage::Outcome, DatabaseError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(WriteCommand::Memory {
                op: Box::new(op),
                reply,
            })
            .await
            .map_err(|_| DatabaseError("memory writer unavailable".into()))?;
        rx.await
            .map_err(|_| DatabaseError("memory writer stopped".into()))?
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub async fn register_installation(
        &self,
        input: RegisterInstallationInput,
    ) -> Result<RegisterInstallationOutcome, DatabaseError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriteCommand::RegisterInstallation {
                input,
                reply: reply_tx,
            })
            .await
            .map_err(|_| DatabaseError("writer actor unavailable".to_string()))?;
        reply_rx
            .await
            .map_err(|_| DatabaseError("writer actor dropped response".to_string()))?
    }

    pub async fn authorize_installation(
        &self,
        actor_id: String,
        installation_id: String,
    ) -> Result<(), DatabaseError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriteCommand::AuthorizeInstallation {
                actor_id,
                installation_id,
                reply: reply_tx,
            })
            .await
            .map_err(|_| DatabaseError("writer actor unavailable".to_string()))?;
        reply_rx
            .await
            .map_err(|_| DatabaseError("writer actor dropped response".to_string()))?
    }

    pub async fn revoke_installation(
        &self,
        actor_id: String,
        installation_id: String,
    ) -> Result<(), DatabaseError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriteCommand::RevokeInstallation {
                actor_id,
                installation_id,
                reply: reply_tx,
            })
            .await
            .map_err(|_| DatabaseError("writer actor unavailable".to_string()))?;
        reply_rx
            .await
            .map_err(|_| DatabaseError("writer actor dropped response".to_string()))?
    }

    pub async fn commit_resolution(
        &self,
        input: CommitResolutionInput,
    ) -> Result<CommitResolutionOutcome, DatabaseError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriteCommand::CommitResolution {
                input,
                reply: reply_tx,
            })
            .await
            .map_err(|_| DatabaseError("writer actor unavailable".to_string()))?;
        reply_rx
            .await
            .map_err(|_| DatabaseError("writer actor dropped response".to_string()))?
    }

    pub async fn record_audit_event(
        &self,
        actor_id: Option<String>,
        action: String,
        payload: serde_json::Value,
    ) -> Result<i64, DatabaseError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriteCommand::RecordAuditEvent {
                actor_id,
                action,
                payload,
                reply: reply_tx,
            })
            .await
            .map_err(|_| DatabaseError("writer actor unavailable".to_string()))?;
        reply_rx
            .await
            .map_err(|_| DatabaseError("writer actor dropped response".to_string()))?
    }
}
