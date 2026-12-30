use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

use crate::resolver::canonical::serialize_canonical;

pub const GENESIS_PREV_HASH: [u8; 32] = [0u8; 32];
const AUDIT_DOMAIN_TAG: &[u8] = b"SINGULARITY-AUDIT-V1\0";

#[derive(Debug, Clone)]
pub struct AuditError(pub String);

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for AuditError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub sequence: i64,
    pub actor_id: Option<String>,
    pub action: String,
    pub payload: serde_json::Value,
    pub prev_hash: String,
    pub hash: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct AuditVerificationReport {
    pub entries_checked: u64,
    pub head_hash: String,
}

/// Computes the canonical, domain-separated SHA-256 hash of an audit log record.
///
/// Binary layout:
///   domain tag ("SINGULARITY-AUDIT-V1\0")
///   sequence (i64 BE)
///   actor_id tag (0x00 if None, 0x01 + u32 BE len + UTF-8 bytes if Some)
///   action (u32 BE len + UTF-8 bytes)
///   payload (u32 BE len + canonical JSON UTF-8 bytes)
///   prev_hash (32 raw bytes)
///   created_at (i64 BE)
pub fn compute_audit_hash(
    sequence: i64,
    actor_id: Option<&str>,
    action: &str,
    canonical_payload: &str,
    prev_hash: &[u8; 32],
    created_at: i64,
) -> Result<[u8; 32], AuditError> {
    let mut hasher = Sha256::new();
    hasher.update(AUDIT_DOMAIN_TAG);
    hasher.update(sequence.to_be_bytes());
    match actor_id {
        None => hasher.update([0u8]),
        Some(actor) => {
            let len = u32::try_from(actor.len())
                .map_err(|_| AuditError("audit actor_id exceeds u32 length".to_string()))?;
            hasher.update([1u8]);
            hasher.update(len.to_be_bytes());
            hasher.update(actor.as_bytes());
        }
    }
    let action_len = u32::try_from(action.len())
        .map_err(|_| AuditError("audit action exceeds u32 length".to_string()))?;
    hasher.update(action_len.to_be_bytes());
    hasher.update(action.as_bytes());
    let payload_len = u32::try_from(canonical_payload.len())
        .map_err(|_| AuditError("audit payload exceeds u32 length".to_string()))?;
    hasher.update(payload_len.to_be_bytes());
    hasher.update(canonical_payload.as_bytes());
    hasher.update(prev_hash);
    hasher.update(created_at.to_be_bytes());
    Ok(hasher.finalize().into())
}

/// Appends one audit entry inside an ALREADY OPEN SQLite transaction.
/// If this function fails, the caller must roll back the enclosing transaction.
pub fn append_audit_in_tx<T: Serialize>(
    tx: &Connection,
    actor_id: Option<&str>,
    action: &str,
    payload: &T,
    created_at: i64,
) -> Result<i64, AuditError> {
    let canonical_payload =
        serialize_canonical(payload).map_err(|e| AuditError(format!("payload error: {e}")))?;

    let last_row: Option<(i64, Vec<u8>)> = tx
        .query_row(
            "SELECT sequence, hash FROM audit_log ORDER BY sequence DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|e| AuditError(format!("failed to read audit chain tip: {e}")))?;

    let (tip, prev_hash) = match last_row {
        Some((seq, hash_bytes)) => {
            let prev: [u8; 32] = hash_bytes
                .try_into()
                .map_err(|_| AuditError("corrupt audit prev_hash length".to_string()))?;
            (seq, prev)
        }
        None => (0, GENESIS_PREV_HASH),
    };
    check_sequence(tx, tip)?;
    let next_seq = tip
        .checked_add(1)
        .ok_or_else(|| AuditError("audit sequence exhausted".into()))?;

    let hash = compute_audit_hash(
        next_seq,
        actor_id,
        action,
        &canonical_payload,
        &prev_hash,
        created_at,
    )?;

    tx.execute(
        "INSERT INTO audit_log (sequence, actor_id, action, payload, prev_hash, hash, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            next_seq,
            actor_id,
            action,
            canonical_payload,
            prev_hash.as_slice(),
            hash.as_slice(),
            created_at,
        ],
    )
    .map_err(|e| AuditError(format!("failed to insert audit entry: {e}")))?;

    let inserted_seq = tx.last_insert_rowid();
    if inserted_seq != next_seq {
        return Err(AuditError(format!(
            "audit sequence mismatch: expected {next_seq}, got {inserted_seq}"
        )));
    }

    Ok(next_seq)
}

// A separate trusted checkpoint is still needed against a coordinated rewrite.
fn check_sequence(conn: &Connection, tip: i64) -> Result<(), AuditError> {
    let counter: Option<i64> = conn
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| AuditError(format!("invalid audit sequence counter: {e}")))?;
    if tip < 0 || counter.unwrap_or(0) != tip {
        return Err(AuditError(
            "audit tip differs from SQLite sequence counter".into(),
        ));
    }
    Ok(())
}

/// Verifies the entire audit hash chain from genesis to tip.
pub fn verify_audit_chain(conn: &Connection) -> Result<AuditVerificationReport, AuditError> {
    // Pin the counter and the chain to the same snapshot during concurrent appends.
    let _snapshot = if conn.is_autocommit() {
        Some(
            conn.unchecked_transaction()
                .map_err(|e| AuditError(e.to_string()))?,
        )
    } else {
        None
    };
    let mut stmt = conn
        .prepare(
            "SELECT sequence, actor_id, action, payload, prev_hash, hash, created_at
             FROM audit_log
             ORDER BY sequence ASC",
        )
        .map_err(|e| AuditError(format!("failed to prepare audit verification query: {e}")))?;

    let mut rows = stmt
        .query([])
        .map_err(|e| AuditError(format!("failed to query audit log: {e}")))?;

    let mut expected_prev = GENESIS_PREV_HASH;
    let mut tip = 0_i64;
    let mut count: u64 = 0;

    while let Some(row) = rows
        .next()
        .map_err(|e| AuditError(format!("failed to iterate audit log: {e}")))?
    {
        let sequence: i64 = row
            .get(0)
            .map_err(|e| AuditError(format!("invalid audit sequence: {e}")))?;
        let actor_id: Option<String> = row
            .get(1)
            .map_err(|e| AuditError(format!("invalid audit actor_id: {e}")))?;
        let action: String = row
            .get(2)
            .map_err(|e| AuditError(format!("invalid audit action: {e}")))?;
        let payload: String = row
            .get(3)
            .map_err(|e| AuditError(format!("invalid audit payload: {e}")))?;
        let prev_hash_vec: Vec<u8> = row
            .get(4)
            .map_err(|e| AuditError(format!("invalid audit prev_hash: {e}")))?;
        let hash_vec: Vec<u8> = row
            .get(5)
            .map_err(|e| AuditError(format!("invalid audit hash: {e}")))?;
        let created_at: i64 = row
            .get(6)
            .map_err(|e| AuditError(format!("invalid audit created_at: {e}")))?;

        let prev_hash: [u8; 32] = prev_hash_vec
            .try_into()
            .map_err(|_| AuditError(format!("audit entry {sequence}: prev_hash not 32 bytes")))?;
        let stored_hash: [u8; 32] = hash_vec
            .try_into()
            .map_err(|_| AuditError(format!("audit entry {sequence}: hash not 32 bytes")))?;

        if tip.checked_add(1) != Some(sequence) {
            return Err(AuditError(format!(
                "audit chain gap after {tip}, found {sequence}"
            )));
        }
        if prev_hash != expected_prev {
            return Err(AuditError(format!(
                "audit chain broken at sequence {sequence}: prev_hash mismatch"
            )));
        }

        let computed = compute_audit_hash(
            sequence,
            actor_id.as_deref(),
            &action,
            &payload,
            &prev_hash,
            created_at,
        )?;
        if computed != stored_hash {
            return Err(AuditError(format!(
                "audit entry {sequence} hash mismatch (tampering detected)"
            )));
        }

        expected_prev = stored_hash;
        tip = sequence;
        count += 1;
    }

    check_sequence(conn, tip)?;
    Ok(AuditVerificationReport {
        entries_checked: count,
        head_hash: hex::encode(expected_prev),
    })
}

/// Bounded public projection, ordered by sequence. Resource audit.read is not
/// permission to inspect memory bindings, object IDs or intent commitments.
/// Preserve the original chain hashes. Only verify_audit_chain reads the full
/// records for verification, never recompute a hash from the redacted page.
pub fn list_audit_entries(
    conn: &Connection,
    after_sequence: Option<i64>,
    limit: usize,
) -> Result<(Vec<AuditEntry>, Option<i64>), AuditError> {
    let fetch_limit = (limit.saturating_add(1)) as i64;
    let start = after_sequence.unwrap_or(0);

    let mut stmt = conn
        .prepare(
            "SELECT sequence,
                    CASE WHEN action GLOB 'MEMORY_*' THEN NULL ELSE actor_id END,
                    CASE WHEN action GLOB 'MEMORY_*' THEN 'MEMORY_REDACTED' ELSE action END,
                    CASE WHEN action GLOB 'MEMORY_*' THEN '{\"redacted\":true}' ELSE payload END,
                    prev_hash, hash, created_at
             FROM audit_log
             WHERE sequence > ?1
             ORDER BY sequence ASC
             LIMIT ?2",
        )
        .map_err(|e| AuditError(format!("failed to prepare audit list query: {e}")))?;

    let iter = stmt
        .query_map(params![start, fetch_limit], |row| {
            let payload_str: String = row.get(3)?;
            let prev_hash: Vec<u8> = row.get(4)?;
            let hash: Vec<u8> = row.get(5)?;
            Ok(AuditEntry {
                sequence: row.get(0)?,
                actor_id: row.get(1)?,
                action: row.get(2)?,
                payload: serde_json::from_str(&payload_str)
                    .unwrap_or(serde_json::Value::String(payload_str)),
                prev_hash: hex::encode(prev_hash),
                hash: hex::encode(hash),
                created_at: row.get(6)?,
            })
        })
        .map_err(|e| AuditError(format!("failed to query audit log: {e}")))?;

    let mut entries = Vec::new();
    for item in iter {
        entries.push(item.map_err(|e| AuditError(format!("failed to decode audit entry: {e}")))?);
    }

    let next_cursor = if entries.len() > limit {
        entries.truncate(limit);
        entries.last().map(|e| e.sequence)
    } else {
        None
    };

    Ok((entries, next_cursor))
}
