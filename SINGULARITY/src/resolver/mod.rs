pub mod canonical;
pub mod policy;
pub mod version;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::audit::append_audit_in_tx;
use crate::authentication::{AgentRole, AgentStatus, AuthenticatedAgent};
use crate::authorization::{is_permitted, resource_scope, Capability};
use crate::config::{
    new_uuid_v4, now_unix_ms, validate_resource_name, validate_resource_type, validate_uuid_v4,
    MAX_PREFERENCES, MAX_REASON_LEN, MAX_STRING_LEN, PROTOCOL_VERSION,
};
use crate::database::{open_reader_connection, DatabaseError, WriterHandle};
use crate::integrity::{
    compare_claimed_and_metadata, verify_open_entrypoint, Architecture, IntegrityObservation,
    MetadataComparison, HASH_SCOPE_ENTRYPOINT_ONLY,
};
use crate::registry::{
    load_installations_for_resource, AuthorizationStatus, InstallationRecord, LifecycleStatus,
    ManagementType,
};
use crate::resolver::canonical::{hash_request_payload, serialize_canonical};
use crate::resolver::policy::{
    active_policy_hash, active_policy_hash_hex, Preference, POLICY_VERSION,
};
use crate::resolver::version::{ParsedVersion, VersionConstraint, VersionError};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceSelector {
    #[serde(rename = "type")]
    pub resource_type: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolutionConstraints {
    pub version: Option<String>,
    pub architecture: Option<String>,
    pub capability: String,
    pub installation_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolutionRequest {
    pub protocol_version: String,
    pub idempotency_key: String,
    pub resource: ResourceSelector,
    pub constraints: ResolutionConstraints,
    #[serde(default)]
    pub preferences: Vec<String>,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Decision {
    Resolved,
    Denied,
    AmbiguousResource,
    NoCompatibleVersion,
    ResourceUnavailable,
    IntegrityUnverified,
    ConstraintConflict,
    InvalidConstraint,
    UnsupportedConstraint,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Resolved => "RESOLVED",
            Decision::Denied => "DENIED",
            Decision::AmbiguousResource => "AMBIGUOUS_RESOURCE",
            Decision::NoCompatibleVersion => "NO_COMPATIBLE_VERSION",
            Decision::ResourceUnavailable => "RESOURCE_UNAVAILABLE",
            Decision::IntegrityUnverified => "INTEGRITY_UNVERIFIED",
            Decision::ConstraintConflict => "CONSTRAINT_CONFLICT",
            Decision::InvalidConstraint => "INVALID_CONSTRAINT",
            Decision::UnsupportedConstraint => "UNSUPPORTED_CONSTRAINT",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "RESOLVED" => Some(Decision::Resolved),
            "DENIED" => Some(Decision::Denied),
            "AMBIGUOUS_RESOURCE" => Some(Decision::AmbiguousResource),
            "NO_COMPATIBLE_VERSION" => Some(Decision::NoCompatibleVersion),
            "RESOURCE_UNAVAILABLE" => Some(Decision::ResourceUnavailable),
            "INTEGRITY_UNVERIFIED" => Some(Decision::IntegrityUnverified),
            "CONSTRAINT_CONFLICT" => Some(Decision::ConstraintConflict),
            "INVALID_CONSTRAINT" => Some(Decision::InvalidConstraint),
            "UNSUPPORTED_CONSTRAINT" => Some(Decision::UnsupportedConstraint),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceBlock {
    pub algorithm: String,
    pub hash_scope: String,
    pub baseline_source: String,
    pub baseline_hash: String,
    pub observed_hash: String,
    pub baseline_result: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolutionSuccessResponse {
    pub request_id: String,
    pub decision: String,
    pub replayed: bool,
    pub installation_id: String,
    pub path: String,
    pub claimed_version: String,
    pub architecture: String,
    pub checked_at: i64,
    pub evidence: EvidenceBlock,
    pub policy_version: i64,
    pub policy_hash: String,
    pub selection_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolutionRejectedResponse {
    pub request_id: String,
    pub decision: String,
    pub replayed: bool,
    pub code: String,
    pub message: String,
    pub policy_version: i64,
    pub policy_hash: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ambiguous_candidates: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayDeniedResponse {
    pub request_id: String,
    pub replayed: bool,
    pub historical_decision: String,
    pub current_eligibility: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub enum ResolveApiResult {
    Resolved(ResolutionSuccessResponse),
    Rejected {
        http_status: u16,
        body: ResolutionRejectedResponse,
    },
    ReplayDenied(ReplayDeniedResponse),
    ProtocolError {
        http_status: u16,
        code: &'static str,
        message: String,
    },
}

/// In-process coordinator serializing concurrent identical `(agent_id, idempotency_key)` requests
/// without creating a generic lock manager.
#[derive(Clone, Default)]
pub struct InflightIdempotencyGuard {
    keys: Arc<Mutex<HashSet<(String, String)>>>,
}

impl InflightIdempotencyGuard {
    pub fn try_acquire(&self, agent_id: &str, key: &str) -> Option<InflightGuardHandle> {
        let mut set = self.keys.lock().ok()?;
        let entry = (agent_id.to_string(), key.to_string());
        if set.insert(entry.clone()) {
            Some(InflightGuardHandle {
                guard: self.clone(),
                entry,
            })
        } else {
            None
        }
    }
}

pub struct InflightGuardHandle {
    guard: InflightIdempotencyGuard,
    entry: (String, String),
}

impl Drop for InflightGuardHandle {
    fn drop(&mut self) {
        if let Ok(mut set) = self.guard.keys.lock() {
            set.remove(&self.entry);
        }
    }
}

/// Fact snapshot captured before filesystem hashing so we can detect concurrent DB mutations
/// before committing a `RESOLVED` decision (RUN-009).
#[derive(Debug, Clone)]
pub struct CandidateFactExpectation {
    pub installation_id: String,
    pub lifecycle_status: String,
    pub authorization_status: String,
    pub baseline_hash: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct CommitResolutionInput {
    pub request_id: String,
    pub agent_id: String,
    pub idempotency_key: String,
    pub payload_hash: [u8; 32],
    pub canonical_payload: String,
    pub resource_scope: String,
    pub decision: Decision,
    pub installation_id: Option<String>,
    pub checked_at: Option<i64>,
    pub decision_snapshot: serde_json::Value,
    pub policy_version: i64,
    pub policy_hash: [u8; 32],
    pub expected_candidate: Option<CandidateFactExpectation>,
    pub audit_mismatch_events: Vec<serde_json::Value>,
}

#[derive(Debug, Clone)]
pub enum CommitResolutionOutcome {
    Committed,
    AlreadyExists {
        existing_request_id: String,
        existing_payload_hash: [u8; 32],
    },
    StateChangedRetry,
}

/// Commits the final resolution decision and its audit record in ONE SQLite transaction.
/// Re-validates agent status, permission, and selected installation lifecycle/authorization/baseline
/// before committing a `RESOLVED` decision so a concurrent revocation can never commit stale RESOLVED.
pub fn commit_resolution_in_tx(
    conn: &mut Connection,
    input: CommitResolutionInput,
) -> Result<CommitResolutionOutcome, DatabaseError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| DatabaseError(format!("failed to begin resolution commit tx: {e}")))?;

    // Check idempotency uniqueness first.
    let existing: Option<(String, Vec<u8>)> = tx
        .query_row(
            "SELECT id, payload_hash FROM requests WHERE agent_id = ?1 AND idempotency_key = ?2",
            params![input.agent_id, input.idempotency_key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| DatabaseError(e.to_string()))?;

    if let Some((existing_id, hash_vec)) = existing {
        let existing_hash: [u8; 32] = hash_vec
            .try_into()
            .map_err(|_| DatabaseError("corrupt stored payload_hash".to_string()))?;
        return Ok(CommitResolutionOutcome::AlreadyExists {
            existing_request_id: existing_id,
            existing_payload_hash: existing_hash,
        });
    }

    // Re-validate DB facts right before commit if decision is RESOLVED.
    if input.decision == Decision::Resolved {
        let Some(exp) = &input.expected_candidate else {
            return Err(DatabaseError(
                "missing expected_candidate for RESOLVED commit".to_string(),
            ));
        };

        // Re-check agent status and role in one query.
        let agent_row: Option<(String, String)> = tx
            .query_row(
                "SELECT status, role FROM agents WHERE id = ?1",
                params![input.agent_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| DatabaseError(e.to_string()))?;
        let Some((status_str, role_str)) = agent_row else {
            return Ok(CommitResolutionOutcome::StateChangedRetry);
        };
        if status_str != AgentStatus::Active.as_str() {
            return Ok(CommitResolutionOutcome::StateChangedRetry);
        }

        // Re-check permission inside writer transaction.
        let re_agent = AuthenticatedAgent {
            id: input.agent_id.clone(),
            name: String::new(),
            role: AgentRole::parse(&role_str).unwrap_or(AgentRole::Agent),
            status: AgentStatus::Active,
        };
        let still_permitted = is_permitted(
            &tx,
            &re_agent,
            Capability::ResourceResolve,
            &input.resource_scope,
        )
        .map_err(|e| DatabaseError(e.to_string()))?;
        if !still_permitted {
            return Ok(CommitResolutionOutcome::StateChangedRetry);
        }

        // Re-check selected installation row state and baseline hash.
        let current_inst: Option<(String, String, Vec<u8>)> = tx
            .query_row(
                "SELECT lifecycle_status, authorization_status, baseline_hash
                 FROM resource_installations
                 WHERE id = ?1",
                params![exp.installation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| DatabaseError(e.to_string()))?;

        let Some((lc, auth, hash_vec)) = current_inst else {
            return Ok(CommitResolutionOutcome::StateChangedRetry);
        };
        if lc != exp.lifecycle_status
            || auth != exp.authorization_status
            || hash_vec.as_slice() != exp.baseline_hash.as_slice()
        {
            return Ok(CommitResolutionOutcome::StateChangedRetry);
        }
    }

    let now = now_unix_ms();
    let snapshot_str = serialize_canonical(&input.decision_snapshot)
        .map_err(|e| DatabaseError(format!("snapshot canonicalization failed: {e}")))?;

    tx.execute(
        "INSERT INTO requests (
            id, agent_id, idempotency_key, payload_hash, payload,
            decision, installation_id, decision_snapshot,
            policy_version, policy_hash, checked_at, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            input.request_id,
            input.agent_id,
            input.idempotency_key,
            input.payload_hash.as_slice(),
            input.canonical_payload,
            input.decision.as_str(),
            input.installation_id,
            snapshot_str,
            input.policy_version,
            input.policy_hash.as_slice(),
            input.checked_at,
            now
        ],
    )
    .map_err(|e| DatabaseError(format!("failed to insert request record: {e}")))?;

    for mismatch in &input.audit_mismatch_events {
        append_audit_in_tx(
            &tx,
            Some(&input.agent_id),
            "integrity.mismatch",
            mismatch,
            now,
        )
        .map_err(|e| DatabaseError(e.to_string()))?;
    }

    append_audit_in_tx(
        &tx,
        Some(&input.agent_id),
        "resolution.decided",
        &serde_json::json!({
            "request_id": input.request_id,
            "idempotency_key": input.idempotency_key,
            "resource": input.resource_scope,
            "decision": input.decision.as_str(),
            "installation_id": input.installation_id,
            "policy_version": input.policy_version,
            "policy_hash": hex::encode(input.policy_hash)
        }),
        now,
    )
    .map_err(|e| DatabaseError(e.to_string()))?;

    tx.commit()
        .map_err(|e| DatabaseError(format!("failed to commit resolution tx: {e}")))?;

    Ok(CommitResolutionOutcome::Committed)
}

/// Validates request fields strictly before resolution or replay lookup.
pub fn validate_resolution_request(
    req: &ResolutionRequest,
) -> Result<(), (u16, &'static str, String)> {
    if req.protocol_version != PROTOCOL_VERSION {
        return Err((
            400,
            "VERSION_UNSUPPORTED",
            format!(
                "unsupported protocol_version '{}'; expected '{PROTOCOL_VERSION}'",
                req.protocol_version
            ),
        ));
    }
    if req.idempotency_key.trim().is_empty() || req.idempotency_key.len() > MAX_STRING_LEN {
        return Err((
            400,
            "INVALID_REQUEST",
            "idempotency_key must be 1..=512 non-empty characters".to_string(),
        ));
    }
    if let Err(msg) = validate_resource_type(&req.resource.resource_type) {
        return Err((400, "INVALID_REQUEST", msg.to_string()));
    }
    if let Err(msg) = validate_resource_name(&req.resource.name) {
        return Err((400, "INVALID_REQUEST", msg.to_string()));
    }
    if req.preferences.len() > MAX_PREFERENCES {
        return Err((
            400,
            "INVALID_REQUEST",
            format!("too many preferences (max {MAX_PREFERENCES})"),
        ));
    }
    if req.reason.len() > MAX_REASON_LEN {
        return Err((
            400,
            "INVALID_REQUEST",
            format!("reason exceeds maximum length ({MAX_REASON_LEN})"),
        ));
    }
    if let Some(inst_id) = &req.constraints.installation_id {
        if let Err(msg) = validate_uuid_v4(inst_id) {
            return Err((400, "INVALID_CONSTRAINT", format!("installation_id: {msg}")));
        }
    }
    Ok(())
}

/// Represents a stored request row fetched from SQLite reader.
#[derive(Debug, Clone)]
pub struct StoredRequest {
    pub id: String,
    pub agent_id: String,
    pub idempotency_key: String,
    pub payload_hash: [u8; 32],
    pub decision: Decision,
    pub installation_id: Option<String>,
    pub decision_snapshot: serde_json::Value,
    pub policy_version: i64,
    pub policy_hash: [u8; 32],
    pub checked_at: Option<i64>,
    pub created_at: i64,
}

pub fn fetch_request_by_idempotency_key(
    conn: &Connection,
    agent_id: &str,
    key: &str,
) -> Result<Option<StoredRequest>, DatabaseError> {
    let row = conn
        .query_row(
            "SELECT id, agent_id, idempotency_key, payload_hash, decision,
                    installation_id, decision_snapshot, policy_version, policy_hash,
                    checked_at, created_at
             FROM requests
             WHERE agent_id = ?1 AND idempotency_key = ?2",
            params![agent_id, key],
            decode_stored_request,
        )
        .optional()
        .map_err(|e| DatabaseError(e.to_string()))?;
    Ok(row)
}

pub fn fetch_request_by_id(
    conn: &Connection,
    request_id: &str,
) -> Result<Option<StoredRequest>, DatabaseError> {
    let row = conn
        .query_row(
            "SELECT id, agent_id, idempotency_key, payload_hash, decision,
                    installation_id, decision_snapshot, policy_version, policy_hash,
                    checked_at, created_at
             FROM requests
             WHERE id = ?1",
            params![request_id],
            decode_stored_request,
        )
        .optional()
        .map_err(|e| DatabaseError(e.to_string()))?;
    Ok(row)
}

fn decode_stored_request(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredRequest> {
    let ph_vec: Vec<u8> = row.get(3)?;
    let dec_str: String = row.get(4)?;
    let snap_str: String = row.get(6)?;
    let pol_vec: Vec<u8> = row.get(8)?;

    let payload_hash: [u8; 32] = ph_vec.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Blob,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "payload_hash must be 32 bytes",
            )),
        )
    })?;
    let policy_hash: [u8; 32] = pol_vec.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            8,
            rusqlite::types::Type::Blob,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "policy_hash must be 32 bytes",
            )),
        )
    })?;
    let decision = Decision::parse(&dec_str).unwrap_or(Decision::Denied);
    let snapshot: serde_json::Value =
        serde_json::from_str(&snap_str).unwrap_or(serde_json::Value::Null);

    Ok(StoredRequest {
        id: row.get(0)?,
        agent_id: row.get(1)?,
        idempotency_key: row.get(2)?,
        payload_hash,
        decision,
        installation_id: row.get(5)?,
        decision_snapshot: snapshot,
        policy_version: row.get(7)?,
        policy_hash,
        checked_at: row.get(9)?,
        created_at: row.get(10)?,
    })
}

/// Evaluates replay eligibility WITHOUT re-hashing files or updating `checked_at`.
/// Re-validates current permission, lifecycle (`CURRENT`), and authorization (`AUTHORIZED`).
pub async fn build_replay_response(
    db_path: &Path,
    writer: &WriterHandle,
    agent: &AuthenticatedAgent,
    stored: StoredRequest,
    resource_scope_str: &str,
) -> Result<ResolveApiResult, DatabaseError> {
    let reader = open_reader_connection(db_path)?;

    let permitted = is_permitted(
        &reader,
        agent,
        Capability::ResourceResolve,
        resource_scope_str,
    )
    .map_err(|e| DatabaseError(e.to_string()))?;

    if !permitted {
        writer
            .record_audit_event(
                Some(agent.id.clone()),
                "resolution.replay_denied".to_string(),
                serde_json::json!({
                    "request_id": stored.id,
                    "reason": "PERMISSION_DENIED"
                }),
            )
            .await?;
        return Ok(ResolveApiResult::ReplayDenied(ReplayDeniedResponse {
            request_id: stored.id,
            replayed: true,
            historical_decision: stored.decision.as_str().to_string(),
            current_eligibility: "DENIED".to_string(),
            reason: "PERMISSION_DENIED".to_string(),
        }));
    }

    if stored.decision != Decision::Resolved {
        let code = stored
            .decision_snapshot
            .get("code")
            .and_then(|v| v.as_str())
            .unwrap_or(stored.decision.as_str())
            .to_string();
        let message = stored
            .decision_snapshot
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("historical resolution was not granted")
            .to_string();
        let ambiguous_candidates = stored
            .decision_snapshot
            .get("ambiguous_candidates")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        return Ok(ResolveApiResult::Rejected {
            http_status: status_for_decision(stored.decision),
            body: ResolutionRejectedResponse {
                request_id: stored.id,
                decision: stored.decision.as_str().to_string(),
                replayed: true,
                code,
                message,
                policy_version: stored.policy_version,
                policy_hash: hex::encode(stored.policy_hash),
                ambiguous_candidates,
            },
        });
    }

    let inst_id = stored
        .installation_id
        .clone()
        .ok_or_else(|| DatabaseError("RESOLVED record missing installation_id".to_string()))?;

    let state_row: Option<(String, String)> = reader
        .query_row(
            "SELECT lifecycle_status, authorization_status FROM resource_installations WHERE id = ?1",
            params![inst_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| DatabaseError(e.to_string()))?;

    let deny_reason = match state_row {
        None => Some("INSTALLATION_NOT_FOUND"),
        Some((lc, _)) if lc != LifecycleStatus::Current.as_str() => {
            if lc == LifecycleStatus::Superseded.as_str() {
                Some("INSTALLATION_SUPERSEDED")
            } else {
                Some("INSTALLATION_RETIRED")
            }
        }
        Some((_, auth)) if auth != AuthorizationStatus::Authorized.as_str() => {
            Some("AUTHORIZATION_REVOKED")
        }
        Some(_) => None,
    };

    if let Some(reason) = deny_reason {
        writer
            .record_audit_event(
                Some(agent.id.clone()),
                "resolution.replay_denied".to_string(),
                serde_json::json!({
                    "request_id": stored.id,
                    "installation_id": inst_id,
                    "reason": reason
                }),
            )
            .await?;
        return Ok(ResolveApiResult::ReplayDenied(ReplayDeniedResponse {
            request_id: stored.id,
            replayed: true,
            historical_decision: stored.decision.as_str().to_string(),
            current_eligibility: "DENIED".to_string(),
            reason: reason.to_string(),
        }));
    }

    let snap = &stored.decision_snapshot;
    let evidence = snap
        .get("evidence")
        .and_then(|v| serde_json::from_value::<EvidenceBlock>(v.clone()).ok())
        .ok_or_else(|| DatabaseError("corrupt historical evidence snapshot".to_string()))?;

    Ok(ResolveApiResult::Resolved(ResolutionSuccessResponse {
        request_id: stored.id,
        decision: Decision::Resolved.as_str().to_string(),
        replayed: true,
        installation_id: inst_id,
        path: snap
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        claimed_version: snap
            .get("claimed_version")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        architecture: snap
            .get("architecture")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string(),
        checked_at: stored.checked_at.unwrap_or(0),
        evidence,
        policy_version: stored.policy_version,
        policy_hash: hex::encode(stored.policy_hash),
        selection_reason: snap
            .get("selection_reason")
            .and_then(|v| v.as_str())
            .unwrap_or("Historical decision replay")
            .to_string(),
    }))
}

pub fn status_for_decision(decision: Decision) -> u16 {
    match decision {
        Decision::Resolved => 200,
        Decision::Denied => 403,
        Decision::AmbiguousResource => 409,
        Decision::NoCompatibleVersion => 422,
        Decision::ResourceUnavailable => 404,
        Decision::IntegrityUnverified => 422,
        Decision::ConstraintConflict => 422,
        Decision::InvalidConstraint => 400,
        Decision::UnsupportedConstraint => 400,
    }
}

#[derive(Debug, Clone)]
struct EligibleCandidate {
    record: InstallationRecord,
    parsed_version: ParsedVersion,
    observed_hash: [u8; 32],
    checked_at: i64,
}

/// Evaluates resolution end-to-end with:
/// - strict canonical payload hashing
/// - replay detection without re-hashing
/// - filesystem hashing on blocking pool (outside SQLite writer transaction!)
/// - deterministic two-stage eligibility + lexicographic ranking
/// - commit-time DB re-validation to eliminate stale-authorization commits.
#[allow(clippy::too_many_arguments)]
pub async fn resolve_resource(
    db_path: &Path,
    writer: &WriterHandle,
    inflight: &InflightIdempotencyGuard,
    agent: &AuthenticatedAgent,
    req: ResolutionRequest,
) -> Result<ResolveApiResult, DatabaseError> {
    if let Err((status, code, msg)) = validate_resolution_request(&req) {
        return Ok(ResolveApiResult::ProtocolError {
            http_status: status,
            code,
            message: msg,
        });
    }

    let canonical_payload = serialize_canonical(&req).map_err(|e| DatabaseError(e.to_string()))?;
    let payload_hash = hash_request_payload(&canonical_payload);
    let scope = resource_scope(&req.resource.resource_type, &req.resource.name);

    // Coordinate concurrent requests sharing (agent_id, idempotency_key).
    let mut _guard = None;
    for _ in 0..50 {
        if let Some(h) = inflight.try_acquire(&agent.id, &req.idempotency_key) {
            _guard = Some(h);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    if _guard.is_none() {
        return Ok(ResolveApiResult::ProtocolError {
            http_status: 409,
            code: "IDEMPOTENCY_CONFLICT",
            message: "concurrent duplicate request is still in progress".to_string(),
        });
    }

    let max_retries = crate::config::MAX_RESOLVE_RETRIES;
    for attempt in 0..max_retries {
        // 1. Check replay before hashing anything.
        let existing = {
            let db_p = db_path.to_path_buf();
            let a_id = agent.id.clone();
            let idem = req.idempotency_key.clone();
            tokio::task::spawn_blocking(move || -> Result<Option<StoredRequest>, DatabaseError> {
                let reader = open_reader_connection(&db_p)?;
                fetch_request_by_idempotency_key(&reader, &a_id, &idem)
            })
            .await
            .map_err(|e| DatabaseError(e.to_string()))??
        };

        if let Some(stored) = existing {
            if stored.payload_hash != payload_hash {
                return Ok(ResolveApiResult::ProtocolError {
                    http_status: 409,
                    code: "IDEMPOTENCY_CONFLICT",
                    message: "idempotency_key was already used with a different request payload"
                        .to_string(),
                });
            }
            return build_replay_response(db_path, writer, agent, stored, &scope).await;
        }

        // 2. Check current permission on target resource scope.
        let permitted = {
            let db_p = db_path.to_path_buf();
            let ag = agent.clone();
            let sc = scope.clone();
            tokio::task::spawn_blocking(move || -> Result<bool, DatabaseError> {
                let reader = open_reader_connection(&db_p)?;
                is_permitted(&reader, &ag, Capability::ResourceResolve, &sc)
                    .map_err(|e| DatabaseError(e.to_string()))
            })
            .await
            .map_err(|e| DatabaseError(e.to_string()))??
        };

        let request_id = new_uuid_v4();
        let pol_hash = active_policy_hash();
        let pol_hash_hex = active_policy_hash_hex();

        if !permitted {
            let snapshot = serde_json::json!({
                "request": req,
                "decision": "DENIED",
                "code": "PERMISSION_DENIED",
                "message": "permission denied for requested resource",
                "policy_version": POLICY_VERSION,
                "policy_hash": pol_hash_hex
            });
            let outcome = writer
                .commit_resolution(CommitResolutionInput {
                    request_id: request_id.clone(),
                    agent_id: agent.id.clone(),
                    idempotency_key: req.idempotency_key.clone(),
                    payload_hash,
                    canonical_payload: canonical_payload.clone(),
                    resource_scope: scope.clone(),
                    decision: Decision::Denied,
                    installation_id: None,
                    checked_at: None,
                    decision_snapshot: snapshot,
                    policy_version: POLICY_VERSION,
                    policy_hash: pol_hash,
                    expected_candidate: None,
                    audit_mismatch_events: Vec::new(),
                })
                .await?;
            if let CommitResolutionOutcome::AlreadyExists { .. } = outcome {
                continue;
            }
            return Ok(ResolveApiResult::Rejected {
                http_status: 403,
                body: ResolutionRejectedResponse {
                    request_id,
                    decision: Decision::Denied.as_str().to_string(),
                    replayed: false,
                    code: "PERMISSION_DENIED".to_string(),
                    message: "permission denied for requested resource".to_string(),
                    policy_version: POLICY_VERSION,
                    policy_hash: pol_hash_hex,
                    ambiguous_candidates: Vec::new(),
                },
            });
        }

        // 3. Validate capability, preferences, architecture, and version constraint.
        let mut rejected_decision: Option<(Decision, &'static str, String)> = None;

        if req.constraints.capability != "execute" {
            rejected_decision = Some((
                Decision::UnsupportedConstraint,
                "UNSUPPORTED_CONSTRAINT",
                format!(
                    "capability '{}' is not supported in Slice 1 (only 'execute')",
                    req.constraints.capability
                ),
            ));
        }

        let mut parsed_prefs: Vec<Preference> = Vec::new();
        if rejected_decision.is_none() {
            for pref_str in &req.preferences {
                match Preference::parse(pref_str) {
                    Some(p) => {
                        if !parsed_prefs.contains(&p) {
                            parsed_prefs.push(p);
                        }
                    }
                    None => {
                        rejected_decision = Some((
                            Decision::UnsupportedConstraint,
                            "UNSUPPORTED_CONSTRAINT",
                            format!("preference '{pref_str}' is not supported in Slice 1"),
                        ));
                        break;
                    }
                }
            }
        }

        let required_arch = if rejected_decision.is_none() {
            match req.constraints.architecture.as_deref() {
                None => None,
                Some(a) => match Architecture::parse(a) {
                    Some(parsed) if parsed != Architecture::Unknown => Some(parsed),
                    _ => {
                        rejected_decision = Some((
                            Decision::InvalidConstraint,
                            "INVALID_CONSTRAINT",
                            format!("invalid architecture constraint '{a}'"),
                        ));
                        None
                    }
                },
            }
        } else {
            None
        };

        let version_constraint = if rejected_decision.is_none() {
            match req.constraints.version.as_deref() {
                None => None,
                Some(vs) => match VersionConstraint::parse(vs) {
                    Ok(vc) => Some(vc),
                    Err(VersionError::Invalid(m)) => {
                        rejected_decision =
                            Some((Decision::InvalidConstraint, "INVALID_CONSTRAINT", m));
                        None
                    }
                    Err(VersionError::Unsupported(m)) => {
                        rejected_decision =
                            Some((Decision::UnsupportedConstraint, "UNSUPPORTED_CONSTRAINT", m));
                        None
                    }
                    Err(VersionError::Conflict(m)) => {
                        rejected_decision =
                            Some((Decision::ConstraintConflict, "CONSTRAINT_CONFLICT", m));
                        None
                    }
                },
            }
        } else {
            None
        };

        if let Some((dec, code, msg)) = rejected_decision {
            if let Some(res) = commit_and_return_rejection(
                writer,
                &request_id,
                agent,
                &req,
                payload_hash,
                &canonical_payload,
                &scope,
                dec,
                code,
                &msg,
                Vec::new(),
                Vec::new(),
            )
            .await?
            {
                return Ok(res);
            }
            continue;
        }

        // 4. Load candidate installations from read-only DB connection.
        let candidates = {
            let db_p = db_path.to_path_buf();
            let rt = req.resource.resource_type.clone();
            let rn = req.resource.name.clone();
            tokio::task::spawn_blocking(
                move || -> Result<Vec<InstallationRecord>, DatabaseError> {
                    let reader = open_reader_connection(&db_p)?;
                    load_installations_for_resource(&reader, &rt, &rn)
                },
            )
            .await
            .map_err(|e| DatabaseError(e.to_string()))??
        };

        // Filter administratively eligible rows (CURRENT + AUTHORIZED + explicit installation_id).
        let explicit_id = req.constraints.installation_id.as_deref();
        let admin_candidates: Vec<InstallationRecord> = candidates
            .into_iter()
            .filter(|c| c.lifecycle_status == LifecycleStatus::Current)
            .filter(|c| c.authorization_status == AuthorizationStatus::Authorized)
            .filter(|c| explicit_id.map_or(true, |id| c.id == id))
            .collect();

        if admin_candidates.is_empty() {
            if let Some(res) = commit_and_return_rejection(
                writer,
                &request_id,
                agent,
                &req,
                payload_hash,
                &canonical_payload,
                &scope,
                Decision::ResourceUnavailable,
                "RESOURCE_UNAVAILABLE",
                "no authorized current installation matches the requested resource",
                Vec::new(),
                Vec::new(),
            )
            .await?
            {
                return Ok(res);
            }
            continue;
        }

        // Filter by architecture, metadata conflict, and version constraint.
        let mut metadata_conflicts = Vec::new();
        let mut constraint_candidates: Vec<(InstallationRecord, ParsedVersion)> = Vec::new();

        for inst in admin_candidates {
            if let Some(req_arch) = required_arch {
                if inst.architecture != req_arch {
                    continue;
                }
            }
            if compare_claimed_and_metadata(&inst.claimed_version, inst.metadata_version.as_deref())
                == MetadataComparison::Conflict
            {
                metadata_conflicts.push(inst.id.clone());
                continue;
            }
            let Ok(parsed_ver) = ParsedVersion::parse(&inst.claimed_version) else {
                continue;
            };
            if let Some(vc) = &version_constraint {
                if !vc.matches(&parsed_ver) {
                    continue;
                }
            }
            constraint_candidates.push((inst, parsed_ver));
        }

        if constraint_candidates.is_empty() {
            if !metadata_conflicts.is_empty() {
                if let Some(res) = commit_and_return_rejection(
                    writer,
                    &request_id,
                    agent,
                    &req,
                    payload_hash,
                    &canonical_payload,
                    &scope,
                    Decision::IntegrityUnverified,
                    "INTEGRITY_UNVERIFIED",
                    "matching installation has a proven claimed_version vs metadata_version conflict",
                    Vec::new(),
                    Vec::new(),
                )
                .await?
                {
                    return Ok(res);
                }
                continue;
            }
            if let Some(res) = commit_and_return_rejection(
                writer,
                &request_id,
                agent,
                &req,
                payload_hash,
                &canonical_payload,
                &scope,
                Decision::NoCompatibleVersion,
                "NO_COMPATIBLE_VERSION",
                "no authorized installation satisfies version and architecture constraints",
                Vec::new(),
                Vec::new(),
            )
            .await?
            {
                return Ok(res);
            }
            continue;
        }

        // 5. Passive integrity verification on blocking thread pool (OUTSIDE SQLite transaction!).
        let mut verified: Vec<EligibleCandidate> = Vec::new();
        let mut mismatch_events: Vec<serde_json::Value> = Vec::new();
        let mut had_integrity_failure = false;
        let mut had_unavailable_file = false;

        for (inst, parsed_ver) in constraint_candidates {
            let path_owned = inst.canonical_path.clone();
            let expected_path_key = inst.path_key.clone();
            let baseline = inst.baseline_hash;
            let (obs, observed_opt, path_reason, checked_at) =
                tokio::task::spawn_blocking(move || {
                    // Re-validate canonical path identity right before hashing so a post-registration
                    // symlink, junction, hardlink, or alias replacement cannot slip past File::open.
                    match crate::platform::canonicalize_installation_path(&path_owned) {
                        Ok(canon) if canon.path_key == expected_path_key => {
                            let (o, h) = verify_open_entrypoint(
                                &canon.os_path,
                                &baseline,
                                Some(&expected_path_key),
                            );
                            (o, h, None, now_unix_ms())
                        }
                        Ok(_) => (
                            IntegrityObservation::Mismatch,
                            None,
                            Some("PATH_IDENTITY_CHANGED".to_string()),
                            now_unix_ms(),
                        ),
                        Err(pe) if pe.code == "RESOURCE_UNAVAILABLE" => (
                            IntegrityObservation::Missing,
                            None,
                            Some(pe.code.to_string()),
                            now_unix_ms(),
                        ),
                        Err(pe) => (
                            IntegrityObservation::Mismatch,
                            None,
                            Some(pe.code.to_string()),
                            now_unix_ms(),
                        ),
                    }
                })
                .await
                .map_err(|e| DatabaseError(e.to_string()))?;

            match obs {
                IntegrityObservation::Match => {
                    if let Some(observed_hash) = observed_opt {
                        verified.push(EligibleCandidate {
                            record: inst,
                            parsed_version: parsed_ver,
                            observed_hash,
                            checked_at,
                        });
                    }
                }
                IntegrityObservation::Mismatch => {
                    had_integrity_failure = true;
                    mismatch_events.push(serde_json::json!({
                        "request_id": request_id,
                        "installation_id": inst.id,
                        "resource": scope,
                        "observation": obs.as_str(),
                        "reason": path_reason,
                        "baseline_hash": hex::encode(inst.baseline_hash),
                        "observed_hash": observed_opt.map(hex::encode),
                        "hash_scope": HASH_SCOPE_ENTRYPOINT_ONLY
                    }));
                }
                IntegrityObservation::Missing | IntegrityObservation::Unreadable => {
                    had_unavailable_file = true;
                    mismatch_events.push(serde_json::json!({
                        "request_id": request_id,
                        "installation_id": inst.id,
                        "resource": scope,
                        "observation": obs.as_str(),
                        "reason": path_reason,
                        "baseline_hash": hex::encode(inst.baseline_hash),
                        "hash_scope": HASH_SCOPE_ENTRYPOINT_ONLY
                    }));
                }
                IntegrityObservation::Unchecked => {
                    had_integrity_failure = true;
                }
            }
        }

        if verified.is_empty() {
            let (dec, code, msg) = if had_integrity_failure {
                (
                    Decision::IntegrityUnverified,
                    "INTEGRITY_UNVERIFIED",
                    "baseline entrypoint hash mismatch prevented resolution",
                )
            } else if had_unavailable_file {
                (
                    Decision::ResourceUnavailable,
                    "RESOURCE_UNAVAILABLE",
                    "matching installation entrypoint is missing or unreadable",
                )
            } else {
                (
                    Decision::IntegrityUnverified,
                    "INTEGRITY_UNVERIFIED",
                    "entrypoint integrity could not be verified",
                )
            };
            if let Some(res) = commit_and_return_rejection(
                writer,
                &request_id,
                agent,
                &req,
                payload_hash,
                &canonical_payload,
                &scope,
                dec,
                code,
                msg,
                Vec::new(),
                mismatch_events,
            )
            .await?
            {
                return Ok(res);
            }
            continue;
        }

        // 6. Stage B — Deterministic lexicographic ranking.
        let effective_pref = parsed_prefs
            .first()
            .copied()
            .unwrap_or(Preference::ManagedFirst);

        verified.sort_by(|a, b| compare_candidates(a, b, effective_pref));

        let best = &verified[0];
        let tied: Vec<&EligibleCandidate> = verified
            .iter()
            .filter(|c| compare_candidates(best, c, effective_pref) == Ordering::Equal)
            .collect();

        // Ambiguity check: applies EVEN IF both installations share the exact same baseline_hash!
        if tied.len() > 1 {
            let mut ids: Vec<String> = tied.iter().map(|c| c.record.id.clone()).collect();
            // UUID is ONLY used to sort display order, never to select an executable!
            ids.sort();
            if let Some(res) = commit_and_return_rejection(
                writer,
                &request_id,
                agent,
                &req,
                payload_hash,
                &canonical_payload,
                &scope,
                Decision::AmbiguousResource,
                "AMBIGUOUS_RESOURCE",
                "multiple equally ranked installations match; specify constraints.installation_id",
                ids,
                mismatch_events,
            )
            .await?
            {
                return Ok(res);
            }
            continue;
        }

        // 7. Build RESOLVED decision snapshot and commit atomically with DB state re-validation.
        let selection_reason = if explicit_id.is_some() {
            "Explicit installation_id constraint satisfied all policy and integrity checks"
                .to_string()
        } else if best.parsed_version.is_stable() {
            format!(
                "Highest-ranked eligible stable installation (preference: {})",
                effective_pref.as_str()
            )
        } else {
            format!(
                "Highest-ranked eligible prerelease installation (preference: {})",
                effective_pref.as_str()
            )
        };

        let evidence = EvidenceBlock {
            algorithm: "SHA-256".to_string(),
            hash_scope: HASH_SCOPE_ENTRYPOINT_ONLY.to_string(),
            baseline_source: "OWNER_REGISTRATION".to_string(),
            baseline_hash: hex::encode(best.record.baseline_hash),
            observed_hash: hex::encode(best.observed_hash),
            baseline_result: IntegrityObservation::Match.as_str().to_string(),
        };

        let snapshot = serde_json::json!({
            "request": req,
            "decision": Decision::Resolved.as_str(),
            "installation_id": best.record.id,
            "path": best.record.canonical_path,
            "claimed_version": best.record.claimed_version,
            "architecture": best.record.architecture.as_str(),
            "management_type": best.record.management_type.as_str(),
            "metadata_version": best.record.metadata_version,
            "metadata_comparison": compare_claimed_and_metadata(
                &best.record.claimed_version,
                best.record.metadata_version.as_deref()
            ),
            "checked_at": best.checked_at,
            "evidence": evidence,
            "policy_version": POLICY_VERSION,
            "policy_hash": pol_hash_hex,
            "selection_reason": selection_reason,
            "eligible_candidate_count": verified.len(),
            "attempt": attempt + 1
        });

        let expected_candidate = CandidateFactExpectation {
            installation_id: best.record.id.clone(),
            lifecycle_status: best.record.lifecycle_status.as_str().to_string(),
            authorization_status: best.record.authorization_status.as_str().to_string(),
            baseline_hash: best.record.baseline_hash,
        };

        let commit_res = writer
            .commit_resolution(CommitResolutionInput {
                request_id: request_id.clone(),
                agent_id: agent.id.clone(),
                idempotency_key: req.idempotency_key.clone(),
                payload_hash,
                canonical_payload: canonical_payload.clone(),
                resource_scope: scope.clone(),
                decision: Decision::Resolved,
                installation_id: Some(best.record.id.clone()),
                checked_at: Some(best.checked_at),
                decision_snapshot: snapshot,
                policy_version: POLICY_VERSION,
                policy_hash: pol_hash,
                expected_candidate: Some(expected_candidate),
                audit_mismatch_events: mismatch_events,
            })
            .await?;

        match commit_res {
            CommitResolutionOutcome::Committed => {
                return Ok(ResolveApiResult::Resolved(ResolutionSuccessResponse {
                    request_id,
                    decision: Decision::Resolved.as_str().to_string(),
                    replayed: false,
                    installation_id: best.record.id.clone(),
                    path: best.record.canonical_path.clone(),
                    claimed_version: best.record.claimed_version.clone(),
                    architecture: best.record.architecture.as_str().to_string(),
                    checked_at: best.checked_at,
                    evidence,
                    policy_version: POLICY_VERSION,
                    policy_hash: pol_hash_hex,
                    selection_reason,
                }));
            }
            CommitResolutionOutcome::AlreadyExists { .. } => {
                // Retry loop will read and validate replay.
                continue;
            }
            CommitResolutionOutcome::StateChangedRetry => {
                // Registry/permission/agent changed while hashing; retry deterministically.
                continue;
            }
        }
    }

    Ok(ResolveApiResult::ProtocolError {
        http_status: 503,
        code: "STATE_CHANGED_RETRY_EXHAUSTED",
        message: "registry or authorization state changed repeatedly during resolution".to_string(),
    })
}

/// Lexicographic ranking comparator (smaller = higher priority for ascending sort):
/// 1. Stable release over prerelease.
/// 2. Higher compatible version over lower.
/// 3. Management type preference (`managed_first` or `external_first`).
///    Note: UUID is deliberately NOT used here so equal candidates trigger AMBIGUOUS_RESOURCE.
fn compare_candidates(a: &EligibleCandidate, b: &EligibleCandidate, pref: Preference) -> Ordering {
    // 1. Stable > prerelease.
    match (a.parsed_version.is_stable(), b.parsed_version.is_stable()) {
        (true, false) => return Ordering::Less,
        (false, true) => return Ordering::Greater,
        _ => {}
    }
    // 2. Highest version first.
    match b.parsed_version.cmp(&a.parsed_version) {
        Ordering::Equal => {}
        ord => return ord,
    }
    // 3. Declared preference (default: managed_first).
    let rank_mgmt = |m: ManagementType| match (pref, m) {
        (Preference::ManagedFirst, ManagementType::Managed) => 0u8,
        (Preference::ManagedFirst, ManagementType::External) => 1u8,
        (Preference::ExternalFirst, ManagementType::External) => 0u8,
        (Preference::ExternalFirst, ManagementType::Managed) => 1u8,
    };
    rank_mgmt(a.record.management_type).cmp(&rank_mgmt(b.record.management_type))
}

#[allow(clippy::too_many_arguments)]
async fn commit_and_return_rejection(
    writer: &WriterHandle,
    request_id: &str,
    agent: &AuthenticatedAgent,
    req: &ResolutionRequest,
    payload_hash: [u8; 32],
    canonical_payload: &str,
    scope: &str,
    decision: Decision,
    code: &str,
    message: &str,
    ambiguous_candidates: Vec<String>,
    audit_mismatch_events: Vec<serde_json::Value>,
) -> Result<Option<ResolveApiResult>, DatabaseError> {
    let pol_hash = active_policy_hash();
    let pol_hash_hex = active_policy_hash_hex();
    let snapshot = serde_json::json!({
        "request": req,
        "decision": decision.as_str(),
        "code": code,
        "message": message,
        "ambiguous_candidates": ambiguous_candidates,
        "policy_version": POLICY_VERSION,
        "policy_hash": pol_hash_hex
    });

    let outcome = writer
        .commit_resolution(CommitResolutionInput {
            request_id: request_id.to_string(),
            agent_id: agent.id.clone(),
            idempotency_key: req.idempotency_key.clone(),
            payload_hash,
            canonical_payload: canonical_payload.to_string(),
            resource_scope: scope.to_string(),
            decision,
            installation_id: None,
            checked_at: None,
            decision_snapshot: snapshot,
            policy_version: POLICY_VERSION,
            policy_hash: pol_hash,
            expected_candidate: None,
            audit_mismatch_events,
        })
        .await?;

    if let CommitResolutionOutcome::AlreadyExists {
        existing_payload_hash,
        ..
    } = outcome
    {
        if existing_payload_hash != payload_hash {
            return Ok(Some(ResolveApiResult::ProtocolError {
                http_status: 409,
                code: "IDEMPOTENCY_CONFLICT",
                message: "idempotency_key was already used with a different request payload"
                    .to_string(),
            }));
        }
        // Return None so the caller re-reads the winning committed record and enforces
        // historical response consistency via build_replay_response.
        return Ok(None);
    }

    Ok(Some(ResolveApiResult::Rejected {
        http_status: status_for_decision(decision),
        body: ResolutionRejectedResponse {
            request_id: request_id.to_string(),
            decision: decision.as_str().to_string(),
            replayed: false,
            code: code.to_string(),
            message: message.to_string(),
            policy_version: POLICY_VERSION,
            policy_hash: pol_hash_hex,
            ambiguous_candidates,
        },
    }))
}
