use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::audit::append_audit_in_tx;
use crate::authentication::AuthenticatedAgent;
use crate::authorization::{is_permitted, resource_scope, Capability};
use crate::config::{
    new_uuid_v4, now_unix_ms, validate_resource_name, validate_resource_type, validate_uuid_v4,
};
use crate::database::DatabaseError;
use crate::integrity::{
    compare_claimed_and_metadata, Architecture, MetadataComparison, HASH_SCOPE_ENTRYPOINT_ONLY,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ManagementType {
    Managed,
    External,
}

impl ManagementType {
    pub fn as_str(self) -> &'static str {
        match self {
            ManagementType::Managed => "MANAGED",
            ManagementType::External => "EXTERNAL",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "MANAGED" => Some(ManagementType::Managed),
            "EXTERNAL" => Some(ManagementType::External),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LifecycleStatus {
    Current,
    Superseded,
    Retired,
}

impl LifecycleStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            LifecycleStatus::Current => "CURRENT",
            LifecycleStatus::Superseded => "SUPERSEDED",
            LifecycleStatus::Retired => "RETIRED",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "CURRENT" => Some(LifecycleStatus::Current),
            "SUPERSEDED" => Some(LifecycleStatus::Superseded),
            "RETIRED" => Some(LifecycleStatus::Retired),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AuthorizationStatus {
    Unauthorized,
    Authorized,
    Revoked,
}

impl AuthorizationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthorizationStatus::Unauthorized => "UNAUTHORIZED",
            AuthorizationStatus::Authorized => "AUTHORIZED",
            AuthorizationStatus::Revoked => "REVOKED",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "UNAUTHORIZED" => Some(AuthorizationStatus::Unauthorized),
            "AUTHORIZED" => Some(AuthorizationStatus::Authorized),
            "REVOKED" => Some(AuthorizationStatus::Revoked),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct InstallationRecord {
    pub id: String,
    pub resource_id: String,
    pub resource_type: String,
    pub resource_name: String,
    pub claimed_version: String,
    pub architecture: Architecture,
    pub canonical_path: String,
    pub path_key: String,
    pub management_type: ManagementType,
    pub baseline_hash: [u8; 32],
    pub hash_scope: String,
    pub metadata_version: Option<String>,
    pub registered_by: String,
    pub registered_at: i64,
    pub lifecycle_status: LifecycleStatus,
    pub lifecycle_changed_at: i64,
    pub authorization_status: AuthorizationStatus,
    pub superseded_by: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RegisterInstallationInput {
    pub actor_id: String,
    pub resource_type: String,
    pub resource_name: String,
    pub claimed_version: String,
    pub architecture: Architecture,
    pub canonical_path: String,
    pub path_key: String,
    pub management_type: ManagementType,
    pub baseline_hash: [u8; 32],
    pub metadata_version: Option<String>,
    pub metadata_status: String,
    pub file_identity_note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegisterInstallationOutcome {
    pub installation_id: String,
    pub resource_id: String,
    pub lifecycle_status: String,
    pub authorization_status: String,
    pub superseded_installation_id: Option<String>,
    pub identical_existing: bool,
    pub baseline_hash: String,
    pub hash_scope: String,
    pub architecture: String,
    pub metadata_version: Option<String>,
    pub metadata_status: String,
    pub metadata_comparison: MetadataComparison,
    pub canonical_path: String,
}

/// Registers an installation inside one atomic SQLite transaction.
/// - Always starts new installations as `CURRENT` + `UNAUTHORIZED`.
/// - Identical re-registration returns the existing CURRENT record without creating duplicates.
/// - Changed baseline or identity on the same `path_key` marks the old row `SUPERSEDED` with
///   `superseded_by` pointing to the new record (using the deferred FK constraint) and never
///   inherits authorization.
pub fn register_installation_in_tx(
    conn: &mut Connection,
    input: RegisterInstallationInput,
) -> Result<RegisterInstallationOutcome, DatabaseError> {
    let res_type =
        validate_resource_type(&input.resource_type).map_err(|e| DatabaseError(e.to_string()))?;
    validate_resource_name(&input.resource_name).map_err(|e| DatabaseError(e.to_string()))?;

    let metadata_comparison =
        compare_claimed_and_metadata(&input.claimed_version, input.metadata_version.as_deref());
    let now = now_unix_ms();

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| DatabaseError(format!("failed to begin registration tx: {e}")))?;

    // Find or create resource identity row.
    let existing_resource_id: Option<String> = tx
        .query_row(
            "SELECT id FROM resources WHERE type = ?1 AND name = ?2",
            params![res_type, input.resource_name],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| DatabaseError(e.to_string()))?;

    let resource_id = match existing_resource_id {
        Some(id) => id,
        None => {
            let id = new_uuid_v4();
            tx.execute(
                "INSERT INTO resources (id, type, name, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![id, res_type, input.resource_name, now],
            )
            .map_err(|e| DatabaseError(format!("failed to insert resource: {e}")))?;
            id
        }
    };

    // Check if a CURRENT installation already exists for this path_key.
    #[allow(clippy::type_complexity)]
    let existing_current: Option<(
        String,
        String,
        String,
        String,
        String,
        Vec<u8>,
        Option<String>,
        String,
    )> = tx
        .query_row(
            "SELECT id, resource_id, claimed_version, architecture, management_type,
                    baseline_hash, metadata_version, authorization_status
             FROM resource_installations
             WHERE path_key = ?1 AND lifecycle_status = 'CURRENT'",
            params![input.path_key],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional()
        .map_err(|e| DatabaseError(e.to_string()))?;

    let mut superseded_id: Option<String> = None;

    if let Some((
        old_id,
        old_res_id,
        old_ver,
        old_arch,
        old_mgmt,
        old_hash,
        old_meta_ver,
        old_auth,
    )) = existing_current
    {
        let identical = old_res_id == resource_id
            && old_ver == input.claimed_version
            && old_arch == input.architecture.as_str()
            && old_mgmt == input.management_type.as_str()
            && old_hash.as_slice() == input.baseline_hash.as_slice()
            && old_meta_ver == input.metadata_version;

        if identical {
            // Identical re-registration must not produce a duplicate CURRENT record.
            tx.commit().map_err(|e| DatabaseError(e.to_string()))?;
            return Ok(RegisterInstallationOutcome {
                installation_id: old_id,
                resource_id,
                lifecycle_status: LifecycleStatus::Current.as_str().to_string(),
                authorization_status: old_auth,
                superseded_installation_id: None,
                identical_existing: true,
                baseline_hash: hex::encode(input.baseline_hash),
                hash_scope: HASH_SCOPE_ENTRYPOINT_ONLY.to_string(),
                architecture: input.architecture.as_str().to_string(),
                metadata_version: input.metadata_version,
                metadata_status: input.metadata_status,
                metadata_comparison,
                canonical_path: input.canonical_path,
            });
        }

        // Different baseline or claimed identity -> supersede old record atomically.
        let new_id = new_uuid_v4();
        tx.execute(
            "UPDATE resource_installations
             SET lifecycle_status = 'SUPERSEDED',
                 lifecycle_changed_at = ?1,
                 superseded_by = ?2
             WHERE id = ?3 AND lifecycle_status = 'CURRENT'",
            params![now, new_id, old_id],
        )
        .map_err(|e| DatabaseError(format!("failed to supersede existing installation: {e}")))?;

        superseded_id = Some(old_id);

        insert_installation_row(&tx, &new_id, &resource_id, &input, now)?;

        append_audit_in_tx(
            &tx,
            Some(&input.actor_id),
            "installation.superseded",
            &serde_json::json!({
                "old_installation_id": superseded_id,
                "new_installation_id": new_id,
                "resource_id": resource_id,
                "resource": resource_scope(res_type, &input.resource_name),
                "path": input.canonical_path,
                "new_claimed_version": input.claimed_version,
                "new_baseline_hash": hex::encode(input.baseline_hash),
                "authorization_inherited": false
            }),
            now,
        )
        .map_err(|e| DatabaseError(e.to_string()))?;

        append_audit_in_tx(
            &tx,
            Some(&input.actor_id),
            "resource.registered",
            &serde_json::json!({
                "installation_id": new_id,
                "resource_id": resource_id,
                "resource": resource_scope(res_type, &input.resource_name),
                "claimed_version": input.claimed_version,
                "architecture": input.architecture.as_str(),
                "management_type": input.management_type.as_str(),
                "canonical_path": input.canonical_path,
                "baseline_hash": hex::encode(input.baseline_hash),
                "hash_scope": HASH_SCOPE_ENTRYPOINT_ONLY,
                "metadata_version": input.metadata_version,
                "metadata_status": input.metadata_status,
                "metadata_comparison": metadata_comparison,
                "file_identity": input.file_identity_note,
                "authorization_status": AuthorizationStatus::Unauthorized.as_str()
            }),
            now,
        )
        .map_err(|e| DatabaseError(e.to_string()))?;

        tx.commit()
            .map_err(|e| DatabaseError(format!("failed to commit supersession tx: {e}")))?;

        return Ok(RegisterInstallationOutcome {
            installation_id: new_id,
            resource_id,
            lifecycle_status: LifecycleStatus::Current.as_str().to_string(),
            authorization_status: AuthorizationStatus::Unauthorized.as_str().to_string(),
            superseded_installation_id: superseded_id,
            identical_existing: false,
            baseline_hash: hex::encode(input.baseline_hash),
            hash_scope: HASH_SCOPE_ENTRYPOINT_ONLY.to_string(),
            architecture: input.architecture.as_str().to_string(),
            metadata_version: input.metadata_version,
            metadata_status: input.metadata_status,
            metadata_comparison,
            canonical_path: input.canonical_path,
        });
    }

    let new_id = new_uuid_v4();
    insert_installation_row(&tx, &new_id, &resource_id, &input, now)?;

    append_audit_in_tx(
        &tx,
        Some(&input.actor_id),
        "resource.registered",
        &serde_json::json!({
            "installation_id": new_id,
            "resource_id": resource_id,
            "resource": resource_scope(res_type, &input.resource_name),
            "claimed_version": input.claimed_version,
            "architecture": input.architecture.as_str(),
            "management_type": input.management_type.as_str(),
            "canonical_path": input.canonical_path,
            "baseline_hash": hex::encode(input.baseline_hash),
            "hash_scope": HASH_SCOPE_ENTRYPOINT_ONLY,
            "metadata_version": input.metadata_version,
            "metadata_status": input.metadata_status,
            "metadata_comparison": metadata_comparison,
            "file_identity": input.file_identity_note,
            "authorization_status": AuthorizationStatus::Unauthorized.as_str()
        }),
        now,
    )
    .map_err(|e| DatabaseError(e.to_string()))?;

    tx.commit()
        .map_err(|e| DatabaseError(format!("failed to commit registration tx: {e}")))?;

    Ok(RegisterInstallationOutcome {
        installation_id: new_id,
        resource_id,
        lifecycle_status: LifecycleStatus::Current.as_str().to_string(),
        authorization_status: AuthorizationStatus::Unauthorized.as_str().to_string(),
        superseded_installation_id: None,
        identical_existing: false,
        baseline_hash: hex::encode(input.baseline_hash),
        hash_scope: HASH_SCOPE_ENTRYPOINT_ONLY.to_string(),
        architecture: input.architecture.as_str().to_string(),
        metadata_version: input.metadata_version,
        metadata_status: input.metadata_status,
        metadata_comparison,
        canonical_path: input.canonical_path,
    })
}

fn insert_installation_row(
    tx: &Connection,
    installation_id: &str,
    resource_id: &str,
    input: &RegisterInstallationInput,
    now: i64,
) -> Result<(), DatabaseError> {
    tx.execute(
        "INSERT INTO resource_installations (
            id, resource_id, claimed_version, architecture, canonical_path, path_key,
            management_type, baseline_hash, hash_scope, metadata_version,
            registered_by, registered_at, lifecycle_status, lifecycle_changed_at,
            authorization_status, superseded_by
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'CURRENT', ?12, 'UNAUTHORIZED', NULL)",
        params![
            installation_id,
            resource_id,
            input.claimed_version,
            input.architecture.as_str(),
            input.canonical_path,
            input.path_key,
            input.management_type.as_str(),
            input.baseline_hash.as_slice(),
            HASH_SCOPE_ENTRYPOINT_ONLY,
            input.metadata_version,
            input.actor_id,
            now
        ],
    )
    .map_err(|e| DatabaseError(format!("failed to insert installation row: {e}")))?;
    Ok(())
}

pub fn authorize_installation_in_tx(
    conn: &mut Connection,
    actor_id: &str,
    installation_id: &str,
) -> Result<(), DatabaseError> {
    let valid_id = validate_uuid_v4(installation_id).map_err(|e| DatabaseError(e.to_string()))?;
    let now = now_unix_ms();

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| DatabaseError(e.to_string()))?;

    let row: Option<(String, String, String, String)> = tx
        .query_row(
            "SELECT i.lifecycle_status, i.authorization_status, r.type, r.name
             FROM resource_installations i
             JOIN resources r ON r.id = i.resource_id
             WHERE i.id = ?1",
            params![valid_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| DatabaseError(e.to_string()))?;

    let Some((lifecycle, prev_auth, res_type, res_name)) = row else {
        return Err(DatabaseError("RESOURCE_NOT_FOUND".to_string()));
    };

    if lifecycle != LifecycleStatus::Current.as_str() {
        return Err(DatabaseError(
            "cannot authorize a non-CURRENT installation".to_string(),
        ));
    }

    tx.execute(
        "UPDATE resource_installations SET authorization_status = 'AUTHORIZED' WHERE id = ?1",
        params![valid_id],
    )
    .map_err(|e| DatabaseError(format!("failed to authorize installation: {e}")))?;

    append_audit_in_tx(
        &tx,
        Some(actor_id),
        "installation.authorized",
        &serde_json::json!({
            "installation_id": valid_id,
            "resource": resource_scope(&res_type, &res_name),
            "previous_authorization": prev_auth,
            "authorization_status": "AUTHORIZED"
        }),
        now,
    )
    .map_err(|e| DatabaseError(e.to_string()))?;

    tx.commit()
        .map_err(|e| DatabaseError(format!("failed to commit authorization: {e}")))?;
    Ok(())
}

pub fn revoke_installation_in_tx(
    conn: &mut Connection,
    actor_id: &str,
    installation_id: &str,
) -> Result<(), DatabaseError> {
    let valid_id = validate_uuid_v4(installation_id).map_err(|e| DatabaseError(e.to_string()))?;
    let now = now_unix_ms();

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| DatabaseError(e.to_string()))?;

    let row: Option<(String, String, String)> = tx
        .query_row(
            "SELECT i.authorization_status, r.type, r.name
             FROM resource_installations i
             JOIN resources r ON r.id = i.resource_id
             WHERE i.id = ?1",
            params![valid_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| DatabaseError(e.to_string()))?;

    let Some((prev_auth, res_type, res_name)) = row else {
        return Err(DatabaseError("RESOURCE_NOT_FOUND".to_string()));
    };

    tx.execute(
        "UPDATE resource_installations SET authorization_status = 'REVOKED' WHERE id = ?1",
        params![valid_id],
    )
    .map_err(|e| DatabaseError(format!("failed to revoke installation: {e}")))?;

    append_audit_in_tx(
        &tx,
        Some(actor_id),
        "installation.revoked",
        &serde_json::json!({
            "installation_id": valid_id,
            "resource": resource_scope(&res_type, &res_name),
            "previous_authorization": prev_auth,
            "authorization_status": "REVOKED"
        }),
        now,
    )
    .map_err(|e| DatabaseError(e.to_string()))?;

    tx.commit()
        .map_err(|e| DatabaseError(format!("failed to commit revocation: {e}")))?;
    Ok(())
}

/// Loads all installations for a given resource identity (type, name).
pub fn load_installations_for_resource(
    conn: &Connection,
    resource_type: &str,
    resource_name: &str,
) -> Result<Vec<InstallationRecord>, DatabaseError> {
    let mut stmt = conn
        .prepare(
            "SELECT i.id, i.resource_id, r.type, r.name, i.claimed_version, i.architecture,
                    i.canonical_path, i.path_key, i.management_type, i.baseline_hash,
                    i.hash_scope, i.metadata_version, i.registered_by, i.registered_at,
                    i.lifecycle_status, i.lifecycle_changed_at, i.authorization_status,
                    i.superseded_by
             FROM resource_installations i
             JOIN resources r ON r.id = i.resource_id
             WHERE r.type = ?1 AND r.name = ?2
             ORDER BY i.id ASC",
        )
        .map_err(|e| DatabaseError(e.to_string()))?;

    let rows = stmt
        .query_map(
            params![resource_type, resource_name],
            decode_installation_row,
        )
        .map_err(|e| DatabaseError(e.to_string()))?;

    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| DatabaseError(e.to_string()))?);
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct VisibleInstallationView {
    pub installation_id: String,
    pub claimed_version: String,
    pub architecture: String,
    pub management_type: String,
    pub lifecycle_status: String,
    pub authorization_status: String,
    pub baseline_hash: String,
    pub hash_scope: String,
    pub metadata_version: Option<String>,
    pub registered_at: i64,
    pub superseded_by: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VisibleResourceView {
    pub resource_id: String,
    #[serde(rename = "type")]
    pub resource_type: String,
    pub name: String,
    pub installations: Vec<VisibleInstallationView>,
}

/// Lists only resources and installations the authenticated agent is permitted to see.
/// Non-authorized agents never learn about forbidden resources.
pub fn list_visible_resources(
    conn: &Connection,
    agent: &AuthenticatedAgent,
) -> Result<Vec<VisibleResourceView>, DatabaseError> {
    let mut stmt = conn
        .prepare(
            "SELECT r.id, r.type, r.name,
                    i.id, i.claimed_version, i.architecture, i.management_type,
                    i.lifecycle_status, i.authorization_status, i.baseline_hash,
                    i.hash_scope, i.metadata_version, i.registered_at, i.superseded_by
             FROM resources r
             LEFT JOIN resource_installations i ON i.resource_id = r.id
             ORDER BY r.type ASC, r.name ASC, i.id ASC",
        )
        .map_err(|e| DatabaseError(e.to_string()))?;

    let mut rows = stmt.query([]).map_err(|e| DatabaseError(e.to_string()))?;
    let mut result: Vec<VisibleResourceView> = Vec::new();

    while let Some(row) = rows.next().map_err(|e| DatabaseError(e.to_string()))? {
        let res_id: String = row.get(0).map_err(|e| DatabaseError(e.to_string()))?;
        let res_type: String = row.get(1).map_err(|e| DatabaseError(e.to_string()))?;
        let res_name: String = row.get(2).map_err(|e| DatabaseError(e.to_string()))?;
        let scope = resource_scope(&res_type, &res_name);

        let allowed = is_permitted(conn, agent, Capability::ResourceResolve, &scope)
            .map_err(|e| DatabaseError(e.to_string()))?;
        if !allowed {
            continue;
        }

        if result.last().map(|r| r.resource_id.as_str()) != Some(res_id.as_str()) {
            result.push(VisibleResourceView {
                resource_id: res_id,
                resource_type: res_type,
                name: res_name,
                installations: Vec::new(),
            });
        }

        let inst_id: Option<String> = row.get(3).map_err(|e| DatabaseError(e.to_string()))?;
        if let Some(id) = inst_id {
            let lifecycle: String = row.get(7).map_err(|e| DatabaseError(e.to_string()))?;
            let auth: String = row.get(8).map_err(|e| DatabaseError(e.to_string()))?;

            // Non-OWNER agents only see CURRENT + AUTHORIZED installations.
            if agent.role != crate::authentication::AgentRole::Owner
                && (lifecycle != LifecycleStatus::Current.as_str()
                    || auth != AuthorizationStatus::Authorized.as_str())
            {
                continue;
            }

            let hash_vec: Vec<u8> = row.get(9).map_err(|e| DatabaseError(e.to_string()))?;
            result
                .last_mut()
                .unwrap()
                .installations
                .push(VisibleInstallationView {
                    installation_id: id,
                    claimed_version: row.get(4).map_err(|e| DatabaseError(e.to_string()))?,
                    architecture: row.get(5).map_err(|e| DatabaseError(e.to_string()))?,
                    management_type: row.get(6).map_err(|e| DatabaseError(e.to_string()))?,
                    lifecycle_status: lifecycle,
                    authorization_status: auth,
                    baseline_hash: hex::encode(hash_vec),
                    hash_scope: row.get(10).map_err(|e| DatabaseError(e.to_string()))?,
                    metadata_version: row.get(11).map_err(|e| DatabaseError(e.to_string()))?,
                    registered_at: row.get(12).map_err(|e| DatabaseError(e.to_string()))?,
                    superseded_by: row.get(13).map_err(|e| DatabaseError(e.to_string()))?,
                });
        }
    }

    // Hide empty resources from non-OWNER agents.
    if agent.role != crate::authentication::AgentRole::Owner {
        result.retain(|r| !r.installations.is_empty());
    }

    Ok(result)
}

fn decode_installation_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<InstallationRecord> {
    let arch_str: String = row.get(5)?;
    let mgmt_str: String = row.get(8)?;
    let hash_vec: Vec<u8> = row.get(9)?;
    let lifecycle_str: String = row.get(14)?;
    let auth_str: String = row.get(16)?;

    let hash_arr: [u8; 32] = hash_vec.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            9,
            rusqlite::types::Type::Blob,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "baseline_hash must be 32 bytes",
            )),
        )
    })?;

    Ok(InstallationRecord {
        id: row.get(0)?,
        resource_id: row.get(1)?,
        resource_type: row.get(2)?,
        resource_name: row.get(3)?,
        claimed_version: row.get(4)?,
        architecture: Architecture::parse(&arch_str).unwrap_or(Architecture::Unknown),
        canonical_path: row.get(6)?,
        path_key: row.get(7)?,
        management_type: ManagementType::parse(&mgmt_str).unwrap_or(ManagementType::External),
        baseline_hash: hash_arr,
        hash_scope: row.get(10)?,
        metadata_version: row.get(11)?,
        registered_by: row.get(12)?,
        registered_at: row.get(13)?,
        lifecycle_status: LifecycleStatus::parse(&lifecycle_str)
            .unwrap_or(LifecycleStatus::Retired),
        lifecycle_changed_at: row.get(15)?,
        authorization_status: AuthorizationStatus::parse(&auth_str)
            .unwrap_or(AuthorizationStatus::Unauthorized),
        superseded_by: row.get(17)?,
    })
}
