use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::fmt;

use crate::authentication::{AgentRole, AgentStatus, AuthenticatedAgent};
use crate::config::validate_scope;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Capability {
    #[serde(rename = "resource.resolve")]
    ResourceResolve,
    #[serde(rename = "resource.register")]
    ResourceRegister,
    #[serde(rename = "resource.authorize")]
    ResourceAuthorize,
    #[serde(rename = "audit.read")]
    AuditRead,
    #[serde(rename = "agent.manage")]
    AgentManage,
}

impl Capability {
    pub fn as_str(self) -> &'static str {
        match self {
            Capability::ResourceResolve => "resource.resolve",
            Capability::ResourceRegister => "resource.register",
            Capability::ResourceAuthorize => "resource.authorize",
            Capability::AuditRead => "audit.read",
            Capability::AgentManage => "agent.manage",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "resource.resolve" => Some(Capability::ResourceResolve),
            "resource.register" => Some(Capability::ResourceRegister),
            "resource.authorize" => Some(Capability::ResourceAuthorize),
            "audit.read" => Some(Capability::AuditRead),
            "agent.manage" => Some(Capability::AgentManage),
            _ => None,
        }
    }

    pub fn requires_owner(self) -> bool {
        !matches!(self, Capability::ResourceResolve)
    }

    pub const ALL: [Capability; 5] = [
        Capability::ResourceResolve,
        Capability::ResourceRegister,
        Capability::ResourceAuthorize,
        Capability::AuditRead,
        Capability::AgentManage,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PermissionEffect {
    Allow,
    Deny,
}

impl PermissionEffect {
    pub fn as_str(self) -> &'static str {
        match self {
            PermissionEffect::Allow => "ALLOW",
            PermissionEffect::Deny => "DENY",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ALLOW" => Some(PermissionEffect::Allow),
            "DENY" => Some(PermissionEffect::Deny),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PermissionError(pub String);

impl fmt::Display for PermissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for PermissionError {}

pub fn resource_scope(resource_type: &str, resource_name: &str) -> String {
    format!("{resource_type}:{resource_name}")
}

/// Evaluates whether `agent` is authorized to exercise `capability` on `scope`.
///
/// Rules:
/// 1. Agent must be ACTIVE.
/// 2. Administrative capabilities (`resource.register`, `resource.authorize`,
///    `audit.read`, `agent.manage`) require role OWNER.
/// 3. Default DENY.
/// 4. Any matching DENY (either exact `scope` or wildcard `*`) overrides ALLOW.
pub fn is_permitted(
    conn: &Connection,
    agent: &AuthenticatedAgent,
    capability: Capability,
    scope: &str,
) -> Result<bool, PermissionError> {
    if agent.status != AgentStatus::Active {
        return Ok(false);
    }
    if capability.requires_owner() && agent.role != AgentRole::Owner {
        return Ok(false);
    }
    validate_scope(scope).map_err(|e| PermissionError(e.to_string()))?;

    let mut stmt = conn
        .prepare(
            "SELECT scope, effect
             FROM permissions
             WHERE agent_id = ?1
               AND capability = ?2
               AND (scope = ?3 OR scope = '*')",
        )
        .map_err(|e| PermissionError(e.to_string()))?;

    let rows = stmt
        .query_map(params![agent.id, capability.as_str(), scope], |row| {
            let effect_str: String = row.get(1)?;
            Ok(effect_str)
        })
        .map_err(|e| PermissionError(e.to_string()))?;

    let mut allowed = false;
    for row in rows {
        let effect_str = row.map_err(|e| PermissionError(e.to_string()))?;
        match PermissionEffect::parse(&effect_str) {
            Some(PermissionEffect::Deny) => return Ok(false),
            Some(PermissionEffect::Allow) => allowed = true,
            None => {
                return Err(PermissionError(
                    "invalid stored permission effect".to_string(),
                ))
            }
        }
    }

    Ok(allowed)
}

/// Checks if the agent has ANY `ALLOW` permission for `resource.resolve` (used for `/api/v1/resources` entry).
pub fn has_any_resolve_permission(
    conn: &Connection,
    agent: &AuthenticatedAgent,
) -> Result<bool, PermissionError> {
    if agent.status != AgentStatus::Active {
        return Ok(false);
    }
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM permissions
             WHERE agent_id = ?1
               AND capability = 'resource.resolve'
               AND effect = 'ALLOW'",
            params![agent.id],
            |row| row.get(0),
        )
        .map_err(|e| PermissionError(e.to_string()))?;
    Ok(count > 0)
}
