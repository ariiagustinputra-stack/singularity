use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;

pub const TOKEN_ENTROPY_BYTES: usize = 32; // 256-bit cryptographically secure random token.

/// Wrapper for raw bearer tokens that prevents accidental logging or Debug formatting.
pub struct SecretToken(String);

impl SecretToken {
    pub fn generate() -> Result<Self, AuthError> {
        let mut bytes = [0u8; TOKEN_ENTROPY_BYTES];
        getrandom::getrandom(&mut bytes)
            .map_err(|e| AuthError::Internal(format!("CSPRNG failed: {e}")))?;
        Ok(Self(hex::encode(bytes)))
    }

    pub fn from_raw(raw: String) -> Result<Self, AuthError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AuthError::AuthRequired);
        }
        if trimmed.len() < 32 || trimmed.len() > 256 {
            return Err(AuthError::InvalidToken);
        }
        if !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(AuthError::InvalidToken);
        }
        Ok(Self(trimmed.to_string()))
    }

    /// Exposes the raw token strictly for one-time CLI issuance display.
    pub fn expose_for_one_time_display(&self) -> &str {
        &self.0
    }

    pub fn sha256(&self) -> [u8; 32] {
        hash_token(&self.0)
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretToken([REDACTED])")
    }
}

impl Drop for SecretToken {
    fn drop(&mut self) {
        // Best-effort overwrite in memory on drop.
        unsafe {
            let bytes = self.0.as_bytes_mut();
            for b in bytes {
                std::ptr::write_volatile(b, 0);
            }
        }
    }
}

pub fn hash_token(raw_token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    hasher.finalize().into()
}

pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.ct_eq(b).into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AgentRole {
    Owner,
    Agent,
}

impl AgentRole {
    pub fn as_str(self) -> &'static str {
        match self {
            AgentRole::Owner => "OWNER",
            AgentRole::Agent => "AGENT",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "OWNER" => Some(AgentRole::Owner),
            "AGENT" => Some(AgentRole::Agent),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AgentStatus {
    Active,
    Disabled,
}

impl AgentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            AgentStatus::Active => "ACTIVE",
            AgentStatus::Disabled => "DISABLED",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ACTIVE" => Some(AgentStatus::Active),
            "DISABLED" => Some(AgentStatus::Disabled),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthenticatedAgent {
    pub id: String,
    pub name: String,
    pub role: AgentRole,
    pub status: AgentStatus,
}

#[derive(Debug, Clone)]
pub enum AuthError {
    AuthRequired,
    InvalidToken,
    AgentDisabled,
    Internal(String),
}

impl AuthError {
    pub fn code(&self) -> &'static str {
        match self {
            AuthError::AuthRequired => "AUTH_REQUIRED",
            AuthError::InvalidToken => "INVALID_TOKEN",
            AuthError::AgentDisabled => "INVALID_TOKEN",
            AuthError::Internal(_) => "INTERNAL_ERROR",
        }
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::AuthRequired => f.write_str("authentication required"),
            AuthError::InvalidToken => f.write_str("invalid authentication token"),
            AuthError::AgentDisabled => f.write_str("agent account is disabled"),
            AuthError::Internal(msg) => write!(f, "internal authentication error: {msg}"),
        }
    }
}

impl std::error::Error for AuthError {}

/// Extracts a bearer token from an HTTP Authorization header value.
pub fn extract_bearer_token(header_value: Option<&str>) -> Result<SecretToken, AuthError> {
    let raw_header = header_value.ok_or(AuthError::AuthRequired)?;
    let Some((scheme, token)) = raw_header.split_once(' ') else {
        return Err(AuthError::InvalidToken);
    };
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(AuthError::InvalidToken);
    }
    SecretToken::from_raw(token.to_string())
}

/// Verifies a bearer token against stored SHA-256 hashes using constant-time comparison.
/// Never leaks or logs raw tokens.
pub fn authenticate_token(
    conn: &Connection,
    token: &SecretToken,
) -> Result<AuthenticatedAgent, AuthError> {
    let candidate_hash = token.sha256();
    let row: Option<(String, String, String, Vec<u8>, String)> = conn
        .query_row(
            "SELECT id, name, role, token_hash, status
             FROM agents
             WHERE token_hash = ?1",
            params![candidate_hash.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|e| AuthError::Internal(e.to_string()))?;

    let Some((id, name, role_str, stored_vec, status_str)) = row else {
        return Err(AuthError::InvalidToken);
    };

    let stored_hash: [u8; 32] = stored_vec
        .try_into()
        .map_err(|_| AuthError::Internal("corrupt stored token_hash length".to_string()))?;

    if !constant_time_eq_32(&candidate_hash, &stored_hash) {
        return Err(AuthError::InvalidToken);
    }

    let role = AgentRole::parse(&role_str)
        .ok_or_else(|| AuthError::Internal("invalid stored agent role".to_string()))?;
    let status = AgentStatus::parse(&status_str)
        .ok_or_else(|| AuthError::Internal("invalid stored agent status".to_string()))?;

    if status != AgentStatus::Active {
        return Err(AuthError::AgentDisabled);
    }

    Ok(AuthenticatedAgent {
        id,
        name,
        role,
        status,
    })
}

/// Verifies that an OWNER already exists in the database (prevents silent double-bootstrap).
pub fn owner_exists(conn: &Connection) -> Result<bool, AuthError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM agents WHERE role = 'OWNER' LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| AuthError::Internal(e.to_string()))?;
    Ok(exists.is_some())
}

/// Authenticates an active OWNER token for offline administrative CLI operations.
pub fn authenticate_owner(
    conn: &Connection,
    token: &SecretToken,
) -> Result<AuthenticatedAgent, AuthError> {
    let agent = authenticate_token(conn, token)?;
    if agent.role != AgentRole::Owner {
        return Err(AuthError::InvalidToken);
    }
    Ok(agent)
}

/// Reads a token from `SINGULARITY_TOKEN` env var or stdin line (never CLI argv).
pub fn read_token_securely(prompt: &str) -> Result<SecretToken, AuthError> {
    if let Ok(env_tok) = std::env::var("SINGULARITY_TOKEN") {
        if !env_tok.trim().is_empty() {
            return SecretToken::from_raw(env_tok);
        }
    }
    use std::io::{IsTerminal, Write};
    if std::io::stdin().is_terminal() {
        return Err(AuthError::Internal(
            "interactive token echo disabled; use SINGULARITY_TOKEN or piped stdin".into(),
        ));
    }
    eprint!("{prompt}: ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| AuthError::Internal(format!("failed to read token from stdin: {e}")))?;
    SecretToken::from_raw(line)
}
