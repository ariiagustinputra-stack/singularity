use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::resolver::canonical::serialize_canonical;

pub const POLICY_VERSION: i64 = 1;
const POLICY_DOMAIN_TAG: &[u8] = b"SINGULARITY-POLICY-V1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preference {
    ManagedFirst,
    ExternalFirst,
}

impl Preference {
    pub fn as_str(self) -> &'static str {
        match self {
            Preference::ManagedFirst => "managed_first",
            Preference::ExternalFirst => "external_first",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "managed_first" => Some(Preference::ManagedFirst),
            "external_first" => Some(Preference::ExternalFirst),
            _ => None,
        }
    }
}

/// Compiled-in Slice 1 deterministic policy definition (no policies database table).
#[derive(Debug, Clone, Serialize)]
pub struct CompiledPolicy {
    pub allowed_capabilities: Vec<&'static str>,
    pub allowed_hash_scopes: Vec<&'static str>,
    pub allowed_preferences: Vec<&'static str>,
    pub default_tie_preference: &'static str,
    pub forbid_metadata_conflict: bool,
    pub policy_version: i64,
    pub require_authorized: bool,
    pub require_baseline_match: bool,
    pub require_current_lifecycle: bool,
}

pub fn active_policy() -> CompiledPolicy {
    CompiledPolicy {
        allowed_capabilities: vec!["execute"],
        allowed_hash_scopes: vec!["ENTRYPOINT_ONLY"],
        allowed_preferences: vec!["managed_first", "external_first"],
        default_tie_preference: "managed_first",
        forbid_metadata_conflict: true,
        policy_version: POLICY_VERSION,
        require_authorized: true,
        require_baseline_match: true,
        require_current_lifecycle: true,
    }
}

/// Computes the deterministic SHA-256 hash of the canonical compiled-in policy representation.
pub fn active_policy_hash() -> [u8; 32] {
    let policy = active_policy();
    let canonical = serialize_canonical(&policy).expect("compiled policy must serialize");
    let mut hasher = Sha256::new();
    hasher.update(POLICY_DOMAIN_TAG);
    hasher.update(canonical.as_bytes());
    hasher.finalize().into()
}

pub fn active_policy_hash_hex() -> String {
    hex::encode(active_policy_hash())
}
