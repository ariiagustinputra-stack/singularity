//! Slice 2A contracts and 2B persistence. Serde encodings are internal storage formats.
//! Inputs other than credentials originate in the trusted core, never directly in a request.
mod policy;
pub mod service;
use crate::config::validate_uuid_v4;
pub use policy::storage;
pub use policy::{Approval, Credentials, Denied, Policy};
use uuid::Uuid;

macro_rules! ids {
    ($($name:ident),*) => {$(
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(Uuid);
        impl serde::Serialize for $name {
            fn serialize<S:serde::Serializer>(&self,s:S)->Result<S::Ok,S::Error>{s.collect_str(&self.0)}
        }
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D:serde::Deserializer<'de>>(d:D)->Result<Self,D::Error>{
                let value=<String as serde::Deserialize>::deserialize(d)?;
                Self::parse(&value).map_err(serde::de::Error::custom)
            }
        }
        impl $name {
            pub fn generate() -> Self { Self(Uuid::new_v4()) }
            pub fn parse(value: &str) -> Result<Self, &'static str> {
                let canonical = validate_uuid_v4(value)?;
                let id = Uuid::parse_str(&canonical).map_err(|_| "invalid UUID")?;
                if id.get_variant() != uuid::Variant::RFC4122 {return Err("invalid UUID variant");}
                Ok(Self(id))
            }
            pub fn uuid(self) -> Uuid {self.0}
        }
    )*}
}
ids!(
    ActorId,
    ClientId,
    ProjectId,
    SpaceId,
    EntryId,
    RevisionId,
    SourceId,
    DestinationId
);

/// No session, provider, label, model, working directory or API key participates in identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Binding {
    pub actor: ActorId,
    pub client: ClientId,
    pub project: ProjectId,
}

/// Established by the owner at enrollment. Unknown delivery cannot receive data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Delivery {
    Local,
    Forwarding(DestinationId),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Namespace {
    Owner,
    Agent { project: ProjectId, actor: ActorId },
    Project(ProjectId),
    Shared(SpaceId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Classification {
    Private,
    Project,
    Shared,
    Sensitive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Scope {
    pub namespace: Namespace,
    pub class: Classification,
}

impl Scope {
    pub fn valid(self) -> bool {
        use Classification as C;
        use Namespace as N;
        matches!(
            (self.namespace, self.class),
            (N::Owner | N::Agent { .. }, C::Private | C::Sensitive)
                | (N::Project(_), C::Project | C::Sensitive)
                | (N::Shared(_), C::Shared)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Kind {
    Decision,
    Fact,
    AgentPreference,
    OwnerPreference,
    Handoff,
    Knowledge,
}
pub const PROPOSAL_REVIEW_DAYS: u32 = 30;
pub const BACKUP_ROTATION_DAYS: u32 = 30;
impl Kind {
    pub fn retention_days(self) -> u32 {
        match self {
            Self::Decision | Self::AgentPreference | Self::OwnerPreference => 180,
            Self::Fact | Self::Knowledge => 90,
            Self::Handoff => 14,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Source {
    OwnerInput,
    AgentProposal,
    ProjectReference(ProjectId, SourceId),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Evidence {
    Unverified,
    Verified,
    Stale,
    Disputed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Provenance {
    pub source: Source,
    pub author: ActorId,
    pub recorded_ms: i64,
    pub digest: Option<[u8; 32]>,
    pub evidence: Evidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum State {
    Proposed,
    Active,
    Superseded,
    Rejected,
    Archived,
    Revoked,
    Purged,
}

/// Metadata only. The issuer must obtain the current authoritative revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Revision {
    pub entry: EntryId,
    pub id: RevisionId,
    pub parent: Option<RevisionId>,
    pub owner: ActorId,
    pub scope: Scope,
    pub kind: Kind,
    pub origin: Provenance,
    pub state: State,
    pub expires_ms: i64,
}

impl Revision {
    pub fn deadline(self) -> Option<i64> {
        let days = match self.state {
            State::Proposed | State::Rejected => PROPOSAL_REVIEW_DAYS,
            _ => self.kind.retention_days(),
        };
        let cap = self
            .origin
            .recorded_ms
            .checked_add(i64::from(days) * 86_400_000)?;
        Some(cap.min(self.expires_ms))
    }

    /// Compare-and-set precondition, not a mutation. Purge retains a tombstone.
    pub fn can_transition(self, base: RevisionId, next: State) -> bool {
        use State::*;
        self.id == base
            && matches!(
                (self.state, next),
                (Proposed, Active | Rejected | Revoked)
                    | (Active, Superseded | Archived | Revoked)
                    | (Superseded, Archived | Revoked)
                    | (Archived, Revoked | Purged)
                    | (Revoked | Rejected, Purged)
            )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Permission {
    Search,
    Read,
    History,
    Write,
    Update,
    Review,
    Delete,
    Share,
    Export,
    Admin,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Effect {
    Allow,
    Deny,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub binding: Binding,
    pub scope: Scope,
    /// None covers this exact namespace and class only.
    pub entry: Option<EntryId>,
    pub permission: Permission,
    pub effect: Effect,
    pub expires_ms: i64,
}

/// A release is for one exact, screened envelope including all metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Export {
    pub destination: DestinationId,
    payload_digest: [u8; 32],
    bytes: u64,
    cost_micros: u64,
    pub view: View,
}
impl Export {
    /// The trusted caller must screen and serialize the entire envelope first.
    pub fn screened(
        destination: DestinationId,
        view: View,
        payload: &[u8],
        cost_micros: u64,
    ) -> Self {
        use sha2::{Digest, Sha256};
        Self {
            destination,
            view,
            payload_digest: Sha256::digest(payload).into(),
            bytes: payload.len() as u64,
            cost_micros,
        }
    }
    pub fn matches_payload(&self, payload: &[u8]) -> bool {
        *self == Self::screened(self.destination, self.view, payload, self.cost_micros)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Metadata,
    Content,
    History,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Local(View),
    Propose,
    ProposeUpdate,
    Review,
    Delete,
    Retire(State),
    Share(SpaceId),
    Export(Export),
    Admin,
}

/// No payload or prompt can enter the authorization engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    pub revision: Revision,
    pub action: Action,
}

/// Deliberately no Display, Debug, Deserialize, instruction role or tool conversion.
/// This only represents untrusted data. It does not sanitize text for an LLM.
pub struct UntrustedText(String);
impl UntrustedText {
    pub fn new(text: String) -> Self {
        Self(text)
    }
    pub fn as_data(&self) -> serde_json::Value {
        serde_json::json!({"type":"untrusted_data","text":self.0})
    }
}

/// An allow decision has no text, title, count, evidence or executable instruction.
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum Decision {
    Local(View),
    ProposalOnly,
    ReviewOnly,
    OwnerOperation,
    ExportEnvelope(Export),
}

#[cfg(test)]
mod tests;
