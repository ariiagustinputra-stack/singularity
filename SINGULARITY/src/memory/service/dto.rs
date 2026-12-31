//! Untrusted, closed v1 input types. These are not domain objects or evidence.
//! Use decode for the complete byte, depth and duplicate-key boundary.
use super::Error;
use crate::resolver::canonical::{parse_strict_json, CanonicalValue};
use serde::{Deserialize, Deserializer, Serialize};

pub const MAX_SAFE: u64 = 9_007_199_254_740_991;

fn shape(value: &CanonicalValue, depth: usize) -> bool {
    match value {
        CanonicalValue::Object(fields) => {
            depth <= 8 && fields.values().all(|v| shape(v, depth + 1))
        }
        // No input DTO accepts arrays. Serde otherwise permits positional structs.
        CanonicalValue::Array(_) | CanonicalValue::Float(_) => false,
        _ => true,
    }
}

/// Future handlers must take a concrete Decoded<Request> from decode.
/// Raw Serde fields are untrusted. This proves wire validation only, never authorization.
/// ```compile_fail
/// use singularity::memory::service::dto::{Decoded, Empty};
/// let _: Decoded<Empty> = serde_json::from_str("{}").unwrap();
/// ```
pub struct Decoded<T>(T);
impl<T> Decoded<T> {
    pub fn fields(&self) -> &T {
        &self.0
    }
}

mod sealed {
    pub trait Request: serde::de::DeserializeOwned {}
}
macro_rules! requests {
    ($($name:ident),+) => { $(impl sealed::Request for $name {})+ };
}
requests!(
    Propose,
    Inbox,
    Review,
    Search,
    Retire,
    Space,
    Bind,
    Grant,
    Withdraw,
    Revoke,
    SourceControl,
    EvidenceControl,
    Retention,
    ExportPolicy,
    EntrySelector,
    HistorySelector,
    ProposalSelector,
    InitialBinding,
    ArchiveSelector,
    Empty
);
#[cfg(test)]
impl sealed::Request for serde_json::Value {} // Depth probe independent of field names.

pub fn decode<T: sealed::Request>(body: &[u8]) -> Result<Decoded<T>, Error> {
    if body.len() > crate::config::MAX_BODY_BYTES {
        return Err(Error::PayloadTooLarge);
    }
    let value = parse_strict_json(body).map_err(|_| Error::InvalidRequest)?;
    if !matches!(value, CanonicalValue::Object(_)) || !shape(&value, 1) {
        return Err(Error::InvalidRequest);
    }
    serde_json::from_slice(body)
        .map(Decoded)
        .map_err(|_| Error::InvalidRequest)
}

// Required nullable fields and optional non-null fields have different wire semantics.
fn required<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

macro_rules! checked {
    ($name:ident,$base:ty,$valid:expr) => {
        #[derive(Serialize)]
        pub struct $name($base);
        impl TryFrom<$base> for $name {
            type Error = Error;
            fn try_from(value: $base) -> Result<Self, Error> {
                if ($valid)(&value) {
                    Ok(Self(value))
                } else {
                    Err(Error::InvalidRequest)
                }
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                Self::try_from(<$base>::deserialize(d)?)
                    .map_err(|_| serde::de::Error::custom("invalid field"))
            }
        }
        impl $name {
            pub fn value(&self) -> &$base {
                &self.0
            }
        }
    };
}
fn bounded(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max && !value.contains('\0')
}
checked!(Id, String, |v: &str| uuid::Uuid::parse_str(v).is_ok_and(
    |id| id.get_variant() == uuid::Variant::RFC4122
        && id.get_version() == Some(uuid::Version::Random)
        && id.to_string() == v
));
checked!(Time, u64, |v: &u64| (1..=MAX_SAFE).contains(v));
checked!(Limit, u8, |v: &u8| (1..=50).contains(v));
checked!(Title, String, |v: &str| bounded(v, 512));
checked!(Body, String, |v: &str| bounded(v, 61440));
checked!(Note, String, |v: &str| bounded(v, 4096));
checked!(Query, String, |v: &str| bounded(v, 1024)
    && v.to_lowercase()
        .split_whitespace()
        .collect::<std::collections::HashSet<_>>()
        .len()
        <= 32);
checked!(Cursor, String, |v: &str| v.len() == 64
    && v.bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
#[derive(Deserialize)]
pub struct Null;

macro_rules! vocab {
    ($name:ident: $($item:ident),+) => {
        #[derive(Serialize)]
        #[serde(rename_all="snake_case")]
        pub enum $name { $($item),+ }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                // Serde's default enum decoder also accepts {"variant":null}.
                #[derive(Deserialize)]
                #[serde(rename_all="snake_case")]
                enum Wire { $($item),+ }
                let text = String::deserialize(d)?;
                let wire = Wire::deserialize(serde::de::value::StrDeserializer::<D::Error>::new(&text))?;
                Ok(match wire { $(Wire::$item => Self::$item),+ })
            }
        }
    };
}
vocab!(Kind: Decision,Fact,Knowledge,AgentPreference,OwnerPreference,Handoff);
vocab!(Class: Private,Project,Shared,Sensitive);
vocab!(Evidence: Unverified,Verified,Stale,Disputed);
vocab!(Permission: Search,Read,History,Write,Update,Review,Delete,Share,Export,Admin);
vocab!(Effect: Allow,Deny);
vocab!(SourceAction: Register,Change,Withdraw);
vocab!(EntryState: Active,Superseded);
vocab!(Verdict: Approve,Reject);
vocab!(CloseAction: Close,Purge);
vocab!(PrivateClass: Private,Sensitive);
vocab!(ProjectClass: Project,Sensitive);
vocab!(OnlyOwnerInput: OwnerInput);
vocab!(OnlyAgentProposal: AgentProposal);
vocab!(OnlyProjectReference: ProjectReference);
vocab!(OnlyComment: Comment);
vocab!(OnlyOwner: Owner);
vocab!(OnlyAgent: Agent);
vocab!(OnlyProject: Project);
vocab!(OnlyShared: Shared);
vocab!(OnlyLocal: Local);
vocab!(OnlyBinding: Binding);
vocab!(OnlyEntry: Entry);
vocab!(OnlyRevision: Revision);
vocab!(OnlyProposal: Proposal);
vocab!(OnlyShorten: Shorten);
vocab!(OnlyArchive: Archive);
vocab!(OnlyDeny: Deny);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerSource {
    pub r#type: OnlyOwnerInput,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSource {
    pub r#type: OnlyAgentProposal,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectSource {
    pub r#type: OnlyProjectReference,
    pub source_id: Id,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum Source {
    OwnerSource(OwnerSource),
    AgentSource(AgentSource),
    ProjectSource(ProjectSource),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewProposal {
    pub space_id: Id,
    pub kind: Kind,
    pub classification: Class,
    pub source: Source,
    pub title: Title,
    pub body: Body,
    #[serde(deserialize_with = "required")]
    pub expires_ms: Option<Time>,
    pub entry_id: Null,
    pub base_revision_id: Null,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Correction {
    pub space_id: Id,
    pub kind: Kind,
    pub classification: Class,
    pub source: Source,
    pub title: Title,
    pub body: Body,
    #[serde(deserialize_with = "required")]
    pub expires_ms: Option<Time>,
    pub entry_id: Id,
    pub base_revision_id: Id,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum Propose {
    NewProposal(NewProposal),
    Correction(Correction),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inbox {
    pub space_id: Id,
    #[serde(default, deserialize_with = "present")]
    pub limit: Option<Limit>,
    #[serde(default, deserialize_with = "present")]
    pub cursor: Option<Cursor>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Search {
    pub space_id: Id,
    pub query: Query,
    #[serde(default, deserialize_with = "present")]
    pub limit: Option<Limit>,
    #[serde(default, deserialize_with = "present")]
    pub cursor: Option<Cursor>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Comment {
    pub candidate_revision_id: Id,
    pub proposal_version: Time,
    #[serde(deserialize_with = "required")]
    pub base_revision_id: Option<Id>,
    pub action: OnlyComment,
    pub comment: Note,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub candidate_revision_id: Id,
    pub proposal_version: Time,
    #[serde(deserialize_with = "required")]
    pub base_revision_id: Option<Id>,
    pub action: Verdict,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum Review {
    Comment(Comment),
    Decision(Decision),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retire {
    pub base_revision_id: Id,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerSpace {
    pub namespace: OnlyOwner,
    pub classification: PrivateClass,
    pub project_id: Null,
    pub agent_id: Null,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSpace {
    pub namespace: OnlyAgent,
    pub classification: PrivateClass,
    pub project_id: Id,
    pub agent_id: Id,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectSpace {
    pub namespace: OnlyProject,
    pub classification: ProjectClass,
    pub project_id: Id,
    pub agent_id: Null,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedSpace {
    pub namespace: OnlyShared,
    pub classification: OnlyShared,
    pub project_id: Null,
    pub agent_id: Null,
    pub shared_id: Id,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum Space {
    OwnerSpace(OwnerSpace),
    AgentSpace(AgentSpace),
    ProjectSpace(ProjectSpace),
    SharedSpace(SharedSpace),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bind {
    pub target_actor_id: Id,
    pub client_id: Id,
    pub project_id: Id,
    pub delivery: OnlyLocal,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Withdraw {
    pub binding_id: Id,
    pub space_id: Id,
    pub permission: Permission,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub binding_id: Id,
    pub space_id: Id,
    pub permission: Permission,
    #[serde(deserialize_with = "required")]
    pub entry_id: Option<Id>,
    pub effect: Effect,
    pub expires_ms: Time,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingRevoke {
    pub target: OnlyBinding,
    pub binding_id: Id,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryRevoke {
    pub target: OnlyEntry,
    pub entry_id: Id,
    pub base_revision_id: Id,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalRevoke {
    pub target: OnlyProposal,
    pub proposal_id: Id,
    pub candidate_revision_id: Id,
    pub proposal_version: Time,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum Revoke {
    BindingRevoke(BindingRevoke),
    EntryRevoke(EntryRevoke),
    ProposalRevoke(ProposalRevoke),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceControl {
    pub source_id: Id,
    pub action: SourceAction,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceControl {
    pub entry_id: Id,
    pub revision_id: Id,
    pub expected_evidence: Evidence,
    pub next_evidence: Evidence,
    pub source_id: Id,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shorten {
    pub target: OnlyEntry,
    pub entry_id: Id,
    pub base_revision_id: Id,
    pub action: OnlyShorten,
    pub expires_ms: Time,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Archive {
    pub target: OnlyEntry,
    pub entry_id: Id,
    pub base_revision_id: Id,
    pub action: OnlyArchive,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveRevision {
    pub target: OnlyRevision,
    pub entry_id: Id,
    pub base_revision_id: Id,
    pub revision_id: Id,
    pub action: OnlyArchive,
    pub retry_key: Id,
}

// Wire inequality only. Ancestry, closed head and effect CAS require trusted state.
fn historical<'de, D: Deserializer<'de>>(d: D) -> Result<ArchiveRevision, D::Error> {
    let request = ArchiveRevision::deserialize(d)?;
    if request.revision_id.value() == request.base_revision_id.value() {
        return Err(serde::de::Error::custom("expected a non-head selector"));
    }
    Ok(request)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Close {
    pub target: OnlyProposal,
    pub proposal_id: Id,
    pub candidate_revision_id: Id,
    pub proposal_version: Time,
    pub action: CloseAction,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum Retention {
    Shorten(Shorten),
    Archive(Archive),
    ArchiveRevision(#[serde(deserialize_with = "historical")] ArchiveRevision),
    Close(Close),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportPolicy {
    pub mode: OnlyDeny,
    pub retry_key: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntrySelector {
    pub entry_id: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistorySelector {
    pub entry_id: Id,
    pub revision_id: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalSelector {
    pub proposal_id: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

// Only for local offline maintenance. These are not HTTP operations.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ArchiveSelector {
    pub archive_id: Id,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InitialBinding {
    pub target_actor_id: Id,
    pub client_id: Id,
    pub project_id: Id,
}

// Output-only. Never deserialize a client-supplied trusted view.
#[derive(Serialize)]
pub struct Data<'a> {
    r#type: &'static str,
    text: &'a str,
}
impl<'a> From<&'a crate::memory::UntrustedText> for Data<'a> {
    fn from(text: &'a crate::memory::UntrustedText) -> Self {
        Self {
            r#type: "untrusted_data",
            text: &text.0,
        }
    }
}
#[derive(Serialize)]
pub struct Success<T> {
    version: &'static str,
    operation_id: Id,
    data: T,
}
impl<T> Success<T> {
    pub fn new(operation_id: Id, data: T) -> Self {
        Self {
            version: super::VERSION,
            operation_id,
            data,
        }
    }
}
#[derive(Serialize)]
pub struct Failure {
    version: Option<&'static str>,
    operation_id: Id,
    code: Error,
}
impl Failure {
    pub fn new(operation_id: Id, code: Error, negotiated: bool) -> Self {
        Self {
            version: negotiated.then_some(super::VERSION),
            operation_id,
            code,
        }
    }
}
#[derive(Serialize)]
pub struct Receipt {
    pub receipt_id: Id,
}
#[derive(Serialize)]
pub struct SpaceReceipt {
    pub receipt_id: Id,
    pub space_id: Id,
}
#[derive(Serialize)]
pub struct BindingReceipt {
    pub receipt_id: Id,
    pub binding_id: Id,
}
#[derive(Serialize)]
pub struct Candidate {
    pub proposal_id: Id,
    pub candidate_revision_id: Id,
    pub proposal_version: Time,
    pub entry_id: Id,
    pub base_revision_id: Option<Id>,
}
#[derive(Serialize)]
pub struct Created {
    pub receipt_id: Id,
    #[serde(flatten)]
    pub candidate: Candidate,
}
#[derive(Serialize)]
pub struct Reviewed {
    pub receipt_id: Id,
    pub proposal_version: Time,
    pub revision_id: Option<Id>,
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SourceView {
    OwnerInput,
    AgentProposal,
    ProjectReference {
        #[serde(skip_serializing_if = "Option::is_none")]
        source_id: Option<Id>,
    },
}
fn title<S: serde::Serializer>(value: &Data<'_>, s: S) -> Result<S::Ok, S::Error> {
    if value.text.len() > 512 || value.text.contains('\0') {
        return Err(serde::ser::Error::custom("invalid title data"));
    }
    value.serialize(s)
}
fn excerpt<S: serde::Serializer>(value: &Option<Data<'_>>, s: S) -> Result<S::Ok, S::Error> {
    match value {
        Some(data) => title(data, s),
        None => s.serialize_none(),
    }
}
fn body<S: serde::Serializer>(value: &Data<'_>, s: S) -> Result<S::Ok, S::Error> {
    if !bounded(value.text, 65536) {
        return Err(serde::ser::Error::custom("invalid body data"));
    }
    value.serialize(s)
}
#[derive(Serialize)]
pub struct ProposalView<'a> {
    #[serde(flatten)]
    pub candidate: Candidate,
    #[serde(serialize_with = "title")]
    pub title: Data<'a>,
    #[serde(serialize_with = "body")]
    pub body: Data<'a>,
    pub source: SourceView,
    pub evidence: Evidence,
}
#[derive(Serialize)]
pub struct Item<'a> {
    pub entry_id: Id,
    pub revision_id: Id,
    pub kind: Kind,
    #[serde(serialize_with = "title")]
    pub title: Data<'a>,
    pub evidence: Evidence,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "excerpt")]
    pub excerpt: Option<Data<'a>>,
}
#[derive(Serialize)]
pub struct Entry<'a>(HistoryEntry<'a>);
impl<'a> TryFrom<HistoryEntry<'a>> for Entry<'a> {
    type Error = Error;
    fn try_from(value: HistoryEntry<'a>) -> Result<Self, Error> {
        match value.state {
            EntryState::Active => Ok(Self(value)),
            EntryState::Superseded => Err(Error::InternalError),
        }
    }
}
#[derive(Serialize)]
pub struct HistoryEntry<'a> {
    pub entry_id: Id,
    pub revision_id: Id,
    pub kind: Kind,
    #[serde(serialize_with = "title")]
    pub title: Data<'a>,
    pub evidence: Evidence,
    #[serde(serialize_with = "body")]
    pub body: Data<'a>,
    pub source: SourceView,
    pub recorded_ms: Time,
    pub approved_ms: Option<Time>,
    pub state: EntryState,
}
fn page_items<T: Serialize, S: serde::Serializer>(items: &[T], s: S) -> Result<S::Ok, S::Error> {
    if items.len() > 50 {
        return Err(serde::ser::Error::custom("invalid page size"));
    }
    items.serialize(s)
}
#[derive(Serialize)]
pub struct Page<T: Serialize> {
    #[serde(serialize_with = "page_items")]
    pub items: Vec<T>,
    pub next_cursor: Option<Cursor>,
}
#[derive(Serialize, Ord, PartialOrd, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Operation {
    Archive,
    Bind,
    Capabilities,
    Evidence,
    ExportPolicy,
    Get,
    Grant,
    History,
    Inbox,
    Proposal,
    Propose,
    Purge,
    Retention,
    Review,
    Revoke,
    Search,
    Source,
    Space,
    Withdraw,
}
#[derive(Serialize)]
pub struct Capabilities {
    versions: [&'static str; 1],
    operations: std::collections::BTreeSet<Operation>,
}
impl Capabilities {
    pub fn new(operations: std::collections::BTreeSet<Operation>) -> Self {
        Self {
            versions: [super::VERSION],
            operations,
        }
    }
}
