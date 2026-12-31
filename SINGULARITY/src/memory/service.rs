//! P1 contracts only. No route, storage, credential or authority is exposed here.
//! Required checks are not grants. Only Core may evaluate authenticated policy.
pub(crate) mod clock;
pub mod dto;
use super::{Permission, Revision, RevisionId, State};

pub const VERSION: &str = "1.0";

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Error {
    InvalidRequest,
    UnsupportedVersion,
    InvalidCursor,
    InvalidCredentials,
    Forbidden,
    NotFound,
    Conflict,
    PayloadTooLarge,
    QuotaExceeded,
    NotReady,
    WriterBusy,
    RequestTimeout,
    AuditUnavailable,
    InternalError,
}
impl Error {
    /// HTTP status and CLI exit code. No upstream strings enter the envelope.
    pub fn codes(self) -> (u16, u8) {
        use Error::*;
        match self {
            InvalidRequest | UnsupportedVersion | InvalidCursor => (400, 2),
            InvalidCredentials => (401, 3),
            Forbidden => (403, 3),
            NotFound => (404, 3),
            Conflict => (409, 4),
            PayloadTooLarge => (413, 2),
            QuotaExceeded => (429, 5),
            NotReady | WriterBusy | RequestTimeout | AuditUnavailable => (503, 5),
            InternalError => (500, 1),
        }
    }
}

/// Exactly one version header. A comma separates offers inside that single value.
pub fn negotiate(headers: &[&str]) -> Result<&'static str, Error> {
    let [offers] = headers else {
        return Err(Error::InvalidRequest);
    };
    let mut seen = std::collections::HashSet::new();
    for version in offers.split(',') {
        let (major, minor) = version.split_once('.').ok_or(Error::InvalidRequest)?;
        if !seen.insert(version)
            || [major, minor].iter().any(|s| {
                s.is_empty()
                    || (s.len() > 1 && s.starts_with('0'))
                    || !s.bytes().all(|b| b.is_ascii_digit())
            })
        {
            return Err(Error::InvalidRequest);
        }
    }
    seen.contains(VERSION)
        .then_some(VERSION)
        .ok_or(Error::UnsupportedVersion)
}

/// Additional prerequisites for Local operations. All require both active
/// proofs, exact binding/scope, visibility, fresh policy and final audit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Intent {
    Discover,
    Search,
    Read,
    History,
    Propose,
    Correct,
    Review,
    Decide,
    Restrict,
    Purge,
    Configure,
    PrivateDisclosure,
    ExternalExport,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Requirements {
    pub all: &'static [Permission],
    pub owner_only: bool,
    pub consent: bool,
}
impl Intent {
    /// The policy engine must still enforce its namespace and object checks.
    /// No result of this function is an authorization to read or publish.
    pub fn requirements(self, sensitive: bool) -> Result<Requirements, Error> {
        use Intent::*;
        use Permission as P;
        let all: &'static [Permission] = match self {
            Discover | Configure => &[],
            Search => &[P::Search],
            Read => &[P::Read],
            History => &[P::Read, P::History],
            Propose => &[P::Write],
            Correct => &[P::Write, P::Read, P::Update],
            Review => &[P::Read, P::Review],
            Decide => &[P::Read, P::Review, P::Admin],
            Restrict => &[P::Admin],
            Purge => &[P::Delete],
            PrivateDisclosure | ExternalExport => return Err(Error::Forbidden),
        };
        Ok(Requirements {
            all,
            owner_only: matches!(self, Decide | Restrict | Purge | Configure),
            consent: sensitive || matches!(self, Decide | Restrict | Purge),
        })
    }
}

/// Trusted metadata only. Never populate these fields from the wire.
/// This model cannot authenticate credentials, issue consent or publish data.
pub struct ObjectContext<'a> {
    pub owner: super::ActorId,
    pub binding: super::Binding,
    pub delivery: super::Delivery,
    pub scope: super::Scope,
    pub entry: Option<super::EntryId>,
    pub rules: &'a [super::Rule],
}
impl ObjectContext<'_> {
    /// Return *outstanding* obligations, including any one-shot consent.
    /// Discovery and account configuration have no object ACL and must never
    /// be used to pass an object check by vacuous truth.
    pub fn prerequisites(&self, intent: Intent, clock: &impl Clock) -> Result<Requirements, Error> {
        use super::{Classification, Delivery, Policy};
        let req = intent.requirements(self.scope.class == Classification::Sensitive)?;
        let now = clock.sample()?.utc_ms;
        if now <= 0
            || req.all.is_empty()
            || self.delivery != Delivery::Local
            || (req.owner_only && self.binding.actor != self.owner)
            || !Policy::matches_scope(self.owner, self.binding, self.scope)
            || !req.all.iter().all(|permission| {
                Policy::matches_rules(
                    self.rules,
                    self.binding,
                    self.scope,
                    self.entry,
                    *permission,
                    now,
                )
            })
        {
            return Err(Error::Forbidden);
        }
        Ok(req)
    }
}

/// Trusted samples from the same clock domain. Monotonic values are offsets
/// from an instance-local origin. Neither clock value is taken from a DTO.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    pub utc_ms: i64,
    pub elapsed_ms: u64,
}
pub trait Clock {
    fn sample(&self) -> Result<Sample, Error>;
}

/// An exclusive visibility horizon, never renewed by requesting another page.
/// Caller must invalidate on restart, binding, request or epoch mismatch.
#[derive(Debug, Clone)]
pub struct Horizon {
    last: Sample,
    utc_end: i64,
    elapsed_end: u64,
}
impl Horizon {
    /// earliest_change covers the complete scope including hidden DENY rules.
    /// Missing trusted UTC floor or unknown horizon must fail closed.
    pub fn new(
        start: Sample,
        trusted_floor: Option<i64>,
        earliest_change: Option<i64>,
    ) -> Result<Self, Error> {
        let invalid = Error::InvalidCursor;
        let floor = trusted_floor.ok_or(invalid)?;
        let utc_end = earliest_change
            .ok_or(invalid)?
            .min(start.utc_ms.checked_add(300_000).ok_or(invalid)?);
        if floor <= 0 || start.utc_ms < floor || utc_end <= start.utc_ms {
            return Err(invalid);
        }
        let elapsed_end = start
            .elapsed_ms
            .checked_add((utc_end - start.utc_ms) as u64)
            .ok_or(invalid)?;
        Ok(Self {
            last: start,
            utc_end,
            elapsed_end,
        })
    }
    /// Tighten both bounds against the original sample. Never renew a
    /// continuation or derive its validity from inaccessible payloads.
    pub(crate) fn restrict(&mut self, until: i64) -> Result<(), Error> {
        if until <= self.last.utc_ms {
            return Err(Error::InvalidCursor);
        }
        if until < self.utc_end {
            let end = self
                .last
                .elapsed_ms
                .checked_add((until - self.last.utc_ms) as u64)
                .ok_or(Error::InvalidCursor)?;
            self.elapsed_end = self.elapsed_end.min(end);
            self.utc_end = until;
        }
        Ok(())
    }
    pub fn check(&mut self, now: Sample) -> Result<(), Error> {
        if now.utc_ms < self.last.utc_ms
            || now.elapsed_ms < self.last.elapsed_ms
            || now.utc_ms >= self.utc_end
            || now.elapsed_ms >= self.elapsed_end
        {
            self.utc_end = 0;
            return Err(Error::InvalidCursor);
        }
        self.last = now;
        Ok(())
    }
}

/// Pure compare-and-set model. Does not mutate the catalog or mint a grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Basis {
    New,
    Legacy(RevisionId),
    Correction(RevisionId),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Head {
    Absent,
    Existing(RevisionId, State),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Review {
    Comment,
    Approve,
    Reject,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change {
    Commented(u64),
    Rejected,
    Publish,
    PromoteLegacy,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Expected {
    pub candidate: RevisionId,
    pub version: u64,
    pub base: Option<RevisionId>,
}
/// After identity, space, evidence, source and receipt checks. The candidate
/// carries the proposal state even for corrections to an active entry.
pub fn review_change(
    candidate: Revision,
    version: u64,
    basis: Basis,
    current: Head,
    expected: Expected,
    action: Review,
    now_ms: i64,
) -> Result<Change, Error> {
    let base = match basis {
        Basis::Correction(id) => Some(id),
        _ => None,
    };
    if candidate.state != State::Proposed
        || candidate.origin.recorded_ms <= 0
        || now_ms < candidate.origin.recorded_ms
        || now_ms >= candidate.deadline().ok_or(Error::Forbidden)?
    {
        return Err(Error::Forbidden);
    }
    if version == 0
        || version >= dto::MAX_SAFE
        || expected
            != (Expected {
                candidate: candidate.id,
                version,
                base,
            })
        || base == Some(candidate.id)
    {
        return Err(Error::Conflict);
    }
    match action {
        Review::Comment => Ok(Change::Commented(version + 1)),
        Review::Reject => Ok(Change::Rejected),
        Review::Approve => {
            if matches!(
                candidate.origin.evidence,
                super::Evidence::Disputed | super::Evidence::Stale
            ) || now_ms
                >= (Revision {
                    state: State::Active,
                    ..candidate
                })
                .deadline()
                .ok_or(Error::Forbidden)?
            {
                return Err(Error::Forbidden);
            }
            match (basis, current) {
                (Basis::New, Head::Absent) => Ok(Change::Publish),
                (Basis::Legacy(v), Head::Existing(h, State::Proposed))
                    if v == h && h == candidate.id =>
                {
                    Ok(Change::PromoteLegacy)
                }
                (Basis::Correction(v), Head::Existing(h, State::Active)) if v == h => {
                    Ok(Change::Publish)
                }
                _ => Err(Error::Conflict),
            }
        }
    }
}

/// Trace model for a single attempted release, not a transport or a ticket.
/// A is provisional. Only H transfers the whole envelope. Dst is external.
#[derive(Debug, Default, Eq, PartialEq)]
pub enum Release {
    #[default]
    Pending,
    Checked,
    Audited,
    Withheld,
    HandedOff,
}
#[derive(Clone, Copy)]
pub enum Event {
    Authorized,
    AuditCommitted,
    Revoked,
    Invalidated,
    SinkAccepted,
}
impl Release {
    /// Called in writer order. SinkAccepted denotes the final synchronous
    /// acceptance with fresh checks, not an internal oneshot enqueue.
    pub fn observe(&mut self, event: Event) -> Result<(), Error> {
        use Event::*;
        *self = match (&*self, event) {
            (Self::Pending, Authorized) => Self::Checked,
            (Self::Checked, AuditCommitted) => Self::Audited,
            (Self::Audited, SinkAccepted) => Self::HandedOff,
            (Self::HandedOff, _) => return Err(Error::Conflict),
            (_, Revoked | Invalidated) => Self::Withheld,
            _ => {
                *self = Self::Withheld;
                return Err(Error::Forbidden);
            }
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests;
