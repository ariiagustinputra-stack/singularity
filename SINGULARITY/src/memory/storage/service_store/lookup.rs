//! Reads are writer turns. SQL applies the object predicate before a
//! candidate can affect ranking. Recheck it against the Rust policy as well.
use super::*;
use crate::memory::service::{Error, Sample};
use cursor::{Context, PageState, Rank};
use std::cmp::Reverse;
use tokio::sync::oneshot;
type View<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy)]
pub enum Lookup {
    Capabilities,
    Search,
    Inbox,
    Get,
    History,
    Proposal,
}
impl Lookup {
    fn name(self) -> &'static str {
        match self {
            Self::Capabilities => "capabilities",
            Self::Search => "search",
            Self::Inbox => "inbox",
            Self::Get => "get",
            Self::History => "history",
            Self::Proposal => "proposal",
        }
    }
}
fn normalize(q: &str) -> String {
    q.to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}
struct Selector {
    op: Lookup,
    id: String,
    revision: Option<String>,
    query: String,
    limit: usize,
    cursor: Option<String>,
}
impl Selector {
    fn parse(op: Lookup, bytes: &[u8]) -> View<Self> {
        use dto::decode as parse;
        let mut s = Self {
            op,
            id: String::new(),
            revision: None,
            query: String::new(),
            limit: 20,
            cursor: None,
        };
        match op {
            Lookup::Capabilities => {
                parse::<dto::Empty>(bytes)?;
            }
            Lookup::Search => {
                let body = parse::<dto::Search>(bytes)?;
                let v = body.fields();
                s.id = v.space_id.value().clone();
                s.query = normalize(v.query.value());
                s.limit = v.limit.as_ref().map_or(20, |l| *l.value() as usize);
                s.cursor = v.cursor.as_ref().map(|c| c.value().clone());
            }
            Lookup::Inbox => {
                let body = parse::<dto::Inbox>(bytes)?;
                let v = body.fields();
                s.id = v.space_id.value().clone();
                s.limit = v.limit.as_ref().map_or(20, |l| *l.value() as usize);
                s.cursor = v.cursor.as_ref().map(|c| c.value().clone());
            }
            Lookup::Get => {
                s.id = parse::<dto::EntrySelector>(bytes)?
                    .fields()
                    .entry_id
                    .value()
                    .clone()
            }
            Lookup::Proposal => {
                s.id = parse::<dto::ProposalSelector>(bytes)?
                    .fields()
                    .proposal_id
                    .value()
                    .clone()
            }
            Lookup::History => {
                let body = parse::<dto::HistorySelector>(bytes)?;
                s.id = body.fields().entry_id.value().clone();
                s.revision = Some(body.fields().revision_id.value().clone());
            }
        }
        Ok(s)
    }
}
pub struct QueryCommand {
    proof: Proof,
    selector: Selector,
    start: Sample,
    interactive: bool,
    confirmation: Option<(Context, SecretToken, i64)>,
    clock: std::sync::Arc<InstanceClock>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}
impl database::WriterHandle {
    pub fn query_memory(&self, proof: Proof, op: Lookup, bytes: &[u8]) -> View<Pending> {
        self.enqueue_query(self.prepare_query(proof, op, bytes)?)
    }
    fn prepare_query(&self, proof: Proof, op: Lookup, bytes: &[u8]) -> View<QueryCommand> {
        let start = self.clock.sample()?;
        let permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::QuotaExceeded)?;
        let selector = Selector::parse(op, bytes).inspect_err(|_| {
            self.reject_memory(start.utc_ms);
        })?;
        Ok(QueryCommand {
            confirmation: None,
            proof,
            selector,
            start,
            interactive: self.owner_prompts && cfg!(windows),
            clock: self.clock.clone(),
            _permit: permit,
        })
    }
    pub(crate) fn inspect_read(&self, proof: Proof, op: Lookup, bytes: &[u8]) -> View<InspectRead> {
        let q = self.prepare_query(proof, op, bytes)?;
        if !q.interactive || matches!(op, Lookup::Capabilities) {
            return Ok(InspectRead::Plain(Box::new(q)));
        }
        let db = database::open_reader_connection(self.db_path()).map_err(|_| Error::NotReady)?;
        let tx = db.unchecked_transaction().map_err(|_| Error::NotReady)?;
        let (b, handle, floor) = checked(&tx, &q)?;
        let now = sample_for(&q)?.utc_ms;
        if now < floor {
            return Err(Error::NotReady);
        }
        let selector = &q.selector;
        let hidden = if selector.cursor.is_some() {
            Error::InvalidCursor
        } else {
            Error::NotFound
        };
        let (ctx, scope, end) = snapshot(&tx, b, handle, selector, now).map_err(|_| hidden)?;
        if scope.class != Classification::Sensitive {
            return Ok(InspectRead::Plain(Box::new(q)));
        }
        // No object selector or metadata from an Agent-private namespace may
        // reach the Owner dialog. Only a confirmed local recipient can read.
        if matches!(scope.namespace, Namespace::Agent { .. }) {
            return Err(hidden);
        }
        let p = load(&tx).map_err(|_| Error::NotReady)?;
        let entry = match op {
            Lookup::Get | Lookup::History => Some(selector.id.clone()),
            Lookup::Proposal => Some(
                tx.query_row(
                    "SELECT entry FROM memory_proposals WHERE id=?",
                    [&selector.id],
                    |r| r.get(0),
                )
                .map_err(|_| hidden)?,
            ),
            _ => None,
        };
        if let Some(e) = entry {
            let entry = EntryId::parse(&e).map_err(|_| hidden)?;
            let allows = |permission| {
                Policy::matches_rules(&p.rules, b, scope, Some(entry), permission, now)
            };
            if !allows(Permission::Read)
                || (matches!(op, Lookup::History) && !allows(Permission::History))
                || (matches!(op, Lookup::Proposal) && !allows(Permission::Review))
            {
                return Err(hidden);
            }
        }
        let digest = hex::encode(Sha256::digest(bytes));
        let label=format!("Sekali baca sensitif lokal 1.0/{}\nPenerima {}\nBinding {}\nRuang {}\nTarget {} {}\nBatas {}\nEpoch {:?}\nDigest {}",
            op.name(),serde_json::to_string(&b).map_err(|_|Error::InternalError)?,ctx.handle,ctx.space,selector.id,
            selector.revision.as_deref().unwrap_or(""),if entry_is_single(op){1}else{selector.limit},ctx.epochs,digest);
        Ok(InspectRead::Consent(
            Box::new(ReadChallenge { q, ctx, end }),
            label,
        ))
    }
}
fn entry_is_single(op: Lookup) -> bool {
    matches!(op, Lookup::Get | Lookup::History | Lookup::Proposal)
}
pub(crate) enum InspectRead {
    Plain(Box<QueryCommand>),
    Consent(Box<ReadChallenge>, String),
}
pub(crate) struct ReadChallenge {
    q: QueryCommand,
    ctx: Context,
    end: i64,
}
impl ReadChallenge {
    pub(crate) fn confirm(self, owner: SecretToken) -> QueryCommand {
        let mut q = self.q;
        q.confirmation = Some((self.ctx, owner, self.end));
        q
    }
}

fn snapshot(
    db: &Connection,
    b: Binding,
    handle: String,
    s: &Selector,
    now: i64,
) -> Result<(Context, Scope, i64)> {
    let space = match s.op {
        Lookup::Search | Lookup::Inbox => s.id.clone(),
        Lookup::Proposal => db.query_row(
            "SELECT space FROM memory_proposals WHERE id=?",
            [&s.id],
            |r| r.get(0),
        )?,
        _ => db.query_row(
            "SELECT space FROM memory_entries WHERE id=?",
            [&s.id],
            |r| r.get(0),
        )?,
    };
    let (scope,global,policy,catalog):(String,String,i64,i64)=db.query_row(
        "SELECT s.scope,c.policy_epoch,s.policy_epoch,s.catalog_epoch FROM memory_spaces s CROSS JOIN memory_catalog c WHERE s.id=?",
        [&space],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    let scope: Scope = decode(scope)?;
    let p = load(db)?;
    // Scope first. The writer additionally checks exact, one-use consent
    // before reading any sensitive payload, including paginated reads.
    check(p.in_scope(b, scope))?;
    let perm = match s.op {
        Lookup::Search => Permission::Search,
        Lookup::Inbox | Lookup::Proposal => Permission::Review,
        _ => Permission::Read,
    };
    check(p.rules.iter().any(|r| {
        r.binding == b
            && r.scope == scope
            && r.permission == perm
            && r.effect == Effect::Allow
            && r.expires_ms > now
            && Policy::matches_rules(&p.rules, b, scope, r.entry, perm, now)
    }))?;
    // Uniform ACL boundary per binding and space, independent of whether
    // a grant (including object DENY) currently matches any stored object.
    // Only eligible results contribute content deadlines below.
    let deadline = p
        .rules
        .iter()
        .filter(|r| r.binding == b && r.scope == scope && r.expires_ms > now)
        .map(|r| r.expires_ms)
        .min();
    Ok((
        Context {
            handle,
            space,
            epochs: (global, policy, catalog),
            query: Sha256::digest(s.query.as_bytes()).into(),
            limit: s.limit,
            op: s.op.name(),
            version: crate::memory::service::VERSION,
            ranking: 1,
        },
        scope,
        deadline.unwrap_or(i64::MAX),
    ))
}

struct Reader<'a> {
    db: &'a Connection,
    b: Binding,
    scope: Scope,
    policy: Policy<'a>,
    now: i64,
}
impl Reader<'_> {
    fn allows(&self, e: &str, perm: Permission) -> Result<bool> {
        let entry = EntryId::parse(e).map_err(|_| deny())?;
        let exact = Policy::matches_rules(
            &self.policy.rules,
            self.b,
            self.scope,
            Some(entry),
            perm,
            self.now,
        );
        let sql: bool = self.db.query_row(
            "SELECT coalesce(max(g.effect='Allow'),0) AND NOT coalesce(max(g.effect='Deny'),0)
             FROM memory_grants g JOIN memory_spaces s ON s.id=g.space
             WHERE s.scope=? AND g.actor=? AND g.client=? AND g.project=? AND g.object_id IN ('',?)
               AND g.permission=? AND g.expires>?",
            params![
                encode(self.scope)?,
                id(self.b.actor)?,
                id(self.b.client)?,
                id(self.b.project)?,
                e,
                encode(perm)?,
                self.now
            ],
            |r| r.get(0),
        )?;
        check(exact == sql)?;
        Ok(sql)
    }
}

fn view_id(id: String) -> Result<dto::Id> {
    delivery::ident(id)
}
fn time(v: i64) -> Result<dto::Time> {
    dto::Time::try_from(u64::try_from(v).map_err(|_| deny())?).map_err(|_| deny())
}
fn value(v: impl serde::Serialize) -> Result<J> {
    serde_json::to_value(v).map_err(|_| deny())
}
fn view_kind(k: Kind) -> dto::Kind {
    match k {
        Kind::Decision => dto::Kind::Decision,
        Kind::Fact => dto::Kind::Fact,
        Kind::Knowledge => dto::Kind::Knowledge,
        Kind::OwnerPreference => dto::Kind::OwnerPreference,
        Kind::AgentPreference => dto::Kind::AgentPreference,
        Kind::Handoff => dto::Kind::Handoff,
    }
}
fn view_source(s: Source) -> dto::SourceView {
    match s {
        Source::OwnerInput => dto::SourceView::OwnerInput,
        Source::AgentProposal => dto::SourceView::AgentProposal,
        Source::ProjectReference(..) => dto::SourceView::ProjectReference { source_id: None },
    }
}
fn prefix(text: &str) -> &str {
    let mut n = text.len().min(512);
    while !text.is_char_boundary(n) {
        n -= 1;
    }
    &text[..n]
}
fn evidence_view(label: &str) -> Result<dto::Evidence> {
    match label {
        "Verified" => Ok(dto::Evidence::Verified),
        "Unverified" => Ok(dto::Evidence::Unverified),
        "Disputed" => Ok(dto::Evidence::Disputed),
        "Stale" => Ok(dto::Evidence::Stale),
        _ => Err(deny()),
    }
}

// Read only metadata until the action-specific predicates succeed.
impl Reader<'_> {
    fn source_live(&self, rev: Revision, registration: Option<i64>) -> Result<bool> {
        let Source::ProjectReference(project, source) = rev.origin.source else {
            return Ok(true);
        };
        if !project_matches(self.b, rev) || !self.policy.sources.contains(&(project, source)) {
            return Ok(false);
        }
        let current = source_version(self.db, project, source)?;
        if let Some(version) = registration {
            return Ok(current == version);
        }
        // A v2 public revision can lack a candidate. Verify that its append
        // followed the current source registration rather than an older one.
        let appended:i64=self.db.query_row("SELECT min(sequence) FROM audit_log WHERE action='MEMORY_COMMIT'
             AND json_extract(payload,'$.event')='append' AND json_extract(json_extract(payload,'$.subject'),'$[3]')=?",
             [id(rev.id)?],|r|r.get(0))?;
        Ok(current < appended)
    }

    fn entries(&self, s: &Selector, page: &mut PageState) -> Result<Vec<(Rank, J)>> {
        let search = matches!(s.op, Lookup::Search);
        let history = matches!(s.op, Lookup::History);
        let mut stmt=self.db.prepare(
            "SELECT e.id,r.id,r.metadata,x.state,x.evidence,p.candidate,w.recorded,c.source_seq,min(e.expires,x.deadline)
             FROM memory_entries e JOIN memory_revisions r ON r.entry=e.id AND r.id=coalesce(?1,e.current_id)
             JOIN memory_revision_effects x ON x.revision=r.id
             LEFT JOIN memory_reviews w ON w.result=r.id AND w.action='Approve'
             LEFT JOIN memory_proposals p ON p.id=w.proposal
             LEFT JOIN memory_candidates c ON c.id=p.candidate
             WHERE e.space=?2 AND (?3 IS NULL OR e.id=?3)
             AND e.status='Active' AND e.expires>?4 AND x.deadline>?4
             AND ((x.state='Active' AND r.id=e.current_id) OR (?5 AND x.state='Superseded'))
             AND (?5 OR x.evidence IN ('Unverified','Verified'))")?;
        let mut rows = stmt.query(params![
            s.revision,
            page.context.space,
            (!search).then_some(&s.id),
            self.now,
            history
        ])?;
        let terms = s
            .query
            .split_whitespace()
            .collect::<std::collections::BTreeSet<_>>();
        let mut ordered = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let entry: String = row.get(0)?;
            let read = self.allows(&entry, Permission::Read)?;
            if (search && !self.allows(&entry, Permission::Search)?)
                || (!search && !read)
                || (history && !self.allows(&entry, Permission::History)?)
            {
                continue;
            }
            let revision: String = row.get(1)?;
            let rev: Revision = decode(row.get(2)?)?;
            check(rev.scope == self.scope && id(rev.entry)? == entry && id(rev.id)? == revision)?;
            if !self.source_live(rev, row.get(7)?)? {
                continue;
            }
            let candidate: Option<String> = row.get(5)?;
            let approved: Option<i64> = row.get(6)?;
            let column = if read { "body" } else { "NULL" };
            let (title, body): (String, Option<String>) = if let Some(candidate) =
                candidate.filter(|x| x != &revision)
            {
                self.db.query_row(
                    &format!("SELECT title,{column} FROM memory_candidate_data WHERE candidate=?"),
                    [candidate],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?
            } else if read {
                (
                    String::new(),
                    Some(self.db.query_row(
                        "SELECT body FROM memory_content WHERE revision=?",
                        [&revision],
                        |r| r.get(0),
                    )?),
                )
            } else {
                (String::new(), None)
            };
            if !search {
                page.horizon.restrict(row.get(8)?).map_err(|_| deny())?;
            }
            let evidence = evidence_view(&row.get::<_, String>(4)?)?;
            let kind = view_kind(rev.kind);
            let uuid = rev.entry.uuid();
            let entry_id = view_id(entry)?;
            let revision_id = view_id(revision)?;
            if search {
                let t = normalize(&title);
                let b = normalize(body.as_deref().unwrap_or(""));
                let hits = terms
                    .iter()
                    .filter(|w| t.contains(**w) || b.contains(**w))
                    .count();
                if hits == 0 {
                    continue;
                }
                // Include all authorized matches, even before the keyset
                // and beyond the page. A hidden expiry must not cancel it.
                page.horizon.restrict(row.get(8)?).map_err(|_| deny())?;
                let rank = (
                    Reverse(t == s.query),
                    Reverse(hits),
                    Reverse(approved.unwrap_or(rev.origin.recorded_ms)),
                    uuid,
                );
                if page.after.is_some_and(|after| rank <= after) {
                    continue;
                }
                let title = UntrustedText::new(title);
                let excerpt = body.map(|v| UntrustedText::new(prefix(&v).to_owned()));
                let item = dto::Item {
                    entry_id,
                    revision_id,
                    title: (&title).into(),
                    kind,
                    evidence,
                    excerpt: excerpt.as_ref().map(Into::into),
                };
                ordered.insert(rank, value(item)?);
                if ordered.len() > s.limit + 1 {
                    ordered.pop_last();
                }
            } else {
                let title = UntrustedText::new(title);
                let body = UntrustedText::new(body.ok_or_else(deny)?);
                let state = match row.get::<_, String>(3)?.as_str() {
                    "Active" => dto::EntryState::Active,
                    "Superseded" => dto::EntryState::Superseded,
                    _ => return Err(deny()),
                };
                let item = dto::HistoryEntry {
                    entry_id,
                    revision_id,
                    title: (&title).into(),
                    body: (&body).into(),
                    kind,
                    evidence,
                    source: view_source(rev.origin.source),
                    recorded_ms: time(rev.origin.recorded_ms)?,
                    approved_ms: approved.map(time).transpose()?,
                    state,
                };
                let data = if history {
                    value(item)?
                } else {
                    value(dto::Entry::try_from(item).map_err(|_| deny())?)?
                };
                ordered.insert((Reverse(false), Reverse(0), Reverse(0), uuid), data);
            }
        }
        Ok(ordered.into_iter().collect())
    }

    fn proposals(&self, s: &Selector, page: &mut PageState) -> Result<Vec<(Rank, J)>> {
        let inbox = matches!(s.op, Lookup::Inbox);
        let mut stmt=self.db.prepare("SELECT p.id,p.entry,c.source_seq FROM memory_proposals p
             JOIN memory_candidates c ON c.id=p.candidate WHERE p.space=? AND (? IS NULL OR p.id=?)
             AND NOT EXISTS(SELECT 1 FROM memory_reviews w WHERE w.proposal=p.id AND w.action<>'Comment')")?;
        let target = (!inbox).then_some(&s.id);
        let mut rows = stmt.query(params![page.context.space, target, target])?;
        let mut ordered = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let entry: String = row.get(1)?;
            if !self.allows(&entry, Permission::Read)?
                || !self.allows(&entry, Permission::Review)?
            {
                continue;
            }
            let proposal_id: String = row.get(0)?;
            let (r, version, legacy) = proposal(self.db, &proposal_id)?;
            if self.now >= r.deadline().ok_or_else(deny)? || !self.source_live(r, row.get(2)?)? {
                continue;
            }
            if let Some(parent) = r.parent {
                let end:Option<i64>=self.db.query_row("SELECT min(e.expires,x.deadline) FROM memory_entries e JOIN memory_revision_effects x ON x.revision=e.current_id
                    WHERE e.id=? AND e.current_id=? AND e.status='Active' AND e.expires>? AND x.deadline>? AND x.evidence IN ('Verified','Unverified')",
                    params![entry,id(parent)?,self.now,self.now],|r|r.get(0)).optional()?;
                let Some(end) = end else { continue };
                if !project_matches(self.b, revision(self.db, r.entry, Some(parent))?) {
                    continue;
                }
                page.horizon.restrict(end).map_err(|_| deny())?;
            }
            page.horizon
                .restrict(r.deadline().ok_or_else(deny)?)
                .map_err(|_| deny())?;
            let rank = (
                Reverse(false),
                Reverse(0),
                Reverse(r.origin.recorded_ms),
                Uuid::parse_str(&proposal_id).map_err(|_| deny())?,
            );
            if page.after.is_some_and(|after| rank <= after) {
                continue;
            }
            let candidate = dto::Candidate {
                proposal_id: view_id(proposal_id)?,
                candidate_revision_id: view_id(id(r.id)?)?,
                entry_id: view_id(entry)?,
                proposal_version: time(version)?,
                base_revision_id: r.parent.map(|v| view_id(id(v)?)).transpose()?,
            };
            let item = if inbox {
                value(candidate)?
            } else {
                let sql = if legacy {
                    "SELECT '',body FROM memory_content WHERE revision=?"
                } else {
                    "SELECT title,body FROM memory_candidate_data WHERE candidate=?"
                };
                let (t, b): (String, String) = self
                    .db
                    .query_row(sql, [id(r.id)?], |r| Ok((r.get(0)?, r.get(1)?)))?;
                let title = UntrustedText::new(t);
                let body = UntrustedText::new(b);
                value(dto::ProposalView {
                    candidate,
                    title: (&title).into(),
                    body: (&body).into(),
                    source: view_source(r.origin.source),
                    evidence: dto::Evidence::Unverified,
                })?
            };
            ordered.insert(rank, item);
            if ordered.len() > s.limit + 1 {
                ordered.pop_last();
            }
        }
        Ok(ordered.into_iter().collect())
    }
}

fn sample_for(q: &QueryCommand) -> View<Sample> {
    let now = q.clock.sample()?;
    if now.elapsed_ms.saturating_sub(q.start.elapsed_ms) >= 15_000 || now.utc_ms < q.start.utc_ms {
        return Err(Error::RequestTimeout);
    }
    Ok(now)
}

fn checked(db: &Connection, q: &QueryCommand) -> View<(Binding, String, i64)> {
    if memory_schema::version(db).map_err(|_| Error::NotReady)? != 3 {
        return Err(Error::NotReady);
    }
    verify_state(db).map_err(|_| Error::AuditUnavailable)?;
    let (b, handle) = identity(db, &q.proof).map_err(|_| Error::InvalidCredentials)?;
    let floor = db
        .query_row(
            "SELECT max(created_at) FROM audit_log WHERE action GLOB 'MEMORY_*'",
            [],
            |r| r.get(0),
        )
        .map_err(|_| Error::NotReady)?;
    Ok((b, handle, floor))
}
fn build(
    db: &mut Connection,
    pages: &mut Pages,
    q: &QueryCommand,
) -> View<(Envelope, PageState, Option<String>)> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| Error::WriterBusy)?;
    let (b, handle, floor) = checked(&tx, q)?;
    let s = &q.selector;
    let hidden = if s.cursor.is_some() {
        Error::InvalidCursor
    } else {
        Error::NotFound
    };
    let start = sample_for(q)?;
    if start.utc_ms < floor {
        return Err(if s.cursor.is_some() {
            Error::InvalidCursor
        } else {
            Error::NotReady
        });
    }
    let (ctx, scope, horizon) =
        snapshot(&tx, b, handle.clone(), s, start.utc_ms).map_err(|_| hidden)?;
    let horizon = match (&q.confirmation, scope.class) {
        (Some((issued, owner, end)), Classification::Sensitive)
            if issued == &ctx && !matches!(scope.namespace, Namespace::Agent { .. }) =>
        {
            load(&tx)
                .map_err(|_| hidden)?
                .require_owner(owner)
                .map_err(|_| hidden)?;
            let until = horizon.min(*end).min(q.start.utc_ms.saturating_add(15000));
            if start.utc_ms >= until {
                return Err(hidden);
            }
            until
        }
        (None, Classification::Sensitive) | (Some(_), _) => return Err(hidden),
        (None, _) => horizon,
    };
    let mut page = pages.begin(ctx, s.cursor.as_deref(), start, floor, horizon)?;
    if scope.class == Classification::Sensitive {
        page.horizon.restrict(horizon)?;
    }
    #[cfg(test)]
    q.clock.point('A');
    let mut items = {
        let reader = Reader {
            db: &tx,
            b,
            scope,
            policy: load(&tx).map_err(|_| Error::NotReady)?,
            now: start.utc_ms,
        };
        match s.op {
            Lookup::Inbox | Lookup::Proposal => reader.proposals(s, &mut page),
            _ => reader.entries(s, &mut page),
        }
        .map_err(|_| hidden)?
    };
    let operation = crate::config::new_uuid_v4();
    let mut token = None;
    let payload = if matches!(s.op, Lookup::Search | Lookup::Inbox) {
        if items.len() > s.limit {
            items.truncate(s.limit);
            page.after = items.last().map(|(k, _)| *k);
            token = Some(pages.reserve(&page.context)?);
        }
        value(dto::Page {
            items: items.into_iter().map(|(_, v)| v).collect(),
            next_cursor: token.clone().map(dto::Cursor::try_from).transpose()?,
        })
        .map_err(|_| Error::InternalError)?
    } else {
        if items.len() != 1 {
            return Err(Error::NotFound);
        }
        items.pop().ok_or(Error::NotFound)?.1
    };
    let env = delivery::success(dto::Id::try_from(operation.clone())?, payload, 200)
        .map_err(|_| Error::InternalError)?;
    let before = sample_for(q)?;
    page.horizon.check(before)?;
    crate::audit::append_audit_in_tx(
        &tx,
        Some(&id(b.actor).map_err(|_| Error::InvalidCredentials)?),
        "MEMORY_READ",
        &json!({"operation_id":operation,"binding_id":handle,"operation":s.op.name()}),
        before.utc_ms,
    )
    .map_err(|_| Error::AuditUnavailable)?;
    crate::audit::verify_audit_chain(&tx).map_err(|_| Error::AuditUnavailable)?;
    verify(&tx).map_err(|_| Error::AuditUnavailable)?;
    tx.commit().map_err(|_| Error::AuditUnavailable)?;
    Ok((env, page, token))
}

fn operations(
    db: &Connection,
    b: Binding,
    now: i64,
    interactive: bool,
) -> View<(std::collections::BTreeSet<dto::Operation>, i64)> {
    use dto::Operation as O;
    let policy = load(db).map_err(|_| Error::NotReady)?;
    let mut ops = std::collections::BTreeSet::from([O::Capabilities]);
    let admin = interactive
        && b.actor == policy.owner
        && policy
            .clients
            .get(&b)
            .is_some_and(|c| c.delivery == Delivery::Local);
    if admin {
        ops.extend([
            O::Bind,
            O::Grant,
            O::Withdraw,
            O::Revoke,
            O::Space,
            O::ExportPolicy,
        ]);
    }
    let mut until = i64::MAX;
    for r in policy.rules.iter().filter(|r| {
        r.binding == b
            && r.expires_ms > now
            && (r.scope.class != Classification::Sensitive
                || (interactive && !matches!(r.scope.namespace, Namespace::Agent { .. })))
    }) {
        until = until.min(r.expires_ms);
        if r.effect != Effect::Allow {
            continue;
        }
        let permits = |p| Policy::matches_rules(&policy.rules, b, r.scope, r.entry, p, now);
        if admin && permits(Permission::Delete) {
            ops.extend([O::Purge, O::Retention]);
        }
        if admin && permits(Permission::Admin) {
            ops.extend([O::Archive, O::Retention, O::Evidence]);
            if r.scope.namespace == Namespace::Project(b.project)
                && r.entry.is_none()
                && !policy.rules.iter().any(|x| {
                    x.binding == b
                        && x.permission == Permission::Admin
                        && x.effect == Effect::Deny
                        && x.expires_ms > now
                })
            {
                ops.insert(O::Source);
            }
        }
        if permits(Permission::Search) {
            ops.insert(O::Search);
        }
        if permits(Permission::Write) {
            ops.insert(O::Propose);
        }
        if permits(Permission::Read) {
            ops.insert(O::Get);
            if permits(Permission::History) {
                ops.insert(O::History);
            }
            if permits(Permission::Review) {
                ops.extend([O::Review, O::Inbox, O::Proposal]);
            }
        }
    }
    Ok((ops, until))
}
fn discover(db: &mut Connection, q: &QueryCommand) -> View<Envelope> {
    use crate::memory::service::Horizon;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| Error::WriterBusy)?;
    let (b, handle, floor) = checked(&tx, q)?;
    let first = sample_for(q)?;
    let (ops, until) = operations(&tx, b, first.utc_ms, q.interactive)?;
    let mut h = Horizon::new(first, Some(floor), Some(until)).map_err(|_| Error::NotReady)?;
    let operation = crate::config::new_uuid_v4();
    let mut env = delivery::success(
        dto::Id::try_from(operation.clone())?,
        dto::Capabilities::new(ops),
        200,
    )
    .map_err(|_| Error::InternalError)?;
    crate::audit::append_audit_in_tx(
        &tx,
        Some(&id(b.actor).map_err(|_| Error::InvalidCredentials)?),
        "MEMORY_READ",
        &json!({"operation_id":operation,"binding_id":handle,"operation":"capabilities"}),
        first.utc_ms,
    )
    .map_err(|_| Error::AuditUnavailable)?;
    verify(&tx).map_err(|_| Error::AuditUnavailable)?;
    tx.commit().map_err(|_| Error::AuditUnavailable)?;
    let lease = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| Error::WriterBusy)?;
    let (last, final_handle, _) = checked(&lease, q)?;
    if (b, handle) != (last, final_handle) {
        return Err(Error::InvalidCredentials);
    }
    h.check(sample_for(q)?).map_err(|_| Error::Forbidden)?;
    env.arm(&q.clock, h)?;
    Ok(env)
}

pub(crate) fn dispatch_query(
    db: &mut Connection,
    pages: &mut Pages,
    q: QueryCommand,
    reply: oneshot::Sender<View<Envelope>>,
) {
    if reply.is_closed() {
        return;
    }
    let mut reply = Some(reply);
    let attempt = (|| {
        if matches!(q.selector.op, Lookup::Capabilities) {
            let env = discover(db, &q)?;
            let _ = reply.take().ok_or(Error::InternalError)?.send(Ok(env));
            return Ok(());
        }
        let (mut env, mut page, token) = build(db, pages, &q)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::WriterBusy)?;
        let (b, handle, floor) = checked(&tx, &q)?;
        let last = sample_for(&q)?;
        let invalid = if q.selector.cursor.is_some() {
            Error::InvalidCursor
        } else {
            Error::NotFound
        };
        let (ctx, _, _) =
            snapshot(&tx, b, handle, &q.selector, last.utc_ms).map_err(|_| invalid)?;
        if last.utc_ms < floor || ctx != page.context {
            return Err(invalid);
        }
        page.horizon.check(sample_for(&q)?)?;
        env.arm(&q.clock, page.horizon.clone())?;
        if reply
            .take()
            .ok_or(Error::InternalError)?
            .send(Ok(env))
            .is_ok()
        {
            if let Some(token) = token {
                pages.commit(&token, page);
            }
        }
        Ok(())
    })();
    if let (Some(reply), Err(error)) = (reply, attempt) {
        if matches!(error, Error::NotReady | Error::AuditUnavailable) {
            pages.clear();
        }
        let logged = record_denial(db, q.start.utc_ms);
        let _ = reply.send(Err(if logged.is_err() && error != Error::NotReady {
            Error::AuditUnavailable
        } else {
            error
        }));
    }
}
