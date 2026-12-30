//! Validate the 2B write invariants independently of the snapshot hash.
//! Historical authors and bindings are checked against the audit at write time,
//! not today's ACL. Revocation must never invalidate authentic history.
use super::*;

type Heads = HashMap<EntryId, (RevisionId, State)>;
type Authors = HashMap<RevisionId, (Binding, EntryId, Option<RevisionId>)>;

pub(super) fn history(db: &Connection, owner: ActorId) -> Result<(Heads, Authors)> {
    let mut heads = Heads::new();
    let mut authors = Authors::new();
    let mut stmt=db.prepare("SELECT actor_id,json_extract(payload,'$.event'),json_extract(payload,'$.subject')
        FROM audit_log WHERE action='MEMORY_COMMIT' AND json_extract(payload,'$.event') IN ('append','retire')
        ORDER BY sequence")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let actor: String = row.get(0)?;
        let event: String = row.get(1)?;
        let (op, b, e, v): (String, Binding, EntryId, RevisionId) = decode(row.get(2)?)?;
        check(id(b.actor)? == actor)?;
        if event == "append" {
            match op.as_str() {
                "append" => {
                    let parent = heads.get(&e).map(|(id, _)| *id);
                    check(authors.insert(v, (b, e, parent)).is_none())?;
                    let state = if b.actor == owner {
                        State::Active
                    } else {
                        State::Proposed
                    };
                    if let Some((_, previous)) = heads.insert(e, (v, state)) {
                        check(previous == State::Active && state == State::Active)?;
                    }
                }
                "retry" => check(
                    authors
                        .get(&v)
                        .is_some_and(|&(binding, entry, _)| binding == b && entry == e)
                        && heads.get(&e).is_some_and(|(head, state)| {
                            *head == v && matches!(state, State::Active | State::Proposed)
                        }),
                )?,
                _ => return Err(deny()),
            }
        } else {
            let (head, state) = heads.get_mut(&e).ok_or_else(deny)?;
            let next: State = decode(encode(op)?)?;
            check(
                b.actor == owner
                    && *head == v
                    && matches!(
                        (*state, next),
                        (State::Active, State::Archived | State::Revoked)
                            | (State::Proposed, State::Revoked)
                            | (State::Archived, State::Revoked | State::Purged)
                            | (State::Revoked, State::Purged)
                    ),
            )?;
            *state = next;
        }
    }
    Ok((heads, authors))
}

pub(super) fn validate(db: &Connection, owner: ActorId) -> Result<()> {
    verify_prefix(db, owner, &HashSet::new())
}
// Only replay may supply proven, subsequently purged legacy IDs. Never
// exempt a live v2 database from checking its append and content digests.
pub(super) fn verify_prefix(
    db: &Connection,
    owner: ActorId,
    removed: &HashSet<RevisionId>,
) -> Result<()> {
    let (mut heads, mut authors) = history(db, owner)?;
    // An inner join would silently omit a missing receipt. Duplicates are
    // rejected by removing each audited revision exactly once.
    let mut stmt = db.prepare(
        "SELECT r.id,r.entry,r.ordinal,r.parent,r.author,r.recorded,r.metadata,
                e.current_id,e.status,e.expires,s.scope,s.owner,c.body,
                t.actor,t.operation,t.retry_key,t.digest,t.entry,t.space,e.space
         FROM memory_revisions r JOIN memory_entries e ON e.id=r.entry
         JOIN memory_spaces s ON s.id=e.space
         LEFT JOIN memory_content c ON c.revision=r.id
         LEFT JOIN memory_receipts t ON t.revision=r.id
         ORDER BY r.entry,r.ordinal",
    )?;
    let mut rows = stmt.query([])?;
    let mut last: Option<(Revision, i64)> = None;
    while let Some(row) = rows.next()? {
        let r: Revision = decode(row.get(6)?)?;
        let ordinal: i64 = row.get(2)?;
        let recorded: i64 = row.get(5)?;
        let entry = id(r.entry)?;
        let author = id(r.origin.author)?;
        let (b, e, parent) = authors.remove(&r.id).ok_or_else(deny)?;
        let (head, state) = *heads.get(&e).ok_or_else(deny)?;
        let is_owner = b.actor == owner;
        check(
            row.get::<_, String>(0)? == id(r.id)?
                && row.get::<_, String>(1)? == entry
                && row.get::<_, Option<String>>(3)? == r.parent.map(id).transpose()?
                && row.get::<_, String>(4)? == author
                && recorded > 0
                && recorded == r.origin.recorded_ms
                && row.get::<_, String>(7)? == id(head)?
                && row.get::<_, String>(8)? == id(state)?
                && row.get::<_, String>(10)? == encode(r.scope)?
                && row.get::<_, String>(11)? == id(owner)?
                && r.owner == owner
                && r.entry == e
                && r.parent == parent
                && b.actor == r.origin.author
                && r.scope.valid()
                && r.expires_ms > recorded
                && r.origin.evidence == Evidence::Unverified
                && r.state
                    == if is_owner {
                        State::Active
                    } else {
                        State::Proposed
                    },
        )?;
        check(match r.scope.namespace {
            Namespace::Owner => is_owner,
            Namespace::Agent { project, actor } => {
                !is_owner && actor == b.actor && project == b.project
            }
            Namespace::Project(p) => p == b.project,
            Namespace::Shared(_) => true,
        })?;
        check(match r.origin.source {
            Source::OwnerInput => is_owner,
            Source::AgentProposal => !is_owner,
            Source::ProjectReference(project, _) => project == b.project,
        })?;
        check(
            (r.kind != Kind::OwnerPreference || r.scope.namespace == Namespace::Owner)
                && (r.kind != Kind::AgentPreference
                    || matches!(r.scope.namespace, Namespace::Agent { .. })),
        )?;
        match last.filter(|(prior, _)| prior.entry == e) {
            None => check(ordinal == 1 && r.parent.is_none())?,
            Some((prior, n)) => check(
                n.checked_add(1) == Some(ordinal)
                    && r.parent == Some(prior.id)
                    && prior.kind == r.kind
                    && prior.state == State::Active
                    && is_owner,
            )?,
        }
        last = Some((r, ordinal));
        if r.id == head {
            check(r.deadline() == Some(row.get(9)?))?;
            heads.remove(&e);
        }
        let retry: String = row.get(15)?;
        check(
            row.get::<_, String>(13)? == author
                && row.get::<_, String>(14)? == "append"
                && crate::config::validate_uuid_v4(&retry)
                    .is_ok_and(|canonical| canonical == retry)
                && row.get::<_, String>(17)? == entry
                && row.get::<_, String>(18)? == row.get::<_, String>(19)?,
        )?;
        let digest: [u8; 32] = row.get(16)?;
        let body: Option<String> = row.get(12)?;
        let expected = r.origin.digest.ok_or_else(deny)?;
        if state == State::Purged || removed.contains(&r.id) {
            check(body.is_none())?;
        } else {
            let text = body.ok_or_else(deny)?;
            check(<[u8; 32]>::from(Sha256::digest(text.as_bytes())) == expected)?;
            check(digest == append_digest(b, &r, r.parent.map(|base| (e, base)), &text)?)?;
        }
    }
    check(heads.is_empty() && authors.is_empty())
}
