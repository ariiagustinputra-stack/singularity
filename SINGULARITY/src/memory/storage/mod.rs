//! Internal typed storage operations. No wire decoder or vendor adapter.
use super::*;
use crate::database::{commit_memory, seal, verify_state, DatabaseError};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
type Result<T> = std::result::Result<T, DatabaseError>;
fn deny() -> DatabaseError {
    DatabaseError("memory operation unavailable".into())
}
fn check(b: bool) -> Result<()> {
    if b {
        Ok(())
    } else {
        Err(deny())
    }
}
impl From<Denied> for DatabaseError {
    fn from(_: Denied) -> Self {
        deny()
    }
}
fn encode<T: serde::Serialize>(v: T) -> Result<String> {
    serde_json::to_string(&v).map_err(|_| deny())
}
fn decode<T: serde::de::DeserializeOwned>(s: String) -> Result<T> {
    serde_json::from_str(&s).map_err(|_| deny())
}
fn id<T: serde::Serialize>(v: T) -> Result<String> {
    decode(encode(v)?)
}

pub struct Proof {
    pub actor: SecretToken,
    pub client: SecretToken,
    pub binding: Binding,
}
impl Proof {
    fn credentials(&self) -> Credentials<'_> {
        Credentials {
            actor: &self.actor,
            client: &self.client,
            binding: self.binding,
        }
    }
}
pub enum Control {
    Enroll(Binding, Delivery, SecretToken),
    Revoke(Binding),
    Source(ProjectId, SourceId, bool),
    Grant(Rule),
    Withdraw(Binding, Scope, Permission),
}
/// Construct only in trusted Core. Content is pre-classified by Core.
pub struct Record {
    pub space: Scope,
    pub kind: Kind,
    pub source: Source,
    pub base: Option<(EntryId, RevisionId)>,
    pub expires_ms: i64,
    pub key: Uuid,
    pub body: UntrustedText,
}
pub enum Operation {
    Configure(SecretToken, Control),
    Append(Proof, Record, Option<SecretToken>),
    Read(Proof, EntryId, Option<RevisionId>, Option<SecretToken>),
    Retire(Proof, EntryId, RevisionId, State, SecretToken),
}
pub enum Outcome {
    Applied,
    Enrolled(SecretToken),
    Receipt(EntryId, RevisionId),
    Data(UntrustedText),
}

fn binding(actor: String, client: String, project: String) -> Result<Binding> {
    Ok(Binding {
        actor: ActorId::parse(&actor).map_err(|_| deny())?,
        client: ClientId::parse(&client).map_err(|_| deny())?,
        project: ProjectId::parse(&project).map_err(|_| deny())?,
    })
}
fn load(db: &Connection) -> Result<Policy<'_>> {
    let (owner, epoch): (String, String) =
        db.query_row("SELECT owner,policy_epoch FROM memory_catalog", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let mut p = Policy {
        db,
        owner: ActorId::parse(&owner).map_err(|_| deny())?,
        clients: HashMap::new(),
        rules: Vec::new(),
        sources: HashSet::new(),
        epoch: Uuid::parse_str(&epoch).map_err(|_| deny())?,
        quarantined: false,
        writer_transaction: true,
    };
    let mut clients = db.prepare(
        "SELECT actor,client,project,delivery,actor_hash,client_hash FROM memory_bindings",
    )?;
    let mut rows = clients.query([])?;
    while let Some(r) = rows.next()? {
        let b = binding(r.get(0)?, r.get(1)?, r.get(2)?)?;
        let delivery = decode(r.get(3)?)?;
        check(
            delivery != Delivery::Unknown && (b.actor != p.owner || delivery == Delivery::Local),
        )?;
        p.clients.insert(
            b,
            Enrollment {
                delivery,
                actor_proof: r.get(4)?,
                proof: r.get(5)?,
            },
        );
    }
    let mut rules=db.prepare("SELECT g.actor,g.client,g.project,s.scope,g.object_id,g.permission,g.effect,g.expires FROM memory_grants g JOIN memory_spaces s ON s.id=g.space")?;
    let mut rows = rules.query([])?;
    while let Some(r) = rows.next()? {
        let b = binding(r.get(0)?, r.get(1)?, r.get(2)?)?;
        let scope = decode(r.get(3)?)?;
        check(p.in_scope(b, scope) && p.clients.contains_key(&b))?;
        let obj: String = r.get(4)?;
        let entry = if obj.is_empty() {
            None
        } else {
            Some(EntryId::parse(&obj).map_err(|_| deny())?)
        };
        let permission = decode(r.get(5)?)?;
        let effect: Effect = decode(encode(r.get::<_, String>(6)?)?)?;
        check(
            effect == Effect::Deny
                || b.actor == p.owner
                || !matches!(
                    permission,
                    Permission::Delete | Permission::Admin | Permission::Share
                ),
        )?;
        p.rules.push(Rule {
            binding: b,
            scope,
            entry,
            permission,
            effect,
            expires_ms: r.get(7)?,
        });
    }
    let mut sources = db.prepare("SELECT project,source FROM memory_sources")?;
    let mut rows = sources.query([])?;
    while let Some(r) = rows.next()? {
        p.sources.insert((
            ProjectId::parse(&r.get::<_, String>(0)?).map_err(|_| deny())?,
            SourceId::parse(&r.get::<_, String>(1)?).map_err(|_| deny())?,
        ));
    }
    Ok(p)
}
mod integrity;
pub mod service_store;
pub(crate) fn validate(db: &Connection) -> Result<()> {
    integrity::validate(db, load(db)?.owner)
}

fn space(db: &Connection, scope: Scope) -> Result<String> {
    Ok(db.query_row(
        "SELECT id FROM memory_spaces WHERE scope=?1",
        [encode(scope)?],
        |r| r.get(0),
    )?)
}
fn tombstone(db: &Connection, kind: &str, target: &str) -> Result<()> {
    db.execute(
        "INSERT INTO memory_tombstones SELECT ?1,?2,?3,generation+1,?4 FROM memory_catalog",
        params![Uuid::new_v4().to_string(), target, kind, now_unix_ms()],
    )?;
    Ok(())
}
fn configure(p: &mut Policy<'_>, owner: &SecretToken, op: Control) -> Result<(Outcome, String)> {
    let db = p.db;
    p.require_owner(owner)?;
    let mut out = Outcome::Applied;
    let subject = match op {
        Control::Enroll(b, d, actor) => {
            let client = p.enroll(owner, &actor, b, d)?;
            db.execute(
                "INSERT OR IGNORE INTO memory_projects VALUES(?1)",
                [id(b.project)?],
            )?;
            let replaced = db.execute(
                "DELETE FROM memory_bindings WHERE actor=?1 AND client=?2 AND project=?3",
                params![id(b.actor)?, id(b.client)?, id(b.project)?],
            )?;
            if replaced != 0 {
                tombstone(db, "binding", &encode(b)?)?;
            }
            db.execute(
                "INSERT INTO memory_bindings VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    id(b.actor)?,
                    id(b.client)?,
                    id(b.project)?,
                    encode(d)?,
                    actor.sha256().as_slice(),
                    client.sha256().as_slice()
                ],
            )?;
            out = Outcome::Enrolled(client);
            encode(("enroll", b))?
        }
        Control::Revoke(b) => {
            p.revoke(owner, b)?;
            check(
                db.execute(
                    "DELETE FROM memory_bindings WHERE actor=?1 AND client=?2 AND project=?3",
                    params![id(b.actor)?, id(b.client)?, id(b.project)?],
                )? == 1,
            )?;
            tombstone(db, "binding", &encode(b)?)?;
            encode(("revoke", b))?
        }
        Control::Source(project, source, allow) => {
            p.set_source(owner, project, source, allow)?;
            if allow {
                db.execute(
                    "INSERT INTO memory_sources VALUES(?1,?2)",
                    params![id(project)?, id(source)?],
                )?;
            } else {
                db.execute(
                    "DELETE FROM memory_sources WHERE project=?1 AND source=?2",
                    params![id(project)?, id(source)?],
                )?;
                tombstone(db, "source", &encode((project, source))?)?;
            }
            encode(("source", project, source, allow))?
        }
        Control::Grant(rule) => {
            p.add_rule(owner, rule)?;
            let b = rule.binding;
            let (project, actor) = match rule.scope.namespace {
                Namespace::Agent { project, actor } => (Some(id(project)?), Some(id(actor)?)),
                Namespace::Project(project) => (Some(id(project)?), None),
                _ => (None, None),
            };
            db.execute("INSERT INTO memory_spaces SELECT ?1,?2,?3,?4,owner,generation+1,generation+1 FROM memory_catalog WHERE 1 ON CONFLICT(scope) DO NOTHING",
                params![id(SpaceId::generate())?,encode(rule.scope)?,project,actor])?;
            let s = space(db, rule.scope)?;
            let obj = rule.entry.map(id).transpose()?.unwrap_or_default();
            db.execute(
                "INSERT INTO memory_grants VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
                ON CONFLICT DO UPDATE SET expires=CASE WHEN excluded.effect='Deny'
                THEN max(expires,excluded.expires) ELSE excluded.expires END",
                params![
                    id(b.actor)?,
                    id(b.client)?,
                    id(b.project)?,
                    s,
                    obj,
                    encode(rule.permission)?,
                    id(rule.effect)?,
                    rule.expires_ms
                ],
            )?;
            encode((
                "grant",
                b,
                s,
                rule.entry,
                rule.permission,
                rule.effect,
                rule.expires_ms,
            ))?
        }
        Control::Withdraw(b, scope, permission) => {
            p.withdraw(owner, b, scope, permission)?;
            let s = space(db, scope)?;
            db.execute("DELETE FROM memory_grants WHERE actor=?1 AND client=?2 AND project=?3 AND space=?4 AND permission=?5 AND effect='Allow'",
                params![id(b.actor)?,id(b.client)?,id(b.project)?,s,encode(permission)?])?;
            let subject = encode(("withdraw", b, s, permission))?;
            tombstone(db, "permission", &subject)?;
            subject
        }
    };
    db.execute(
        "UPDATE memory_catalog SET policy_epoch=?1",
        [p.epoch.to_string()],
    )?;
    db.execute(
        "UPDATE memory_spaces SET policy_epoch=(SELECT generation+1 FROM memory_catalog)",
        [],
    )?;
    Ok((out, subject))
}

fn authorize(
    p: &Policy<'_>,
    proof: &Proof,
    r: Revision,
    action: Action,
    owner: Option<&SecretToken>,
) -> Result<()> {
    let req = Request {
        revision: r,
        action,
    };
    let approval = owner
        .map(|o| p.approve(o, proof.binding, req, now_unix_ms() + 30_000, 0))
        .transpose()?;
    let _decision = p.authorize(proof.credentials(), req, approval)?;
    Ok(())
}
fn revision(db: &Connection, entry: EntryId, requested: Option<RevisionId>) -> Result<Revision> {
    let (data,current,status,scope):(String,String,String,String)=db.query_row(
        "SELECT r.metadata,e.current_id,e.status,s.scope FROM memory_entries e JOIN memory_spaces s ON e.space=s.id
         JOIN memory_revisions r ON r.entry=e.id AND r.id=coalesce(?2,e.current_id) WHERE e.id=?1",
        params![id(entry)?,requested.map(id).transpose()?],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    let mut r: Revision = decode(data)?;
    check(r.entry == entry && r.scope == decode(scope)? && requested.map_or(true, |i| i == r.id))?;
    let state: State = decode(encode(status)?)?;
    r.state = if id(r.id)? != current {
        check(state == State::Active)?;
        State::Superseded
    } else {
        state
    };
    Ok(r)
}

// The upstream trusted caller must also reject unknown classifications and raw logs.
fn screen(text: &str) -> Result<()> {
    check(!text.trim().is_empty() && text.len() <= 65536 && !text.contains('\0'))?;
    let lower = text.to_lowercase();
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    for marker in [
        "nvapi-",
        "sk-",
        "ghp_",
        "github_pat_",
        "bearer",
        "hf_",
        "x-api-key",
        "client_secret",
        "refresh_token",
        "api_key",
        "api-key",
        "apikey",
        "access_token",
        "private key",
        "authorization:",
        ".env",
        "password=",
        "aiza",
        "akia",
    ] {
        check(!lower.contains(marker) && !compact.contains(marker))?;
    }
    check(
        !text
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '/')))
            .any(|s| s.len() >= 32),
    )
}
fn append_digest(
    b: Binding,
    r: &Revision,
    base: Option<(EntryId, RevisionId)>,
    text: &str,
) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"SINGULARITY-MEMORY-APPEND-V1\0");
    h.update(encode((
        b,
        r.scope,
        r.kind,
        r.origin.source,
        base,
        r.expires_ms,
        text,
    ))?);
    Ok(h.finalize().into())
}
fn append(
    p: &Policy<'_>,
    proof: &Proof,
    input: Record,
    owner: Option<&SecretToken>,
) -> Result<(Outcome, String)> {
    let db = p.db;
    let b = proof.binding;
    let now = now_unix_ms();
    let text = &input.body.0;
    screen(text)?;
    // An activated record must be attributable to the authenticated owner.
    check(
        b.actor != p.owner
            || matches!(
                input.source,
                Source::OwnerInput | Source::ProjectReference(..)
            ),
    )?;
    check(
        input.key.get_variant() == uuid::Variant::RFC4122
            && input.key.get_version() == Some(uuid::Version::Random)
            && input.expires_ms > now,
    )?;
    let s = space(db, input.space)?;

    let active = b.actor == p.owner;
    let entry = input.base.map_or_else(EntryId::generate, |v| v.0);
    let mut r = Revision {
        entry,
        id: RevisionId::generate(),
        parent: None,
        owner: p.owner,
        scope: input.space,
        kind: input.kind,
        origin: Provenance {
            source: input.source,
            author: b.actor,
            recorded_ms: now,
            digest: Some(Sha256::digest(text.as_bytes()).into()),
            evidence: Evidence::Unverified,
        },
        state: State::Proposed,
        expires_ms: input.expires_ms,
    };
    // A proposed write also validates source, author, kind and classification.
    authorize(p, proof, r, Action::Propose, owner)?;
    let digest = append_digest(b, &r, input.base, text)?;
    let prior:Option<(Vec<u8>,String,String)>=db.query_row(
        "SELECT digest,entry,revision FROM memory_receipts WHERE actor=?1 AND space=?2 AND operation='append' AND retry_key=?3",
        params![id(b.actor)?,s,input.key.to_string()],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional()?;
    if let Some((old, e, v)) = prior {
        check(old == digest)?;
        let e = EntryId::parse(&e).map_err(|_| deny())?;
        let current = revision(db, e, None)?;
        check(
            id(current.id)? == v
                && current.scope == r.scope
                && current.origin.author == b.actor
                && current.deadline().is_some_and(|t| t > now)
                && matches!(current.state, State::Active | State::Proposed),
        )?;
        if input.base.is_some() {
            authorize(p, proof, current, Action::ProposeUpdate, owner)?;
        }
        return Ok((
            Outcome::Receipt(e, current.id),
            encode(("retry", b, e, current.id))?,
        ));
    }
    if active {
        r.state = State::Active;
    }
    let expiry = r.deadline().ok_or_else(deny)?;
    if let Some((e, base)) = input.base {
        let previous = revision(db, e, None)?;
        check(
            active && previous.id == base && previous.scope == r.scope && previous.kind == r.kind,
        )?;
        authorize(p, proof, previous, Action::ProposeUpdate, owner)?;
        r.parent = Some(base);
        check(
            db.execute(
                "UPDATE memory_entries SET current_id=?1,expires=?2 WHERE id=?3 AND current_id=?4",
                params![id(r.id)?, expiry, id(e)?, id(base)?],
            )? == 1,
        )?;
    } else {
        db.execute(
            "INSERT INTO memory_entries VALUES(?1,?2,?3,?4,?5)",
            params![id(entry)?, s, id(r.id)?, id(r.state)?, expiry],
        )?;
    }
    db.execute("INSERT INTO memory_revisions SELECT ?1,?2,coalesce(max(ordinal),0)+1,?3,?4,?5,?6 FROM memory_revisions WHERE entry=?2",
        params![id(r.id)?,id(entry)?,r.parent.map(id).transpose()?,id(b.actor)?,now,encode(r)?])?;
    db.execute(
        "INSERT INTO memory_content VALUES(?1,?2)",
        params![id(r.id)?, text],
    )?;
    db.execute(
        "INSERT INTO memory_receipts VALUES(?1,?2,'append',?3,?4,?5,?6)",
        params![
            id(b.actor)?,
            s,
            input.key.to_string(),
            digest.as_slice(),
            id(entry)?,
            id(r.id)?
        ],
    )?;
    #[cfg(test)]
    crate::database::crash_at("mid");
    touch(db, &s)?;
    Ok((
        Outcome::Receipt(entry, r.id),
        encode(("append", b, entry, r.id))?,
    ))
}
fn touch(db: &Connection, s: &str) -> Result<()> {
    db.execute("UPDATE memory_spaces SET catalog_epoch=(SELECT generation+1 FROM memory_catalog) WHERE id=?1",[s])?;
    Ok(())
}
fn apply(p: &mut Policy<'_>, op: Operation) -> Result<(Outcome, String)> {
    let db = p.db;
    match op {
        Operation::Configure(owner, control) => configure(p, &owner, control),
        Operation::Append(proof, input, owner) => append(p, &proof, input, owner.as_ref()),
        Operation::Read(proof, e, requested, owner) => {
            let r = revision(db, e, requested)?;
            let view = if requested.is_some() {
                View::History
            } else {
                View::Content
            };
            authorize(p, &proof, r, Action::Local(view), owner.as_ref())?;
            let body = db.query_row(
                "SELECT body FROM memory_content WHERE revision=?1",
                [id(r.id)?],
                |row| row.get(0),
            )?;
            Ok((
                Outcome::Data(UntrustedText::new(body)),
                encode(("read", proof.binding, e, r.id))?,
            ))
        }
        Operation::Retire(proof, e, base, next, owner) => {
            let r = revision(db, e, None)?;
            check(
                r.can_transition(base, next)
                    && matches!(next, State::Archived | State::Revoked | State::Purged),
            )?;
            let action = if next == State::Purged {
                Action::Delete
            } else {
                Action::Retire(next)
            };
            authorize(p, &proof, r, action, Some(&owner))?;
            check(
                db.execute(
                    "UPDATE memory_entries SET status=?1 WHERE id=?2 AND current_id=?3",
                    params![id(next)?, id(e)?, id(base)?],
                )? == 1,
            )?;
            if next != State::Archived {
                tombstone(db, &id(next)?, &id(e)?)?;
            }
            if next == State::Purged {
                db.execute("DELETE FROM memory_content WHERE revision IN (SELECT id FROM memory_revisions WHERE entry=?1)",[id(e)?])?;
            }
            touch(db, &space(db, r.scope)?)?;
            Ok((Outcome::Applied, encode((next, proof.binding, e, base))?))
        }
    }
}

pub(crate) fn execute(db: &mut Connection, op: Operation) -> Result<Outcome> {
    check(db.is_autocommit() && !db.is_busy())?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    check(crate::database::memory_schema::version(&tx)? == 2)?;
    verify_state(&tx)?;
    let mut policy = load(&tx)?;
    let token = match &op {
        Operation::Configure(owner, _) => owner,
        Operation::Append(p, ..) | Operation::Read(p, ..) | Operation::Retire(p, ..) => &p.actor,
    };
    let actor = authenticate_token(&tx, token).ok().map(|a| a.id);
    let action = match &op {
        Operation::Configure(..) => "configure",
        Operation::Append(..) => "append",
        Operation::Read(..) => "read",
        Operation::Retire(..) => "retire",
    };
    tx.execute_batch("SAVEPOINT operation")?;
    let applied = apply(&mut policy, op);
    drop(policy);
    let (out, subject) = match applied {
        Ok(ok) => ok,
        Err(_) => {
            tx.execute_batch("ROLLBACK TO operation; RELEASE operation")?;
            crate::audit::append_audit_in_tx(
                &tx,
                actor.as_deref(),
                "MEMORY_DENIED",
                &serde_json::json!({"decision":"deny","operation":action}),
                now_unix_ms(),
            )
            .map_err(|_| deny())?;
            #[cfg(test)]
            crate::database::crash_at("before");
            tx.commit()?;
            #[cfg(test)]
            crate::database::crash_at("after");
            return Err(deny());
        }
    };
    tx.execute_batch("RELEASE operation")?;
    tx.execute("UPDATE memory_catalog SET generation=generation+1", [])?;
    let head = seal(&tx, &actor.ok_or_else(deny)?, action, &subject)?;
    commit_memory(tx, &head)?;
    Ok(out)
}
