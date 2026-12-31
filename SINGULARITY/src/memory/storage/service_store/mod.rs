//! Trusted Core only. No transport, admin bypass or database handle in the request.
use super::*;
use crate::database::{self, memory_schema, run_foreign_key_check};
use crate::memory::service::{clock::InstanceClock, dto, Clock, Intent};
use rusqlite::{types::Value as Cell, Transaction};
use serde_json::{json, Value as J};
use std::collections::BTreeMap;
mod admin;
mod cursor;
mod delivery;
pub(crate) mod host;
mod issue;
enum Mode {
    Direct,
    Challenge,
    Inspect,
}
mod lookup;
pub(crate) use cursor::Pages;
pub(crate) use delivery::{dispatch, envelope, public_error};
pub use delivery::{Envelope, Pending};
pub(crate) use lookup::{dispatch_query, InspectRead};
pub use lookup::{Lookup, QueryCommand};
mod evidence;
mod lifecycle;
mod prefix;
mod replay;
use lifecycle::*;
#[cfg(test)]
pub(crate) use replay::fingerprint;
use replay::seal_v3;
pub(crate) use replay::{invalidate, transition, verify};

#[derive(Clone, Copy)]
pub enum Route<'a> {
    Propose,
    Bind,
    Space,
    Grant,
    Withdraw,
    ExportPolicy,
    Evidence,
    Source,
    Review(&'a str),
    Archive(&'a str),
    Purge(&'a str),
    Revoke,
    Retention,
}
struct Input {
    op: String,
    path: Option<String>,
    body: J,
    registration: Option<issue::Commitments>,
}
impl Input {
    fn parse(route: Route<'_>, bytes: &[u8]) -> Result<Self> {
        use dto::decode as wire;
        let (op, path) = match route {
            Route::Bind => {
                wire::<dto::Bind>(bytes).map_err(|_| deny())?;
                ("bind", None)
            }
            Route::Space => {
                wire::<dto::Space>(bytes).map_err(|_| deny())?;
                ("space", None)
            }
            Route::Grant => {
                wire::<dto::Grant>(bytes).map_err(|_| deny())?;
                ("grant", None)
            }
            Route::Withdraw => {
                wire::<dto::Withdraw>(bytes).map_err(|_| deny())?;
                ("withdraw", None)
            }
            Route::ExportPolicy => {
                wire::<dto::ExportPolicy>(bytes).map_err(|_| deny())?;
                ("export-policy", None)
            }
            Route::Source => {
                wire::<dto::SourceControl>(bytes).map_err(|_| deny())?;
                ("source", None)
            }
            Route::Evidence => {
                wire::<dto::EvidenceControl>(bytes).map_err(|_| deny())?;
                ("evidence", None)
            }
            Route::Propose => {
                wire::<dto::Propose>(bytes).map_err(|_| deny())?;
                ("propose", None)
            }
            Route::Review(id) => {
                wire::<dto::Review>(bytes).map_err(|_| deny())?;
                ("review", Some(id))
            }
            Route::Archive(id) | Route::Purge(id) => {
                wire::<dto::Retire>(bytes).map_err(|_| deny())?;
                (
                    if matches!(route, Route::Archive(_)) {
                        "archive"
                    } else {
                        "purge"
                    },
                    Some(id),
                )
            }
            Route::Revoke => {
                wire::<dto::Revoke>(bytes).map_err(|_| deny())?;
                ("revoke", None)
            }
            Route::Retention => {
                wire::<dto::Retention>(bytes).map_err(|_| deny())?;
                ("retention", None)
            }
        };
        if let Some(v) = path {
            uuid(v)?;
        }
        let body: J = serde_json::from_slice(bytes).map_err(|_| deny())?;
        for name in ["title", "body", "comment"] {
            if let Some(s) = body[name].as_str() {
                screen(s)?;
            }
        }
        Ok(Self {
            op: op.into(),
            path: path.map(str::to_owned),
            body,
            registration: None,
        })
    }
    fn action(&self) -> &str {
        self.body["action"].as_str().unwrap_or(&self.op)
    }
    fn digest(&self, b: Binding, scope: &str) -> Result<String> {
        let mut payload = self.body.clone();
        payload
            .as_object_mut()
            .ok_or_else(deny)?
            .remove("retry_key");
        let values = json!([
            [b.actor, b.client, b.project],
            scope,
            "1.0",
            self.op,
            self.path.iter().collect::<Vec<_>>(),
            payload
        ]);
        let mut digest = Sha256::new();
        digest.update(b"SINGULARITY-MEMORY-SERVICE-V1\0");
        digest.update(canonical(&values)?);
        Ok(hex::encode(digest.finalize()))
    }
}
fn canonical(v: &J) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let tag = match v {
        J::Null => b'n',
        J::Number(n) => {
            buf.extend(n.as_i64().ok_or_else(deny)?.to_string().bytes());
            b'i'
        }
        J::String(s) => {
            buf.extend(s.as_bytes());
            b's'
        }
        J::Array(items) => {
            for x in items {
                buf.extend(canonical(x)?);
            }
            b'a'
        }
        J::Object(fields) => {
            for (k, v) in fields.iter().collect::<BTreeMap<_, _>>() {
                buf.extend(canonical(&json!(k))?);
                buf.extend(canonical(v)?);
            }
            b'o'
        }
        _ => return Err(deny()),
    };
    let mut out = vec![tag];
    out.extend((buf.len() as u64).to_be_bytes());
    out.extend(buf);
    Ok(out)
}
fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn uuid(s: &str) -> Result<()> {
    dto::Id::try_from(s.to_owned())
        .map(|_| ())
        .map_err(|_| deny())
}
fn text(v: &J) -> Result<&str> {
    v.as_str().ok_or_else(deny)
}
fn num(v: &J) -> Result<i64> {
    v.as_i64().ok_or_else(deny)
}
fn raw(v: &J) -> Result<Vec<u8>> {
    let b = hex::decode(text(v)?).map_err(|_| deny())?;
    check(b.len() == 32)?;
    Ok(b)
}
fn next(db: &Connection) -> Result<i64> {
    Ok(db.query_row("SELECT max(sequence)+1 FROM audit_log", [], |r| r.get(0))?)
}
fn identity(db: &Connection, proof: &Proof) -> Result<(Binding, String)> {
    let a = authenticate_token(db, &proof.actor).map_err(|_| deny())?;
    let (c,p,h,ah,ch,delivery):(String,String,String,[u8;32],[u8;32],String)=db.query_row(
 "SELECT b.client,b.project,h.id,b.actor_hash,b.client_hash,b.delivery FROM memory_bindings b JOIN memory_binding_handles h USING(actor,client,project) WHERE b.actor=? AND b.client_hash=?",params![a.id,proof.client.sha256()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)))?;
    let b = binding(a.id, c, p)?;
    check(
        (b.actor == load(db)?.owner) == (a.role == AgentRole::Owner)
            && b == proof.binding
            && constant_time_eq_32(&proof.actor.sha256(), &ah)
            && constant_time_eq_32(&proof.client.sha256(), &ch)
            && decode::<Delivery>(delivery)? == Delivery::Local,
    )?;
    Ok((b, h))
}
#[derive(PartialEq)]
struct Authorization {
    path: String,
    digest: String,
    retry: String,
    epoch: Uuid,
    handle: String,
}
#[derive(PartialEq)]
struct Guard {
    horizon: i64,
    requires_consent: bool,
    authorization: Authorization,
    effect: Option<(String, i64)>,
}

struct Access {
    horizon: i64,
    scope: String,
    entry: Option<String>,
    target: Option<String>,
    consent: bool,
    digest: String,
    epoch: Uuid,
}
// Shared is a recipient scope. It cannot transfer a project's source
// authorization, including through the base selector of a correction.
fn project_matches(b: Binding, r: Revision) -> bool {
    !matches!(r.origin.source, Source::ProjectReference(project, _) if project != b.project)
}
fn access(db: &Connection, b: Binding, input: &Input, now: i64) -> Result<Access> {
    let p = load(db)?;
    if admin::applies(input) {
        return admin::access(db, &p, b, input, now);
    }
    let v = &input.body;
    let target = input.path.clone().or_else(|| {
        v["proposal_id"]
            .as_str()
            .or(v["entry_id"].as_str())
            .map(str::to_owned)
    });
    if input.op == "source" {
        // The receipt is globally keyed under @owner. Authorization itself
        // requires the specific project binding and explicit project Admin.
        let scope = Scope {
            namespace: Namespace::Project(b.project),
            class: Classification::Project,
        };
        let _ = space(db, scope)?;
        check(
            now > 0
                && b.actor == p.owner
                && p.in_scope(b, scope)
                && p.clients
                    .get(&b)
                    .is_some_and(|c| c.delivery == Delivery::Local)
                && Policy::matches_rules(&p.rules, b, scope, None, Permission::Admin, now),
        )?;
        let mut horizon = i64::MAX;
        for r in p
            .rules
            .iter()
            .filter(|r| r.binding == b && r.permission == Permission::Admin && r.expires_ms > now)
        {
            // This operation cannot be narrowed to exclude a denied entry.
            check(r.effect != Effect::Deny)?;
            horizon = horizon.min(r.expires_ms);
        }
        return Ok(Access {
            scope: "@owner".into(),
            entry: None,
            target: Some(text(&v["source_id"])?.into()),
            consent: true,
            digest: input.digest(b, "@owner")?,
            epoch: p.epoch,
            horizon,
        });
    }
    let (s, e, intent) = match input.op.as_str() {
        "propose" => (
            text(&v["space_id"])?.to_owned(),
            target.clone(),
            if target.is_some() {
                Intent::Correct
            } else {
                Intent::Propose
            },
        ),
        "review" | "retention" | "revoke" if input.op == "review" || v["target"] == "proposal" => {
            let (s, e): (String, String) = db.query_row(
                "SELECT space,entry FROM memory_proposals WHERE id=?",
                [target.as_deref()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            (
                s,
                Some(e),
                match input.action() {
                    "comment" => Intent::Review,
                    "approve" | "reject" => Intent::Decide,
                    "purge" => Intent::Purge,
                    _ => Intent::Restrict,
                },
            )
        }
        _ => (
            db.query_row(
                "SELECT space FROM memory_entries WHERE id=?",
                [target.as_deref()],
                |r| r.get(0),
            )?,
            target.clone(),
            if input.op == "purge" {
                Intent::Purge
            } else {
                Intent::Restrict
            },
        ),
    };
    let scope: Scope = decode(db.query_row(
        "SELECT scope FROM memory_spaces WHERE id=?",
        [&s],
        |r| r.get(0),
    )?)?;
    let entry = e
        .as_deref()
        .map(EntryId::parse)
        .transpose()
        .map_err(|_| deny())?;
    let req = intent
        .requirements(scope.class == Classification::Sensitive)
        .map_err(|_| deny())?;
    check(
        now > 0
            && scope.valid()
            && p.in_scope(b, scope)
            && (!req.owner_only || b.actor == p.owner)
            && p.clients
                .get(&b)
                .is_some_and(|c| c.delivery == Delivery::Local)
            && req
                .all
                .iter()
                .all(|perm| Policy::matches_rules(&p.rules, b, scope, entry, *perm, now)),
    )?;
    if input.op == "propose" && e.is_some() {
        check(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM memory_entries WHERE id=? AND space=?)",
            params![e, s],
            |r| r.get(0),
        )?)?;
    }
    if matches!(scope.namespace, Namespace::Shared(_)) {
        if input.op == "review" {
            let (candidate, _, _) = proposal(db, target.as_deref().ok_or_else(deny)?)?;
            check(project_matches(b, candidate))?;
            if let Some(parent) = candidate.parent {
                check(project_matches(
                    b,
                    revision(db, candidate.entry, Some(parent))?,
                ))?;
            }
        } else if intent == Intent::Correct {
            let entry = entry.ok_or_else(deny)?;
            check(project_matches(b, revision(db, entry, None)?))?;
            // An otherwise stale selector cannot be used to probe a hidden
            // predecessor. Preserve normal CAS on a visible stale basis.
            if let Some(base) = v["base_revision_id"].as_str() {
                let meta: Option<String> = db
                    .query_row(
                        "SELECT metadata FROM memory_revisions WHERE entry=? AND id=?",
                        params![id(entry)?, base],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(meta) = meta {
                    check(project_matches(b, decode(meta)?))?;
                }
            }
        }
    }
    let digest = input.digest(b, &s)?;
    let mut horizon = p
        .rules
        .iter()
        .filter(|rule| {
            rule.binding == b
                && rule.scope == scope
                && (rule.entry.is_none() || rule.entry == entry)
                && req.all.contains(&rule.permission)
                && rule.expires_ms > now
        })
        .map(|rule| rule.expires_ms)
        .min()
        .unwrap_or(i64::MAX);
    if input.op == "evidence" {
        let expiry:i64=db.query_row("SELECT min(e.expires,x.deadline) FROM memory_entries e
           JOIN memory_revisions r ON r.entry=e.id JOIN memory_revision_effects x ON x.revision=r.id
           WHERE e.id=? AND e.space=? AND r.id=? AND e.status='Active' AND x.state IN ('Active','Superseded')",
           params![e,s,text(&v["revision_id"])?],|r|r.get(0))?;
        check(now < expiry)?;
        horizon = horizon.min(expiry);
    }
    Ok(Access {
        horizon,
        scope: s,
        entry: e,
        target,
        consent: req.consent,
        digest,
        epoch: p.epoch,
    })
}

/// Non-cloneable. A trusted owner confirmation authorizes exactly this immutable
/// request and its locked preconditions. Never deserialize this capability.
pub struct Command {
    pub(crate) session: Uuid,
    proof: Proof,
    input: Input,
    confirmation: Option<SecretToken>,
    guard: Guard,
    issued: i64,
    sample: crate::memory::service::Sample,
    start: Instant,
    clock: std::sync::Arc<InstanceClock>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    #[cfg(test)]
    pub(crate) fault: Option<&'static str>,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Receipt {
    pub operation_id: String,
    pub receipt_id: String,
    pub space_id: Option<String>,
    pub binding_id: Option<String>,
    fresh_binding: bool,
    pub candidate: Option<(String, String, String)>,
    pub review: Option<(i64, Option<String>)>,
}
fn guard(
    db: &Connection,
    proof: &Proof,
    i: &Input,
    owner: Option<&SecretToken>,
    now: i64,
) -> Result<Guard> {
    let pre = inspect_request(db, proof, i, now)?;
    if pre.requires_consent {
        load(db)?.require_owner(owner.ok_or_else(deny)?)?;
    }
    Ok(pre)
}
fn inspect_request(db: &Connection, proof: &Proof, i: &Input, now: i64) -> Result<Guard> {
    check(memory_schema::version(db)? == 3)?;
    let (b, h) = identity(db, proof)?;
    let a = access(db, b, i, now)?;
    let floor: i64 = db.query_row(
        "SELECT max(created_at) FROM audit_log WHERE action GLOB 'MEMORY_*'",
        [],
        |r| r.get(0),
    )?;
    check(now >= floor)?;
    let selector = i.body["revision_id"]
        .as_str()
        .or(i.body["base_revision_id"].as_str());
    let effect: Option<(String, i64)> = db
        .query_row(
            "SELECT state,changed_seq FROM memory_revision_effects x JOIN memory_revisions r ON r.id=x.revision JOIN memory_entries e ON e.id=r.entry WHERE x.revision=? AND e.space=? AND e.id=?",
            params![selector,a.scope,a.entry],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(Guard {
        horizon: a.horizon,
        requires_consent: a.consent,
        authorization: Authorization {
            path: db.path().ok_or_else(deny)?.into(),
            digest: a.digest,
            retry: text(&i.body["retry_key"])?.into(),
            epoch: a.epoch,
            handle: h,
        },
        effect,
    })
}
/// Private Core capability. No DTO exposes a confirmation to a caller.
/// The owner channel must present and confirm the exact originating intent.
/// A refusal, wrong session, expiry, or failure consumes this value.
///
/// ```compile_fail
/// use singularity::memory::storage::service_store::Challenge;
/// fn duplicate(c: Challenge) -> (Challenge, Challenge) { (c,c) }
/// ```
pub struct Challenge(Command);

impl database::WriterHandle {
    /// Resolve both authenticated credentials from one snapshot. No caller
    /// supplied actor, project, client or effective role is accepted.
    pub(crate) fn resolve_memory(
        &self,
        actor: SecretToken,
        client: SecretToken,
    ) -> std::result::Result<Proof, crate::memory::service::Error> {
        use crate::memory::service::Error;
        let db = database::open_reader_connection(self.db_path()).map_err(|_| Error::NotReady)?;
        let tx = db.unchecked_transaction().map_err(|_| Error::NotReady)?;
        if memory_schema::version(&tx).map_err(|_| Error::NotReady)? != 3 {
            return Err(Error::NotReady);
        }
        let a = authenticate_token(&tx, &actor).map_err(|_| Error::InvalidCredentials)?;
        let (c, p): (String, String) = tx
            .query_row(
                "SELECT client,project FROM memory_bindings WHERE actor=? AND client_hash=?",
                params![a.id, client.sha256()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| Error::InvalidCredentials)?;
        let proof = Proof {
            actor,
            client,
            binding: binding(a.id, c, p).map_err(|_| Error::InvalidCredentials)?,
        };
        identity(&tx, &proof).map_err(|_| Error::InvalidCredentials)?;
        Ok(proof)
    }
    /// Prepare only consent-requiring requests. The resulting capability
    /// cannot enter a writer queue before a separate trusted confirmation.
    pub fn challenge_memory(
        &self,
        proof: Proof,
        route: Route<'_>,
        bytes: &[u8],
    ) -> Result<Challenge> {
        let command = self.stage_memory(proof, route, bytes, None, Mode::Challenge)?;
        Ok(Challenge(command))
    }

    /// Trusted host only. Never derive this confirmation from transport
    /// credentials. All inputs and the output shape are frozen at issuance.
    pub fn confirm_memory(&self, challenge: Challenge, owner: SecretToken) -> Result<Command> {
        let Challenge(mut c) = challenge;
        let observed = utc(&self.clock)?;
        if c.session != self.session || live(&c, observed).is_err() {
            return Err(self.reject_memory(observed));
        }
        let db = database::open_reader_connection(self.db_path())?;
        let tx = db.unchecked_transaction()?;
        verify_state(&tx)?;
        let now = utc(&self.clock)?;
        let current = guard(&tx, &c.proof, &c.input, Some(&owner), now)
            .map_err(|_| self.reject_memory(observed.max(now)))?;
        if now < observed || live(&c, now).is_err() || current != c.guard {
            return Err(self.reject_memory(observed.max(now)));
        }
        c.confirmation = Some(owner);
        Ok(c)
    }

    /// Compatibility entry point for trusted Core callers only. No route
    /// may infer confirmation from a bearer token or a client-controlled flag.
    pub fn prepare_memory(
        &self,
        proof: Proof,
        route: Route<'_>,
        bytes: &[u8],
        confirmation: Option<SecretToken>,
    ) -> Result<Command> {
        self.stage_memory(proof, route, bytes, confirmation, Mode::Direct)
    }

    fn stage_memory(
        &self,
        proof: Proof,
        route: Route<'_>,
        bytes: &[u8],
        confirmation: Option<SecretToken>,
        mode: Mode,
    ) -> Result<Command> {
        let start = Instant::now();
        let permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| DatabaseError("memory admission full".into()))?;
        let sample = self.clock.sample().map_err(|_| deny())?;
        let issued = sample.utc_ms;
        let input = Input::parse(route, bytes).map_err(|_| self.reject_memory(issued))?;
        let db = database::open_reader_connection(self.db_path())?;
        let tx = db.unchecked_transaction()?;
        verify_state(&tx)?;
        let guard = if !matches!(mode, Mode::Direct) {
            inspect_request(&tx, &proof, &input, issued).and_then(|g| {
                check(matches!(mode, Mode::Inspect) || g.requires_consent)?;
                if matches!(mode, Mode::Inspect)
                    && g.requires_consent
                    && proof.binding.actor != load(&tx)?.owner
                {
                    let a = access(&tx, proof.binding, &input, issued)?;
                    let scope: Scope = decode(tx.query_row(
                        "SELECT scope FROM memory_spaces WHERE id=?",
                        [a.scope],
                        |r| r.get(0),
                    )?)?;
                    check(!matches!(scope.namespace, Namespace::Agent { .. }))?;
                }
                Ok(g)
            })
        } else {
            guard(&tx, &proof, &input, confirmation.as_ref(), issued)
        }
        .map_err(|_| self.reject_memory(issued))?;
        Ok(Command {
            session: self.session,
            proof,
            input,
            confirmation,
            guard,
            issued,
            sample,
            start,
            clock: self.clock.clone(),
            _permit: permit,
            #[cfg(test)]
            fault: None,
        })
    }
}
fn utc(clock: &InstanceClock) -> Result<i64> {
    clock.sample().map(|s| s.utc_ms).map_err(|_| deny())
}
fn before(c: &Command, now: i64, horizon: i64) -> Result<()> {
    check(
        now >= c.issued
            && now < horizon
            && c.start.elapsed().as_millis() < (horizon - c.issued) as u128,
    )
}
fn live(c: &Command, now: i64) -> Result<()> {
    before(c, now, c.guard.horizon)?;
    if now - c.issued >= 30_000 || c.start.elapsed() >= Duration::from_secs(15) {
        return Err(DatabaseError("memory deadline reached".into()));
    }
    Ok(())
}
pub(crate) fn record_denial(db: &mut Connection, observed: i64) -> Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    check(memory_schema::version(&tx)? == 3)?;
    verify_state(&tx)?;
    crate::audit::append_audit_in_tx(
        &tx,
        None,
        "MEMORY_DENIED",
        &json!({"decision":"deny"}),
        observed.max(now_unix_ms()),
    )
    .map_err(|_| deny())?;
    tx.commit()?;
    Ok(())
}
fn execute(
    db: &mut Connection,
    c: &Command,
    cancelled: impl Fn() -> bool,
) -> Result<(Receipt, Uuid, i64)> {
    check(db.is_autocommit() && !db.is_busy())?;
    check(db.query_row("SELECT (SELECT foreign_keys FROM pragma_foreign_keys)=1 AND (SELECT recursive_triggers FROM pragma_recursive_triggers)=1 AND (SELECT synchronous FROM pragma_synchronous)=2 AND (SELECT journal_mode FROM pragma_journal_mode)='wal'",[],|r|r.get(0))?)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    verify_state(&tx)?;
    let now = utc(&c.clock)?;
    let actor = id(c.proof.binding.actor)?;
    tx.execute_batch("SAVEPOINT request")?;
    let result = (|| {
        live(c, now)?;
        check(!cancelled())?;
        if c.input.op == "bind" {
            issue::active(&tx, &c.input)?;
        }
        let current =
            guard(&tx, &c.proof, &c.input, c.confirmation.as_ref(), now).map_err(|_| deny())?;
        check(current.authorization == c.guard.authorization)?;
        #[cfg(test)]
        c.clock.point('A');
        let (b, h) = identity(&tx, &c.proof)?;
        let a = access(&tx, b, &c.input, now)?;
        let op = format!("1.0/{}", c.input.op);
        let key = text(&c.input.body["retry_key"])?;
        let prior:Option<(String,String,String)>=tx.query_row("SELECT r.id,lower(hex(r.digest)),l.payload FROM memory_service_receipts r JOIN audit_log l ON r.audit_seq=l.sequence WHERE r.actor=? AND r.scope=? AND r.operation=? AND r.retry_key=?",params![actor,a.scope,op,key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        let operation_id = crate::config::new_uuid_v4();
        let retry = prior.is_some();
        let d = if let Some((receipt, digest, payload)) = prior {
            if digest != a.digest {
                return Err(DatabaseError("CONFLICT".into()));
            }
            let old: J = decode(payload)?;
            let d = old["delta"].clone();
            check(d["binding_id"] == h)?;
            retry_allowed(&tx, &d, now)?;
            crate::audit::append_audit_in_tx(
                &tx,
                Some(&actor),
                "MEMORY_RETRY",
                &json!({"operation_id":operation_id,"prior_receipt_id":receipt}),
                now,
            )
            .map_err(|_| deny())?;
            d
        } else {
            check(current.effect == c.guard.effect)?;
            let mut delta = json!({"binding_id":h,"client_id":b.client,"project_id":b.project,"receipt_id":crate::config::new_uuid_v4(),"operation_id":operation_id});
            #[cfg(test)]
            if c.fault == Some("R1") {
                tx.execute_batch("CREATE TEMP TRIGGER omit_revocation BEFORE INSERT ON memory_tombstones WHEN NEW.kind='Revoked' BEGIN SELECT RAISE(IGNORE); END")?;
            }
            mutate(&tx, &c.input, b, &mut delta, now, None)?;
            #[cfg(test)]
            if let Some(fault) = c.fault {
                if matches!(fault, "R2" | "R3") {
                    tx.execute_batch("ROLLBACK TO before_effect")?;
                }
                if matches!(fault, "R3" | "extra") {
                    let (other, head): (String, String) = tx.query_row(
                        "SELECT id,current_id FROM memory_entries WHERE id<>? AND status='Active'",
                        [text(&delta["entry_id"])?],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )?;
                    check(
                        tx.execute(
                            "UPDATE memory_entries SET status='Archived' WHERE id=?",
                            [other],
                        )? == 1,
                    )?;
                    check(tx.execute("UPDATE memory_revision_effects SET state='Archived',changed_seq=? WHERE revision=?",params![next(&tx)?,head])?==1)?;
                }
            }
            seal_v3(&tx, &actor, &op, &delta, now)?;
            delta
        };
        let receipt = Receipt {
            operation_id,
            receipt_id: text(&d["receipt_id"])?.into(),
            binding_id: if c.input.op == "bind" {
                Some(text(&d["target"])?.into())
            } else {
                None
            },
            fresh_binding: c.input.op == "bind" && !retry,
            space_id: if c.input.op == "space" {
                Some(text(&d["target"])?.into())
            } else {
                None
            },
            candidate: if c.input.op == "propose" {
                Some((
                    text(&d["target"])?.into(),
                    text(&d["candidate_revision_id"])?.into(),
                    text(&d["entry_id"])?.into(),
                ))
            } else {
                None
            },
            review: if c.input.op == "review" {
                Some((
                    num(&d["proposal_version"])?,
                    d["result"].as_str().map(str::to_owned),
                ))
            } else {
                None
            },
        };
        Ok((receipt, retry))
    })();
    let (receipt, retry) = match result {
        Ok(r) => r,
        Err(err) => {
            tx.execute_batch("ROLLBACK TO request; RELEASE request")?;
            crate::audit::append_audit_in_tx(
                &tx,
                None,
                "MEMORY_DENIED",
                &json!({"decision":"deny"}),
                c.issued.max(now).max(now_unix_ms()),
            )
            .map_err(|_| deny())?;
            tx.commit()?;
            return Err(err);
        }
    };
    tx.execute_batch("RELEASE request")?;
    run_foreign_key_check(&tx)?;
    crate::audit::verify_audit_chain(&tx).map_err(|_| deny())?;
    let head = verify(&tx)?;
    let end = utc(&c.clock)?;
    live(c, end)?;
    check(end >= now)?;
    let epoch = access(&tx, c.proof.binding, &c.input, end)?.epoch;
    // A fresh proposal, a visible decision and a retry all cross the same
    // deadline boundary. No permission or receipt lookup extends it.
    if matches!(c.input.op.as_str(), "propose" | "review") {
        let frame:J=decode(tx.query_row("SELECT a.payload FROM audit_log a JOIN memory_service_receipts t ON t.audit_seq=a.sequence WHERE t.id=?",[&receipt.receipt_id],|r|r.get(0))?)?;
        let d = &frame["delta"];
        retry_allowed(&tx, d, end)?;
        let (candidate, _, _) = proposal(&tx, text(&d["target"])?)?;
        before(c, end, candidate.deadline().ok_or_else(deny)?)?;
    }
    if let Some((_, Some(ref result))) = receipt.review {
        check(tx.query_row(
            "SELECT expires>? FROM memory_entries WHERE current_id=?",
            params![end, result],
            |r| r.get(0),
        )?)?;
    }
    check(!cancelled())?;
    if retry {
        // The verified MEMORY_COMMIT anchor is unchanged. A pending old/old
        // pair cannot prove a transition and must never be written.
        #[cfg(test)]
        database::crash_at("before");
        tx.commit()?;
        #[cfg(test)]
        database::crash_at("after");
    } else {
        commit_memory(tx, &head)?;
        #[cfg(test)]
        c.clock.point(
            if matches!(
                c.input.op.as_str(),
                "archive" | "revoke" | "purge" | "retention" | "source"
            ) {
                'R'
            } else {
                'W'
            },
        );
    }
    Ok((receipt, epoch, end))
}
#[cfg(test)]
impl Command {
    pub(crate) fn expire_for_test(&mut self) {
        self.issued -= 30_000;
    }
}

#[cfg(test)]
#[test]
fn canonical_review_matches_independent_vector() {
    let id = |i: u8| format!("00000000-0000-4000-8000-{i:012}");
    let b = binding(id(1), id(2), id(3)).unwrap();
    let mut body = json!({"retry_key":id(7),"candidate_revision_id":id(6),"base_revision_id":null,"proposal_version":2,"comment":"é  test","action":"comment"});
    for key in [7, 8] {
        body["retry_key"] = json!(id(key));
        let input = Input::parse(Route::Review(&id(5)), body.to_string().as_bytes()).unwrap();
        assert_eq!(
            input.digest(b, &id(4)).unwrap(),
            "685c520fc7830b50c5c97c663bd7dfded58289fd0d672834fcdf04790b323a92"
        );
    }
}
