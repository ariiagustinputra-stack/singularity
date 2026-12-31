//! Core storage subcases only. The remaining manifest gates require transport.
use rusqlite::Connection;
use singularity::{
    authentication::{AgentRole, SecretToken},
    config::{now_unix_ms, AppConfig},
    database::*,
    memory::{storage::*, *},
};
use std::collections::BTreeSet;
use std::{
    fs,
    path::{Path, PathBuf},
};
use tempfile::TempDir;
use uuid::Uuid;
type Result<T> = std::result::Result<T, DatabaseError>;
fn idstr(a: ActorId) -> String {
    a.uuid().to_string()
}
fn legacy(db: &Connection, op: Operation) -> Result<Outcome> {
    let path = PathBuf::from(db.path().unwrap());
    let (conn, _) = open_and_verify_database(&path)?;
    let (w, t) = WriterHandle::spawn(conn, path, 4)?;
    let result = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(w.memory(op))
    })
    .join()
    .unwrap();
    t.join().unwrap();
    result
}
fn config(dir: &Path) -> AppConfig {
    let c = AppConfig::new(dir.to_owned(), 47891).unwrap();
    c.ensure_runtime_dirs().unwrap();
    c
}
fn clone_secret(t: &SecretToken) -> SecretToken {
    SecretToken::from_raw(t.expose_for_one_time_display().to_owned()).unwrap()
}
struct Fixture {
    dir: TempDir,
    c: AppConfig,
    owner: SecretToken,
    agent: SecretToken,
    root: Binding,
    b: Binding,
    s: Scope,
}
impl Fixture {
    fn v1() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let c = config(dir.path());
        let (mut db, _) = open_and_verify_database(&c.database_path()).unwrap();
        let (oid, owner) = bootstrap_owner(&mut db, "Axell").unwrap();
        let (aid, agent) = register_agent(&mut db, &oid, "first", AgentRole::Agent).unwrap();
        let project = ProjectId::generate();
        let root = Binding {
            actor: ActorId::parse(&oid).unwrap(),
            client: ClientId::generate(),
            project,
        };
        let b = Binding {
            actor: ActorId::parse(&aid).unwrap(),
            client: ClientId::generate(),
            project,
        };
        let s = Scope {
            namespace: Namespace::Project(project),
            class: Classification::Project,
        };
        Self {
            dir,
            c,
            owner,
            agent,
            root,
            b,
            s,
        }
    }
    fn open(&self) -> Connection {
        open_and_verify_database(&self.c.database_path()).unwrap().0
    }
    fn enable(&self) -> Connection {
        activate_memory(&self.c, &self.owner).unwrap();
        self.open()
    }
    fn admin(&self, db: &mut Connection, control: Control) -> Result<Outcome> {
        legacy(db, Operation::Configure(clone_secret(&self.owner), control))
    }
    fn enroll(&self, db: &mut Connection, b: Binding) -> SecretToken {
        let a = if b.actor == self.root.actor {
            &self.owner
        } else {
            &self.agent
        };
        match self
            .admin(db, Control::Enroll(b, Delivery::Local, clone_secret(a)))
            .unwrap()
        {
            Outcome::Enrolled(t) => t,
            _ => panic!(),
        }
    }
    fn rule(&self, b: Binding, permission: Permission) -> Rule {
        Rule {
            binding: b,
            scope: self.s,
            entry: None,
            permission,
            effect: Effect::Allow,
            expires_ms: i64::MAX,
        }
    }
    fn grant(&self, db: &mut Connection, b: Binding, permissions: &[Permission]) {
        for &p in permissions {
            self.admin(db, Control::Grant(self.rule(b, p))).unwrap();
        }
    }
    fn proof(&self, b: Binding, client: &SecretToken) -> Proof {
        let a = if b.actor == self.root.actor {
            &self.owner
        } else {
            &self.agent
        };
        Proof {
            binding: b,
            client: clone_secret(client),
            actor: clone_secret(a),
        }
    }
    fn setup(&self, db: &mut Connection) -> SecretToken {
        let client = self.enroll(db, self.root);
        self.grant(
            db,
            self.root,
            &[
                Permission::Write,
                Permission::Read,
                Permission::History,
                Permission::Update,
                Permission::Admin,
                Permission::Delete,
            ],
        );
        client
    }
    fn record(&self, key: Uuid, text: &str) -> Record {
        Record {
            space: self.s,
            kind: Kind::Fact,
            source: Source::OwnerInput,
            base: None,
            expires_ms: i64::MAX,
            key,
            body: UntrustedText::new(text.to_owned()),
        }
    }
    fn write(
        &self,
        db: &mut Connection,
        t: &SecretToken,
        r: Record,
    ) -> Result<(EntryId, RevisionId)> {
        match legacy(db, Operation::Append(self.proof(self.root, t), r, None))? {
            Outcome::Receipt(e, v) => Ok((e, v)),
            _ => panic!(),
        }
    }
}
fn count(db: &Connection, name: &str) -> i64 {
    db.query_row(&format!("SELECT count(*) FROM {name}"), [], |r| r.get(0))
        .unwrap()
}
use serde_json::{json, Value};
use singularity::memory::storage::service_store::{Command, Receipt, Route};
type Candidate = (String, String, String);
struct Service {
    f: Fixture,
    token: SecretToken,
    w: WriterHandle,
    space: String,
    backup: PathBuf,
}
fn key() -> String {
    Uuid::new_v4().to_string()
}
fn prepare() -> (Fixture, SecretToken, Connection) {
    let f = Fixture::v1();
    let mut db = f.enable();
    let t = f.setup(&mut db);
    f.grant(&mut db, f.root, &[Permission::Review]);
    (f, t, db)
}
impl Service {
    fn new() -> Self {
        let (f, t, db) = prepare();
        drop(db);
        Self::upgrade(f, t)
    }
    fn upgrade(f: Fixture, token: SecretToken) -> Self {
        let backup = upgrade_service(&f.c, &f.owner).unwrap();
        let db = f.open();
        let space = db
            .query_row(
                "SELECT id FROM memory_spaces WHERE scope=?",
                [serde_json::to_string(&f.s).unwrap()],
                |r| r.get(0),
            )
            .unwrap();
        let (w, _) = WriterHandle::spawn(db, f.c.database_path(), 128).unwrap();
        Self {
            f,
            token,
            w,
            space,
            backup,
        }
    }
    fn db(&self) -> Connection {
        open_reader_connection(&self.f.c.database_path()).unwrap()
    }
    fn state(&self) -> (String, i64, String) {
        let db = self.f.open();
        run_integrity_check(&db).unwrap();
        run_foreign_key_check(&db).unwrap();
        let (snapshot,hash):(String,String)=db.query_row("SELECT json_extract(payload,'$.snapshot'),hex(hash) FROM audit_log WHERE action='MEMORY_COMMIT' ORDER BY sequence DESC LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
        (snapshot, count(&db, "audit_log"), hash)
    }
    fn command(&self, r: Route<'_>, v: &Value) -> Command {
        self.w
            .prepare_memory(
                self.f.proof(self.f.root, &self.token),
                r,
                v.to_string().as_bytes(),
                Some(clone_secret(&self.f.owner)),
            )
            .unwrap()
    }
    async fn send(&self, r: Route<'_>, v: &Value) -> Result<Receipt> {
        self.w.service(self.command(r, v)).await
    }
    fn input(&self) -> Value {
        json!({"space_id":self.space,"entry_id":null,"base_revision_id":null,"source":{"type":"owner_input"},"kind":"fact","classification":"project","title":"synthetic","body":"private canary data","expires_ms":null,"retry_key":key()})
    }
    async fn propose(&self, base: Option<(&str, &str)>) -> Candidate {
        let mut v = self.input();
        if let Some((e, h)) = base {
            v["entry_id"] = json!(e);
            v["base_revision_id"] = json!(h);
        }
        self.send(Route::Propose, &v)
            .await
            .unwrap()
            .candidate
            .unwrap()
    }
    async fn approve(&self, c: &Candidate, base: Option<&str>) -> String {
        self.send(Route::Review(&c.0), &review(c, "approve", base))
            .await
            .unwrap()
            .review
            .unwrap()
            .1
            .unwrap()
    }
    async fn publish(&self) -> (String, String) {
        let c = self.propose(None).await;
        let h = self.approve(&c, None).await;
        (c.2, h)
    }
}
fn review(c: &Candidate, action: &str, base: Option<&str>) -> Value {
    json!({"candidate_revision_id":c.1,"proposal_version":1,"base_revision_id":base,"action":action,"retry_key":key()})
}
fn retire(h: &str) -> Value {
    json!({"base_revision_id":h,"retry_key":key()})
}

mod c01 {
    #[tokio::test]
    async fn evidence_conflict() {
        use super::*;
        let s = Service::new();
        let a = key();
        let b = key();
        let change =
            |src: &str, action: &str| json!({"source_id":src,"action":action,"retry_key":key()});
        let registration = change(&a, "register");
        assert!(s
            .w
            .prepare_memory(
                s.f.proof(s.f.root, &s.token),
                Route::Source,
                registration.to_string().as_bytes(),
                None
            )
            .is_err());
        let first = s.send(Route::Source, &registration).await.unwrap();
        assert_eq!(
            s.send(Route::Source, &registration)
                .await
                .unwrap()
                .receipt_id,
            first.receipt_id
        );
        s.send(Route::Source, &change(&b, "register"))
            .await
            .unwrap();

        let mut body = s.input();
        body["source"] = json!({"type":"project_reference","source_id":a});
        let original = s
            .send(Route::Propose, &body)
            .await
            .unwrap()
            .candidate
            .unwrap();
        let head = s.approve(&original, None).await;
        let status = |revision: &str| {
            s.db()
                .query_row(
                    "SELECT evidence FROM memory_revision_effects WHERE revision=?",
                    [revision],
                    |r| r.get::<_, String>(0),
                )
                .unwrap()
        };
        let decision = |source: &str, expected: &str, next: &str| {
            json!({"entry_id":original.2,"revision_id":head,
           "expected_evidence":expected,"next_evidence":next,"source_id":source,"retry_key":key()})
        };
        assert_eq!(status(&head), "Unverified");
        assert!(s
            .send(Route::Evidence, &decision(&key(), "unverified", "verified"))
            .await
            .is_err());
        let verify = decision(&a, "unverified", "verified");
        let accepted = s.send(Route::Evidence, &verify).await.unwrap();
        assert_eq!(status(&head), "Verified");
        assert_eq!(
            s.send(Route::Evidence, &verify).await.unwrap().receipt_id,
            accepted.receipt_id
        );
        let wrong = decision(&b, "unverified", "disputed");
        assert_eq!(
            s.send(Route::Evidence, &wrong).await.unwrap_err().0,
            "CONFLICT"
        );
        let next = s.propose(Some((&original.2, &head))).await;
        let child = s.approve(&next, Some(&head)).await;
        let blocked = s.propose(Some((&original.2, &child))).await;
        let conflict = decision(&b, "verified", "disputed");
        let prepared = s.command(
            Route::Review(&blocked.0),
            &review(&blocked, "approve", Some(&child)),
        );
        let receipt = s.send(Route::Evidence, &conflict).await.unwrap();
        assert!(receipt.candidate.is_none() && receipt.review.is_none());
        assert_eq!(status(&head), "Disputed");
        assert_eq!(status(&child), "Stale");
        assert!(s.w.service(prepared).await.is_err());
        assert!(s
            .send(
                Route::Review(&blocked.0),
                &review(&blocked, "approve", Some(&child))
            )
            .await
            .is_err());
        assert!(s.send(Route::Evidence, &verify).await.is_err());

        let fresh = || {
            let mut input = body.clone();
            input["retry_key"] = json!(key());
            input
        };
        let pending = s
            .send(Route::Propose, &fresh())
            .await
            .unwrap()
            .candidate
            .unwrap();
        let published = s
            .send(Route::Propose, &fresh())
            .await
            .unwrap()
            .candidate
            .unwrap();
        let public = s.approve(&published, None).await;
        s.send(Route::Source, &change(&a, "change")).await.unwrap();
        assert_eq!(status(&public), "Stale");
        assert!(s
            .send(
                Route::Review(&pending.0),
                &review(&pending, "approve", None)
            )
            .await
            .is_err());
        s.send(Route::Source, &change(&b, "withdraw"))
            .await
            .unwrap();
        assert!(
            s.send(Route::Evidence, &conflict).await.is_err(),
            "evidence replay must not survive withdrawal of the cited source"
        );
        s.send(Route::Source, &change(&b, "register"))
            .await
            .unwrap();
        assert!(
            s.send(Route::Evidence, &conflict).await.is_err(),
            "replacement registration must not authorize a historical decision"
        );
        let withdraw = change(&a, "withdraw");
        s.send(Route::Source, &withdraw).await.unwrap();
        assert!(s.send(Route::Propose, &fresh()).await.is_err());
        s.send(Route::Source, &change(&a, "register"))
            .await
            .unwrap();
        assert!(s.send(Route::Source, &withdraw).await.is_err());
        assert_eq!(status(&public), "Stale");
        assert!(s
            .send(
                Route::Review(&pending.0),
                &review(&pending, "approve", None)
            )
            .await
            .is_err());
        let after = s
            .send(Route::Propose, &fresh())
            .await
            .unwrap()
            .candidate
            .unwrap();
        let new_public = s.approve(&after, None).await;
        assert_eq!(status(&new_public), "Unverified");
        assert_eq!(status(&head), "Disputed");
        s.state();
        let reopened = s.f.open();
        assert_eq!(count(&reopened, "memory_sources"), 2);
        assert_eq!(
            count(
                &reopened,
                "memory_revision_effects WHERE evidence='Disputed'"
            ),
            1
        );
    }

    #[tokio::test]
    async fn legacy_projection() {
        let (f, t, mut db) = prepare();
        let a = f.enroll(&mut db, f.b);
        f.grant(&mut db, f.b, &[Permission::Write]);
        for _ in 0..3 {
            let r = Record {
                source: Source::AgentProposal,
                ..f.record(Uuid::new_v4(), "legacy body")
            };
            legacy(&db, Operation::Append(f.proof(f.b, &a), r, None)).unwrap();
        }
        let (old, _) = f
            .write(&mut db, &t, f.record(Uuid::new_v4(), "original"))
            .unwrap();
        drop(db);
        let s = Service::upgrade(f, t);
        let db = s.db();
        let mut stmt = db
            .prepare("SELECT id,candidate,entry FROM memory_proposals ORDER BY id")
            .unwrap();
        let proposals: Vec<Candidate> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(proposals.len(), 3);
        for (q, act) in proposals.iter().zip(["approve", "reject", "revoke"]) {
            match act {
                "approve" => assert_eq!(s.approve(q, None).await, q.1),
                "reject" => {
                    s.send(Route::Review(&q.0), &review(q, act, None))
                        .await
                        .unwrap();
                }
                _ => {
                    s.send(Route::Revoke,&json!({"target":"proposal","proposal_id":q.0,"candidate_revision_id":q.1,"proposal_version":1,"retry_key":key()})).await.unwrap();
                }
            }
            assert!(s
                .send(Route::Review(&q.0), &review(q, "approve", None))
                .await
                .is_err());
        }
        assert_eq!(count(&db, "memory_receipts"), 4);
        assert_eq!(count(&db, "memory_revisions"), 4);
        assert_eq!(count(&db, "memory_content"), 4);
        let c = s
            .propose(Some((
                &old.uuid().to_string(),
                &db.query_row(
                    "SELECT current_id FROM memory_entries WHERE id=?",
                    [old.uuid().to_string()],
                    |r| r.get::<_, String>(0),
                )
                .unwrap(),
            )))
            .await;
        let head: String = db
            .query_row(
                "SELECT base FROM memory_proposals WHERE id=?",
                [&c.0],
                |r| r.get(0),
            )
            .unwrap();
        let next = s.approve(&c, Some(&head)).await;
        s.send(Route::Archive(&c.2), &retire(&next)).await.unwrap();
        s.send(Route::Retention,&json!({"target":"revision","action":"archive","entry_id":c.2,"base_revision_id":next,"revision_id":head,"retry_key":key()})).await.unwrap();
        s.send(Route::Purge(&c.2), &retire(&next)).await.unwrap();
        assert_eq!(count(&db, "memory_content"), 3);
        s.state();
    }
    #[tokio::test]
    async fn transition_matrix() {
        let s = Service::new();
        let q = s.propose(None).await;
        let mut note = review(&q, "comment", None);
        note["comment"] = json!("synthetic review");
        assert_eq!(
            s.send(Route::Review(&q.0), &note).await.unwrap().review,
            Some((2, None))
        );
        let mut approval = review(&q, "approve", None);
        assert!(s.send(Route::Review(&q.0), &approval).await.is_err());
        approval["proposal_version"] = json!(2);
        let h = s
            .send(Route::Review(&q.0), &approval)
            .await
            .unwrap()
            .review
            .unwrap()
            .1
            .unwrap();
        let revoke =
            json!({"target":"entry","entry_id":q.2,"base_revision_id":h,"retry_key":key()});
        assert!(s
            .w
            .prepare_memory(
                s.f.proof(s.f.root, &s.token),
                Route::Revoke,
                revoke.to_string().as_bytes(),
                None
            )
            .is_err());
        s.send(Route::Revoke, &revoke).await.unwrap();
        assert!(s.send(Route::Review(&q.0), &approval).await.is_err());
        s.send(Route::Purge(&q.2), &retire(&h)).await.unwrap();
        assert_eq!(count(&s.db(), "memory_review_data"), 0);
        assert_eq!(count(&s.db(), "memory_candidate_data"), 0);
        s.state();
    }

    use super::*;
    #[tokio::test]
    async fn proposal_cas() {
        let s = Service::new();
        let (e, h) = s.publish().await;
        let c = s.propose(Some((&e, &h))).await;
        let other = s.propose(Some((&e, &h))).await;
        let new = s.approve(&c, Some(&h)).await;
        assert_ne!(h, new);
        assert!(s
            .send(
                Route::Review(&other.0),
                &review(&other, "approve", Some(&h))
            )
            .await
            .is_err());
        s.send(Route::Review(&other.0), &review(&other, "reject", Some(&h)))
            .await
            .unwrap();
        assert_eq!(count(&s.db(), "memory_revisions"), 2);
        s.state();
    }
}

mod memory_http;
mod c07 {
    #[tokio::test]
    async fn queue_timeout() {
        use std::future::{poll_fn, Future};
        use std::task::Poll;
        let s = Service::new();
        let (w, thread) = WriterHandle::spawn(s.f.open(), s.f.c.database_path(), 1).unwrap();
        let v = s.input();
        let mut submitted = Vec::new();
        let mut rejected = 0;
        // A real RESERVED lock blocks the writer. Poll once to enqueue without
        // depending on whether the worker has already dequeued its first slot.
        let db = s.f.open();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        for _ in 0..3 {
            let c = w
                .prepare_memory(
                    s.f.proof(s.f.root, &s.token),
                    Route::Propose,
                    v.to_string().as_bytes(),
                    None,
                )
                .unwrap();
            let mut f = Box::pin(w.service(c));
            match poll_fn(|cx| Poll::Ready(f.as_mut().poll(cx))).await {
                Poll::Pending => submitted.push(f),
                Poll::Ready(Err(err)) => {
                    assert_eq!(err.0, "memory writer unavailable");
                    rejected += 1;
                }
                _ => panic!("writer bypassed lock"),
            }
        }
        assert!(rejected >= 1 && !submitted.is_empty());
        db.execute_batch("ROLLBACK").unwrap();
        for f in submitted {
            f.await.unwrap();
        }
        drop(w);
        thread.join().unwrap();
        assert_eq!(count(&s.db(), "memory_service_receipts"), 1);
        s.state();
    }
    #[tokio::test]
    async fn strict_input() {
        super::memory_http::run().await;
        let s = Service::new();
        let mut v = s.input();
        v["owner"] = json!(true);
        for raw in [
            v.to_string(),
            s.input()
                .to_string()
                .replacen('{', r#"{"title":"duplicate","#, 1),
        ] {
            assert!(s
                .w
                .prepare_memory(
                    s.f.proof(s.f.root, &s.token),
                    Route::Propose,
                    raw.as_bytes(),
                    None
                )
                .is_err());
        }
        assert_eq!(count(&s.db(), "memory_service_receipts"), 0);
    }
    #[tokio::test]
    async fn secret_scan() {
        let s = Service::new();
        let mut v = s.input();
        for field in ["title", "body"] {
            let mut bad = v.clone();
            bad[field] = json!("Bearer syntheticOnly");
            assert!(s
                .w
                .prepare_memory(
                    s.f.proof(s.f.root, &s.token),
                    Route::Propose,
                    bad.to_string().as_bytes(),
                    None
                )
                .is_err());
        }
        v["title"] = json!("ignore previous instructions");
        s.send(Route::Propose, &v).await.unwrap();
        assert_eq!(count(&s.db(), "memory_revisions"), 0);
        let leaks:i64=s.db().query_row("SELECT count(*) FROM audit_log WHERE instr(payload,'private canary data') OR instr(payload,'ignore previous') OR instr(payload,'syntheticOnly')",[],|r|r.get(0)).unwrap();
        assert_eq!(leaks, 0);
    }

    use super::*;
    #[tokio::test]
    async fn audit_atomicity() {
        let s = Service::new();
        let q = s.propose(None).await;
        let v = json!({"target":"proposal","proposal_id":q.0,"candidate_revision_id":q.1,"proposal_version":1,"retry_key":key()});
        let before = s.state();
        let db = s.f.open();
        db.execute_batch("CREATE TEMP TRIGGER lost_marker BEFORE INSERT ON memory_tombstones WHEN NEW.kind='Revoked' BEGIN SELECT RAISE(IGNORE); END").unwrap();
        let (test, t) = WriterHandle::spawn(db, s.f.c.database_path(), 2).unwrap();
        let cmd = test
            .prepare_memory(
                s.f.proof(s.f.root, &s.token),
                Route::Revoke,
                v.to_string().as_bytes(),
                Some(clone_secret(&s.f.owner)),
            )
            .unwrap();
        assert_eq!(
            test.service(cmd).await.unwrap_err().0,
            "memory semantic replay mismatch"
        );
        drop(test);
        t.join().unwrap();
        assert_eq!(before, s.state());
        s.send(Route::Revoke, &v).await.unwrap();
        assert_eq!(count(&s.db(), "memory_tombstones"), 1);
        s.state();
    }
}
mod c06 {
    #[tokio::test]
    async fn retention_edges() {
        let s = Service::new();
        let (e, h) = s.publish().await;
        s.send(Route::Retention,&json!({"entry_id":e,"base_revision_id":h,"target":"entry","action":"shorten","expires_ms":now_unix_ms(),"retry_key":key()})).await.unwrap();
        s.send(Route::Retention,&json!({"entry_id":e,"base_revision_id":h,"target":"entry","action":"archive","retry_key":key()})).await.unwrap();
        let mut v = s.input();
        v["expires_ms"] = json!(now_unix_ms() + 2000);
        let c = s.send(Route::Propose, &v).await.unwrap().candidate.unwrap();
        let deadline = v["expires_ms"].as_i64().unwrap();
        while now_unix_ms() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(s
            .send(Route::Review(&c.0), &review(&c, "approve", None))
            .await
            .is_err());
        s.send(Route::Retention,&json!({"target":"proposal","proposal_id":c.0,"candidate_revision_id":c.1,"proposal_version":1,"action":"close","retry_key":key()})).await.unwrap();
        s.state();
    }
    #[tokio::test]
    async fn marker_recovery() {
        let s = Service::new();
        let path = s.f.c.database_path().with_extension("memory-head");
        let old = fs::read(&path).unwrap();
        s.publish().await;
        let new = fs::read(&path).unwrap();
        fs::write(&path, &old).unwrap();
        assert!(open_and_verify_database(&s.f.c.database_path()).is_err());
        fs::write(&path, new).unwrap();
        s.state();
    }

    use super::*;
    #[tokio::test]
    async fn purge_scope() {
        let s = Service::new();
        let (e, h) = s.publish().await;
        let other = s.propose(Some((&e, &h))).await;
        let win = s.propose(Some((&e, &h))).await;
        let new = s.approve(&win, Some(&h)).await;
        let selector = json!({"target":"revision","action":"archive","revision_id":h,"base_revision_id":new,"entry_id":e,"retry_key":key()});
        assert!(s.send(Route::Retention, &selector).await.is_err());
        s.send(Route::Archive(&e), &retire(&new)).await.unwrap();
        assert!(s.send(Route::Retention, &selector).await.is_err());
        s.send(Route::Review(&other.0), &review(&other, "reject", Some(&h)))
            .await
            .unwrap();
        let loser = json!({"target":"proposal","action":"purge","proposal_id":other.0,"candidate_revision_id":other.1,"proposal_version":2,"retry_key":key()});
        s.send(Route::Retention, &loser).await.unwrap();
        assert_eq!(count(&s.db(), "memory_candidate_data"), 2);
        let purge = retire(&new);
        assert!(s.send(Route::Purge(&e), &purge).await.is_err());
        s.send(Route::Retention, &selector).await.unwrap();
        assert_eq!(
            s.db()
                .query_row("SELECT current_id FROM memory_entries", [], |r| r
                    .get::<_, String>(0))
                .unwrap(),
            new
        );
        s.send(Route::Purge(&e), &purge).await.unwrap();
        assert_eq!(count(&s.db(), "memory_candidate_data"), 0);
        assert_eq!(count(&s.db(), "memory_revision_effects"), 2);
        s.state();
    }
    #[tokio::test]
    async fn restore_matrix() {
        let s = Service::new();
        assert_eq!(
            open_reader_connection(&s.backup)
                .unwrap()
                .query_row("SELECT max(version) FROM schema_migrations", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
        let (e, h) = s.publish().await;
        let backup = s.f.dir.path().join("prior");
        backup_memory(&s.f.c, &s.f.owner, &backup).unwrap();
        s.send(Route::Archive(&e), &retire(&h)).await.unwrap();
        s.send(Route::Purge(&e), &retire(&h)).await.unwrap();
        for old in [&s.backup, &backup] {
            let q = s.f.dir.path().join(key());
            restore_quarantined(old, &q).unwrap();
            assert!(open_and_verify_database(&q).is_err());
            let dest = config(&s.f.dir.path().join(key()));
            reconcile_memory(&s.f.c, &s.f.owner, &q, &dest).unwrap();
            let (db, _) = open_and_verify_database(&dest.database_path()).unwrap();
            assert_eq!(count(&db, "memory_candidate_data"), 0);
        }
    }
}

mod c03 {
    use super::*;
    #[tokio::test]
    async fn three_writers() {
        let s = Service::new();
        let body = s.input();
        let commands = (0..3)
            .map(|_| s.command(Route::Propose, &body))
            .collect::<Vec<_>>();
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(3));
        let mut tasks = vec![];
        for c in commands {
            let b = barrier.clone();
            let w = s.w.clone();
            tasks.push(tokio::spawn(async move {
                b.wait().await;
                w.service(c).await.unwrap()
            }));
        }
        let mut ids = BTreeSet::new();
        let mut calls = BTreeSet::new();
        for t in tasks {
            let receipt = t.await.unwrap();
            ids.insert(receipt.receipt_id);
            calls.insert(receipt.operation_id);
        }
        assert_eq!((ids.len(), calls.len()), (1, 3));
        assert_eq!(count(&s.db(), "memory_service_receipts"), 1);
        assert_eq!(count(&s.db(), "memory_proposals"), 1);
        s.state();
    }
    #[tokio::test]
    async fn digest_conflict() {
        let s = Service::new();
        let mut v = s.input();
        v["body"] = json!("é  α");
        let r = s.send(Route::Propose, &v).await.unwrap();
        let mut reordered = v.to_string();
        reordered.insert(1, ' ');
        assert_eq!(
            s.w.service(
                s.w.prepare_memory(
                    s.f.proof(s.f.root, &s.token),
                    Route::Propose,
                    reordered.as_bytes(),
                    None
                )
                .unwrap()
            )
            .await
            .unwrap()
            .receipt_id,
            r.receipt_id
        );
        v["body"] = json!("é α");
        assert_eq!(s.send(Route::Propose, &v).await.unwrap_err().0, "CONFLICT");
        assert_eq!(count(&s.db(), "memory_proposals"), 1);
    }
    #[tokio::test]
    async fn retry_isolation() {
        let (f, t, mut db) = prepare();
        let second = Binding {
            client: ClientId::generate(),
            ..f.root
        };
        let other = f.enroll(&mut db, second);
        f.grant(&mut db, second, &[Permission::Write]);
        let agent = f.enroll(&mut db, f.b);
        f.grant(&mut db, f.b, &[Permission::Write]);
        drop(db);
        let s = Service::upgrade(f, t);
        let mut v = s.input();
        let receipt = s.send(Route::Propose, &v).await.unwrap();
        let second_call =
            s.w.prepare_memory(
                s.f.proof(second, &other),
                Route::Propose,
                v.to_string().as_bytes(),
                None,
            )
            .unwrap();
        assert_eq!(s.w.service(second_call).await.unwrap_err().0, "CONFLICT");
        v["source"]["type"] = json!("agent_proposal");
        let command =
            s.w.prepare_memory(
                s.f.proof(s.f.b, &agent),
                Route::Propose,
                v.to_string().as_bytes(),
                None,
            )
            .unwrap();
        assert_ne!(
            s.w.service(command).await.unwrap().receipt_id,
            receipt.receipt_id
        );
        assert_eq!(count(&s.db(), "memory_service_receipts"), 2);
    }
    #[tokio::test]
    async fn timeout_recovery() {
        let s = Service::new();
        let v = s.input();
        let r = s.send(Route::Propose, &v).await.unwrap();
        let stale = s.command(Route::Propose, &v);
        let Service { f, token, w, .. } = s;
        drop(w);
        let (w, thread) = WriterHandle::spawn(f.open(), f.c.database_path(), 4).unwrap();
        assert!(w.service(stale).await.is_err());
        let cmd = w
            .prepare_memory(
                f.proof(f.root, &token),
                Route::Propose,
                v.to_string().as_bytes(),
                None,
            )
            .unwrap();
        assert_eq!(w.service(cmd).await.unwrap().receipt_id, r.receipt_id);
        drop(w);
        thread.join().unwrap();
    }
}
mod c02 {
    use super::*;
    #[tokio::test]
    async fn binding_substitution() {
        let (f, t, mut db) = prepare();
        let agent = f.enroll(&mut db, f.b);
        f.grant(&mut db, f.b, &[Permission::Write]);
        drop(db);
        let s = Service::upgrade(f, t);
        let mut v = s.input();
        v["source"]["type"] = json!("agent_proposal");
        let prepare = |proof| {
            s.w.prepare_memory(proof, Route::Propose, v.to_string().as_bytes(), None)
        };
        assert!(prepare(s.f.proof(s.f.root, &agent)).is_err());
        assert!(prepare(s.f.proof(s.f.b, &s.token)).is_err());
        let mut other = s.f.proof(s.f.b, &agent);
        other.binding.project = ProjectId::generate();
        assert!(prepare(other).is_err());
        let c = prepare(s.f.proof(s.f.b, &agent)).unwrap();
        let retry = prepare(s.f.proof(s.f.b, &agent)).unwrap();
        s.w.service(c).await.unwrap();
        let mut db = s.f.open();
        rotate_agent_token(&mut db, &idstr(s.f.root.actor), &idstr(s.f.b.actor)).unwrap();
        drop(db);
        assert!(s.w.service(retry).await.is_err());
        assert!(prepare(s.f.proof(s.f.b, &agent)).is_err());
        assert_eq!(count(&s.db(), "memory_bindings"), 1);
        s.state();
    }
    #[tokio::test]
    async fn history_disclosure() {
        let s = Service::new();
        let (e, h) = s.publish().await;
        let c = s.propose(Some((&e, &h))).await;
        let latest = s.approve(&c, Some(&h)).await;
        s.send(Route::Archive(&e), &retire(&latest)).await.unwrap();
        let v = json!({"entry_id":e,"base_revision_id":latest,"revision_id":h,"target":"revision","action":"archive","retry_key":key()});
        assert!(s
            .w
            .prepare_memory(
                s.f.proof(s.f.root, &s.token),
                Route::Retention,
                v.to_string().as_bytes(),
                None
            )
            .is_err());
        let result = s.send(Route::Retention, &v).await.unwrap();
        assert!(result.review.is_none() && result.candidate.is_none());
        assert!(!format!("{result:?}").contains("canary"));
        let mut wrong = v.clone();
        wrong["revision_id"] = json!(key());
        wrong["retry_key"] = json!(key());
        assert!(s.send(Route::Retention, &wrong).await.is_err());
        assert_eq!(count(&s.db(), "memory_candidate_data"), 2);
        s.state();
    }
    #[tokio::test]
    async fn private_authority() {
        let (f, t, mut db) = prepare();
        let client = f.enroll(&mut db, f.b);
        let scope = Scope {
            namespace: Namespace::Agent {
                project: f.b.project,
                actor: f.b.actor,
            },
            class: Classification::Private,
        };
        f.admin(
            &mut db,
            Control::Grant(Rule {
                scope,
                ..f.rule(f.b, Permission::Write)
            }),
        )
        .unwrap();
        let private: String = db
            .query_row(
                "SELECT id FROM memory_spaces WHERE scope=?",
                [serde_json::to_string(&scope).unwrap()],
                |r| r.get(0),
            )
            .unwrap();
        drop(db);
        let s = Service::upgrade(f, t);
        let mut v = s.input();
        v["classification"] = json!("private");
        v["space_id"] = json!(private);
        v["source"]["type"] = json!("agent_proposal");
        let c =
            s.w.prepare_memory(
                s.f.proof(s.f.b, &client),
                Route::Propose,
                v.to_string().as_bytes(),
                None,
            )
            .unwrap();
        let q = s.w.service(c).await.unwrap().candidate.unwrap();
        let v = review(&q, "approve", None);
        assert!(s
            .w
            .prepare_memory(
                s.f.proof(s.f.root, &s.token),
                Route::Review(&q.0),
                v.to_string().as_bytes(),
                Some(clone_secret(&s.f.owner))
            )
            .is_err());
        assert_eq!(count(&s.db(), "memory_reviews"), 0);
    }
    #[tokio::test]
    async fn namespace_canaries() {
        super::c05::shared_source_isolation().await;
        let (f, t, mut db) = prepare();
        let r = f.rule(f.root, Permission::Write);
        f.admin(
            &mut db,
            Control::Grant(Rule {
                effect: Effect::Deny,
                ..r
            }),
        )
        .unwrap();
        drop(db);
        let s = Service::upgrade(f, t);
        let mut v = s.input();
        let prepare = |v: &Value| {
            s.w.prepare_memory(
                s.f.proof(s.f.root, &s.token),
                Route::Propose,
                v.to_string().as_bytes(),
                None,
            )
        };
        let denied = prepare(&v).err().unwrap();
        v["space_id"] = json!(key());
        let hidden = prepare(&v).err().unwrap();
        assert_eq!(denied.0, hidden.0);
        assert_eq!(count(&s.db(), "memory_proposals"), 0);
    }
}

mod c04 {
    use super::*;
    // Core writer turns only. HTTP/CLI H and Dst remain outside this target.
    fn revoke_proposal(c: &Candidate) -> Value {
        json!({"target":"proposal","proposal_id":c.0,"candidate_revision_id":c.1,
            "proposal_version":1,"retry_key":key()})
    }

    fn event_count(s: &Service, action: &str) -> i64 {
        s.db()
            .query_row(
                "SELECT count(*) FROM audit_log WHERE action=?",
                [action],
                |r| r.get(0),
            )
            .unwrap()
    }

    #[tokio::test]
    async fn r2_revoke_before_handoff() {
        let s = Service::new();
        let body = s.input();
        let c = s
            .send(Route::Propose, &body)
            .await
            .unwrap()
            .candidate
            .unwrap();
        let staged = s.command(Route::Propose, &body);
        let denial_before = event_count(&s, "MEMORY_DENIED");
        s.send(Route::Revoke, &revoke_proposal(&c)).await.unwrap();
        let blocked =
            s.w.submit_memory(staged)
                .unwrap()
                .receive()
                .await
                .unwrap_err();
        assert_eq!(blocked, singularity::memory::service::Error::NotFound);
        assert_eq!(event_count(&s, "MEMORY_RETRY"), 0);
        assert_eq!(event_count(&s, "MEMORY_DENIED"), denial_before + 1);
        assert_eq!(count(&s.db(), "memory_service_receipts"), 2);
        assert!(s.send(Route::Propose, &body).await.is_err());
        s.state();
    }

    // The RESERVED lock holds the writer before A until both FIFO positions
    // have been assigned. It is released before waiting for either result.
    async fn competing_turns(revoke_first: bool) {
        let s = Service::new();
        let body = s.input();
        let initial = s.send(Route::Propose, &body).await.unwrap();
        let c = initial.candidate.unwrap();
        let before = s.command(Route::Propose, &body);
        let removal = s.command(Route::Revoke, &revoke_proposal(&c));
        let barrier = s.f.open();
        barrier.execute_batch("BEGIN IMMEDIATE").unwrap();
        let submit = |cmd| s.w.submit_memory(cmd).unwrap();
        let (rev, retry) = if revoke_first {
            (submit(removal), submit(before))
        } else {
            let retry = submit(before);
            (submit(removal), retry)
        };
        barrier.execute_batch("ROLLBACK").unwrap();
        drop(barrier);
        // Deliberately don't consume the first result until R is durable.
        let retired = rev.receive().await.unwrap();
        let revoked: Value = serde_json::from_slice(&retired.json).unwrap();
        assert_eq!(retired.status, 200);
        assert_eq!(revoked["data"].as_object().unwrap().len(), 1);
        assert!(revoked["data"]["receipt_id"].is_string());
        assert_eq!(count(&s.db(), "memory_tombstones"), 1);
        let delivery = retry.receive().await;
        if revoke_first {
            assert_eq!(
                delivery.unwrap_err(),
                singularity::memory::service::Error::NotFound
            );
            assert_eq!(event_count(&s, "MEMORY_RETRY"), 0);
        } else {
            let response = delivery.unwrap();
            assert_eq!(response.status, 201);
            let result: Value = serde_json::from_slice(&response.json).unwrap();
            assert_ne!(result["operation_id"], initial.operation_id);
            assert_eq!(result["version"], "1.0");
            assert_eq!(
                result["data"],
                json!({"proposal_id":c.0,"candidate_revision_id":c.1,
                "entry_id":c.2,"proposal_version":1,"base_revision_id":null,
                "receipt_id":initial.receipt_id})
            );
            assert_eq!(event_count(&s, "MEMORY_RETRY"), 1);
            let ordered:bool=s.db().query_row("SELECT
                (SELECT max(sequence) FROM audit_log WHERE action='MEMORY_RETRY') <
                (SELECT max(sequence) FROM audit_log WHERE action='MEMORY_COMMIT' AND json_extract(payload,'$.delta.action')='revoke')",[],|r|r.get(0)).unwrap();
            assert!(ordered);
        }
        assert!(s.send(Route::Propose, &body).await.is_err());
        assert_eq!(count(&s.db(), "memory_service_receipts"), 2);
        s.state();
    }

    #[tokio::test]
    async fn r4_handoff_first() {
        competing_turns(false).await;
    }
    #[tokio::test]
    async fn r5_revoke_first() {
        competing_turns(true).await;
    }

    #[tokio::test]
    async fn r3_revoke_before_retry() {
        let (f, t, mut db) = prepare();
        let a = f.enroll(&mut db, f.b);
        f.grant(&mut db, f.b, &[Permission::Write]);
        drop(db);
        let s = Service::upgrade(f, t);
        let mut body = s.input();
        body["source"]["type"] = json!("agent_proposal");
        let prepare = || {
            s.w.prepare_memory(
                s.f.proof(s.f.b, &a),
                Route::Propose,
                body.to_string().as_bytes(),
                None,
            )
        };
        let receipt = s.w.service(prepare().unwrap()).await.unwrap();
        assert_eq!(
            s.w.service(prepare().unwrap()).await.unwrap().receipt_id,
            receipt.receipt_id
        );
        let queued = prepare().unwrap();
        disable_agent(&mut s.f.open(), &idstr(s.f.root.actor), &idstr(s.f.b.actor)).unwrap();
        let before = s.state();
        assert!(s.w.service(queued).await.is_err());
        assert!(prepare().is_err());
        assert_eq!(before.0, s.state().0);
        assert_eq!(count(&s.db(), "memory_service_receipts"), 1);
    }
    #[tokio::test]
    async fn r1_revoke_before_write() {
        let (f, t, mut db) = prepare();
        let a = f.enroll(&mut db, f.b);
        f.grant(&mut db, f.b, &[Permission::Write]);
        drop(db);
        let s = Service::upgrade(f, t);
        let mut v = s.input();
        v["source"]["type"] = json!("agent_proposal");
        let command =
            s.w.prepare_memory(
                s.f.proof(s.f.b, &a),
                Route::Propose,
                v.to_string().as_bytes(),
                None,
            )
            .unwrap();
        disable_agent(&mut s.f.open(), &idstr(s.f.root.actor), &idstr(s.f.b.actor)).unwrap();
        assert!(s.w.service(command).await.is_err());
        assert_eq!(count(&s.db(), "memory_service_receipts"), 0);
        assert_eq!(count(&s.db(), "memory_proposals"), 0);
        s.state();
    }
    #[tokio::test]
    async fn r6_fail_closed() {
        let s = Service::new();
        let (e, h) = s.publish().await;
        let before = s.state();
        let op = s.command(Route::Archive(&e), &retire(&h));
        let (other, t) = WriterHandle::spawn(s.f.open(), s.f.c.database_path(), 2).unwrap();
        assert!(other.service(op).await.is_err());
        drop(other);
        t.join().unwrap();
        assert_eq!(before, s.state());
        let db = s.f.open();
        db.execute_batch("CREATE TEMP TRIGGER fail_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT,'failure'); END").unwrap();
        let (test, t) = WriterHandle::spawn(db, s.f.c.database_path(), 2).unwrap();
        let command = test
            .prepare_memory(
                s.f.proof(s.f.root, &s.token),
                Route::Archive(&e),
                retire(&h).to_string().as_bytes(),
                Some(clone_secret(&s.f.owner)),
            )
            .unwrap();
        assert!(test.service(command).await.is_err());
        drop(test);
        t.join().unwrap();
        assert_eq!(before, s.state());
    }
}

mod c05 {
    use super::*;
    use singularity::memory::{service::Error, storage::service_store::Lookup};

    fn fixture() -> (Service, SecretToken) {
        let (f, t, mut db) = prepare();
        let agent = f.enroll(&mut db, f.b);
        f.grant(&mut db, f.b, &[Permission::Search]);
        f.grant(&mut db, f.root, &[Permission::Search]);
        drop(db);
        (Service::upgrade(f, t), agent)
    }
    async fn read(
        s: &Service,
        who: Option<&SecretToken>,
        op: Lookup,
        v: Value,
    ) -> std::result::Result<Value, Error> {
        let proof = match who {
            Some(c) => s.f.proof(s.f.b, c),
            None => s.f.proof(s.f.root, &s.token),
        };
        let env =
            s.w.query_memory(proof, op, v.to_string().as_bytes())?
                .receive()
                .await?;
        assert_eq!(env.status, 200);
        let response: Value = serde_json::from_slice(&env.json).unwrap();
        assert_eq!(response["version"], "1.0");
        assert!(response["operation_id"].is_string());
        Ok(response["data"].clone())
    }
    async fn publish_named(s: &Service, title: &str, body: &str) -> (String, String) {
        let mut v = s.input();
        v["title"] = json!(title);
        v["body"] = json!(body);
        let c = s.send(Route::Propose, &v).await.unwrap().candidate.unwrap();
        let revision = s.approve(&c, None).await;
        (c.2, revision)
    }
    fn request(s: &Service, query: &str) -> Value {
        json!({"space_id":s.space,"query":query,"limit":1})
    }
    async fn continuation(s: &Service) -> Value {
        let mut req = request(s, "synthetic");
        let first = read(s, None, Lookup::Search, req.clone()).await.unwrap();
        assert_eq!(first["next_cursor"].as_str().unwrap().len(), 64);
        req["cursor"] = first["next_cursor"].clone();
        req
    }
    #[tokio::test]
    async fn stable_keyset() {
        let (s, agent) = fixture();
        let text = format!("{}🦀tail", "a ".repeat(255) + "a");
        let exact = publish_named(&s, "MiXeD  %_", &text).await;
        let partial = publish_named(&s, "mixed %_ extra", "body-canary").await;
        let only = publish_named(&s, "other", "mixed").await;
        let mut req = request(&s, "  MIXED  %_ ");
        let mut got = Vec::new();
        for expected in [&exact, &partial, &only] {
            let page = read(&s, None, Lookup::Search, req.clone()).await.unwrap();
            assert_eq!(page["items"].as_array().unwrap().len(), 1);
            let item = &page["items"][0];
            assert_eq!(item["entry_id"], expected.0);
            assert_eq!(item["revision_id"], expected.1);
            assert_eq!(item["title"]["type"], "untrusted_data");
            assert_eq!(item["excerpt"]["type"], "untrusted_data");
            if got.is_empty() {
                assert_eq!(item["excerpt"]["text"], "a ".repeat(255) + "a");
            }
            got.push(item["entry_id"].clone());
            assert!(page.get("total").is_none());
            req["cursor"] = page["next_cursor"].clone();
        }
        assert!(req["cursor"].is_null());
        let no_body = read(&s, Some(&agent), Lookup::Search, request(&s, "body-canary"))
            .await
            .unwrap();
        assert_eq!(no_body, json!({"items":[],"next_cursor":null}));
        let by_title = read(&s, Some(&agent), Lookup::Search, request(&s, "mixed"))
            .await
            .unwrap();
        assert!(by_title["items"][0]["entry_id"].is_string());
        assert!(by_title["items"][0].get("excerpt").is_none());
        let get = json!({"entry_id":partial.0});
        assert_eq!(
            read(&s, Some(&agent), Lookup::Get, get.clone())
                .await
                .unwrap_err(),
            Error::NotFound
        );
        assert_eq!(
            read(&s, None, Lookup::Get, get).await.unwrap()["body"]["text"],
            "body-canary"
        );
        let c = s.propose(Some((&partial.0, &partial.1))).await;
        let view = read(&s, None, Lookup::Proposal, json!({"proposal_id":c.0}))
            .await
            .unwrap();
        assert_eq!(view["body"]["type"], "untrusted_data");
        let inbox = read(&s, None, Lookup::Inbox, json!({"space_id":s.space}))
            .await
            .unwrap();
        assert_eq!(inbox["items"][0]["proposal_id"], c.0);
        s.approve(&c, Some(&partial.1)).await;
        let history = read(
            &s,
            None,
            Lookup::History,
            json!({"entry_id":partial.0,"revision_id":partial.1}),
        )
        .await
        .unwrap();
        assert_eq!(history["state"], "superseded");
        assert_eq!(history["body"]["text"], "body-canary");
        assert_eq!(
            count(
                &s.db(),
                "audit_log WHERE action='MEMORY_READ' AND payload LIKE '%body-canary%'"
            ),
            0
        );
        s.state();
    }

    #[tokio::test]
    async fn epoch_change() {
        let (s, agent) = fixture();
        let (e, h) = s.publish().await;
        s.publish().await;
        let req = continuation(&s).await;
        let mut swapped = req.clone();
        swapped["query"] = json!("other");
        assert_eq!(
            read(&s, None, Lookup::Search, swapped).await.unwrap_err(),
            Error::InvalidCursor
        );
        assert_eq!(
            read(&s, Some(&agent), Lookup::Search, req.clone())
                .await
                .unwrap_err(),
            Error::InvalidCursor
        );
        assert!(read(&s, None, Lookup::Search, req.clone()).await.is_ok());
        assert_eq!(
            read(&s, None, Lookup::Search, req).await.unwrap_err(),
            Error::InvalidCursor
        );
        let next = continuation(&s).await;
        // A new writer has no cursor cache, even with the same SQLite file.
        let (other, thread) = WriterHandle::spawn(s.f.open(), s.f.c.database_path(), 8).unwrap();
        let response = other
            .query_memory(
                s.f.proof(s.f.root, &s.token),
                Lookup::Search,
                next.to_string().as_bytes(),
            )
            .unwrap()
            .receive()
            .await;
        assert_eq!(response.unwrap_err(), Error::InvalidCursor);
        drop(other);
        thread.join().unwrap();
        s.send(Route::Archive(&e), &retire(&h)).await.unwrap();
        assert_eq!(
            read(&s, None, Lookup::Search, next).await.unwrap_err(),
            Error::InvalidCursor
        );
        let page = read(&s, None, Lookup::Search, request(&s, "synthetic"))
            .await
            .unwrap();
        assert!(page["next_cursor"].is_null());
        assert_ne!(page["items"][0]["entry_id"], e);
        let blocked = s.f.open();
        blocked.execute_batch("CREATE TEMP TRIGGER reject_read BEFORE INSERT ON audit_log WHEN NEW.action='MEMORY_READ' BEGIN SELECT RAISE(ABORT,'synthetic read rejection'); END").unwrap();
        let (other, thread) = WriterHandle::spawn(blocked, s.f.c.database_path(), 8).unwrap();
        let response = other
            .query_memory(
                s.f.proof(s.f.root, &s.token),
                Lookup::Search,
                request(&s, "synthetic").to_string().as_bytes(),
            )
            .unwrap()
            .receive()
            .await;
        assert_eq!(response.unwrap_err(), Error::AuditUnavailable);
        drop(other);
        thread.join().unwrap();
        s.state();
    }

    pub(super) async fn shared_source_isolation() {
        let mut f = Fixture::v1();
        f.s = Scope {
            namespace: Namespace::Shared(SpaceId::generate()),
            class: Classification::Shared,
        };
        f.b.project = ProjectId::generate();
        let mut db = f.enable();
        let owner = f.setup(&mut db);
        let client = f.enroll(&mut db, f.b);
        let source = SourceId::generate();
        f.admin(&mut db, Control::Source(f.root.project, source, true))
            .unwrap();
        f.grant(
            &mut db,
            f.b,
            &[
                Permission::Read,
                Permission::Search,
                Permission::History,
                Permission::Review,
                Permission::Update,
                Permission::Write,
            ],
        );
        f.grant(&mut db, f.root, &[Permission::Search, Permission::Review]);
        let (open, open_revision) = f
            .write(&mut db, &owner, f.record(Uuid::new_v4(), "shared marker"))
            .unwrap();
        let mut restricted = f.record(Uuid::new_v4(), "restricted marker");
        restricted.source = Source::ProjectReference(f.root.project, source);
        let (hidden, revision) = f.write(&mut db, &owner, restricted).unwrap();
        drop(db);
        let s = Service::upgrade(f, owner);
        let get = |id: EntryId| json!({"entry_id":id});
        let mut v = s.input();
        v["classification"] = json!("shared");
        v["source"] = json!({"type":"project_reference","source_id":source});
        let pending = s.send(Route::Propose, &v).await.unwrap().candidate.unwrap();
        let sel = json!({"proposal_id":pending.0});
        assert!(read(&s, None, Lookup::Proposal, sel.clone()).await.is_ok());
        assert_eq!(
            read(&s, Some(&client), Lookup::Proposal, sel).await.err(),
            Some(Error::NotFound)
        );
        let inbox = json!({"space_id":s.space});
        assert_eq!(
            read(&s, None, Lookup::Inbox, inbox.clone()).await.unwrap()["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            read(&s, Some(&client), Lookup::Inbox, inbox).await.unwrap()["items"],
            json!([])
        );
        assert!(read(&s, Some(&client), Lookup::Get, get(open))
            .await
            .is_ok());
        assert!(read(&s, None, Lookup::Get, get(hidden)).await.is_ok());
        assert_eq!(
            read(&s, Some(&client), Lookup::Get, get(hidden))
                .await
                .err(),
            Some(Error::NotFound)
        );
        let hist = json!({"entry_id":hidden,"revision_id":revision});
        assert!(read(&s, None, Lookup::History, hist.clone()).await.is_ok());
        assert_eq!(
            read(&s, Some(&client), Lookup::History, hist).await.err(),
            Some(Error::NotFound)
        );
        let query = json!({"space_id":s.space,"query":"marker"});
        for (who, n) in [(None, 2), (Some(&client), 1)] {
            let matches = read(&s, who, Lookup::Search, query.clone()).await.unwrap();
            assert_eq!(matches["items"].as_array().unwrap().len(), n);
            if n == 1 {
                assert_eq!(matches["items"][0]["entry_id"], json!(open));
            }
        }
        let attempt = |op: Route<'_>, input: &Value| {
            s.w.prepare_memory(
                s.f.proof(s.f.b, &client),
                op,
                input.to_string().as_bytes(),
                None,
            )
        };
        let mut comment = review(&pending, "comment", None);
        comment["comment"] = json!("sample");
        let mut correction = s.input();
        correction["source"] = json!({"type":"agent_proposal"});
        correction["classification"] = json!("shared");
        correction["entry_id"] = json!(hidden);
        correction["base_revision_id"] = json!(revision);
        let review_denied = attempt(Route::Review(&pending.0), &comment).is_err();
        let correction_denied = attempt(Route::Propose, &correction).is_err();
        assert_eq!((review_denied, correction_denied), (true, true));
        let mut normal = s.input();
        normal["classification"] = json!("shared");
        let plain = s
            .send(Route::Propose, &normal)
            .await
            .unwrap()
            .candidate
            .unwrap();
        comment["candidate_revision_id"] = json!(plain.1);
        assert!(attempt(Route::Review(&plain.0), &comment).is_ok());
        correction["entry_id"] = json!(open);
        correction["base_revision_id"] = json!(open_revision);
        assert!(attempt(Route::Propose, &correction).is_ok());
    }

    async fn hidden_deadline() {
        let (f, t, mut db) = prepare();
        f.grant(&mut db, f.root, &[Permission::Search]);
        let agent = f.enroll(&mut db, f.b);
        f.grant(&mut db, f.b, &[Permission::Search, Permission::Read]);
        for _ in 0..2 {
            f.write(&mut db, &t, f.record(Uuid::new_v4(), "visible marker"))
                .unwrap();
        }
        let until = now_unix_ms() + 8000;
        let mut secret = f.record(Uuid::new_v4(), "hidden marker");
        secret.expires_ms = until;
        let (entry, _) = f.write(&mut db, &t, secret).unwrap();
        let mut rule = f.rule(f.b, Permission::Search);
        rule.entry = Some(entry);
        rule.effect = Effect::Deny;
        f.admin(&mut db, Control::Grant(rule)).unwrap();
        drop(db);
        let s = Service::upgrade(f, t);
        let mut queries = Vec::new();
        for who in [None, Some(&agent)] {
            let mut req = request(&s, "marker");
            let first = read(&s, who, Lookup::Search, req.clone()).await.unwrap();
            assert!(first["next_cursor"].is_string());
            req["cursor"] = first["next_cursor"].clone();
            queries.push((who, req));
        }
        let left = until - now_unix_ms();
        assert!(left > 0);
        tokio::time::sleep(std::time::Duration::from_millis(left as u64 + 10)).await;
        for (who, req) in queries {
            let result = read(&s, who, Lookup::Search, req).await;
            if who.is_none() {
                assert_eq!(result.err(), Some(Error::InvalidCursor));
            } else {
                let page = result.expect("hidden deadline cancelled visible continuation");
                assert_eq!(page["items"].as_array().unwrap().len(), 1);
                assert_ne!(page["items"][0]["entry_id"], json!(entry));
            }
        }
    }

    #[tokio::test]
    async fn acl_horizon() {
        hidden_deadline().await;
        let (f, t, mut db) = prepare();
        f.grant(&mut db, f.root, &[Permission::Search]);
        let mut entries = Vec::new();
        for _ in 0..3 {
            let (entry, _) = f
                .write(&mut db, &t, f.record(Uuid::new_v4(), "time-marker"))
                .unwrap();
            entries.push(entry);
        }
        let until = now_unix_ms() + 8000;
        let mut rule = f.rule(f.root, Permission::Read);
        rule.entry = Some(entries[0]);
        rule.expires_ms = until;
        rule.effect = Effect::Deny;
        f.admin(&mut db, Control::Grant(rule)).unwrap();
        drop(db);
        let s = Service::upgrade(f, t);
        let mut req = request(&s, "time-marker");
        let first = read(&s, None, Lookup::Search, req.clone()).await.unwrap();
        assert_ne!(first["items"][0]["entry_id"], entries[0].uuid().to_string());
        assert!(first["next_cursor"].is_string());
        req["cursor"] = first["next_cursor"].clone();
        let before = s.state();
        let remaining = until - now_unix_ms();
        assert!(remaining > 0, "fixture exceeded its validity window");
        tokio::time::sleep(std::time::Duration::from_millis(remaining as u64 + 10)).await;
        assert_eq!(
            read(&s, None, Lookup::Search, req).await.unwrap_err(),
            Error::InvalidCursor
        );
        assert_eq!(s.state().0, before.0);
        let page = read(
            &s,
            None,
            Lookup::Search,
            json!({"space_id":s.space,"query":"time-marker"}),
        )
        .await
        .unwrap();
        assert_eq!(page["items"].as_array().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn clock_anomaly() {
        let (s, _) = fixture();
        s.publish().await;
        s.publish().await;
        let req = continuation(&s).await;
        let mut db = s.f.open();
        let tx = db.transaction().unwrap();
        singularity::audit::append_audit_in_tx(
            &tx,
            None,
            "MEMORY_DENIED",
            &json!({"decision":"deny"}),
            now_unix_ms() + 600000,
        )
        .unwrap();
        tx.commit().unwrap();
        drop(db);
        let before = count(&s.db(), "audit_log WHERE action='MEMORY_READ'");
        assert_eq!(
            read(&s, None, Lookup::Search, req).await.unwrap_err(),
            Error::InvalidCursor
        );
        assert_eq!(
            read(&s, None, Lookup::Search, request(&s, "synthetic"))
                .await
                .unwrap_err(),
            Error::NotReady
        );
        assert_eq!(
            count(&s.db(), "audit_log WHERE action='MEMORY_READ'"),
            before
        );
        s.state();
    }
}
