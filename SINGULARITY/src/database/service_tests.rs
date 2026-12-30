//! Storage subcases of the official service manifest. No transport is claimed.
use super::*;
use crate::memory::storage::service_store::{self as store, Command, Receipt, Route};
use serde_json::{json, Value};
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
        verify_state(&db).unwrap();
        (
            store::fingerprint(&db).unwrap(),
            count(&db, "audit_log"),
            verify_seal(&db).unwrap(),
        )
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

#[tokio::test]
async fn sealed_faults_r1_r2_r3() {
    for fault in ["R1", "R2", "R3", "extra"] {
        let s = Service::new();
        let (e, h) = s.publish().await;
        s.publish().await;
        let q = s.propose(None).await;
        let (route, v) = if fault == "R1" {
            (
                Route::Revoke,
                json!({"target":"proposal","proposal_id":q.0,"candidate_revision_id":q.1,"proposal_version":1,"retry_key":key()}),
            )
        } else {
            (Route::Archive(&e), retire(&h))
        };
        let before = s.state();
        let mut bad = s.command(route, &v);
        bad.fault = Some(fault);
        let err = s.w.service(bad).await.unwrap_err();
        assert_eq!(err.0, "memory semantic replay mismatch", "{fault}");
        assert_eq!(before, s.state());
        let ok = s.send(route, &v).await.unwrap();
        let after = s.state();
        assert_ne!(before.0, after.0);
        assert_eq!(before.1 + 1, after.1);
        if fault == "R1" {
            assert_eq!(count(&s.db(), "memory_tombstones"), 1);
        } else {
            assert_eq!(
                s.db()
                    .query_row(
                        "SELECT count(*) FROM memory_entries WHERE status='Archived' AND id=?",
                        [&e],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                1
            );
        }
        let retry = s.send(route, &v).await.unwrap();
        assert_eq!(retry.receipt_id, ok.receipt_id);
        assert_eq!(s.state().0, after.0);
        println!("{fault}: semantic rejection after seal, rollback, reopen, control and retry OK");
    }
}
#[tokio::test]
async fn consent_deadline() {
    let s = Service::new();
    assert!(s.backup.exists());
    let (e, h) = s.publish().await;
    let mut c = s.command(Route::Archive(&e), &retire(&h));
    c.expire_for_test();
    assert!(s.w.service(c).await.is_err());
    s.send(Route::Archive(&e), &retire(&h)).await.unwrap();
}

async fn inject_retry(fault: &str) {
    let s = Service::new();
    let c = s.propose(None).await;
    let decision = review(&c, "approve", None);
    let ok = s.send(Route::Review(&c.0), &decision).await.unwrap();
    let retry = s.send(Route::Review(&c.0), &decision).await.unwrap();
    assert_eq!(ok.receipt_id, retry.receipt_id);
    assert_ne!(ok.operation_id, retry.operation_id);
    let head = ok.review.unwrap().1.unwrap();
    let entry = c.2;
    let mut db = s.f.open();
    let (actor, receipt, start): (String,String,i64) = db.query_row(
        "SELECT t.actor,t.id,a.created_at FROM memory_service_receipts t JOIN audit_log a ON a.sequence=t.audit_seq WHERE t.operation='1.0/review'",
        [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    if fault == "archive" {
        s.send(Route::Archive(&entry), &retire(&head))
            .await
            .unwrap();
    }
    let before = s.state();
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    // Simulate a faulty audit producer, even though the public writer reserves MEMORY_*.
    append_audit_in_tx(
        &tx,
        Some(&actor),
        "MEMORY_RETRY",
        &json!({"operation_id":if fault=="duplicate" {retry.operation_id} else {key()},"prior_receipt_id":receipt}),
        if fault=="backdated" { start-1 } else { now_unix_ms() },
    )
    .unwrap();
    verify_audit_chain(&tx).unwrap();
    run_foreign_key_check(&tx).unwrap();
    assert_eq!(
        store::verify(&tx).unwrap_err().0,
        "memory semantic replay mismatch",
        "{fault}"
    );
    tx.rollback().unwrap();
    assert_eq!(before, s.state());
}
#[tokio::test]
async fn replay_refuses_invisible_approval_retry() {
    inject_retry("archive").await;
}
#[tokio::test]
async fn replay_refuses_backdated_retry() {
    inject_retry("backdated").await;
}
#[tokio::test]
async fn replay_refuses_duplicate_operation_id() {
    inject_retry("duplicate").await;
}

#[tokio::test]
async fn v3_crash_upgrade_revoke_and_purge() {
    use std::process::{Command as Child, Stdio};
    if let Ok(mode) = std::env::var("SINGULARITY_V3_CRASH") {
        // Only the parent supplies the synthetic fixture and credentials via stdin.
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        let request: Value = serde_json::from_str(&line).unwrap();
        let root = Path::new(request["root"].as_str().unwrap())
            .canonicalize()
            .unwrap();
        assert_eq!(
            root.parent().unwrap(),
            std::env::temp_dir().canonicalize().unwrap()
        );
        let c = config(&root);
        let secret =
            |name: &str| SecretToken::from_raw(request[name].as_str().unwrap().into()).unwrap();
        if mode == "upgrade" {
            upgrade_service(&c, &secret("actor")).unwrap();
        } else {
            let proof = Proof {
                actor: secret("actor"),
                client: secret("client"),
                binding: serde_json::from_value(request["binding"].clone()).unwrap(),
            };
            let db = open_and_verify_database(&c.database_path()).unwrap().0;
            let (writer, _) = WriterHandle::spawn(db, c.database_path(), 8).unwrap();
            let entry = request["entry"].as_str().unwrap();
            let head = request["head"].as_str().unwrap();
            let (route, data) = match mode.as_str() {
                "retry" => (Route::Archive(entry), request["archive"].clone()),
                "purge" => (Route::Purge(entry), retire(head)),
                "revoke" => (
                    Route::Revoke,
                    json!({"target":"entry","entry_id":entry,"base_revision_id":head,"retry_key":key()}),
                ),
                _ => panic!("invalid crash mode"),
            };
            let cmd = writer
                .prepare_memory(
                    proof,
                    route,
                    data.to_string().as_bytes(),
                    Some(secret("actor")),
                )
                .unwrap();
            writer.service(cmd).await.unwrap();
        }
        panic!("crash hook missed");
    }
    for mode in ["upgrade", "revoke", "purge", "retry"] {
        for point in ["before", "after"] {
            let mut archive = Value::Null;
            let (f, t, db) = prepare();
            drop(db);
            let (f, client, entry, head) = if mode == "upgrade" {
                (f, t, String::new(), String::new())
            } else {
                let s = Service::upgrade(f, t);
                let (entry, head) = s.publish().await;
                if matches!(mode, "purge" | "retry") {
                    archive = retire(&head);
                    s.send(Route::Archive(&entry), &archive).await.unwrap();
                }
                drop(s.w);
                (s.f, s.token, entry, head)
            };
            let n = count(&f.open(), "audit_log");
            let mut child=Child::new(std::env::current_exe().unwrap())
                .args(["--exact","database::memory_schema::tests::memory_service::v3_crash_upgrade_revoke_and_purge"])
                .env("SINGULARITY_TEST_BOUNDARY",point)
                .env("SINGULARITY_V3_CRASH",mode)
                .stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
            writeln!(child.stdin.take().unwrap(),"{}",json!({"root":f.dir.path(),"actor":f.owner.expose_for_one_time_display(),
                "client":client.expose_for_one_time_display(),"binding":f.root,"entry":entry,"head":head,"archive":archive})).unwrap();
            assert_eq!(child.wait().unwrap().code(), Some(73), "{mode}/{point}");
            let applied = point == "after";
            for _ in 0..2 {
                let db = if applied || mode == "retry" {
                    f.open()
                } else {
                    assert!(open_and_verify_database(&f.c.database_path()).is_err());
                    open_reader_connection(&f.c.database_path()).unwrap()
                };
                inspect(&db).unwrap();
                assert_eq!(count(&db, "audit_log"), n + i64::from(applied));
                if mode == "retry" {
                    assert_eq!(count(&db, "memory_entries WHERE status='Archived'"), 1);
                    assert_eq!(count(&db, "memory_service_receipts"), 3);
                    assert_eq!(
                        count(&db, "audit_log WHERE action='MEMORY_RETRY'"),
                        i64::from(applied)
                    );
                    assert_eq!(count(&db, "memory_candidate_data"), 1);
                    assert_eq!(count(&db, "memory_tombstones"), 0);
                } else if mode == "upgrade" {
                    assert_eq!(version(&db).unwrap(), if applied { 3 } else { 2 });
                } else {
                    let status: String = db
                        .query_row(
                            "SELECT status FROM memory_entries WHERE id=?",
                            [&entry],
                            |r| r.get(0),
                        )
                        .unwrap();
                    let (old, new) = if mode == "revoke" {
                        ("Active", "Revoked")
                    } else {
                        ("Archived", "Purged")
                    };
                    assert_eq!(status, if applied { new } else { old });
                    assert_eq!(
                        count(&db, "memory_candidate_data"),
                        i64::from(!(mode == "purge" && applied))
                    );
                    assert_eq!(
                        count(&db, "memory_service_receipts"),
                        2 + i64::from(mode == "purge") + i64::from(applied)
                    );
                    assert_eq!(
                        count(&db, "memory_tombstones WHERE target NOT LIKE '%:%'"),
                        i64::from(applied)
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn audit_http_keeps_memory_commitments_internal() {
    use crate::gateway::{build_router, AppState};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let s = Service::new();
    let input = s.input();
    let r = s.send(Route::Propose, &input).await.unwrap();
    let again = s.send(Route::Propose, &input).await.unwrap();
    assert_eq!(r.receipt_id, again.receipt_id);
    let before = s.state();
    let expected = count(&s.db(), "audit_log WHERE action GLOB 'MEMORY_*'");
    assert!(expected >= 3);
    let raw: String = s.db().query_row(
        "SELECT payload FROM audit_log WHERE action='MEMORY_COMMIT' ORDER BY sequence DESC LIMIT 1",[],
        |row|row.get(0)).unwrap();
    assert!(raw.contains(&r.receipt_id) && raw.contains(&s.space));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(s.f.c.database_path(), s.w.clone(), &s.f.c);
    state.mark_ready();
    let app = build_router(state, s.f.c.max_body_bytes);
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    socket.write_all(format!(
        "GET /api/v1/audit?limit=100 HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        s.f.owner.expose_for_one_time_display()).as_bytes()).await.unwrap();
    let mut response = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        socket.read_to_string(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    server.abort();
    assert!(response.starts_with("HTTP/1.1 200 "));
    let page: Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    let entries = page["entries"].as_array().unwrap();
    assert!(entries
        .iter()
        .any(|e| e["action"] == "owner.bootstrapped" && e["payload"]["role"] == "OWNER"));
    assert!(
        !response.contains(&s.space)
            && !response.contains(&r.receipt_id)
            && !response.contains(input["retry_key"].as_str().unwrap()),
        "private memory evidence in audit response"
    );
    let projected = entries
        .iter()
        .filter(|e| e["action"] == "MEMORY_REDACTED")
        .collect::<Vec<_>>();
    assert_eq!(projected.len() as i64, expected);
    for e in projected {
        assert_eq!(e["payload"], json!({"redacted":true}));
        assert!(e["actor_id"].is_null());
    }
    assert_eq!(before, s.state());
}

#[tokio::test]
async fn withdrawn_source_survives_projection_but_cannot_publish() {
    for reactivate in [false, true] {
        source_case(reactivate).await;
    }
}
async fn source_case(reactivate: bool) {
    let (f, owner, mut db) = prepare();
    let client = f.enroll(&mut db, f.b);
    f.grant(&mut db, f.b, &[Permission::Write, Permission::Read]);
    let source = SourceId::generate();
    f.admin(&mut db, Control::Source(f.b.project, source, true))
        .unwrap();
    let op = Operation::Append(
        f.proof(f.b, &client),
        Record {
            source: Source::ProjectReference(f.b.project, source),
            ..f.record(Uuid::new_v4(), "synthetic withdrawn reference")
        },
        None,
    );
    let Outcome::Receipt(entry, revision) = execute(&mut db, op).unwrap() else {
        panic!()
    };
    f.admin(&mut db, Control::Source(f.b.project, source, false))
        .unwrap();
    if reactivate {
        f.admin(&mut db, Control::Source(f.b.project, source, true))
            .unwrap();
    }
    drop(db);
    verify_state(&f.open()).unwrap();
    let s = Service::upgrade(f, owner);
    let candidate: Candidate = s
        .db()
        .query_row(
            "SELECT id,candidate,entry FROM memory_proposals WHERE legacy_revision=?",
            [revision.uuid().to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(candidate.1, revision.uuid().to_string());
    assert_eq!(candidate.2, entry.uuid().to_string());
    assert!(s
        .send(
            Route::Review(&candidate.0),
            &review(&candidate, "approve", None)
        )
        .await
        .is_err());
    assert_eq!(count(&s.db(), "memory_entries WHERE status='Proposed'"), 1);
    assert_eq!(count(&s.db(), "memory_service_receipts"), 0);
    s.send(
        Route::Revoke,
        &json!({"target":"proposal","proposal_id":candidate.0,
       "candidate_revision_id":candidate.1,"proposal_version":1,"retry_key":key()}),
    )
    .await
    .unwrap();
    assert_eq!(count(&s.db(), "memory_entries WHERE status='Revoked'"), 1);
    assert_eq!(count(&s.db(), "memory_sources"), i64::from(reactivate));
    if reactivate {
        let mut fresh = s.input();
        fresh["source"] = json!({"type":"project_reference","source_id":source.uuid().to_string()});
        let c = s
            .send(Route::Propose, &fresh)
            .await
            .unwrap()
            .candidate
            .unwrap();
        s.approve(&c, None).await;
    }
    s.state();
}

#[tokio::test]
async fn denial_floor_survives_restart_and_blocks_earlier_retry() {
    let s = Service::new();
    let v = s.input();
    let receipt = s.send(Route::Propose, &v).await.unwrap();
    let pending = s.command(Route::Propose, &v);
    let mut db = s.f.open();
    let now = now_unix_ms();
    let tx = db.transaction().unwrap();
    // A synthetic UTC observation. Do not manipulate the host clock.
    for time in [now + 600_000, now] {
        append_audit_in_tx(
            &tx,
            None,
            "MEMORY_DENIED",
            &json!({"decision":"deny"}),
            time,
        )
        .unwrap();
    }
    tx.commit().unwrap();
    verify_state(&s.f.open()).unwrap();
    assert!(
        s.w.service(pending).await.is_err(),
        "writer ignored denial floor"
    );
    assert_eq!(count(&db, "memory_service_receipts"), 1);
    assert_eq!(count(&db, "audit_log WHERE action='MEMORY_RETRY'"), 0);
    let tx = db.transaction().unwrap();
    let actor = s.f.root.actor.uuid().to_string();
    append_audit_in_tx(
        &tx,
        Some(&actor),
        "MEMORY_RETRY",
        &json!({"operation_id":key(),"prior_receipt_id":receipt.receipt_id}),
        now + 1,
    )
    .unwrap();
    verify_audit_chain(&tx).unwrap();
    assert_eq!(
        store::verify(&tx).unwrap_err().0,
        "memory semantic replay mismatch"
    );
    tx.rollback().unwrap();
    s.state();
    // Enqueue the early denial only after the injection transaction. Never
    // race its asynchronous audit append with a second test writer.
    assert!(s
        .w
        .prepare_memory(
            s.f.proof(s.f.root, &s.token),
            Route::Propose,
            v.to_string().as_bytes(),
            None
        )
        .is_err());
}

#[tokio::test]
async fn confirmation_is_separate_session_bound_and_rechecks_effect() {
    let s = Service::new();
    let (entry, head) = s.publish().await;
    let intent = retire(&head).to_string();
    let issue = || {
        s.w.challenge_memory(
            s.f.proof(s.f.root, &s.token),
            Route::Archive(&entry),
            intent.as_bytes(),
        )
        .unwrap()
    };
    let confirm = |challenge| s.w.confirm_memory(challenge, clone_secret(&s.f.owner));
    assert!(s
        .w
        .challenge_memory(
            s.f.proof(s.f.root, &s.token),
            Route::Propose,
            s.input().to_string().as_bytes()
        )
        .is_err());
    assert!(s
        .w
        .confirm_memory(issue(), clone_secret(&s.f.agent))
        .is_err());
    let (other, thread) = WriterHandle::spawn(s.f.open(), s.f.c.database_path(), 1).unwrap();
    assert!(other
        .confirm_memory(issue(), clone_secret(&s.f.owner))
        .is_err());
    drop(other);
    thread.join().unwrap();
    let stale = issue();
    let pending = s.w.submit_memory(confirm(issue()).unwrap()).unwrap();
    let response = pending.receive().await.unwrap();
    let accepted: Value = serde_json::from_slice(&response.json).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(accepted["data"].as_object().unwrap().len(), 1);
    assert!(accepted["data"]["receipt_id"].is_string());
    assert!(confirm(stale).is_err());
    assert!(s
        .w
        .prepare_memory(
            s.f.proof(s.f.root, &s.token),
            Route::Archive(&entry),
            intent.as_bytes(),
            None
        )
        .is_err());
    let retry =
        s.w.submit_memory(confirm(issue()).unwrap())
            .unwrap()
            .receive()
            .await
            .unwrap();
    let replayed: Value = serde_json::from_slice(&retry.json).unwrap();
    assert_eq!(accepted["data"], replayed["data"]);
    assert_ne!(accepted["operation_id"], replayed["operation_id"]);
    assert_eq!(count(&s.db(), "memory_service_receipts"), 3);
    s.state();
}

#[tokio::test]
async fn bounded_preparation_and_disconnect_before_writer_turn() {
    let s = Service::new();
    let v = s.input();
    let prepare = || {
        s.w.clone().prepare_memory(
            s.f.proof(s.f.root, &s.token),
            Route::Propose,
            v.to_string().as_bytes(),
            None,
        )
    };
    let held: Vec<_> = (0..32).map(|_| prepare().unwrap()).collect();
    assert_eq!(prepare().err().unwrap().0, "memory admission full");
    drop(held);
    let blocked = prepare().unwrap();
    let db = s.f.open();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    let cancelled = s.w.submit_memory(blocked).unwrap();
    drop(cancelled);
    db.execute_batch("ROLLBACK").unwrap();
    drop(db);
    // A second operation is a FIFO barrier. Only this proposal may commit.
    let other = s.input();
    let candidate = s
        .send(Route::Propose, &other)
        .await
        .unwrap()
        .candidate
        .unwrap();
    assert_eq!(count(&s.db(), "memory_service_receipts"), 1);
    let d = review(&candidate, "approve", None);
    let prepared = s.command(Route::Review(&candidate.0), &d);
    let response =
        s.w.submit_memory(prepared)
            .unwrap()
            .receive()
            .await
            .unwrap();
    let result: Value = serde_json::from_slice(&response.json).unwrap();
    let published: String = s
        .db()
        .query_row(
            "SELECT current_id FROM memory_entries WHERE id=? AND status='Active'",
            [&candidate.2],
            |r| r.get(0),
        )
        .unwrap();
    assert_ne!(published, candidate.1);
    assert_eq!(result["data"]["revision_id"], published);
    assert_eq!(result["data"]["proposal_version"], 2);
    assert_eq!(result["data"].as_object().unwrap().len(), 3);
    assert_eq!(count(&s.db(), "memory_proposals"), 1);
    s.state();
}

#[tokio::test]
async fn rotation_after_commit_discards_the_entire_envelope() {
    let (f, t, mut db) = prepare();
    let client = f.enroll(&mut db, f.b);
    f.grant(&mut db, f.b, &[Permission::Write]);
    drop(db);
    let s = Service::upgrade(f, t);
    let mut v = s.input();
    v["source"]["type"] = json!("agent_proposal");
    let stage = || {
        s.w.prepare_memory(
            s.f.proof(s.f.b, &client),
            Route::Propose,
            v.to_string().as_bytes(),
            None,
        )
    };
    let command = stage().unwrap();
    let mut conn = s.f.open();
    let (tx, rx) = tokio::sync::oneshot::channel();
    // Fault injection in the actual dispatcher, after W but before the
    // final locked read. No transport or second actor is under test.
    let mut rotated = false;
    store::dispatch(
        &mut conn,
        command,
        tx,
        |op, receipt| {
            let assembled = store::envelope(op, receipt)?;
            let mut external = s.f.open();
            assert_eq!(count(&external, "memory_service_receipts"), 1);
            rotate_agent_token(&mut external, &idstr(s.f.root.actor), &idstr(s.f.b.actor)).unwrap();
            rotated = true;
            Ok(assembled)
        },
        store::public_error,
    );
    assert!(rotated);
    assert!(rx.await.unwrap().is_err());
    assert!(stage().is_err());
    assert_eq!(count(&s.db(), "memory_service_receipts"), 1);
    assert_eq!(count(&s.db(), "memory_proposals"), 1);
    s.state();
}

#[tokio::test]
async fn projection_preserves_absent_and_repeated_v2_source_withdrawals() {
    let (f, token, mut db) = prepare();
    let source = SourceId::generate();
    let project = f.root.project;
    for allow in [false, true, false, false] {
        f.admin(&mut db, Control::Source(project, source, allow))
            .unwrap();
    }
    assert_eq!(count(&db, "memory_sources"), 0);
    assert_eq!(count(&db, "memory_tombstones WHERE kind='source'"), 3);
    let prefix = count(&db, "audit_log");
    drop(db);
    let s = Service::upgrade(f, token);
    assert_eq!(count(&s.f.open(), "audit_log"), prefix + 1);
    assert_eq!(count(&s.db(), "memory_sources"), 0);
    let input = json!({"source_id":source,"action":"withdraw","retry_key":key()});
    assert_eq!(
        s.send(Route::Source, &input).await.unwrap_err().0,
        "CONFLICT"
    );
    assert_eq!(count(&s.db(), "memory_tombstones WHERE kind='source'"), 3);
    assert_eq!(count(&s.db(), "memory_service_receipts"), 0);
    s.state();
}
