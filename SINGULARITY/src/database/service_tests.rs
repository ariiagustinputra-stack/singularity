//! Storage invariants and loopback transport subcases using synthetic fixtures.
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

// Use the shipped online CLI transport over a real TCP listener. The probe
// controls the server's final poll, and is never present in a release binary.
#[tokio::test]
async fn loopback_publication_races() {
    use crate::gateway::{build_router, memory::Wire, AppState};
    use crate::memory::service::{clock::Edge, Error};
    use axum::http::Method;
    use std::time::Duration;
    for (case, edge) in [
        (1, Edge::BeforeQueue),
        (2, Edge::BeforeOutput),
        (3, Edge::BeforeOutput),
        (4, Edge::AfterOutput),
        (5, Edge::BeforeQueue),
    ] {
        let s = Service::new();
        let c = s.propose(None).await;
        let mut v = review(&c, "comment", None);
        v["comment"] = json!("observed");
        let state = AppState::new(s.f.c.database_path(), s.w.clone(), &s.f.c);
        state.mark_ready();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done, stop) = tokio::sync::oneshot::channel();
        let app = build_router(state, s.f.c.max_body_bytes);
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stop.await;
                })
                .await
                .unwrap()
        });
        let write = matches!(case, 1 | 3);
        let request = || Wire {
            actor: clone_secret(&s.f.owner),
            client: clone_secret(&s.token),
            method: if write { Method::POST } else { Method::GET },
            path: format!(
                "/api/v1/memory/proposals/{}{}",
                c.0,
                if write { "/review" } else { "" }
            ),
            body: if write {
                v.to_string().into_bytes()
            } else {
                vec![]
            },
        };
        let start = s.w.clock.trace().len();
        let (reached, resume) = s.w.clock.probe.arm(edge);
        let client = tokio::spawn(crate::cli::memory::online(port, request()));
        let seq = tokio::time::timeout(Duration::from_secs(12), reached)
            .await
            .expect("did not reach transport edge")
            .unwrap();
        assert!(!client.is_finished());
        let version = if case == 3 { 2 } else { 1 };
        let revoke = json!({"target":"proposal","proposal_id":c.0,"candidate_revision_id":c.1,"proposal_version":version,"retry_key":key()});
        s.send(Route::Revoke, &revoke).await.unwrap();
        assert_eq!(count(&s.db(), "memory_tombstones"), 1);
        assert!(!client.is_finished());
        resume.send(()).unwrap();
        let result = client.await.unwrap();
        let trace = s.w.clock.trace();
        let events = &trace[start..];
        let r = events.iter().find(|(_, e)| *e == 'R').unwrap().0;
        assert_eq!(
            events.iter().filter(|(_, e)| *e == 'W').count(),
            usize::from(case == 3)
        );
        if case == 4 {
            assert!(seq > 0 && seq < r);
            assert_eq!(events.iter().filter(|(_, e)| *e == 'H').count(), 1);
            let view: Value = serde_json::from_slice(&result.unwrap()).unwrap();
            assert_eq!(view["data"]["body"]["text"], "private canary data");
        } else {
            assert_eq!(result.err(), Some(Error::NotFound), "case {case}");
            assert!(events.iter().all(|(_, e)| *e != 'H'));
        }
        let receipts = count(&s.db(), "memory_service_receipts");
        assert_eq!(receipts, if case == 3 { 3 } else { 2 });
        assert!(crate::cli::memory::online(port, request()).await.is_err());
        assert_eq!(count(&s.db(), "memory_service_receipts"), receipts);
        assert_eq!(
            s.w.clock.trace().iter().filter(|(_, e)| *e == 'H').count(),
            usize::from(case == 4)
        );
        done.send(()).unwrap();
        server.await.unwrap();
        s.state();
    }
}

#[tokio::test]
async fn administrative_receipts_survive_restart_and_never_restore_access() {
    let (f, t, mut db) = prepare();
    let token = f.enroll(&mut db, f.b);
    drop(db);
    let s = Service::upgrade(f, t);
    let handle: String = s
        .db()
        .query_row(
            "SELECT id FROM memory_binding_handles WHERE actor=?",
            [idstr(s.f.b.actor)],
            |r| r.get(0),
        )
        .unwrap();
    let create = json!({"namespace":"shared","classification":"shared","shared_id":key(),"project_id":null,"agent_id":null,"retry_key":key()});
    let proof = || s.f.proof(s.f.root, &s.token);
    let agent = || s.f.proof(s.f.b, &token);
    assert!(s
        .w
        .prepare_memory(proof(), Route::Space, create.to_string().as_bytes(), None)
        .is_err());
    assert!(s
        .w
        .challenge_memory(agent(), Route::Space, create.to_string().as_bytes())
        .is_err());
    let first = s.send(Route::Space, &create).await.unwrap();
    let space = first.space_id.unwrap();
    let retry = s.send(Route::Space, &create).await.unwrap();
    assert_eq!(retry.receipt_id, first.receipt_id);
    assert_eq!(retry.space_id.as_ref(), Some(&space));
    let mut fresh = create.clone();
    fresh["retry_key"] = json!(key());
    assert_eq!(
        s.send(Route::Space, &fresh).await.unwrap().space_id,
        Some(space.clone())
    );
    let grant = json!({"binding_id":handle,"permission":"search","entry_id":null,"effect":"allow","expires_ms":now_unix_ms()+3600000,"space_id":space,"retry_key":key()});
    let mut abuse = grant.clone();
    abuse["permission"] = json!("admin");
    assert!(s
        .w
        .challenge_memory(proof(), Route::Grant, abuse.to_string().as_bytes())
        .is_err());
    let query = json!({"space_id":space,"query":"sample"}).to_string();
    let search = || {
        s.w.query_memory(agent(), store::Lookup::Search, query.as_bytes())
            .unwrap()
            .receive()
    };
    assert!(search().await.is_err());
    s.send(Route::Grant, &grant).await.unwrap();
    assert!(search().await.is_ok());
    let mut deny = grant.clone();
    deny["effect"] = json!("deny");
    deny["retry_key"] = json!(key());
    s.send(Route::Grant, &deny).await.unwrap();
    assert_eq!(
        search().await.unwrap_err(),
        crate::memory::service::Error::NotFound
    );
    let withdraw =
        json!({"binding_id":handle,"permission":"search","space_id":space,"retry_key":key()});
    s.send(Route::Withdraw, &withdraw).await.unwrap();
    assert!(search().await.is_err());
    assert!(s.send(Route::Grant, &grant).await.is_err());
    assert_eq!(count(&s.db(), "memory_grants WHERE effect='Deny'"), 1);
    let revoke = json!({"target":"binding","binding_id":handle,"retry_key":key()});
    let r = s.send(Route::Revoke, &revoke).await.unwrap();
    assert_eq!(
        s.send(Route::Revoke, &revoke).await.unwrap().receipt_id,
        r.receipt_id
    );
    assert_eq!(
        search().await.unwrap_err(),
        crate::memory::service::Error::InvalidCredentials
    );
    let export = json!({"mode":"deny","retry_key":key()});
    s.send(Route::ExportPolicy, &export).await.unwrap();
    let reopened = s.f.open();
    assert_eq!(count(&reopened, "memory_bindings"), 1);
    assert_eq!(count(&reopened, "memory_spaces"), 2);
    assert_eq!(count(&reopened, "memory_service_receipts"), 7);
    s.state();
}

#[tokio::test]
async fn bind_requires_actor_and_retry_never_reissues_token() {
    let s = Service::new();
    let b = s.f.b;
    let mut req = json!({"target_actor_id":b.actor,"project_id":b.project,"client_id":b.client,"delivery":"local","retry_key":key()});
    let challenge = |input: &Value| {
        s.w.challenge_memory(
            s.f.proof(s.f.root, &s.token),
            Route::Bind,
            input.to_string().as_bytes(),
        )
        .unwrap()
    };
    let enroll = |v: &Value| {
        s.w.enroll_memory(
            challenge(v),
            clone_secret(&s.f.owner),
            clone_secret(&s.f.agent),
        )
    };
    let wrong =
        s.w.enroll_memory(
            challenge(&req),
            clone_secret(&s.f.owner),
            clone_secret(&s.f.owner),
        )
        .await;
    assert!(wrong.is_err());
    assert_eq!(count(&s.db(), "memory_service_receipts"), 0);
    let (json, client) = enroll(&req).await.unwrap();
    let client = client.unwrap();
    let receipt: Value = serde_json::from_slice(&json).unwrap();
    let target = receipt["data"]["binding_id"].as_str().unwrap();
    assert_eq!(receipt["data"].as_object().unwrap().len(), 2);
    assert!(!receipt
        .to_string()
        .contains(client.expose_for_one_time_display()));
    let resolve = |t: &SecretToken| {
        s.w.resolve_memory(clone_secret(&s.f.agent), clone_secret(t))
    };
    assert_eq!(resolve(&client).unwrap().binding, b);
    let (retry, secret) = enroll(&req).await.unwrap();
    assert!(secret.is_none());
    assert_eq!(
        serde_json::from_slice::<Value>(&retry).unwrap()["data"],
        receipt["data"]
    );
    let grant = json!({"binding_id":target,"space_id":s.space,"permission":"read","entry_id":null,"effect":"allow","expires_ms":now_unix_ms()+3600000,"retry_key":key()});
    s.send(Route::Grant, &grant).await.unwrap();
    let revoke = json!({"target":"binding","binding_id":target,"retry_key":key()});
    s.send(Route::Revoke, &revoke).await.unwrap();
    assert!(resolve(&client).is_err());
    assert!(enroll(&req).await.is_err());
    req["retry_key"] = json!(key());
    let (next, second) = enroll(&req).await.unwrap();
    let second = second.unwrap();
    assert_ne!(
        serde_json::from_slice::<Value>(&next).unwrap()["data"]["binding_id"],
        target
    );
    assert!(resolve(&client).is_err());
    assert_eq!(resolve(&second).unwrap().binding, b);
    assert_eq!(
        s.db()
            .query_row(
                "SELECT count(*) FROM memory_grants WHERE actor=?",
                [idstr(b.actor)],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    let log: String = s
        .db()
        .query_row("SELECT group_concat(payload) FROM audit_log", [], |r| {
            r.get(0)
        })
        .unwrap();
    for token in [&client, &second, &s.f.agent, &s.f.owner] {
        assert!(!log.contains(token.expose_for_one_time_display()));
        assert!(!log.contains(&hex::encode(token.sha256())));
    }
    s.state();
}

#[tokio::test]
async fn loopback_failure_before_handoff() {
    use crate::gateway::{build_router, memory::Wire, AppState};
    use crate::memory::service::{clock::Edge, Error};
    use axum::http::Method;
    use std::time::Duration;
    use tokio::sync::oneshot;
    use tokio::time::timeout;
    async fn inject(s: &Service, f: fn(&mut Connection)) {
        let (tx, rx) = oneshot::channel();
        assert!(s.w.tx.try_send(WriteCommand::Inject(f, tx)).is_ok());
        rx.await.unwrap();
    }
    for case in [
        "disconnect",
        "deadline",
        "sink",
        "audit",
        "queue",
        "quota",
        "marker",
    ] {
        let s = Service::new();
        let c = s.propose(None).await;
        let mut state = AppState::new(s.f.c.database_path(), s.w.clone(), &s.f.c);
        state.mark_ready();
        if case == "deadline" {
            state.request_timeout = Duration::from_secs(3);
        }
        let capacity = state.concurrency.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done, stop) = oneshot::channel();
        let app = build_router(state, s.f.c.max_body_bytes);
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stop.await;
                })
                .await
                .unwrap()
        });
        let read = || Wire {
            actor: clone_secret(&s.f.owner),
            client: clone_secret(&s.token),
            method: Method::GET,
            path: format!("/api/v1/memory/proposals/{}", c.0),
            body: vec![],
        };
        let run = |w| crate::cli::memory::online(port, w);
        let before = s.w.clock.trace().len();
        let limit = Duration::from_secs(12);
        match case {
            "disconnect" | "deadline" | "sink" => {
                let (reached, mut resume) = s.w.clock.probe.arm(Edge::BeforeOutput);
                let mut task = tokio::spawn(run(read()));
                timeout(limit, reached).await.unwrap().unwrap();
                assert!(!task.is_finished());
                match case {
                    "disconnect" => {
                        task.abort();
                        assert!(task.await.unwrap_err().is_cancelled());
                        // The server must drop its blocked HTTP future before H.
                        timeout(limit, resume.closed()).await.unwrap();
                    }
                    "deadline" => {
                        assert_eq!(
                            timeout(limit, &mut task)
                                .await
                                .unwrap()
                                .unwrap()
                                .unwrap_err(),
                            Error::RequestTimeout
                        );
                        assert!(resume.is_closed());
                    }
                    _ => {
                        let clock = s.w.clock.clone();
                        let (tx, rx) = oneshot::channel();
                        let (release, hold) = std::sync::mpsc::channel();
                        let join = std::thread::spawn(move || clock.occupy_sink(tx, hold));
                        rx.await.unwrap();
                        resume.send(()).unwrap();
                        let result = timeout(limit, task).await.unwrap().unwrap();
                        release.send(()).unwrap();
                        join.join().unwrap();
                        assert_eq!(result.unwrap_err(), Error::WriterBusy);
                    }
                }
            }
            "audit" => {
                inject(&s,|db|db.execute_batch("CREATE TEMP TRIGGER reject_read BEFORE INSERT ON main.audit_log WHEN NEW.action='MEMORY_READ' BEGIN SELECT RAISE(ABORT,'synthetic'); END;").unwrap()).await;
                assert_eq!(run(read()).await.unwrap_err(), Error::AuditUnavailable);
                assert_eq!(count(&s.db(), "audit_log WHERE action='MEMORY_READ'"), 0);
                inject(&s, |db| {
                    db.execute_batch("DROP TRIGGER temp.reject_read").unwrap()
                })
                .await;
            }
            "quota" => {
                assert_eq!(capacity.available_permits(), 32);
                let _all = capacity.try_acquire_many(32).unwrap();
                assert_eq!(run(read()).await.unwrap_err(), Error::QuotaExceeded);
            }
            "queue" => {
                let _full = s.w.tx.try_reserve_many(128).unwrap();
                assert_eq!(run(read()).await.unwrap_err(), Error::WriterBusy);
            }
            "marker" => {
                inject(&s, |_| FAULT.set(("rename", false))).await;
                let mut v = review(&c, "comment", None);
                v["comment"] = json!("observed");
                let write = Wire {
                    method: Method::POST,
                    path: format!("/api/v1/memory/proposals/{}/review", c.0),
                    body: v.to_string().into_bytes(),
                    ..read()
                };
                assert!(run(write).await.is_err());
                assert_eq!(count(&s.db(), "memory_service_receipts"), 2);
                assert!(verify_state(&s.db()).is_err());
                assert!(run(read()).await.is_err());
            }
            _ => unreachable!(),
        }
        assert!(
            s.w.clock.trace()[before..].iter().all(|(_, e)| *e != 'H'),
            "{case}"
        );
        if case != "marker" {
            let v: Value =
                serde_json::from_slice(&timeout(limit, run(read())).await.unwrap().unwrap())
                    .unwrap();
            assert_eq!(v["data"]["body"]["text"], "private canary data");
        }
        done.send(()).unwrap();
        timeout(limit, server).await.unwrap().unwrap();
        // Startup may complete only the new side of a pending marker.
        s.state();
        println!("r6 {case}: no H, verified recovery");
    }
}

#[test]
fn offline_maintenance_only_restores_verified_ancestry_into_quarantine() {
    use crate::database::memory_schema::maintenance::Task;
    let f = Fixture::v1();
    let apply = |task: Task| task.apply(&f.c, clone_secret(&f.owner), None);
    assert!(Task::parse("backup", br#"{"path":"other"}"#).is_err());
    assert!(Task::parse("reconcile", br#"{"archive_id":"../untrusted"}"#).is_err());
    assert!(Task::parse(
        "restore-quarantined",
        br#"{"archive_id":null,"archive_id":null}"#
    )
    .is_err());
    assert!(Task::Backup
        .apply(&f.c, clone_secret(&f.agent), None)
        .is_err());
    apply(Task::Activate).unwrap();
    assert!(apply(Task::Upgrade).is_err());
    assert!(Task::Bootstrap(f.b)
        .apply(&f.c, clone_secret(&f.owner), Some(clone_secret(&f.agent)))
        .is_err());
    assert!(Task::Bootstrap(f.root)
        .apply(&f.c, clone_secret(&f.owner), Some(clone_secret(&f.agent)))
        .is_err());
    let bootstrap = || {
        Task::Bootstrap(f.root).apply(&f.c, clone_secret(&f.owner), Some(clone_secret(&f.owner)))
    };
    let client = bootstrap().unwrap().1.unwrap();
    assert!(bootstrap().is_err());
    let id = apply(Task::Backup).unwrap().0.unwrap();
    apply(Task::Upgrade).unwrap();
    assert!(bootstrap().is_err());
    assert_eq!(count(&f.open(), "memory_bindings"), 1);
    assert_eq!(count(&f.open(), "memory_grants"), 0);
    let q = apply(Task::Quarantine(id)).unwrap().0.unwrap();
    let fresh = apply(Task::Reconcile(q.clone())).unwrap().0.unwrap();
    assert_ne!(fresh, q);
    for (name, version) in [(q, 2), (fresh, 3)] {
        let p =
            f.c.database_dir()
                .join(format!("quarantine-{name}.sqlite3"));
        let db = open_reader_connection(&p).unwrap();
        assert_eq!(super::super::version(&db).unwrap(), version);
        assert!(verify_state(&db).is_err());
        assert!(!anchor(&p).exists());
        assert!(open_and_verify_database(&p).is_err());
    }
    let session = crate::database::OfflineSession::acquire(&f.c, false).unwrap();
    assert!(apply(Task::Backup).is_err());
    assert_eq!(
        session
            .writer()
            .resolve_memory(clone_secret(&f.owner), client)
            .unwrap()
            .binding,
        f.root
    );
    session.close().unwrap();
    assert!(apply(Task::Backup).is_ok());
}

#[tokio::test]
async fn owner_host_consent_is_separate_opt_in_and_does_not_render_free_text() {
    use store::host::Preparation;
    let mut s = Service::new();
    let c = s.propose(None).await;
    let req = review(&c, "approve", None).to_string();
    let proof = || s.f.proof(s.f.root, &s.token);
    assert!(s
        .w
        .prepare_transport(proof(), Route::Review(&c.0), req.as_bytes())
        .is_err());
    s.w.owner_prompts = true;
    let prep =
        s.w.prepare_transport(proof(), Route::Review(&c.0), req.as_bytes())
            .unwrap();
    let Preparation::Confirm(challenge) = prep else {
        panic!("consent required")
    };
    let (label, issue) = challenge.prompt().unwrap();
    assert!(!issue && label.contains(&c.0) && label.contains(&c.1) && label.contains("approve"));
    assert!(
        !label.contains("private canary") && !label.contains(s.token.expose_for_one_time_display())
    );
    assert!(s
        .w
        .confirm_memory(*challenge, clone_secret(&s.f.agent))
        .is_err());
    assert_eq!(count(&s.db(), "memory_reviews"), 0);
    s.state();
}

#[cfg(windows)]
#[tokio::test]
async fn sensitive_read_requires_new_owner_consent_on_exact_guard() {
    use store::{InspectRead, Lookup};
    let (mut f, t, mut db) = prepare();
    f.s.class = Classification::Sensitive;
    f.grant(
        &mut db,
        f.root,
        &[
            Permission::Write,
            Permission::Read,
            Permission::Search,
            Permission::Review,
            Permission::Admin,
        ],
    );
    drop(db);
    let mut s = Service::upgrade(f, t);
    let mut value = s.input();
    value["classification"] = json!("sensitive");
    let candidate = s
        .send(Route::Propose, &value)
        .await
        .unwrap()
        .candidate
        .unwrap();
    s.approve(&candidate, None).await;
    let input = json!({"entry_id":candidate.2}).to_string();
    let proof = || s.f.proof(s.f.root, &s.token);
    assert!(s
        .w
        .query_memory(proof(), Lookup::Get, input.as_bytes())
        .unwrap()
        .receive()
        .await
        .is_err());
    s.w.owner_prompts = true;
    let request = |token: &SecretToken| {
        let InspectRead::Consent(challenge, label) =
            s.w.inspect_read(proof(), Lookup::Get, input.as_bytes())
                .unwrap()
        else {
            panic!("sensitive data requires consent")
        };
        assert!(!label.contains("canary"));
        assert!(label.contains(&candidate.2));
        challenge.confirm(clone_secret(token))
    };
    assert!(s
        .w
        .enqueue_query(request(&s.f.agent))
        .unwrap()
        .receive()
        .await
        .is_err());
    let pending = request(&s.f.owner);
    s.send(
        Route::ExportPolicy,
        &json!({"mode":"deny","retry_key":key()}),
    )
    .await
    .unwrap();
    assert!(s.w.enqueue_query(pending).unwrap().receive().await.is_err());
    let env =
        s.w.enqueue_query(request(&s.f.owner))
            .unwrap()
            .receive()
            .await
            .unwrap();
    let (_, bytes) = env
        .deliver(
            &s.w,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
            |_, b| b,
        )
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["data"]["body"]["text"],
        "private canary data"
    );
    assert!(s
        .w
        .query_memory(proof(), Lookup::Get, input.as_bytes())
        .unwrap()
        .receive()
        .await
        .is_err());
    assert_eq!(count(&s.db(), "audit_log WHERE action='MEMORY_READ'"), 1);
    s.state();
}
