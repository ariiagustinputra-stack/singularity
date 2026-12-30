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
    for mode in ["upgrade", "revoke", "purge"] {
        for point in ["before", "after"] {
            let (f, t, db) = prepare();
            drop(db);
            let (f, client, entry, head) = if mode == "upgrade" {
                (f, t, String::new(), String::new())
            } else {
                let s = Service::upgrade(f, t);
                let (entry, head) = s.publish().await;
                if mode == "purge" {
                    s.send(Route::Archive(&entry), &retire(&head))
                        .await
                        .unwrap();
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
                "client":client.expose_for_one_time_display(),"binding":f.root,"entry":entry,"head":head})).unwrap();
            assert_eq!(child.wait().unwrap().code(), Some(73), "{mode}/{point}");
            let applied = point == "after";
            for _ in 0..2 {
                let db = if applied {
                    f.open()
                } else {
                    assert!(open_and_verify_database(&f.c.database_path()).is_err());
                    open_reader_connection(&f.c.database_path()).unwrap()
                };
                inspect(&db).unwrap();
                assert_eq!(count(&db, "audit_log"), n + i64::from(applied));
                if mode == "upgrade" {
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
