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
