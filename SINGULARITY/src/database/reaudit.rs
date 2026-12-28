use super::*;
use std::time::Instant;

#[test]
fn f01_actor_key_is_shared_but_receipt_is_binding_specific() {
    let f = Fixture::v1();
    let mut db = f.enable();
    let t = f.setup(&mut db);
    let sibling = Binding {
        client: ClientId::generate(),
        ..f.root
    };
    let other = f.enroll(&mut db, sibling);
    f.grant(&mut db, sibling, &[Permission::Write]);
    let key = Uuid::new_v4();
    let append =
        |b, t: &SecretToken, key| Operation::Append(f.proof(b, t), f.record(key, "payload"), None);
    let ids = f.write(&mut db, &t, f.record(key, "payload")).unwrap();
    let conflict = execute(&mut db, append(sibling, &other, key))
        .err()
        .unwrap();
    assert_eq!(conflict.0, "memory operation unavailable");
    assert_eq!(count(&db, "memory_receipts"), 1);
    let Outcome::Receipt(e, v) = execute(&mut db, append(sibling, &other, Uuid::new_v4())).unwrap()
    else {
        panic!()
    };
    assert_ne!(e, ids.0);
    assert_ne!(v, ids.1);
    assert_eq!(f.write(&mut db, &t, f.record(key, "payload")).unwrap(), ids);
    f.admin(&mut db, Control::Revoke(f.root)).unwrap();
    drop(db);
    let mut db = f.open();
    assert!(execute(&mut db, append(f.root, &t, key)).is_err());
    let fresh = f.enroll(&mut db, f.root);
    assert!(execute(&mut db, append(f.root, &fresh, key)).is_err());
    f.grant(&mut db, f.root, &[Permission::Write]);
    assert_eq!(
        f.write(&mut db, &fresh, f.record(key, "payload")).unwrap(),
        ids
    );
    let rotated = f.enroll(&mut db, f.root);
    f.grant(&mut db, f.root, &[Permission::Write]);
    assert!(execute(&mut db, append(f.root, &fresh, key)).is_err());
    assert_eq!(
        f.write(&mut db, &rotated, f.record(key, "payload"))
            .unwrap(),
        ids
    );
    assert!(execute(&mut db, append(sibling, &other, key)).is_err());
    assert_eq!(count(&db, "memory_receipts"), 2);
}

#[test]
fn f02_resealed_semantic_damage_fails_closed() {
    let cases=[
        ("id","UPDATE memory_revisions SET metadata=json_set(metadata,'$.id',parent) WHERE ordinal=2"),
        ("entry","UPDATE memory_revisions SET metadata=json_set(metadata,'$.entry',id) WHERE ordinal=1"),
        ("parent","UPDATE memory_revisions SET metadata=json_set(metadata,'$.parent',NULL) WHERE ordinal=2"),
        ("ordinal","UPDATE memory_revisions SET ordinal=4 WHERE ordinal=3"),
        ("fork","UPDATE memory_revisions SET parent=(SELECT id FROM memory_revisions WHERE ordinal=1),metadata=json_set(metadata,'$.parent',(SELECT id FROM memory_revisions WHERE ordinal=1)) WHERE ordinal=3"),
        ("author","UPDATE memory_revisions SET author=(SELECT id FROM agents WHERE role='AGENT')"),
        ("timestamp","UPDATE memory_revisions SET recorded=recorded-1"),
        ("status","UPDATE memory_entries SET status='Proposed'"),
        ("head","UPDATE memory_entries SET current_id=(SELECT id FROM memory_revisions WHERE ordinal=1)"),
        ("expiry","UPDATE memory_entries SET expires=expires+1"),
        ("digest","UPDATE memory_content SET body='tampered'"),
        ("missing","DELETE FROM memory_content"),
        ("receipt","UPDATE memory_receipts SET revision=(SELECT current_id FROM memory_entries)"),
        ("actor","UPDATE memory_receipts SET actor=(SELECT id FROM agents WHERE role='AGENT')"),
        ("receipt_hash","UPDATE memory_receipts SET digest=zeroblob(32)"),
        ("operation","UPDATE memory_receipts SET operation='unknown'"),
        ("scope","UPDATE memory_revisions SET metadata=json_set(metadata,'$.scope.class','Sensitive') WHERE ordinal=1"),
    ];
    let mut accepted = Vec::new();
    for (label, sql) in cases {
        let f = Fixture::v1();
        let mut db = f.enable();
        let t = f.setup(&mut db);
        let mut ids = f
            .write(&mut db, &t, f.record(Uuid::new_v4(), "first"))
            .unwrap();
        for s in ["second", "third"] {
            let mut r = f.record(Uuid::new_v4(), s);
            r.base = Some(ids);
            ids = f.write(&mut db, &t, r).unwrap();
        }
        drop(db);
        let mut db = f.open();
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let mut triggers = Vec::new();
        for name in [
            "memory_revision_fixed",
            "memory_body_fixed",
            "memory_body_guard",
            "memory_receipt_fixed",
        ] {
            triggers.push(
                tx.query_row("SELECT sql FROM sqlite_schema WHERE name=?1", [name], |r| {
                    r.get::<_, String>(0)
                })
                .unwrap(),
            );
            tx.execute_batch(&format!("DROP TRIGGER {name}")).unwrap();
        }
        assert!(tx.execute(sql, []).unwrap() > 0);
        for ddl in triggers {
            tx.execute_batch(&ddl).unwrap();
        }
        verify_schema(&tx).unwrap();
        run_foreign_key_check(&tx).unwrap();
        let head = seal(&tx, &idstr(f.root.actor), "fixture", "synthetic").unwrap();
        commit_memory(tx, &head).unwrap();
        verify_audit_chain(&db).unwrap();
        let digest:String=db.query_row("SELECT json_extract(payload,'$.snapshot') FROM audit_log ORDER BY sequence DESC LIMIT 1",[],|r|r.get(0)).unwrap();
        assert_eq!(digest, fingerprint(&db, true).unwrap());
        let live = verify_state(&db).is_ok();
        drop(db);
        if open_and_verify_database(&f.c.database_path()).is_ok() || live {
            accepted.push(label)
        }
    }
    assert!(accepted.is_empty(), "accepted: {accepted:?}");
}

#[test]
fn f02_purged_history_is_valid_without_body_or_live_binding() {
    let f = Fixture::v1();
    let mut db = f.enable();
    let t = f.setup(&mut db);
    let ids = f
        .write(&mut db, &t, f.record(Uuid::new_v4(), "prior"))
        .unwrap();
    let mut r = f.record(Uuid::new_v4(), "current");
    r.base = Some(ids);
    let (e, v) = f.write(&mut db, &t, r).unwrap();
    for state in [State::Archived, State::Revoked, State::Purged] {
        execute(
            &mut db,
            Operation::Retire(f.proof(f.root, &t), e, v, state, clone_secret(&f.owner)),
        )
        .unwrap();
    }
    f.admin(&mut db, Control::Revoke(f.root)).unwrap();
    drop(db);
    let db = f.open();
    assert_eq!(count(&db, "memory_content"), 0);
    assert_eq!(count(&db, "memory_receipts"), 2);
    assert_eq!(count(&db, "memory_revisions"), 2);
    verify_state(&db).unwrap();
}

#[test]
fn f03_pending_marker_rejects_malformed_other_half() {
    let f = Fixture::v1();
    drop(f.enable());
    let a = anchor(&f.c.database_path());
    let head = fs::read_to_string(&a).unwrap();
    for invalid in [
        format!("{head} truncated"),
        format!("garbage {head}"),
        format!("{} {head}", "0".repeat(64)),
        format!("{head} {head}"),
        format!(" {head}"),
    ] {
        fs::write(&a, &invalid).unwrap();
        assert!(open_and_verify_database(&f.c.database_path()).is_err());
        assert_eq!(fs::read_to_string(&a).unwrap(), invalid);
    }
}

#[test]
fn f04_rollback_boundary() {
    let f = Fixture::v1();
    let mut db = f.enable();
    let t = f.setup(&mut db);
    let agent = f.enroll(&mut db, f.b);
    f.grant(&mut db, f.b, &[Permission::Read]);
    let (e, _) = f
        .write(&mut db, &t, f.record(Uuid::new_v4(), "old"))
        .unwrap();
    drop(db);
    let path = f.c.database_path();
    let a = anchor(&path);
    let old = fs::read(&path).unwrap();
    let mark = fs::read(&a).unwrap();
    let mut db = f.open();
    f.admin(&mut db, Control::Revoke(f.b)).unwrap();
    assert!(f.read(&mut db, f.b, &agent, e, None).is_err());
    drop(db);
    let current = fs::read_to_string(&a).unwrap();
    fs::write(&path, old).unwrap();
    for _ in 0..2 {
        assert!(open_and_verify_database(&path).is_err());
    }
    assert_eq!(fs::read_to_string(&a).unwrap(), current);
    // Full administrator rollback is explicitly outside the local trust model.
    fs::write(&a, mark).unwrap();
    let mut db = f.open();
    assert_eq!(f.read(&mut db, f.b, &agent, e, None).unwrap(), "old");
}

#[test]
fn f05_synthetic_scaling() {
    let f = Fixture::v1();
    let mut db = f.enable();
    let t = f.setup(&mut db);
    let body = "data ".repeat(200);
    let mut last = 0;
    for n in [8, 32, 128] {
        for _ in last..n {
            f.write(&mut db, &t, f.record(Uuid::new_v4(), &body))
                .unwrap();
        }
        last = n;
        let measure = |job: &dyn Fn()| {
            job();
            let mut values = [0u128; 7];
            for v in &mut values {
                let start = Instant::now();
                job();
                *v = start.elapsed().as_micros();
            }
            values.sort();
            values[3]
        };
        let fp = measure(&|| {
            std::hint::black_box(fingerprint(&db, true).unwrap());
        });
        let chain = measure(&|| {
            std::hint::black_box(verify_audit_chain(&db).unwrap());
        });
        let state = measure(&|| {
            verify_state(&db).unwrap();
        });
        println!("F05 entries={n} audit={} bytes={} median_us fingerprint={fp} chain={chain} state={state}",count(&db,"audit_log"),n*body.len());
    }
}
#[test]
fn f03_real_commit_failure_restores_only_after_rollback() {
    let f = Fixture::v1();
    let mut db = f.enable();
    let t = f.setup(&mut db);
    f.write(&mut db, &t, f.record(Uuid::new_v4(), "valid"))
        .unwrap();
    let a = anchor(&f.c.database_path());
    let prior = fs::read(&a).unwrap();
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    tx.execute("UPDATE memory_entries SET current_id='missing'", [])
        .unwrap();
    assert!(run_foreign_key_check(&tx).is_err());
    let head = seal(&tx, &idstr(f.root.actor), "fixture", "deferred").unwrap();
    assert!(commit_memory(tx, &head).is_err());
    assert_eq!(fs::read(&a).unwrap(), prior);
    drop(db);
    for _ in 0..2 {
        verify_state(&f.open()).unwrap();
    }
}

#[test]
fn f03_io_and_repeated_recovery() {
    for step in ["create", "write", "sync", "rename"] {
        for prepared in [true, false] {
            let f = Fixture::v1();
            let mut db = f.enable();
            f.enroll(&mut db, f.b);
            f.grant(&mut db, f.b, &[Permission::Read]);
            FAULT.set((step, prepared));
            assert!(f.admin(&mut db, Control::Revoke(f.b)).is_err());
            assert_eq!(FAULT.get().0, "");
            drop(db);
            if !prepared {
                FAULT.set(("rename", false));
                assert!(open_and_verify_database(&f.c.database_path()).is_err());
                assert_eq!(FAULT.get().0, "");
            }
            for _ in 0..3 {
                let db = f.open();
                verify_state(&db).unwrap();
                assert_eq!(count(&db, "memory_grants"), i64::from(prepared));
                assert_eq!(count(&db, "memory_tombstones"), i64::from(!prepared));
            }
        }
    }
}

#[test]
fn f03_postcommit_failure_followed_by_db_only_rollback() {
    let f = Fixture::v1();
    let mut db = f.enable();
    f.enroll(&mut db, f.b);
    f.grant(&mut db, f.b, &[Permission::Read]);
    drop(db);
    let path = f.c.database_path();
    let old = fs::read(&path).unwrap();
    let mut db = f.open();
    FAULT.set(("rename", false));
    assert!(f.admin(&mut db, Control::Revoke(f.b)).is_err());
    assert_eq!(count(&db, "memory_grants"), 0);
    drop(db);
    let new = fs::read(&path).unwrap();
    let pending = fs::read(anchor(&path)).unwrap();
    fs::write(&path, old).unwrap();
    for _ in 0..2 {
        assert!(open_and_verify_database(&path).is_err());
    }
    assert_eq!(fs::read(anchor(&path)).unwrap(), pending);
    fs::write(&path, new).unwrap();
    for _ in 0..2 {
        assert_eq!(count(&f.open(), "memory_grants"), 0);
    }
}
