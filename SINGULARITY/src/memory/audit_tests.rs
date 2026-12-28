use super::*;

#[test]
fn another_connection_disables_agent_while_reader_has_old_wal_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("auth.db");
    let mut f = Fixture::using(crate::database::open_writer_connection(&path).unwrap());
    let reader = crate::database::open_reader_connection(&path).unwrap();
    let writer = std::mem::replace(&mut f.db, reader);
    let mut p = f.policy();
    let c = f.bind(&mut p, &f.first, Delivery::Local);
    let r = f.revision();
    f.grant(&mut p, &c, r, &[Permission::Read]);
    assert!(p.authorize(c.auth(&f.first), read(r), None).is_ok());
    let mut stmt = f.db.prepare("SELECT id FROM agents").unwrap();
    let mut rows = stmt.query([]).unwrap();
    assert!(rows.next().unwrap().is_some());
    assert_eq!(
        writer
            .execute(
                "UPDATE agents SET status='DISABLED' WHERE id=?1",
                [f.first.id.uuid().to_string()]
            )
            .unwrap(),
        1
    );
    assert!(authenticate_token(&f.db, &f.first.token).is_ok());
    assert_eq!(p.authorize(c.auth(&f.first), read(r), None), Err(Denied));
    drop(rows);
    assert!(authenticate_token(&f.db, &f.first.token).is_err());
    assert_eq!(p.authorize(c.auth(&f.first), read(r), None), Err(Denied));
}

#[test]
fn live_grant_and_approval_expire_independently() {
    let f = Fixture::new();
    let mut p = f.policy();
    let c = f.bind(&mut p, &f.first, Delivery::Local);
    let r = f.revision();
    let mut sensitive = r;
    sensitive.scope.class = Classification::Sensitive;
    f.grant(&mut p, &c, sensitive, &[Permission::Read]);
    let end = now_unix_ms() + 1500;
    p.add_rule(
        &f.owner.token,
        Rule {
            expires_ms: end,
            ..c.rule(r, Permission::Read)
        },
    )
    .unwrap();
    let issue = || {
        p.approve(&f.owner.token, c.binding, read(sensitive), end, 0)
            .unwrap()
    };
    let pending = issue();
    assert!(p.authorize(c.auth(&f.first), read(r), None).is_ok());
    assert!(p
        .authorize(c.auth(&f.first), read(sensitive), Some(issue()))
        .is_ok());
    std::thread::sleep(std::time::Duration::from_millis(1550));
    assert_eq!(p.authorize(c.auth(&f.first), read(r), None), Err(Denied));
    assert_eq!(
        p.authorize(c.auth(&f.first), read(sensitive), Some(pending)),
        Err(Denied)
    );
    assert!(p
        .authorize(
            c.auth(&f.first),
            read(sensitive),
            Some(f.consent(&p, &c, read(sensitive)))
        )
        .is_ok());
}

#[test]
fn search_does_not_release_content_and_object_allow_cannot_override_scope_deny() {
    let f = Fixture::new();
    let mut p = f.policy();
    let c = f.bind(&mut p, &f.first, Delivery::Local);
    let r = f.revision();
    f.grant(&mut p, &c, r, &[Permission::Search]);
    assert_eq!(
        p.authorize(
            c.auth(&f.first),
            Request {
                revision: r,
                action: Action::Local(View::Metadata)
            },
            None
        ),
        Ok(Decision::Local(View::Metadata))
    );
    assert_eq!(p.authorize(c.auth(&f.first), read(r), None), Err(Denied));
    let rule = c.rule(r, Permission::Read);
    p.add_rule(
        &f.owner.token,
        Rule {
            entry: Some(r.entry),
            ..rule
        },
    )
    .unwrap();
    assert!(p.authorize(c.auth(&f.first), read(r), None).is_ok());
    p.add_rule(
        &f.owner.token,
        Rule {
            effect: Effect::Deny,
            ..rule
        },
    )
    .unwrap();
    assert_eq!(p.authorize(c.auth(&f.first), read(r), None), Err(Denied));
}

#[test]
fn rotated_or_disabled_owner_invalidates_pending_export() {
    for change in ["token_hash=randomblob(32)", "status='DISABLED'"] {
        let f = Fixture::new();
        let mut p = f.policy();
        let d = DestinationId::generate();
        let c = f.bind(&mut p, &f.first, Delivery::Forwarding(d));
        let r = f.revision();
        f.grant(&mut p, &c, r, &[Permission::Read, Permission::Export]);
        let q = Request {
            revision: r,
            action: Action::Export(Export::screened(d, View::Content, b"abc", 0)),
        };
        let consent = || {
            p.approve(&f.owner.token, c.binding, q, now_unix_ms() + 60_000, 3)
                .unwrap()
        };
        assert!(p.authorize(c.auth(&f.first), q, Some(consent())).is_ok());
        let pending = consent();
        assert_eq!(
            f.db.execute(
                &format!("UPDATE agents SET {change} WHERE role='OWNER'"),
                []
            )
            .unwrap(),
            1
        );
        assert_eq!(p.authorize(c.auth(&f.first), q, Some(pending)), Err(Denied));
    }
}

#[test]
fn active_cursor_must_not_pin_a_stale_identity_snapshot() {
    let f = Fixture::new();
    let mut p = f.policy();
    let c = f.bind(&mut p, &f.first, Delivery::Local);
    let r = f.revision();
    f.grant(&mut p, &c, r, &[Permission::Read]);
    let mut stmt = f.db.prepare("SELECT id FROM agents").unwrap();
    let mut rows = stmt.query([]).unwrap();
    assert!(rows.next().unwrap().is_some());
    assert!(f.db.is_autocommit());
    assert_eq!(p.authorize(c.auth(&f.first), read(r), None), Err(Denied));
    drop(rows);
    assert!(p.authorize(c.auth(&f.first), read(r), None).is_ok());
}

#[test]
fn forwarding_cannot_probe_existing_records_via_update() {
    let f = Fixture::new();
    let mut p = f.policy();
    let c = f.bind(
        &mut p,
        &f.first,
        Delivery::Forwarding(DestinationId::generate()),
    );
    let r = f.revision();
    f.grant(&mut p, &c, r, &[Permission::Read, Permission::Update]);
    assert_eq!(
        p.authorize(
            c.auth(&f.first),
            Request {
                revision: r,
                action: Action::ProposeUpdate
            },
            None
        ),
        Err(Denied)
    );
}

#[test]
fn stale_unverified_and_missing_digest_are_distinct() {
    let f = Fixture::new();
    let mut p = f.policy();
    let d = DestinationId::generate();
    let c = f.bind(&mut p, &f.first, Delivery::Forwarding(d));
    let mut r = f.revision();
    f.grant(&mut p, &c, r, &[Permission::Search, Permission::Export]);
    for (evidence, digest, ok) in [
        (Evidence::Verified, Some([1; 32]), true),
        (Evidence::Unverified, Some([1; 32]), false),
        (Evidence::Verified, None, false),
        (Evidence::Stale, Some([1; 32]), false),
    ] {
        r.origin.evidence = evidence;
        r.origin.digest = digest;
        let q = Request {
            revision: r,
            action: Action::Export(Export::screened(d, View::Metadata, b"title", 0)),
        };
        assert_eq!(
            p.authorize(c.auth(&f.first), q, Some(f.consent(&p, &c, q)))
                .is_ok(),
            ok
        );
    }
}

#[test]
fn binding_specific_approval_and_revocation_on_exact_quota() {
    let f = Fixture::new();
    let mut p = f.policy();
    let d = DestinationId::generate();
    let a = f.bind(&mut p, &f.first, Delivery::Forwarding(d));
    let b = f.bind(&mut p, &f.first, Delivery::Forwarding(d));
    let r = f.revision();
    let q = Request {
        revision: r,
        action: Action::Export(Export::screened(d, View::Content, b"abc", 0)),
    };
    for c in [&a, &b] {
        f.grant(&mut p, c, r, &[Permission::Read, Permission::Export]);
    }
    let consent = || {
        p.approve(&f.owner.token, a.binding, q, now_unix_ms() + 60_000, 3)
            .unwrap()
    };
    assert!(p.authorize(a.auth(&f.first), q, Some(consent())).is_ok());
    assert_eq!(
        p.authorize(b.auth(&f.first), q, Some(consent())),
        Err(Denied)
    );
    let pending = consent();
    p.revoke(&f.owner.token, a.binding).unwrap();
    assert_eq!(p.authorize(a.auth(&f.first), q, Some(pending)), Err(Denied));
    assert!(p
        .authorize(b.auth(&f.first), q, Some(f.consent(&p, &b, q)))
        .is_ok());
}
