use super::*;

#[test]
fn actor_rotation_requires_rebinding_and_restored_snapshot_is_not_trusted() {
    let f = Fixture::new();
    let mut p = f.policy();
    let c = f.bind(&mut p, &f.first, Delivery::Local);
    let r = f.revision();
    f.grant(&mut p, &c, r, &[Permission::Read]);
    assert!(p.authorize(c.auth(&f.first), read(r), None).is_ok());
    f.db.execute_batch("BEGIN").unwrap();
    assert!(Policy::new(&f.db, &f.owner.token).is_err());
    assert_eq!(p.authorize(c.auth(&f.first), read(r), None), Err(Denied));
    f.db.execute_batch("ROLLBACK").unwrap();
    let replacement = Actor {
        id: f.first.id,
        token: SecretToken::generate().unwrap(),
    };
    f.db.execute(
        "UPDATE agents SET token_hash=?1 WHERE id=?2",
        rusqlite::params![
            replacement.token.sha256().as_slice(),
            replacement.id.uuid().to_string()
        ],
    )
    .unwrap();
    for actor in [&f.first, &replacement] {
        assert_eq!(p.authorize(c.auth(actor), read(r), None), Err(Denied));
    }
    let fresh = Client {
        binding: c.binding,
        token: p
            .enroll(
                &f.owner.token,
                &replacement.token,
                c.binding,
                Delivery::Local,
            )
            .unwrap(),
    };
    assert_eq!(
        p.authorize(fresh.auth(&replacement), read(r), None),
        Err(Denied)
    );
    f.grant(&mut p, &fresh, r, &[Permission::Read]);
    assert!(p.authorize(fresh.auth(&replacement), read(r), None).is_ok());
    assert_eq!(
        f.policy()
            .authorize(fresh.auth(&replacement), read(r), None),
        Err(Denied)
    );
}

#[test]
fn same_client_different_projects_and_stale_evidence() {
    let f = Fixture::new();
    let mut p = f.policy();
    let c = f.bind(&mut p, &f.first, Delivery::Local);
    let binding = Binding {
        project: ProjectId::generate(),
        ..c.binding
    };
    let other = Client {
        binding,
        token: p
            .enroll(&f.owner.token, &f.first.token, binding, Delivery::Local)
            .unwrap(),
    };
    let mut r = f.revision();
    f.grant(&mut p, &c, r, &[Permission::Read]);
    assert!(p
        .add_rule(&f.owner.token, other.rule(r, Permission::Read))
        .is_err());
    assert_eq!(
        p.authorize(other.auth(&f.first), read(r), None),
        Err(Denied)
    );
    r.origin.evidence = Evidence::Stale;
    assert_eq!(p.authorize(c.auth(&f.first), read(r), None), Err(Denied));
    r.origin.recorded_ms = i64::MAX;
    assert_eq!(r.deadline(), None);
}
