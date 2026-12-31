//! Owner-only administration. No payload reads, no inherited permissions.
use super::*;

pub(super) fn applies(i: &Input) -> bool {
    matches!(
        i.op.as_str(),
        "bind" | "space" | "grant" | "withdraw" | "export-policy"
    ) || (i.op == "revoke" && i.body["target"] == "binding")
}
fn scope_for(v: &J, b: Binding) -> Result<Scope> {
    let namespace = match text(&v["namespace"])? {
        "owner" => Namespace::Owner,
        "project" => Namespace::Project(b.project),
        "agent" => Namespace::Agent {
            project: b.project,
            actor: ActorId::parse(text(&v["agent_id"])?).map_err(|_| deny())?,
        },
        "shared" => Namespace::Shared(SpaceId::parse(text(&v["shared_id"])?).map_err(|_| deny())?),
        _ => return Err(deny()),
    };
    if !v["project_id"].is_null() {
        check(v["project_id"] == id(b.project)?)?;
    }
    let class = match text(&v["classification"])? {
        "private" => Classification::Private,
        "project" => Classification::Project,
        "shared" => Classification::Shared,
        "sensitive" => Classification::Sensitive,
        _ => return Err(deny()),
    };
    let s = Scope { namespace, class };
    check(s.valid())?;
    Ok(s)
}
fn recipient(db: &Connection, handle: &str) -> Result<Binding> {
    lookup_recipient(db, handle)?.ok_or_else(deny)
}
fn lookup_recipient(db: &Connection, handle: &str) -> Result<Option<Binding>> {
    db.query_row(
        "SELECT actor,client,project FROM memory_binding_handles WHERE id=?",
        [handle],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()?
    .map(|(a, c, p)| binding(a, c, p))
    .transpose()
}
fn perm(v: &J) -> Result<Permission> {
    let name = text(&v["permission"])?;
    let mut chars = name.chars();
    let first = chars.next().ok_or_else(deny)?.to_ascii_uppercase();
    decode(encode(format!("{first}{}", chars.as_str()))?)
}
pub(super) fn access(
    db: &Connection,
    p: &Policy<'_>,
    b: Binding,
    i: &Input,
    now: i64,
) -> Result<Access> {
    check(
        b.actor == p.owner
            && now > 0
            && p.clients
                .get(&b)
                .is_some_and(|c| c.delivery == Delivery::Local),
    )?;
    let v = &i.body;
    let mut scope = "@owner".to_owned();
    let mut horizon = i64::MAX;
    let target = match i.op.as_str() {
        "bind" => {
            let dest = issue::target(v)?;
            check(dest != b && dest.project == b.project && v["delivery"] == "local")?;
            "bind".into()
        }
        "space" => {
            let s = scope_for(v, b)?;
            if let Namespace::Agent { actor, .. } = s.namespace {
                check(
                    actor != p.owner
                        && p.clients
                            .keys()
                            .any(|r| r.actor == actor && r.project == b.project),
                )?;
            }
            "space".to_owned()
        }
        "export-policy" => {
            check(v["mode"] == "deny")?;
            "deny".to_owned()
        }
        "revoke" => {
            let h = text(&v["binding_id"])?;
            // A retry can only observe the original tombstone in this project.
            if let Some(dest) = lookup_recipient(db, h)? {
                check(dest != b && dest.project == b.project)?;
            } else {
                check(db.query_row("SELECT EXISTS(SELECT 1 FROM memory_service_receipts WHERE operation='1.0/revoke' AND scope='@owner' AND actor=? AND project=? AND target=? AND retry_key=?)",
                    params![id(b.actor)?,id(b.project)?,h,text(&v["retry_key"])?],|r|r.get(0))?)?;
            }
            h.into()
        }
        "grant" | "withdraw" => {
            let h = text(&v["binding_id"])?;
            let dest = recipient(db, h)?;
            scope = text(&v["space_id"])?.into();
            let s: Scope = decode(db.query_row(
                "SELECT scope FROM memory_spaces WHERE id=?",
                [&scope],
                |r| r.get(0),
            )?)?;
            check(
                dest.project == b.project
                    && p.in_scope(dest, s)
                    && p.clients
                        .get(&dest)
                        .is_some_and(|c| c.delivery == Delivery::Local),
            )?;
            let permission = perm(v)?;
            if i.op == "grant" {
                horizon = num(&v["expires_ms"])?;
                check(horizon > now)?;
                if v["effect"] == "allow" {
                    check(
                        dest.actor == p.owner
                            || !matches!(
                                permission,
                                Permission::Admin | Permission::Delete | Permission::Share
                            ),
                    )?;
                }
                if let Some(entry) = v["entry_id"].as_str() {
                    // No owner object discovery inside an agent-private namespace.
                    check(p.in_scope(b,s) && db.query_row("SELECT EXISTS(SELECT 1 FROM memory_entries WHERE id=? AND space=?)",params![entry,scope],|r|r.get(0))?)?;
                }
            }
            h.into()
        }
        _ => return Err(deny()),
    };
    Ok(Access {
        digest: i.digest(b, &scope)?,
        scope,
        target: Some(target),
        entry: None,
        consent: true,
        epoch: p.epoch,
        horizon,
    })
}
pub(super) fn apply(db: &Connection, b: Binding, i: &Input, d: &mut J, now: i64) -> Result<()> {
    let v = &i.body;
    let seed = text(&d["receipt_id"])?.to_string();
    let target = text(&d["target"])?.to_owned();
    let scope = text(&d["scope"])?;
    match i.op.as_str() {
        "bind" => issue::apply(db, i, d)?,
        "space" => {
            let s = scope_for(v, b)?;
            let (project, actor) = match s.namespace {
                Namespace::Agent { project, actor } => (Some(id(project)?), Some(id(actor)?)),
                Namespace::Project(project) => (Some(id(project)?), None),
                _ => (None, None),
            };
            db.execute("INSERT INTO memory_spaces SELECT ?1,?2,?3,?4,owner,generation,generation FROM memory_catalog WHERE 1 ON CONFLICT(scope) DO NOTHING",params![target,encode(s)?,project,actor])?;
            check(super::space(db, s)? == target)?;
        }
        "export-policy" => check(v["mode"] == "deny")?,
        "revoke" => {
            let dest = recipient(db, &target)?;
            cas(db.execute(
                "DELETE FROM memory_bindings WHERE actor=? AND client=? AND project=?",
                params![id(dest.actor)?, id(dest.client)?, id(dest.project)?],
            )?)?;
            mark(db, &seed, "binding", &target, now)?;
        }
        "grant" | "withdraw" => {
            let dest = recipient(db, &target)?;
            let (a, c, project) = (id(dest.actor)?, id(dest.client)?, id(dest.project)?);
            let permission = encode(perm(v)?)?;
            if i.op == "grant" {
                let obj = v["entry_id"].as_str().unwrap_or("");
                let effect = if v["effect"] == "allow" {
                    "Allow"
                } else {
                    "Deny"
                };
                cas(db.execute("INSERT INTO memory_grants VALUES(?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET expires=CASE WHEN excluded.effect='Deny' THEN max(expires,excluded.expires) ELSE excluded.expires END",
                    params![a,c,project,scope,obj,permission,effect,num(&v["expires_ms"])?])?)?;
            } else {
                db.execute("DELETE FROM memory_grants WHERE actor=? AND client=? AND project=? AND space=? AND permission=? AND effect='Allow'",params![a,c,project,scope,permission])?;
                mark(
                    db,
                    &seed,
                    "permission",
                    &encode((&target, scope, permission))?,
                    now,
                )?;
            }
        }
        _ => return Err(deny()),
    }
    db.execute(
        "UPDATE memory_catalog SET policy_epoch=?",
        [derived(&seed, "epoch")],
    )?;
    db.execute(
        "UPDATE memory_spaces SET policy_epoch=(SELECT generation FROM memory_catalog)",
        [],
    )?;
    Ok(())
}
pub(super) fn verify(db: &Connection, d: &J) -> Result<()> {
    let v = &d["input"];
    let target = text(&d["target"])?;
    let scope = text(&d["scope"])?;
    match text(&d["action"])?{
        "bind"=>check(recipient(db,target)?==issue::target(v)?),
        "space"=>check(db.query_row("SELECT EXISTS(SELECT 1 FROM memory_spaces WHERE id=?)",[target],|r|r.get(0))?),
        "export-policy"=>check(target=="deny"&&v["mode"]=="deny"),
        "revoke"=>check(db.query_row("SELECT NOT EXISTS(SELECT 1 FROM memory_binding_handles WHERE id=?1) AND EXISTS(SELECT 1 FROM memory_tombstones WHERE kind='binding' AND target=?1)",[target],|r|r.get(0))?),
        "grant"|"withdraw"=>{
            let b=recipient(db,target)?;
            let m=perm(v)?;
            let s:Scope=decode(db.query_row("SELECT scope FROM memory_spaces WHERE id=?",[scope],|r|r.get(0))?)?;
            let p=load(db)?;
            let mut rules=p.rules.iter().filter(|r|r.binding==b && r.scope==s && r.permission==m);
            if d["action"]=="withdraw"{
                check(!rules.any(|r|r.effect==Effect::Allow))
            }else{
                let end=num(&v["expires_ms"])?;
                let entry=v["entry_id"].as_str().map(eid).transpose()?;
                check(rules.any(|r|r.entry==entry && match r.effect{
                    Effect::Allow=>v["effect"]=="allow"&&r.expires_ms==end,
                    Effect::Deny=>v["effect"]=="deny"&&r.expires_ms>=end,
                }))
            }
        }
        _=>Err(deny())
    }
}
pub(super) fn target(db: &Connection, b: Binding, i: &Input, seed: &str) -> Result<String> {
    let s = scope_for(&i.body, b)?;
    let current: Option<String> = db
        .query_row(
            "SELECT id FROM memory_spaces WHERE scope=?",
            [encode(s)?],
            |r| r.get(0),
        )
        .optional()?;
    Ok(current.unwrap_or_else(|| derived(seed, "space")))
}
pub(super) fn is_delta(d: &J) -> bool {
    matches!(
        d["action"].as_str(),
        Some("bind" | "space" | "grant" | "export-policy")
    ) || (d["action"] == "withdraw" && d["input"]["binding_id"].is_string())
        || (d["action"] == "revoke" && d["input"]["target"] == "binding")
}
