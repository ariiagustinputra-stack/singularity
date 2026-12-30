//! Rebuild the historical v2 grant set at each append. The current grant set
//! is not evidence that a historical author had access (or lacked access).
use super::*;

fn rule_scope(db: &Connection, s: &str) -> Result<Scope> {
    decode(
        db.query_row("SELECT scope FROM memory_spaces WHERE id=?", [s], |r| {
            r.get(0)
        })?,
    )
}
pub(super) fn validate(db: &Connection) -> Result<HashMap<RevisionId, i64>> {
    let policy = load(db)?;
    check(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM agents WHERE id=? AND role='OWNER')",
        [id(policy.owner)?],
        |r| r.get(0),
    )?)?;
    let mut clients = HashSet::new();
    let mut rules = Vec::<Rule>::new();
    let mut sources = HashMap::new();
    let mut origins = HashMap::new();
    let mut generation = 0i64;
    let mut stmt = db.prepare(
        "SELECT actor_id,payload,sequence FROM audit_log WHERE action='MEMORY_COMMIT' ORDER BY sequence",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let actor: String = row.get(0)?;
        let event: J = decode(row.get(1)?)?;
        let subject = text(&event["subject"])?;
        generation += 1;
        check(num(&event["generation"])? == generation)?;
        match text(&event["event"])? {
            "activate" => {
                check(generation == 1 && subject == "0002" && actor == id(policy.owner)?)?
            }
            "invalidate_actor" => {
                let revoked = ActorId::parse(subject).map_err(|_| deny())?;
                clients.retain(|b: &Binding| b.actor != revoked);
                rules.retain(|r| r.binding.actor != revoked);
            }
            "configure" => {
                check(actor == id(policy.owner)?)?;
                let data: J = decode(subject.to_owned())?;
                match text(&data[0])? {
                    "enroll" | "revoke" => {
                        let (_, b): (String, Binding) = decode(subject.to_owned())?;
                        rules.retain(|r| r.binding != b);
                        if data[0] == "enroll" {
                            clients.insert(b);
                        } else {
                            check(clients.remove(&b))?;
                        }
                    }
                    "source" => {
                        let (_, project, source, allow): (String, ProjectId, SourceId, bool) =
                            decode(subject.to_owned())?;
                        if allow {
                            sources.insert((project, source), row.get::<_, i64>(2)?);
                        } else {
                            sources.remove(&(project, source));
                        }
                    }
                    "grant" => {
                        let (_, binding, s, entry, permission, effect, mut expires_ms): (
                            String,
                            Binding,
                            String,
                            Option<EntryId>,
                            Permission,
                            Effect,
                            i64,
                        ) = decode(subject.to_owned())?;
                        let scope = rule_scope(db, &s)?;
                        check(clients.contains(&binding) && policy.in_scope(binding, scope))?;
                        if let Some(index) = rules.iter().position(|r| {
                            r.binding == binding
                                && r.scope == scope
                                && r.entry == entry
                                && r.permission == permission
                                && r.effect == effect
                        }) {
                            let prior = rules.swap_remove(index);
                            if effect == Effect::Deny {
                                expires_ms = expires_ms.max(prior.expires_ms);
                            }
                        }
                        rules.push(Rule {
                            binding,
                            scope,
                            entry,
                            permission,
                            effect,
                            expires_ms,
                        });
                    }
                    "withdraw" => {
                        let (_, b, s, perm): (String, Binding, String, Permission) =
                            decode(subject.to_owned())?;
                        let scope = rule_scope(db, &s)?;
                        rules.retain(|r| {
                            r.binding != b
                                || r.scope != scope
                                || r.permission != perm
                                || r.effect != Effect::Allow
                        });
                    }
                    _ => return Err(deny()),
                }
            }
            "append" | "retire" | "read" => {
                let (op, b, e, v): (String, Binding, EntryId, RevisionId) =
                    decode(subject.to_owned())?;
                check(clients.contains(&b) && id(b.actor)? == actor)?;
                let rev: Revision = decode(db.query_row(
                    "SELECT metadata FROM memory_revisions WHERE entry=? AND id=?",
                    params![id(e)?, id(v)?],
                    |r| r.get(0),
                )?)?;
                check(policy.in_scope(b, rev.scope))?;
                if op == "append" {
                    let permit = |permission| {
                        Policy::matches_rules(
                            &rules,
                            b,
                            rev.scope,
                            Some(e),
                            permission,
                            rev.origin.recorded_ms,
                        )
                    };
                    check(permit(Permission::Write))?;
                    if rev.parent.is_some() {
                        check(permit(Permission::Read) && permit(Permission::Update))?;
                    }
                    if let Source::ProjectReference(project, src) = rev.origin.source {
                        let registered = sources.get(&(project, src)).ok_or_else(deny)?;
                        check(project == b.project && origins.insert(v, *registered).is_none())?;
                    }
                }
            }
            _ => return Err(deny()),
        }
    }
    check(
        rules.len() == policy.rules.len()
            && rules.iter().all(|r| policy.rules.contains(r))
            && sources.len() == policy.sources.len()
            && sources.keys().all(|k| policy.sources.contains(k))
            && clients.len() == policy.clients.len()
            && clients.iter().all(|c| policy.clients.contains_key(c)),
    )?;
    Ok(origins)
}
