//! Reconstruct a private SQLite projection from the authenticated v2 prefix and
//! closed v3 intents. Never seed the replay with current heads or effects.
use super::*;
use database::list_application_tables;
use rusqlite::{params_from_iter, types::ValueRef};

fn bytes(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u64).to_be_bytes());
    h.update(b);
}
fn tables(db: &Connection, history: bool) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(if history {
        "SINGULARITY-HISTORY-V2\0"
    } else {
        "SINGULARITY-STORAGE-V3\0"
    });
    for name in list_application_tables(db)? {
        if !name.starts_with("memory_") {
            continue;
        }
        // At the boundary, bodies are already committed by revision metadata.
        // Binding commitments and ACLs are also bound by the transition frame.
        if history
            && !matches!(
                name.as_str(),
                "memory_catalog"
                    | "memory_projects"
                    | "memory_spaces"
                    | "memory_grants"
                    | "memory_sources"
                    | "memory_entries"
                    | "memory_revisions"
                    | "memory_receipts"
                    | "memory_tombstones"
            )
        {
            continue;
        }
        let pk:String=db.query_row("SELECT group_concat(name,' , ') FROM (SELECT name FROM pragma_table_info(?) WHERE pk>0 ORDER BY pk)",[&name],|r|r.get(0))?;
        bytes(&mut h, name.as_bytes());
        let count: u64 = db.query_row(&format!("SELECT count(*) FROM {name}"), [], |r| r.get(0))?;
        h.update(count.to_be_bytes());
        let mut stmt = db.prepare(&format!("SELECT * FROM {name} ORDER BY {pk}"))?;
        let n = stmt.column_count();
        h.update((n as u64).to_be_bytes());
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            for col in 0..n {
                match row.get_ref(col)? {
                    ValueRef::Null => h.update([0]),
                    ValueRef::Integer(i) => {
                        h.update([1]);
                        h.update(i.to_be_bytes());
                    }
                    ValueRef::Text(t) => {
                        h.update([2]);
                        bytes(&mut h, t);
                    }
                    ValueRef::Blob(b) => {
                        h.update([3]);
                        bytes(&mut h, b);
                    }
                    _ => return Err(deny()),
                }
            }
        }
    }
    Ok(h.finalize().into())
}
pub(crate) fn fingerprint(db: &Connection) -> Result<String> {
    Ok(hex::encode(tables(db, false)?))
}
fn manifest(db: &Connection) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"SINGULARITY-MANIFEST-V3\0");
    for v in 1..=3i64 {
        let digest: [u8; 32] = db.query_row(
            "SELECT checksum FROM schema_migrations WHERE version=?",
            [v],
            |r| r.get(0),
        )?;
        h.update(v.to_be_bytes());
        bytes(&mut h, &digest);
    }
    Ok(h.finalize().into())
}
fn history_root(db: &Connection, delta: &J) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(tables(db, true)?);
    bytes(&mut h, encode(delta)?.as_bytes());
    Ok(h.finalize().into())
}
fn copy(src: &Connection, dst: &Connection, name: &str, filter: &str) -> Result<()> {
    let mut query = src.prepare(&format!("SELECT * FROM {name} {filter}"))?;
    let n = query.column_count();
    let mut insert = dst.prepare(&format!(
        "INSERT INTO {name} VALUES({})",
        vec!["?"; n].join(",")
    ))?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let values = (0..n)
            .map(|i| row.get::<_, Cell>(i))
            .collect::<rusqlite::Result<Vec<_>>>()?;
        insert.execute(params_from_iter(values))?;
    }
    Ok(())
}
fn column(db: &Connection, sql: &str) -> Result<Vec<J>> {
    let mut stmt = db.prepare(sql)?;
    let mut out = vec![];
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        out.push(decode(row.get(0)?)?);
    }
    Ok(out)
}
fn catalog(db: &Connection) -> Result<(i64, String)> {
    Ok(db.query_row(
        "SELECT generation,policy_epoch FROM memory_catalog",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}
fn frame(db: &Connection, event: &str, delta: &J, now: i64) -> Result<J> {
    let (generation, epoch) = catalog(db)?;
    Ok(
        json!({"format":"memory-v3","event":event,"delta":delta,"generation":generation,"policy_epoch":epoch,"utc_floor":now,"snapshot":fingerprint(db)?}),
    )
}
pub(super) fn seal_v3(
    db: &Connection,
    actor: &str,
    event: &str,
    delta: &J,
    now: i64,
) -> Result<()> {
    crate::audit::append_audit_in_tx(
        db,
        Some(actor),
        "MEMORY_COMMIT",
        &frame(db, event, delta, now)?,
        now,
    )
    .map_err(|_| deny())?;
    Ok(())
}
pub(crate) fn transition(db: &Connection, actor: &str, now: i64) -> Result<()> {
    let mut accounts = vec![];
    let mut stmt=db.prepare("SELECT actor,client,project,delivery,actor_hash,client_hash FROM memory_bindings ORDER BY actor,client,project")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let a: String = r.get(0)?;
        let ah: [u8; 32] = r.get(4)?;
        let ch: [u8; 32] = r.get(5)?;
        check(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM agents WHERE id=? AND token_hash=? AND status='ACTIVE')",
            params![a, ah],
            |row| row.get(0),
        )?)?;
        accounts.push(json!([
            a,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            hash(&ah),
            hash(&ch)
        ]));
    }
    let (generation, epoch) = catalog(db)?;
    let delta = json!({"generation":generation,"epoch":epoch,"seed":crate::config::new_uuid_v4(),"bindings":accounts,
 "spaces":column(db,"SELECT json_array(id,policy_epoch,catalog_epoch) FROM memory_spaces ORDER BY id")?,
 "rules":column(db,"SELECT json_array(actor,client,project,space,object_id,permission,effect,expires) FROM memory_grants ORDER BY actor,client,project,space,object_id,permission,effect")?});
    project(db, &delta)?;
    seal_v3(db, actor, "transition", &delta, now)
}
fn project(db: &Connection, d: &J) -> Result<()> {
    let origins = prefix::validate(db)?;
    let seq = next(db)?;
    let seed = text(&d["seed"])?;
    uuid(seed)?;
    let old:String=db.query_row("SELECT json_extract(payload,'$.snapshot') FROM audit_log WHERE action='MEMORY_COMMIT' ORDER BY sequence DESC LIMIT 1",[],|r|r.get(0))?;
    db.execute("INSERT INTO memory_transition SELECT 1,2,3,?1,a.sequence,a.hash,c.sequence,c.hash,?2,?3,?4,?5 FROM audit_log a CROSS JOIN audit_log c WHERE a.sequence=?5-1 AND c.sequence=(SELECT max(sequence) FROM audit_log WHERE action='MEMORY_COMMIT')",
 params![manifest(db)?,num(&d["generation"])?,hex::decode(old).map_err(|_|deny())?,history_root(db,d)?,seq])?;
    for b in d["bindings"].as_array().ok_or_else(deny)? {
        db.execute(
            "INSERT INTO memory_binding_handles VALUES(?,?,?,?)",
            params![
                derived(seed, &encode(b)?),
                text(&b[0])?,
                text(&b[1])?,
                text(&b[2])?
            ],
        )?;
    }
    let p = load(db)?;
    let (heads, authors) = integrity::history(db, p.owner)?;
    for (revision, (b, e, _)) in authors {
        let (head, status) = *heads.get(&e).ok_or_else(deny)?;
        let r: Revision = decode(db.query_row(
            "SELECT metadata FROM memory_revisions WHERE id=?",
            [id(revision)?],
            |row| row.get(0),
        )?)?;
        let state = if revision == head || status == State::Purged {
            status
        } else {
            State::Superseded
        };
        db.execute(
            "INSERT INTO memory_revision_effects VALUES(?,?,?,?,?)",
            params![
                id(revision)?,
                id(state)?,
                id(r.origin.evidence)?,
                r.deadline().ok_or_else(deny)?,
                seq
            ],
        )?;
        if state == State::Proposed {
            let q = derived(seed, &id(revision)?);
            db.execute(
                "INSERT INTO memory_proposals VALUES(?1,?2,?3,NULL,?4,?4,NULL,?5)",
                params![
                    q,
                    space(db, r.scope)?,
                    id(e)?,
                    id(revision)?,
                    r.origin.recorded_ms
                ],
            )?;
            let (kind, source, version) = match r.origin.source {
                Source::AgentProposal => ("AgentProposal", None, None),
                Source::ProjectReference(project, src) => {
                    // prefix::validate proved authorization at append. Current
                    // withdrawal blocks publication, not projection or revocation.
                    check(project == b.project)?;
                    (
                        "ProjectReference",
                        Some(id(src)?),
                        Some(*origins.get(&revision).ok_or_else(deny)?),
                    )
                }
                _ => return Err(deny()),
            };
            db.execute(
                "INSERT INTO memory_candidates VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL)",
                params![
                    id(revision)?,
                    q,
                    id(b.actor)?,
                    id(b.client)?,
                    id(b.project)?,
                    id(r.kind)?,
                    kind,
                    source,
                    version,
                    r.expires_ms,
                    r.origin.digest.ok_or_else(deny)?
                ],
            )?;
        }
    }
    db.execute("UPDATE memory_catalog SET generation=generation+1", [])?;
    Ok(())
}
fn array(v: &J) -> Result<&[J]> {
    v.as_array().map(Vec::as_slice).ok_or_else(deny)
}
// Return false if a committed purge or identity change has destroyed earlier
// bytes. In that case only compare retained commitments and the final snapshot.
fn prefix(src: &Connection, db: &Connection, cut: i64, actor: &str, d: &J) -> Result<bool> {
    db.execute_batch(database::MIGRATION_0001_SQL)?;
    db.execute_batch(memory_schema::SQL)?;
    copy(src, db, "schema_migrations", "")?;
    copy(src, db, "agents", "")?;
    copy(
        src,
        db,
        "audit_log",
        &format!("WHERE sequence<{cut} ORDER BY sequence"),
    )?;
    let generation = num(&d["generation"])?;
    db.execute(
        "INSERT INTO memory_catalog VALUES(1,?,?,?)",
        params![actor, generation, text(&d["epoch"])?],
    )?;
    copy(src, db, "memory_projects", "")?;
    // A space created after the v2 cut must not seed its own history.
    for item in array(&d["spaces"])? {
        let name = text(&item[0])?;
        uuid(name)?;
        copy(src, db, "memory_spaces", &format!("WHERE id='{name}'"))?;
    }
    // Source membership can change in v3. Rebuild the registry as it
    // stood at the cut, prior to validation of the v2 audit prefix.
    evidence::restore_registry(db)?;
    for s in array(&d["spaces"])? {
        check(array(s)?.len() == 3)?;
        check(
            db.execute(
                "UPDATE memory_spaces SET policy_epoch=?,catalog_epoch=? WHERE id=?",
                params![num(&s[1])?, num(&s[2])?, text(&s[0])?],
            )? == 1,
        )?;
    }
    let mut complete = true;
    for b in array(&d["bindings"])? {
        check(array(b)?.len() == 6)?;
        let (a, c, p) = (text(&b[0])?, text(&b[1])?, text(&b[2])?);
        let initial = derived(text(&d["seed"])?, &encode(b)?);
        let live:Option<([u8;32],[u8;32])>=src.query_row("SELECT actor_hash,client_hash FROM memory_bindings JOIN memory_binding_handles USING(actor,client,project) WHERE actor=? AND client=? AND project=? AND id=?",params![a,c,p,initial],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let (ah, ch) = if let Some((a, c)) = live {
            check(hash(&a) == b[4] && hash(&c) == b[5])?;
            (a.to_vec(), c.to_vec())
        } else {
            complete = false;
            (raw(&b[4])?, raw(&b[5])?)
        };
        db.execute(
            "INSERT INTO memory_bindings VALUES(?,?,?,?,?,?)",
            params![a, c, p, text(&b[3])?, ah, ch],
        )?;
    }
    for r in array(&d["rules"])? {
        check(array(r)?.len() == 8)?;
        db.execute(
            "INSERT INTO memory_grants VALUES(?,?,?,?,?,?,?,?)",
            params![
                text(&r[0])?,
                text(&r[1])?,
                text(&r[2])?,
                text(&r[3])?,
                text(&r[4])?,
                text(&r[5])?,
                text(&r[6])?,
                num(&r[7])?
            ],
        )?;
    }
    copy(
        src,
        db,
        "memory_tombstones",
        &format!("WHERE generation<={generation}"),
    )?;
    copy(src, db, "memory_receipts", "")?;
    copy(
        src,
        db,
        "memory_revisions",
        "WHERE id IN (SELECT revision FROM memory_receipts) ORDER BY entry,ordinal",
    )?;
    copy(src, db, "memory_content", "")?;
    let owner = ActorId::parse(actor).map_err(|_| deny())?;
    let (heads, authors) = integrity::history(db, owner)?;
    let mut removed = HashSet::new();
    for (entry, (head, state)) in &heads {
        let r: Revision = decode(db.query_row(
            "SELECT metadata FROM memory_revisions WHERE id=?",
            [id(head)?],
            |r| r.get(0),
        )?)?;
        db.execute(
            "INSERT INTO memory_entries VALUES(?,?,?,?,?)",
            params![
                id(entry)?,
                space(db, r.scope)?,
                id(head)?,
                id(state)?,
                r.deadline().ok_or_else(deny)?
            ],
        )?;
    }
    for (rev, (_, entry, _)) in authors {
        if heads.get(&entry).ok_or_else(deny)?.1 != State::Purged
            && purged(src, &format!("revision:{}", id(rev)?))?
        {
            removed.insert(rev);
        }
    }
    integrity::verify_prefix(db, owner, &removed)?;
    for rev in removed {
        complete = false;
        // Non-content placeholder only in the transient replay database. A matching
        // purge event must still remove it before final equality can succeed.
        db.execute("INSERT INTO memory_content VALUES(?,'#')", [id(rev)?])?;
    }
    db.execute_batch(memory_schema::V3)?;
    project(db, d)?;
    Ok(complete)
}
fn replay_input(src: &Connection, event: &str, d: &J) -> Result<(Input, bool)> {
    let mut body = d["input"].clone();
    let path = d["path"].as_str().unwrap_or("");
    let q = text(&d["target"])?;
    let mut erased = false;
    let route = match event {
        "1.0/propose" => {
            let data: Option<(String, String)> = src
                .query_row(
                    "SELECT title,body FROM memory_candidate_data WHERE candidate=?",
                    [text(&d["candidate_revision_id"])?],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if data.is_none() {
                check(purged(src, &format!("proposal:{q}"))?)?;
                erased = true;
            }
            let (title, value) = data.unwrap_or_else(|| ("#".into(), "#".into()));
            body["title"] = json!(title);
            body["body"] = json!(value);
            Route::Propose
        }
        "1.0/review" => {
            if body["action"] == "comment" {
                let comment: Option<String> = src
                    .query_row(
                        "SELECT comment FROM memory_review_data WHERE proposal=? AND version=?",
                        params![q, num(&d["proposal_version"])?],
                        |r| r.get(0),
                    )
                    .optional()?;
                if comment.is_none() {
                    check(purged(src, &format!("proposal:{q}"))?)?;
                    erased = true;
                }
                body["comment"] = json!(comment.unwrap_or_else(|| "#".into()));
            }
            Route::Review(path)
        }
        "1.0/bind" => Route::Bind,
        "1.0/space" => Route::Space,
        "1.0/grant" => Route::Grant,
        "1.0/withdraw" => Route::Withdraw,
        "1.0/export-policy" => Route::ExportPolicy,
        "1.0/source" => Route::Source,
        "1.0/evidence" => Route::Evidence,
        "1.0/archive" => Route::Archive(path),
        "1.0/purge" => Route::Purge(path),
        "1.0/retention" => Route::Retention,
        "1.0/revoke" => Route::Revoke,
        _ => return Err(deny()),
    };
    let input = Input::parse(route, encode(body)?.as_bytes())?;
    Ok((input, erased))
}
fn invalidate_rows(db: &Connection, d: &J, now: i64) -> Result<()> {
    let target = text(&d["actor"])?;
    let cause:String=db.query_row("SELECT action FROM audit_log WHERE sequence=(SELECT max(sequence) FROM audit_log) AND json_extract(payload,'$.agent_id')=?",[target],|r|r.get(0))?;
    check(matches!(
        cause.as_str(),
        "agent.token_rotated" | "agent.disabled"
    ))?;
    db.execute("DELETE FROM memory_bindings WHERE actor=?", [target])?;
    let epoch = text(&d["epoch"])?;
    uuid(epoch)?;
    db.execute(
        "UPDATE memory_catalog SET generation=generation+1,policy_epoch=?",
        [epoch],
    )?;
    db.execute(
        "UPDATE memory_spaces SET policy_epoch=(SELECT generation FROM memory_catalog)",
        [],
    )?;
    mark(db, epoch, "binding", target, now)
}
pub(crate) fn invalidate(tx: Transaction<'_>, actor: &str, target: &str) -> Result<()> {
    verify_state(&tx)?;
    let delta = json!({"actor":target,"epoch":crate::config::new_uuid_v4()});
    let now = now_unix_ms();
    invalidate_rows(&tx, &delta, now)?;
    seal_v3(&tx, actor, "invalidate_actor", &delta, now)?;
    run_foreign_key_check(&tx)?;
    let head = verify(&tx)?;
    commit_memory(tx, &head)
}
fn semantic(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(DatabaseError("memory semantic replay mismatch".into()))
    }
}
// Independent of both seal hashes and the mutation path. Compare every row
// (including missing and extra keys) with the reconstructed projection.
fn compare_rows(src: &Connection, expected: &Connection) -> Result<()> {
    for name in list_application_tables(expected)? {
        if !name.starts_with("memory_") {
            continue;
        }
        let order:String=expected.query_row("SELECT group_concat(name,',') FROM (SELECT name FROM pragma_table_info(?) WHERE pk>0 ORDER BY pk)",[&name],|r|r.get(0))?;
        let sql = format!("SELECT * FROM {name} ORDER BY {order}");
        let mut a = src.prepare(&sql)?;
        let mut b = expected.prepare(&sql)?;
        let n = b.column_count();
        semantic(a.column_count() == n)?;
        let mut left = a.query([])?;
        let mut right = b.query([])?;
        while let Some(r) = right.next()? {
            let current = left.next()?;
            semantic(current.is_some())?;
            let l = current.ok_or_else(deny)?;
            for i in 0..n {
                semantic(l.get_ref(i)? == r.get_ref(i)?)?;
            }
        }
        semantic(left.next()?.is_none())?;
    }
    Ok(())
}
// Check required effects at their decision slot, even when later events
// supersede or purge them. Do not infer a transition from a receipt alone.
fn obligations(db: &Connection, seq: i64, d: &J) -> Result<()> {
    if admin::is_delta(d) {
        return admin::verify(db, d);
    }
    let action = text(&d["action"])?;
    if matches!(action, "revoke" | "close") {
        let key = if d["input"]["target"] == "proposal" {
            format!("proposal:{}", text(&d["target"])?)
        } else {
            text(&d["target"])?.into()
        };
        semantic(db.query_row("SELECT count(*)=1 FROM memory_tombstones WHERE target=? AND kind='Revoked' AND generation=(SELECT generation FROM memory_catalog)",[key],|r|r.get(0))?)?;
    }
    if matches!(action, "register" | "change" | "withdraw" | "evidence") {
        evidence::obligations(db, d, seq)?;
    }
    if action == "archive" {
        let revision = text(&d["revision_id"])?;
        let entry = text(&d["entry_id"])?;
        semantic(db.query_row("SELECT count(*)=1 AND min(revision)=? AND min(state)='Archived' FROM memory_revision_effects WHERE changed_seq=?",params![revision,seq],|r|r.get(0))?)?;
        semantic(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM memory_revisions WHERE id=? AND entry=?)",
            params![revision, entry],
            |r| r.get(0),
        )?)?;
        if d["target_kind"] != "revision" {
            semantic(db.query_row("SELECT EXISTS(SELECT 1 FROM memory_entries WHERE id=? AND status='Archived' AND current_id=?)",params![entry,revision],|r|r.get(0))?)?;
        }
    }
    Ok(())
}
// Reconstruct entitlement at this audit slot, never from the live tip. The
// original mutation has already established the digest and receipt binding.
// No replay can establish that a human actually supplied consent.
fn verify_retry(db: &Connection, actor: String, prior: &J, seq: i64, now: i64) -> Result<()> {
    let (client, project, event, payload): (String, String, String, String) = db.query_row(
        "SELECT t.client,t.project,t.operation,a.payload
         FROM memory_service_receipts t JOIN audit_log a ON a.sequence=t.audit_seq
         JOIN memory_binding_handles h ON h.id=t.binding AND h.actor=t.actor
             AND h.client=t.client AND h.project=t.project
         WHERE t.id=? AND t.actor=? AND t.audit_seq<? AND a.action='MEMORY_COMMIT'",
        params![text(&prior["prior_receipt_id"])?, actor, seq],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let frame: J = decode(payload)?;
    let d = &frame["delta"];
    let (input, _) = replay_input(db, &event, d)?;
    let grant = access(db, binding(actor, client, project)?, &input, now)?;
    semantic(d["scope"] == grant.scope)?;
    // Check approval visibility independently of the writer's retry predicate.
    // A later purge cannot erase the obligation at this historical slot.
    if d["action"] == "approve" {
        semantic(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM memory_entries e
             JOIN memory_revision_effects x ON x.revision=e.current_id
             WHERE e.id=? AND e.current_id=? AND e.status='Active' AND x.state='Active'
               AND e.expires=x.deadline AND x.deadline>?)",
            params![text(&d["entry_id"])?, text(&d["result"])?, now],
            |r| r.get(0),
        )?)?;
    }
    if matches!(input.op.as_str(), "review" | "propose") {
        let (candidate, _, _) = proposal(db, text(&d["target"])?)?;
        semantic(now < candidate.deadline().ok_or_else(deny)?)?;
    }
    retry_allowed(db, d, now)
}

pub(crate) fn verify(src: &Connection) -> Result<String> {
    let cut: i64 = src.query_row("SELECT transition_seq FROM memory_transition", [], |r| {
        r.get(0)
    })?;
    let db = Connection::open_in_memory()?;
    db.execute_batch("PRAGMA temp_store=MEMORY; PRAGMA foreign_keys=ON; PRAGMA recursive_triggers=ON; BEGIN IMMEDIATE; PRAGMA defer_foreign_keys=ON")?;
    let mut stmt=src.prepare("SELECT sequence,actor_id,action,payload,hash,created_at FROM audit_log WHERE sequence>=? ORDER BY sequence")?;
    let mut rows = stmt.query([cut])?;
    let mut complete = true;
    let mut head = None;
    let mut latest = None;
    let tip: i64 = src.query_row(
        "SELECT max(sequence) FROM audit_log WHERE action='MEMORY_COMMIT'",
        [],
        |r| r.get(0),
    )?;
    // Historical snapshots that depended on destroyed bytes are commitments.
    // After the last destructive slot, require exact snapshot equality again.
    let last_removal:i64=src.query_row("SELECT coalesce(max(sequence),0) FROM audit_log WHERE action='MEMORY_COMMIT' AND sequence>=? AND (json_extract(payload,'$.event')='invalidate_actor' OR json_extract(payload,'$.delta.action')='purge' OR (json_extract(payload,'$.event')='1.0/revoke' AND json_extract(payload,'$.delta.input.target')='binding'))",[cut],|r|r.get(0))?;
    let mut operations = std::collections::HashSet::new();
    let mut last_utc: i64 = src.query_row(
        "SELECT coalesce(max(created_at),0) FROM audit_log WHERE sequence<? AND action GLOB 'MEMORY_*'",
        [cut], |r|r.get(0))?;
    while let Some(r) = rows.next()? {
        let seq: i64 = r.get(0)?;
        let action: String = r.get(2)?;
        let now: i64 = r.get(5)?;
        if matches!(
            action.as_str(),
            "MEMORY_COMMIT" | "MEMORY_RETRY" | "MEMORY_READ"
        ) {
            semantic(now >= last_utc)?;
            last_utc = now;
        }
        if action == "MEMORY_COMMIT" {
            let actor: String = r.get(1)?;
            let payload: String = r.get(3)?;
            let v: J = decode(payload.clone())?;
            check(
                crate::resolver::canonical::serialize_canonical(&v).map_err(|_| deny())? == payload,
            )?;
            let event = text(&v["event"])?;
            let d = &v["delta"];
            if seq == cut {
                check(event == "transition" && d.as_object().is_some_and(|f| f.len() == 6))?;
                complete = prefix(src, &db, cut, &actor, d)?;
            } else if event == "invalidate_actor" {
                check(
                    d.as_object().is_some_and(|f| f.len() == 2)
                        && db.query_row("SELECT owner=? FROM memory_catalog", [&actor], |row| {
                            row.get(0)
                        })?,
                )?;
                invalidate_rows(&db, d, now)?;
            } else {
                semantic(operations.insert(text(&d["operation_id"])?.to_owned()))?;
                let (mut input, erased) = replay_input(src, event, d)?;
                // Only the original bind consumes proof. Retry checks the handle
                // at its historical slot. Once revoked, the replay DB holds
                // commitments, never credential hashes to hash a second time.
                if event == "1.0/bind" {
                    input.registration = Some(issue::reconstruct(src, d)?);
                }
                complete &= !erased && !issue::removed(&input);
                let b = binding(
                    actor,
                    text(&d["client_id"])?.into(),
                    text(&d["project_id"])?.into(),
                )?;
                let mut expected = json!({"binding_id":d["binding_id"],"client_id":b.client,"project_id":b.project,"receipt_id":d["receipt_id"],"operation_id":d["operation_id"]});
                mutate(&db, &input, b, &mut expected, now, erased.then_some(d))?;
                semantic(expected == *d)?;
                obligations(&db, seq, d)?;
                if seq == tip {
                    check(text(&v["snapshot"])? == fingerprint(src)?)?;
                    obligations(src, seq, d)?;
                }
            }
            if seq == tip {
                compare_rows(src, &db)?;
            }
            let mut expected = frame(&db, event, d, now)?;
            if !complete && seq < last_removal {
                expected["snapshot"] = v["snapshot"].clone();
            }
            semantic(expected == v)?;
            latest = Some(text(&v["snapshot"])?.to_owned());
            head = Some(hex::encode(r.get::<_, Vec<u8>>(4)?));
        }
        if action == "MEMORY_READ" {
            let v: J = decode(r.get(3)?)?;
            let actor: String = r.get(1)?;
            let op = text(&v["operation_id"])?;
            uuid(op)?;
            semantic(operations.insert(op.to_owned()))?;
            semantic(
                v.as_object().is_some_and(|m| m.len() == 3)
                    && matches!(
                        text(&v["operation"])?,
                        "search" | "get" | "history" | "inbox" | "proposal" | "capabilities"
                    ),
            )?;
            semantic(db.query_row("SELECT EXISTS(SELECT 1 FROM memory_binding_handles h JOIN memory_bindings b USING(actor,client,project)
                WHERE h.actor=? AND h.id=?)",params![actor,text(&v["binding_id"])?],|row|row.get(0))?)?;
        } else if action == "MEMORY_RETRY" {
            let prior: J = decode(r.get(3)?)?;
            let actor: String = r.get(1)?;
            uuid(text(&prior["operation_id"])?)?;
            check(prior.as_object().is_some_and(|fields| fields.len() == 2))?;
            semantic(operations.insert(text(&prior["operation_id"])?.to_owned()))?;
            verify_retry(&db, actor, &prior, seq, now)?;
        } else if action.starts_with("MEMORY_") && action != "MEMORY_COMMIT" {
            let data: J = decode(r.get(3)?)?;
            check(action == "MEMORY_DENIED" && data == json!({"decision":"deny"}))?;
            // Denial remains possible during rollback, but never lowers the floor.
            last_utc = last_utc.max(now);
        }
        copy(src, &db, "audit_log", &format!("WHERE sequence={seq}"))?;
    }
    let actual = fingerprint(src)?;
    check(latest.as_deref() == Some(&actual))?;
    run_foreign_key_check(&db)?;
    semantic(fingerprint(&db)? == actual)?;
    head.ok_or_else(deny)
}
