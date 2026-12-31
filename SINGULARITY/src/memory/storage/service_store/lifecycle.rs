//! Apply a validated intent to live storage or a private replay projection.
use super::*;
use crate::memory::service::{review_change, Basis, Expected, Head, Review};

pub(super) fn cas(changes: usize) -> Result<()> {
    if changes == 1 {
        Ok(())
    } else {
        Err(DatabaseError("CONFLICT".into()))
    }
}
fn rid(s: &str) -> Result<RevisionId> {
    RevisionId::parse(s).map_err(|_| deny())
}
pub(super) fn eid(s: &str) -> Result<EntryId> {
    EntryId::parse(s).map_err(|_| deny())
}
fn kind(v: &str) -> Result<Kind> {
    match v {
        "decision" => Ok(Kind::Decision),
        "fact" => Ok(Kind::Fact),
        "knowledge" => Ok(Kind::Knowledge),
        "agent_preference" => Ok(Kind::AgentPreference),
        "owner_preference" => Ok(Kind::OwnerPreference),
        "handoff" => Ok(Kind::Handoff),
        _ => Err(deny()),
    }
}
pub(super) fn derived(seed: &str, domain: &str) -> String {
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&Sha256::digest(format!("memory-v3/{seed}/{domain}"))[..16]);
    bytes[6] = bytes[6] & 15 | 64;
    bytes[8] = bytes[8] & 63 | 128;
    Uuid::from_bytes(bytes).to_string()
}
pub(super) fn mark(db: &Connection, seed: &str, kind: &str, target: &str, now: i64) -> Result<()> {
    db.execute(
        "INSERT INTO memory_tombstones SELECT ?1,?2,?3,generation,?4 FROM memory_catalog",
        params![derived(seed, target), target, kind, now],
    )?;
    Ok(())
}
pub(super) fn purged(db: &Connection, target: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM memory_tombstones WHERE kind='Purged' AND target=?)",
        [target],
        |r| r.get(0),
    )?)
}
pub(super) fn proposal(db: &Connection, q: &str) -> Result<(Revision, i64, bool)> {
    let (candidate,version,legacy):(String,i64,bool)=db.query_row(
 "SELECT p.candidate,coalesce((SELECT max(version) FROM memory_reviews WHERE proposal=p.id),1),p.legacy_revision IS NOT NULL FROM memory_proposals p WHERE p.id=?",[q],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    let data=db.query_row("SELECT p.entry,p.base,p.recorded,c.author,c.kind,c.project,c.source_kind,c.source_id,c.expires,c.body_hash,s.scope,s.owner FROM memory_proposals p JOIN memory_candidates c ON p.id=c.proposal JOIN memory_spaces s ON s.id=p.space WHERE p.id=?",[q],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,i64>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?,r.get::<_,Option<String>>(7)?,r.get::<_,Option<i64>>(8)?,r.get::<_,[u8;32]>(9)?,r.get::<_,String>(10)?,r.get::<_,String>(11)?)))?;
    let (
        entry,
        base,
        recorded_ms,
        author,
        k,
        project,
        origin,
        source_id,
        expires,
        digest,
        scope,
        owner,
    ) = data;
    let source = match origin.as_str() {
        "OwnerInput" => Source::OwnerInput,
        "AgentProposal" => Source::AgentProposal,
        "ProjectReference" => Source::ProjectReference(
            ProjectId::parse(&project).map_err(|_| deny())?,
            SourceId::parse(&source_id.ok_or_else(deny)?).map_err(|_| deny())?,
        ),
        _ => return Err(deny()),
    };
    let rev = Revision {
        entry: eid(&entry)?,
        id: rid(&candidate)?,
        parent: base.as_deref().map(rid).transpose()?,
        owner: ActorId::parse(&owner).map_err(|_| deny())?,
        scope: decode(scope)?,
        kind: decode(encode(k)?)?,
        origin: Provenance {
            source,
            author: ActorId::parse(&author).map_err(|_| deny())?,
            recorded_ms,
            digest: Some(digest),
            evidence: Evidence::Unverified,
        },
        state: State::Proposed,
        expires_ms: expires.unwrap_or(i64::MAX),
    };
    Ok((rev, version, legacy))
}
// The v2 configuration slot is the version of a source, not the later
// schema transition. Withdrawing and re-registering the same ID invalidates
// older candidates. Changes via future v3 source operations must participate.
pub(super) fn source_version(db: &Connection, project: ProjectId, src: SourceId) -> Result<i64> {
    check(load(db)?.sources.contains(&(project, src)))?;
    Ok(db.query_row(
        "SELECT max(sequence) FROM audit_log WHERE action='MEMORY_COMMIT'
         AND ((json_extract(payload,'$.event')='configure'
              AND json_extract(payload,'$.subject')=?)
          OR (json_extract(payload,'$.event')='1.0/source'
              AND json_extract(payload,'$.delta.project_id')=?
              AND json_extract(payload,'$.delta.target')=?
              AND json_extract(payload,'$.delta.action') IN ('register','change')))",
        params![
            encode(("source", project, src, true))?,
            id(project)?,
            id(src)?
        ],
        |row| row.get(0),
    )?)
}
pub(super) fn check_origin(db: &Connection, rev: Revision) -> Result<()> {
    if let Source::ProjectReference(project, src) = rev.origin.source {
        let seq = source_version(db, project, src)?;
        check(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM memory_candidates WHERE id=? AND source_seq=?)",
            params![id(rev.id)?, seq],
            |row| row.get(0),
        )?)?;
    }
    Ok(())
}
pub(super) fn retry_allowed(db: &Connection, d: &J, now: i64) -> Result<()> {
    if admin::is_delta(d) {
        return admin::verify(db, d);
    }
    let target = text(&d["target"])?;
    match text(&d["action"])? {
        "propose" | "comment" | "approve" | "reject" => {
            let (r, v, _) = proposal(db, target)?;
            check_origin(db, r)?;
            check(
                !purged(db, &format!("proposal:{target}"))? && num(&d["proposal_version"])? == v,
            )?;
            if d["action"] == "approve" {
                evidence::usable(db, text(&d["result"])?)?;
                check(db.query_row("SELECT EXISTS(SELECT 1 FROM memory_entries WHERE current_id=? AND status='Active' AND expires>?)",params![text(&d["result"])?,now],|r|r.get(0))?)?;
            } else {
                check(now < r.deadline().ok_or_else(deny)?)?;
            }
        }
        "evidence" | "register" | "withdraw" | "change" => evidence::retry(db, d, now)?,
        "archive" | "shorten" | "revoke" | "close" | "purge" => {}
        _ => return Err(deny()),
    }
    Ok(())
}
pub(super) fn mutate(
    db: &Connection,
    i: &Input,
    b: Binding,
    d: &mut J,
    now: i64,
    erased: Option<&J>,
) -> Result<()> {
    let a = access(db, b, i, now)?;
    let seq = next(db)?;
    let seed = text(&d["receipt_id"])?.to_owned();
    uuid(&seed)?;
    uuid(text(&d["operation_id"])?)?;
    let target = if i.op == "bind" {
        derived(&seed, "binding")
    } else if i.op == "space" {
        admin::target(db, b, i, &seed)?
    } else if i.op == "propose" {
        derived(&seed, "proposal")
    } else {
        a.target.ok_or_else(deny)?
    };
    let entry = a.entry.unwrap_or_else(|| derived(&seed, "entry"));
    let v = &i.body;
    let mut meta = v.clone();
    for field in ["title", "body", "comment"] {
        if let Some(s) = v[field].as_str() {
            meta[field] = match erased {
                Some(old) => {
                    raw(&old["input"][field])?;
                    old["input"][field].clone()
                }
                None => json!(hash(s.as_bytes())),
            };
        }
    }
    d["input"] = meta;
    d["path"] = json!(i.path);
    d["action"] = json!(i.action());
    d["scope"] = json!(a.scope);
    if i.op != "source" && !admin::applies(i) {
        d["entry_id"] = json!(entry);
    }
    d["target"] = json!(target);
    d["digest"] = if let Some(old) = erased {
        old["digest"].clone()
    } else {
        json!(a.digest)
    };
    let op = format!("1.0/{}", i.op);
    check(db.query_row("SELECT EXISTS(SELECT 1 FROM memory_binding_handles WHERE id=? AND actor=? AND client=? AND project=?)",params![text(&d["binding_id"])?,id(b.actor)?,id(b.client)?,id(b.project)?],|r|r.get(0))?)?;
    db.execute(
        "INSERT INTO memory_service_receipts VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        params![
            id(b.actor)?,
            text(&d["binding_id"])?,
            id(b.client)?,
            id(b.project)?,
            target,
            a.scope,
            op,
            text(&v["retry_key"])?,
            raw(&d["digest"])?,
            seed,
            seq
        ],
    )?;
    db.execute("UPDATE memory_catalog SET generation=generation+1", [])?;
    if admin::applies(i) {
        return admin::apply(db, b, i, d, now);
    }
    if i.op == "source" {
        db.execute(
            "UPDATE memory_catalog SET policy_epoch=?",
            [derived(&seed, "epoch")],
        )?;
        // Invalidate outstanding cursors even for shared-space derivatives.
        db.execute(
            "UPDATE memory_spaces SET policy_epoch=(SELECT generation FROM memory_catalog)",
            [],
        )?;
        return evidence::source(db, b, v, d, seq, now);
    }
    cas(db.execute(
        "UPDATE memory_spaces SET catalog_epoch=(SELECT generation FROM memory_catalog) WHERE id=?",
        [&a.scope],
    )?)?;
    if matches!(i.action(), "revoke" | "close" | "purge" | "evidence") {
        db.execute(
            "UPDATE memory_catalog SET policy_epoch=?",
            [derived(&seed, "epoch")],
        )?;
        db.execute("UPDATE memory_spaces SET policy_epoch=(SELECT generation FROM memory_catalog) WHERE id=?",[&a.scope])?;
    }
    #[cfg(test)]
    if db.path().is_some_and(|p| !p.is_empty()) {
        db.execute_batch("SAVEPOINT before_effect")?;
    }
    let step = Step {
        db,
        entry: &entry,
        target: &target,
        seq,
        now,
        seed: &seed,
        b,
    };
    match i.op.as_str() {
        "evidence" => evidence::decide(db, b, v, d, seq, now),
        "propose" => step.propose(v, d, &a.scope),
        "review" => step.review(v, d, i.action()),
        _ if v["target"] == "proposal" && i.action() != "purge" => step.review(v, d, i.action()),
        _ if i.action() == "purge" => step.purge(v),
        _ => step.restrict(v, d, i.action()),
    }
}
struct Step<'a> {
    db: &'a Connection,
    entry: &'a str,
    target: &'a str,
    seq: i64,
    now: i64,
    seed: &'a str,
    b: Binding,
}
impl Step<'_> {
    fn propose(&self, v: &J, d: &mut J, s: &str) -> Result<()> {
        let Self {
            db,
            entry,
            target,
            b,
            now,
            ..
        } = *self;
        let p = load(db)?;
        let scope: Scope = decode(db.query_row(
            "SELECT scope FROM memory_spaces WHERE id=?",
            [s],
            |r| r.get(0),
        )?)?;
        check(id(scope.class)?.to_lowercase() == text(&v["classification"])?)?;
        let k = kind(text(&v["kind"])?)?;
        check(
            (k != Kind::OwnerPreference || scope.namespace == Namespace::Owner)
                && (k != Kind::AgentPreference
                    || matches!(scope.namespace, Namespace::Agent { .. })),
        )?;
        let (source, source_id, source_seq) = match text(&v["source"]["type"])? {
            "owner_input" if b.actor == p.owner => ("OwnerInput", None, None),
            "agent_proposal" if b.actor != p.owner => ("AgentProposal", None, None),
            "project_reference" => {
                let src = text(&v["source"]["source_id"])?;
                let seq = source_version(db, b.project, SourceId::parse(src).map_err(|_| deny())?)?;
                ("ProjectReference", Some(src), Some(seq))
            }
            _ => return Err(deny()),
        };
        let base = v["base_revision_id"].as_str();
        if let Some(head) = base {
            evidence::usable(db, head)?;
            let prior = revision(db, eid(entry)?, None)?;
            check(
                prior.kind == k
                    && prior.scope == scope
                    && id(prior.id)? == head
                    && db.query_row(
                        "SELECT status='Active' AND expires>? FROM memory_entries WHERE id=?",
                        params![now, entry],
                        |r| r.get(0),
                    )?,
            )?;
        }
        let candidate = derived(self.seed, "candidate");
        db.execute(
            "INSERT INTO memory_proposals VALUES(?,?,?,?,?,NULL,?,?)",
            params![target, s, entry, base, candidate, self.seed, now],
        )?;
        db.execute(
            "INSERT INTO memory_candidates VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                candidate,
                target,
                id(b.actor)?,
                id(b.client)?,
                id(b.project)?,
                id(k)?,
                source,
                source_id,
                source_seq,
                v["expires_ms"].as_i64(),
                raw(&d["input"]["body"])?,
                raw(&d["input"]["title"])?
            ],
        )?;
        db.execute(
            "INSERT INTO memory_candidate_data VALUES(?,?,?)",
            params![candidate, text(&v["title"])?, text(&v["body"])?],
        )?;
        d["candidate_revision_id"] = json!(candidate);
        d["proposal_version"] = json!(1);
        Ok(())
    }
    fn review(&self, v: &J, d: &mut J, action: &str) -> Result<()> {
        let Self {
            db,
            entry,
            target,
            b,
            now,
            seq,
            ..
        } = *self;
        let (mut rev, version, legacy) = proposal(db, target)?;
        let candidate = id(rev.id)?;
        let base = rev.parent.map(id).transpose()?;
        cas(usize::from(candidate==text(&v["candidate_revision_id"])? && version==num(&v["proposal_version"])? && !db.query_row("SELECT EXISTS(SELECT 1 FROM memory_reviews WHERE proposal=? AND action<>'Comment')",[target],|r|r.get::<_,bool>(0))?))?;
        let verb = match action {
            "comment" | "approve" | "reject" => {
                check(json!(base) == v["base_revision_id"])?;
                check_origin(db, rev)?;
                if action == "approve" {
                    if let Some(parent) = base.as_deref() {
                        evidence::usable(db, parent)?;
                    }
                }
                let basis = if legacy {
                    Basis::Legacy(rev.id)
                } else {
                    rev.parent.map_or(Basis::New, Basis::Correction)
                };
                let head = if legacy || base.is_some() {
                    let current = revision(db, rev.entry, None)?;
                    Head::Existing(current.id, current.state)
                } else {
                    Head::Absent
                };
                let (act, verb) = match action {
                    "approve" => (Review::Approve, "Approve"),
                    "reject" => (Review::Reject, "Reject"),
                    _ => (Review::Comment, "Comment"),
                };
                review_change(
                    rev,
                    version as u64,
                    basis,
                    head,
                    Expected {
                        candidate: rev.id,
                        version: version as u64,
                        base: rev.parent,
                    },
                    act,
                    now,
                )
                .map_err(|_| DatabaseError("CONFLICT".into()))?;
                verb
            }
            "revoke" => "Revoke",
            "close" => {
                check(now >= rev.deadline().ok_or_else(deny)?)?;
                "Revoke"
            }
            _ => return Err(deny()),
        };
        let result = (verb == "Approve").then(|| {
            if legacy {
                candidate.clone()
            } else {
                derived(self.seed, "revision")
            }
        });
        let comment = v["comment"].as_str();
        db.execute(
            "INSERT INTO memory_reviews VALUES(?,?,?,?,?,?,'Unverified',?,?,?)",
            params![
                target,
                entry,
                version + 1,
                verb,
                id(b.actor)?,
                now,
                self.seed,
                comment.map(|_| raw(&d["input"]["comment"])).transpose()?,
                result
            ],
        )?;
        d["candidate_revision_id"] = json!(candidate);
        d["proposal_version"] = json!(version + 1);
        d["result"] = json!(result);
        if let Some(note) = comment {
            db.execute(
                "INSERT INTO memory_review_data VALUES(?,?,?)",
                params![target, version + 1, note],
            )?;
            return Ok(());
        }
        let state = match verb {
            "Approve" => "Active",
            "Reject" => "Rejected",
            _ => "Revoked",
        };
        d["state"] = json!(state);
        if verb == "Revoke" {
            mark(db, self.seed, "Revoked", &format!("proposal:{target}"), now)?;
        }
        if result.is_some() {
            rev.state = State::Active;
        }
        let deadline = rev.deadline().ok_or_else(deny)?;
        if legacy {
            cas(db.execute("UPDATE memory_entries SET status=?,expires=? WHERE id=? AND current_id=? AND status='Proposed'",params![state,deadline,entry,candidate])?)?;
            cas(db.execute("UPDATE memory_revision_effects SET state=?,deadline=?,changed_seq=? WHERE revision=? AND state='Proposed'",params![state,deadline,seq,candidate])?)?;
        } else if let Some(public) = result {
            rev.id = rid(&public)?;
            if base.is_none() {
                db.execute(
                    "INSERT INTO memory_entries VALUES(?,?,?,'Active',?)",
                    params![entry, text(&d["scope"])?, public, deadline],
                )?;
            }
            db.execute("INSERT INTO memory_revisions SELECT ?1,?2,coalesce(max(ordinal),0)+1,?3,?4,?5,?6 FROM memory_revisions WHERE entry=?2",params![public,entry,base,id(rev.origin.author)?,rev.origin.recorded_ms,encode(rev)?])?;
            if let Some(parent) = base {
                cas(db.execute("UPDATE memory_entries SET current_id=?,expires=? WHERE id=? AND current_id=? AND status='Active' AND expires>?",params![public,deadline,entry,parent,now])?)?;
                cas(db.execute("UPDATE memory_revision_effects SET state='Superseded',changed_seq=? WHERE revision=? AND state='Active'",params![seq,parent])?)?;
            }
            db.execute(
                "INSERT INTO memory_revision_effects VALUES(?,'Active','Unverified',?,?)",
                params![public, deadline, seq],
            )?;
        }
        Ok(())
    }
    fn restrict(&self, v: &J, d: &mut J, action: &str) -> Result<()> {
        let Self {
            db,
            entry,
            seq,
            now,
            ..
        } = *self;
        let head = text(&v["base_revision_id"])?;
        let (old, expires): (String, i64) = db.query_row(
            "SELECT status,expires FROM memory_entries WHERE id=? AND current_id=?",
            params![entry, head],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if let Some(r) = v["revision_id"].as_str() {
            check(
                matches!(old.as_str(), "Archived" | "Revoked") && action == "archive" && head != r,
            )?;
            check(db.query_row("SELECT NOT EXISTS(SELECT 1 FROM memory_proposals p WHERE entry=? AND NOT EXISTS(SELECT 1 FROM memory_reviews WHERE proposal=p.id AND action<>'Comment'))",[entry],|row|row.get(0))?)?;
            let prior:i64=db.query_row("WITH RECURSIVE ancestors(id) AS (SELECT ?1 UNION SELECT parent FROM memory_revisions JOIN ancestors a ON a.id=memory_revisions.id WHERE entry=?2) SELECT x.changed_seq FROM ancestors a JOIN memory_revision_effects x ON x.revision=a.id WHERE a.id=?3 AND x.state='Superseded'",params![head,entry,r],|row|row.get(0))?;
            cas(db.execute("UPDATE memory_revision_effects SET state='Archived',changed_seq=? WHERE revision=? AND state='Superseded' AND changed_seq=?",params![seq,r,prior])?)?;
            d["target_kind"] = json!("revision");
            d["revision_id"] = json!(r);
            d["base_revision_id"] = json!(head);
            d["previous_seq"] = json!(prior);
            d["previous_state"] = json!("Superseded");
            d["state"] = json!("Archived");
            return Ok(());
        }
        let (state, end) = match action {
            "archive" if old == "Active" => ("Archived", expires),
            "revoke" if old == "Active" || old == "Archived" => ("Revoked", expires),
            "shorten" if old == "Active" && num(&v["expires_ms"])? < expires => {
                ("Active", num(&v["expires_ms"])?)
            }
            _ => return Err(deny()),
        };
        cas(db.execute(
            "UPDATE memory_entries SET status=?,expires=? WHERE id=? AND status=? AND current_id=?",
            params![state, end, entry, old, head],
        )?)?;
        cas(db.execute("UPDATE memory_revision_effects SET state=?,deadline=?,changed_seq=? WHERE revision=? AND state=? AND deadline=?",params![state,end,seq,head,old,expires])?)?;
        if state == "Revoked" {
            mark(db, self.seed, state, entry, now)?;
        }
        d["revision_id"] = json!(head);
        d["state"] = json!(state);
        Ok(())
    }
    fn purge(&self, v: &J) -> Result<()> {
        let Self {
            db,
            entry,
            target,
            seq,
            now,
            seed,
            ..
        } = *self;
        let one = v["target"] == "proposal";
        let mut revisions = vec![];
        let mut proposals = vec![];
        if one {
            let (r, version, legacy) = proposal(db, target)?;
            check(version==num(&v["proposal_version"])? && id(r.id)?==text(&v["candidate_revision_id"])? && !purged(db,&format!("proposal:{target}"))? && db.query_row("SELECT EXISTS(SELECT 1 FROM memory_reviews WHERE proposal=? AND action IN ('Reject','Revoke'))",[target],|row|row.get(0))?)?;
            if legacy {
                revisions.push(id(r.id)?);
            }
            proposals.push(target.to_string());
        } else {
            for (table, list) in [
                ("memory_revisions", &mut revisions),
                ("memory_proposals", &mut proposals),
            ] {
                let mut stmt =
                    db.prepare(&format!("SELECT id FROM {table} WHERE entry=? ORDER BY id"))?;
                for id in stmt.query_map([entry], |r| r.get::<_, String>(0))? {
                    list.push(id?);
                }
            }
        }
        if !one || !revisions.is_empty() {
            let head = if one {
                text(&v["candidate_revision_id"])?
            } else {
                text(&v["base_revision_id"])?
            };
            cas(db.execute("UPDATE memory_entries SET status='Purged' WHERE id=? AND current_id=? AND status IN ('Archived','Revoked','Rejected')",params![entry,head])?)?;
        }
        for r in revisions {
            let key = format!("revision:{r}");
            if purged(db, &key)? {
                continue;
            }
            cas(db.execute("UPDATE memory_revision_effects SET state='Purged',changed_seq=? WHERE revision=? AND state IN ('Archived','Revoked','Rejected')",params![seq,r])?)?;
            mark(db, seed, "Purged", &key, now)?;
        }
        for p in proposals {
            let key = format!("proposal:{p}");
            if !purged(db, &key)? {
                mark(db, seed, "Purged", &key, now)?;
            }
        }
        if !one {
            mark(db, seed, "Purged", entry, now)?;
        }
        Ok(())
    }
}
