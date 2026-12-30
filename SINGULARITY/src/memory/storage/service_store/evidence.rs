//! Evidence is a projection over immutable revisions. No content is read
//! to administer a source and no version is revived on re-registration.
use super::*;
use std::collections::BTreeSet;

pub(super) fn restore_registry(db: &Connection) -> Result<()> {
    let mut stmt=db.prepare("SELECT json_extract(payload,'$.subject') FROM audit_log
        WHERE action='MEMORY_COMMIT' AND json_extract(payload,'$.event')='configure' ORDER BY sequence")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let subject: String = row.get(0)?;
        let s: J = decode(subject.clone())?;
        if s[0] != "source" {
            continue;
        }
        let (_, project, source, allow): (String, ProjectId, SourceId, bool) = decode(subject)?;
        let sql = if allow {
            "INSERT INTO memory_sources VALUES(?,?)"
        } else {
            "DELETE FROM memory_sources WHERE project=? AND source=?"
        };
        // The v2 writer audited every withdrawal, including an absent
        // source. This exception only reconstructs historical v2 DELETEs.
        let changed = db.execute(sql, params![id(project)?, id(source)?])?;
        check(changed == 1 || (!allow && changed == 0))?;
    }
    Ok(())
}

pub(super) fn usable(db: &Connection, revision: &str) -> Result<()> {
    check(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM memory_revision_effects WHERE revision=?
       AND evidence IN ('Verified','Unverified'))",
        [revision],
        |r| r.get(0),
    )?)
}

fn invalidate_tree(db: &Connection, root: &str, seq: i64, include_root: bool) -> Result<()> {
    db.execute(
        "WITH RECURSIVE related(id) AS (
          SELECT ?1 UNION SELECT r.id FROM memory_revisions r JOIN related a ON r.parent=a.id
        )
        UPDATE memory_revision_effects SET evidence='Stale',changed_seq=?2
        WHERE revision IN (SELECT id FROM related) AND (?3 OR revision<>?1)
          AND state<>'Purged' AND evidence NOT IN ('Stale','Disputed')",
        params![root, seq, include_root],
    )?;
    Ok(())
}

fn dependent_revisions(
    db: &Connection,
    project: ProjectId,
    src: SourceId,
) -> Result<BTreeSet<String>> {
    let mut affected = BTreeSet::new();
    let mut stmt = db.prepare("SELECT id,metadata FROM memory_revisions")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let revision: Revision = decode(row.get(1)?)?;
        if matches!(revision.origin.source,Source::ProjectReference(p,s) if p==project && s==src) {
            affected.insert(row.get(0)?);
        }
    }
    // Separate evidence can cite a different source than the original proposal.
    let mut stmt=db.prepare("SELECT json_extract(payload,'$.delta.input.revision_id')
       FROM audit_log WHERE action='MEMORY_COMMIT' AND json_extract(payload,'$.event')='1.0/evidence'
         AND json_extract(payload,'$.delta.project_id')=? AND json_extract(payload,'$.delta.input.source_id')=?")?;
    let rows = stmt.query_map(params![id(project)?, id(src)?], |r| r.get::<_, String>(0))?;
    for row in rows {
        affected.insert(row?);
    }
    Ok(affected)
}

pub(super) fn source(
    db: &Connection,
    b: Binding,
    v: &J,
    d: &mut J,
    seq: i64,
    now: i64,
) -> Result<()> {
    let source = text(&v["source_id"])?;
    let src = SourceId::parse(source).map_err(|_| deny())?;
    let exists = load(db)?.sources.contains(&(b.project, src));
    match text(&v["action"])? {
        "register" if !exists => {
            db.execute(
                "INSERT INTO memory_sources VALUES(?,?)",
                params![id(b.project)?, source],
            )?;
        }
        action @ ("change" | "withdraw") if exists => {
            d["prior_source_seq"] = json!(source_version(db, b.project, src)?);
            for revision in dependent_revisions(db, b.project, src)? {
                invalidate_tree(db, &revision, seq, true)?;
            }
            if action == "withdraw" {
                check(
                    db.execute(
                        "DELETE FROM memory_sources WHERE project=? AND source=?",
                        params![id(b.project)?, source],
                    )? == 1,
                )?;
                mark(
                    db,
                    text(&d["receipt_id"])?,
                    "source",
                    &encode((b.project, src))?,
                    now,
                )?;
            }
        }
        _ => return Err(DatabaseError("CONFLICT".into())),
    }
    Ok(())
}

fn evidence_name(name: &str) -> Result<&'static str> {
    match name {
        "verified" => Ok("Verified"),
        "unverified" => Ok("Unverified"),
        "stale" => Ok("Stale"),
        "disputed" => Ok("Disputed"),
        _ => Err(deny()),
    }
}

pub(super) fn decide(
    db: &Connection,
    b: Binding,
    v: &J,
    d: &mut J,
    seq: i64,
    now: i64,
) -> Result<()> {
    let revision = text(&v["revision_id"])?;
    let entry = text(&v["entry_id"])?;
    let expected = evidence_name(text(&v["expected_evidence"])?)?;
    let next = evidence_name(text(&v["next_evidence"])?)?;
    let src = SourceId::parse(text(&v["source_id"])?).map_err(|_| deny())?;
    let registration = source_version(db, b.project, src)?;
    // Withdrawn evidence never becomes valid via re-registration. A dispute
    // is held for a distinct resolution, never inferred from approval.
    check(
        matches!(expected, "Unverified" | "Verified")
            && expected != next
            && matches!(next, "Verified" | "Stale" | "Disputed"),
    )?;
    let changed = db.execute(
        "UPDATE memory_revision_effects SET evidence=?1,changed_seq=?2
         WHERE revision=?3 AND evidence=?4 AND state IN ('Active','Superseded') AND deadline>?5
           AND EXISTS(SELECT 1 FROM memory_revisions r JOIN memory_entries e ON e.id=r.entry
             WHERE r.id=?3 AND r.entry=?6 AND e.status='Active' AND e.expires>?5)",
        params![next, seq, revision, expected, now, entry],
    )?;
    if changed != 1 {
        return Err(DatabaseError("CONFLICT".into()));
    }
    if matches!(next, "Disputed" | "Stale") {
        invalidate_tree(db, revision, seq, false)?;
    }
    d["source_seq"] = json!(registration);
    d["revision_id"] = json!(revision);
    d["evidence"] = json!(next);
    Ok(())
}

pub(super) fn retry(db: &Connection, d: &J, now: i64) -> Result<()> {
    if d["action"] == "evidence" {
        let project = ProjectId::parse(text(&d["project_id"])?).map_err(|_| deny())?;
        let source = SourceId::parse(text(&d["input"]["source_id"])?).map_err(|_| deny())?;
        check(source_version(db, project, source)? == num(&d["source_seq"])?)?;
        return check(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM memory_revision_effects x
          JOIN memory_service_receipts t ON x.changed_seq=t.audit_seq
          JOIN memory_revisions r ON r.id=x.revision JOIN memory_entries e ON e.id=r.entry
          WHERE t.id=? AND x.revision=? AND x.evidence=? AND x.deadline>? AND e.expires>?
            AND e.status='Active' AND x.state IN ('Active','Superseded'))",
            params![
                text(&d["receipt_id"])?,
                text(&d["revision_id"])?,
                text(&d["evidence"])?,
                now,
                now
            ],
            |r| r.get(0),
        )?);
    }
    check(db.query_row(
        "SELECT id=? FROM memory_service_receipts WHERE operation='1.0/source'
          AND project=? AND target=? ORDER BY audit_seq DESC LIMIT 1",
        params![
            text(&d["receipt_id"])?,
            text(&d["project_id"])?,
            text(&d["target"])?
        ],
        |r| r.get(0),
    )?)
}

pub(super) fn obligations(db: &Connection, d: &J, seq: i64) -> Result<()> {
    let v = &d["input"];
    if d["action"] == "evidence" {
        return check(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM memory_revision_effects x
            JOIN memory_revisions r ON r.id=x.revision
            WHERE r.id=? AND r.entry=? AND lower(x.evidence)=? AND x.changed_seq=?)",
            params![
                text(&v["revision_id"])?,
                text(&v["entry_id"])?,
                text(&v["next_evidence"])?,
                seq
            ],
            |r| r.get(0),
        )?);
    }
    let project = text(&d["project_id"])?;
    let source = text(&v["source_id"])?;
    let present: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM memory_sources WHERE project=? AND source=?)",
        params![project, source],
        |r| r.get(0),
    )?;
    check(present == (d["action"] != "withdraw"))?;
    if !present {
        check(db.query_row("SELECT count(*)=1 FROM memory_tombstones WHERE kind='source' AND target=? AND generation=(SELECT generation FROM memory_catalog)",
            [encode((project,source))?],|r|r.get(0))?)?;
    }
    Ok(())
}
