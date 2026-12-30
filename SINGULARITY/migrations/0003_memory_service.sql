-- P2A DRAFT ONLY. Not registered. Requires an authenticated, verified v2 copy.
-- Caller owns BEGIN IMMEDIATE, foreign_keys=ON, recursive_triggers=ON,
-- projection, replay, version record, audit, seal, marker and rollback.
-- No REPLACE, implicit activation, data copy or transaction control here.

-- K1. Bind two different pre-transition heads. Do not hash the new seal
-- into itself. The deferred sequence points to the first v3 audit seal.
CREATE TABLE memory_transition (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    from_version INTEGER NOT NULL CHECK(from_version=2),
    to_version INTEGER NOT NULL CHECK(to_version=3),
    manifest_hash BLOB NOT NULL CHECK(length(manifest_hash)=32),
    audit_seq INTEGER NOT NULL REFERENCES audit_log(sequence),
    audit_hash BLOB NOT NULL REFERENCES audit_log(hash),
    commit_seq INTEGER NOT NULL REFERENCES audit_log(sequence),
    commit_hash BLOB NOT NULL REFERENCES audit_log(hash),
    old_generation INTEGER NOT NULL CHECK(old_generation>0),
    old_snapshot BLOB NOT NULL CHECK(length(old_snapshot)=32),
    history_root BLOB NOT NULL CHECK(length(history_root)=32),
    transition_seq INTEGER NOT NULL REFERENCES audit_log(sequence) DEFERRABLE INITIALLY DEFERRED,
    CHECK(commit_seq>0 AND commit_seq<=audit_seq AND transition_seq=audit_seq+1)
) STRICT;
CREATE TRIGGER memory_transition_heads BEFORE INSERT ON memory_transition
WHEN NOT EXISTS (
    SELECT 1 FROM audit_log a CROSS JOIN audit_log c
    WHERE a.sequence=NEW.audit_seq AND a.hash=NEW.audit_hash
      AND c.sequence=NEW.commit_seq AND c.hash=NEW.commit_hash
      AND c.action='MEMORY_COMMIT'
      AND a.sequence=(SELECT max(sequence) FROM audit_log)
      AND c.sequence=(SELECT max(sequence) FROM audit_log WHERE action='MEMORY_COMMIT')
      AND json_extract(c.payload,'$.generation')=NEW.old_generation
      AND json_extract(c.payload,'$.snapshot')=lower(hex(NEW.old_snapshot))
)
BEGIN SELECT RAISE(ABORT,'invalid v2 boundary'); END;

-- K1/K4/K5/K6. Reuse the append-only audit chain. Never reference the
-- hash of the current audit row inside the snapshot it seals.
CREATE TRIGGER memory_audit_slot AFTER INSERT ON audit_log
WHEN NEW.action<>'MEMORY_COMMIT' AND (
    EXISTS (SELECT 1 FROM memory_transition WHERE transition_seq=NEW.sequence)
    OR EXISTS (SELECT 1 FROM memory_service_receipts WHERE audit_seq=NEW.sequence)
    OR EXISTS (SELECT 1 FROM memory_revision_effects WHERE changed_seq=NEW.sequence))
BEGIN SELECT RAISE(ABORT,'reserved memory audit slot'); END;
CREATE TRIGGER memory_seal_frame AFTER INSERT ON audit_log
WHEN NEW.action='MEMORY_COMMIT' AND NOT EXISTS (
    SELECT 1 FROM memory_transition t CROSS JOIN memory_catalog c
    WHERE NEW.sequence>=t.transition_seq
      AND NEW.created_at>0
      AND json_extract(NEW.payload,'$.format')='memory-v3'
      AND json_type(NEW.payload,'$.generation')='integer'
      AND json_extract(NEW.payload,'$.generation')=c.generation
      AND c.generation=1+coalesce((
          SELECT json_extract(payload,'$.generation') FROM audit_log
          WHERE action='MEMORY_COMMIT' AND sequence<NEW.sequence
          ORDER BY sequence DESC LIMIT 1),-1)
      AND json_extract(NEW.payload,'$.policy_epoch')=c.policy_epoch
      AND json_type(NEW.payload,'$.utc_floor')='integer'
      AND json_extract(NEW.payload,'$.utc_floor')>=NEW.created_at
      AND json_extract(NEW.payload,'$.utc_floor')>=coalesce((
          SELECT json_extract(payload,'$.utc_floor') FROM audit_log
          WHERE action='MEMORY_COMMIT' AND sequence>=t.transition_seq
            AND sequence<NEW.sequence ORDER BY sequence DESC LIMIT 1),0)
      AND json_type(NEW.payload,'$.snapshot')='text'
      AND length(json_extract(NEW.payload,'$.snapshot'))=64
      AND json_extract(NEW.payload,'$.snapshot') NOT GLOB '*[^0-9a-f]*'
      AND json_type(NEW.payload,'$.delta')='object'
      AND json_type(NEW.payload,'$.event')='text'
      -- A service mutation always has its own receipt. A retry/read/denial
      -- cannot claim this slot or return the prior receipt as a new one.
      AND ((substr(json_extract(NEW.payload,'$.event'),1,4)='1.0/') =
           EXISTS (SELECT 1 FROM memory_service_receipts WHERE audit_seq=NEW.sequence))
      AND ((json_type(NEW.payload,'$.delta.receipt_id') IS NOT NULL) =
           EXISTS (SELECT 1 FROM memory_service_receipts WHERE audit_seq=NEW.sequence))
      AND NOT EXISTS (SELECT 1 FROM memory_service_receipts r
          WHERE r.audit_seq=NEW.sequence AND (r.actor IS NOT NEW.actor_id
            OR r.id IS NOT json_extract(NEW.payload,'$.delta.receipt_id')
            OR r.scope IS NOT json_extract(NEW.payload,'$.delta.scope')
            OR r.target IS NOT json_extract(NEW.payload,'$.delta.target')
            OR r.binding IS NOT json_extract(NEW.payload,'$.delta.binding_id')
            OR r.client IS NOT json_extract(NEW.payload,'$.delta.client_id')
            OR r.project IS NOT json_extract(NEW.payload,'$.delta.project_id')
            OR lower(hex(r.digest)) IS NOT json_extract(NEW.payload,'$.delta.digest')
            OR r.operation IS NOT json_extract(NEW.payload,'$.event')))
      AND ((NEW.sequence=t.transition_seq AND json_extract(NEW.payload,'$.event')='transition'
            AND NEW.prev_hash=t.audit_hash)
        OR (NEW.sequence>t.transition_seq AND json_extract(NEW.payload,'$.event')<>'transition'))
)
BEGIN SELECT RAISE(ABORT,'invalid memory seal'); END;

-- K2/K5. Only live handles. Retired IDs survive in replay, never as credentials.
CREATE TABLE memory_binding_handles (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    client TEXT NOT NULL,
    project TEXT NOT NULL,
    UNIQUE(actor,client,project),
    FOREIGN KEY(actor,client,project) REFERENCES memory_bindings(actor,client,project) ON DELETE CASCADE
) STRICT;

-- K3. Immutable issued result; target details via unique event and audit delta.
-- Stored scope is either the exact space ID or the reserved non-ID '@owner'.
CREATE TABLE memory_service_receipts (
    actor TEXT NOT NULL REFERENCES agents(id),
    binding TEXT NOT NULL,
    client TEXT NOT NULL,
    project TEXT NOT NULL REFERENCES memory_projects(id),
    target TEXT NOT NULL CHECK(length(target)>0 AND instr(target,char(0))=0),
    scope TEXT NOT NULL,
    operation TEXT NOT NULL CHECK(operation IN (
        '1.0/propose','1.0/review','1.0/archive','1.0/purge','1.0/space',
        '1.0/bind','1.0/grant','1.0/withdraw','1.0/revoke','1.0/source',
        '1.0/evidence','1.0/retention','1.0/export-policy')),
    retry_key TEXT NOT NULL CHECK(length(retry_key)=36 AND instr(retry_key,char(0))=0
        AND substr(retry_key,9,1)='-' AND substr(retry_key,14,2)='-4'
        AND substr(retry_key,19,1)='-' AND substr(retry_key,20,1) IN ('8','9','a','b')
        AND substr(retry_key,24,1)='-' AND length(replace(retry_key,'-',''))=32
        AND replace(retry_key,'-','') NOT GLOB '*[^0-9a-f]*'),
    digest BLOB NOT NULL CHECK(length(digest)=32),
    id TEXT NOT NULL UNIQUE,
    audit_seq INTEGER NOT NULL UNIQUE REFERENCES audit_log(sequence) DEFERRABLE INITIALLY DEFERRED,
    PRIMARY KEY(actor,scope,operation,retry_key)
) STRICT;
CREATE TRIGGER memory_service_scope BEFORE INSERT ON memory_service_receipts
WHEN NOT EXISTS (SELECT 1 FROM memory_transition WHERE transition_seq<NEW.audit_seq)
  OR NEW.audit_seq IS NOT (SELECT max(sequence)+1 FROM audit_log)
  OR NOT EXISTS (SELECT 1 FROM memory_binding_handles h WHERE h.id=NEW.binding
      AND h.actor=NEW.actor AND h.client=NEW.client AND h.project=NEW.project)
  OR CASE WHEN NEW.scope='@owner' THEN
    NEW.operation NOT IN ('1.0/space','1.0/bind','1.0/revoke','1.0/source','1.0/export-policy')
    OR NOT EXISTS (SELECT 1 FROM memory_catalog WHERE owner=NEW.actor)
ELSE NEW.operation IN ('1.0/space','1.0/bind','1.0/source','1.0/export-policy')
    OR NOT EXISTS (SELECT 1 FROM memory_spaces WHERE id=NEW.scope
                   AND (project IS NULL OR project=NEW.project)) END
BEGIN SELECT RAISE(ABORT,'invalid receipt scope'); END;
CREATE TRIGGER memory_append_closed BEFORE INSERT ON memory_receipts
BEGIN SELECT RAISE(ABORT,'v2 append closed'); END;

-- K3. A fresh entry is only a reservation. The nullable composite FK is
-- intentionally inactive for that reservation and mandatory for corrections.
CREATE TABLE memory_proposals (
    id TEXT PRIMARY KEY,
    space TEXT NOT NULL REFERENCES memory_spaces(id),
    entry TEXT NOT NULL,
    base TEXT,
    candidate TEXT NOT NULL UNIQUE,
    legacy_revision TEXT UNIQUE,
    receipt TEXT UNIQUE REFERENCES memory_service_receipts(id),
    recorded INTEGER NOT NULL CHECK(recorded>0),
    UNIQUE(id,entry),
    CHECK(id<>candidate AND id<>entry AND candidate<>entry),
    CHECK((legacy_revision IS NULL AND receipt IS NOT NULL)
       OR (legacy_revision IS NOT NULL AND legacy_revision=candidate AND receipt IS NULL AND base IS NULL)),
    CHECK(base IS NULL OR (base<>candidate AND base<>id)),
    FOREIGN KEY(entry,base) REFERENCES memory_revisions(entry,id),
    FOREIGN KEY(entry,legacy_revision) REFERENCES memory_revisions(entry,id),
    FOREIGN KEY(id,candidate) REFERENCES memory_candidates(proposal,id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE UNIQUE INDEX memory_reserved_entry ON memory_proposals(entry) WHERE base IS NULL;
CREATE INDEX memory_inbox ON memory_proposals(space,recorded DESC,id);
CREATE INDEX memory_parallel ON memory_proposals(entry,base);
CREATE TRIGGER memory_proposal_basis BEFORE INSERT ON memory_proposals
WHEN NEW.receipt IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM memory_service_receipts WHERE id=NEW.receipt
      AND scope=NEW.space AND operation='1.0/propose' AND target=NEW.id
      AND audit_seq=(SELECT max(sequence)+1 FROM audit_log))
  OR CASE
    WHEN NEW.legacy_revision IS NOT NULL THEN NOT EXISTS (
        SELECT 1 FROM memory_entries e JOIN memory_revisions r ON r.entry=e.id AND r.id=e.current_id
        WHERE e.id=NEW.entry AND e.space=NEW.space AND e.status='Proposed'
          AND EXISTS (SELECT 1 FROM memory_transition t
                      WHERE t.audit_seq=(SELECT max(sequence) FROM audit_log))
          AND e.current_id=NEW.legacy_revision AND r.recorded=NEW.recorded AND r.ordinal=1)
    WHEN NEW.base IS NULL THEN EXISTS (SELECT 1 FROM memory_entries WHERE id=NEW.entry)
    ELSE NOT EXISTS (SELECT 1 FROM memory_entries WHERE id=NEW.entry AND space=NEW.space
        AND status='Active' AND current_id=NEW.base)
END
BEGIN SELECT RAISE(ABORT,'invalid proposal basis'); END;

-- Immutable origin. Binding is historical, independent of live grants.
CREATE TABLE memory_candidates (
    id TEXT PRIMARY KEY,
    proposal TEXT NOT NULL UNIQUE REFERENCES memory_proposals(id),
    author TEXT NOT NULL REFERENCES agents(id),
    client TEXT NOT NULL,
    project TEXT NOT NULL REFERENCES memory_projects(id),
    kind TEXT NOT NULL CHECK(kind IN ('Decision','Fact','AgentPreference','OwnerPreference','Handoff','Knowledge')),
    source_kind TEXT NOT NULL CHECK(source_kind IN ('OwnerInput','AgentProposal','ProjectReference')),
    source_id TEXT,
    source_seq INTEGER REFERENCES audit_log(sequence),
    expires INTEGER CHECK(expires>0),
    body_hash BLOB NOT NULL CHECK(length(body_hash)=32),
    title_hash BLOB CHECK(length(title_hash)=32),
    UNIQUE(proposal,id),
    CHECK((source_kind='ProjectReference' AND source_id IS NOT NULL AND source_seq IS NOT NULL)
       OR (source_kind<>'ProjectReference' AND source_id IS NULL AND source_seq IS NULL))
) STRICT;
CREATE INDEX memory_candidate_source ON memory_candidates(project,source_id,source_seq)
    WHERE source_id IS NOT NULL;
CREATE TRIGGER memory_candidate_origin BEFORE INSERT ON memory_candidates
WHEN NOT EXISTS (
    SELECT 1 FROM memory_proposals p WHERE p.id=NEW.proposal AND p.candidate=NEW.id
      AND (NEW.expires IS NULL OR NEW.expires>p.recorded)
      AND ((p.legacy_revision IS NULL AND NEW.title_hash IS NOT NULL
            AND EXISTS (SELECT 1 FROM memory_service_receipts WHERE id=p.receipt AND actor=NEW.author
                        AND client=NEW.client AND project=NEW.project)
            AND NOT EXISTS (SELECT 1 FROM memory_revisions WHERE id=NEW.id))
        OR (p.legacy_revision IS NOT NULL AND NEW.title_hash IS NULL
            AND EXISTS (SELECT 1 FROM memory_revisions WHERE id=NEW.id AND author=NEW.author)))
)
BEGIN SELECT RAISE(ABORT,'invalid candidate origin'); END;

-- K3/K6. Effective projection only. Public revision identity, immutable
-- provenance, parent and ordinal stay in memory_revisions.
CREATE TABLE memory_revision_effects (
    revision TEXT PRIMARY KEY REFERENCES memory_revisions(id),
    state TEXT NOT NULL CHECK(state IN ('Proposed','Active','Superseded','Archived','Rejected','Revoked','Purged')),
    evidence TEXT NOT NULL CHECK(evidence IN ('Unverified','Verified','Stale','Disputed')),
    deadline INTEGER NOT NULL CHECK(deadline>0),
    changed_seq INTEGER NOT NULL REFERENCES audit_log(sequence) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX memory_effect_deadline ON memory_revision_effects(state,deadline);
-- F-P2A-04. Require a sealed, closed set BEFORE reserving the purge slot.
-- Never close a Superseded revision or an open proposal inside this slot.
CREATE TRIGGER memory_purge_ready BEFORE INSERT ON memory_service_receipts
WHEN NEW.operation='1.0/purge' AND (
    NOT EXISTS (
        SELECT 1 FROM memory_entries e JOIN memory_revision_effects x ON x.revision=e.current_id
        WHERE e.id=NEW.target AND e.space=NEW.scope AND e.status=x.state AND e.expires=x.deadline
          AND e.status IN ('Archived','Rejected','Revoked'))
    OR EXISTS (
        SELECT 1 FROM memory_revisions r WHERE r.entry=NEW.target AND NOT EXISTS (
            SELECT 1 FROM memory_revision_effects x JOIN audit_log a ON a.sequence=x.changed_seq
            WHERE x.revision=r.id AND a.action='MEMORY_COMMIT' AND a.sequence<NEW.audit_seq
              AND (x.state IN ('Archived','Revoked')
                OR (x.state='Rejected' AND EXISTS (SELECT 1 FROM memory_entries e
                    WHERE e.id=r.entry AND e.current_id=r.id AND e.status='Rejected'))
                OR (x.state='Purged' AND EXISTS (
                    SELECT 1 FROM memory_tombstones m
                    WHERE m.kind='Purged' AND m.target='revision:'||r.id)))))
    OR EXISTS (
        SELECT 1 FROM memory_proposals p WHERE p.entry=NEW.target AND NOT EXISTS (
            SELECT 1 FROM memory_reviews d JOIN memory_service_receipts t ON t.id=d.receipt
            JOIN audit_log a ON a.sequence=t.audit_seq
            WHERE d.proposal=p.id AND d.action<>'Comment' AND p.space=NEW.scope
              AND a.action='MEMORY_COMMIT' AND a.sequence<NEW.audit_seq))
)
BEGIN SELECT RAISE(ABORT,'unclosed purge history'); END;

-- Historical closure needs an independent receipt. Its exact revision is
-- attested in the seal. This adds no public selector or implicit authority.
CREATE TRIGGER memory_history_close BEFORE UPDATE ON memory_revision_effects
WHEN OLD.state='Superseded' AND NEW.state<>OLD.state AND NOT EXISTS (
    SELECT 1 FROM memory_revisions r JOIN memory_entries e ON e.id=r.entry
    JOIN memory_service_receipts t ON t.target=e.id AND t.scope=e.space
    JOIN memory_catalog c ON c.owner=t.actor
    WHERE r.id=OLD.revision AND e.current_id<>r.id AND t.audit_seq=NEW.changed_seq
      AND ((NEW.state='Archived' AND t.operation IN ('1.0/archive','1.0/retention'))
        OR (NEW.state='Revoked' AND t.operation='1.0/revoke'))
)
BEGIN SELECT RAISE(ABORT,'history closure receipt required'); END;
CREATE TRIGGER memory_history_seal AFTER INSERT ON audit_log
WHEN NEW.action='MEMORY_COMMIT' AND EXISTS (
    SELECT 1 FROM memory_revision_effects x JOIN memory_revisions r ON r.id=x.revision
    JOIN memory_entries e ON e.id=r.entry JOIN memory_service_receipts t ON t.audit_seq=x.changed_seq
    WHERE x.changed_seq=NEW.sequence AND x.state IN ('Archived','Revoked')
      AND e.current_id<>r.id AND t.operation IN ('1.0/archive','1.0/revoke','1.0/retention')
      AND (t.target<>e.id OR t.scope<>e.space
        OR json_extract(NEW.payload,'$.delta.revision_id') IS NOT r.id
        OR json_extract(NEW.payload,'$.delta.action') IS NOT
           CASE x.state WHEN 'Archived' THEN 'archive' ELSE 'revoke' END)
)
BEGIN SELECT RAISE(ABORT,'history selector mismatch'); END;

-- An initial Purged row is possible only in the verified legacy projection.
CREATE TRIGGER memory_effect_origin BEFORE INSERT ON memory_revision_effects
WHEN NOT EXISTS (
    SELECT 1 FROM memory_transition t WHERE t.transition_seq=NEW.changed_seq
      AND t.audit_seq=(SELECT max(sequence) FROM audit_log)
      AND NOT EXISTS (SELECT 1 FROM memory_entries e WHERE e.current_id=NEW.revision
          AND (e.status<>NEW.state OR e.expires<>NEW.deadline))
) AND NOT EXISTS (
    SELECT 1 FROM memory_reviews d JOIN memory_proposals p ON p.id=d.proposal
    JOIN memory_service_receipts r ON r.id=d.receipt
    WHERE d.result=NEW.revision AND p.legacy_revision IS NULL AND NEW.state='Active'
      AND r.audit_seq=NEW.changed_seq AND NEW.changed_seq=(SELECT max(sequence)+1 FROM audit_log)
)
BEGIN SELECT RAISE(ABORT,'invalid effect origin'); END;
CREATE TRIGGER memory_effect_step BEFORE UPDATE ON memory_revision_effects
WHEN NEW.revision<>OLD.revision OR NEW.changed_seq<=OLD.changed_seq OR OLD.state='Purged'
  OR NEW.changed_seq IS NOT (SELECT max(sequence)+1 FROM audit_log)
  OR (OLD.state='Proposed' AND NEW.state<>OLD.state AND NOT EXISTS (
      SELECT 1 FROM memory_proposals p JOIN memory_reviews d ON d.proposal=p.id
      JOIN memory_service_receipts t ON t.id=d.receipt
      WHERE p.legacy_revision=OLD.revision AND t.audit_seq=NEW.changed_seq
        AND NEW.state=CASE d.action WHEN 'Approve' THEN 'Active'
            WHEN 'Reject' THEN 'Rejected' WHEN 'Revoke' THEN 'Revoked' END))
  OR (NEW.state='Purged' AND NOT EXISTS (
      SELECT 1 FROM memory_service_receipts t JOIN memory_revisions r ON r.id=OLD.revision
      JOIN memory_entries e ON e.id=r.entry AND e.space=t.scope
      WHERE t.audit_seq=NEW.changed_seq AND (
          (t.operation='1.0/purge' AND t.target=e.id)
          OR (t.operation='1.0/retention' AND EXISTS (
              SELECT 1 FROM memory_proposals p WHERE p.id=t.target AND p.entry=e.id
                AND p.legacy_revision=r.id)))))
  OR (NEW.deadline>OLD.deadline AND NOT (OLD.state='Proposed' AND NEW.state='Active'))
  OR NOT (NEW.state=OLD.state
    OR (OLD.state='Proposed' AND NEW.state IN ('Active','Rejected','Revoked'))
    OR (OLD.state='Active' AND NEW.state IN ('Superseded','Archived','Revoked'))
    OR (OLD.state='Superseded' AND NEW.state IN ('Archived','Revoked'))
    OR (OLD.state='Archived' AND NEW.state='Revoked')
    OR (OLD.state IN ('Archived','Rejected','Revoked') AND NEW.state='Purged'))
BEGIN SELECT RAISE(ABORT,'invalid effective transition'); END;

-- Versions start at 1 on the proposal. Only a comment can precede another
-- decision. Approval is a relation to a public revision, never a new State.
CREATE TABLE memory_reviews (
    proposal TEXT NOT NULL,
    entry TEXT NOT NULL,
    version INTEGER NOT NULL CHECK(version BETWEEN 2 AND 9007199254740991),
    action TEXT NOT NULL CHECK(action IN ('Comment','Approve','Reject','Revoke')),
    reviewer TEXT NOT NULL REFERENCES agents(id),
    recorded INTEGER NOT NULL CHECK(recorded>0),
    evidence TEXT NOT NULL CHECK(evidence IN ('Unverified','Verified','Stale','Disputed')),
    receipt TEXT NOT NULL UNIQUE REFERENCES memory_service_receipts(id),
    comment_hash BLOB CHECK(length(comment_hash)=32),
    result TEXT UNIQUE,
    PRIMARY KEY(proposal,version),
    FOREIGN KEY(proposal,entry) REFERENCES memory_proposals(id,entry),
    FOREIGN KEY(entry,result) REFERENCES memory_revisions(entry,id) DEFERRABLE INITIALLY DEFERRED,
    CHECK((action='Comment')=(comment_hash IS NOT NULL)),
    CHECK((action='Approve')=(result IS NOT NULL)),
    CHECK(action<>'Approve' OR evidence IN ('Unverified','Verified'))
) STRICT;
CREATE UNIQUE INDEX memory_final_decision ON memory_reviews(proposal) WHERE action<>'Comment';
-- F-P2A-05. All three legacy outcomes start from the same real Proposed
-- head. Reject and Revoke do not require an unexpired candidate.
CREATE TRIGGER memory_legacy_basis BEFORE INSERT ON memory_reviews
WHEN NEW.action<>'Comment' AND EXISTS (
    SELECT 1 FROM memory_proposals p WHERE p.id=NEW.proposal AND p.legacy_revision IS NOT NULL
      AND NOT EXISTS (
          SELECT 1 FROM memory_entries e JOIN memory_revision_effects x ON x.revision=e.current_id
          WHERE e.id=p.entry AND e.space=p.space AND e.current_id=p.legacy_revision
            AND e.status='Proposed' AND x.state='Proposed' AND x.deadline=e.expires
            AND x.changed_seq<=(SELECT max(sequence) FROM audit_log)
            AND x.evidence=NEW.evidence))
BEGIN SELECT RAISE(ABORT,'invalid legacy decision basis'); END;
CREATE TRIGGER memory_review_step BEFORE INSERT ON memory_reviews
WHEN NEW.version<>1+coalesce((SELECT max(version) FROM memory_reviews WHERE proposal=NEW.proposal),1)
  OR EXISTS (SELECT 1 FROM memory_reviews WHERE proposal=NEW.proposal AND action<>'Comment')
  OR NOT EXISTS (
    SELECT 1 FROM memory_proposals p JOIN memory_service_receipts t ON t.id=NEW.receipt
    WHERE p.id=NEW.proposal AND p.entry=NEW.entry AND NEW.recorded>=p.recorded
      AND t.actor=NEW.reviewer AND t.scope=p.space
      AND t.target=p.id AND t.audit_seq=(SELECT max(sequence)+1 FROM audit_log)
      AND (NEW.action='Comment' OR EXISTS (SELECT 1 FROM memory_catalog WHERE owner=NEW.reviewer))
      AND ((NEW.action='Revoke' AND t.operation IN ('1.0/revoke','1.0/retention'))
        OR (NEW.action<>'Revoke' AND t.operation='1.0/review')))
BEGIN SELECT RAISE(ABORT,'invalid review'); END;
-- Decide first. The deferred result FK must resolve before COMMIT.
-- A native result must be fresh. Legacy promotion must reuse the exact head.
CREATE TRIGGER memory_publication BEFORE INSERT ON memory_reviews
WHEN NEW.action='Approve' AND NOT EXISTS (
    SELECT 1 FROM memory_proposals p JOIN memory_candidates c ON c.proposal=p.id
    LEFT JOIN memory_entries e ON e.id=p.entry
    WHERE p.id=NEW.proposal
      AND (c.expires IS NULL OR NEW.recorded<c.expires)
      AND ((p.legacy_revision=NEW.result AND e.space=p.space
            AND e.current_id=NEW.result AND e.status='Proposed'
            AND EXISTS (SELECT 1 FROM memory_content WHERE revision=NEW.result))
        OR (p.legacy_revision IS NULL
            AND NOT EXISTS (SELECT 1 FROM memory_revisions WHERE id=NEW.result)
            AND EXISTS (SELECT 1 FROM memory_candidate_data WHERE candidate=c.id)
            AND ((p.base IS NULL AND e.id IS NULL)
              OR (p.base IS NOT NULL AND e.space=p.space AND e.current_id=p.base
                  AND e.status='Active' AND e.expires>NEW.recorded))))
)
BEGIN SELECT RAISE(ABORT,'invalid publication'); END;

-- One payload per native candidate, shared with its published result.
-- Legacy bodies stay exclusively in memory_content.
CREATE TABLE memory_candidate_data (
    candidate TEXT PRIMARY KEY REFERENCES memory_candidates(id),
    title TEXT NOT NULL CHECK(length(CAST(title AS BLOB)) BETWEEN 1 AND 512 AND instr(title,char(0))=0),
    body TEXT NOT NULL CHECK(length(CAST(body AS BLOB)) BETWEEN 1 AND 61440 AND instr(body,char(0))=0)
) STRICT;
CREATE TABLE memory_review_data (
    proposal TEXT NOT NULL,
    version INTEGER NOT NULL,
    comment TEXT NOT NULL CHECK(length(CAST(comment AS BLOB)) BETWEEN 1 AND 4096 AND instr(comment,char(0))=0),
    PRIMARY KEY(proposal,version),
    FOREIGN KEY(proposal,version) REFERENCES memory_reviews(proposal,version)
) STRICT;

-- K6. Reuse immutable tombstones. v3 target tags prevent collisions with
-- v2 bare entry IDs. A published candidate can only follow its own result.
CREATE UNIQUE INDEX memory_target_purge ON memory_tombstones(target)
    WHERE kind='Purged' AND (target GLOB 'proposal:*' OR target GLOB 'revision:*');
CREATE TRIGGER memory_purge_target BEFORE INSERT ON memory_tombstones
WHEN NEW.kind='Purged' AND (NOT EXISTS (
    SELECT 1 FROM memory_service_receipts r JOIN memory_catalog c ON c.owner=r.actor
    WHERE r.audit_seq=(SELECT max(sequence)+1 FROM audit_log) AND NEW.generation=c.generation
      AND ((r.operation='1.0/purge' AND EXISTS (
              SELECT 1 FROM memory_entries e WHERE e.id=r.target AND e.space=r.scope
                AND e.status='Purged' AND (NEW.target=e.id
                  OR EXISTS (SELECT 1 FROM memory_revisions v WHERE v.entry=e.id
                      AND NEW.target='revision:'||v.id)
                  OR EXISTS (SELECT 1 FROM memory_proposals p WHERE p.entry=e.id
                      AND NEW.target='proposal:'||p.id))))
        OR (r.operation='1.0/retention' AND EXISTS (
              SELECT 1 FROM memory_proposals p WHERE p.id=r.target AND p.space=r.scope
                AND (NEW.target='proposal:'||p.id OR NEW.target='revision:'||p.legacy_revision)
                AND EXISTS (SELECT 1 FROM memory_reviews d WHERE d.proposal=p.id
                    AND d.action IN ('Reject','Revoke')))))
) OR NOT (
    EXISTS (SELECT 1 FROM memory_revision_effects x
        WHERE NEW.target='revision:'||x.revision AND x.state='Purged'
          AND x.changed_seq=(SELECT max(sequence)+1 FROM audit_log))
    OR EXISTS (
        SELECT 1 FROM memory_reviews d JOIN memory_proposals p ON p.id=d.proposal
        WHERE NEW.target='proposal:'||p.id AND d.action<>'Comment'
          AND ((d.action IN ('Reject','Revoke') AND p.legacy_revision IS NULL)
            OR EXISTS (SELECT 1 FROM memory_tombstones t WHERE t.kind='Purged'
                AND t.target='revision:'||coalesce(d.result,p.legacy_revision))))
    OR EXISTS (SELECT 1 FROM memory_entries WHERE id=NEW.target AND status='Purged'
        AND instr(NEW.target,':')=0)
))
BEGIN SELECT RAISE(ABORT,'invalid purge target'); END;
-- The marker and removal of its own payload are one statement. Never
-- follow a losing proposal's base to its parent or delete by entry here.
CREATE TRIGGER memory_purge_payload AFTER INSERT ON memory_tombstones
WHEN NEW.kind='Purged'
BEGIN
    DELETE FROM memory_content WHERE NEW.target='revision:'||revision;
    DELETE FROM memory_candidate_data WHERE candidate IN (
        SELECT candidate FROM memory_proposals WHERE NEW.target='proposal:'||id);
    DELETE FROM memory_review_data WHERE NEW.target='proposal:'||proposal;
    SELECT RAISE(ABORT,'purge payload remains') WHERE
        EXISTS (SELECT 1 FROM memory_content WHERE NEW.target='revision:'||revision)
        OR EXISTS (SELECT 1 FROM memory_candidate_data v JOIN memory_proposals p
            ON p.candidate=v.candidate WHERE NEW.target='proposal:'||p.id)
        OR EXISTS (SELECT 1 FROM memory_review_data WHERE NEW.target='proposal:'||proposal);
END;
CREATE TRIGGER memory_candidate_insert BEFORE INSERT ON memory_candidate_data
WHEN NOT EXISTS (SELECT 1 FROM memory_proposals p WHERE p.candidate=NEW.candidate
    AND NOT EXISTS (SELECT 1 FROM memory_tombstones
        WHERE kind='Purged' AND target='proposal:'||p.id)
    AND p.legacy_revision IS NULL AND NOT EXISTS (
        SELECT 1 FROM memory_reviews WHERE proposal=p.id))
BEGIN SELECT RAISE(ABORT,'closed candidate'); END;
CREATE TRIGGER memory_comment_insert BEFORE INSERT ON memory_review_data
WHEN NOT EXISTS (SELECT 1 FROM memory_reviews WHERE proposal=NEW.proposal
    AND version=NEW.version AND action='Comment')
    OR EXISTS (SELECT 1 FROM memory_reviews WHERE proposal=NEW.proposal AND action<>'Comment')
    OR EXISTS (SELECT 1 FROM memory_tombstones
        WHERE kind='Purged' AND target='proposal:'||NEW.proposal)
BEGIN SELECT RAISE(ABORT,'closed comment'); END;
CREATE TRIGGER memory_candidate_delete BEFORE DELETE ON memory_candidate_data
WHEN NOT EXISTS (SELECT 1 FROM memory_proposals p JOIN memory_tombstones t
    ON t.target='proposal:'||p.id WHERE p.candidate=OLD.candidate AND t.kind='Purged')
BEGIN SELECT RAISE(ABORT,'candidate purge required'); END;
CREATE TRIGGER memory_comment_delete BEFORE DELETE ON memory_review_data
WHEN NOT EXISTS (SELECT 1 FROM memory_tombstones WHERE kind='Purged' AND target='proposal:'||OLD.proposal)
BEGIN SELECT RAISE(ABORT,'comment purge required'); END;

-- The v2 guard only understands whole-entry purge. Replace it exclusively
-- in the v3 schema. Never allow reinsertion of a legacy body after transition.
DROP TRIGGER memory_body_guard;
CREATE TRIGGER memory_body_guard BEFORE DELETE ON memory_content
WHEN NOT EXISTS (SELECT 1 FROM memory_revision_effects x JOIN memory_tombstones t
    ON t.target='revision:'||x.revision AND t.kind='Purged'
    WHERE x.revision=OLD.revision AND x.state='Purged')
BEGIN SELECT RAISE(ABORT,'revision purge required'); END;
CREATE TRIGGER memory_body_closed BEFORE INSERT ON memory_content
BEGIN SELECT RAISE(ABORT,'legacy content closed'); END;

-- Native first publication stages the entry after approval, before revision.
CREATE TRIGGER memory_entry_reservation BEFORE INSERT ON memory_entries
WHEN NEW.status<>'Active' OR NEW.expires<=0 OR NOT EXISTS (
    SELECT 1 FROM memory_proposals p WHERE p.entry=NEW.id AND p.space=NEW.space
      AND p.base IS NULL AND p.legacy_revision IS NULL
      AND EXISTS (SELECT 1 FROM memory_reviews WHERE proposal=p.id AND action='Approve'
                  AND result=NEW.current_id))
BEGIN SELECT RAISE(ABORT,'reservation required'); END;
CREATE TRIGGER memory_entry_identity BEFORE UPDATE ON memory_entries
WHEN NEW.id<>OLD.id OR NEW.space<>OLD.space OR OLD.status='Purged' OR NEW.expires<=0
    OR (NEW.status='Purged' AND NOT EXISTS (
        SELECT 1 FROM memory_service_receipts t WHERE t.scope=OLD.space
          AND t.audit_seq=(SELECT max(sequence)+1 FROM audit_log)
          AND ((t.operation='1.0/purge' AND t.target=OLD.id)
            OR (t.operation='1.0/retention' AND EXISTS (
                SELECT 1 FROM memory_proposals p WHERE p.id=t.target AND p.entry=OLD.id
                  AND p.legacy_revision=OLD.current_id)))))
    OR (NEW.current_id=OLD.current_id AND NEW.expires>OLD.expires
        AND NOT (OLD.status='Proposed' AND NEW.status='Active'))
    OR (NEW.current_id<>OLD.current_id AND NOT EXISTS (
        SELECT 1 FROM memory_reviews d JOIN memory_proposals p ON p.id=d.proposal
        JOIN memory_revisions r ON r.entry=p.entry AND r.id=d.result AND r.parent=p.base
        JOIN memory_service_receipts t ON t.id=d.receipt
        WHERE d.result=NEW.current_id AND p.entry=OLD.id AND p.base=OLD.current_id
          AND t.audit_seq=(SELECT max(sequence)+1 FROM audit_log)
          AND OLD.status='Active' AND NEW.status='Active'))
    OR (NEW.current_id=OLD.current_id AND NOT (
        NEW.status=OLD.status
        OR (OLD.status='Proposed' AND EXISTS (
            SELECT 1 FROM memory_proposals p JOIN memory_reviews d ON d.proposal=p.id
            JOIN memory_service_receipts t ON t.id=d.receipt
            WHERE p.legacy_revision=OLD.current_id AND p.entry=OLD.id
              AND t.audit_seq=(SELECT max(sequence)+1 FROM audit_log)
              AND NEW.status=CASE d.action WHEN 'Approve' THEN 'Active'
                  WHEN 'Reject' THEN 'Rejected' WHEN 'Revoke' THEN 'Revoked' END))
        OR (OLD.status='Active' AND NEW.status IN ('Archived','Revoked'))
        OR (OLD.status='Archived' AND NEW.status='Revoked')
        OR (OLD.status IN ('Archived','Rejected','Revoked') AND NEW.status='Purged')))
BEGIN SELECT RAISE(ABORT,'invalid entry transition'); END;
CREATE TRIGGER memory_revision_fresh BEFORE INSERT ON memory_revisions
WHEN EXISTS (SELECT 1 FROM memory_candidates WHERE id=NEW.id)
    OR EXISTS (SELECT 1 FROM memory_proposals WHERE id=NEW.id OR entry=NEW.id)
    OR NOT EXISTS (
        SELECT 1 FROM memory_proposals p JOIN memory_candidates c ON c.proposal=p.id
        JOIN memory_entries e ON e.id=p.entry AND e.space=p.space
        JOIN memory_candidate_data v ON v.candidate=c.id
        JOIN memory_reviews d ON d.proposal=p.id AND d.action='Approve' AND d.result=NEW.id
        JOIN memory_service_receipts t ON t.id=d.receipt
        LEFT JOIN memory_revisions b ON b.entry=p.entry AND b.id=p.base
        WHERE p.entry=NEW.entry AND p.base IS NEW.parent AND p.legacy_revision IS NULL
          AND e.status='Active' AND e.current_id=coalesce(p.base,NEW.id)
          AND c.author=NEW.author AND p.recorded=NEW.recorded
          AND t.audit_seq=(SELECT max(sequence)+1 FROM audit_log)
          AND ((p.base IS NULL AND NEW.ordinal=1)
            OR (p.base IS NOT NULL AND NEW.ordinal=b.ordinal+1)))
BEGIN SELECT RAISE(ABORT,'fresh candidate required'); END;

-- Check the legacy head at its decision slot, never against a later state.
CREATE TRIGGER memory_legacy_seal AFTER INSERT ON audit_log
WHEN NEW.action='MEMORY_COMMIT' AND EXISTS (
    SELECT 1 FROM memory_service_receipts t JOIN memory_proposals p ON p.id=t.target
    WHERE t.audit_seq=NEW.sequence AND p.legacy_revision IS NOT NULL
      AND (EXISTS (SELECT 1 FROM memory_reviews WHERE receipt=t.id)
           OR t.operation IN ('1.0/review','1.0/revoke')
           OR (t.operation='1.0/retention' AND json_extract(NEW.payload,'$.delta.action')='close'))
      AND NOT EXISTS (
          SELECT 1 FROM memory_reviews d
          WHERE d.proposal=p.id AND d.receipt=t.id AND d.entry=p.entry
            AND json_extract(NEW.payload,'$.delta.entry_id')=p.entry
            AND json_extract(NEW.payload,'$.delta.action')=
                CASE WHEN t.operation='1.0/retention' THEN 'close' ELSE lower(d.action) END
            AND json_extract(NEW.payload,'$.delta.candidate_revision_id')=p.legacy_revision
            AND json_type(NEW.payload,'$.delta.proposal_version')='integer'
            AND json_extract(NEW.payload,'$.delta.proposal_version')=d.version
            AND (d.action='Comment' OR EXISTS (
                SELECT 1 FROM memory_entries e JOIN memory_revision_effects x ON x.revision=e.current_id
                WHERE e.id=p.entry AND e.space=p.space AND e.current_id=p.legacy_revision
                  AND e.status=x.state AND e.expires=x.deadline AND x.changed_seq=NEW.sequence
                  AND x.evidence=d.evidence AND json_extract(NEW.payload,'$.delta.state')=x.state
                  AND json_type(NEW.payload,'$.delta.result')=CASE WHEN d.result IS NULL THEN 'null' ELSE 'text' END
                  AND json_extract(NEW.payload,'$.delta.result') IS d.result
                  AND ((d.action='Approve' AND x.state='Active' AND d.result=p.legacy_revision)
                    OR (d.action='Reject' AND x.state='Rejected' AND d.result IS NULL)
                    OR (d.action='Revoke' AND x.state='Revoked' AND d.result IS NULL
                        AND EXISTS (SELECT 1 FROM memory_tombstones m
                            WHERE m.kind='Revoked' AND m.target='proposal:'||p.id
                              AND m.generation=(SELECT generation FROM memory_catalog)))))))
)
BEGIN SELECT RAISE(ABORT,'incomplete legacy decision'); END;

-- Check the current decision, not the final head of a later generation.
CREATE TRIGGER memory_result_seal AFTER INSERT ON audit_log
WHEN NEW.action='MEMORY_COMMIT' AND EXISTS (
    SELECT 1 FROM memory_service_receipts t WHERE t.audit_seq=NEW.sequence AND (
        (t.operation='1.0/propose' AND NOT EXISTS (
            SELECT 1 FROM memory_proposals p JOIN memory_candidate_data v ON v.candidate=p.candidate
            WHERE p.id=t.target AND p.receipt=t.id))
        OR (t.operation='1.0/review' AND NOT EXISTS (
            SELECT 1 FROM memory_reviews WHERE receipt=t.id))
        OR (t.operation IN ('1.0/archive','1.0/evidence') AND NOT EXISTS (
            SELECT 1 FROM memory_entries WHERE id=t.target AND space=t.scope))
        OR (t.operation='1.0/retention' AND json_extract(NEW.payload,'$.delta.action')='close'
            AND NOT EXISTS (SELECT 1 FROM memory_reviews WHERE receipt=t.id AND action='Revoke'))
        OR (t.operation='1.0/retention' AND json_extract(NEW.payload,'$.delta.action') IN ('shorten','archive')
            AND NOT EXISTS (SELECT 1 FROM memory_entries WHERE id=t.target AND space=t.scope))
        OR EXISTS (
            SELECT 1 FROM memory_reviews d JOIN memory_proposals p ON p.id=d.proposal
            WHERE d.receipt=t.id AND (
                (d.action='Comment' AND NOT EXISTS (SELECT 1 FROM memory_review_data v
                    WHERE v.proposal=d.proposal AND v.version=d.version))
                OR (d.action='Approve' AND NOT EXISTS (
                    SELECT 1 FROM memory_entries e JOIN memory_revisions r
                      ON r.entry=e.id AND r.id=e.current_id
                    JOIN memory_revision_effects x ON x.revision=r.id
                    WHERE e.id=p.entry AND e.space=p.space AND e.current_id=d.result
                      AND e.status='Active' AND x.state='Active' AND x.changed_seq=NEW.sequence
                      AND x.deadline=e.expires AND x.deadline>d.recorded
                      AND x.evidence=d.evidence
                      AND (p.base IS NULL OR EXISTS (
                          SELECT 1 FROM memory_revision_effects old_effect
                          WHERE old_effect.revision=p.base AND old_effect.state='Superseded'
                            AND old_effect.changed_seq=NEW.sequence))))))
    ))
BEGIN SELECT RAISE(ABORT,'incomplete service result'); END;

-- For entry purge prove the entire closure, including parallel losers.
-- Already purged children keep their original markers and generation.
CREATE TRIGGER memory_purge_seal AFTER INSERT ON audit_log
WHEN NEW.action='MEMORY_COMMIT' AND EXISTS (
    SELECT 1 FROM memory_service_receipts t WHERE t.audit_seq=NEW.sequence AND (
      (t.operation='1.0/retention' AND (
          coalesce(json_extract(NEW.payload,'$.delta.action'),'') NOT IN ('archive','shorten','close','purge')
          OR (json_extract(NEW.payload,'$.delta.action')<>'purge' AND EXISTS (
              SELECT 1 FROM memory_proposals p JOIN memory_entries e ON e.id=p.entry
              JOIN memory_revision_effects x ON x.revision=p.legacy_revision
              WHERE p.id=t.target AND (e.status='Purged' OR x.state='Purged')))
          OR ((json_extract(NEW.payload,'$.delta.action')='purge') <>
              EXISTS (SELECT 1 FROM memory_tombstones WHERE kind='Purged'
                  AND generation=(SELECT generation FROM memory_catalog)))))
      OR (t.operation='1.0/purge' AND NOT EXISTS (
          SELECT 1 FROM memory_entries e JOIN memory_tombstones m ON m.target=e.id
          WHERE e.id=t.target AND e.space=t.scope AND e.status='Purged'
            AND m.kind='Purged' AND m.generation=(SELECT generation FROM memory_catalog)))
      OR (t.operation='1.0/retention' AND json_extract(NEW.payload,'$.delta.action')='purge'
          AND NOT EXISTS (
              SELECT 1 FROM memory_tombstones m JOIN memory_proposals p ON p.id=t.target
              WHERE m.kind='Purged' AND m.target='proposal:'||p.id AND p.space=t.scope
                AND m.generation=(SELECT generation FROM memory_catalog)
                AND (p.legacy_revision IS NULL OR EXISTS (
                    SELECT 1 FROM memory_entries e WHERE e.id=p.entry
                      AND e.current_id=p.legacy_revision AND e.status='Purged'))))
      OR EXISTS (
          SELECT 1 FROM memory_proposals p WHERE
            ((t.operation='1.0/purge' AND p.entry=t.target)
              OR (t.operation='1.0/retention' AND p.id=t.target
                  AND json_extract(NEW.payload,'$.delta.action')='purge'))
            AND (NOT EXISTS (SELECT 1 FROM memory_tombstones m
                    WHERE m.kind='Purged' AND m.target='proposal:'||p.id)
              OR EXISTS (SELECT 1 FROM memory_candidate_data WHERE candidate=p.candidate)
              OR EXISTS (SELECT 1 FROM memory_review_data WHERE proposal=p.id)))
      OR EXISTS (
          SELECT 1 FROM memory_revisions r WHERE
            ((t.operation='1.0/purge' AND r.entry=t.target)
              OR (t.operation='1.0/retention' AND json_extract(NEW.payload,'$.delta.action')='purge'
                AND EXISTS (SELECT 1 FROM memory_proposals p
                    WHERE p.id=t.target AND p.legacy_revision=r.id)))
            AND (NOT EXISTS (SELECT 1 FROM memory_revision_effects x JOIN memory_tombstones m
                    ON m.target='revision:'||x.revision AND m.kind='Purged'
                    WHERE x.revision=r.id AND x.state='Purged')
              OR EXISTS (SELECT 1 FROM memory_content WHERE revision=r.id)))
    ))
BEGIN SELECT RAISE(ABORT,'incomplete purge'); END;

-- Mutation guards. Never use INSERT OR REPLACE.
CREATE TRIGGER memory_transition_fixed BEFORE UPDATE ON memory_transition
BEGIN SELECT RAISE(ABORT,'protected memory record'); END;
CREATE TRIGGER memory_transition_keep BEFORE DELETE ON memory_transition
BEGIN SELECT RAISE(ABORT,'protected memory record'); END;
CREATE TRIGGER memory_service_receipts_fixed BEFORE UPDATE ON memory_service_receipts
BEGIN SELECT RAISE(ABORT,'protected memory record'); END;
CREATE TRIGGER memory_service_receipts_keep BEFORE DELETE ON memory_service_receipts
BEGIN SELECT RAISE(ABORT,'protected memory record'); END;
CREATE TRIGGER memory_binding_handles_fixed BEFORE UPDATE ON memory_binding_handles
BEGIN SELECT RAISE(ABORT,'protected memory record'); END;
CREATE TRIGGER memory_proposals_fixed BEFORE UPDATE ON memory_proposals
BEGIN SELECT RAISE(ABORT,'protected memory record'); END;
CREATE TRIGGER memory_proposals_keep BEFORE DELETE ON memory_proposals
BEGIN SELECT RAISE(ABORT,'protected memory record'); END;
CREATE TRIGGER memory_candidates_fixed BEFORE UPDATE ON memory_candidates
BEGIN SELECT RAISE(ABORT,'protected memory record'); END;
CREATE TRIGGER memory_candidates_keep BEFORE DELETE ON memory_candidates
BEGIN SELECT RAISE(ABORT,'protected memory record'); END;
CREATE TRIGGER memory_reviews_fixed BEFORE UPDATE ON memory_reviews
BEGIN SELECT RAISE(ABORT,'protected memory record'); END;
CREATE TRIGGER memory_reviews_keep BEFORE DELETE ON memory_reviews
BEGIN SELECT RAISE(ABORT,'protected memory record'); END;
CREATE TRIGGER memory_revision_effects_keep BEFORE DELETE ON memory_revision_effects
BEGIN SELECT RAISE(ABORT,'protected memory record'); END;
CREATE TRIGGER memory_entries_keep BEFORE DELETE ON memory_entries
BEGIN SELECT RAISE(ABORT,'protected memory record'); END;
CREATE TRIGGER memory_candidate_data_fixed BEFORE UPDATE ON memory_candidate_data
BEGIN SELECT RAISE(ABORT,'protected memory record'); END;
CREATE TRIGGER memory_review_data_fixed BEFORE UPDATE ON memory_review_data
BEGIN SELECT RAISE(ABORT,'protected memory record'); END;
