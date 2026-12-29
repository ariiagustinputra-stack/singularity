-- Applied only under the offline instance lock, inside BEGIN IMMEDIATE.
CREATE TABLE memory_catalog (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    owner TEXT NOT NULL REFERENCES agents(id),
    generation INTEGER NOT NULL CHECK(generation>=1),
    policy_epoch TEXT NOT NULL
) STRICT;
CREATE TABLE memory_projects (
    id TEXT PRIMARY KEY
) STRICT;
CREATE TABLE memory_bindings (
    actor TEXT NOT NULL REFERENCES agents(id),
    client TEXT NOT NULL,
    project TEXT NOT NULL REFERENCES memory_projects(id),
    delivery TEXT NOT NULL CHECK(json_valid(delivery)),
    actor_hash BLOB NOT NULL CHECK(length(actor_hash)=32),
    client_hash BLOB NOT NULL UNIQUE CHECK(length(client_hash)=32),
    PRIMARY KEY(actor,client,project)
) STRICT;
CREATE TABLE memory_spaces (
    id TEXT PRIMARY KEY,
    scope TEXT NOT NULL UNIQUE CHECK(json_valid(scope)),
    project TEXT REFERENCES memory_projects(id),
    actor TEXT REFERENCES agents(id),
    owner TEXT NOT NULL REFERENCES agents(id),
    policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=1),
    catalog_epoch INTEGER NOT NULL CHECK(catalog_epoch>=1)
) STRICT;
CREATE TABLE memory_sources (
    project TEXT NOT NULL REFERENCES memory_projects(id),
    source TEXT NOT NULL,
    PRIMARY KEY(project,source)
) STRICT;
CREATE TABLE memory_grants (
    actor TEXT NOT NULL,
    client TEXT NOT NULL,
    project TEXT NOT NULL,
    space TEXT NOT NULL REFERENCES memory_spaces(id),
    object_id TEXT NOT NULL,
    permission TEXT NOT NULL,
    effect TEXT NOT NULL CHECK(effect IN ('Allow','Deny')),
    expires INTEGER NOT NULL CHECK(expires>0),
    PRIMARY KEY(actor,client,project,space,object_id,permission,effect),
    FOREIGN KEY(actor,client,project) REFERENCES memory_bindings(actor,client,project) ON DELETE CASCADE
) STRICT;
CREATE INDEX memory_rules ON memory_grants(actor,space,expires);
CREATE TABLE memory_entries (
    id TEXT PRIMARY KEY,
    space TEXT NOT NULL REFERENCES memory_spaces(id),
    current_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('Proposed','Active','Archived','Revoked','Rejected','Purged')),
    expires INTEGER NOT NULL,
    UNIQUE(id,space),
    FOREIGN KEY(id,current_id) REFERENCES memory_revisions(entry,id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX memory_visibility ON memory_entries(space,status,expires);
CREATE TABLE memory_revisions (
    id TEXT PRIMARY KEY,
    entry TEXT NOT NULL REFERENCES memory_entries(id),
    ordinal INTEGER NOT NULL CHECK(ordinal>0),
    parent TEXT,
    author TEXT NOT NULL REFERENCES agents(id),
    recorded INTEGER NOT NULL,
    metadata TEXT NOT NULL CHECK(json_valid(metadata)),
    UNIQUE(entry,id), UNIQUE(entry,ordinal),
    CHECK((ordinal=1 AND parent IS NULL) OR (ordinal>1 AND parent IS NOT NULL AND parent<>id)),
    FOREIGN KEY(entry,parent) REFERENCES memory_revisions(entry,id)
) STRICT;
CREATE INDEX memory_chronology ON memory_revisions(entry,recorded);
CREATE TABLE memory_content (
    revision TEXT PRIMARY KEY REFERENCES memory_revisions(id),
    body TEXT NOT NULL CHECK(length(CAST(body AS BLOB)) BETWEEN 1 AND 65536)
) STRICT;
CREATE TABLE memory_receipts (
    actor TEXT NOT NULL REFERENCES agents(id),
    space TEXT NOT NULL,
    operation TEXT NOT NULL,
    retry_key TEXT NOT NULL,
    digest BLOB NOT NULL CHECK(length(digest)=32),
    entry TEXT NOT NULL,
    revision TEXT NOT NULL,
    PRIMARY KEY(actor,space,operation,retry_key),
    FOREIGN KEY(entry,space) REFERENCES memory_entries(id,space),
    FOREIGN KEY(entry,revision) REFERENCES memory_revisions(entry,id)
) STRICT;
CREATE TABLE memory_tombstones (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('binding','permission','source','Revoked','Purged')),
    generation INTEGER NOT NULL CHECK(generation>0),
    recorded INTEGER NOT NULL
) STRICT;
CREATE TRIGGER memory_revision_fixed BEFORE UPDATE ON memory_revisions BEGIN SELECT RAISE(ABORT,'immutable revision'); END;
CREATE TRIGGER memory_revision_keep BEFORE DELETE ON memory_revisions BEGIN SELECT RAISE(ABORT,'immutable revision'); END;
CREATE TRIGGER memory_body_fixed BEFORE UPDATE ON memory_content BEGIN SELECT RAISE(ABORT,'immutable body'); END;
CREATE TRIGGER memory_body_guard BEFORE DELETE ON memory_content WHEN NOT EXISTS (
    SELECT 1 FROM memory_entries e JOIN memory_revisions r ON r.entry=e.id
    WHERE r.id=OLD.revision AND e.status='Purged'
) BEGIN SELECT RAISE(ABORT,'purge required'); END;
CREATE TRIGGER memory_receipt_fixed BEFORE UPDATE ON memory_receipts BEGIN SELECT RAISE(ABORT,'immutable receipt'); END;
CREATE TRIGGER memory_receipt_keep BEFORE DELETE ON memory_receipts BEGIN SELECT RAISE(ABORT,'immutable receipt'); END;
CREATE TRIGGER memory_marker_fixed BEFORE UPDATE ON memory_tombstones BEGIN SELECT RAISE(ABORT,'immutable marker'); END;
CREATE TRIGGER memory_marker_keep BEFORE DELETE ON memory_tombstones BEGIN SELECT RAISE(ABORT,'immutable marker'); END;
