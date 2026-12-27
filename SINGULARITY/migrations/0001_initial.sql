CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    checksum BLOB NOT NULL
        CHECK (length(checksum) = 32),
    applied_at INTEGER NOT NULL
);

CREATE TABLE agents (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL
        CHECK (role IN ('OWNER', 'AGENT')),
    token_hash BLOB NOT NULL UNIQUE
        CHECK (length(token_hash) = 32),
    status TEXT NOT NULL
        CHECK (status IN ('ACTIVE', 'DISABLED')),
    created_at INTEGER NOT NULL
);

CREATE TABLE resources (
    id TEXT PRIMARY KEY NOT NULL,
    type TEXT NOT NULL
        CHECK (type IN ('runtime', 'tool')),
    name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (type, name)
);

CREATE TABLE resource_installations (
    id TEXT PRIMARY KEY NOT NULL,

    resource_id TEXT NOT NULL
        REFERENCES resources(id)
        ON DELETE RESTRICT,

    claimed_version TEXT NOT NULL,

    architecture TEXT NOT NULL
        CHECK (
            architecture IN (
                'x86_64',
                'x86',
                'arm64',
                'unknown'
            )
        ),

    canonical_path TEXT NOT NULL,
    path_key TEXT NOT NULL,

    management_type TEXT NOT NULL
        CHECK (
            management_type IN (
                'MANAGED',
                'EXTERNAL'
            )
        ),

    baseline_hash BLOB NOT NULL
        CHECK (length(baseline_hash) = 32),

    hash_scope TEXT NOT NULL
        CHECK (hash_scope = 'ENTRYPOINT_ONLY'),

    metadata_version TEXT,

    registered_by TEXT NOT NULL
        REFERENCES agents(id)
        ON DELETE RESTRICT,

    registered_at INTEGER NOT NULL,

    lifecycle_status TEXT NOT NULL
        CHECK (
            lifecycle_status IN (
                'CURRENT',
                'SUPERSEDED',
                'RETIRED'
            )
        ),

    lifecycle_changed_at INTEGER NOT NULL,

    authorization_status TEXT NOT NULL
        CHECK (
            authorization_status IN (
                'UNAUTHORIZED',
                'AUTHORIZED',
                'REVOKED'
            )
        ),

    superseded_by TEXT
        REFERENCES resource_installations(id)
        ON DELETE RESTRICT
        DEFERRABLE INITIALLY DEFERRED,

    CHECK (
        (
            lifecycle_status = 'SUPERSEDED'
            AND superseded_by IS NOT NULL
        )
        OR
        (
            lifecycle_status <> 'SUPERSEDED'
            AND superseded_by IS NULL
        )
    ),

    CHECK (
        superseded_by IS NULL
        OR superseded_by <> id
    )
);

CREATE UNIQUE INDEX ux_current_installation_path
ON resource_installations(path_key)
WHERE lifecycle_status = 'CURRENT';

CREATE INDEX ix_installations_resource
ON resource_installations(
    resource_id,
    lifecycle_status,
    authorization_status
);

CREATE TABLE permissions (
    id TEXT PRIMARY KEY NOT NULL,

    agent_id TEXT NOT NULL
        REFERENCES agents(id)
        ON DELETE RESTRICT,

    capability TEXT NOT NULL
        CHECK (
            capability IN (
                'resource.resolve',
                'resource.register',
                'resource.authorize',
                'audit.read',
                'agent.manage'
            )
        ),

    scope TEXT NOT NULL,

    effect TEXT NOT NULL
        CHECK (effect IN ('ALLOW', 'DENY')),

    created_at INTEGER NOT NULL,

    UNIQUE (agent_id, capability, scope)
);

CREATE TABLE requests (
    id TEXT PRIMARY KEY NOT NULL,

    agent_id TEXT NOT NULL
        REFERENCES agents(id)
        ON DELETE RESTRICT,

    idempotency_key TEXT NOT NULL,

    payload_hash BLOB NOT NULL
        CHECK (length(payload_hash) = 32),

    payload TEXT NOT NULL
        CHECK (json_valid(payload)),

    decision TEXT NOT NULL
        CHECK (
            decision IN (
                'RESOLVED',
                'DENIED',
                'AMBIGUOUS_RESOURCE',
                'NO_COMPATIBLE_VERSION',
                'RESOURCE_UNAVAILABLE',
                'INTEGRITY_UNVERIFIED',
                'CONSTRAINT_CONFLICT',
                'INVALID_CONSTRAINT',
                'UNSUPPORTED_CONSTRAINT'
            )
        ),

    installation_id TEXT
        REFERENCES resource_installations(id)
        ON DELETE RESTRICT,

    decision_snapshot TEXT NOT NULL
        CHECK (json_valid(decision_snapshot)),

    policy_version INTEGER NOT NULL,

    policy_hash BLOB NOT NULL
        CHECK (length(policy_hash) = 32),

    checked_at INTEGER,

    created_at INTEGER NOT NULL,

    UNIQUE (agent_id, idempotency_key),

    CHECK (
        (
            decision = 'RESOLVED'
            AND installation_id IS NOT NULL
            AND checked_at IS NOT NULL
        )
        OR
        (
            decision <> 'RESOLVED'
            AND installation_id IS NULL
            AND checked_at IS NULL
        )
    )
);

CREATE TABLE audit_log (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,

    actor_id TEXT
        REFERENCES agents(id)
        ON DELETE RESTRICT,

    action TEXT NOT NULL,

    payload TEXT NOT NULL
        CHECK (json_valid(payload)),

    prev_hash BLOB NOT NULL
        CHECK (length(prev_hash) = 32),

    hash BLOB NOT NULL UNIQUE
        CHECK (length(hash) = 32),

    created_at INTEGER NOT NULL
);

CREATE TRIGGER audit_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(
        ABORT,
        'audit_log is append-only'
    );
END;

CREATE TRIGGER audit_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(
        ABORT,
        'audit_log is append-only'
    );
END;

CREATE TRIGGER requests_no_update
BEFORE UPDATE ON requests
BEGIN
    SELECT RAISE(
        ABORT,
        'completed requests are immutable'
    );
END;

CREATE TRIGGER requests_no_delete
BEFORE DELETE ON requests
BEGIN
    SELECT RAISE(
        ABORT,
        'completed requests are immutable'
    );
END;
