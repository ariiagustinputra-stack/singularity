use rusqlite::{params, Connection};
use singularity::audit::{append_audit_in_tx, verify_audit_chain};
use singularity::authentication::{authenticate_token, AgentRole, SecretToken};
use singularity::authorization::{is_permitted, Capability, PermissionEffect};
use singularity::config::{now_unix_ms, AppConfig, PROTOCOL_VERSION};
use singularity::database::{
    apply_or_verify_migrations, bootstrap_owner, disable_agent, list_application_tables,
    open_and_verify_database, open_reader_connection, open_writer_connection, register_agent,
    rotate_agent_token, set_permission, WriterHandle, EXPECTED_APP_TABLES,
};
use singularity::gateway::{build_router, AppState};
use singularity::integrity::{
    compare_claimed_and_metadata, compute_file_sha256, Architecture, MetadataComparison,
};
use singularity::platform::{
    canonicalize_installation_path, validate_windows_path_syntax, InstanceMutex,
};
use singularity::registry::{
    authorize_installation_in_tx, register_installation_in_tx, revoke_installation_in_tx,
    ManagementType, RegisterInstallationInput,
};
use singularity::resolver::canonical::{
    hash_request_payload, parse_strict_json, to_canonical_json,
};
use singularity::resolver::version::{ParsedVersion, VersionConstraint, VersionError};
use singularity::resolver::{
    resolve_resource, Decision, InflightIdempotencyGuard, ResolutionConstraints, ResolutionRequest,
    ResolveApiResult, ResourceSelector,
};
use std::collections::BTreeSet;
use std::path::Path;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct TestHarness {
    _dir: TempDir,
    config: AppConfig,
    owner_id: String,
    owner_token: String,
}

impl TestHarness {
    fn new() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let config = AppConfig::new(dir.path().to_path_buf(), 0).expect("config");
        config.ensure_runtime_dirs().expect("runtime dirs");
        let (mut conn, _) = open_and_verify_database(&config.database_path()).expect("init db");
        let (owner_id, owner_tok) = bootstrap_owner(&mut conn, "owner").expect("bootstrap");
        let owner_token = owner_tok.expose_for_one_time_display().to_string();
        Self {
            _dir: dir,
            config,
            owner_id,
            owner_token,
        }
    }

    fn create_fake_tool(&self, rel: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = self.config.temp_dir().join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(&path, bytes).expect("write fixture");
        path
    }

    fn open_writer(&self) -> Connection {
        open_writer_connection(&self.config.database_path()).expect("writer")
    }

    fn open_reader(&self) -> Connection {
        open_reader_connection(&self.config.database_path()).expect("reader")
    }

    fn spawn_writer(&self) -> (WriterHandle, std::thread::JoinHandle<()>) {
        let conn = self.open_writer();
        WriterHandle::spawn(conn, self.config.database_path(), 64).expect("spawn writer")
    }

    fn make_agent(&self, name: &str) -> (String, String) {
        let mut conn = self.open_writer();
        let (id, tok) = register_agent(&mut conn, &self.owner_id, name, AgentRole::Agent)
            .expect("register agent");
        (id, tok.expose_for_one_time_display().to_string())
    }

    fn grant(&self, agent: &str, cap: Capability, scope: &str, effect: PermissionEffect) {
        let mut conn = self.open_writer();
        set_permission(&mut conn, &self.owner_id, agent, cap, scope, effect)
            .expect("set permission");
    }

    fn register_tool(
        &self,
        res_type: &str,
        name: &str,
        version: &str,
        path: &Path,
        mgmt: ManagementType,
    ) -> String {
        let canon = canonicalize_installation_path(&path.to_string_lossy()).expect("canon");
        let (hash, _) = compute_file_sha256(&canon.os_path).expect("hash");
        let mut conn = self.open_writer();
        let outcome = register_installation_in_tx(
            &mut conn,
            RegisterInstallationInput {
                actor_id: self.owner_id.clone(),
                resource_type: res_type.to_string(),
                resource_name: name.to_string(),
                claimed_version: version.to_string(),
                architecture: Architecture::X86_64,
                canonical_path: canon.canonical_path,
                path_key: canon.path_key,
                management_type: mgmt,
                baseline_hash: hash,
                metadata_version: None,
                metadata_status: "UNAVAILABLE_NOT_A_PE_FILE".to_string(),
                file_identity_note: canon.file_identity_note,
            },
        )
        .expect("register");
        outcome.installation_id
    }

    fn authorize(&self, inst_id: &str) {
        let mut conn = self.open_writer();
        authorize_installation_in_tx(&mut conn, &self.owner_id, inst_id).expect("authorize");
    }

    fn revoke(&self, inst_id: &str) {
        let mut conn = self.open_writer();
        revoke_installation_in_tx(&mut conn, &self.owner_id, inst_id).expect("revoke");
    }
}

async fn http_call_with_host(
    port: u16,
    host_header: &str,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let payload = body.unwrap_or("");
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if !payload.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);
    stream.write_all(req.as_bytes()).await.expect("write");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body_part) = text.split_once("\r\n\r\n").expect("http split");
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("status");
    (status, body_part.to_string())
}

async fn http_call(
    port: u16,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let host = format!("127.0.0.1:{port}");
    http_call_with_host(port, &host, method, path, bearer, body).await
}

#[test]
fn db_001_to_db_005_schema_reader_and_migration() {
    let h = TestHarness::new();
    let reader = h.open_reader();

    // DB-001: Exactly 7 application tables.
    let actual = list_application_tables(&reader).expect("tables");
    let expected: BTreeSet<String> = EXPECTED_APP_TABLES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert_eq!(actual, expected);

    // DB-002: Foreign keys enforced.
    let fk: i64 = reader
        .query_row("PRAGMA foreign_keys;", [], |r| r.get(0))
        .expect("fk pragma");
    assert_eq!(fk, 1);

    // DB-003: Reader cannot mutate.
    let err = reader.execute(
        "INSERT INTO resources (id, type, name, created_at) VALUES ('x', 'tool', 'bad', 1)",
        [],
    );
    assert!(err.is_err());

    // DB-005: Migration checksum mismatch refuses startup.
    {
        let writer = h.open_writer();
        writer
            .execute(
                "UPDATE schema_migrations SET checksum = zeroblob(32) WHERE version = 1",
                [],
            )
            .expect("corrupt checksum");
    }
    let mut writer2 = h.open_writer();
    assert!(apply_or_verify_migrations(&mut writer2).is_err());
}

#[test]
fn aud_001_to_aud_007_append_only_and_hash_chain() {
    let h = TestHarness::new();
    let conn = h.open_writer();

    // AUD-003: Initial bootstrap audit chain is valid.
    let rep = verify_audit_chain(&conn).expect("valid chain");
    assert!(rep.entries_checked >= 1);

    // AUD-001: UPDATE blocked by trigger.
    let upd = conn.execute(
        "UPDATE audit_log SET action = 'tampered' WHERE sequence = 1",
        [],
    );
    assert!(upd.is_err());

    // AUD-002: DELETE blocked by trigger.
    let del = conn.execute("DELETE FROM audit_log WHERE sequence = 1", []);
    assert!(del.is_err());

    // AUD-004: Drop trigger externally to simulate tampering -> verify detects mismatch.
    conn.execute_batch("DROP TRIGGER audit_no_update;")
        .expect("drop trigger");
    conn.execute(
        "UPDATE audit_log SET action = 'tampered' WHERE sequence = 1",
        [],
    )
    .expect("tamper");
    assert!(verify_audit_chain(&conn).is_err());
}

#[test]
fn db_007_audit_failure_rolls_back_mutation() {
    let h = TestHarness::new();
    let mut conn = h.open_writer();
    let tx = conn.transaction().expect("tx");
    tx.execute(
        "INSERT INTO resources (id, type, name, created_at) VALUES (?1, 'tool', 'rollback-test', ?2)",
        params![singularity::config::new_uuid_v4(), now_unix_ms()],
    )
    .expect("insert resource");
    let res = append_audit_in_tx(
        &tx,
        Some("non-existent-actor"),
        "tool.test",
        &serde_json::json!({}),
        now_unix_ms(),
    );
    assert!(res.is_err());
    drop(tx);

    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM resources WHERE name = 'rollback-test'",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(count, 0);
}

#[test]
fn auth_004_006_007_010_011_and_hardened_tokens() {
    let h = TestHarness::new();
    let (agent_id, old_tok) = h.make_agent("kilo");

    // Token validation rejects embedded whitespace/CRLF injection.
    assert!(SecretToken::from_raw(format!("{old_tok}\r\nX-Injected: 1")).is_err());
    assert!(SecretToken::from_raw("short".to_string()).is_err());

    // AUTH-006: Default DENY.
    let reader = h.open_reader();
    let agent = authenticate_token(&reader, &SecretToken::from_raw(old_tok.clone()).unwrap())
        .expect("auth");
    assert!(!is_permitted(
        &reader,
        &agent,
        Capability::ResourceResolve,
        "runtime:python"
    )
    .unwrap());

    // AUTH-007: DENY overrides ALLOW.
    h.grant(
        &agent_id,
        Capability::ResourceResolve,
        "*",
        PermissionEffect::Allow,
    );
    assert!(is_permitted(
        &reader,
        &agent,
        Capability::ResourceResolve,
        "runtime:python"
    )
    .unwrap());
    h.grant(
        &agent_id,
        Capability::ResourceResolve,
        "runtime:python",
        PermissionEffect::Deny,
    );
    assert!(!is_permitted(
        &reader,
        &agent,
        Capability::ResourceResolve,
        "runtime:python"
    )
    .unwrap());

    // AUTH-010: Raw token never stored in DB or audit.
    let dumped: String = reader
        .query_row(
            "SELECT group_concat(payload, ' ') FROM audit_log",
            [],
            |r| r.get(0),
        )
        .unwrap_or_default();
    assert!(!dumped.contains(&old_tok));
    assert!(!dumped.contains(&h.owner_token));

    // AUTH-011: Old token invalid after rotation.
    let mut writer = h.open_writer();
    let (_, new_tok_secret) =
        rotate_agent_token(&mut writer, &h.owner_id, &agent_id).expect("rotate");
    let new_tok = new_tok_secret.expose_for_one_time_display().to_string();
    assert!(authenticate_token(&reader, &SecretToken::from_raw(old_tok).unwrap()).is_err());
    assert!(authenticate_token(&reader, &SecretToken::from_raw(new_tok.clone()).unwrap()).is_ok());

    // AUTH-004: Disabled agent rejected even with valid token.
    disable_agent(&mut writer, &h.owner_id, &agent_id).expect("disable");
    assert!(authenticate_token(&reader, &SecretToken::from_raw(new_tok).unwrap()).is_err());
}

#[test]
fn reg_001_to_reg_012_lifecycle_and_supersession() {
    let h = TestHarness::new();
    let file = h.create_fake_tool("py/python.exe", b"binary-v1");
    let id1 = h.register_tool(
        "runtime",
        "python",
        "3.12.4",
        &file,
        ManagementType::Managed,
    );

    let reader = h.open_reader();
    let (lc, auth): (String, String) = reader
        .query_row(
            "SELECT lifecycle_status, authorization_status FROM resource_installations WHERE id = ?1",
            params![id1],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(lc, "CURRENT");
    assert_eq!(auth, "UNAUTHORIZED");

    // REG-011: Identical re-registration returns same ID.
    let id1_dup = h.register_tool(
        "runtime",
        "python",
        "3.12.4",
        &file,
        ManagementType::Managed,
    );
    assert_eq!(id1, id1_dup);

    h.authorize(&id1);

    // REG-008 & REG-009: Different baseline supersedes old record without inheriting authorization.
    std::fs::write(&file, b"binary-v2").expect("overwrite");
    let id2 = h.register_tool(
        "runtime",
        "python",
        "3.12.10",
        &file,
        ManagementType::Managed,
    );
    assert_ne!(id1, id2);

    let (old_lc, old_sup, old_auth): (String, Option<String>, String) = reader
        .query_row(
            "SELECT lifecycle_status, superseded_by, authorization_status FROM resource_installations WHERE id = ?1",
            params![id1],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(old_lc, "SUPERSEDED");
    assert_eq!(old_sup.as_deref(), Some(id2.as_str()));
    assert_eq!(old_auth, "AUTHORIZED");

    let (new_lc, new_auth): (String, String) = reader
        .query_row(
            "SELECT lifecycle_status, authorization_status FROM resource_installations WHERE id = ?1",
            params![id2],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(new_lc, "CURRENT");
    assert_eq!(new_auth, "UNAUTHORIZED");
}

#[test]
fn res_001_to_res_015_version_and_path_hardening_checks() {
    // RES-002: Numeric comparison 3.12.10 > 3.12.4.
    let v10 = ParsedVersion::parse("3.12.10").unwrap();
    let v4 = ParsedVersion::parse("3.12.4").unwrap();
    assert!(v10 > v4);

    // Leading zeros rejected as ambiguous.
    assert!(matches!(
        ParsedVersion::parse("03.12.10"),
        Err(VersionError::Invalid(_))
    ));
    assert!(ParsedVersion::parse("3.0.0").is_ok());

    // RES-001 & RES-003.
    let vc = VersionConstraint::parse(">=3.12,<3.13").unwrap();
    assert!(vc.matches(&v10));
    assert!(!vc.matches(&ParsedVersion::parse("3.13.0").unwrap()));

    // RES-005: Prerelease rejected unless explicitly allowed.
    assert!(!vc.matches(&ParsedVersion::parse("3.12.11-rc.1").unwrap()));
    let pre_vc = VersionConstraint::parse(">=3.12.0-alpha.1,<3.13").unwrap();
    assert!(pre_vc.matches(&ParsedVersion::parse("3.12.11-rc.1").unwrap()));

    // RES-013, RES-014, RES-015.
    assert!(matches!(
        VersionConstraint::parse(">=3.13,<3.12"),
        Err(VersionError::Conflict(_))
    ));
    assert!(matches!(
        VersionConstraint::parse("3.12"),
        Err(VersionError::Invalid(_))
    ));
    assert!(matches!(
        VersionConstraint::parse("^3.12.0"),
        Err(VersionError::Unsupported(_))
    ));

    // INT-005 / INT-006.
    assert_eq!(
        compare_claimed_and_metadata("3.12.10", None),
        MetadataComparison::Unavailable
    );
    assert_eq!(
        compare_claimed_and_metadata("3.12.10", Some("3.11.9.0")),
        MetadataComparison::Conflict
    );

    // INT-008: Windows path hardening checks.
    assert!(validate_windows_path_syntax(r"relative\python.exe").is_err());
    assert!(validate_windows_path_syntax(r"\\server\share\python.exe").is_err());
    assert!(validate_windows_path_syntax(r"\\.\pipe\something").is_err());
    assert!(validate_windows_path_syntax(r"C:\tools\..\python.exe").is_err());
    assert!(validate_windows_path_syntax(r"C:\tools\.\python.exe").is_err());
    assert!(validate_windows_path_syntax(r"C:\tools\python.exe:stream").is_err());
    assert!(validate_windows_path_syntax(r"C:\tools\python.exe.").is_err());
    assert!(validate_windows_path_syntax(r"C:\tools\python.exe ").is_err());
    assert!(validate_windows_path_syntax(r"C:\tools\CON.exe").is_err());
    assert!(validate_windows_path_syntax(r"D:\tools\python.exe").is_ok());

    // IDEM-002: Canonical JSON ignores key order and rejects duplicate keys.
    let a = parse_strict_json(br#"{"b":1,"a":[2,1]}"#).unwrap();
    let b = parse_strict_json(br#"{"a":[2,1],"b":1}"#).unwrap();
    assert_eq!(
        hash_request_payload(&to_canonical_json(&a)),
        hash_request_payload(&to_canonical_json(&b))
    );
    assert!(parse_strict_json(br#"{"a":1,"a":2}"#).is_err());
}

#[tokio::test]
async fn full_resolution_ambiguity_replay_host_guard_and_concurrency() {
    let h = TestHarness::new();
    let (writer, writer_join) = h.spawn_writer();
    let state = AppState::new(h.config.database_path(), writer.clone(), &h.config);
    state.mark_ready();
    let app = build_router(state, h.config.max_body_bytes);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // DNS rebinding guard: reject non-loopback Host headers.
    let (st_host, _) =
        http_call_with_host(port, "evil.example:47891", "GET", "/health", None, None).await;
    assert_eq!(st_host, 403);
    for bad in [
        "[::1].evil",
        "localhost:bad",
        "localhost:65536",
        "localhost\r\nHost: localhost",
    ] {
        let (status, _) = http_call_with_host(port, bad, "GET", "/health", None, None).await;
        assert_eq!(status, 403);
    }

    // RUN-004: Health minimal response.
    let (st, health_body) = http_call(port, "GET", "/health", None, None).await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&health_body).unwrap(),
        serde_json::json!({"status": "ok"})
    );

    // AUTH-001 & AUTH-002.
    let (st, _) = http_call(port, "GET", "/api/v1/resources", None, None).await;
    assert_eq!(st, 401);
    let (st, _) = http_call(
        port,
        "GET",
        "/api/v1/resources",
        Some("bad-token-000000000000000000000000000"),
        None,
    )
    .await;
    assert_eq!(st, 401);

    let (agent_id, agent_tok) = h.make_agent("test-agent");
    h.grant(
        &agent_id,
        Capability::ResourceResolve,
        "runtime:python",
        PermissionEffect::Allow,
    );

    let f1 = h.create_fake_tool("p1/python.exe", b"same-bytes");
    let f2 = h.create_fake_tool("p2/python.exe", b"same-bytes");
    let id1 = h.register_tool("runtime", "python", "3.12.10", &f1, ManagementType::Managed);
    let id2 = h.register_tool("runtime", "python", "3.12.10", &f2, ManagementType::Managed);
    h.authorize(&id1);
    h.authorize(&id2);

    // AUTH-008: Agent cannot read audit.
    let (st, _) = http_call(port, "GET", "/api/v1/audit", Some(&agent_tok), None).await;
    assert_eq!(st, 403);

    // RES-010: Ambiguous resource even with identical hash.
    let req_body = serde_json::json!({
        "protocol_version": PROTOCOL_VERSION,
        "idempotency_key": "amb-1",
        "resource": { "type": "runtime", "name": "python" },
        "constraints": { "version": ">=3.12,<3.13", "architecture": "x86_64", "capability": "execute" },
        "preferences": ["managed_first"],
        "reason": "test ambiguity"
    });
    let (st, body) = http_call(
        port,
        "POST",
        "/api/v1/resolve",
        Some(&agent_tok),
        Some(&req_body.to_string()),
    )
    .await;
    assert_eq!(st, 409);
    let val: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(val["decision"], "AMBIGUOUS_RESOURCE");

    // RES-011 + IDEM-009: Concurrent duplicate requests produce one final historical decision.
    let req_explicit = serde_json::json!({
        "protocol_version": PROTOCOL_VERSION,
        "idempotency_key": "exp-1",
        "resource": { "type": "runtime", "name": "python" },
        "constraints": { "version": ">=3.12,<3.13", "architecture": "x86_64", "capability": "execute", "installation_id": id1 },
        "preferences": ["managed_first"],
        "reason": "resolve explicitly"
    });
    let body_str = req_explicit.to_string();
    let (r1, r2) = tokio::join!(
        http_call(
            port,
            "POST",
            "/api/v1/resolve",
            Some(&agent_tok),
            Some(&body_str)
        ),
        http_call(
            port,
            "POST",
            "/api/v1/resolve",
            Some(&agent_tok),
            Some(&body_str)
        ),
    );
    assert_eq!(r1.0, 200);
    assert_eq!(r2.0, 200);
    let v1: serde_json::Value = serde_json::from_str(&r1.1).unwrap();
    let v2: serde_json::Value = serde_json::from_str(&r2.1).unwrap();
    assert_eq!(v1["request_id"], v2["request_id"]);
    assert_eq!(v1["checked_at"], v2["checked_at"]);

    let reader = h.open_reader();
    let dup_count: i64 = reader
        .query_row(
            "SELECT COUNT(*) FROM requests WHERE agent_id = ?1 AND idempotency_key = 'exp-1'",
            params![agent_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(dup_count, 1);

    // IDEM-003: Same key, different payload -> IDEMPOTENCY_CONFLICT.
    let mut conflict = req_explicit.clone();
    conflict["reason"] = serde_json::json!("different reason");
    let (st, _) = http_call(
        port,
        "POST",
        "/api/v1/resolve",
        Some(&agent_tok),
        Some(&conflict.to_string()),
    )
    .await;
    assert_eq!(st, 409);

    // IDEM-006: Replay after revocation does NOT return path.
    h.revoke(&id1);
    let (st, rev_body) = http_call(
        port,
        "POST",
        "/api/v1/resolve",
        Some(&agent_tok),
        Some(&body_str),
    )
    .await;
    assert_eq!(st, 200);
    let rev_val: serde_json::Value = serde_json::from_str(&rev_body).unwrap();
    assert_eq!(rev_val["replayed"], true);
    assert_eq!(rev_val["current_eligibility"], "DENIED");
    assert!(rev_val.get("path").is_none());

    // DB-009 & AUD-003: Audit chain valid.
    let report = verify_audit_chain(&reader).expect("chain valid");
    assert!(report.entries_checked >= 5);

    // INT-002: Tampered entrypoint rejected.
    std::fs::write(&f2, b"tampered-bytes").expect("tamper file");
    let req_tamper = ResolutionRequest {
        protocol_version: PROTOCOL_VERSION.to_string(),
        idempotency_key: "tamper-1".to_string(),
        resource: ResourceSelector {
            resource_type: "runtime".to_string(),
            name: "python".to_string(),
        },
        constraints: ResolutionConstraints {
            version: Some(">=3.12,<3.13".to_string()),
            architecture: Some("x86_64".to_string()),
            capability: "execute".to_string(),
            installation_id: Some(id2),
        },
        preferences: vec!["managed_first".to_string()],
        reason: "check tamper".to_string(),
    };
    let agent = authenticate_token(&reader, &SecretToken::from_raw(agent_tok).unwrap()).unwrap();
    let inflight = InflightIdempotencyGuard::default();
    let res = resolve_resource(
        &h.config.database_path(),
        &writer,
        &inflight,
        &agent,
        req_tamper,
    )
    .await
    .expect("resolve");
    assert!(matches!(res, ResolveApiResult::Rejected { .. }));

    // RUN-006: Single-instance lock prevents second instance.
    let guard1 = InstanceMutex::try_acquire(&h.config.root_dir).expect("first lock");
    assert!(InstanceMutex::try_acquire(&h.config.root_dir).is_err());
    drop(guard1);

    server.abort();
    let _ = server.await;
    drop(writer);
    tokio::task::spawn_blocking(move || writer_join.join().unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn auth_003_005_009_and_run_005_gateway_rbac_and_readiness() {
    let h = TestHarness::new();
    let (writer, writer_join) = h.spawn_writer();
    let state = AppState::new(h.config.database_path(), writer.clone(), &h.config);
    // Do NOT call mark_ready yet to verify RUN-005.
    let app = build_router(state.clone(), h.config.max_body_bytes);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // RUN-005: /health returns 503 while starting.
    let (st_starting, _) = http_call(port, "GET", "/health", None, None).await;
    assert_eq!(st_starting, 503);

    state.mark_ready();
    let (agent_id, agent_tok) = h.make_agent("unprivileged");
    let tool = h.create_fake_tool("rb/tool.exe", b"tool-bytes");
    let inst_id = h.register_tool("tool", "demo", "1.0.0", &tool, ManagementType::External);

    // AUTH-005: Agent lacking resource.resolve gets 403 on list & resolve.
    let (st_list_denied, _) =
        http_call(port, "GET", "/api/v1/resources", Some(&agent_tok), None).await;
    assert_eq!(st_list_denied, 403);
    let req_body = serde_json::json!({
        "protocol_version": PROTOCOL_VERSION,
        "idempotency_key": "no-perm-1",
        "resource": { "type": "tool", "name": "demo" },
        "constraints": { "capability": "execute" },
        "reason": "unauthorized test"
    });
    let (st_res_denied, _) = http_call(
        port,
        "POST",
        "/api/v1/resolve",
        Some(&agent_tok),
        Some(&req_body.to_string()),
    )
    .await;
    assert_eq!(st_res_denied, 403);

    // AUTH-009: Normal agent cannot register, authorize, or revoke installations.
    let reg_body = serde_json::json!({
        "type": "tool",
        "name": "forbidden",
        "claimed_version": "1.0.0",
        "path": tool.to_string_lossy(),
        "management_type": "EXTERNAL"
    });
    let (st_reg, _) = http_call(
        port,
        "POST",
        "/api/v1/installations",
        Some(&agent_tok),
        Some(&reg_body.to_string()),
    )
    .await;
    assert_eq!(st_reg, 403);
    let (st_authz, _) = http_call(
        port,
        "POST",
        &format!("/api/v1/installations/{inst_id}/authorize"),
        Some(&agent_tok),
        None,
    )
    .await;
    assert_eq!(st_authz, 403);
    let (st_rev, _) = http_call(
        port,
        "POST",
        &format!("/api/v1/installations/{inst_id}/revoke"),
        Some(&agent_tok),
        None,
    )
    .await;
    assert_eq!(st_rev, 403);

    // AUTH-003 & RES-016: Granted agent gets 200 and only sees permitted resources.
    let secret_tool = h.create_fake_tool("rb/secret.exe", b"secret-bytes");
    let secret_id = h.register_tool(
        "tool",
        "secret",
        "1.0.0",
        &secret_tool,
        ManagementType::External,
    );
    h.authorize(&inst_id);
    h.authorize(&secret_id);
    h.grant(
        &agent_id,
        Capability::ResourceResolve,
        "tool:demo",
        PermissionEffect::Allow,
    );

    let (st_ok, list_body) =
        http_call(port, "GET", "/api/v1/resources", Some(&agent_tok), None).await;
    assert_eq!(st_ok, 200);
    assert!(list_body.contains("demo"));
    assert!(!list_body.contains("secret"));
    drop(state);

    server.abort();
    let _ = server.await;
    drop(writer);
    tokio::task::spawn_blocking(move || writer_join.join().unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn reg_003_005_006_010_012_int_003_012_and_idem_001_004_007_008() {
    let h = TestHarness::new();
    let (writer, writer_join) = h.spawn_writer();
    let inflight = InflightIdempotencyGuard::default();
    let (agent_id, agent_tok) = h.make_agent("lifecycle-agent");
    h.grant(
        &agent_id,
        Capability::ResourceResolve,
        "runtime:python",
        PermissionEffect::Allow,
    );

    let f_a = h.create_fake_tool("lc/a/python.exe", b"v1-bytes-a");
    let f_b = h.create_fake_tool("lc/b/python.exe", b"v1-bytes-b");
    let id_a = h.register_tool("runtime", "python", "3.12.5", &f_a, ManagementType::Managed);
    // REG-006: Same claimed_version allowed on two distinct paths.
    let id_b = h.register_tool(
        "runtime",
        "python",
        "3.12.5",
        &f_b,
        ManagementType::External,
    );
    assert_ne!(id_a, id_b);

    let reader = h.open_reader();
    let agent = authenticate_token(&reader, &SecretToken::from_raw(agent_tok).unwrap()).unwrap();

    // REG-003 & RES-012: UNAUTHORIZED installation excluded even when explicitly requested.
    let req_unauth = ResolutionRequest {
        protocol_version: PROTOCOL_VERSION.to_string(),
        idempotency_key: "lc-unauth".to_string(),
        resource: ResourceSelector {
            resource_type: "runtime".to_string(),
            name: "python".to_string(),
        },
        constraints: ResolutionConstraints {
            version: None,
            architecture: None,
            capability: "execute".to_string(),
            installation_id: Some(id_a.clone()),
        },
        preferences: vec![],
        reason: "should fail unauthorized".to_string(),
    };
    let res_unauth = resolve_resource(
        &h.config.database_path(),
        &writer,
        &inflight,
        &agent,
        req_unauth,
    )
    .await
    .expect("resolve");
    assert!(matches!(
        res_unauth,
        ResolveApiResult::Rejected { http_status: 404, ref body } if body.decision == "RESOURCE_UNAVAILABLE"
    ));

    // Authorize id_a, resolve with idempotency key (INT-012, RES-018, DB-008).
    h.authorize(&id_a);
    let req_ok = ResolutionRequest {
        protocol_version: PROTOCOL_VERSION.to_string(),
        idempotency_key: "lc-ok-1".to_string(),
        resource: ResourceSelector {
            resource_type: "runtime".to_string(),
            name: "python".to_string(),
        },
        constraints: ResolutionConstraints {
            version: Some(">=3.12,<3.13".to_string()),
            architecture: Some("x86_64".to_string()),
            capability: "execute".to_string(),
            installation_id: Some(id_a.clone()),
        },
        preferences: vec!["managed_first".to_string()],
        reason: "authorized resolve".to_string(),
    };
    let first = resolve_resource(
        &h.config.database_path(),
        &writer,
        &inflight,
        &agent,
        req_ok.clone(),
    )
    .await
    .expect("first resolve");
    let (req_id_1, checked_at_1) = match first {
        ResolveApiResult::Resolved(r) => {
            assert!(!r.replayed);
            assert_eq!(r.evidence.hash_scope, "ENTRYPOINT_ONLY");
            assert_eq!(r.evidence.baseline_result, "MATCH");
            assert_eq!(r.evidence.baseline_hash, r.evidence.observed_hash);
            (r.request_id, r.checked_at)
        }
        other => panic!("expected RESOLVED, got {other:?}"),
    };

    // IDEM-001 & IDEM-004: Replay preserves request_id and checked_at.
    let held = std::fs::File::open(&f_a).unwrap();
    std::fs::rename(&f_a, f_a.with_extension("held")).unwrap();
    let second = resolve_resource(
        &h.config.database_path(),
        &writer,
        &inflight,
        &agent,
        req_ok.clone(),
    )
    .await
    .expect("second resolve");
    match second {
        ResolveApiResult::Resolved(r) => {
            assert!(r.replayed);
            assert_eq!(r.request_id, req_id_1);
            assert_eq!(r.checked_at, checked_at_1);
        }
        other => panic!("expected replayed RESOLVED, got {other:?}"),
    }

    drop(held);
    std::fs::rename(f_a.with_extension("held"), &f_a).unwrap();
    // RES-018: Decision snapshot persisted in requests table.
    let snap_str: String = reader
        .query_row(
            "SELECT decision_snapshot FROM requests WHERE id = ?1",
            params![req_id_1],
            |r| r.get(0),
        )
        .unwrap();
    assert!(snap_str.contains("selection_reason"));
    assert!(snap_str.contains("policy_hash"));
    assert!(snap_str.contains("ENTRYPOINT_ONLY"));

    // DB-010: requests table rejects UPDATE and DELETE.
    {
        let w = h.open_writer();
        assert!(w
            .execute(
                "UPDATE requests SET decision = 'DENIED' WHERE id = ?1",
                params![req_id_1]
            )
            .is_err());
        assert!(w
            .execute("DELETE FROM requests WHERE id = ?1", params![req_id_1])
            .is_err());
    }

    // IDEM-007: Replay after permission revocation hides path.
    {
        let mut w = h.open_writer();
        singularity::database::revoke_permission(
            &mut w,
            &h.owner_id,
            &agent_id,
            Capability::ResourceResolve,
            "runtime:python",
        )
        .expect("revoke perm");
    }
    let replay_no_perm = resolve_resource(
        &h.config.database_path(),
        &writer,
        &inflight,
        &agent,
        req_ok.clone(),
    )
    .await
    .expect("replay no perm");
    assert!(matches!(
        replay_no_perm,
        ResolveApiResult::ReplayDenied(ref d) if d.reason == "PERMISSION_DENIED" && d.replayed
    ));

    // Re-grant permission, then supersede id_a -> REG-010, REG-012, IDEM-008.
    h.grant(
        &agent_id,
        Capability::ResourceResolve,
        "runtime:python",
        PermissionEffect::Allow,
    );
    let old_hash: Vec<u8> = reader
        .query_row(
            "SELECT baseline_hash FROM resource_installations WHERE id = ?1",
            params![id_a],
            |r| r.get(0),
        )
        .unwrap();
    std::fs::write(&f_a, b"v2-bytes-new").expect("overwrite");
    let _id_a2 = h.register_tool("runtime", "python", "3.12.9", &f_a, ManagementType::Managed);

    // REG-010 & REG-012: Historical request still points to id_a and baseline_hash is unchanged.
    let hist_inst: String = reader
        .query_row(
            "SELECT installation_id FROM requests WHERE id = ?1",
            params![req_id_1],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(hist_inst, id_a);
    let old_hash_after: Vec<u8> = reader
        .query_row(
            "SELECT baseline_hash FROM resource_installations WHERE id = ?1",
            params![id_a],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(old_hash, old_hash_after);

    // IDEM-008: Replay after supersession denies path disclosure.
    let replay_sup = resolve_resource(
        &h.config.database_path(),
        &writer,
        &inflight,
        &agent,
        req_ok,
    )
    .await
    .expect("replay superseded");
    assert!(matches!(
        replay_sup,
        ResolveApiResult::ReplayDenied(ref d) if d.reason == "INSTALLATION_SUPERSEDED" && d.replayed
    ));

    // REG-005 & INT-003: Authorize id_b, remove file -> RESOURCE_UNAVAILABLE; revoke -> RESOURCE_UNAVAILABLE.
    h.authorize(&id_b);
    std::fs::remove_file(&f_b).expect("remove");
    let req_missing = ResolutionRequest {
        protocol_version: PROTOCOL_VERSION.to_string(),
        idempotency_key: "lc-missing".to_string(),
        resource: ResourceSelector {
            resource_type: "runtime".to_string(),
            name: "python".to_string(),
        },
        constraints: ResolutionConstraints {
            version: None,
            architecture: None,
            capability: "execute".to_string(),
            installation_id: Some(id_b.clone()),
        },
        preferences: vec![],
        reason: "missing file".to_string(),
    };
    let res_missing = resolve_resource(
        &h.config.database_path(),
        &writer,
        &inflight,
        &agent,
        req_missing,
    )
    .await
    .expect("missing");
    assert!(matches!(
        res_missing,
        ResolveApiResult::Rejected { http_status: 404, ref body } if body.decision == "RESOURCE_UNAVAILABLE"
    ));

    h.revoke(&id_b);
    let req_rev = ResolutionRequest {
        protocol_version: PROTOCOL_VERSION.to_string(),
        idempotency_key: "lc-revoked".to_string(),
        resource: ResourceSelector {
            resource_type: "runtime".to_string(),
            name: "python".to_string(),
        },
        constraints: ResolutionConstraints {
            version: None,
            architecture: None,
            capability: "execute".to_string(),
            installation_id: Some(id_b),
        },
        preferences: vec![],
        reason: "revoked check".to_string(),
    };
    let res_rev = resolve_resource(
        &h.config.database_path(),
        &writer,
        &inflight,
        &agent,
        req_rev,
    )
    .await
    .expect("revoked");
    assert!(matches!(
        res_rev,
        ResolveApiResult::Rejected { http_status: 404, ref body } if body.decision == "RESOURCE_UNAVAILABLE"
    ));

    // DB-006 & AUD-007: Permission & lifecycle actions present in audit log.
    let audit_actions: String = reader
        .query_row("SELECT group_concat(action, ',') FROM audit_log", [], |r| {
            r.get(0)
        })
        .unwrap_or_default();
    assert!(audit_actions.contains("permission.granted"));
    assert!(audit_actions.contains("permission.revoked"));
    assert!(audit_actions.contains("installation.authorized"));
    assert!(audit_actions.contains("installation.revoked"));
    assert!(audit_actions.contains("resolution.decided"));

    drop(writer);
    tokio::task::spawn_blocking(move || writer_join.join().unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn res_004_006_007_008_009_017_ranking_and_ambiguity() {
    let h = TestHarness::new();
    let (writer, writer_join) = h.spawn_writer();
    let inflight = InflightIdempotencyGuard::default();
    let (agent_id, agent_tok) = h.make_agent("ranker");
    h.grant(
        &agent_id,
        Capability::ResourceResolve,
        "tool:rank",
        PermissionEffect::Allow,
    );

    let f_pre = h.create_fake_tool("rk/pre.exe", b"pre-bytes");
    let f_ext = h.create_fake_tool("rk/ext.exe", b"ext-bytes");
    let f_man = h.create_fake_tool("rk/man.exe", b"man-bytes");
    let f_tie = h.create_fake_tool("rk/tie.exe", b"tie-diff-bytes");

    let id_pre = h.register_tool(
        "tool",
        "rank",
        "2.0.0-rc.1",
        &f_pre,
        ManagementType::Managed,
    );
    let id_ext = h.register_tool("tool", "rank", "1.5.0", &f_ext, ManagementType::External);
    let id_man = h.register_tool("tool", "rank", "1.5.0", &f_man, ManagementType::Managed);
    h.authorize(&id_pre);
    h.authorize(&id_ext);
    h.authorize(&id_man);

    let reader = h.open_reader();
    let agent = authenticate_token(&reader, &SecretToken::from_raw(agent_tok).unwrap()).unwrap();

    // RES-004: Wrong architecture rejected.
    let req_arch = ResolutionRequest {
        protocol_version: PROTOCOL_VERSION.to_string(),
        idempotency_key: "rk-arch".to_string(),
        resource: ResourceSelector {
            resource_type: "tool".to_string(),
            name: "rank".to_string(),
        },
        constraints: ResolutionConstraints {
            version: None,
            architecture: Some("arm64".to_string()),
            capability: "execute".to_string(),
            installation_id: None,
        },
        preferences: vec![],
        reason: "arch mismatch".to_string(),
    };
    assert!(matches!(
        resolve_resource(&h.config.database_path(), &writer, &inflight, &agent, req_arch).await.unwrap(),
        ResolveApiResult::Rejected { ref body, .. } if body.decision == "NO_COMPATIBLE_VERSION"
    ));

    // RES-001: higher compatible version wins even when the lower one is preferred.
    let mut range_ids = Vec::new();
    for version in ["3.12.4", "3.12.10", "3.13.0"] {
        let file = h.create_fake_tool(&format!("rk/{version}.exe"), version.as_bytes());
        let kind = if version == "3.12.10" {
            ManagementType::External
        } else {
            ManagementType::Managed
        };
        let id = h.register_tool("tool", "rank", version, &file, kind);
        h.authorize(&id);
        range_ids.push(id);
    }
    let range = ResolutionRequest {
        protocol_version: PROTOCOL_VERSION.into(),
        idempotency_key: "rk-range".into(),
        resource: ResourceSelector {
            resource_type: "tool".into(),
            name: "rank".into(),
        },
        constraints: ResolutionConstraints {
            version: Some(">=3.12,<3.13".into()),
            architecture: None,
            capability: "execute".into(),
            installation_id: None,
        },
        preferences: vec!["managed_first".into()],
        reason: "version range".into(),
    };
    assert!(matches!(
        resolve_resource(&h.config.database_path(), &writer, &inflight, &agent, range).await.unwrap(),
        ResolveApiResult::Resolved(r) if r.claimed_version == "3.12.10"
    ));

    for id in range_ids {
        h.revoke(&id);
    }
    // RES-006 & RES-007: Stable (1.5.0) ranks above prerelease (2.0.0-rc.1); external_first picks id_ext.
    let req_ext = ResolutionRequest {
        protocol_version: PROTOCOL_VERSION.to_string(),
        idempotency_key: "rk-ext".to_string(),
        resource: ResourceSelector {
            resource_type: "tool".to_string(),
            name: "rank".to_string(),
        },
        constraints: ResolutionConstraints {
            version: Some(">=1.0.0-alpha.1,<3.0.0".to_string()),
            architecture: Some("x86_64".to_string()),
            capability: "execute".to_string(),
            installation_id: None,
        },
        preferences: vec!["external_first".to_string()],
        reason: "external pref".to_string(),
    };
    match resolve_resource(
        &h.config.database_path(),
        &writer,
        &inflight,
        &agent,
        req_ext,
    )
    .await
    .unwrap()
    {
        ResolveApiResult::Resolved(r) => assert_eq!(r.installation_id, id_ext),
        other => panic!("expected id_ext, got {other:?}"),
    }

    // RES-008: Preference never overrides hard version constraint (1.6.0 Managed excluded by <1.6.0).
    let f_out = h.create_fake_tool("rk/out.exe", b"out-of-range-managed");
    let id_out = h.register_tool("tool", "rank", "1.6.0", &f_out, ManagementType::Managed);
    h.authorize(&id_out);
    let req_man = ResolutionRequest {
        protocol_version: PROTOCOL_VERSION.to_string(),
        idempotency_key: "rk-man".to_string(),
        resource: ResourceSelector {
            resource_type: "tool".to_string(),
            name: "rank".to_string(),
        },
        constraints: ResolutionConstraints {
            version: Some(">=1.5.0,<1.6.0".to_string()),
            architecture: Some("x86_64".to_string()),
            capability: "execute".to_string(),
            installation_id: None,
        },
        preferences: vec!["managed_first".to_string()],
        reason: "managed pref respects hard constraint".to_string(),
    };
    match resolve_resource(
        &h.config.database_path(),
        &writer,
        &inflight,
        &agent,
        req_man,
    )
    .await
    .unwrap()
    {
        ResolveApiResult::Resolved(r) => assert_eq!(r.installation_id, id_man),
        other => panic!("expected id_man, got {other:?}"),
    }

    // RES-017: Reversed DB insertion order produces identical deterministic winner (1.5.0 Managed).
    {
        let h_rev = TestHarness::new();
        let (w_rev, j_rev) = h_rev.spawn_writer();
        let (ag_rev_id, ag_rev_tok) = h_rev.make_agent("rev-ranker");
        h_rev.grant(
            &ag_rev_id,
            Capability::ResourceResolve,
            "tool:rank",
            PermissionEffect::Allow,
        );
        let rf_man = h_rev.create_fake_tool("rk/man.exe", b"man-bytes");
        let rf_ext = h_rev.create_fake_tool("rk/ext.exe", b"ext-bytes");
        let rf_pre = h_rev.create_fake_tool("rk/pre.exe", b"pre-bytes");
        let rid_man =
            h_rev.register_tool("tool", "rank", "1.5.0", &rf_man, ManagementType::Managed);
        let rid_ext =
            h_rev.register_tool("tool", "rank", "1.5.0", &rf_ext, ManagementType::External);
        let rid_pre = h_rev.register_tool(
            "tool",
            "rank",
            "2.0.0-rc.1",
            &rf_pre,
            ManagementType::Managed,
        );
        h_rev.authorize(&rid_man);
        h_rev.authorize(&rid_ext);
        h_rev.authorize(&rid_pre);
        let rr = h_rev.open_reader();
        let ra = authenticate_token(&rr, &SecretToken::from_raw(ag_rev_tok).unwrap()).unwrap();
        let rreq = ResolutionRequest {
            protocol_version: PROTOCOL_VERSION.to_string(),
            idempotency_key: "rk-rev-order".to_string(),
            resource: ResourceSelector {
                resource_type: "tool".to_string(),
                name: "rank".to_string(),
            },
            constraints: ResolutionConstraints {
                version: Some(">=1.0.0-alpha.1,<3.0.0".to_string()),
                architecture: Some("x86_64".to_string()),
                capability: "execute".to_string(),
                installation_id: None,
            },
            preferences: vec!["external_first".to_string()],
            reason: "order independence".to_string(),
        };
        match resolve_resource(
            &h_rev.config.database_path(),
            &w_rev,
            &InflightIdempotencyGuard::default(),
            &ra,
            rreq,
        )
        .await
        .unwrap()
        {
            ResolveApiResult::Resolved(r) => assert_eq!(r.installation_id, rid_ext),
            other => panic!("expected rid_ext, got {other:?}"),
        }
        drop(w_rev);
        let _ = j_rev.join();
    }

    // RES-009: Equal top rank with different hashes -> AMBIGUOUS_RESOURCE.
    let id_tie = h.register_tool("tool", "rank", "1.5.0", &f_tie, ManagementType::Managed);
    h.authorize(&id_tie);
    let req_tie = ResolutionRequest {
        protocol_version: PROTOCOL_VERSION.to_string(),
        idempotency_key: "rk-tie".to_string(),
        resource: ResourceSelector {
            resource_type: "tool".to_string(),
            name: "rank".to_string(),
        },
        constraints: ResolutionConstraints {
            version: Some(">=1.5.0,<1.6.0".to_string()),
            architecture: Some("x86_64".to_string()),
            capability: "execute".to_string(),
            installation_id: None,
        },
        preferences: vec!["managed_first".to_string()],
        reason: "tie check".to_string(),
    };
    assert!(matches!(
        resolve_resource(&h.config.database_path(), &writer, &inflight, &agent, req_tie).await.unwrap(),
        ResolveApiResult::Rejected { http_status: 409, ref body } if body.decision == "AMBIGUOUS_RESOURCE" && body.ambiguous_candidates.len() == 2
    ));

    drop(writer);
    tokio::task::spawn_blocking(move || writer_join.join().unwrap())
        .await
        .unwrap();
}

#[test]
fn aud_005_and_run_008_fail_closed_on_tampered_or_corrupt_db() {
    // AUD-005: open_and_verify_database refuses startup when audit chain is tampered.
    let h = TestHarness::new();
    {
        let conn = h.open_writer();
        let trigger: String = conn
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE name='audit_no_update'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute_batch("DROP TRIGGER audit_no_update;")
            .expect("drop");
        conn.execute(
            "UPDATE audit_log SET action = 'evil' WHERE sequence = 1",
            [],
        )
        .expect("tamper");
        conn.execute_batch(&trigger).unwrap();
    }
    let error = open_and_verify_database(&h.config.database_path())
        .err()
        .unwrap();
    assert!(error.0.contains("audit chain verification failed"));

    // RUN-008: Corrupt database file is refused and NOT overwritten/reset.
    let dir = TempDir::new().expect("tempdir");
    let corrupt_path = dir.path().join("singularity.sqlite3");
    let sentinel = b"definitely-not-a-valid-sqlite-database-file";
    std::fs::write(&corrupt_path, sentinel).expect("write corrupt");
    assert!(open_and_verify_database(&corrupt_path).is_err());
    let after = std::fs::read(&corrupt_path).expect("read back");
    assert_eq!(after.as_slice(), sentinel);

    // Extra DOS edge case: trailing space before dot.
    assert!(validate_windows_path_syntax(r"C:\tools\CON .exe").is_err());
}

#[test]
fn int_007_passive_pe_header_architecture_parse() {
    let h = TestHarness::new();
    // Minimal synthetic DOS + PE32+ (x86_64) header without resource section (never executed).
    let mut bytes = vec![0u8; 512];
    bytes[0] = b'M';
    bytes[1] = b'Z';
    bytes[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes()); // e_lfanew = 0x80
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // IMAGE_FILE_MACHINE_AMD64
    bytes[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
    bytes[0x94..0x96].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader = 240
    bytes[0x98..0x9A].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+ magic
    let pe_path = h.create_fake_tool("pe/synth_x64.exe", &bytes);
    let info =
        singularity::integrity::inspect_entrypoint_passive(&pe_path).expect("passive inspect");
    assert_eq!(info.architecture, Architecture::X86_64);
    assert!(info.metadata_version.is_none());
}

#[test]
fn startup_rejects_schema_drift() {
    for change in [
        "DROP TRIGGER audit_no_delete",
        "DROP INDEX ix_installations_resource",
        "CREATE TABLE sqliteXhidden(id INTEGER)",
        "DROP TRIGGER requests_no_update; CREATE TRIGGER requests_no_update BEFORE UPDATE ON requests BEGIN SELECT 1; END",
    ] {
        let h = TestHarness::new();
        let mut db = h.open_writer();
        db.execute_batch(change).expect("alter test schema");
        assert!(apply_or_verify_migrations(&mut db).is_err(), "{change}");
    }
}

#[tokio::test]
async fn deadline_covers_incomplete_registration_body() {
    use std::time::Duration;
    let h = TestHarness::new();
    let (writer, join) = h.spawn_writer();
    let mut state = AppState::new(h.config.database_path(), writer, &h.config);
    state.request_timeout = Duration::from_millis(150);
    state.mark_ready();
    let app = build_router(state, h.config.max_body_bytes);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(b"POST /api/v1/installations HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\nConnection: close\r\n\r\n{").await.unwrap();
    let mut buf = [0; 2048];
    let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(buf[..n].starts_with(b"HTTP/1.1 503"));
    drop(stream);
    task.abort();
    let _ = task.await;
    tokio::task::spawn_blocking(move || join.join().unwrap())
        .await
        .unwrap();
}

#[test]
fn revocation_between_hash_and_commit_prevents_stale_resolution() {
    use singularity::resolver::{
        commit_resolution_in_tx, CandidateFactExpectation, CommitResolutionInput,
        CommitResolutionOutcome,
    };
    let h = TestHarness::new();
    let (agent_id, _) = h.make_agent("race");
    h.grant(
        &agent_id,
        Capability::ResourceResolve,
        "runtime:python",
        PermissionEffect::Allow,
    );
    let file = h.create_fake_tool("race.exe", b"original");
    let id = h.register_tool("runtime", "python", "3.12", &file, ManagementType::External);
    h.authorize(&id);
    let (hash, _) = compute_file_sha256(&file).unwrap();
    let input = CommitResolutionInput {
        request_id: uuid::Uuid::new_v4().to_string(),
        agent_id,
        idempotency_key: "race".into(),
        payload_hash: [0; 32],
        canonical_payload: "{}".into(),
        resource_scope: "runtime:python".into(),
        decision: Decision::Resolved,
        installation_id: Some(id.clone()),
        checked_at: Some(now_unix_ms()),
        decision_snapshot: serde_json::json!({}),
        policy_version: 1,
        policy_hash: [0; 32],
        expected_candidate: Some(CandidateFactExpectation {
            installation_id: id.clone(),
            lifecycle_status: "CURRENT".into(),
            authorization_status: "AUTHORIZED".into(),
            baseline_hash: hash,
        }),
        audit_mismatch_events: vec![],
    };
    h.revoke(&id);
    let mut db = h.open_writer();
    assert!(matches!(
        commit_resolution_in_tx(&mut db, input.clone()).unwrap(),
        CommitResolutionOutcome::StateChangedRetry
    ));
    let count = || {
        h.open_reader()
            .query_row("SELECT count(*) FROM requests", [], |r| r.get::<_, i64>(0))
            .unwrap()
    };
    assert_eq!(count(), 0);
    h.authorize(&id);
    db.execute_batch("CREATE TEMP TRIGGER fail_decision BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'test audit failure'); END;").unwrap();
    assert!(commit_resolution_in_tx(&mut db, input.clone()).is_err());
    assert_eq!(count(), 0);
    db.execute_batch("DROP TRIGGER fail_decision").unwrap();
    assert!(matches!(
        commit_resolution_in_tx(&mut db, input).unwrap(),
        CommitResolutionOutcome::Committed
    ));
    assert_eq!(count(), 1);
    verify_audit_chain(&db).unwrap();
}

#[test]
fn migration_checksum_is_portable_and_legacy_rows_are_preserved() {
    use sha2::{Digest, Sha256};
    use singularity::database::{migration_0001_checksum, MIGRATION_0001_SQL};
    let lf = MIGRATION_0001_SQL.replace("\r\n", "\n");
    assert_eq!(
        hex::encode(migration_0001_checksum()),
        "2c24be8d9b60a8d0efd522f8a2a574a83671b4c168d0f035215d2af783e19d4e"
    );
    for sql in [&lf, &lf.replace('\n', "\r\n")] {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(sql).unwrap();
        let checksum = Sha256::digest(sql.as_bytes()).to_vec();
        db.execute(
            "INSERT INTO schema_migrations(version, checksum, applied_at) VALUES(1, ?1, 1)",
            [&checksum],
        )
        .unwrap();
        apply_or_verify_migrations(&mut db).unwrap();
        let stored: Vec<u8> = db
            .query_row("SELECT checksum FROM schema_migrations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, checksum);
    }
}

#[test]
fn agent_names_cannot_shadow_ids() {
    let h = TestHarness::new();
    let (id, token) = h.make_agent("original");
    let mut db = h.open_writer();
    assert!(register_agent(&mut db, &h.owner_id, &id, AgentRole::Agent).is_err());
    let (other, _) = h.make_agent("other");
    db.execute("UPDATE agents SET name=?1 WHERE id=?2", params![id, other])
        .unwrap();
    assert!(rotate_agent_token(&mut db, &h.owner_id, &id).is_err());
    assert!(disable_agent(&mut db, &h.owner_id, &id).is_err());
    assert!(set_permission(
        &mut db,
        &h.owner_id,
        &id,
        Capability::ResourceResolve,
        "*",
        PermissionEffect::Allow
    )
    .is_err());
    assert!(singularity::database::revoke_permission(
        &mut db,
        &h.owner_id,
        &id,
        Capability::ResourceResolve,
        "*"
    )
    .is_err());
    assert_eq!(
        authenticate_token(&db, &SecretToken::from_raw(token).unwrap())
            .unwrap()
            .id,
        id
    );
}

#[test]
fn audit_counter_detects_suffix_loss_and_refuses_invalid_append() {
    for change in [
        "DROP TRIGGER audit_no_delete; DELETE FROM audit_log WHERE sequence=(SELECT max(sequence) FROM audit_log)",
        "UPDATE sqlite_sequence SET seq=9223372036854775807 WHERE name='audit_log'",
        "UPDATE sqlite_sequence SET seq='broken' WHERE name='audit_log'",
    ] {
        let h = TestHarness::new();
        h.make_agent("audit-test");
        let mut db = h.open_writer();
        db.execute_batch(change).unwrap();
        assert!(verify_audit_chain(&db).is_err());
        let tx = db.transaction().unwrap();
        assert!(append_audit_in_tx(&tx, None, "test", &serde_json::json!({}), now_unix_ms()).is_err());
        tx.rollback().unwrap();
    }
}
