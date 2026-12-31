pub(crate) mod memory;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

use crate::audit::list_audit_entries;
use crate::authentication::{
    authenticate_token, extract_bearer_token, AgentRole, AuthenticatedAgent,
};
use crate::authorization::{has_any_resolve_permission, is_permitted, Capability};
use crate::config::{
    validate_resource_name, validate_resource_type, validate_uuid_v4, AppConfig,
    DEFAULT_AUDIT_PAGE_SIZE, MAX_AUDIT_PAGE_SIZE, MAX_STRING_LEN,
};
use crate::database::{open_reader_connection, DatabaseError, WriterHandle};
use crate::integrity::inspect_verified;
use crate::platform::canonicalize_installation_path;
use crate::registry::{list_visible_resources, ManagementType, RegisterInstallationInput};
use crate::resolver::canonical::deserialize_strict;
use crate::resolver::{
    build_replay_response, fetch_request_by_id, resolve_resource, InflightIdempotencyGuard,
    ResolutionRequest, ResolveApiResult,
};

#[derive(Clone)]
pub struct AppState {
    pub db_path: PathBuf,
    pub writer: WriterHandle,
    pub inflight: InflightIdempotencyGuard,
    pub ready: Arc<AtomicBool>,
    pub concurrency: Arc<Semaphore>,
    pub request_timeout: Duration,
}

impl AppState {
    pub fn new(db_path: PathBuf, writer: WriterHandle, config: &AppConfig) -> Self {
        Self {
            db_path,
            writer,
            inflight: InflightIdempotencyGuard::default(),
            ready: Arc::new(AtomicBool::new(false)),
            concurrency: Arc::new(Semaphore::new(config.max_concurrent_requests)),
            request_timeout: Duration::from_secs(config.request_timeout_secs),
        }
    }

    pub fn mark_ready(&self) {
        self.ready.store(true, Ordering::Release);
    }
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: &'static str,
    message: String,
}

fn json_error(status: StatusCode, code: &'static str, message: impl Into<String>) -> Response {
    (
        status,
        Json(ErrorBody {
            error: code,
            message: message.into(),
        }),
    )
        .into_response()
}

fn status_from_u16(code: u16) -> StatusCode {
    StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

fn valid_host(value: &str) -> bool {
    let (name, suffix) = if let Some(port) = value.strip_prefix("[::1]") {
        ("[::1]", port)
    } else {
        value.split_at(value.find(':').unwrap_or(value.len()))
    };
    (name.eq_ignore_ascii_case("localhost") || matches!(name, "127.0.0.1" | "[::1]"))
        && (suffix.is_empty()
            || suffix.strip_prefix(':').is_some_and(|port| {
                port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
            }))
}

async fn guard_request(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut hosts = req.headers().get_all(axum::http::header::HOST).iter();
    if !hosts
        .next()
        .and_then(|h| h.to_str().ok())
        .is_some_and(valid_host)
        || hosts.next().is_some()
    {
        return json_error(
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            "expected one loopback Host",
        );
    }
    if req
        .headers()
        .get_all(axum::http::header::AUTHORIZATION)
        .iter()
        .nth(1)
        .is_some()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "duplicate authorization",
        );
    }
    let _permit = match acquire_concurrency_slot(&state).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    tokio::time::timeout(state.request_timeout, next.run(req))
        .await
        .unwrap_or_else(|_| {
            json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "REQUEST_TIMEOUT",
                "request timed out",
            )
        })
}

/// Builds the Axum router with all 8 Slice 1 endpoints.
/// No permissive CORS middleware is attached; binding is enforced at `127.0.0.1` in `serve`.
pub fn build_router(state: AppState, max_body_bytes: usize) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/api/v1/resolve", post(resolve_handler))
        .route("/api/v1/requests/:id", get(get_request_handler))
        .route("/api/v1/resources", get(list_resources_handler))
        .route("/api/v1/installations", post(register_installation_handler))
        .route(
            "/api/v1/installations/:id/authorize",
            post(authorize_installation_handler),
        )
        .route(
            "/api/v1/installations/:id/revoke",
            post(revoke_installation_handler),
        )
        .route("/api/v1/audit", get(list_audit_handler))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            guard_request,
        ))
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .route("/api/v1/memory/*path", axum::routing::any(memory::handle))
        .with_state(state)
}

/// Public health endpoint — returns minimal `{"status":"ok"}` ONLY after startup finishes.
async fn health_handler(State(state): State<AppState>) -> Response {
    if !state.ready.load(Ordering::Acquire) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "starting" })),
        )
            .into_response();
    }
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" }))).into_response()
}

async fn authenticate_request(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthenticatedAgent, Response> {
    let auth_header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let token = match extract_bearer_token(auth_header) {
        Ok(t) => t,
        Err(err) => {
            return Err(json_error(
                StatusCode::UNAUTHORIZED,
                err.code(),
                err.to_string(),
            ));
        }
    };

    let db_path = state.db_path.clone();
    let res = tokio::task::spawn_blocking(
        move || -> Result<AuthenticatedAgent, crate::authentication::AuthError> {
            let reader = open_reader_connection(&db_path)
                .map_err(|e| crate::authentication::AuthError::Internal(e.to_string()))?;
            authenticate_token(&reader, &token)
        },
    )
    .await;

    match res {
        Ok(Ok(agent)) => Ok(agent),
        Ok(Err(err)) => match err {
            crate::authentication::AuthError::Internal(_) => Err(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "authentication service failure",
            )),
            other => Err(json_error(
                StatusCode::UNAUTHORIZED,
                other.code(),
                other.to_string(),
            )),
        },
        Err(_) => Err(json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "authentication worker failure",
        )),
    }
}

async fn acquire_concurrency_slot(
    state: &AppState,
) -> Result<tokio::sync::OwnedSemaphorePermit, Response> {
    state.concurrency.clone().try_acquire_owned().map_err(|_| {
        json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_BUSY",
            "too many concurrent requests",
        )
    })
}

async fn resolve_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.ready.load(Ordering::Acquire) {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "service is not ready",
        );
    }

    let agent = match authenticate_request(&state, &headers).await {
        Ok(a) => a,
        Err(r) => return r,
    };

    let req: ResolutionRequest = match deserialize_strict(&body) {
        Ok(r) => r,
        Err(err) => {
            return json_error(StatusCode::BAD_REQUEST, "INVALID_REQUEST", err.to_string());
        }
    };

    let fut = resolve_resource(&state.db_path, &state.writer, &state.inflight, &agent, req);
    let Ok(outcome) = fut.await else {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "internal resolution error",
        );
    };

    match outcome {
        ResolveApiResult::Resolved(body) => (StatusCode::OK, Json(body)).into_response(),
        ResolveApiResult::Rejected { http_status, body } => {
            (status_from_u16(http_status), Json(body)).into_response()
        }
        ResolveApiResult::ReplayDenied(body) => (StatusCode::OK, Json(body)).into_response(),
        ResolveApiResult::ProtocolError {
            http_status,
            code,
            message,
        } => json_error(status_from_u16(http_status), code, message),
    }
}

async fn get_request_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(request_id): Path<String>,
) -> Response {
    let agent = match authenticate_request(&state, &headers).await {
        Ok(a) => a,
        Err(r) => return r,
    };

    let valid_id = match validate_uuid_v4(&request_id) {
        Ok(id) => id,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg),
    };

    let db_path = state.db_path.clone();
    let fetch_res = tokio::task::spawn_blocking(
        move || -> Result<Option<crate::resolver::StoredRequest>, DatabaseError> {
            let reader = open_reader_connection(&db_path)?;
            fetch_request_by_id(&reader, &valid_id)
        },
    )
    .await;

    let stored = match fetch_res {
        Ok(Ok(Some(s))) => s,
        Ok(Ok(None)) => {
            return json_error(
                StatusCode::NOT_FOUND,
                "RESOURCE_UNAVAILABLE",
                "request not found",
            );
        }
        _ => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "failed to read request record",
            );
        }
    };

    // Only request owner or OWNER role may read a request record.
    if stored.agent_id != agent.id && agent.role != AgentRole::Owner {
        return json_error(
            StatusCode::NOT_FOUND,
            "RESOURCE_UNAVAILABLE",
            "request not found",
        );
    }

    // Re-validate current authorization for non-OWNER callers before re-displaying a path.
    if agent.role != AgentRole::Owner {
        let scope = stored
            .decision_snapshot
            .get("request")
            .and_then(|r| r.get("resource"))
            .and_then(|res| {
                let t = res.get("type")?.as_str()?;
                let n = res.get("name")?.as_str()?;
                Some(format!("{t}:{n}"))
            })
            .unwrap_or_else(|| "*".to_string());

        match build_replay_response(&state.db_path, &state.writer, &agent, stored, &scope).await {
            Ok(ResolveApiResult::Resolved(body)) => (StatusCode::OK, Json(body)).into_response(),
            Ok(ResolveApiResult::Rejected { http_status, body }) => {
                (status_from_u16(http_status), Json(body)).into_response()
            }
            Ok(ResolveApiResult::ReplayDenied(body)) => {
                (StatusCode::OK, Json(body)).into_response()
            }
            Ok(ResolveApiResult::ProtocolError {
                http_status,
                code,
                message,
            }) => json_error(status_from_u16(http_status), code, message),
            Err(_) => json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "failed to evaluate request visibility",
            ),
        }
    } else {
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "request_id": stored.id,
                "agent_id": stored.agent_id,
                "idempotency_key": stored.idempotency_key,
                "payload_hash": hex::encode(stored.payload_hash),
                "decision": stored.decision.as_str(),
                "installation_id": stored.installation_id,
                "policy_version": stored.policy_version,
                "policy_hash": hex::encode(stored.policy_hash),
                "checked_at": stored.checked_at,
                "created_at": stored.created_at,
                "decision_snapshot": stored.decision_snapshot
            })),
        )
            .into_response()
    }
}

async fn list_resources_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let agent = match authenticate_request(&state, &headers).await {
        Ok(a) => a,
        Err(r) => return r,
    };

    let db_path = state.db_path.clone();
    let res = tokio::task::spawn_blocking(move || {
        let reader = open_reader_connection(&db_path)?;
        let allowed = has_any_resolve_permission(&reader, &agent)
            .map_err(|e| DatabaseError(e.to_string()))?;
        if !allowed {
            return Ok(None);
        }
        list_visible_resources(&reader, &agent).map(Some)
    })
    .await;

    match res {
        Ok(Ok(Some(resources))) => (
            StatusCode::OK,
            Json(serde_json::json!({ "resources": resources })),
        )
            .into_response(),
        Ok(Ok(None)) => json_error(
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            "missing resource.resolve permission",
        ),
        _ => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "failed to list resources",
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterInstallationBody {
    #[serde(rename = "type")]
    resource_type: String,
    name: String,
    claimed_version: String,
    path: String,
    management_type: String,
}

async fn register_installation_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let agent = match authenticate_request(&state, &headers).await {
        Ok(a) => a,
        Err(r) => return r,
    };

    if agent.role != AgentRole::Owner {
        return json_error(
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            "only OWNER may register installations",
        );
    }

    let req: RegisterInstallationBody = match deserialize_strict(&body) {
        Ok(r) => r,
        Err(err) => {
            return json_error(StatusCode::BAD_REQUEST, "INVALID_REQUEST", err.to_string());
        }
    };

    if let Err(msg) = validate_resource_type(&req.resource_type) {
        return json_error(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg);
    }
    if let Err(msg) = validate_resource_name(&req.name) {
        return json_error(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg);
    }
    if req.claimed_version.trim().is_empty() || req.claimed_version.len() > 64 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "claimed_version must be 1..=64 characters",
        );
    }
    if req.path.len() > MAX_STRING_LEN {
        return json_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "path exceeds maximum length",
        );
    }
    let Some(mgmt) = ManagementType::parse(&req.management_type) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "management_type must be 'MANAGED' or 'EXTERNAL'",
        );
    };

    // Check explicit resource.register capability permission.
    let scope = format!("{}:{}", req.resource_type, req.name);
    let db_path = state.db_path.clone();
    let ag = agent.clone();
    let permitted = tokio::task::spawn_blocking(move || {
        let reader = open_reader_connection(&db_path)?;
        is_permitted(&reader, &ag, Capability::ResourceRegister, &scope)
            .map_err(|e| DatabaseError(e.to_string()))
    })
    .await;

    match permitted {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            return json_error(
                StatusCode::FORBIDDEN,
                "PERMISSION_DENIED",
                "missing resource.register permission",
            );
        }
        _ => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "permission evaluation failed",
            );
        }
    }

    // Perform path canonicalization + passive hashing on blocking thread pool (NO execution!).
    let raw_path = req.path.clone();
    let inspect_res = tokio::task::spawn_blocking(move || {
        let canon = canonicalize_installation_path(&raw_path).map_err(|e| (e.code, e.message))?;
        let passive = inspect_verified(&canon.os_path, Some(&canon.path_key)).map_err(|obs| {
            (
                "RESOURCE_UNAVAILABLE",
                format!("file inspection failed: {}", obs.as_str()),
            )
        })?;
        Ok::<_, (&'static str, String)>((canon, passive))
    })
    .await;

    let (canon, passive) = match inspect_res {
        Ok(Ok(v)) => v,
        Ok(Err((code, msg))) => {
            let status = if code == "RESOURCE_UNAVAILABLE" {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            return json_error(status, code, msg);
        }
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "inspection worker failed",
            );
        }
    };

    let input = RegisterInstallationInput {
        actor_id: agent.id,
        resource_type: req.resource_type,
        resource_name: req.name,
        claimed_version: req.claimed_version,
        architecture: passive.architecture,
        canonical_path: canon.canonical_path,
        path_key: canon.path_key,
        management_type: mgmt,
        baseline_hash: passive.sha256,
        metadata_version: passive.metadata_version,
        metadata_status: passive.metadata_status,
        file_identity_note: canon.file_identity_note,
    };

    match state.writer.register_installation(input).await {
        Ok(outcome) => {
            let status = if outcome.identical_existing {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            (status, Json(outcome)).into_response()
        }
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "failed to persist installation registration",
        ),
    }
}

async fn authorize_installation_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    handle_authorization_change(state, headers, id, true).await
}

async fn revoke_installation_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    handle_authorization_change(state, headers, id, false).await
}

async fn handle_authorization_change(
    state: AppState,
    headers: HeaderMap,
    id: String,
    authorize: bool,
) -> Response {
    let agent = match authenticate_request(&state, &headers).await {
        Ok(a) => a,
        Err(r) => return r,
    };

    if agent.role != AgentRole::Owner {
        return json_error(
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            "only OWNER may authorize or revoke installations",
        );
    }

    let valid_id = match validate_uuid_v4(&id) {
        Ok(v) => v,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg),
    };

    // Determine installation resource scope and check resource.authorize permission.
    let db_path = state.db_path.clone();
    let ag = agent.clone();
    let check_id = valid_id.clone();
    let perm_check = tokio::task::spawn_blocking(move || -> Result<Option<bool>, DatabaseError> {
        let reader = open_reader_connection(&db_path)?;
        let scope_opt: Option<(String, String)> = reader
            .query_row(
                "SELECT r.type, r.name FROM resource_installations i
                 JOIN resources r ON r.id = i.resource_id
                 WHERE i.id = ?1",
                rusqlite::params![check_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        let Some((rt, rn)) = scope_opt else {
            return Ok(None);
        };
        let scope = format!("{rt}:{rn}");
        let ok = is_permitted(&reader, &ag, Capability::ResourceAuthorize, &scope)
            .map_err(|e| DatabaseError(e.to_string()))?;
        Ok(Some(ok))
    })
    .await;

    match perm_check {
        Ok(Ok(Some(true))) => {}
        Ok(Ok(Some(false))) => {
            return json_error(
                StatusCode::FORBIDDEN,
                "PERMISSION_DENIED",
                "missing resource.authorize permission",
            );
        }
        Ok(Ok(None)) => {
            return json_error(
                StatusCode::NOT_FOUND,
                "RESOURCE_UNAVAILABLE",
                "installation not found",
            );
        }
        _ => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "authorization check failed",
            );
        }
    }

    let result = if authorize {
        state
            .writer
            .authorize_installation(agent.id, valid_id.clone())
            .await
    } else {
        state
            .writer
            .revoke_installation(agent.id, valid_id.clone())
            .await
    };

    match result {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "installation_id": valid_id,
                "authorization_status": if authorize { "AUTHORIZED" } else { "REVOKED" }
            })),
        )
            .into_response(),
        Err(err) if err.0 == "RESOURCE_NOT_FOUND" => json_error(
            StatusCode::NOT_FOUND,
            "RESOURCE_UNAVAILABLE",
            "installation not found",
        ),
        Err(err) if err.0 == "cannot authorize a non-CURRENT installation" => {
            json_error(StatusCode::CONFLICT, "INVALID_REQUEST", err.0)
        }
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "authorization change failed",
        ),
    }
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    after_sequence: Option<i64>,
    limit: Option<usize>,
}

async fn list_audit_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Response {
    let agent = match authenticate_request(&state, &headers).await {
        Ok(a) => a,
        Err(r) => return r,
    };

    if agent.role != AgentRole::Owner {
        return json_error(
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            "only OWNER may read the audit log",
        );
    }

    let limit = query
        .limit
        .unwrap_or(DEFAULT_AUDIT_PAGE_SIZE)
        .clamp(1, MAX_AUDIT_PAGE_SIZE);
    let after_seq = query.after_sequence.filter(|s| *s >= 0);

    let db_path = state.db_path.clone();
    let res = tokio::task::spawn_blocking(move || {
        let reader = open_reader_connection(&db_path)?;
        let allowed = is_permitted(&reader, &agent, Capability::AuditRead, "*")
            .map_err(|e| DatabaseError(e.to_string()))?;
        if !allowed {
            return Ok(None);
        }
        let page = list_audit_entries(&reader, after_seq, limit)
            .map_err(|e| DatabaseError(e.to_string()))?;
        Ok::<_, DatabaseError>(Some(page))
    })
    .await;

    match res {
        Ok(Ok(Some((entries, next_cursor)))) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "entries": entries,
                "next_cursor": next_cursor
            })),
        )
            .into_response(),
        Ok(Ok(None)) => json_error(
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            "missing audit.read permission",
        ),
        _ => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "failed to read audit log",
        ),
    }
}

#[cfg(windows)]
#[tokio::test]
async fn offline_handler_lifecycle() {
    use crate::authorization::PermissionEffect;
    use crate::database::{
        bootstrap_owner, open_and_verify_database, register_agent, set_permission,
    };
    use axum::http::header::AUTHORIZATION;
    fn headers(token: &crate::authentication::SecretToken) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert(
            AUTHORIZATION,
            format!("Bearer {}", token.expose_for_one_time_display())
                .parse()
                .unwrap(),
        );
        map
    }
    async fn body(response: Response, status: u16) -> serde_json::Value {
        assert_eq!(response.status().as_u16(), status);
        serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap()
    }
    let dir = tempfile::tempdir().unwrap();
    let cfg = AppConfig::new(dir.path().to_owned(), 0).unwrap();
    cfg.ensure_runtime_dirs().unwrap();
    let path = cfg.database_path();
    let (mut conn, _) = open_and_verify_database(&path).unwrap();
    let (owner, secret) = bootstrap_owner(&mut conn, "owner").unwrap();
    let (id, agent) = register_agent(&mut conn, &owner, "offline", AgentRole::Agent).unwrap();
    set_permission(
        &mut conn,
        &owner,
        &id,
        Capability::ResourceResolve,
        "tool:local",
        PermissionEffect::Allow,
    )
    .unwrap();
    let (writer, join) = WriterHandle::spawn(conn, path.clone(), 32).unwrap();
    let state = AppState::new(path.clone(), writer, &cfg);
    state.mark_ready();
    let tool = dir.path().join("tool.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &tool).unwrap();
    let req = serde_json::json!({"type":"tool","name":"local","path":tool,"management_type":"EXTERNAL","claimed_version":"1.0.0"});
    let reg = body(
        register_installation_handler(
            State(state.clone()),
            headers(&secret),
            req.to_string().into(),
        )
        .await,
        201,
    )
    .await;
    let installation = reg["installation_id"].as_str().unwrap().to_string();
    body(
        authorize_installation_handler(
            State(state.clone()),
            headers(&secret),
            Path(installation.clone()),
        )
        .await,
        200,
    )
    .await;
    let request = serde_json::json!({"protocol_version":"1.0","resource":{"type":"tool","name":"local"},"constraints":{"capability":"execute"},"preferences":[],"reason":"offline","idempotency_key":"offline"}).to_string();
    let first = body(
        resolve_handler(
            State(state.clone()),
            headers(&agent),
            request.clone().into(),
        )
        .await,
        200,
    )
    .await;
    assert_eq!(first["decision"], "RESOLVED");
    assert_eq!(first["evidence"]["observed_hash"], reg["baseline_hash"]);
    body(
        revoke_installation_handler(State(state.clone()), headers(&secret), Path(installation))
            .await,
        200,
    )
    .await;
    let replay = body(
        resolve_handler(State(state), headers(&agent), request.into()).await,
        200,
    )
    .await;
    assert_eq!(replay["current_eligibility"], "DENIED");
    assert!(replay.get("path").is_none());
    tokio::task::spawn_blocking(move || join.join().unwrap())
        .await
        .unwrap();
    let (_, audit) = open_and_verify_database(&path).unwrap();
    assert!(audit.entries_checked >= 8);
}
