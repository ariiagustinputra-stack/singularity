pub(crate) mod memory;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::audit::verify_audit_chain;
use crate::authentication::{authenticate_owner, read_token_securely, AgentRole};
use crate::authorization::{Capability, PermissionEffect};
use crate::config::{AppConfig, DEFAULT_PORT};
use crate::database::{
    bootstrap_owner, disable_agent, open_and_verify_database, open_reader_connection,
    register_agent, revoke_permission, rotate_agent_token, set_permission, WriterHandle,
};
use crate::gateway::{build_router, AppState};
use crate::platform::{is_instance_running, InstanceMutex};

const MAX_CLI_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const CLI_HTTP_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Parser)]
#[command(
    name = "singularity",
    version,
    about = "SINGULARITY — Universal System Manager (Slice 1: Deterministic Resource Registry)"
)]
struct Cli {
    /// Override runtime root directory (defaults to D:\SINGULARITY on Windows or SINGULARITY_ROOT).
    #[arg(long, global = true)]
    root: Option<PathBuf>,

    /// Daemon port on 127.0.0.1 for serve and online client commands.
    #[arg(long, global = true, default_value_t = DEFAULT_PORT)]
    port: u16,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Versioned memory operation. JSON only on stdin, no content in argv.
    Memory {
        operation: String,
        #[arg(long)]
        json: bool,
        /// Run an exclusive local Core session without a network connection.
        #[arg(long)]
        offline: bool,
        /// Allow native local confirmation only in an explicit offline session.
        #[arg(long, requires = "offline")]
        owner_prompts: bool,
    },
    /// Initialize runtime directories, SQLite schema, and first OWNER account.
    Init {
        /// Name for the initial OWNER account.
        #[arg(long, default_value = "owner")]
        owner_name: String,
    },
    /// Run the local HTTP gateway bound strictly to 127.0.0.1.
    Serve {
        /// Allow interactive local owner confirmation. Denied by default.
        #[arg(long)]
        owner_prompts: bool,
    },
    /// Show non-secret local daemon and database status.
    Status,
    /// Manage agent identities and tokens (offline, requires stopped daemon and OWNER token).
    Agent {
        #[command(subcommand)]
        action: AgentCommand,
    },
    /// Manage explicit agent permissions (offline, requires stopped daemon and OWNER token).
    Permission {
        #[command(subcommand)]
        action: PermissionCommand,
    },
    /// Register, list, authorize, or revoke resource installations via running daemon HTTP API.
    Resource {
        #[command(subcommand)]
        action: ResourceCommand,
    },
    /// Request a deterministic resource resolution via running daemon HTTP API.
    Resolve {
        #[arg(long)]
        idempotency_key: String,
        #[arg(long = "type")]
        resource_type: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        architecture: Option<String>,
        #[arg(long, default_value = "execute")]
        capability: String,
        #[arg(long)]
        installation_id: Option<String>,
        #[arg(long = "preference")]
        preferences: Vec<String>,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Verify database integrity and audit SHA-256 hash chain.
    Audit {
        #[command(subcommand)]
        action: AuditCommand,
    },
}

#[derive(Debug, Subcommand)]
enum AgentCommand {
    Register {
        #[arg(long)]
        name: String,
    },
    RotateToken {
        #[arg(long)]
        agent: String,
    },
    Disable {
        #[arg(long)]
        agent: String,
    },
}

#[derive(Debug, Subcommand)]
enum PermissionCommand {
    Grant {
        #[arg(long)]
        agent: String,
        #[arg(long)]
        capability: String,
        #[arg(long)]
        scope: String,
        /// Effect: ALLOW or DENY.
        #[arg(long, default_value = "ALLOW")]
        effect: String,
    },
    Revoke {
        #[arg(long)]
        agent: String,
        #[arg(long)]
        capability: String,
        #[arg(long)]
        scope: String,
    },
}

#[derive(Debug, Subcommand)]
enum ResourceCommand {
    Register {
        #[arg(long = "type")]
        resource_type: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        claimed_version: String,
        #[arg(long)]
        path: String,
        #[arg(long, default_value = "EXTERNAL")]
        management_type: String,
    },
    List,
    Authorize {
        #[arg(long)]
        installation_id: String,
    },
    Revoke {
        #[arg(long)]
        installation_id: String,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    Verify,
}

pub async fn run_from_env() -> Result<(), String> {
    match run_with_exit().await? {
        0 => Ok(()),
        _ => Err("memory operation failed".into()),
    }
}
pub async fn run_with_exit() -> Result<u8, String> {
    let cli = Cli::parse();
    let root = AppConfig::resolve_root(cli.root.as_deref());
    let config = AppConfig::new(root, cli.port).map_err(|e| e.to_string())?;

    match cli.command {
        Command::Memory {
            operation,
            offline,
            owner_prompts,
            json,
        } => return Ok(memory::run(&config, &operation, offline, json, owner_prompts).await),
        Command::Init { owner_name } => cmd_init(&config, &owner_name),
        Command::Serve { owner_prompts } => cmd_serve(&config, owner_prompts).await,
        Command::Status => cmd_status(&config),
        Command::Agent { action } => cmd_agent(&config, action),
        Command::Permission { action } => cmd_permission(&config, action),
        Command::Resource { action } => cmd_resource(&config, action).await,
        Command::Resolve {
            idempotency_key,
            resource_type,
            name,
            version,
            architecture,
            capability,
            installation_id,
            preferences,
            reason,
        } => {
            cmd_resolve(
                &config,
                idempotency_key,
                resource_type,
                name,
                version,
                architecture,
                capability,
                installation_id,
                preferences,
                reason,
            )
            .await
        }
        Command::Audit {
            action: AuditCommand::Verify,
        } => cmd_audit_verify(&config),
    }
    .map(|_| 0)
}

fn cmd_init(config: &AppConfig, owner_name: &str) -> Result<(), String> {
    config
        .ensure_runtime_dirs()
        .map_err(|e| format!("failed to create runtime directories: {e}"))?;
    let _mutex = InstanceMutex::try_acquire(&config.root_dir).map_err(|e| {
        format!("cannot initialize while another instance holds the database lock: {e}")
    })?;

    let (mut conn, report) =
        open_and_verify_database(&config.database_path()).map_err(|e| e.to_string())?;
    let (owner_id, token) = bootstrap_owner(&mut conn, owner_name).map_err(|e| e.to_string())?;

    println!("SINGULARITY initialized.");
    println!("owner_id: {owner_id}");
    println!("audit_entries_verified: {}", report.entries_checked);
    println!("IMPORTANT: Store this OWNER token securely. It will NEVER be shown again:");
    println!("{}", token.expose_for_one_time_display());
    Ok(())
}

async fn cmd_serve(config: &AppConfig, owner_prompts: bool) -> Result<(), String> {
    // 1. Resolve config & runtime dirs (never silently overwrite corrupt DB).
    config
        .ensure_runtime_dirs()
        .map_err(|e| format!("failed to create runtime directories: {e}"))?;

    // 2. Acquire single-instance mutex (Win32 Named Mutex on Windows).
    let _mutex = InstanceMutex::try_acquire(&config.root_dir)
        .map_err(|e| format!("single-instance lock failed: {e}"))?;

    let db_path = config.database_path();
    if !db_path.exists() {
        return Err("database does not exist yet; run `singularity init` first".to_string());
    }

    // 3–9. Open DB, apply PRAGMAs, integrity_check, verify migrations, FK check, audit chain.
    let (writer_conn, _audit_report) = open_and_verify_database(&db_path)
        .map_err(|e| format!("startup verification failed: {e}"))?;

    // 10. Start Single Writer Actor on dedicated OS blocking thread.
    let (mut writer, writer_join) =
        WriterHandle::spawn(writer_conn, db_path.clone(), config.writer_queue_capacity)
            .map_err(|e| e.to_string())?;

    writer.owner_prompts = owner_prompts;
    // 11. Verify reader connection opens cleanly with query_only=ON.
    let _reader_check =
        open_reader_connection(&db_path).map_err(|e| format!("reader init failed: {e}"))?;
    drop(_reader_check);

    // 12. Bind strictly to 127.0.0.1 and mark ready only after listener is bound.
    let bind_addr = config.bind_addr();
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed to bind {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read bound address: {e}"))?;

    let serve_result = {
        let state = AppState::new(db_path, writer, config);
        state.mark_ready();
        let app = build_router(state, config.max_body_bytes);
        eprintln!("SINGULARITY daemon listening on http://{local_addr}");
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .map_err(|e| format!("HTTP server error: {e}"))
    };

    // Ensure the writer actor thread drains all committed requests and closes SQLite cleanly
    // before the single-instance mutex is released.
    tokio::task::spawn_blocking(move || writer_join.join())
        .await
        .map_err(|_| "writer shutdown task failed")?
        .map_err(|_| "writer actor panicked")?;
    serve_result
}

async fn shutdown_signal() {
    #[cfg(windows)]
    if let Ok(mut signal) = tokio::signal::windows::ctrl_break() {
        tokio::select! {
            _ = signal.recv() => (),
            _ = tokio::signal::ctrl_c() => (),
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn cmd_status(config: &AppConfig) -> Result<(), String> {
    let db_exists = config.database_path().exists();
    let running = is_instance_running(&config.root_dir);
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "daemon_running": running,
            "database_present": db_exists,
            "bind_host": config.host.to_string(),
            "port": config.port
        }))
        .unwrap_or_default()
    );
    Ok(())
}

fn require_offline_owner_conn(
    config: &AppConfig,
) -> Result<(InstanceMutex, rusqlite::Connection, String), String> {
    let mutex = InstanceMutex::try_acquire(&config.root_dir).map_err(|e| {
        format!("offline administrative command refused because daemon is running or locked: {e}")
    })?;
    let db_path = config.database_path();
    if !db_path.exists() {
        return Err("database not initialized; run `singularity init` first".to_string());
    }
    let (conn, _) = open_and_verify_database(&db_path)
        .map_err(|e| format!("startup verification failed: {e}"))?;
    let token = read_token_securely("Enter OWNER token (or set SINGULARITY_TOKEN)")
        .map_err(|e| e.to_string())?;
    let owner = authenticate_owner(&conn, &token).map_err(|e| e.to_string())?;
    Ok((mutex, conn, owner.id))
}

fn cmd_agent(config: &AppConfig, action: AgentCommand) -> Result<(), String> {
    let (_mutex, mut conn, owner_id) = require_offline_owner_conn(config)?;
    match action {
        AgentCommand::Register { name } => {
            let (agent_id, token) = register_agent(&mut conn, &owner_id, &name, AgentRole::Agent)
                .map_err(|e| e.to_string())?;
            println!("agent_id: {agent_id}");
            println!("name: {name}");
            println!("IMPORTANT: Store this AGENT token securely. It will NEVER be shown again:");
            println!("{}", token.expose_for_one_time_display());
        }
        AgentCommand::RotateToken { agent } => {
            let (agent_id, token) =
                rotate_agent_token(&mut conn, &owner_id, &agent).map_err(|e| e.to_string())?;
            println!("agent_id: {agent_id}");
            println!("IMPORTANT: Store this NEW token securely. Old token is now invalid:");
            println!("{}", token.expose_for_one_time_display());
        }
        AgentCommand::Disable { agent } => {
            let agent_id =
                disable_agent(&mut conn, &owner_id, &agent).map_err(|e| e.to_string())?;
            println!("agent_id: {agent_id}");
            println!("status: DISABLED");
        }
    }
    Ok(())
}

fn cmd_permission(config: &AppConfig, action: PermissionCommand) -> Result<(), String> {
    let (_mutex, mut conn, owner_id) = require_offline_owner_conn(config)?;
    match action {
        PermissionCommand::Grant {
            agent,
            capability,
            scope,
            effect,
        } => {
            let cap = Capability::parse(&capability)
                .ok_or_else(|| format!("unknown capability '{capability}'"))?;
            let eff = PermissionEffect::parse(&effect)
                .ok_or_else(|| format!("effect must be ALLOW or DENY (got '{effect}')"))?;
            let perm_id = set_permission(&mut conn, &owner_id, &agent, cap, &scope, eff)
                .map_err(|e| e.to_string())?;
            println!("permission_id: {perm_id}");
            println!("effect: {}", eff.as_str());
        }
        PermissionCommand::Revoke {
            agent,
            capability,
            scope,
        } => {
            let cap = Capability::parse(&capability)
                .ok_or_else(|| format!("unknown capability '{capability}'"))?;
            let removed = revoke_permission(&mut conn, &owner_id, &agent, cap, &scope)
                .map_err(|e| e.to_string())?;
            println!("revoked: {removed}");
        }
    }
    Ok(())
}

fn cmd_audit_verify(config: &AppConfig) -> Result<(), String> {
    let db_path = config.database_path();
    if !db_path.exists() {
        return Err("database does not exist".to_string());
    }
    let reader = open_reader_connection(&db_path).map_err(|e| e.to_string())?;
    let report = verify_audit_chain(&reader).map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "status": "VALID",
            "entries_checked": report.entries_checked,
            "head_hash": report.head_hash
        }))
        .unwrap_or_default()
    );
    Ok(())
}

async fn cmd_resource(config: &AppConfig, action: ResourceCommand) -> Result<(), String> {
    let token = read_token_securely("Enter bearer token (or set SINGULARITY_TOKEN)")
        .map_err(|e| e.to_string())?;
    let bearer = token.expose_for_one_time_display().to_string();
    let (status, body) = match action {
        ResourceCommand::Register {
            resource_type,
            name,
            claimed_version,
            path,
            management_type,
        } => {
            let payload = serde_json::json!({
                "type": resource_type,
                "name": name,
                "claimed_version": claimed_version,
                "path": path,
                "management_type": management_type
            });
            local_http_request(
                config.port,
                "POST",
                "/api/v1/installations",
                &bearer,
                Some(&payload.to_string()),
            )
            .await?
        }
        ResourceCommand::List => {
            local_http_request(config.port, "GET", "/api/v1/resources", &bearer, None).await?
        }
        ResourceCommand::Authorize { installation_id } => {
            local_http_request(
                config.port,
                "POST",
                &format!("/api/v1/installations/{installation_id}/authorize"),
                &bearer,
                Some("{}"),
            )
            .await?
        }
        ResourceCommand::Revoke { installation_id } => {
            local_http_request(
                config.port,
                "POST",
                &format!("/api/v1/installations/{installation_id}/revoke"),
                &bearer,
                Some("{}"),
            )
            .await?
        }
    };

    println!("{body}");
    if status >= 400 {
        return Err(format!("daemon returned HTTP {status}"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_resolve(
    config: &AppConfig,
    idempotency_key: String,
    resource_type: String,
    name: String,
    version: Option<String>,
    architecture: Option<String>,
    capability: String,
    installation_id: Option<String>,
    preferences: Vec<String>,
    reason: String,
) -> Result<(), String> {
    let token = read_token_securely("Enter bearer token (or set SINGULARITY_TOKEN)")
        .map_err(|e| e.to_string())?;
    let payload = serde_json::json!({
        "protocol_version": crate::config::PROTOCOL_VERSION,
        "idempotency_key": idempotency_key,
        "resource": {
            "type": resource_type,
            "name": name
        },
        "constraints": {
            "version": version,
            "architecture": architecture,
            "capability": capability,
            "installation_id": installation_id
        },
        "preferences": preferences,
        "reason": reason
    });

    let (status, body) = local_http_request(
        config.port,
        "POST",
        "/api/v1/resolve",
        token.expose_for_one_time_display(),
        Some(&payload.to_string()),
    )
    .await?;

    println!("{body}");
    if status >= 400 {
        return Err(format!("resolution returned HTTP {status}"));
    }
    Ok(())
}

/// Minimal loopback-only HTTP/1.1 client with header injection guards, timeout,
/// response size limit, and chunked transfer decoding.
async fn local_http_request(
    port: u16,
    method: &str,
    path: &str,
    bearer_token: &str,
    json_body: Option<&str>,
) -> Result<(u16, String), String> {
    if !bearer_token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("bearer token contains invalid characters".to_string());
    }
    if !path.starts_with('/') || path.bytes().any(|b| b == b'\r' || b == b'\n' || b == b' ') {
        return Err("invalid local request path".to_string());
    }

    let io_fut = async {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| format!("failed to connect to local daemon on 127.0.0.1:{port}: {e}"))?;

        let body = json_body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {bearer_token}\r\nConnection: close\r\n"
        );
        if !body.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        req.push_str(body);

        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("failed to send HTTP request: {e}"))?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| format!("failed to read HTTP response: {e}"))?;
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > MAX_CLI_RESPONSE_BYTES {
                return Err("daemon HTTP response exceeded safety limit".to_string());
            }
            raw.extend_from_slice(&chunk[..n]);
        }

        let Some(boundary) = raw.windows(4).position(|s| s == b"\r\n\r\n") else {
            return Err("malformed HTTP response from daemon".to_string());
        };
        let head = std::str::from_utf8(&raw[..boundary]).map_err(|_| "invalid HTTP headers")?;
        let body_part = &raw[boundary + 4..];
        let status_code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(500);
        let is_chunked = head.lines().any(|line| {
            let lower = line.to_ascii_lowercase();
            lower.starts_with("transfer-encoding:") && lower.contains("chunked")
        });
        let final_body = if is_chunked {
            decode_chunked_body(body_part)?
        } else {
            String::from_utf8(body_part.to_vec()).map_err(|_| "invalid UTF-8 response")?
        };

        Ok((status_code, final_body))
    };

    tokio::time::timeout(Duration::from_secs(CLI_HTTP_TIMEOUT_SECS), io_fut)
        .await
        .map_err(|_| "local daemon request timed out".to_string())?
}

fn decode_chunked_body(mut rest: &[u8]) -> Result<String, String> {
    let mut out = Vec::new();
    loop {
        let end = rest
            .windows(2)
            .position(|s| s == b"\r\n")
            .ok_or("missing chunk size")?;
        let line = std::str::from_utf8(&rest[..end]).map_err(|_| "invalid chunk header")?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "invalid chunk length")?;
        rest = &rest[end + 2..];
        let (chunk, tail) = rest.split_at_checked(size).ok_or("truncated chunk")?;
        rest = tail
            .strip_prefix(b"\r\n")
            .ok_or("missing chunk terminator")?;
        if size == 0 {
            return String::from_utf8(out).map_err(|_| "invalid UTF-8 response".into());
        }
        out.extend_from_slice(chunk);
    }
}

#[test]
fn chunk_lengths_count_bytes_and_reject_invalid_framing() {
    assert_eq!(
        decode_chunked_body(b"1\r\n\xc3\r\n1\r\n\xa9\r\n0\r\n\r\n").unwrap(),
        "\u{e9}"
    );
    assert!(decode_chunked_body(b"ffffffffffffffff\r\n").is_err());
    assert!(decode_chunked_body(b"1\r\nx??0\r\n\r\n").is_err());
    assert!(decode_chunked_body(b"0\r\n").is_err());
}
