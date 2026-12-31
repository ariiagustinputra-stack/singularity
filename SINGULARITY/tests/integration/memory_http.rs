//! Real local HTTP/1.1. No agent, production directory or external service.
use super::*;
use singularity::gateway::{build_router, AppState};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

async fn call(port: u16, req: String) -> (u16, Value) {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    conn.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    conn.read_to_string(&mut out).await.unwrap();
    let (head, body) = out.split_once("\r\n\r\n").unwrap();
    let status = head
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let headers = head.to_ascii_lowercase();
    assert!(headers.contains("cache-control: no-store"));
    let value: Value = serde_json::from_str(body).unwrap();
    assert_eq!(
        headers.contains("singularity-memory-version: 1.0"),
        value["version"] == "1.0"
    );
    assert!(value["operation_id"].is_string());
    if status >= 400 {
        assert!(value["code"].is_string());
        assert_eq!(value.as_object().unwrap().len(), 3);
    }
    (status, value)
}
pub(super) async fn run() {
    let (f, t, mut db) = prepare();
    f.grant(&mut db, f.root, &[Permission::Search]);
    let agent = f.enroll(&mut db, f.b);
    drop(db);
    let s = Service::upgrade(f, t);
    let state = AppState::new(s.f.c.database_path(), s.w.clone(), &s.f.c);
    state.mark_ready();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (done, stop) = tokio::sync::oneshot::channel();
    let app = build_router(state, s.f.c.max_body_bytes);
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = stop.await;
            })
            .await
            .unwrap()
    });
    let bearer = s.f.owner.expose_for_one_time_display();
    let client = s.token.expose_for_one_time_display();
    let headers=format!("Host: 127.0.0.1:{port}\r\nAuthorization: Bearer {bearer}\r\nSingularity-Client-Token: {client}\r\nSingularity-Memory-Versions: 2.0,1.0\r\nConnection: close\r\n");
    let get = |path: &str| format!("GET /api/v1/memory/{path} HTTP/1.1\r\n{headers}\r\n");
    let post = |path: &str, body: &str| {
        format!("POST /api/v1/memory/{path} HTTP/1.1\r\n{headers}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len())
    };
    let caps = get("capabilities");
    let (status, resp) = call(port, caps.clone()).await;
    assert_eq!(status, 200);
    assert!(resp["data"]["operations"]
        .as_array()
        .unwrap()
        .contains(&json!("search")));
    assert!(!resp.to_string().contains(&s.space));
    let limited = caps
        .replace(bearer, s.f.agent.expose_for_one_time_display())
        .replace(client, agent.expose_for_one_time_display());
    let (status, resp) = call(port, limited).await;
    assert_eq!(status, 200);
    assert_eq!(resp["data"]["operations"], json!(["capabilities"]));
    for (req, status, code) in [
        (caps.replace("2.0,1.0", "2.0"), 400, "UNSUPPORTED_VERSION"),
        (
            caps.replace(client, agent.expose_for_one_time_display()),
            401,
            "INVALID_CREDENTIALS",
        ),
        (
            caps.replace("capabilities", "capabilities?a=1"),
            400,
            "INVALID_REQUEST",
        ),
        (
            caps.replace("127.0.0.1", "invalid.example"),
            400,
            "INVALID_REQUEST",
        ),
        (
            caps.replace(
                "Connection:",
                "Singularity-Client-Token: fake\r\nConnection:",
            ),
            400,
            "INVALID_REQUEST",
        ),
        (
            caps.replace("Connection:", "Authorization: Bearer fake\r\nConnection:"),
            400,
            "INVALID_REQUEST",
        ),
        (
            caps.replace(
                "Connection:",
                "Singularity-Memory-Versions: 1.0\r\nConnection:",
            ),
            400,
            "INVALID_REQUEST",
        ),
        (
            post("search", r#"{"query":"a","query":"b"}"#),
            400,
            "INVALID_REQUEST",
        ),
        (post("search", &"x".repeat(65537)), 413, "PAYLOAD_TOO_LARGE"),
    ] {
        let (actual, value) = call(port, req).await;
        assert_eq!((actual, value["code"].as_str()), (status, Some(code)));
    }
    let v = s.input().to_string();
    let (status, created) = call(port, post("proposals", &v)).await;
    assert_eq!(status, 201);
    let (status, retry) = call(port, post("proposals", &v)).await;
    assert_eq!(status, 201);
    assert_eq!(created["data"], retry["data"]);
    assert_eq!(count(&s.db(), "memory_service_receipts"), 1);
    let item = &created["data"];
    let candidate = (
        item["proposal_id"].as_str().unwrap().to_owned(),
        item["candidate_revision_id"].as_str().unwrap().to_owned(),
        item["entry_id"].as_str().unwrap().to_owned(),
    );
    let (status, proposal) = call(port, get(&format!("proposals/{}", candidate.0))).await;
    assert_eq!(status, 200);
    assert_eq!(proposal["data"]["body"]["type"], "untrusted_data");
    let route = format!("proposals/{}/review", candidate.0);
    let (status, _) = call(
        port,
        post(&route, &review(&candidate, "approve", None).to_string()),
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(count(&s.db(), "memory_reviews"), 0);
    let (exit, output) = cli(&s.f, &s.token, Some(port), "propose", &v).await;
    assert_eq!(exit, 0);
    assert_eq!(output["data"], created["data"]);
    assert_eq!(count(&s.db(), "memory_service_receipts"), 1);
    let revision = s.approve(&candidate, None).await;
    let req = get(&format!("entries/{}", candidate.2));
    let (status, view) = call(port, req.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(view["data"]["revision_id"], revision);
    assert_eq!(view["data"]["body"]["text"], "private canary data");
    let query = json!({"space_id":s.space,"query":"canary"}).to_string();
    let (status, search) = call(port, post("search", &query)).await;
    assert_eq!(status, 200);
    assert_eq!(search["data"]["items"][0]["entry_id"], candidate.2);
    let cli_get = json!({"entry_id":candidate.2}).to_string();
    let (exit, output) = cli(&s.f, &s.token, Some(port), "get", &cli_get).await;
    assert_eq!(exit, 0);
    assert_eq!(output["data"], view["data"]);
    let (exit, output) = cli(&s.f, &s.token, Some(port), "search", &query).await;
    assert_eq!(exit, 0);
    assert_eq!(output["data"], search["data"]);
    let (exit, output) = cli(&s.f, &s.token, Some(port), "propose", &v).await;
    // Approval advanced the version. The old proposal receipt is now stale.
    assert_eq!(exit, 3);
    assert_eq!(output["code"], "NOT_FOUND");
    assert_eq!(count(&s.db(), "memory_service_receipts"), 2);
    s.send(Route::Archive(&candidate.2), &retire(&revision))
        .await
        .unwrap();
    assert_eq!(call(port, req).await.0, 404);
    let (exit, err) = cli(&s.f, &s.token, Some(port), "get", &cli_get).await;
    assert_eq!(exit, 3);
    assert_eq!(err["code"], "NOT_FOUND");
    let log: String = s
        .db()
        .query_row("SELECT group_concat(payload) FROM audit_log", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(!log.contains(client) && !log.contains(bearer) && !log.contains("private canary data"));
    done.send(()).unwrap();
    server.await.unwrap();
    s.state();
    isolated_cli().await;
}

async fn cli(
    f: &Fixture,
    client: &SecretToken,
    port: Option<u16>,
    op: &str,
    input: &str,
) -> (i32, Value) {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_singularity"));
    cmd.arg("--root")
        .arg(&f.c.root_dir)
        .args(["memory", op, "--json"])
        .env("SINGULARITY_TOKEN", f.owner.expose_for_one_time_display())
        .env(
            "SINGULARITY_CLIENT_TOKEN",
            client.expose_for_one_time_display(),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(n) = port {
        cmd.arg("--port").arg(n.to_string());
    } else {
        cmd.arg("--offline");
    }
    let bytes = input.as_bytes().to_vec();
    let o = tokio::task::spawn_blocking(move || {
        let mut child = cmd.spawn().unwrap();
        child.stdin.take().unwrap().write_all(&bytes).unwrap();
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert!(o.stderr.is_empty());
    let stdout = String::from_utf8(o.stdout).unwrap();
    assert!(
        !stdout.contains(client.expose_for_one_time_display())
            && !stdout.contains(f.owner.expose_for_one_time_display())
    );
    assert_eq!(stdout.lines().count(), 1);
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["version"], "1.0");
    assert!(v["operation_id"].is_string());
    (o.status.code().unwrap(), v)
}
async fn isolated_cli() {
    let (f, t, mut db) = prepare();
    let (id, revision) = f
        .write(&mut db, &t, f.record(Uuid::new_v4(), "offline memory"))
        .unwrap();
    drop(db);
    let _backup = upgrade_service(&f.c, &f.owner).unwrap();
    let input = json!({"entry_id":id}).to_string();
    let mutex = singularity::platform::InstanceMutex::try_acquire(&f.c.root_dir).unwrap();
    let (exit, busy) = cli(&f, &t, None, "get", &input).await;
    assert_eq!(exit, 5);
    assert_eq!(busy["code"], "WRITER_BUSY");
    drop(mutex);
    let (exit, v) = cli(&f, &t, None, "get", &input).await;
    assert_eq!(exit, 0);
    assert_eq!(v["data"]["revision_id"], json!(revision));
    assert_eq!(v["data"]["body"]["text"], "offline memory");
    let (exit, err) = cli(&f, &t, None, "capabilities", r#"{"role":"owner"}"#).await;
    assert_eq!(exit, 2);
    assert_eq!(err["code"], "INVALID_REQUEST");
    let db = f.open();
    assert_eq!(count(&db, "audit_log WHERE action='MEMORY_READ'"), 1);
}
