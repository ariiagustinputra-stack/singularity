//! Memory CLI. Payloads arrive on stdin. Credentials never enter argv or JSON.
//! Online requests have no fallback. Offline uses an exclusive Core session.
use super::*;
use crate::{
    authentication::SecretToken,
    gateway::memory::{failure, Wire},
    memory::service::{dto, Error, VERSION},
    resolver::canonical::parse_strict_json,
};
use axum::http::Method;
use serde_json::Value;
use std::{
    io::{Read, Write},
    time::Instant,
};
use Error::{InvalidRequest as Invalid, NotReady};
const MAX: usize = crate::config::MAX_BODY_BYTES;
const HEADER: usize = 16384;

fn credential(name: &str) -> Result<SecretToken, Error> {
    let raw = std::env::var(name).map_err(|_| Error::InvalidCredentials)?;
    if !raw.bytes().all(|b| b.is_ascii_graphic() && b != b',') {
        return Err(Error::InvalidCredentials);
    }
    SecretToken::from_raw(raw).map_err(|_| Error::InvalidCredentials)
}
fn selector(op: &str, mut input: Vec<u8>) -> Result<(Method, String, Vec<u8>), Error> {
    if input.len() > MAX {
        return Err(Error::PayloadTooLarge);
    }
    let mut method = Method::POST;
    let route = match op {
        "capabilities" => {
            dto::decode::<dto::Empty>(&input)?;
            method = Method::GET;
            "capabilities".into()
        }
        "get" => {
            let v = dto::decode::<dto::EntrySelector>(&input)?;
            method = Method::GET;
            format!("entries/{}", v.fields().entry_id.value())
        }
        "history" => {
            let v = dto::decode::<dto::HistorySelector>(&input)?;
            method = Method::GET;
            format!(
                "entries/{}/revisions/{}",
                v.fields().entry_id.value(),
                v.fields().revision_id.value()
            )
        }
        "proposal" => {
            let v = dto::decode::<dto::ProposalSelector>(&input)?;
            method = Method::GET;
            format!("proposals/{}", v.fields().proposal_id.value())
        }
        "review" | "archive" | "purge" => {
            // Reject duplicates before extracting the CLI-only path field.
            parse_strict_json(&input).map_err(|_| Invalid)?;
            let mut v: Value = serde_json::from_slice(&input).map_err(|_| Invalid)?;
            let key = if op == "review" {
                "proposal_id"
            } else {
                "entry_id"
            };
            let id = v
                .as_object_mut()
                .and_then(|o| o.remove(key))
                .ok_or(Invalid)?;
            let id = dto::Id::try_from(id.as_str().ok_or(Invalid)?.to_owned())?;
            input = serde_json::to_vec(&v).map_err(|_| Invalid)?;
            if op == "review" {
                dto::decode::<dto::Review>(&input)?;
                format!("proposals/{}/review", id.value())
            } else {
                dto::decode::<dto::Retire>(&input)?;
                format!("entries/{}/{op}", id.value())
            }
        }
        "propose" => {
            dto::decode::<dto::Propose>(&input)?;
            "proposals".into()
        }
        "search" => {
            dto::decode::<dto::Search>(&input)?;
            "search".into()
        }
        "inbox" => {
            dto::decode::<dto::Inbox>(&input)?;
            "proposals/inbox".into()
        }
        "bind" | "source" | "revoke" | "retention" | "evidence" | "space" | "grant"
        | "withdraw" | "export-policy" => format!("admin/{op}"),
        _ => return Err(Invalid),
    };
    if method == Method::GET {
        input.clear()
    }
    Ok((method, format!("/api/v1/memory/{route}"), input))
}
struct Reply {
    bytes: Vec<u8>,
    failure: Option<Error>,
}
fn parse_reply(raw: &[u8]) -> Result<Reply, Error> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(NotReady)?;
    let body = &raw[split + 4..];
    if split > HEADER || body.len() > MAX_CLI_RESPONSE_BYTES {
        return Err(NotReady);
    }
    let header = std::str::from_utf8(&raw[..split]).map_err(|_| NotReady)?;
    let mut lines = header.split("\r\n");
    let status = lines
        .next()
        .and_then(|s| s.strip_prefix("HTTP/1.1 "))
        .and_then(|s| s.split_once(' '))
        .and_then(|(code, _)| code.parse::<u16>().ok())
        .ok_or(NotReady)?;
    let mut fields = std::collections::BTreeMap::new();
    for l in lines {
        let (name, value) = l.split_once(':').ok_or(NotReady)?;
        if fields
            .insert(name.to_ascii_lowercase(), value.trim())
            .is_some()
        {
            return Err(NotReady);
        }
    }
    if fields.contains_key("transfer-encoding")
        || fields.contains_key("content-encoding")
        || fields.get("content-type") != Some(&"application/json")
        || fields.get("cache-control") != Some(&"no-store")
        || fields
            .get("content-length")
            .and_then(|s| s.parse::<usize>().ok())
            != Some(body.len())
    {
        return Err(NotReady);
    }
    parse_strict_json(body).map_err(|_| NotReady)?;
    let v: Value = serde_json::from_slice(body).map_err(|_| NotReady)?;
    let negotiated = match (fields.get("singularity-memory-version"), v.get("version")) {
        (Some(&VERSION), Some(Value::String(version))) if version == VERSION => true,
        (None, Some(Value::Null)) => false,
        _ => return Err(NotReady),
    };
    if v.as_object().map(|o| o.len()) != Some(3) {
        return Err(NotReady);
    }
    dto::Id::try_from(v["operation_id"].as_str().ok_or(NotReady)?.to_owned())
        .map_err(|_| NotReady)?;
    let bytes = serde_json::to_vec(&v).map_err(|_| NotReady)?;
    if negotiated && matches!(status, 200 | 201) && v["data"].is_object() {
        return Ok(Reply {
            bytes,
            failure: None,
        });
    }
    let code: Error = serde_json::from_value(v["code"].clone()).map_err(|_| NotReady)?;
    if code.codes().0 != status
        || (!negotiated
            && !matches!(
                code,
                Invalid
                    | Error::UnsupportedVersion
                    | Error::QuotaExceeded
                    | Error::PayloadTooLarge
                    | Error::RequestTimeout
            ))
    {
        return Err(NotReady);
    }
    Ok(Reply {
        bytes,
        failure: Some(code),
    })
}
#[cfg(test)]
pub(crate) async fn online(port: u16, w: Wire) -> Result<Vec<u8>, Error> {
    let reply = exchange(port, w).await?;
    reply.failure.map_or(Ok(reply.bytes), Err)
}
async fn exchange(port: u16, w: Wire) -> Result<Reply, Error> {
    let mut socket = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|_| NotReady)?;
    let mut request=format!("{} {} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nSingularity-Client-Token: {}\r\nSingularity-Memory-Versions: {VERSION}\r\nConnection: close\r\n",w.method,w.path,w.actor.expose_for_one_time_display(),w.client.expose_for_one_time_display());
    if w.method == Method::POST {
        request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            w.body.len()
        ));
    }
    request.push_str("\r\n");
    socket
        .write_all(request.as_bytes())
        .await
        .map_err(|_| NotReady)?;
    socket.write_all(&w.body).await.map_err(|_| NotReady)?;
    let mut bytes = Vec::new();
    let max = MAX_CLI_RESPONSE_BYTES + HEADER + 4;
    socket
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| NotReady)?;
    if bytes.len() > max {
        return Err(NotReady);
    }
    parse_reply(&bytes)
}
async fn offline(
    config: &AppConfig,
    wire: Wire,
    deadline: Instant,
    owner_prompts: bool,
) -> Result<Vec<u8>, Error> {
    let session = crate::database::OfflineSession::acquire(config, owner_prompts)?;
    let writer = session.writer();
    let response = tokio::time::timeout_at(deadline.into(), wire.execute(writer, deadline))
        .await
        .map_err(|_| Error::RequestTimeout)
        .and_then(|result| result)
        .and_then(|env| {
            env.deliver(writer, deadline, |_, body| body)
                .map(|(_, body)| body)
        });
    session.close()?;
    response
}
async fn execute(
    config: &AppConfig,
    op: &str,
    local: bool,
    owner_prompts: bool,
) -> Result<(Vec<u8>, u8), Error> {
    let deadline = Instant::now() + Duration::from_secs(CLI_HTTP_TIMEOUT_SECS);
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("memory-stdin".into())
        .spawn(move || {
            let mut input = Vec::new();
            let result = std::io::stdin()
                .take(MAX as u64 + 1)
                .read_to_end(&mut input)
                .map(|_| input);
            let _ = tx.send(result);
        })
        .map_err(|_| NotReady)?;
    let input = tokio::time::timeout_at(deadline.into(), rx)
        .await
        .map_err(|_| Error::RequestTimeout)?
        .map_err(|_| NotReady)?
        .map_err(|_| Invalid)?;
    if let Some(task) = crate::database::memory_schema::maintenance::Task::parse(op, &input)? {
        if !local || !owner_prompts {
            return Err(Error::Forbidden);
        }
        return task.run(config, deadline).map(|body| (body, 0));
    }
    let (method, path, body) = selector(op, input)?;
    let w = Wire {
        method,
        path,
        body,
        actor: credential("SINGULARITY_TOKEN")?,
        client: credential("SINGULARITY_CLIENT_TOKEN")?,
    };
    if local {
        return offline(
            config,
            w,
            deadline.min(Instant::now() + Duration::from_secs(15)),
            owner_prompts,
        )
        .await
        .map(|body| (body, 0));
    }
    let reply = tokio::time::timeout_at(deadline.into(), exchange(config.port, w))
        .await
        .map_err(|_| Error::RequestTimeout)??;
    Ok((reply.bytes, reply.failure.map_or(0, |e| e.codes().1)))
}
pub(super) async fn run(
    config: &AppConfig,
    op: &str,
    local: bool,
    json: bool,
    owner_prompts: bool,
) -> u8 {
    let result = if json {
        execute(config, op, local, owner_prompts).await
    } else {
        Err(Invalid)
    };
    let (mut bytes, code) = match result {
        Ok(body) => body,
        Err(e) => (failure(e, true), e.codes().1),
    };
    bytes.push(b'\n');
    if std::io::stdout().lock().write_all(&bytes).is_err() {
        return 1;
    }
    code
}
