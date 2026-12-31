//! Loopback memory v1. No request names, credentials or payloads enter logs.
use super::{valid_host, AppState};
use crate::authentication::SecretToken;
use crate::database::WriterHandle;
#[cfg(test)]
use crate::memory::service::clock::Edge;
use crate::memory::service::{self, dto, Error};
use crate::memory::storage::{
    service_store::{
        host::{self, Preparation},
        public_error, Lookup, Pending, Route,
    },
    Proof,
};
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode},
    response::Response,
};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use Error::InvalidRequest as Invalid;

const CLIENT: &str = "singularity-client-token";
const VERSIONS: &str = "singularity-memory-versions";
const VERSION: &str = "singularity-memory-version";
const LIMIT: usize = crate::config::MAX_BODY_BYTES;

fn one<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, Error> {
    let mut values = headers.get_all(name).iter();
    let first = values
        .next()
        .ok_or(Invalid)?
        .to_str()
        .map_err(|_| Invalid)?;
    if first.is_empty() || values.next().is_some() {
        return Err(Invalid);
    }
    Ok(first)
}
fn token(s: &str) -> Result<SecretToken, Error> {
    if !s.bytes().all(|b| b.is_ascii_graphic() && b != b',') {
        return Err(Invalid);
    }
    SecretToken::from_raw(s.into()).map_err(|_| Error::InvalidCredentials)
}

fn frame(req: &Request) -> Result<usize, Error> {
    let h = req.headers();
    if req.uri().query().is_some()
        || req.uri().authority().is_some()
        || !valid_host(one(h, "host")?)
        || [
            "transfer-encoding",
            "content-encoding",
            "expect",
            "trailer",
            "upgrade",
            "origin",
        ]
        .iter()
        .any(|n| h.contains_key(*n))
    {
        return Err(Invalid);
    }
    let len = if h.contains_key("content-length") {
        let n = one(h, "content-length")?;
        if !n.bytes().all(|c| c.is_ascii_digit()) {
            return Err(Invalid);
        }
        n.parse::<usize>().map_err(|_| Invalid)?
    } else {
        0
    };
    match *req.method() {
        Method::GET if len == 0 && !h.contains_key("content-type") => {}
        Method::POST
            if len > 0 && one(h, "content-type")?.eq_ignore_ascii_case("application/json") => {}
        _ => return Err(Invalid),
    }
    if len > LIMIT {
        return Err(Error::PayloadTooLarge);
    }
    Ok(len)
}
fn response(status: u16, body: Vec<u8>, negotiated: bool) -> Response {
    let mut output = Response::new(Body::from(body));
    *output.status_mut() =
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let h = output.headers_mut();
    h.insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    h.insert(
        "content-type",
        axum::http::HeaderValue::from_static("application/json"),
    );
    if negotiated {
        h.insert(
            VERSION,
            axum::http::HeaderValue::from_static(service::VERSION),
        );
    }
    output
}
pub(crate) fn failure(code: Error, negotiated: bool) -> Vec<u8> {
    let op = dto::Id::try_from(crate::config::new_uuid_v4()).expect("core UUID v4");
    serde_json::to_vec(&dto::Failure::new(op, code, negotiated)).expect("closed error envelope")
}

pub(crate) struct Wire {
    pub(crate) actor: SecretToken,
    pub(crate) client: SecretToken,
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) body: Vec<u8>,
}
enum Staged {
    Read(Proof, Lookup, Vec<u8>),
    Write(Preparation),
}
impl Wire {
    fn stage(self, writer: WriterHandle) -> Result<Staged, Error> {
        let Self {
            actor,
            client,
            method,
            path,
            body,
        } = self;
        let proof = writer.resolve_memory(actor, client)?;
        let path = path.strip_prefix("/api/v1/memory/").ok_or(Invalid)?;
        if path.len() > 128
            || !path
                .bytes()
                .all(|v| v.is_ascii_lowercase() || v.is_ascii_digit() || matches!(v, b'-' | b'/'))
        {
            return Err(Invalid);
        }
        let path: Vec<_> = path.split('/').collect();
        let id = |s: &str| dto::Id::try_from(s.to_owned()).map(|_| s.to_owned());
        if method == Method::GET && body.is_empty() {
            let (op, selector) = match path.as_slice() {
                ["capabilities"] => (Lookup::Capabilities, serde_json::json!({})),
                ["entries", e] => (Lookup::Get, serde_json::json!({"entry_id":id(e)?})),
                ["entries", e, "revisions", r] => (
                    Lookup::History,
                    serde_json::json!({"entry_id":id(e)?,"revision_id":id(r)?}),
                ),
                ["proposals", p] => (Lookup::Proposal, serde_json::json!({"proposal_id":id(p)?})),
                _ => return Err(Invalid),
            };
            return Ok(Staged::Read(proof, op, selector.to_string().into_bytes()));
        }
        if method != Method::POST {
            return Err(Invalid);
        }
        let route = match path.as_slice() {
            ["search"] => return Ok(Staged::Read(proof, Lookup::Search, body)),
            ["proposals", "inbox"] => return Ok(Staged::Read(proof, Lookup::Inbox, body)),
            ["proposals"] => {
                dto::decode::<dto::Propose>(&body)?;
                Route::Propose
            }
            ["proposals", p, "review"] => {
                id(p)?;
                dto::decode::<dto::Review>(&body)?;
                Route::Review(p)
            }
            ["entries", e, "archive"] => {
                id(e)?;
                dto::decode::<dto::Retire>(&body)?;
                Route::Archive(e)
            }
            ["entries", e, "purge"] => {
                id(e)?;
                dto::decode::<dto::Retire>(&body)?;
                Route::Purge(e)
            }
            ["admin", "bind"] => {
                dto::decode::<dto::Bind>(&body)?;
                Route::Bind
            }
            ["admin", "space"] => {
                dto::decode::<dto::Space>(&body)?;
                Route::Space
            }
            ["admin", "grant"] => {
                dto::decode::<dto::Grant>(&body)?;
                Route::Grant
            }
            ["admin", "withdraw"] => {
                dto::decode::<dto::Withdraw>(&body)?;
                Route::Withdraw
            }
            ["admin", "export-policy"] => {
                dto::decode::<dto::ExportPolicy>(&body)?;
                Route::ExportPolicy
            }
            ["admin", "revoke"] => {
                dto::decode::<dto::Revoke>(&body)?;
                Route::Revoke
            }
            ["admin", "retention"] => {
                dto::decode::<dto::Retention>(&body)?;
                Route::Retention
            }
            ["admin", "source"] => {
                dto::decode::<dto::SourceControl>(&body)?;
                Route::Source
            }
            ["admin", "evidence"] => {
                dto::decode::<dto::EvidenceControl>(&body)?;
                Route::Evidence
            }
            _ => return Err(Invalid),
        };
        // Transport credentials and client fields never prove consent.
        let op = writer
            .prepare_transport(proof, route, &body)
            .map_err(public_error)?;
        Ok(Staged::Write(op))
    }
    pub(crate) async fn execute(
        self,
        writer: &WriterHandle,
        deadline: Instant,
    ) -> Result<host::Response, Error> {
        let worker = writer.clone();
        let staged = tokio::task::spawn_blocking(move || self.stage(worker))
            .await
            .map_err(|_| Error::InternalError)??;
        if Instant::now() >= deadline {
            return Err(Error::RequestTimeout);
        }
        #[cfg(test)]
        writer.clock.probe.hit(Edge::BeforeQueue, 0).await;
        let mut channel = None;
        let pending: Pending = match staged {
            Staged::Read(proof, op, bytes) => {
                use crate::memory::storage::service_store::InspectRead;
                let worker = writer.clone();
                let read =
                    tokio::task::spawn_blocking(move || worker.inspect_read(proof, op, &bytes))
                        .await
                        .map_err(|_| Error::NotReady)??;
                let q = match read {
                    InspectRead::Plain(q) => *q,
                    InspectRead::Consent(req, label) => {
                        let approval = tokio::task::spawn_blocking(move || {
                            crate::platform::consent::confirm(label, false, deadline)
                        })
                        .await
                        .map_err(|_| Error::NotReady)??;
                        req.confirm(approval.owner)
                    }
                };
                if Instant::now() >= deadline {
                    return Err(Error::RequestTimeout);
                }
                writer.enqueue_query(q)?
            }
            Staged::Write(Preparation::Ready(command)) => writer.submit_memory(*command)?,
            Staged::Write(Preparation::Confirm(challenge)) => {
                let (label, bind) = challenge.prompt()?;
                let confirmed = tokio::task::spawn_blocking(move || {
                    crate::platform::consent::confirm(label, bind, deadline)
                })
                .await
                .map_err(|_| Error::NotReady)??;
                let worker = writer.clone();
                let (command, private) = tokio::task::spawn_blocking(move || {
                    if bind {
                        let (op, secret) = worker.prepare_binding(
                            *challenge,
                            confirmed.owner,
                            confirmed.actor.ok_or(Error::Forbidden)?,
                        )?;
                        Ok((
                            op,
                            Some((secret, confirmed.display.ok_or(Error::NotReady)?)),
                        ))
                    } else {
                        worker
                            .confirm_memory(*challenge, confirmed.owner)
                            .map(|op| (op, None))
                            .map_err(public_error)
                    }
                })
                .await
                .map_err(|_| Error::NotReady)??;
                if Instant::now() >= deadline {
                    return Err(Error::RequestTimeout);
                }
                channel = private;
                writer.submit_memory(command)?
            }
        };
        Ok(host::Response {
            env: pending.receive().await?,
            channel,
        })
    }
}

pub(super) async fn handle(State(state): State<AppState>, req: Request) -> Response {
    let budget = state.request_timeout.min(Duration::from_secs(15));
    let deadline = Instant::now() + budget;
    let mut negotiated = false;
    let active = state.concurrency.clone().try_acquire_owned();
    let result = tokio::time::timeout(budget, async {
        let _permit = active.map_err(|_| Error::QuotaExceeded)?;
        let len = frame(&req)?;
        let h = req.headers();
        service::negotiate(&[one(h, VERSIONS)?])?;
        negotiated = true;
        if !state.ready.load(Ordering::Acquire) {
            return Err(Error::NotReady);
        }
        let actor = if h.contains_key("authorization") {
            token(
                one(h, "authorization")?
                    .strip_prefix("Bearer ")
                    .ok_or(Error::InvalidCredentials)?,
            )?
        } else {
            return Err(Error::InvalidCredentials);
        };
        if !h.contains_key(CLIENT) {
            return Err(Error::InvalidCredentials);
        }
        let client = token(one(h, CLIENT)?)?;
        let (p, body) = req.into_parts();
        let body = to_bytes(body, LIMIT).await.map_err(|_| Invalid)?;
        if body.len() != len {
            return Err(Invalid);
        }
        let wire = Wire {
            actor,
            client,
            path: p.uri.path().into(),
            method: p.method,
            body: body.to_vec(),
        };
        let env = wire.execute(&state.writer, deadline).await?;
        // Last poll of this HTTP request. No suspension, worker or serializing
        // step after acceptance. Both headers and the full body move together.
        #[cfg(test)]
        state.writer.clock.probe.hit(Edge::BeforeOutput, 0).await;
        let (_n, out) = env.deliver(&state.writer, deadline, |status, json| {
            response(status, json, true)
        })?;
        #[cfg(test)]
        state.writer.clock.probe.hit(Edge::AfterOutput, _n).await;
        Ok(out)
    })
    .await
    .unwrap_or(Err(Error::RequestTimeout));
    result.unwrap_or_else(|e| {
        if matches!(
            e,
            Invalid
                | Error::UnsupportedVersion
                | Error::InvalidCredentials
                | Error::PayloadTooLarge
                | Error::RequestTimeout
        ) {
            state.writer.reject_memory(crate::config::now_unix_ms());
        }
        response(e.codes().0, failure(e, negotiated), negotiated)
    })
}
