//! One immutable receipt at the last Core boundary. The receiving transport
//! must still prove its own H. An internal channel cannot certify HTTP output.
use super::*;
use crate::memory::service::Error;
use tokio::sync::oneshot;

#[derive(Debug)]
pub struct Envelope {
    pub status: u16,
    pub json: Vec<u8>,
    ticket: Option<Ticket>,
    pub(super) fresh_binding: bool,
}

#[derive(Debug)]
struct Ticket {
    generation: u64,
    clock: std::sync::Weak<InstanceClock>,
    horizon: crate::memory::service::Horizon,
}
impl Envelope {
    pub(super) fn arm(
        &mut self,
        clock: &std::sync::Arc<InstanceClock>,
        horizon: crate::memory::service::Horizon,
    ) -> std::result::Result<(), Error> {
        self.ticket = Some(Ticket {
            generation: clock.generation()?,
            clock: std::sync::Arc::downgrade(clock),
            horizon,
        });
        Ok(())
    }
    // A response can only reach the transport by consuming the writer's
    // single-use stamp. Drop the complete response if any later write began.
    pub(crate) fn deliver<T>(
        self,
        writer: &database::WriterHandle,
        deadline: Instant,
        prepare: impl FnOnce(u16, Vec<u8>) -> T,
    ) -> std::result::Result<(u64, T), Error> {
        let ticket = self.ticket.ok_or(Error::NotReady)?;
        if !ticket
            .clock
            .ptr_eq(&std::sync::Arc::downgrade(&writer.clock))
        {
            return Err(Error::NotReady);
        }
        let value = prepare(self.status, self.json);
        writer
            .clock
            .accept_output(ticket.generation, ticket.horizon, deadline, value)
    }
}
pub(crate) trait Finalize {
    fn finish(&mut self, cmd: &Command, end: i64) -> Result<()>;
}
impl Finalize for Receipt {
    fn finish(&mut self, _: &Command, _: i64) -> Result<()> {
        Ok(())
    }
}
impl Finalize for Envelope {
    fn finish(&mut self, cmd: &Command, end: i64) -> Result<()> {
        let limit = end
            .min(cmd.guard.horizon)
            .min(cmd.issued.saturating_add(15000));
        let h = crate::memory::service::Horizon::new(cmd.sample, Some(cmd.issued), Some(limit))
            .map_err(|_| deny())?;
        self.arm(&cmd.clock, h).map_err(|_| deny())
    }
}

pub struct Pending(pub(crate) oneshot::Receiver<std::result::Result<Envelope, Error>>);
impl Pending {
    pub async fn receive(self) -> std::result::Result<Envelope, Error> {
        self.0.await.map_err(|_| Error::AuditUnavailable)?
    }
}

pub(crate) fn public_error(error: DatabaseError) -> Error {
    match error.0.as_str() {
        "CONFLICT" => Error::Conflict,
        "memory operation unavailable" => Error::NotFound,
        "memory admission full" => Error::QuotaExceeded,
        "memory deadline reached" => Error::RequestTimeout,
        _ => Error::AuditUnavailable,
    }
}

pub(super) fn ident(s: String) -> Result<dto::Id> {
    dto::Id::try_from(s).map_err(|_| deny())
}
pub(super) fn success<T: serde::Serialize>(
    operation_id: dto::Id,
    data: T,
    status: u16,
) -> Result<Envelope> {
    let json = serde_json::to_vec(&dto::Success::new(operation_id, data)).map_err(|_| deny())?;
    check(json.len() <= 4 * 1024 * 1024)?;
    Ok(Envelope {
        status,
        json,
        ticket: None,
        fresh_binding: false,
    })
}

pub(crate) fn envelope(c: &Command, r: Receipt) -> Result<Envelope> {
    let op = ident(r.operation_id)?;
    let receipt_id = ident(r.receipt_id)?;
    if c.input.op == "bind" {
        let mut env = success(
            op,
            dto::BindingReceipt {
                receipt_id,
                binding_id: ident(r.binding_id.ok_or_else(deny)?)?,
            },
            200,
        )?;
        env.fresh_binding = r.fresh_binding;
        return Ok(env);
    }
    match (c.input.op.as_str(), r.candidate, r.review) {
        ("propose", Some((proposal, revision, entry)), None) => {
            let base_revision_id = c.input.body["base_revision_id"]
                .as_str()
                .map(|id| ident(id.to_owned()))
                .transpose()?;
            success(
                op,
                dto::Created {
                    receipt_id,
                    candidate: dto::Candidate {
                        proposal_id: ident(proposal)?,
                        candidate_revision_id: ident(revision)?,
                        proposal_version: dto::Time::try_from(1).map_err(|_| deny())?,
                        entry_id: ident(entry)?,
                        base_revision_id,
                    },
                },
                201,
            )
        }
        ("review", None, Some((version, revision))) => success(
            op,
            dto::Reviewed {
                receipt_id,
                proposal_version: dto::Time::try_from(u64::try_from(version).map_err(|_| deny())?)
                    .map_err(|_| deny())?,
                revision_id: revision.map(ident).transpose()?,
            },
            200,
        ),
        ("space", None, None) => success(
            op,
            dto::SpaceReceipt {
                receipt_id,
                space_id: ident(r.space_id.ok_or_else(deny)?)?,
            },
            200,
        ),
        ("grant" | "withdraw" | "export-policy", None, None) => {
            success(op, dto::Receipt { receipt_id }, 200)
        }
        ("archive" | "revoke" | "retention" | "purge" | "evidence" | "source", None, None) => {
            success(op, dto::Receipt { receipt_id }, 200)
        }
        _ => Err(deny()),
    }
}

fn validate_release(
    db: &Connection,
    c: &Command,
    id: &str,
    epoch: Uuid,
    committed: i64,
) -> Result<(i64, i64)> {
    verify_state(db)?;
    let now = utc(&c.clock)?;
    check(now >= committed)?;
    let current = guard(db, &c.proof, &c.input, c.confirmation.as_ref(), now)?;
    let old = &c.guard.authorization;
    let a = current.authorization;
    // Restrictive operations can rotate the epoch on their own commit.
    check(
        a.epoch == epoch
            && a.path == old.path
            && a.handle == old.handle
            && a.digest == old.digest
            && a.retry == old.retry,
    )?;
    let frame:J=decode(db.query_row(
        "SELECT l.payload FROM memory_service_receipts r JOIN audit_log l ON l.sequence=r.audit_seq
         WHERE r.id=? AND r.binding=? AND r.retry_key=? AND lower(hex(r.digest))=? AND l.action='MEMORY_COMMIT'",
        params![id,a.handle,a.retry,a.digest],|r|r.get(0))?)?;
    let delta = &frame["delta"];
    retry_allowed(db, delta, now)?;
    let mut horizon = access(db, c.proof.binding, &c.input, now)?.horizon;
    if matches!(c.input.op.as_str(), "propose" | "review") {
        let (candidate, _, _) = proposal(db, text(&delta["target"])?)?;
        horizon = horizon.min(candidate.deadline().ok_or_else(deny)?);
        if c.input.action() == "approve" {
            let expiry: i64 = db.query_row(
                "SELECT expires FROM memory_entries WHERE current_id=? AND status='Active'",
                [text(&delta["result"])?],
                |r| r.get(0),
            )?;
            horizon = horizon.min(expiry);
        }
    }
    Ok((now, horizon))
}

pub(crate) fn dispatch<T: Finalize, E>(
    db: &mut Connection,
    c: Command,
    reply: oneshot::Sender<std::result::Result<T, E>>,
    encode: impl FnOnce(&Command, Receipt) -> Result<T>,
    map: impl FnOnce(DatabaseError) -> E,
) {
    if reply.is_closed() {
        return;
    }
    let run = || {
        let (r, epoch, end) = execute(db, &c, || reply.is_closed())?;
        let id = r.receipt_id.clone();
        let value = encode(&c, r)?;
        // The mutation and audit have committed. Prevent other SQLite writers
        // from racing the final check even if they use another connection.
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (checked, horizon) = validate_release(&tx, &c, &id, epoch, end)?;
        Ok((value, tx, checked, horizon))
    };
    match run() {
        Err(e) => {
            let _ = reply.send(Err(map(e)));
        }
        Ok((mut value, _lease, checked, horizon)) => {
            let ok = utc(&c.clock).is_ok_and(|now| {
                now >= checked && before(&c, now, horizon).is_ok() && live(&c, now).is_ok()
            });
            if !ok || value.finish(&c, horizon).is_err() {
                let _ = reply.send(Err(map(deny())));
            } else {
                // No await, IO, callback or second writer turn before send.
                let _ = reply.send(Ok(value));
            }
        }
    }
}
