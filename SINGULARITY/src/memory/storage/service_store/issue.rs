//! Independent proof for a target actor. Enrolment requires the trusted
//! owner challenge channel and explicit secret delivery, never JSON.
use super::*;
use crate::memory::service::Error;

pub(super) struct Commitments {
    actor: [u8; 32],
    client: [u8; 32],
    erased: bool,
}
pub(super) fn target(v: &J) -> Result<Binding> {
    binding(
        text(&v["target_actor_id"])?.to_owned(),
        text(&v["client_id"])?.to_owned(),
        text(&v["project_id"])?.to_owned(),
    )
}

impl database::WriterHandle {
    /// Trusted local host only. Caller must deliver the second result over
    /// its private credential channel. No token is returned by retry.
    pub async fn enroll_memory(
        &self,
        challenge: Challenge,
        owner: SecretToken,
        actor: SecretToken,
    ) -> std::result::Result<(Vec<u8>, Option<SecretToken>), Error> {
        let deadline = challenge.0.start + Duration::from_secs(15);
        let (op, secret) = self.prepare_binding(challenge, owner, actor)?;
        let env = self.submit_memory(op)?.receive().await?;
        let token = env.fresh_binding.then_some(secret);
        let (_, out) = env.deliver(self, deadline, move |_, json| (json, token))?;
        Ok(out)
    }
    pub(crate) fn prepare_binding(
        &self,
        challenge: Challenge,
        owner: SecretToken,
        actor: SecretToken,
    ) -> std::result::Result<(Command, SecretToken), Error> {
        if challenge.0.input.op != "bind" {
            return Err(Error::InvalidRequest);
        }
        let mut op = self
            .confirm_memory(challenge, owner)
            .map_err(public_error)?;
        let (secret, proof) = {
            let db =
                database::open_reader_connection(self.db_path()).map_err(|_| Error::NotReady)?;
            let tx = db.unchecked_transaction().map_err(|_| Error::NotReady)?;
            let mut policy = load(&tx).map_err(public_error)?;
            let dest = target(&op.input.body).map_err(public_error)?;
            let secret = policy
                .enroll(
                    op.confirmation.as_ref().ok_or(Error::Forbidden)?,
                    &actor,
                    dest,
                    Delivery::Local,
                )
                .map_err(|_| Error::InvalidCredentials)?;
            let proof = Commitments {
                actor: actor.sha256(),
                client: secret.sha256(),
                erased: false,
            };
            (secret, proof)
        };
        op.input.registration = Some(proof);
        Ok((op, secret))
    }
}

pub(super) fn active(db: &Connection, i: &Input) -> Result<()> {
    let proof = i.registration.as_ref().ok_or_else(deny)?;
    check(!proof.erased && db.query_row("SELECT EXISTS(SELECT 1 FROM agents WHERE id=? AND status='ACTIVE' AND token_hash=?)",params![text(&i.body["target_actor_id"])?,proof.actor],|r|r.get(0))?)
}

pub(super) fn apply(db: &Connection, i: &Input, d: &mut J) -> Result<()> {
    let proof = i.registration.as_ref().ok_or_else(deny)?;
    let dest = target(&i.body)?;
    let (actor, client, project) = (id(dest.actor)?, id(dest.client)?, id(dest.project)?);
    // Rotation is explicit. Reject replacement until revoke commits.
    check(!db.query_row(
        "SELECT EXISTS(SELECT 1 FROM memory_bindings WHERE actor=? AND client=? AND project=?)",
        params![actor, client, project],
        |r| r.get::<_, bool>(0),
    )?)?;
    db.execute(
        "INSERT INTO memory_bindings VALUES(?,?,?,?,?,?)",
        params![
            actor,
            client,
            project,
            encode(Delivery::Local)?,
            proof.actor,
            proof.client
        ],
    )?;
    db.execute(
        "INSERT INTO memory_binding_handles VALUES(?,?,?,?)",
        params![text(&d["target"])?, actor, client, project],
    )?;
    let commitment = |h: &[u8; 32]| {
        if proof.erased {
            hex::encode(h)
        } else {
            hash(h)
        }
    };
    d["account_commitment"] = json!(commitment(&proof.actor));
    d["client_commitment"] = json!(commitment(&proof.client));
    Ok(())
}

pub(super) fn reconstruct(src: &Connection, d: &J) -> Result<Commitments> {
    let dest = target(&d["input"])?;
    let live:Option<([u8;32],[u8;32])>=src.query_row("SELECT b.actor_hash,b.client_hash FROM memory_binding_handles h JOIN memory_bindings b USING(actor,client,project) WHERE h.id=? AND h.actor=? AND h.client=? AND h.project=?",
        params![text(&d["target"])?,id(dest.actor)?,id(dest.client)?,id(dest.project)?],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    let a = &d["account_commitment"];
    let c = &d["client_commitment"];
    match live {
        Some((actor, client)) => {
            check(hash(&actor) == *a && hash(&client) == *c)?;
            Ok(Commitments {
                actor,
                client,
                erased: false,
            })
        }
        None => Ok(Commitments {
            actor: raw(a)?.try_into().map_err(|_| deny())?,
            client: raw(c)?.try_into().map_err(|_| deny())?,
            erased: true,
        }),
    }
}
pub(super) fn removed(i: &Input) -> bool {
    i.registration.as_ref().is_some_and(|p| p.erased)
}
