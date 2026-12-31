//! Only a host-startup switch can select the interactive path. The writer
//! independently requires the same consent under its locked snapshot.
use super::*;
use crate::{memory::service::Error, platform::consent};

pub(crate) enum Preparation {
    Ready(Box<Command>),
    Confirm(Box<Challenge>),
}

impl Challenge {
    pub(crate) fn prompt(&self) -> std::result::Result<(String, bool), Error> {
        let c = &self.0;
        let a = &c.guard.authorization;
        let mut fields = serde_json::Map::new();
        // Only closed vocabulary, canonical IDs, integers or null. Free text
        // remains bound by digest, and is never displayed as trusted UI.
        for key in [
            "namespace",
            "classification",
            "project_id",
            "agent_id",
            "shared_id",
            "target_actor_id",
            "client_id",
            "delivery",
            "space_id",
            "binding_id",
            "entry_id",
            "effect",
            "permission",
            "expires_ms",
            "source_id",
            "action",
            "expected_evidence",
            "next_evidence",
            "target",
            "revision_id",
            "base_revision_id",
            "proposal_id",
            "candidate_revision_id",
            "proposal_version",
            "mode",
            "kind",
        ] {
            if let Some(value) = c.input.body.get(key) {
                fields.insert(key.to_owned(), value.clone());
            }
        }
        let source = serde_json::to_string(&c.proof.binding).map_err(|_| Error::InternalError)?;
        let label=format!("Setujui sekali untuk respons lokal 1.0/{} {}\nPemohon {source}\nBinding {}\nParameter {}\nEpoch {}\nRetry {}\nDigest {}",
            c.input.op,c.input.path.as_deref().unwrap_or(""),a.handle,J::Object(fields),a.epoch,a.retry,a.digest);
        Ok((label, c.input.op == "bind"))
    }
}

impl database::WriterHandle {
    pub(crate) fn prepare_transport(
        &self,
        proof: Proof,
        route: Route<'_>,
        bytes: &[u8],
    ) -> Result<Preparation> {
        if !self.owner_prompts {
            return self
                .prepare_memory(proof, route, bytes, None)
                .map(|c| Preparation::Ready(Box::new(c)));
        }
        let c = self.stage_memory(proof, route, bytes, None, Mode::Inspect)?;
        Ok(if c.guard.requires_consent {
            Preparation::Confirm(Box::new(Challenge(c)))
        } else {
            Preparation::Ready(Box::new(c))
        })
    }
}

pub(crate) struct Response {
    pub env: Envelope,
    pub channel: Option<(SecretToken, consent::Display)>,
}
impl Response {
    pub(crate) fn deliver<T>(
        self,
        writer: &database::WriterHandle,
        deadline: Instant,
        prepare: impl FnOnce(u16, Vec<u8>) -> T,
    ) -> std::result::Result<(u64, T), Error> {
        let channel = if self.env.fresh_binding {
            Some(self.channel.ok_or(Error::NotReady)?)
        } else {
            None
        };
        let (n, (value, private)) = self.env.deliver(writer, deadline, |status, bytes| {
            (prepare(status, bytes), channel)
        })?;
        if let Some((token, sink)) = private {
            sink.send(token)?;
        }
        Ok((n, value))
    }
}
