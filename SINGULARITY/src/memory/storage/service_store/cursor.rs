//! Instance-only keysets. A page stores no query, body, title or raw handle.
use crate::memory::service::{Error, Horizon, Sample};
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::HashMap;

pub(super) type Rank = (Reverse<bool>, Reverse<usize>, Reverse<i64>, uuid::Uuid);

#[derive(PartialEq)]
pub(super) struct Context {
    pub handle: String,
    pub space: String,
    pub epochs: (String, i64, i64),
    pub query: [u8; 32],
    pub limit: usize,
    pub op: &'static str,
    pub version: &'static str,
    pub ranking: u8,
}
pub(super) struct PageState {
    pub context: Context,
    pub horizon: Horizon,
    pub after: Option<Rank>,
}

#[derive(Default)]
pub struct Pages(HashMap<[u8; 32], PageState>);
fn digest(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}
impl Pages {
    /// Sweep stale selectors before the next writer turn, including when a
    /// successful purge lost its reply. Storage errors cannot preserve cursors.
    pub(crate) fn reconcile(&mut self, db: &rusqlite::Connection) {
        if self.0.is_empty() {
            return;
        }
        let Ok(mut stmt)=db.prepare("SELECT c.policy_epoch,s.policy_epoch,s.catalog_epoch FROM memory_catalog c CROSS JOIN memory_spaces s WHERE s.id=?") else{
            self.clear();return;
        };
        self.0.retain(|_, v| {
            stmt.query_row([&v.context.space], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .is_ok_and(|epochs| epochs == v.context.epochs)
        });
    }
    pub(super) fn clear(&mut self) {
        self.0.clear()
    }
    pub(super) fn begin(
        &mut self,
        ctx: Context,
        token: Option<&str>,
        start: Sample,
        floor: i64,
        until: i64,
    ) -> Result<PageState, Error> {
        let horizon = Horizon::new(start, Some(floor), Some(until))?;
        self.0.retain(|_, v| {
            v.horizon.check(start).is_ok()
                && v.context.epochs.0 == ctx.epochs.0
                && (v.context.space != ctx.space || v.context.epochs == ctx.epochs)
        });
        if let Some(t) = token {
            let key = digest(t);
            let prior = self.0.get(&key).ok_or(Error::InvalidCursor)?;
            if prior.context != ctx {
                return Err(Error::InvalidCursor);
            }
            return self.0.remove(&key).ok_or(Error::InvalidCursor);
        }
        Ok(PageState {
            context: ctx,
            horizon,
            after: None,
        })
    }
    pub(super) fn reserve(&self, ctx: &Context) -> Result<String, Error> {
        if self.0.len() >= 512
            || self
                .0
                .values()
                .filter(|v| v.context.handle == ctx.handle)
                .count()
                >= 32
        {
            return Err(Error::QuotaExceeded);
        }
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).map_err(|_| Error::InternalError)?;
        let value = hex::encode(b);
        if self.0.contains_key(&digest(&value)) {
            return Err(Error::InternalError);
        }
        Ok(value)
    }
    pub(super) fn commit(&mut self, value: &str, state: PageState) {
        self.0.insert(digest(value), state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn context(binding: &str) -> Context {
        Context {
            handle: binding.into(),
            space: "test".into(),
            epochs: ("epoch".into(), 1, 1),
            query: [1; 32],
            limit: 1,
            op: "search",
            version: "1.0",
            ranking: 1,
        }
    }
    #[test]
    fn quota_is_per_binding_and_cursor_cannot_renew_monotonic_deadline() {
        let mut pages = Pages::default();
        let at = |elapsed_ms| Sample {
            utc_ms: 100,
            elapsed_ms,
        };
        let mut tokens = Vec::new();
        for _ in 0..32 {
            let state = pages.begin(context("a"), None, at(0), 99, 500).unwrap();
            let token = pages.reserve(&state.context).unwrap();
            pages.commit(&token, state);
            tokens.push(token);
        }
        assert_eq!(
            pages.reserve(&context("a")).unwrap_err(),
            Error::QuotaExceeded
        );
        assert!(pages.reserve(&context("b")).is_ok());
        assert!(pages
            .begin(context("b"), Some(&tokens[0]), at(1), 99, 500)
            .is_err());
        let old = pages
            .begin(context("a"), Some(&tokens[0]), at(399), 99, 600)
            .unwrap();
        let next = pages.reserve(&old.context).unwrap();
        pages.commit(&next, old);
        assert!(matches!(
            pages.begin(context("a"), Some(&next), at(400), 99, 800),
            Err(Error::InvalidCursor)
        ));
        assert!(pages.0.is_empty());
    }
}
