use super::*;
#[path = "storage/mod.rs"]
pub mod storage;
use crate::authentication::{
    authenticate_owner, authenticate_token, constant_time_eq_32, AgentRole, SecretToken,
};
use crate::config::now_unix_ms;
use rusqlite::Connection;
use std::time::{Duration, Instant};

// A live SQLite statement can pin an old WAL snapshot even in autocommit.
fn fresh_reader(db: &Connection) -> bool {
    db.is_autocommit() && !db.is_busy()
}
use std::collections::{HashMap, HashSet};

/// Deliberately indistinguishable failures to avoid existence and role oracles.
#[derive(Debug, PartialEq, Eq)]
pub struct Denied;

pub struct Credentials<'a> {
    pub actor: &'a SecretToken,
    pub client: &'a SecretToken,
    pub binding: Binding,
}

struct Enrollment {
    actor_proof: [u8; 32],
    proof: [u8; 32],
    delivery: Delivery,
}

/// Non-cloneable, one use, tied to this policy generation and exact request.
///
/// ```compile_fail,E0382
/// use singularity::memory::Approval;
/// fn replay(proof: Approval) {
///     drop(proof);
///     drop(proof);
/// }
/// ```
pub struct Approval {
    owner_proof: [u8; 32],
    issued_ms: i64,
    issued: Instant,
    epoch: Uuid,
    binding: Binding,
    request: Request,
    expires_ms: i64,
}

/// Volatile authorization state, never a memory store. One policy per trusted core.
/// Requires a current Slice 1 connection, not a caller-supplied identity or role.
pub struct Policy<'db> {
    db: &'db Connection,
    owner: ActorId,
    clients: HashMap<Binding, Enrollment>,
    rules: Vec<Rule>,
    sources: HashSet<(ProjectId, SourceId)>,
    epoch: Uuid,
    quarantined: bool,
    writer_transaction: bool,
}

impl<'db> Policy<'db> {
    pub fn new(db: &'db Connection, owner: &SecretToken) -> Result<Self, Denied> {
        if !fresh_reader(db) {
            return Err(Denied);
        }
        let account = authenticate_owner(db, owner).map_err(|_| Denied)?;
        Ok(Self {
            db,
            owner: ActorId::parse(&account.id).map_err(|_| Denied)?,
            clients: HashMap::new(),
            rules: Vec::new(),
            sources: HashSet::new(),
            epoch: Uuid::new_v4(),
            quarantined: false,
            writer_transaction: false,
        })
    }

    // Only the storage module can build this variant, after BEGIN IMMEDIATE.
    fn current_snapshot(&self) -> bool {
        if self.writer_transaction {
            !self.db.is_autocommit() && !self.db.is_busy()
        } else {
            fresh_reader(self.db)
        }
    }

    fn require_owner(&self, token: &SecretToken) -> Result<(), Denied> {
        if self.quarantined || !self.current_snapshot() {
            return Err(Denied);
        }
        let account = authenticate_owner(self.db, token).map_err(|_| Denied)?;
        if ActorId::parse(&account.id).map_err(|_| Denied)? != self.owner {
            return Err(Denied);
        }
        Ok(())
    }

    /// Bind a new client, or rotate its proof. Re-enrollment never carries grants.
    pub fn enroll(
        &mut self,
        owner: &SecretToken,
        actor: &SecretToken,
        binding: Binding,
        delivery: Delivery,
    ) -> Result<SecretToken, Denied> {
        self.require_owner(owner)?;
        let account = authenticate_token(self.db, actor).map_err(|_| Denied)?;
        if ActorId::parse(&account.id).map_err(|_| Denied)? != binding.actor
            || (account.role == AgentRole::Owner) != (binding.actor == self.owner)
            || (account.role == AgentRole::Owner && delivery != Delivery::Local)
            || delivery == Delivery::Unknown
        {
            return Err(Denied);
        }
        let token = SecretToken::generate().map_err(|_| Denied)?;
        self.forget(binding);
        self.clients.insert(
            binding,
            Enrollment {
                actor_proof: actor.sha256(),
                proof: token.sha256(),
                delivery,
            },
        );
        Ok(token)
    }

    fn forget(&mut self, binding: Binding) {
        self.clients.remove(&binding);
        self.rules.retain(|r| r.binding != binding);
        self.epoch = Uuid::new_v4();
    }

    pub fn revoke(&mut self, owner: &SecretToken, binding: Binding) -> Result<(), Denied> {
        self.require_owner(owner)?;
        self.forget(binding);
        Ok(())
    }

    /// Prevent serving any restored state. Reconciliation belongs to a later phase.
    pub fn quarantine(&mut self) {
        self.quarantined = true;
        self.clients.clear();
        self.rules.clear();
        self.sources.clear();
        self.epoch = Uuid::new_v4();
    }

    pub fn set_source(
        &mut self,
        owner: &SecretToken,
        project: ProjectId,
        source: SourceId,
        allowed: bool,
    ) -> Result<(), Denied> {
        self.require_owner(owner)?;
        if allowed {
            self.sources.insert((project, source));
        } else {
            self.sources.remove(&(project, source));
        }
        self.epoch = Uuid::new_v4();
        Ok(())
    }

    fn in_scope(&self, b: Binding, scope: Scope) -> bool {
        Self::matches_scope(self.owner, b, scope)
    }

    // Shared by the 2A engine and P1's pure prerequisite model.
    pub(super) fn matches_scope(owner: ActorId, b: Binding, scope: Scope) -> bool {
        scope.valid()
            && match scope.namespace {
                Namespace::Owner => b.actor == owner,
                Namespace::Agent { project, actor } => {
                    b.project == project && b.actor == actor && actor != owner
                }
                Namespace::Project(p) => b.project == p,
                Namespace::Shared(_) => true, // Exact recipient binding still needs a grant.
            }
    }

    /// Additive rules. A live deny wins at either space or object level.
    pub fn add_rule(&mut self, owner: &SecretToken, rule: Rule) -> Result<(), Denied> {
        self.require_owner(owner)?;
        if !self.clients.contains_key(&rule.binding)
            || !self.in_scope(rule.binding, rule.scope)
            || rule.expires_ms <= now_unix_ms()
            || (rule.effect == Effect::Allow
                && rule.binding.actor != self.owner
                && matches!(
                    rule.permission,
                    Permission::Admin | Permission::Delete | Permission::Share
                ))
        {
            return Err(Denied);
        }
        if !self.rules.contains(&rule) {
            self.rules.push(rule);
            self.epoch = Uuid::new_v4();
        }
        Ok(())
    }

    /// Stop granting the named operation without removing any explicit denial.
    pub fn withdraw(
        &mut self,
        owner: &SecretToken,
        binding: Binding,
        scope: Scope,
        permission: Permission,
    ) -> Result<(), Denied> {
        self.require_owner(owner)?;
        self.rules.retain(|r| {
            r.effect == Effect::Deny
                || r.binding != binding
                || r.scope != scope
                || r.permission != permission
        });
        self.epoch = Uuid::new_v4();
        Ok(())
    }

    /// Issue a one-shot approval. Even an approval never overrides ACLs.
    pub fn approve(
        &self,
        owner: &SecretToken,
        binding: Binding,
        request: Request,
        expires_ms: i64,
        byte_limit: u64,
    ) -> Result<Approval, Denied> {
        self.require_owner(owner)?;
        let issued = Instant::now();
        let now = now_unix_ms();
        if now <= 0
            || expires_ms <= now
            || expires_ms.saturating_sub(now) > 300_000
            || !self.in_scope(binding, request.revision.scope)
            || !self.clients.contains_key(&binding)
        {
            return Err(Denied);
        }
        if let Action::Export(e) = request.action {
            if self.clients.get(&binding).ok_or(Denied)?.delivery
                != Delivery::Forwarding(e.destination)
                || e.bytes == 0
                || e.bytes > byte_limit
                || e.cost_micros != 0
                || !matches!(
                    request.revision.scope.class,
                    Classification::Project | Classification::Shared
                )
            {
                return Err(Denied);
            }
        }
        Ok(Approval {
            owner_proof: owner.sha256(),
            issued_ms: now,
            issued,
            epoch: self.epoch,
            binding,
            request,
            expires_ms,
        })
    }

    fn allowed(
        &self,
        binding: Binding,
        scope: Scope,
        entry: Option<EntryId>,
        p: Permission,
        now: i64,
    ) -> bool {
        Self::matches_rules(&self.rules, binding, scope, entry, p, now)
    }

    pub(super) fn matches_rules(
        rules: &[Rule],
        binding: Binding,
        scope: Scope,
        entry: Option<EntryId>,
        p: Permission,
        now: i64,
    ) -> bool {
        let mut allow = false;
        for rule in rules {
            if rule.binding != binding
                || rule.scope != scope
                || rule.permission != p
                || (rule.entry.is_some() && rule.entry != entry)
                || rule.expires_ms <= now
            {
                continue;
            }
            match rule.effect {
                Effect::Deny => return false,
                Effect::Allow => allow = true,
            }
        }
        allow
    }

    /// Check both independent proofs on each use. A decision must never be cached.
    pub fn authorize(
        &self,
        credentials: Credentials<'_>,
        request: Request,
        approval: Option<Approval>,
    ) -> Result<Decision, Denied> {
        if self.quarantined || !self.current_snapshot() {
            return Err(Denied);
        }
        let account = authenticate_token(self.db, credentials.actor).map_err(|_| Denied)?;
        let b = credentials.binding;
        let client = self.clients.get(&b).ok_or(Denied)?;
        if ActorId::parse(&account.id).map_err(|_| Denied)? != b.actor
            || !constant_time_eq_32(&credentials.actor.sha256(), &client.actor_proof)
            || !constant_time_eq_32(&credentials.client.sha256(), &client.proof)
        {
            return Err(Denied);
        }
        let is_owner = b.actor == self.owner;
        if is_owner != (account.role == AgentRole::Owner) {
            return Err(Denied);
        }
        let r = request.revision;
        if !self.in_scope(b, r.scope)
            || r.owner != self.owner
            || r.parent == Some(r.id)
            || r.origin.recorded_ms <= 0
        {
            return Err(Denied);
        }

        let now;
        let consent = if let Some(a) = approval {
            if a.epoch != self.epoch || a.binding != b || a.request != request {
                return Err(Denied);
            }
            // Check issuer and recipient together in one current SQLite snapshot.
            let valid: bool = self
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM agents WHERE id=?1 AND role='OWNER'
                 AND status='ACTIVE' AND token_hash=?2)
                 AND EXISTS(SELECT 1 FROM agents WHERE id=?3 AND role=?4
                 AND status='ACTIVE' AND token_hash=?5)",
                    rusqlite::params![
                        self.owner.uuid().to_string(),
                        a.owner_proof.as_slice(),
                        account.id,
                        if is_owner { "OWNER" } else { "AGENT" },
                        client.actor_proof.as_slice()
                    ],
                    |row| row.get(0),
                )
                .map_err(|_| Denied)?;
            now = now_unix_ms();
            if !valid
                || now < a.issued_ms
                || now >= a.expires_ms
                || a.issued.elapsed() >= Duration::from_millis((a.expires_ms - a.issued_ms) as u64)
            {
                return Err(Denied);
            }
            true
        } else {
            now = now_unix_ms();
            false
        };
        if now < r.origin.recorded_ms {
            return Err(Denied);
        }
        let permit = |p| self.allowed(b, r.scope, Some(r.entry), p, now);
        if r.scope.class == Classification::Sensitive && !consent {
            return Err(Denied);
        }
        if matches!(
            request.action,
            Action::Admin | Action::Delete | Action::Retire(_) | Action::Share(_)
        ) && (!is_owner || !consent)
        {
            return Err(Denied);
        }

        // Retirement only restricts visibility. Allow it for expired records
        // and withdrawn sources without exposing their data.
        if let Action::Retire(next) = request.action {
            return if client.delivery == Delivery::Local
                && permit(Permission::Admin)
                && matches!(next, State::Archived | State::Revoked)
                && r.can_transition(r.id, next)
            {
                Ok(Decision::OwnerOperation)
            } else {
                Err(Denied)
            };
        }
        // Purge is an owner decision about a tombstone, never a read.
        if request.action == Action::Delete {
            return if permit(Permission::Delete) && r.can_transition(r.id, State::Purged) {
                Ok(Decision::OwnerOperation)
            } else {
                Err(Denied)
            };
        }
        if r.deadline().ok_or(Denied)? <= now
            || matches!(
                r.state,
                State::Rejected | State::Revoked | State::Archived | State::Purged
            )
        {
            return Err(Denied);
        }
        match r.origin.source {
            Source::OwnerInput if r.origin.author != self.owner => return Err(Denied),
            Source::AgentProposal if r.origin.author == self.owner => return Err(Denied),
            Source::ProjectReference(project, id)
                if project != b.project || !self.sources.contains(&(project, id)) =>
            {
                return Err(Denied)
            }
            _ => {}
        }
        if r.kind == Kind::AgentPreference && !matches!(r.scope.namespace, Namespace::Agent { .. })
        {
            return Err(Denied);
        }
        if r.kind == Kind::OwnerPreference
            && (r.origin.author != self.owner || r.scope.namespace != Namespace::Owner)
        {
            return Err(Denied);
        }
        if matches!(r.scope.namespace,Namespace::Agent{actor,..} if actor!=r.origin.author) {
            return Err(Denied);
        }

        let active = r.state == State::Active
            && !matches!(r.origin.evidence, Evidence::Stale | Evidence::Disputed);
        let readable = |view| match view {
            View::Metadata => active && permit(Permission::Search),
            View::Content => active && permit(Permission::Read),
            View::History => {
                matches!(r.state, State::Active | State::Superseded)
                    && permit(Permission::Read)
                    && permit(Permission::History)
            }
        };
        let local = client.delivery == Delivery::Local;
        match request.action {
            Action::Local(view) if local && readable(view) => Ok(Decision::Local(view)),
            Action::Propose
                if r.state == State::Proposed
                    && r.origin.author == b.actor
                    && r.parent.is_none()
                    && permit(Permission::Write) =>
            {
                Ok(Decision::ProposalOnly)
            }
            Action::ProposeUpdate
                if local
                    && r.state == State::Active
                    && permit(Permission::Read)
                    && permit(Permission::Update)
                    && (r.kind != Kind::OwnerPreference || is_owner) =>
            {
                Ok(Decision::ProposalOnly)
            }
            Action::Review
                if local
                    && r.state == State::Proposed
                    && permit(Permission::Review)
                    && permit(Permission::Read) =>
            {
                Ok(Decision::ReviewOnly)
            }
            Action::Admin if local && permit(Permission::Admin) => Ok(Decision::OwnerOperation),
            Action::Share(target)
                if local
                    && active
                    && r.scope.class == Classification::Project
                    && permit(Permission::Read)
                    && permit(Permission::Share)
                    && self.allowed(
                        b,
                        Scope {
                            namespace: Namespace::Shared(target),
                            class: Classification::Shared,
                        },
                        None,
                        Permission::Write,
                        now,
                    ) =>
            {
                Ok(Decision::OwnerOperation)
            }
            Action::Export(e)
                if consent
                    && readable(e.view)
                    && permit(Permission::Export)
                    && client.delivery == Delivery::Forwarding(e.destination)
                    && r.origin.evidence == Evidence::Verified
                    && r.origin.digest.is_some() =>
            {
                Ok(Decision::ExportEnvelope(e))
            }
            _ => Err(Denied),
        }
    }
}
