//! What the application needs from the outside world.

use crate::application::directory::DirError;
use crate::domain::{
    dn::Scope,
    entry::Entry,
    event::{DirectoryEvent, PendingEvent},
    filter::Filter,
};

#[derive(Debug, thiserror::Error)]
#[error("storage: {0}")]
pub struct StoreError(pub String);

pub trait EntryStore: Send + Sync {
    fn get(&self, dn: &str) -> Result<Option<Entry>, StoreError>;
    /// All current entries.
    fn all(&self) -> Result<Vec<Entry>, StoreError>;
    /// Entries that *may* match a search, using indexes where possible. May return more than
    /// match (the caller re-checks scope and filter), never fewer.
    fn candidates(
        &self,
        _base: &str,
        _scope: Scope,
        _filter: &Filter,
    ) -> Result<Vec<Entry>, StoreError> {
        self.all()
    }
    fn has_children(&self, dn: &str) -> Result<bool, StoreError>;
    /// Append events to the log and update the projection, all in one transaction.
    fn commit_batch(&self, evs: Vec<PendingEvent>) -> Result<Vec<DirectoryEvent>, StoreError>;
    fn commit(&self, ev: PendingEvent) -> Result<DirectoryEvent, StoreError> {
        self.commit_batch(vec![ev])?
            .pop()
            .ok_or_else(|| StoreError("empty commit".into()))
    }
    /// Append an event made elsewhere (a backup, a primary), keeping its sequence number.
    /// The sequence must continue the log without gaps.
    fn import(&self, ev: &DirectoryEvent) -> Result<(), StoreError>;
    /// Append several events made elsewhere, all or nothing: after an error none of them is in
    /// the store. A store that can should override this with one transaction. The default
    /// imports them one by one and is **not** atomic: an error can leave the first ones in.
    fn import_batch(&self, evs: &[DirectoryEvent]) -> Result<(), StoreError> {
        for ev in evs {
            self.import(ev)?;
        }
        Ok(())
    }
    /// Sequence number of the last event, 0 when empty.
    fn head(&self) -> Result<u64, StoreError>;
    /// Events with `seq > after`, oldest first, at most `limit`.
    fn events_after(&self, after: u64, limit: usize) -> Result<Vec<DirectoryEvent>, StoreError>;
    /// The oldest position the directory can be read as of (time travel). The default is the
    /// oldest event kept; a store that compacts should return where its history is whole.
    fn first_seq(&self) -> Result<u64, StoreError> {
        Ok(self.events_after(0, 1)?.first().map_or(0, |e| e.seq))
    }
    /// Where compaction cut this store's history: positions below it are refused for time
    /// travel. 0 (the default) when it was never compacted. A primary reports it to replicas,
    /// which must not answer below their primary's boundary either.
    fn compacted_before(&self) -> Result<u64, StoreError> {
        Ok(0)
    }
    /// Refuse time travel below `seq` from now on, as if this store had been compacted there:
    /// a replica records its primary's boundary, so it never answers what the primary refuses.
    /// Only ever raises it (the store keeps the higher of the two). The default fails, so a
    /// store that can't enforce it says so instead of answering below the boundary.
    fn raise_compacted_before(&self, seq: u64) -> Result<(), StoreError> {
        let _ = seq;
        Err(StoreError(
            "this store can't record a compaction boundary (raise_compacted_before)".into(),
        ))
    }
    /// Highest `seq` committed at or before `at_ms`, 0 if none.
    fn seq_at_time(&self, at_ms: u64) -> Result<u64, StoreError>;
    /// Like `candidates`, against the directory as it was right after event `seq`: may return
    /// more than match, never fewer. Stores with a historical index answer without rebuilding
    /// the whole past directory.
    fn candidates_at(
        &self,
        seq: u64,
        base: &str,
        scope: Scope,
        _filter: &Filter,
    ) -> Result<Vec<Entry>, StoreError> {
        let all = self.entries_at(seq)?;
        Ok(match scope {
            Scope::Base => all
                .into_iter()
                .filter(|e| crate::domain::dn::normalize(&e.dn).is_ok_and(|d| d == base))
                .collect(),
            _ => all,
        })
    }
    /// The directory as it was right after event `seq`.
    fn entries_at(&self, seq: u64) -> Result<Vec<Entry>, StoreError>;
    /// Like `candidates_at`, but gives up once `deadline` has passed: `Ok(None)` means the replay
    /// was cut short (the caller reports a time limit). The default checks the deadline before
    /// it starts only; a store that replays the log should also check it while it reads.
    fn candidates_at_until(
        &self,
        seq: u64,
        base: &str,
        scope: Scope,
        filter: &Filter,
        deadline: Option<std::time::Instant>,
    ) -> Result<Option<Vec<Entry>>, StoreError> {
        if deadline.is_some_and(|d| std::time::Instant::now() > d) {
            return Ok(None);
        }
        self.candidates_at(seq, base, scope, filter).map(Some)
    }
    /// Like `entries_at`, with the same deadline rule as `candidates_at_until`.
    fn entries_at_until(
        &self,
        seq: u64,
        deadline: Option<std::time::Instant>,
    ) -> Result<Option<Vec<Entry>>, StoreError> {
        if deadline.is_some_and(|d| std::time::Instant::now() > d) {
            return Ok(None);
        }
        self.entries_at(seq).map(Some)
    }
    /// Every event that touched `dn` (including renames to or from it), oldest first.
    fn history(&self, dn: &str) -> Result<Vec<DirectoryEvent>, StoreError>;
    fn count(&self) -> Result<u64, StoreError>;
}

/// Receives each committed event (webhooks, metrics). Must not block.
pub trait EventSink: Send + Sync {
    fn publish(&self, ev: &DirectoryEvent);
}

/// Adapters and the core report what they did here (metrics). Every method has a no-op default.
pub trait Observer: Send + Sync {
    fn ldap_operation(&self, _op: &str, _result: &str, _seconds: f64) {}
    fn ldap_connection(&self, _delta: i64) {}
    /// `outcome`: delivered, failed or dropped.
    fn webhook(&self, _outcome: &str) {}
    /// A request refused to protect the server: `reason` is rate, account_locked, ip_locked
    /// or connections.
    fn throttled(&self, _protocol: &str, _reason: &str) {}
    /// A replica applied the primary's log up to `applied_seq`; `lag` is how many events it
    /// is behind, when known. `ok` false: the last attempt to reach the primary failed.
    fn replication(&self, _applied_seq: u64, _lag: Option<u64>, _ok: bool) {}
    /// A write a cluster follower forwarded to the leader. `outcome`: ok; stale (the leader
    /// applied it, but this member had not caught up within 2 s, so a read here right after may
    /// not show it yet); refused (the leader answered no, e.g. access or schema); unavailable (no
    /// leader reachable, or no answer: it may or may not have been applied).
    fn forwarded_write(&self, _outcome: &str) {}
    /// One login attempt (a bind with a password), counted once, by `Directory::bind_via`.
    /// `protocol`: ldap, http, password_change (the current password of a password change) or
    /// http_token (a wrong API token; failures only, as a good one comes with every request);
    /// `result`: success, invalid_credentials, locked (an account or address locked out),
    /// busy (the password-check gate was full) or error (anything else, including a refused
    /// request such as a name with an empty password, or a store error: not only server faults).
    fn login(&self, _protocol: &str, _result: &str) {}
    /// [`Observer::login`] with how it arrived: `transport` is plain, starttls, ldaps or tls
    /// (`Transport`). Core calls this one; the default passes it on to `login`, so an observer
    /// written for 0.4.11 still counts every login.
    fn login_via(&self, protocol: &str, _transport: &str, result: &str) {
        self.login(protocol, result)
    }
    /// A stored password hash re-made after a successful login (one from another directory, or
    /// an Argon2id hash weaker than the configured cost). `outcome`: upgraded, busy (left for a
    /// later login), changed_meanwhile or failed (e.g. a cluster follower). Never fails the login.
    fn password_upgrade(&self, _outcome: &str) {}
    /// A login whose stored hash was never checked: `over_budget` (it needs more memory than the
    /// password checks are budgeted for, or more than the caps). The login fails like a wrong
    /// password; `Directory::with_warnings` gets a message naming the account.
    fn password_check_skipped(&self, _reason: &str) {}
}

/// An observer that records nothing, for builds without metrics.
pub struct NoObserver;
impl Observer for NoObserver {}

/// Where a read replica sends failed logins, so that lockouts apply across the cluster.
/// Implementations must not block (send in the background).
pub trait FailureReporter: Send + Sync {
    fn report_bind_failure(&self, dn: &str, ip: Option<std::net::IpAddr>);
}

/// Agreement among several writable servers (e.g. Raft). When set, `Directory` asks it before
/// every write and hands it every batch instead of committing locally; the consensus layer
/// then calls `Directory::apply_committed` on every member once the batch is agreed.
pub trait Consensus: Send + Sync {
    /// Cheap check before validation: `Ok`, `Err(Referral(leader_ldap_url))`, or
    /// `Err(Unavailable)` while there is no leader.
    fn writable(&self) -> Result<(), DirError>;
    /// Agree on `batch`, block until it is applied on this member, and return the events as
    /// applied. Called with the directory's write lock held, on a blocking thread, never empty.
    fn propose(&self, batch: Vec<PendingEvent>) -> Result<Vec<DirectoryEvent>, DirError>;
}
