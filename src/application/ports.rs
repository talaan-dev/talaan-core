//! What the application needs from the outside world.

use crate::domain::{
    entry::Entry,
    event::{DirectoryEvent, PendingEvent},
};

#[derive(Debug, thiserror::Error)]
#[error("storage: {0}")]
pub struct StoreError(pub String);

pub trait EntryStore: Send + Sync {
    fn get(&self, dn: &str) -> Result<Option<Entry>, StoreError>;
    /// All current entries. shortcut: a full scan, fine to ~100k entries; add indexes after.
    fn all(&self) -> Result<Vec<Entry>, StoreError>;
    fn has_children(&self, dn: &str) -> Result<bool, StoreError>;
    /// Append to the log and update the projection in one transaction.
    fn commit(&self, ev: PendingEvent) -> Result<DirectoryEvent, StoreError>;
    /// Sequence number of the last event, 0 when empty.
    fn head(&self) -> Result<u64, StoreError>;
    /// Events with `seq > after`, oldest first, at most `limit`.
    fn events_after(&self, after: u64, limit: usize) -> Result<Vec<DirectoryEvent>, StoreError>;
    /// Highest `seq` committed at or before `at_ms`, 0 if none.
    fn seq_at_time(&self, at_ms: u64) -> Result<u64, StoreError>;
    /// The directory as it was right after event `seq`.
    fn entries_at(&self, seq: u64) -> Result<Vec<Entry>, StoreError>;
    /// Every event that touched `dn`, oldest first.
    fn history(&self, dn: &str) -> Result<Vec<DirectoryEvent>, StoreError>;
    fn count(&self) -> Result<u64, StoreError>;
}

/// Receives each committed event (webhooks, metrics). Must not block.
pub trait EventSink: Send + Sync {
    fn publish(&self, ev: &DirectoryEvent);
}

/// Protocol adapters report what they did here (metrics). Every method has a no-op default.
pub trait Observer: Send + Sync {
    fn ldap_operation(&self, _op: &str, _result: &str, _seconds: f64) {}
    fn ldap_connection(&self, _delta: i64) {}
    /// `outcome`: delivered, failed or dropped.
    fn webhook(&self, _outcome: &str) {}
}

/// An observer that records nothing, for builds without metrics.
pub struct NoObserver;
impl Observer for NoObserver {}
