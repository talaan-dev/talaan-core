//! Every change to the directory is recorded as an event. The log is the source of truth;
//! the current entries are a projection of it, so any past state can be rebuilt.

use super::entry::Entry;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventKind {
    Added,
    Modified,
    Deleted,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Added => "added",
            EventKind::Modified => "modified",
            EventKind::Deleted => "deleted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DirectoryEvent {
    /// Position in the log, starting at 1, gap-free.
    pub seq: u64,
    /// Unix time in milliseconds.
    pub at_ms: u64,
    /// Normalised DN of whoever made the change.
    pub actor: String,
    /// Normalised DN of the entry changed.
    pub dn: String,
    pub kind: EventKind,
    /// Full state after the change; `None` once deleted.
    pub entry: Option<Entry>,
}

/// A change not yet in the log (the store assigns `seq`).
#[derive(Debug, Clone)]
pub struct PendingEvent {
    pub at_ms: u64,
    pub actor: String,
    pub dn: String,
    pub kind: EventKind,
    pub entry: Option<Entry>,
}

/// Rebuild the directory from events, in order.
pub fn replay<'a>(events: impl IntoIterator<Item = &'a DirectoryEvent>) -> BTreeMap<String, Entry> {
    let mut state = BTreeMap::new();
    for ev in events {
        match &ev.entry {
            Some(e) => state.insert(ev.dn.clone(), e.clone()),
            None => state.remove(&ev.dn),
        };
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(seq: u64, dn: &str, kind: EventKind, mail: Option<&str>) -> DirectoryEvent {
        DirectoryEvent {
            seq,
            at_ms: seq,
            actor: "cn=admin".into(),
            dn: dn.into(),
            kind,
            entry: mail.map(|m| Entry::new(dn).with("mail", &[m])),
        }
    }

    #[test]
    fn replay_rebuilds_any_point() {
        let log = [
            ev(1, "a", EventKind::Added, Some("1")),
            ev(2, "a", EventKind::Modified, Some("2")),
            ev(3, "a", EventKind::Deleted, None),
        ];
        assert_eq!(replay(&log[..2])["a"].first("mail"), Some("2"));
        assert_eq!(replay(&log[..1])["a"].first("mail"), Some("1"));
        assert!(replay(&log).is_empty());
    }
}
