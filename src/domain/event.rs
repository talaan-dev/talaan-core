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
    /// Moved from `from` to `dn` (LDAP modrdn); `entry` is the state at the new DN.
    Renamed,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Added => "added",
            EventKind::Modified => "modified",
            EventKind::Deleted => "deleted",
            EventKind::Renamed => "renamed",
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
    /// For `Renamed`: the normalised DN the entry had before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

/// A change not yet in the log (the store assigns `seq`). Serializable so a consensus layer
/// can ship it to other members before it is committed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingEvent {
    pub at_ms: u64,
    pub actor: String,
    pub dn: String,
    pub kind: EventKind,
    pub entry: Option<Entry>,
    pub from: Option<String>,
}

/// Rebuild the directory from events, in order.
pub fn replay<'a>(events: impl IntoIterator<Item = &'a DirectoryEvent>) -> BTreeMap<String, Entry> {
    let mut state = BTreeMap::new();
    for ev in events {
        if let Some(old) = &ev.from {
            state.remove(old);
        }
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
            from: None,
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

    #[test]
    fn replay_follows_renames() {
        let mut moved = ev(2, "b", EventKind::Renamed, Some("1"));
        moved.from = Some("a".into());
        let log = [ev(1, "a", EventKind::Added, Some("1")), moved];
        let state = replay(&log);
        assert!(state.contains_key("b") && !state.contains_key("a"));
    }
}
