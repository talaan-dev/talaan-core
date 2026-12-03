//! Write forwarding in a cluster: a follower sends a write it cannot apply to the leader, which
//! runs it with the same checks as a local write and answers with the result. The operation
//! travels, not an event, so the leader validates it against its own (current) state.

use super::directory::{Client, DirError, Principal};
use crate::domain::{
    entry::{Entry, Modification},
    event::DirectoryEvent,
};
use serde::{Deserialize, Serialize};

/// A write, as a follower received it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum WriteOp {
    Add {
        entry: Entry,
    },
    Modify {
        dn: String,
        mods: Vec<Modification>,
    },
    Delete {
        dn: String,
    },
    Rename {
        dn: String,
        new_rdn: String,
        delete_old_rdn: bool,
        new_superior: Option<String>,
    },
    /// `client` lets the leader apply lockout and limits to the real caller.
    PasswordModify {
        client: Client,
        target: Option<String>,
        old: Option<String>,
        new: Option<String>,
        /// A reset that requires a change at the next login (`Directory::reset_password`).
        /// Defaulted, so members of different versions still understand each other: an older
        /// leader ignores it (the reset then doesn't mark the account).
        #[serde(default)]
        must_change: bool,
    },
}

/// What the leader's write returned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum WriteResult {
    Event(DirectoryEvent),
    Events(Vec<DirectoryEvent>),
    Password(Option<String>),
}

impl WriteResult {
    fn mismatch(&self) -> DirError {
        DirError::Internal(format!(
            "the leader answered a different kind of write: {self:?}"
        ))
    }
    pub(crate) fn event(self) -> Result<DirectoryEvent, DirError> {
        match self {
            WriteResult::Event(e) => Ok(e),
            other => Err(other.mismatch()),
        }
    }
    pub(crate) fn events(self) -> Result<Vec<DirectoryEvent>, DirError> {
        match self {
            WriteResult::Events(e) => Ok(e),
            other => Err(other.mismatch()),
        }
    }
    pub(crate) fn password(self) -> Result<Option<String>, DirError> {
        match self {
            WriteResult::Password(p) => Ok(p),
            other => Err(other.mismatch()),
        }
    }
}

/// Sends a write to the cluster's leader (implemented by talaan-raft over the Raft port).
///
/// Contract:
/// - Called from the caller's thread, which is a blocking thread (every adapter runs directory
///   writes in `spawn_blocking`); never from an async task.
/// - The leader trusts `who` because the request carries the cluster secret, the same trust as
///   Raft's own messages, which already carry every write. That is why Raft runs over TLS.
/// - Ok: the leader ran it; the u64 is the leader's log head after it (the follower waits for it).
/// - A write the leader certainly did not run may be retried against the (new) leader. One it may
///   have run (sent, then a timeout) must NOT be retried: answer `DirError::Unavailable` saying so.
/// - No leader reachable: `DirError::Unavailable`, quickly, not a referral.
pub trait Forwarder: Send + Sync {
    fn forward(&self, who: &Principal, op: WriteOp) -> Result<(WriteResult, u64), DirError>;
}
