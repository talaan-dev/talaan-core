//! Talaan's directory model and use cases. No I/O and no protocol types live here;
//! adapters (LDAP, SCIM, HTTP, storage) depend on this crate, never the other way.

pub mod application;
pub mod domain;

pub use application::directory::{
    AS_OF_CONTROL_OID, AsOf, BindPolicy, Client, DirError, Directory, LOCKED_UNTIL, LogPoint,
    MUST_CHANGE_FIRST, PAGED_RESULTS_OID, PASSWORD_MODIFY_OID, Principal, Rights, STARTTLS_OID,
    SearchEnd, SearchLimits, Timeline, Transport, WHOAMI_OID, WarningSink, Writable,
    drop_protected_oids,
};
pub use application::forward::{Forwarder, WriteOp, WriteResult};
pub use application::ports::{
    Consensus, EntryStore, EventSink, FailureReporter, NoObserver, Observer, StoreError,
};
pub use domain::{
    acl::{Rule as AclRule, Visible},
    dn::Scope,
    entry::{Entry, Modification},
    event::{DirectoryEvent, EventKind, PendingEvent},
    filter::Filter,
    password::{Argon2Cost, PasswordPolicy},
};
