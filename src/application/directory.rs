//! Directory use cases. Every protocol adapter (LDAP, SCIM, HTTP) goes through here.

use super::ports::{EntryStore, EventSink, StoreError};
use crate::domain::{
    dn,
    entry::{Entry, Modification, OPERATIONAL},
    event::{DirectoryEvent, EventKind, PendingEvent},
    filter::Filter,
    password,
};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Object identifier of Talaan's "as of" search control. Value: a log sequence number
/// (`42`) or an RFC 3339 time (`2026-11-29T10:00:00Z`). Under the 2.25 UUID arc (X.667).
pub const AS_OF_CONTROL_OID: &str = "2.25.203361157072571637504597907948600948491";
pub const WHOAMI_OID: &str = "1.3.6.1.4.1.4203.1.11.3";
const SYSTEM_ACTOR: &str = "cn=talaan";
pub const API_ACTOR: &str = "cn=api";

#[derive(Debug, Clone, PartialEq)]
pub enum Principal {
    Anonymous,
    Admin(String),
    User(String),
}

impl Principal {
    pub fn dn(&self) -> &str {
        match self {
            Principal::Anonymous => "",
            Principal::Admin(d) | Principal::User(d) => d,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Scope {
    Base,
    One,
    Sub,
    Children,
}

/// Which point in history a read sees.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AsOf {
    Seq(u64),
    TimeMs(u64),
}

impl AsOf {
    pub fn parse(v: &str) -> Option<AsOf> {
        let v = v.trim();
        if let Ok(n) = v.parse() {
            return Some(AsOf::Seq(n));
        }
        let t = humantime::parse_rfc3339_weak(v).ok()?;
        Some(AsOf::TimeMs(
            t.duration_since(UNIX_EPOCH).ok()?.as_millis() as u64
        ))
    }
}

#[derive(Debug, Clone, thiserror::Error, PartialEq)]
pub enum DirError {
    #[error("no such object")]
    NoSuchObject,
    #[error("entry already exists")]
    AlreadyExists,
    #[error("entry has children")]
    NotAllowedOnNonLeaf,
    #[error("insufficient access rights")]
    InsufficientAccess,
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("invalid DN syntax")]
    InvalidDn,
    #[error("{0}")]
    ObjectClassViolation(String),
    #[error("{0}")]
    AttributeError(String),
    #[error("{0}")]
    Unwilling(String),
    #[error("{0}")]
    Internal(String),
}

impl From<StoreError> for DirError {
    fn from(e: StoreError) -> Self {
        DirError::Internal(e.0)
    }
}

impl From<dn::DnError> for DirError {
    fn from(_: dn::DnError) -> Self {
        DirError::InvalidDn
    }
}

pub struct Directory {
    store: Arc<dyn EntryStore>,
    sinks: Vec<Arc<dyn EventSink>>,
    suffix: String,
    admin_dn: String,
    admin_hash: String,
    /// Bearer token for HTTP adapters; `None` allows only Basic (admin or user DN + password).
    api_token: Option<String>,
    /// One writer at a time, so checks and commit see the same state.
    write: Mutex<()>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// LDAP GeneralizedTime, e.g. 20261129100000Z.
fn generalized_time(ms: u64) -> String {
    let t = UNIX_EPOCH + std::time::Duration::from_millis(ms);
    humantime::format_rfc3339_seconds(t)
        .to_string()
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect::<String>()
        + "Z"
}

fn is_operational(name: &str) -> bool {
    OPERATIONAL.contains(&name.to_lowercase().as_str())
}

/// Hash any plain-text userPassword values.
fn hash_passwords(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|v| {
            if password::is_hashed(&v) {
                v
            } else {
                password::hash(&v)
            }
        })
        .collect()
}

/// Keep only the requested attributes (RFC 4511 §4.5.1.8). Secrets are always dropped.
pub fn select(entry: &Entry, attrs: &[String]) -> Entry {
    let wanted: Vec<String> = attrs.iter().map(|a| a.to_lowercase()).collect();
    let all_user = wanted.is_empty() || wanted.iter().any(|a| a == "*");
    let all_oper = wanted.iter().any(|a| a == "+");
    let mut out = entry.redacted();
    out.attrs.retain(|k, _| {
        if is_operational(k) {
            all_oper || wanted.contains(k)
        } else {
            all_user || wanted.contains(k)
        }
    });
    out
}

impl Directory {
    pub fn new(
        store: Arc<dyn EntryStore>,
        sinks: Vec<Arc<dyn EventSink>>,
        suffix: &str,
        admin_dn: &str,
        admin_password: &str,
    ) -> Result<Self, DirError> {
        Ok(Self {
            store,
            sinks,
            suffix: dn::normalize(suffix)?,
            admin_dn: dn::normalize(admin_dn)?,
            admin_hash: password::hash(admin_password),
            api_token: None,
            write: Mutex::new(()),
        })
    }

    pub fn with_api_token(mut self, token: Option<String>) -> Self {
        self.api_token = token;
        self
    }

    /// A short login name becomes a DN: the admin's RDN value (`admin`) is the admin,
    /// anything else is `uid=<name>,ou=people,<suffix>`. Full DNs pass through.
    pub fn login_dn(&self, user: &str) -> String {
        if user.contains('=') {
            return user.to_string();
        }
        if dn::rdn(&self.admin_dn).is_some_and(|(_, v)| v.eq_ignore_ascii_case(user)) {
            return self.admin_dn.clone();
        }
        format!("uid={},ou=people,{}", dn::escape_value(user), self.suffix)
    }

    /// Authenticate an HTTP `Authorization` header: `Bearer <api token>` acts as the
    /// admin (`cn=api`); `Basic base64(dn:password)` binds like LDAP does.
    pub fn authenticate_http(&self, header: &str) -> Result<Principal, DirError> {
        if let Some(given) = header.strip_prefix("Bearer ") {
            return match &self.api_token {
                Some(t) if password::ct_eq(given.as_bytes(), t.as_bytes()) => {
                    Ok(Principal::Admin(API_ACTOR.into()))
                }
                _ => Err(DirError::InvalidCredentials),
            };
        }
        if let Some(b64) = header.strip_prefix("Basic ") {
            use base64::Engine;
            let raw = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|_| DirError::InvalidCredentials)?;
            let raw = String::from_utf8(raw).map_err(|_| DirError::InvalidCredentials)?;
            // RFC 7617: the user-id ends at the first ':'; the password may contain ':'.
            let (user, pw) = raw.split_once(':').ok_or(DirError::InvalidCredentials)?;
            return match self.bind(&self.login_dn(user), pw)? {
                Principal::Anonymous => Err(DirError::InvalidCredentials),
                p => Ok(p),
            };
        }
        Err(DirError::InvalidCredentials)
    }

    pub fn suffix(&self) -> &str {
        &self.suffix
    }

    pub fn store(&self) -> &dyn EntryStore {
        self.store.as_ref()
    }

    /// Create the suffix entry and the `ou=people` / `ou=groups` containers if missing.
    pub fn bootstrap(&self, suffix_display: &str) -> Result<(), DirError> {
        let root = Principal::Admin(SYSTEM_ACTOR.into());
        if self.store.get(&self.suffix)?.is_none() {
            let (attr, value) = dn::rdn(suffix_display).ok_or(DirError::InvalidDn)?;
            let oc: &[&str] = match attr.as_str() {
                "dc" => &["top", "domain"],
                "o" => &["top", "organization"],
                _ => &["top", "extensibleObject"],
            };
            let e = Entry::new(suffix_display)
                .with("objectClass", oc)
                .with(&attr, &[&value]);
            self.add(&root, e)?;
        }
        for ou in ["people", "groups"] {
            let d = format!("ou={ou},{suffix_display}");
            if self.store.get(&dn::normalize(&d)?)?.is_none() {
                let e = Entry::new(d)
                    .with("objectClass", &["top", "organizationalUnit"])
                    .with("ou", &[ou]);
                self.add(&root, e)?;
            }
        }
        Ok(())
    }

    /// Simple bind (RFC 4513 §5.1). Empty DN and password is anonymous.
    pub fn bind(&self, bind_dn: &str, pw: &str) -> Result<Principal, DirError> {
        if bind_dn.trim().is_empty() && pw.is_empty() {
            return Ok(Principal::Anonymous);
        }
        if pw.is_empty() {
            // Unauthenticated bind with a name (RFC 4513 §5.1.2).
            return Err(DirError::Unwilling(
                "unauthenticated bind not allowed".into(),
            ));
        }
        let norm = dn::normalize(bind_dn).map_err(|_| DirError::InvalidCredentials)?;
        if norm == self.admin_dn {
            return if password::verify(pw, &self.admin_hash) {
                Ok(Principal::Admin(norm))
            } else {
                Err(DirError::InvalidCredentials)
            };
        }
        let entry = self.store.get(&norm)?.ok_or(DirError::InvalidCredentials)?;
        let ok = entry
            .get("userPassword")
            .is_some_and(|vs| vs.iter().any(|h| password::verify(pw, h)));
        if ok {
            Ok(Principal::User(norm))
        } else {
            Err(DirError::InvalidCredentials)
        }
    }

    pub fn root_dse(&self) -> Entry {
        Entry::new("")
            .with("objectClass", &["top"])
            .with("namingContexts", &[&self.suffix])
            .with("supportedLDAPVersion", &["3"])
            .with("supportedControl", &[AS_OF_CONTROL_OID])
            .with("supportedExtension", &[WHOAMI_OID])
            .with("vendorName", &["Talaan"])
            .with("vendorVersion", &[env!("CARGO_PKG_VERSION")])
    }

    fn resolve(&self, as_of: AsOf) -> Result<u64, DirError> {
        Ok(match as_of {
            AsOf::Seq(s) => s.min(self.store.head()?),
            AsOf::TimeMs(t) => self.store.seq_at_time(t)?,
        })
    }

    /// Search (RFC 4511 §4.5). With `as_of`, the search runs against the directory as it
    /// was at that point in the log.
    pub fn search(
        &self,
        who: &Principal,
        base: &str,
        scope: Scope,
        filter: &Filter,
        attrs: &[String],
        as_of: Option<AsOf>,
    ) -> Result<Vec<Entry>, DirError> {
        let base = dn::normalize(base)?;
        if base.is_empty() && scope == Scope::Base {
            let dse = self.root_dse();
            return Ok(if filter.matches(&dse) {
                vec![select(&dse, attrs)]
            } else {
                vec![]
            });
        }
        if *who == Principal::Anonymous {
            return Err(DirError::InsufficientAccess);
        }
        let entries = match as_of {
            Some(a) => self.store.entries_at(self.resolve(a)?)?,
            None => self.store.all()?,
        };
        let norm_of = |e: &Entry| dn::normalize(&e.dn).unwrap_or_default();
        if !base.is_empty() && !entries.iter().any(|e| norm_of(e) == base) {
            return Err(DirError::NoSuchObject);
        }
        let mut out: Vec<Entry> = entries
            .into_iter()
            .filter(|e| {
                let d = norm_of(e);
                let in_scope = match scope {
                    Scope::Base => d == base,
                    Scope::One => dn::parent(&d).unwrap_or("") == base,
                    Scope::Sub => dn::is_within(&d, &base),
                    Scope::Children => d != base && dn::is_within(&d, &base),
                };
                in_scope && filter.matches(e)
            })
            .map(|e| select(&e, attrs))
            .collect();
        out.sort_by_key(|e| e.dn.len());
        Ok(out)
    }

    pub fn compare(
        &self,
        who: &Principal,
        target: &str,
        attr: &str,
        value: &str,
    ) -> Result<bool, DirError> {
        if *who == Principal::Anonymous {
            return Err(DirError::InsufficientAccess);
        }
        if attr.eq_ignore_ascii_case("userpassword") {
            return Err(DirError::InsufficientAccess);
        }
        let e = self
            .store
            .get(&dn::normalize(target)?)?
            .ok_or(DirError::NoSuchObject)?;
        Ok(e.has_value(attr, value))
    }

    fn require_admin(who: &Principal) -> Result<(), DirError> {
        match who {
            Principal::Admin(_) => Ok(()),
            _ => Err(DirError::InsufficientAccess),
        }
    }

    fn commit(
        &self,
        who: &Principal,
        norm: String,
        kind: EventKind,
        entry: Option<Entry>,
    ) -> Result<DirectoryEvent, DirError> {
        let ev = self.store.commit(PendingEvent {
            at_ms: now_ms(),
            actor: who.dn().to_string(),
            dn: norm,
            kind,
            entry,
        })?;
        for s in &self.sinks {
            s.publish(&ev);
        }
        Ok(ev)
    }

    pub fn add(&self, who: &Principal, mut entry: Entry) -> Result<DirectoryEvent, DirError> {
        Self::require_admin(who)?;
        let norm = dn::normalize(&entry.dn)?;
        if norm.is_empty() || !dn::is_within(&norm, &self.suffix) {
            return Err(DirError::Unwilling(format!(
                "entry must be under {}",
                self.suffix
            )));
        }
        if entry.get("objectClass").is_none() {
            return Err(DirError::ObjectClassViolation(
                "objectClass is required".into(),
            ));
        }
        // The RDN value must be one of the entry's values (RFC 4512 §2.3).
        let (rattr, rval) = dn::rdn(&entry.dn).ok_or(DirError::InvalidDn)?;
        if !entry.has_value(&rattr, &rval) {
            let mut vs = entry
                .get(&rattr)
                .map(<[String]>::to_vec)
                .unwrap_or_default();
            vs.push(rval);
            entry.set(&rattr, vs);
        }
        entry.attrs.retain(|k, _| !is_operational(k));
        if let Some(pw) = entry.get("userPassword").map(<[String]>::to_vec) {
            entry.set("userPassword", hash_passwords(pw));
        }
        let _w = self.write.lock().unwrap_or_else(|e| e.into_inner());
        if self.store.get(&norm)?.is_some() {
            return Err(DirError::AlreadyExists);
        }
        if norm != self.suffix {
            let parent = dn::parent(&norm).unwrap_or("");
            if self.store.get(parent)?.is_none() {
                return Err(DirError::NoSuchObject);
            }
        }
        let now = now_ms();
        entry.set("entryUUID", vec![uuid::Uuid::new_v4().to_string()]);
        entry.set("createTimestamp", vec![generalized_time(now)]);
        entry.set("modifyTimestamp", vec![generalized_time(now)]);
        entry.set("creatorsName", vec![who.dn().to_string()]);
        entry.set("modifiersName", vec![who.dn().to_string()]);
        self.commit(who, norm, EventKind::Added, Some(entry))
    }

    pub fn modify(
        &self,
        who: &Principal,
        target: &str,
        mods: &[Modification],
    ) -> Result<DirectoryEvent, DirError> {
        let norm = dn::normalize(target)?;
        let only_own_password = mods.iter().all(|m| {
            let (Modification::Add(n, _)
            | Modification::Delete(n, _)
            | Modification::Replace(n, _)) = m;
            n.eq_ignore_ascii_case("userpassword")
        });
        match who {
            Principal::Admin(_) => {}
            Principal::User(me) if *me == norm && only_own_password => {}
            _ => return Err(DirError::InsufficientAccess),
        }
        let _w = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let mut entry = self.store.get(&norm)?.ok_or(DirError::NoSuchObject)?;
        let (rattr, rval) = dn::rdn(&entry.dn).ok_or(DirError::InvalidDn)?;
        for m in mods {
            let m = match m {
                Modification::Add(n, v) | Modification::Replace(n, v)
                    if n.eq_ignore_ascii_case("userpassword") =>
                {
                    let hashed = hash_passwords(v.clone());
                    if matches!(m, Modification::Add(..)) {
                        Modification::Add(n.clone(), hashed)
                    } else {
                        Modification::Replace(n.clone(), hashed)
                    }
                }
                other => other.clone(),
            };
            let (Modification::Add(n, _)
            | Modification::Delete(n, _)
            | Modification::Replace(n, _)) = &m;
            if is_operational(n) {
                return Err(DirError::Unwilling(format!(
                    "{n} is maintained by the server"
                )));
            }
            entry.apply(&m).map_err(DirError::AttributeError)?;
        }
        if !entry.has_value(&rattr, &rval) {
            return Err(DirError::Unwilling(
                "cannot remove the RDN value; use modrdn".into(),
            ));
        }
        if entry.get("objectClass").is_none() {
            return Err(DirError::ObjectClassViolation(
                "objectClass is required".into(),
            ));
        }
        entry.set("modifyTimestamp", vec![generalized_time(now_ms())]);
        entry.set("modifiersName", vec![who.dn().to_string()]);
        self.commit(who, norm, EventKind::Modified, Some(entry))
    }

    pub fn delete(&self, who: &Principal, target: &str) -> Result<DirectoryEvent, DirError> {
        Self::require_admin(who)?;
        let norm = dn::normalize(target)?;
        let _w = self.write.lock().unwrap_or_else(|e| e.into_inner());
        if self.store.get(&norm)?.is_none() {
            return Err(DirError::NoSuchObject);
        }
        if self.store.has_children(&norm)? {
            return Err(DirError::NotAllowedOnNonLeaf);
        }
        self.commit(who, norm, EventKind::Deleted, None)
    }

    /// Who changed an entry, when, and what it looked like after each change.
    pub fn history(&self, who: &Principal, target: &str) -> Result<Vec<DirectoryEvent>, DirError> {
        let norm = dn::normalize(target)?;
        match who {
            Principal::Admin(_) => {}
            Principal::User(me) if *me == norm => {}
            _ => return Err(DirError::InsufficientAccess),
        }
        Ok(self
            .store
            .history(&norm)?
            .into_iter()
            .map(redact_event)
            .collect())
    }

    /// The change feed, for consumers that must not miss events (webhooks are best effort).
    pub fn events_after(
        &self,
        who: &Principal,
        after: u64,
        limit: usize,
    ) -> Result<Vec<DirectoryEvent>, DirError> {
        Self::require_admin(who)?;
        Ok(self
            .store
            .events_after(after, limit.min(1000))?
            .into_iter()
            .map(redact_event)
            .collect())
    }
}

impl Directory {
    /// The raw log, password hashes included, for backups. Admin only.
    pub fn export_after(
        &self,
        who: &Principal,
        after: u64,
        limit: usize,
    ) -> Result<Vec<DirectoryEvent>, DirError> {
        Self::require_admin(who)?;
        Ok(self.store.events_after(after, limit.min(1000))?)
    }
}

pub fn redact_event(mut ev: DirectoryEvent) -> DirectoryEvent {
    ev.entry = ev.entry.map(|e| e.redacted());
    ev
}
