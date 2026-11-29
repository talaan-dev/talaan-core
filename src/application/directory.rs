//! Directory use cases. Every protocol adapter (LDAP, SCIM, HTTP) goes through here.

use super::ports::{EntryStore, EventSink, NoObserver, Observer, StoreError};
use crate::domain::{
    acl::{Acl, Requester, Right, Rule, Visible},
    dn::{self, Scope},
    entry::{Entry, Modification, OPERATIONAL},
    event::{DirectoryEvent, EventKind, PendingEvent},
    filter::Filter,
    limiter::{FailureGuard, RateLimiter},
    password,
};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Object identifier of Talaan's "as of" search control. Value: a log sequence number
/// (`42`) or an RFC 3339 time (`2026-11-29T10:00:00Z`). Under the 2.25 UUID arc (X.667).
pub const AS_OF_CONTROL_OID: &str = "2.25.203361157072571637504597907948600948491";
pub const PAGED_RESULTS_OID: &str = "1.2.840.113556.1.4.319";
pub const WHOAMI_OID: &str = "1.3.6.1.4.1.4203.1.11.3";
pub const PASSWORD_MODIFY_OID: &str = "1.3.6.1.4.1.4203.1.11.1";
pub const STARTTLS_OID: &str = "1.3.6.1.4.1.1466.20037";
const SYSTEM_ACTOR: &str = "cn=talaan";
pub const API_ACTOR: &str = "cn=api";

/// Attributes that hold DNs of other entries; kept in step when those entries are renamed
/// or deleted (referential integrity).
const DN_REFERENCES: &[&str] = &[
    "member",
    "uniquemember",
    "owner",
    "manager",
    "seealso",
    "secretary",
];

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

/// Where a request comes from, for throttling and lockout.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Client {
    pub ip: Option<IpAddr>,
    /// The connection is encrypted (LDAPS or after StartTLS).
    pub tls: bool,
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
    /// Refused to protect the server; try again after `retry_ms`.
    #[error("{reason}; retry in {}s", .retry_ms.div_ceil(1000))]
    Throttled { reason: String, retry_ms: u64 },
    /// This server is a read-only replica; writes go to the primary at this URL.
    #[error("read-only replica; send writes to {0}")]
    Referral(String),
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

/// Login protection: lock an account after `account_failures` failed binds within
/// `window_ms`, and a client IP after `ip_failures`.
#[derive(Debug, Clone, Copy)]
pub struct BindPolicy {
    pub account_failures: u32,
    pub account_lockout_ms: u64,
    pub ip_failures: u32,
    pub ip_lockout_ms: u64,
    pub window_ms: u64,
}

impl Default for BindPolicy {
    fn default() -> Self {
        Self {
            account_failures: 5,
            account_lockout_ms: 5 * 60_000,
            ip_failures: 20,
            ip_lockout_ms: 15 * 60_000,
            window_ms: 5 * 60_000,
        }
    }
}

pub struct Directory {
    store: Arc<dyn EntryStore>,
    sinks: Vec<Arc<dyn EventSink>>,
    observer: Arc<dyn Observer>,
    /// Normalised naming contexts; the first is the primary one.
    suffixes: Vec<String>,
    admin_dn: String,
    admin_hash: String,
    /// Bearer token for HTTP adapters; `None` allows only Basic logins.
    api_token: Option<String>,
    acl: Acl,
    account_guard: FailureGuard,
    ip_guard: FailureGuard,
    rate: RateLimiter,
    /// Set on a replica: the primary's LDAP URL, returned as a referral for writes.
    read_only: Option<String>,
    root_dse_extras: Vec<(String, Vec<String>)>,
    /// One writer at a time, so checks and commit see the same state.
    write: Mutex<()>,
    clock: fn() -> u64,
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

/// Superclasses of the standard object classes (RFC 4519, RFC 2798, RFC 2307), so that
/// `(objectClass=person)` also finds `inetOrgPerson` entries, as clients like Keycloak expect.
const SUPERCLASSES: &[(&str, &[&str])] = &[
    ("inetorgperson", &["organizationalPerson", "person", "top"]),
    ("organizationalperson", &["person", "top"]),
    ("person", &["top"]),
    ("posixaccount", &["top"]),
    ("shadowaccount", &["top"]),
    ("groupofnames", &["top"]),
    ("groupofuniquenames", &["top"]),
    ("posixgroup", &["top"]),
    ("organizationalunit", &["top"]),
    ("organization", &["top"]),
    ("domain", &["top"]),
    ("dcobject", &["top"]),
];

/// Add the superclasses of every listed object class, keeping the client's own spelling.
fn expand_object_classes(e: &mut Entry) {
    let Some(classes) = e.get("objectClass").map(<[String]>::to_vec) else {
        return;
    };
    let mut out = classes.clone();
    let mut i = 0;
    while i < out.len() {
        let key = out[i].to_ascii_lowercase();
        if let Some((_, sup)) = SUPERCLASSES.iter().find(|(c, _)| *c == key) {
            for s in *sup {
                if !out.iter().any(|x| x.eq_ignore_ascii_case(s)) {
                    out.push(s.to_string());
                }
            }
        }
        i += 1;
    }
    if out.len() != classes.len() {
        e.set("objectClass", out);
    }
}

fn mod_attr(m: &Modification) -> &str {
    let (Modification::Add(n, _) | Modification::Delete(n, _) | Modification::Replace(n, _)) = m;
    n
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

/// Random password for the password-modify operation when none is given.
fn generate_password() -> String {
    use base64::Engine;
    let mut bytes = [0u8; 18];
    bytes[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(&uuid::Uuid::new_v4().as_bytes()[..2]);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

impl Directory {
    pub fn new(
        store: Arc<dyn EntryStore>,
        sinks: Vec<Arc<dyn EventSink>>,
        suffix: &str,
        admin_dn: &str,
        admin_password: &str,
    ) -> Result<Self, DirError> {
        let policy = BindPolicy::default();
        Ok(Self {
            store,
            sinks,
            observer: Arc::new(NoObserver),
            suffixes: vec![dn::normalize(suffix)?],
            admin_dn: dn::normalize(admin_dn)?,
            admin_hash: password::hash(admin_password),
            api_token: None,
            acl: Acl {
                rules: Acl::defaults(),
            },
            account_guard: FailureGuard::new(
                policy.account_failures,
                policy.window_ms,
                policy.account_lockout_ms,
            ),
            ip_guard: FailureGuard::new(policy.ip_failures, policy.window_ms, policy.ip_lockout_ms),
            rate: RateLimiter::new(0.0, 0.0),
            read_only: None,
            root_dse_extras: vec![],
            write: Mutex::new(()),
            clock: now_ms,
        })
    }

    pub fn with_api_token(mut self, token: Option<String>) -> Self {
        self.api_token = token;
        self
    }

    pub fn with_observer(mut self, observer: Arc<dyn Observer>) -> Self {
        self.observer = observer;
        self
    }

    /// More naming contexts besides the primary suffix (e.g. a second domain).
    pub fn with_suffixes(mut self, extra: &[String]) -> Result<Self, DirError> {
        for s in extra {
            let n = dn::normalize(s)?;
            if !self.suffixes.contains(&n) {
                self.suffixes.push(n);
            }
        }
        Ok(self)
    }

    /// Access rules. With `keep_defaults`, Talaan's built-in rules (users read, users change
    /// their own password) are kept alongside.
    pub fn with_acl(mut self, rules: Vec<Rule>, keep_defaults: bool) -> Self {
        let mut all = if keep_defaults {
            Acl::defaults()
        } else {
            vec![]
        };
        all.extend(rules);
        self.acl = Acl { rules: all };
        self
    }

    pub fn with_bind_policy(mut self, p: BindPolicy) -> Self {
        self.account_guard =
            FailureGuard::new(p.account_failures, p.window_ms, p.account_lockout_ms);
        self.ip_guard = FailureGuard::new(p.ip_failures, p.window_ms, p.ip_lockout_ms);
        self
    }

    /// Operations per second allowed per client IP (0 = unlimited), with bursts up to `burst`.
    pub fn with_rate_limit(mut self, per_second: f64, burst: f64) -> Self {
        self.rate = RateLimiter::new(per_second, burst);
        self
    }

    /// Make this server a read-only replica of the primary at `primary_ldap_url`.
    pub fn read_only(mut self, primary_ldap_url: String) -> Self {
        self.read_only = Some(primary_ldap_url);
        self
    }

    /// Extra root DSE attributes the adapters provide (SASL mechanisms, extensions).
    pub fn with_root_dse(mut self, extras: Vec<(String, Vec<String>)>) -> Self {
        self.root_dse_extras = extras;
        self
    }

    #[doc(hidden)]
    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    pub fn suffix(&self) -> &str {
        &self.suffixes[0]
    }

    pub fn suffixes(&self) -> &[String] {
        &self.suffixes
    }

    pub fn is_replica(&self) -> bool {
        self.read_only.is_some()
    }

    pub fn store(&self) -> &dyn EntryStore {
        self.store.as_ref()
    }

    fn within_suffix(&self, norm: &str) -> bool {
        self.suffixes.iter().any(|s| dn::is_within(norm, s))
    }

    fn ensure_writable(&self) -> Result<(), DirError> {
        match &self.read_only {
            Some(url) => Err(DirError::Referral(url.clone())),
            None => Ok(()),
        }
    }

    // ---------- protection ----------

    /// Per-IP rate limit for any operation. Call once per request.
    pub fn throttle(&self, c: &Client) -> Result<(), DirError> {
        let Some(ip) = c.ip else { return Ok(()) };
        self.rate
            .check(&ip.to_string(), (self.clock)())
            .map_err(|retry_ms| {
                self.observer.throttled("any", "rate");
                DirError::Throttled {
                    reason: "too many requests".into(),
                    retry_ms,
                }
            })
    }

    /// A short login name becomes a DN: the admin's RDN value (`admin`) is the admin,
    /// anything else is `uid=<name>,ou=people,<primary suffix>`. Full DNs pass through.
    pub fn login_dn(&self, user: &str) -> String {
        if user.contains('=') {
            return user.to_string();
        }
        if dn::rdn(&self.admin_dn).is_some_and(|(_, v)| v.eq_ignore_ascii_case(user)) {
            return self.admin_dn.clone();
        }
        format!("uid={},ou=people,{}", dn::escape_value(user), self.suffix())
    }

    /// Simple bind (RFC 4513 §5.1). Empty DN and password is anonymous. Repeated failures
    /// lock the account and the client IP for a while.
    pub fn bind(&self, c: &Client, bind_dn: &str, pw: &str) -> Result<Principal, DirError> {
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
        let now = (self.clock)();
        let ip_key = c.ip.map(|ip| format!("ip:{ip}"));
        let acct_key = format!("dn:{norm}");
        if let Some(k) = &ip_key {
            self.ip_guard.check(k, now).map_err(|retry_ms| {
                self.observer.throttled("bind", "ip_locked");
                DirError::Throttled {
                    reason: "too many failed logins from this address".into(),
                    retry_ms,
                }
            })?;
        }
        self.account_guard
            .check(&acct_key, now)
            .map_err(|retry_ms| {
                self.observer.throttled("bind", "account_locked");
                DirError::Throttled {
                    reason: "too many failed logins for this account".into(),
                    retry_ms,
                }
            })?;
        let ok = if norm == self.admin_dn {
            password::verify(pw, &self.admin_hash).then(|| Principal::Admin(norm.clone()))
        } else {
            self.store
                .get(&norm)?
                .filter(|e| {
                    // A disabled account (OpenLDAP ppolicy's pwdAccountLockedTime) cannot log in;
                    // it fails like a wrong password, so it does not reveal the account state.
                    e.get("pwdAccountLockedTime").is_none()
                        && e.get("userPassword")
                            .is_some_and(|vs| vs.iter().any(|h| password::verify(pw, h)))
                })
                .map(|_| Principal::User(norm.clone()))
        };
        match ok {
            Some(p) => {
                self.account_guard.success(&acct_key);
                Ok(p)
            }
            None => {
                if self.account_guard.failure(&acct_key, now) {
                    self.observer.throttled("bind", "account_locked");
                }
                if let Some(k) = &ip_key
                    && self.ip_guard.failure(k, now)
                {
                    self.observer.throttled("bind", "ip_locked");
                }
                Err(DirError::InvalidCredentials)
            }
        }
    }

    /// Authenticate an HTTP `Authorization` header: `Bearer <api token>` acts as the
    /// admin (`cn=api`); `Basic base64(login:password)` binds like LDAP does.
    pub fn authenticate_http(&self, c: &Client, header: &str) -> Result<Principal, DirError> {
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
            return match self.bind(c, &self.login_dn(user), pw)? {
                Principal::Anonymous => Err(DirError::InvalidCredentials),
                p => Ok(p),
            };
        }
        Err(DirError::InvalidCredentials)
    }

    // ---------- access control ----------

    fn is_member(&self, group: &str, user: &str) -> bool {
        let Ok(Some(g)) = self.store.get(group) else {
            return false;
        };
        let uid = dn::rdn(user).filter(|(a, _)| a == "uid").map(|(_, v)| v);
        ["member", "uniquemember"]
            .iter()
            .flat_map(|a| g.get(a).unwrap_or(&[]).iter())
            .any(|m| dn::normalize(m).is_ok_and(|n| n == user))
            || uid.is_some_and(|u| g.has_value("memberUid", &u))
    }

    fn requester<'a>(who: &'a Principal) -> Requester<'a> {
        Requester {
            dn: who.dn(),
            anonymous: *who == Principal::Anonymous,
        }
    }

    fn allows(&self, who: &Principal, right: Right, target: &str, attr: Option<&str>) -> bool {
        matches!(who, Principal::Admin(_))
            || self
                .acl
                .allows(&Self::requester(who), right, target, attr, &|g, u| {
                    self.is_member(g, u)
                })
    }

    /// The part of `e` (at normalised `norm`) that `who` may read, or `None` for nothing.
    fn readable(&self, who: &Principal, norm: &str, e: Entry) -> Option<Entry> {
        if matches!(who, Principal::Admin(_)) {
            return Some(e);
        }
        match self
            .acl
            .visible(&Self::requester(who), norm, &|g, u| self.is_member(g, u))
        {
            Visible::Nothing => None,
            Visible::All => Some(e),
            Visible::Only(list) => {
                let mut e = e;
                e.attrs.retain(|k, _| list.iter().any(|a| a == k));
                Some(e)
            }
        }
    }

    // ---------- bootstrap ----------

    /// Create each suffix entry with `ou=people` and `ou=groups` below it, if missing.
    pub fn bootstrap(&self, suffixes_display: &[String]) -> Result<(), DirError> {
        let root = Principal::Admin(SYSTEM_ACTOR.into());
        for suffix in suffixes_display {
            if self.store.get(&dn::normalize(suffix)?)?.is_none() {
                let (attr, value) = dn::rdn(suffix).ok_or(DirError::InvalidDn)?;
                let oc: &[&str] = match attr.as_str() {
                    "dc" => &["top", "domain"],
                    "o" => &["top", "organization"],
                    "ou" => &["top", "organizationalUnit"],
                    _ => &["top", "extensibleObject"],
                };
                // The suffix may sit below another suffix (a child domain).
                self.add_unchecked(
                    &root,
                    Entry::new(suffix.clone())
                        .with("objectClass", oc)
                        .with(&attr, &[&value]),
                    true,
                )?;
            }
            for ou in ["people", "groups"] {
                let d = format!("ou={ou},{suffix}");
                if self.store.get(&dn::normalize(&d)?)?.is_none() {
                    self.add(
                        &root,
                        Entry::new(d)
                            .with("objectClass", &["top", "organizationalUnit"])
                            .with("ou", &[ou]),
                    )?;
                }
            }
        }
        Ok(())
    }

    // ---------- reads ----------

    pub fn root_dse(&self) -> Entry {
        let mut e = Entry::new("")
            .with("objectClass", &["top"])
            .with("supportedLDAPVersion", &["3"])
            .with("supportedControl", &[AS_OF_CONTROL_OID, PAGED_RESULTS_OID])
            .with("supportedExtension", &[WHOAMI_OID, PASSWORD_MODIFY_OID])
            .with("vendorName", &["Talaan"])
            .with("vendorVersion", &[env!("CARGO_PKG_VERSION")]);
        e.set("namingContexts", self.suffixes.clone());
        for (k, v) in &self.root_dse_extras {
            let mut cur = e.get(k).map(<[String]>::to_vec).unwrap_or_default();
            cur.extend(v.iter().cloned());
            e.set(k, cur);
        }
        e
    }

    fn resolve(&self, as_of: AsOf) -> Result<u64, DirError> {
        Ok(match as_of {
            AsOf::Seq(s) => s.min(self.store.head()?),
            AsOf::TimeMs(t) => self.store.seq_at_time(t)?,
        })
    }

    /// Search (RFC 4511 §4.5). With `as_of`, the search runs against the directory as it
    /// was at that point in the log. Results are what `who` may read, sorted parents first.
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
        if *who == Principal::Anonymous && !self.acl.anonymous_may_read() {
            return Err(DirError::InsufficientAccess);
        }
        let candidates = match as_of {
            Some(a) => {
                let seq = self.resolve(a)?;
                if !base.is_empty()
                    && self
                        .store
                        .candidates_at(
                            seq,
                            &base,
                            Scope::Base,
                            &Filter::Present("objectClass".into()),
                        )?
                        .is_empty()
                {
                    return Err(DirError::NoSuchObject);
                }
                self.store.candidates_at(seq, &base, scope, filter)?
            }
            None => {
                if !base.is_empty() && self.store.get(&base)?.is_none() {
                    return Err(DirError::NoSuchObject);
                }
                self.store.candidates(&base, scope, filter)?
            }
        };
        let want_member_of = filter.mentions("memberOf")
            || attrs
                .iter()
                .any(|a| a.eq_ignore_ascii_case("memberOf") || a == "+");
        let mut out: Vec<Entry> = candidates
            .into_iter()
            .filter_map(|e| {
                let d = dn::normalize(&e.dn).ok()?;
                if !dn::in_scope(&d, &base, scope) {
                    return None;
                }
                // Filters see only what the requester may read, so they cannot probe hidden values.
                let mut e = self.readable(who, &d, e)?;
                if want_member_of {
                    self.add_member_of(&mut e, &d);
                }
                filter.matches(&e).then(|| select(&e, attrs))
            })
            .collect();
        out.sort_by(|a, b| a.dn.len().cmp(&b.dn.len()).then_with(|| a.dn.cmp(&b.dn)));
        Ok(out)
    }
    /// Fill the computed `memberOf`: every group whose `member` or `uniqueMember` is `norm`.
    fn add_member_of(&self, e: &mut Entry, norm: &str) {
        let mut groups: Vec<String> = Vec::new();
        for attr in ["member", "uniqueMember"] {
            for value in [e.dn.clone(), norm.to_string()] {
                if let Ok(found) =
                    self.store
                        .candidates("", Scope::Sub, &Filter::Equal(attr.into(), value))
                {
                    for g in found {
                        let refers = g.get(attr).is_some_and(|vs| {
                            vs.iter().any(|v| dn::normalize(v).is_ok_and(|n| n == norm))
                        });
                        if refers && !groups.iter().any(|x| x.eq_ignore_ascii_case(&g.dn)) {
                            groups.push(g.dn);
                        }
                    }
                }
            }
        }
        e.set("memberOf", groups);
    }

    pub fn compare(
        &self,
        who: &Principal,
        target: &str,
        attr: &str,
        value: &str,
    ) -> Result<bool, DirError> {
        if attr.eq_ignore_ascii_case("userpassword") {
            return Err(DirError::InsufficientAccess);
        }
        let norm = dn::normalize(target)?;
        let e = self.store.get(&norm)?.ok_or(DirError::NoSuchObject)?;
        let e = self
            .readable(who, &norm, e)
            .ok_or(DirError::InsufficientAccess)?;
        if e.get(attr).is_none()
            && !matches!(who, Principal::Admin(_))
            && !self.allows(who, Right::Read, &norm, Some(attr))
        {
            return Err(DirError::InsufficientAccess);
        }
        Ok(e.has_value(attr, value))
    }

    /// Who changed an entry, when, and what it looked like after each change.
    pub fn history(&self, who: &Principal, target: &str) -> Result<Vec<DirectoryEvent>, DirError> {
        let norm = dn::normalize(target)?;
        let may = matches!(who, Principal::Admin(_))
            || (*who != Principal::Anonymous && who.dn() == norm)
            || self.allows(who, Right::Read, &norm, None);
        if !may {
            return Err(DirError::InsufficientAccess);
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

    /// The raw log, password hashes included, for backups and replicas. Admin only.
    pub fn export_after(
        &self,
        who: &Principal,
        after: u64,
        limit: usize,
    ) -> Result<Vec<DirectoryEvent>, DirError> {
        Self::require_admin(who)?;
        Ok(self.store.events_after(after, limit.min(1000))?)
    }

    fn require_admin(who: &Principal) -> Result<(), DirError> {
        match who {
            Principal::Admin(_) => Ok(()),
            _ => Err(DirError::InsufficientAccess),
        }
    }

    // ---------- writes ----------

    fn pending(
        &self,
        who: &Principal,
        dn: String,
        kind: EventKind,
        entry: Option<Entry>,
        from: Option<String>,
    ) -> PendingEvent {
        PendingEvent {
            at_ms: (self.clock)(),
            actor: who.dn().to_string(),
            dn,
            kind,
            entry,
            from,
        }
    }

    fn commit_all(&self, evs: Vec<PendingEvent>) -> Result<Vec<DirectoryEvent>, DirError> {
        let done = self.store.commit_batch(evs)?;
        for ev in &done {
            for s in &self.sinks {
                s.publish(ev);
            }
        }
        Ok(done)
    }

    /// Apply an event replicated from the primary.
    pub fn replicate(&self, ev: &DirectoryEvent) -> Result<(), DirError> {
        let _w = self.write.lock().unwrap_or_else(|e| e.into_inner());
        self.store.import(ev)?;
        for s in &self.sinks {
            s.publish(ev);
        }
        Ok(())
    }

    pub fn add(&self, who: &Principal, entry: Entry) -> Result<DirectoryEvent, DirError> {
        self.add_unchecked(who, entry, false)
    }

    fn add_unchecked(
        &self,
        who: &Principal,
        mut entry: Entry,
        is_suffix: bool,
    ) -> Result<DirectoryEvent, DirError> {
        self.ensure_writable()?;
        let norm = dn::normalize(&entry.dn)?;
        if norm.is_empty() || !self.within_suffix(&norm) {
            return Err(DirError::Unwilling(format!(
                "entry must be under one of: {}",
                self.suffixes.join("; ")
            )));
        }
        if !self.allows(who, Right::Add, &norm, None) {
            return Err(DirError::InsufficientAccess);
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
        expand_object_classes(&mut entry);
        if let Some(pw) = entry.get("userPassword").map(<[String]>::to_vec) {
            entry.set("userPassword", hash_passwords(pw));
        }
        let _w = self.write.lock().unwrap_or_else(|e| e.into_inner());
        if self.store.get(&norm)?.is_some() {
            return Err(DirError::AlreadyExists);
        }
        // A configured suffix may be created without a parent (only by bootstrap).
        let creating_suffix = is_suffix && self.suffixes.contains(&norm);
        if !creating_suffix && self.store.get(dn::parent(&norm).unwrap_or(""))?.is_none() {
            return Err(DirError::NoSuchObject);
        }
        let now = (self.clock)();
        entry.set("entryUUID", vec![uuid::Uuid::new_v4().to_string()]);
        entry.set("createTimestamp", vec![generalized_time(now)]);
        entry.set("modifyTimestamp", vec![generalized_time(now)]);
        entry.set("creatorsName", vec![who.dn().to_string()]);
        entry.set("modifiersName", vec![who.dn().to_string()]);
        let ev = self.pending(who, norm, EventKind::Added, Some(entry), None);
        Ok(self.commit_all(vec![ev])?.remove(0))
    }

    pub fn modify(
        &self,
        who: &Principal,
        target: &str,
        mods: &[Modification],
    ) -> Result<DirectoryEvent, DirError> {
        self.ensure_writable()?;
        let norm = dn::normalize(target)?;
        for m in mods {
            let a = mod_attr(m);
            if is_operational(a) {
                return Err(DirError::Unwilling(format!(
                    "{a} is maintained by the server"
                )));
            }
            if !self.allows(who, Right::Write, &norm, Some(a)) {
                return Err(DirError::InsufficientAccess);
            }
        }
        let _w = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let mut entry = self.store.get(&norm)?.ok_or(DirError::NoSuchObject)?;
        let (rattr, rval) = dn::rdn(&entry.dn).ok_or(DirError::InvalidDn)?;
        for m in mods {
            let m = match m {
                Modification::Add(n, v) if n.eq_ignore_ascii_case("userpassword") => {
                    Modification::Add(n.clone(), hash_passwords(v.clone()))
                }
                Modification::Replace(n, v) if n.eq_ignore_ascii_case("userpassword") => {
                    Modification::Replace(n.clone(), hash_passwords(v.clone()))
                }
                other => other.clone(),
            };
            entry.apply(&m).map_err(DirError::AttributeError)?;
        }
        if !entry.has_value(&rattr, &rval) {
            return Err(DirError::Unwilling(
                "cannot remove the RDN value; rename the entry instead".into(),
            ));
        }
        if entry.get("objectClass").is_none() {
            return Err(DirError::ObjectClassViolation(
                "objectClass is required".into(),
            ));
        }
        expand_object_classes(&mut entry);
        entry.set("modifyTimestamp", vec![generalized_time((self.clock)())]);
        entry.set("modifiersName", vec![who.dn().to_string()]);
        let ev = self.pending(who, norm, EventKind::Modified, Some(entry), None);
        Ok(self.commit_all(vec![ev])?.remove(0))
    }

    /// Events that rewrite references to `old` (in member, owner, ...) to `new`, or remove
    /// them when `new` is `None`. Searched through the index, one event per referring entry.
    fn fix_references(
        &self,
        who: &Principal,
        renames: &[(String, Option<String>)],
        skip: &[String],
    ) -> Result<Vec<PendingEvent>, DirError> {
        let mut changed: std::collections::BTreeMap<String, Entry> =
            std::collections::BTreeMap::new();
        for (old, new) in renames {
            for attr in DN_REFERENCES {
                for e in self.store.candidates(
                    "",
                    Scope::Sub,
                    &Filter::Equal(attr.to_string(), old.clone()),
                )? {
                    let d = dn::normalize(&e.dn)?;
                    let refers = |x: &Entry| {
                        x.get(attr).is_some_and(|vs| {
                            vs.iter().any(|v| dn::normalize(v).is_ok_and(|n| n == *old))
                        })
                    };
                    // Candidates may be a superset: only entries that really refer to `old`.
                    if skip.contains(&d) || !(changed.get(&d).is_some_and(refers) || refers(&e)) {
                        continue;
                    }
                    let entry = changed.entry(d).or_insert(e);
                    let Some(values) = entry.get(attr).map(<[String]>::to_vec) else {
                        continue;
                    };
                    let fixed: Vec<String> = values
                        .into_iter()
                        .filter_map(|v| match dn::normalize(&v) {
                            Ok(n) if n == *old => new.clone(),
                            _ => Some(v),
                        })
                        .collect();
                    entry.set(attr, fixed);
                }
            }
        }
        let now = generalized_time((self.clock)());
        Ok(changed
            .into_iter()
            .map(|(d, mut e)| {
                e.set("modifyTimestamp", vec![now.clone()]);
                e.set("modifiersName", vec![who.dn().to_string()]);
                self.pending(who, d, EventKind::Modified, Some(e), None)
            })
            .collect())
    }

    /// Delete a leaf entry, and remove references to it from groups (referential integrity).
    pub fn delete(&self, who: &Principal, target: &str) -> Result<Vec<DirectoryEvent>, DirError> {
        self.ensure_writable()?;
        let norm = dn::normalize(target)?;
        if !self.allows(who, Right::Delete, &norm, None) {
            return Err(DirError::InsufficientAccess);
        }
        let _w = self.write.lock().unwrap_or_else(|e| e.into_inner());
        if self.store.get(&norm)?.is_none() {
            return Err(DirError::NoSuchObject);
        }
        if self.store.has_children(&norm)? {
            return Err(DirError::NotAllowedOnNonLeaf);
        }
        let mut evs = vec![self.pending(who, norm.clone(), EventKind::Deleted, None, None)];
        evs.extend(self.fix_references(who, &[(norm.clone(), None)], &[norm])?);
        self.commit_all(evs)
    }

    /// Rename or move an entry and everything below it (LDAP modrdn, RFC 4511 §4.9).
    /// References in other entries follow. All changes commit in one transaction.
    pub fn rename(
        &self,
        who: &Principal,
        target: &str,
        new_rdn: &str,
        delete_old_rdn: bool,
        new_superior: Option<&str>,
    ) -> Result<Vec<DirectoryEvent>, DirError> {
        self.ensure_writable()?;
        let old = dn::normalize(target)?;
        let (new_attr, new_val) = dn::rdn(new_rdn).ok_or(DirError::InvalidDn)?;
        dn::normalize(new_rdn)?;
        let _w = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let entry = self.store.get(&old)?.ok_or(DirError::NoSuchObject)?;
        let parent_display = match new_superior {
            Some(s) => s.trim().to_string(),
            None => {
                let rdns = dn::split_rdns(entry.dn.trim());
                rdns[1..].join(",")
            }
        };
        let new_display = if parent_display.is_empty() {
            new_rdn.trim().to_string()
        } else {
            format!("{},{}", new_rdn.trim(), parent_display)
        };
        let new = dn::normalize(&new_display)?;
        if new == old && !delete_old_rdn {
            return Ok(vec![]);
        }
        if dn::is_within(&new, &old) && new != old {
            return Err(DirError::Unwilling(
                "cannot move an entry below itself".into(),
            ));
        }
        if !self.within_suffix(&new) {
            return Err(DirError::Unwilling(format!(
                "entry must be under one of: {}",
                self.suffixes.join("; ")
            )));
        }
        if !self.allows(who, Right::Delete, &old, None) || !self.allows(who, Right::Add, &new, None)
        {
            return Err(DirError::InsufficientAccess);
        }
        if new != old && self.store.get(&new)?.is_some() {
            return Err(DirError::AlreadyExists);
        }
        let new_parent = dn::parent(&new).unwrap_or("");
        if !new_parent.is_empty() && self.store.get(new_parent)?.is_none() {
            return Err(DirError::NoSuchObject);
        }
        let now = generalized_time((self.clock)());
        // The entry itself: new RDN value in, old one out if asked.
        let mut moved = entry.clone();
        moved.dn = new_display.clone();
        if !moved.has_value(&new_attr, &new_val) {
            let mut vs = moved
                .get(&new_attr)
                .map(<[String]>::to_vec)
                .unwrap_or_default();
            vs.push(new_val.clone());
            moved.set(&new_attr, vs);
        }
        if delete_old_rdn
            && let Some((oa, ov)) = dn::rdn(&entry.dn)
            && !(oa == new_attr && ov.eq_ignore_ascii_case(&new_val))
        {
            let _ = moved.apply(&Modification::Delete(oa, vec![ov]));
        }
        moved.set("modifyTimestamp", vec![now.clone()]);
        moved.set("modifiersName", vec![who.dn().to_string()]);
        let mut evs = vec![self.pending(
            who,
            new.clone(),
            EventKind::Renamed,
            Some(moved),
            Some(old.clone()),
        )];
        let mut renames = vec![(old.clone(), Some(new_display.clone()))];
        // Descendants follow, parents first.
        let mut below: Vec<Entry> = self
            .store
            .candidates(
                &old,
                Scope::Children,
                &Filter::Present("objectClass".into()),
            )?
            .into_iter()
            .filter(|e| dn::normalize(&e.dn).is_ok_and(|d| dn::in_scope(&d, &old, Scope::Children)))
            .collect();
        below.sort_by_key(|e| e.dn.len());
        for mut child in below {
            let child_old = dn::normalize(&child.dn)?;
            let child_display =
                dn::rebase(&child.dn, &entry.dn, &new_display).ok_or(DirError::InvalidDn)?;
            child.dn = child_display.clone();
            let child_new = dn::normalize(&child_display)?;
            evs.push(self.pending(
                who,
                child_new,
                EventKind::Renamed,
                Some(child),
                Some(child_old.clone()),
            ));
            renames.push((child_old, Some(child_display)));
        }
        let moved_dns: Vec<String> = renames.iter().map(|(o, _)| o.clone()).collect();
        let renames_norm: Vec<(String, Option<String>)> = renames.into_iter().collect();
        evs.extend(self.fix_references(who, &renames_norm, &moved_dns)?);
        self.commit_all(evs)
    }

    /// Password modify (RFC 3062). `target` defaults to the requester. Without `new`, a
    /// password is generated and returned. Users changing their own password must give `old`
    /// unless an access rule lets them write it outright.
    pub fn password_modify(
        &self,
        c: &Client,
        who: &Principal,
        target: Option<&str>,
        old: Option<&str>,
        new: Option<&str>,
    ) -> Result<Option<String>, DirError> {
        self.ensure_writable()?;
        let norm = match target {
            Some(t) => dn::normalize(&self.login_dn(t))?,
            None if *who == Principal::Anonymous => {
                return Err(DirError::Unwilling("log in first or name the user".into()));
            }
            None => who.dn().to_string(),
        };
        if *who == Principal::Anonymous {
            return Err(DirError::InsufficientAccess);
        }
        if let Some(o) = old
            && who.dn() == norm
            && !matches!(who, Principal::Admin(_))
        {
            self.bind(c, &norm, o)?;
        }
        if !self.allows(who, Right::Write, &norm, Some("userPassword")) {
            return Err(DirError::InsufficientAccess);
        }
        let generated = new.is_none().then(generate_password);
        let pw = new
            .map(str::to_string)
            .or_else(|| generated.clone())
            .unwrap_or_default();
        self.modify(
            &Principal::Admin(who.dn().to_string()),
            &norm,
            &[Modification::Replace("userPassword".into(), vec![pw])],
        )?;
        Ok(generated)
    }
}

pub fn redact_event(mut ev: DirectoryEvent) -> DirectoryEvent {
    ev.entry = ev.entry.map(|e| e.redacted());
    ev
}
