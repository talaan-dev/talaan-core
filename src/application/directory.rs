//! Directory use cases. Every protocol adapter (LDAP, SCIM, HTTP) goes through here.

use super::forward::{Forwarder, WriteOp, WriteResult};
use super::ports::{
    Consensus, EntryStore, EventSink, FailureReporter, NoObserver, Observer, StoreError,
};
use crate::domain::{
    acl::{Acl, Requester, Right, Rule, Visible},
    dn::{self, Scope},
    entry::{Entry, Modification, OPERATIONAL},
    event::{DirectoryEvent, EventKind, PendingEvent},
    filter::Filter,
    limiter::{FailureGuard, RateLimiter},
    password, subschema,
};
use std::net::IpAddr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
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
/// Set by the primary when an account locks; every server refuses logins until this time.
pub const LOCKED_UNTIL: &str = "talaanLockedUntil";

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

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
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
#[derive(Debug, Clone, Copy, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Client {
    pub ip: Option<IpAddr>,
    /// The connection is encrypted (LDAPS or after StartTLS).
    pub tls: bool,
}

/// How a login arrived, for counting (a fixed set, so metric labels stay bounded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Transport {
    /// Unencrypted (plain LDAP, or HTTP).
    Plain,
    /// LDAP after StartTLS.
    StartTls,
    /// LDAPS.
    Ldaps,
    /// Encrypted, otherwise (HTTPS).
    Tls,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Plain => "plain",
            Transport::StartTls => "starttls",
            Transport::Ldaps => "ldaps",
            Transport::Tls => "tls",
        }
    }

    /// From what a `Client` knows: encrypted or not.
    pub fn of(c: &Client) -> Self {
        if c.tls {
            Transport::Tls
        } else {
            Transport::Plain
        }
    }
}

/// Where operator warnings go (see [`Directory::with_warnings`]), e.g. into the server's log.
pub type WarningSink = Arc<dyn Fn(&str) + Send + Sync>;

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

/// The start of the `Unwilling` message for a user who must change their password first
/// (see [`Directory::with_enforce_must_change`]); [`DirError::is_password_change_required`]
/// matches it.
pub const MUST_CHANGE_FIRST: &str = "change your password first";

impl DirError {
    /// The user's password was reset and must be changed before anything else (LDAP 53).
    pub fn is_password_change_required(&self) -> bool {
        matches!(self, DirError::Unwilling(m) if m.starts_with(MUST_CHANGE_FIRST))
    }
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, serde::Serialize, serde::Deserialize)]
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
    /// No server can accept writes right now (e.g. a cluster without a leader). Retry later.
    #[error("unavailable: {0}")]
    Unavailable(String),
    #[error("{0}")]
    Internal(String),
}

impl From<StoreError> for DirError {
    fn from(e: StoreError) -> Self {
        // Asking for history that `talaan compact` removed is the caller's problem, not ours.
        match e.0.strip_prefix("compacted: ") {
            Some(msg) => DirError::Unwilling(msg.to_string()),
            None => DirError::Internal(e.0),
        }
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
    /// See [`Directory::admin_epoch`].
    admin_epoch: String,
    /// The root DSE's `vendorVersion` (see [`Directory::with_vendor_version`]).
    vendor_version: String,
    /// Bearer token for HTTP adapters; `None` allows only Basic logins.
    api_token: Option<String>,
    /// What every new plain-text password must meet (see `with_password_policy`).
    password_policy: password::PasswordPolicy,
    /// Lockout and disable attributes are the configured admin's (see `with_admin_only_account_state`).
    admin_only_account_state: bool,
    /// `pwdReset: TRUE` holds the user back until they change their password (see `with_enforce_must_change`).
    enforce_must_change: bool,
    /// Where operator warnings go (see `with_warnings`), and when each account last warned.
    warnings: Option<WarningSink>,
    warned: Mutex<std::collections::HashMap<String, u64>>,
    /// Every password someone else sets marks the account `pwdReset` (see `with_must_change_after_reset`).
    must_change_after_reset: bool,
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
    policy: BindPolicy,
    consensus: Option<Arc<dyn Consensus>>,
    /// In a cluster: send writes that reach a follower to the leader (see `with_forwarder`).
    forwarder: Option<Arc<dyn Forwarder>>,
    /// Enforce schema rules (required attributes, value syntax) on writes.
    schema: bool,
    /// memberOf and access rules follow groups that are members of groups.
    nested_groups: bool,
    /// user dn -> (head when computed, normalised nested groups); see nested_groups_of.
    group_cache: Mutex<std::collections::HashMap<String, (u64, Vec<String>)>>,
    /// Set on replicas: failed logins are reported to the primary.
    failure_reporter: Option<Arc<dyn FailureReporter>>,
    /// The newest sequence number seen, and a signal when it moves (long-poll readers).
    head_seen: Mutex<u64>,
    advanced: Condvar,
    /// Bounds on what one search by a non-admin may return or cost.
    search_limits: SearchLimits,
}

/// Bounds on one search by anyone but the directory admin and `exempt` (0 = no bound). Every
/// logged-in user may read the tree by default, so without them one account could make the
/// server collect and send every entry, again for each page of a paged search. A paged search
/// is bounded for everyone, exempt principals included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchLimits {
    /// Entries one search returns; past it, the first ones and "size limit exceeded".
    pub max_entries: usize,
    /// Entries a paged search returns in all; past it, the first ones and "size limit exceeded".
    pub max_paged_entries: usize,
    /// How long one search may run; past it, what was found and "time limit exceeded".
    pub time_limit_ms: u64,
    /// Not bounded: these DNs, and members of these groups (service accounts that read the
    /// whole tree, e.g. Keycloak, Authentik, SSSD).
    pub exempt: Vec<String>,
}

/// Off by default in 0.4.x (every bound 0): a sync account that silently got part of the users
/// would be worse than no limit. Recommended: 5000 / 50000 / 10 s, with sync accounts in
/// `exempt` ([`SearchLimits::recommended`]).
impl Default for SearchLimits {
    fn default() -> Self {
        Self {
            max_entries: 0,
            max_paged_entries: 0,
            time_limit_ms: 0,
            exempt: vec![],
        }
    }
}

impl SearchLimits {
    /// 5,000 entries per search, 50,000 for a paged one, 10 s.
    pub fn recommended() -> Self {
        Self {
            max_entries: 5_000,
            max_paged_entries: 50_000,
            time_limit_ms: 10_000,
            exempt: vec![],
        }
    }
}

/// What a requester may do with one entry (see [`Directory::rights`]). It never reports more
/// than the server allows: each part is the check the server runs for that request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rights {
    /// Attributes it may read (names lowercased: attribute names are case-insensitive).
    pub read: Visible,
    /// Attributes a modify by it would be accepted for.
    pub write: Writable,
    /// May create entries below it.
    pub add: bool,
    /// May delete or rename it.
    pub delete: bool,
    /// It is its own entry and it may change its password (through Password Modify or the web
    /// UI, with the current password).
    pub change_own_password: bool,
    /// It is someone else's entry and it may set its password without the current one (the
    /// admin, or a user an access rule lets write `userPassword` there: a delegated helpdesk).
    pub reset_password: bool,
}

/// Which attributes a modify may change (see [`Rights::write`]). The naming attribute (`uid` in
/// `uid=juan,...`) can be listed: a modify may add values to it, but never remove the value in the
/// DN, which changes only by renaming the entry (modrdn).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Writable {
    /// Every attribute but these (server-kept ones, and `userpassword` on your own entry).
    All {
        except: Vec<String>,
    },
    /// Only these (lowercased).
    Only(Vec<String>),
    Nothing,
}

impl Writable {
    /// Whether a modify of `attr` would be accepted.
    pub fn allows(&self, attr: &str) -> bool {
        let a = attr.to_ascii_lowercase();
        match self {
            Writable::All { except } => !except.contains(&a),
            Writable::Only(list) => list.contains(&a),
            Writable::Nothing => false,
        }
    }
}

/// A position in the log and its time (Unix ms).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogPoint {
    pub seq: u64,
    pub at_ms: u64,
}

/// See [`Directory::timeline`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeline {
    pub first: LogPoint,
    pub head: LogPoint,
}

/// How a bounded search ended (see [`Directory::search_bounded`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchEnd {
    /// Every match was returned.
    Complete,
    /// Cut at the size limit (LDAP sizeLimitExceeded, 4).
    SizeLimit,
    /// Cut at the time limit (LDAP timeLimitExceeded, 3).
    TimeLimit,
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

/// The entry without its operational attributes: what a reader's history compares.
fn without_operational(e: &Entry) -> Entry {
    let mut e = e.clone();
    e.attrs.retain(|k, _| !is_operational(k));
    e
}

/// Lockout state: set by the server (failed logins) or by the configured admin, and cleared only
/// by them. Access rules never grant it, so a write-everything rule can't unlock an account.
const LOCKOUT: &[&str] = &["talaanlockeduntil", "pwdaccountlockedtime"];

fn is_lockout(name: &str) -> bool {
    LOCKOUT.contains(&name.to_lowercase().as_str())
}

/// draft-behera's `pwdReset: TRUE`: the password was set by someone else, so the user must
/// change it before anything else (see `with_must_change_after_reset`).
const PWD_RESET: &str = "pwdReset";

fn is_pwd_reset(name: &str) -> bool {
    name.eq_ignore_ascii_case(PWD_RESET)
}

fn pwd_reset_set(e: &Entry) -> bool {
    e.get(PWD_RESET)
        .is_some_and(|vs| vs.iter().any(|v| v.eq_ignore_ascii_case("TRUE")))
}

/// `pwdReset` is a single Boolean (RFC 4517 TRUE or FALSE).
fn check_pwd_reset(e: &Entry) -> Result<(), DirError> {
    match e.get(PWD_RESET) {
        Some([v]) if v.eq_ignore_ascii_case("TRUE") || v.eq_ignore_ascii_case("FALSE") => Ok(()),
        Some(_) => Err(DirError::AttributeError(
            "pwdReset takes one value, TRUE or FALSE".into(),
        )),
        None => Ok(()),
    }
}

/// Drops values stored under a protected attribute's numeric OID (`2.5.4.35` for userPassword,
/// and the pwdReset and lock OIDs) from an event about to be imported as is: a restore or a
/// replica replays events written by an older server, which didn't refuse them (security
/// review N1). Returns how many attributes it dropped.
pub fn drop_protected_oids(ev: &mut DirectoryEvent) -> usize {
    let Some(e) = ev.entry.as_mut() else {
        return 0;
    };
    let before = e.attrs.len();
    e.attrs.retain(|k, _| {
        let b = crate::domain::entry::base_name(k);
        !PROTECTED_OIDS.iter().any(|(o, _)| b == *o)
    });
    before - e.attrs.len()
}

/// The protected attributes' numeric OIDs, refused as attribute names (security review LOW-5).
const PROTECTED_OIDS: &[(&str, &str)] = &[
    ("2.5.4.35", "userPassword"),
    ("1.3.6.1.4.1.42.2.27.8.1.22", "pwdReset"),
    ("1.3.6.1.4.1.42.2.27.8.1.17", "pwdAccountLockedTime"),
    (
        "2.25.203361157072571637504597907948600948491.1.1",
        "talaanLockedUntil",
    ),
];

/// `userPassword;x`, `talaanLockedUntil;x`, `modifiersName;x`: attribute options would slip past
/// hashing, redaction and the rules above (they key on the bare name), so they're refused there.
fn option_on_protected(name: &str) -> Option<DirError> {
    // By number, the protected attributes would slip past the same checks (they key on names).
    let oid = crate::domain::entry::base_name(name);
    if let Some((_, n)) = PROTECTED_OIDS.iter().find(|(o, _)| oid == *o) {
        return Some(DirError::Unwilling(format!(
            "{oid} is {n}: use the attribute name {n}"
        )));
    }
    let (base, _) = name.split_once(';')?;
    let base = base.trim();
    (base.eq_ignore_ascii_case("userPassword")
        || is_lockout(base)
        || is_pwd_reset(base)
        || is_operational(base))
    .then(|| DirError::Unwilling(format!("attribute options aren't supported on {base}")))
}

/// Hash new `userPassword` values. Only the admin (imports, restores, SCIM provisioning) may
/// store a value that is already a hash; anyone else's value is hashed as the password it is,
/// so nobody can plant a weak or hostile hash. A recognised hash this build cannot verify is
/// replaced by an unusable marker, so no clear text or weak hash is kept.
fn hash_passwords(
    values: Vec<String>,
    admin: bool,
    policy: &password::PasswordPolicy,
    names: &[String],
) -> Result<Vec<String>, DirError> {
    values
        .into_iter()
        .map(|v| match password::scheme(&v) {
            // An imported hash asking for more than the Argon2 ceiling: refused, or every login
            // to that account would allocate it (Patrick).
            Some(_) if admin && !password::within_cost_limits(&v) => Err(DirError::AttributeError(
                "userPassword: an {ARGON2} hash above the cost limits (memory 1 GiB, 10 iterations, 16 lanes)"
                    .into(),
            )),
            // Good, maybe not verifiable by this build: kept byte for byte, so a build with
            // `legacy-hashes` can still log the user in later.
            Some(s) if admin && s.verifiable => Ok(v),
            Some(s) if admin => Ok(format!("{{UNSUPPORTED}}{}", s.name)),
            _ if admin && password::is_hashed(&v) => Ok(v),
            // A plain-text password, from anyone (the admin's provisioning too): the policy first.
            _ => policy
                .check(&v, names)
                .map_err(DirError::AttributeError)
                .and_then(|_| password::try_hash(&v).map_err(|_| DirError::Throttled {
                reason: "too many password checks at once; try again".into(),
                retry_ms: 1000,
            })),
        })
        .collect()
}

/// An entry's own names, which a password may not contain under `forbid_uid`: every uid and cn,
/// and the local part of every mail.
fn own_names(e: &Entry) -> Vec<String> {
    let mut out: Vec<String> = ["uid", "cn"]
        .iter()
        .flat_map(|a| e.get(a).map(<[String]>::to_vec).unwrap_or_default())
        .collect();
    out.extend(
        e.get("mail")
            .unwrap_or(&[])
            .iter()
            .filter_map(|m| m.split('@').next().map(str::to_string)),
    );
    out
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
    // `userCertificate;binary` asks for `userCertificate` (RFC 4522 transfer option).
    let wanted: Vec<String> = attrs
        .iter()
        .map(|a| a.split(';').next().unwrap_or(a).to_lowercase())
        .collect();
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

/// Random password for the password-modify operation when none is given: 24 characters (more
/// if the policy's minimum is higher, fewer if its maximum is lower), drawn again until it meets
/// the policy, at most 1000 times: it draws from base64url, so the "other" class comes only from
/// `-` and `_` (about one draw in two has one at 24 characters), and the cap turns a policy it
/// can't meet into an error instead of a thread spinning forever (LOW-37, Patrick).
fn generate_password(
    policy: &password::PasswordPolicy,
    names: &[String],
) -> Result<String, DirError> {
    use base64::Engine;
    let len = 24.max(policy.min_length).min(policy.max_length);
    for _ in 0..1000 {
        let mut s = String::new();
        while s.chars().count() < len {
            s.push_str(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(uuid::Uuid::new_v4().as_bytes()),
            );
        }
        let s: String = s.chars().take(len).collect();
        if policy.check(&s, names).is_ok() {
            return Ok(s);
        }
    }
    Err(DirError::Unwilling(
        "the password policy can't be met by a generated password: give the new password".into(),
    ))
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
            admin_epoch: password::epoch(admin_password),
            vendor_version: env!("CARGO_PKG_VERSION").to_string(),
            api_token: None,
            password_policy: password::PasswordPolicy::default(),
            admin_only_account_state: true,
            warnings: None,
            warned: Mutex::new(std::collections::HashMap::new()),
            enforce_must_change: false,
            must_change_after_reset: false,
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
            policy,
            search_limits: SearchLimits::default(),
            schema: true,
            nested_groups: false,
            group_cache: Mutex::new(std::collections::HashMap::new()),
            consensus: None,
            forwarder: None,
            failure_reporter: None,
            head_seen: Mutex::new(0),
            advanced: Condvar::new(),
        })
    }

    /// Follow nested groups: a member of group B, where B is a member of group A, is in A too,
    /// for `memberOf` (results and filters) and for access rules that name a group. This
    /// widens access when rules name groups that contain other groups. Off by default.
    pub fn with_nested_groups(mut self, on: bool) -> Self {
        self.nested_groups = on;
        self
    }

    /// Whether only the configured admin (and the API token) may set or clear the lockout and
    /// disable attributes (`talaanLockedUntil`, `pwdAccountLockedTime`, so SCIM `active` too).
    /// On by default. Off: access rules decide, as up to talaan-core 0.4.5 (a delegated helpdesk
    /// may unlock and disable). Attribute options on them are refused either way.
    pub fn with_admin_only_account_state(mut self, on: bool) -> Self {
        self.admin_only_account_state = on;
        self
    }

    /// True when `who` may not touch lockout attribute `name` whatever the rules say.
    fn account_state_refused(&self, who: &Principal, name: &str) -> bool {
        self.admin_only_account_state
            && (is_lockout(name) || is_pwd_reset(name))
            && !matches!(who, Principal::Admin(_))
    }

    /// Must change at next login. On: an entry with `pwdReset: TRUE` (draft-behera's attribute)
    /// may bind, but every other operation as that user is refused (`Unwilling` starting with
    /// [`MUST_CHANGE_FIRST`], LDAP 53) until they change their own password, which clears it;
    /// the root DSE stays readable. A reset asks for it with [`Directory::reset_password`], or
    /// `pwdReset: TRUE` written with the new `userPassword`. Off by default (as up to 0.4.10):
    /// `pwdReset` is then an ordinary attribute, so entries imported with a stale one change
    /// nothing. Only operations made as the user are held back; apps that only check a bind
    /// still let them in.
    pub fn with_enforce_must_change(mut self, on: bool) -> Self {
        self.enforce_must_change = on;
        self
    }

    /// Operator warnings (e.g. into the server's log): a login whose stored hash is never checked
    /// because it needs more memory than the password checks are budgeted for. At most one per
    /// account every 10 minutes.
    pub fn with_warnings(mut self, f: WarningSink) -> Self {
        self.warnings = Some(f);
        self
    }

    /// An account with several `userPassword` values: each login checks every one, so its logins
    /// take longer than others'. Warn (rate-limited per account) so the operator keeps one.
    fn report_several_passwords(&self, dn: &str, n: usize) {
        if self.warn_once(&format!("several:{dn}"))
            && let Some(warn) = &self.warnings
        {
            warn(&format!(
                "{dn:?} has {n} userPassword values: every login checks each of them, so its \
                     logins take longer than other accounts'. Set one password (a reset or a \
                     password change replaces them all)"
            ));
        }
    }

    /// True at most once per 10 minutes per `key` (bounded at 1024 keys), for warnings.
    fn warn_once(&self, key: &str) -> bool {
        if self.warnings.is_none() {
            return false;
        }
        let now = (self.clock)();
        let mut w = self.warned.lock().unwrap_or_else(|e| e.into_inner());
        if w.get(key).is_some_and(|t| now.saturating_sub(*t) < 600_000) {
            return false;
        }
        if w.len() >= 1024 {
            w.clear(); // bounded: forget the oldest burst rather than grow
        }
        w.insert(key.to_string(), now);
        true
    }

    /// A stored hash the login couldn't check: count it, and warn (rate-limited per account).
    fn report_skipped_hashes(&self, dn: &str, hashes: &[String]) {
        let Some((c, budget)) = hashes.iter().find_map(|h| password::over_budget(h)) else {
            return;
        };
        self.observer.password_check_skipped("over_budget");
        let Some(warn) = &self.warnings else {
            return;
        };
        let now = (self.clock)();
        {
            let mut w = self.warned.lock().unwrap_or_else(|e| e.into_inner());
            if w.get(dn).is_some_and(|t| now.saturating_sub(*t) < 600_000) {
                return;
            }
            if w.len() >= 1024 {
                w.clear(); // bounded: forget the oldest burst rather than grow
            }
            w.insert(dn.to_string(), now);
        }
        warn(&format!(
            "password check skipped for {dn:?}: its stored hash needs m={} KiB, t={}, p={}, over the \
             password-check budget of {budget} KiB (limits.max_concurrent_hashes × [password] \
             argon2_memory_kib; caps 1 GiB, t=10, p=16); the login fails like a wrong password. \
             Raise [password] argon2_memory_kib or limits.max_concurrent_hashes, or reset this password",
            c.m_kib, c.t, c.p
        ));
    }

    /// Whether must-change is enforced here, so a UI offers "must change at next login".
    pub fn must_change_enforced(&self) -> bool {
        self.enforce_must_change
    }

    /// With [`Directory::with_enforce_must_change`] on: every password someone other than the
    /// user sets (an admin or manager reset, LDAP or SCIM provisioning) marks `pwdReset: TRUE`.
    /// Off by default.
    pub fn with_must_change_after_reset(mut self, on: bool) -> Self {
        self.must_change_after_reset = on;
        self
    }

    /// Whether `dn` must change their password before anything else (`pwdReset: TRUE`), so a
    /// UI can go straight to the change form after login. A failed read gives `false`: a hint
    /// only; enforcement uses [`Self::try_must_change_password`].
    pub fn must_change_password(&self, dn: &str) -> bool {
        self.try_must_change_password(dn).unwrap_or(false)
    }

    /// Like [`Self::must_change_password`], but a DN that doesn't parse or a failed read is an
    /// error, not "no": what enforces the change uses this, so it fails closed.
    pub fn try_must_change_password(&self, dn: &str) -> Result<bool, DirError> {
        if !self.enforce_must_change {
            return Ok(false);
        }
        Ok(self
            .store
            .get(&dn::normalize(dn)?)?
            .is_some_and(|e| pwd_reset_set(&e)))
    }

    /// Refuse anything but changing their own password to a user whose password was reset.
    fn ensure_no_pending_change(&self, who: &Principal) -> Result<(), DirError> {
        if let Principal::User(dn) = who
            && self.try_must_change_password(dn)?
        {
            return Err(DirError::Unwilling(format!(
                "{MUST_CHANGE_FIRST}: it was reset (e.g. `ldappasswd -A -S`, or the web UI)"
            )));
        }
        Ok(())
    }

    /// The rules every new plain-text password must meet, on every path (Password Modify, LDAP
    /// add and modify, SCIM, the web UI), the admin's included; a hash the admin imports is
    /// exempt. A refusal is `AttributeError("password policy: …")` (LDAP constraintViolation).
    pub fn with_password_policy(mut self, p: password::PasswordPolicy) -> Result<Self, DirError> {
        p.validate().map_err(DirError::Unwilling)?;
        self.password_policy = p;
        Ok(self)
    }

    /// The password policy, for a form that shows its rules.
    pub fn password_policy(&self) -> &password::PasswordPolicy {
        &self.password_policy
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

    /// Bounds on searches by anyone but the directory admin.
    /// Exempt DNs that don't parse are ignored.
    pub fn with_search_limits(mut self, mut limits: SearchLimits) -> Self {
        limits.exempt = limits
            .exempt
            .iter()
            .filter_map(|d| dn::normalize(d).ok())
            .collect();
        self.search_limits = limits;
        self
    }

    /// Searches by `who` are not bounded: the admin, and `exempt` DNs or their group members.
    fn search_exempt(&self, who: &Principal) -> bool {
        match who {
            Principal::Admin(_) => true,
            Principal::Anonymous => false,
            Principal::User(me) => self
                .search_limits
                .exempt
                .iter()
                .any(|x| x == me || self.is_member(x, me)),
        }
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

    /// Turn schema checks on writes on (the default) or off (to import imperfect data).
    pub fn with_schema(mut self, enforce: bool) -> Self {
        self.schema = enforce;
        self
    }

    fn check_schema(&self, e: &Entry) -> Result<(), DirError> {
        if self.schema {
            crate::domain::schema::check(e).map_err(DirError::ObjectClassViolation)?;
        }
        Ok(())
    }

    pub fn with_failure_reporter(mut self, r: Arc<dyn FailureReporter>) -> Self {
        self.failure_reporter = Some(r);
        self
    }

    pub fn with_bind_policy(mut self, p: BindPolicy) -> Self {
        self.policy = p;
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

    /// The server's version for the root DSE's `vendorVersion` (default: this crate's version,
    /// which is not the server's). A server passes its own, e.g. `env!("CARGO_PKG_VERSION")`.
    pub fn with_vendor_version(mut self, version: impl Into<String>) -> Self {
        self.vendor_version = version.into();
        self
    }

    /// A fingerprint of the configured admin password: the same on every member and restart,
    /// different once the password changes. Lets the web UI end admin logins after a change.
    /// Not secret-free: use it only as key material inside a MAC, never show it.
    pub fn admin_epoch(&self) -> &str {
        &self.admin_epoch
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
        if let Some(url) = &self.read_only {
            return Err(DirError::Referral(url.clone()));
        }
        match &self.consensus {
            Some(c) => c.writable(),
            None => Ok(()),
        }
    }

    /// On a follower, send writes to the leader instead of answering with a referral. The
    /// forwarder is called from the caller's (blocking) thread, like every other write.
    pub fn with_forwarder(mut self, f: Arc<dyn Forwarder>) -> Self {
        self.forwarder = Some(f);
        self
    }

    /// Some(result) when this member is a cluster follower with a forwarder: the leader ran the
    /// write. Then wait (up to 2 s) until this member has applied it, so a client that reads back
    /// here sees its own write. None: run the write here (we lead, or forwarding is off, or a
    /// read-only replica, whose referral the normal path returns).
    fn forward_if_follower(
        &self,
        who: &Principal,
        op: impl FnOnce() -> WriteOp,
    ) -> Result<Option<WriteResult>, DirError> {
        let Some(f) = &self.forwarder else {
            return Ok(None);
        };
        if self.read_only.is_some() {
            return Ok(None);
        }
        let Err(DirError::Referral(_)) = self.ensure_writable() else {
            return Ok(None);
        };
        let (res, seq) = match f.forward(who, op()) {
            Ok(r) => r,
            Err(e) => {
                self.observer.forwarded_write(match e {
                    DirError::Unavailable(_) => "unavailable",
                    _ => "refused",
                });
                return Err(e);
            }
        };
        // The write is committed on the leader: success either way. Waiting lets a client that
        // reads back here see it; if this member lags more than 2 s, that read may be stale.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while self.store.head().unwrap_or(0) < seq && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let caught_up = self.store.head().unwrap_or(0) >= seq;
        self.observer
            .forwarded_write(if caught_up { "ok" } else { "stale" });
        Ok(Some(res))
    }

    /// Leader side of forwarding: run a write a follower forwarded, as `who`, with the same checks
    /// as a local one. Never forwards again: on a member that isn't the leader (any more) it
    /// returns the referral, which the follower treats as "not applied, ask the leader".
    /// Returns the result and this store's head after the write (the follower waits for it).
    pub fn apply_forwarded(
        &self,
        who: &Principal,
        op: WriteOp,
    ) -> Result<(WriteResult, u64), DirError> {
        let res = match op {
            WriteOp::Add { entry } => WriteResult::Event(self.add_unchecked(who, entry, false)?),
            WriteOp::Modify { dn, mods } => WriteResult::Event(self.modify_here(who, &dn, &mods)?),
            WriteOp::Delete { dn } => WriteResult::Events(self.delete_here(who, &dn)?),
            WriteOp::Rename {
                dn,
                new_rdn,
                delete_old_rdn,
                new_superior,
            } => WriteResult::Events(self.rename_here(
                who,
                &dn,
                &new_rdn,
                delete_old_rdn,
                new_superior.as_deref(),
            )?),
            WriteOp::PasswordModify {
                client,
                target,
                old,
                new,
                must_change,
            } => WriteResult::Password(self.password_modify_here(
                &client,
                who,
                target.as_deref(),
                old.as_deref(),
                new.as_deref(),
                must_change,
            )?),
        };
        Ok((res, self.store.head()?))
    }

    /// Route every write through a consensus layer (a Raft cluster).
    pub fn with_consensus(mut self, c: Arc<dyn Consensus>) -> Self {
        self.consensus = Some(c);
        self
    }

    /// Apply a batch the consensus layer has agreed on. Called on every member by the state
    /// machine; no validation and no write lock (the leader holds it while it waits).
    pub fn apply_committed(
        &self,
        batch: Vec<PendingEvent>,
    ) -> Result<Vec<DirectoryEvent>, DirError> {
        let before: Vec<Option<Entry>> = batch
            .iter()
            .map(|p| self.store.get(&p.dn))
            .collect::<Result<_, _>>()?;
        let done = self.store.commit_batch(batch)?;
        for (ev, b) in done.iter().zip(before.iter()) {
            self.note_unlock(&ev.dn, b.as_ref(), ev.entry.as_ref());
            for s in &self.sinks {
                s.publish(ev);
            }
        }
        if let Some(last) = done.last() {
            self.signal(last.seq);
        }
        Ok(done)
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

    /// What the login guards answer for `dn` from `c` without checking a password: `Throttled`
    /// while the client address or the account is locked in memory, as a bind answers before its
    /// password check; `Ok(())` otherwise. Cheap (no store read); for callers that reuse an
    /// earlier successful login, such as the API gateway's decision cache. A lock replicated from
    /// another member (`talaanLockedUntil`) isn't checked here: it changes the entry, which such
    /// callers already watch.
    pub fn check_login_guards(&self, c: &Client, dn: &str) -> Result<(), DirError> {
        let norm = dn::normalize(dn)?;
        self.login_guards(c, &norm, (self.clock)())
    }

    /// The address and account guards a login passes before its password is checked.
    fn login_guards(&self, c: &Client, norm: &str, now: u64) -> Result<(), DirError> {
        if let Some(ip) = c.ip {
            self.ip_guard
                .check(&format!("ip:{ip}"), now)
                .map_err(|retry_ms| {
                    self.observer.throttled("bind", "ip_locked");
                    DirError::Throttled {
                        reason: "too many failed logins from this address".into(),
                        retry_ms,
                    }
                })?;
        }
        self.account_guard
            .check(&format!("dn:{norm}"), now)
            .map_err(|retry_ms| {
                self.observer.throttled("bind", "account_locked");
                DirError::Throttled {
                    reason: "too many failed logins for this account".into(),
                    retry_ms,
                }
            })
    }

    /// Simple bind (RFC 4513 §5.1). Empty DN and password is anonymous. Repeated failures
    /// lock the account and the client IP for a while.
    /// An LDAP bind: `bind_via` with protocol `ldap`.
    pub fn bind(&self, c: &Client, bind_dn: &str, pw: &str) -> Result<Principal, DirError> {
        self.bind_via(c, "ldap", bind_dn, pw)
    }

    /// Check a login, and count it for the `protocol` it came in on (ldap, http, ...): every
    /// login with a password goes through here, so failed ones are visible whatever the path
    /// (a password spray over HTTP too, not only once something locks). Anonymous binds aren't
    /// logins and aren't counted.
    pub fn bind_via(
        &self,
        c: &Client,
        protocol: &str,
        bind_dn: &str,
        pw: &str,
    ) -> Result<Principal, DirError> {
        self.bind_via_transport(c, protocol, Transport::of(c), bind_dn, pw)
    }

    /// [`Directory::bind_via`] naming the transport, where the caller knows more than
    /// `Client::tls` says (the LDAP listener: plain, StartTLS or LDAPS).
    pub fn bind_via_transport(
        &self,
        c: &Client,
        protocol: &str,
        transport: Transport,
        bind_dn: &str,
        pw: &str,
    ) -> Result<Principal, DirError> {
        let kind = std::cell::Cell::new("error");
        let r = self.check_login(c, bind_dn, pw, &kind);
        let t = transport.as_str();
        match &r {
            Ok(Principal::Anonymous) => {}
            Ok(_) => self.observer.login_via(protocol, t, "success"),
            Err(_) => self.observer.login_via(protocol, t, kind.get()),
        }
        r
    }

    fn check_login(
        &self,
        c: &Client,
        bind_dn: &str,
        pw: &str,
        kind: &std::cell::Cell<&'static str>,
    ) -> Result<Principal, DirError> {
        if bind_dn.trim().is_empty() && pw.is_empty() {
            return Ok(Principal::Anonymous);
        }
        if pw.is_empty() {
            // Unauthenticated bind with a name (RFC 4513 §5.1.2).
            return Err(DirError::Unwilling(
                "unauthenticated bind not allowed".into(),
            ));
        }
        let norm = dn::normalize(bind_dn).map_err(|_| {
            kind.set("invalid_credentials");
            DirError::InvalidCredentials
        })?;
        let now = (self.clock)();
        let ip_key = c.ip.map(|ip| format!("ip:{ip}"));
        let acct_key = format!("dn:{norm}");
        self.login_guards(c, &norm, now)
            .inspect_err(|_| kind.set("locked"))?;
        // A full password-check gate answers "busy" (LDAP 51, HTTP 429), not a failed login.
        let busy = |_| {
            kind.set("busy");
            self.observer.throttled("bind", "hash_busy");
            DirError::Throttled {
                reason: "too many logins at once; try again".into(),
                retry_ms: 1000,
            }
        };
        let ok = if norm == self.admin_dn {
            password::try_verify(pw, &self.admin_hash)
                .map_err(busy)?
                .then(|| Principal::Admin(norm.clone()))
        } else {
            let entry = self.store.get(&norm)?;
            let hashes = entry
                .as_ref()
                .and_then(|e| e.get("userPassword"))
                .map(<[String]>::to_vec)
                .unwrap_or_default();
            // Every attempt costs a real Argon2id check, whether or not the account exists, is
            // locked, has a password, or stores one that checks for less (a legacy scheme, a hash
            // over the budget), so the answer's timing doesn't reveal any of that.
            let mut matched = false;
            let mut argon2 = false;
            for h in &hashes {
                argon2 |= password::runs_argon2(h);
                if password::try_verify(pw, h).map_err(busy)? {
                    matched = true;
                    break;
                }
            }
            if !argon2 {
                password::try_verify_dummy(pw).map_err(busy)?;
            }
            if let Some(e) = &entry {
                let dn = dn::normalize(&e.dn)?;
                if hashes.len() > 1 {
                    self.report_several_passwords(&dn, hashes.len());
                }
                if !matched {
                    self.report_skipped_hashes(&dn, &hashes);
                }
            }
            let usable = entry.as_ref().is_some_and(|e| {
                // Locked cluster-wide by the primary until a time: refuse even a right password.
                // A disabled account (OpenLDAP ppolicy's pwdAccountLockedTime) cannot log in; it
                // fails like a wrong password, so it does not reveal the account state.
                !e.first(LOCKED_UNTIL)
                    .is_some_and(|u| u > generalized_time(now).as_str())
                    && e.get("pwdAccountLockedTime").is_none()
            });
            (matched && usable).then(|| Principal::User(norm.clone()))
        };
        match ok {
            Some(p) => {
                self.account_guard.success(&acct_key);
                if let Principal::User(dn) = &p {
                    self.upgrade_legacy_hash(dn, pw);
                }
                Ok(p)
            }
            None => {
                // Locked by a count kept elsewhere (another member, or before a restart): answer
                // like a wrong password, and count it like one (account and address), the same as
                // for any other failed login here. Counted as locked for the operator.
                let locked_elsewhere = norm != self.admin_dn
                    && self
                        .store
                        .get(&norm)?
                        .and_then(|e| e.first(LOCKED_UNTIL).map(str::to_string))
                        .is_some_and(|until| until.as_str() > generalized_time(now).as_str());
                if locked_elsewhere {
                    self.observer.throttled("bind", "account_locked");
                }
                self.record_bind_failure(&norm, c.ip);
                if let Some(k) = &ip_key
                    && self.ip_guard.failure(k, now)
                {
                    self.observer.throttled("bind", "ip_locked");
                }
                kind.set(if locked_elsewhere {
                    "locked"
                } else {
                    "invalid_credentials"
                });
                Err(DirError::InvalidCredentials)
            }
        }
    }

    /// Count a failed login for `dn`. A replica counts locally and reports to the primary (one
    /// reporter, which a Raft cluster can point at its leader); on the primary, an account that
    /// locks gets `talaanLockedUntil`, which replicates, so every server refuses it.
    fn record_bind_failure(&self, dn: &str, ip: Option<IpAddr>) {
        let now = (self.clock)();
        // In a cluster, a follower is told where the leader is; a leader still catching up after
        // an election is Unavailable and only counts locally (reporting would reach itself).
        let follower = matches!(
            self.consensus.as_ref().map(|c| c.writable()),
            Some(Err(DirError::Referral(_)))
        );
        if self.read_only.is_some() || follower {
            // The primary (or leader) keeps the cluster-wide count; counting here too keeps an
            // account protected on this server while the writer is unreachable.
            if let Some(r) = &self.failure_reporter {
                r.report_bind_failure(dn, ip);
            }
            if self.account_guard.failure(&format!("dn:{dn}"), now) {
                self.observer.throttled("bind", "account_locked");
            }
            return;
        }
        if self.account_guard.failure(&format!("dn:{dn}"), now) {
            self.observer.throttled("bind", "account_locked");
            if dn != self.admin_dn {
                let _ = self.lock_account(dn, now + self.policy.account_lockout_ms);
            }
        }
    }

    /// A failed login reported by a replica (`POST /api/v1/bind-failures`). Admin only.
    pub fn record_remote_bind_failure(
        &self,
        who: &Principal,
        dn: &str,
        ip: Option<IpAddr>,
    ) -> Result<(), DirError> {
        Self::require_admin(who)?;
        self.ensure_writable()?;
        let norm = dn::normalize(dn)?;
        self.record_bind_failure(&norm, ip);
        Ok(())
    }

    /// When an entry loses its lock attribute (an admin unlocked it, or that change arrived
    /// from the primary), forget this server's own failure count for it too.
    fn note_unlock(&self, dn: &str, before: Option<&Entry>, after: Option<&Entry>) {
        let had = before.is_some_and(|e| e.get(LOCKED_UNTIL).is_some());
        let has = after.is_some_and(|e| e.get(LOCKED_UNTIL).is_some());
        if had && !has {
            self.account_guard.success(&format!("dn:{dn}"));
        }
    }

    /// Whether `pw` verifies against one of `dn`'s stored passwords (busy when the gate is full).
    fn matches_stored(&self, dn: &str, pw: &str) -> Result<bool, DirError> {
        let Some(e) = self.store.get(dn)? else {
            return Ok(false);
        };
        for h in e.get("userPassword").unwrap_or(&[]) {
            if password::try_verify(pw, h).map_err(|_| DirError::Throttled {
                reason: "too many password checks at once; try again".into(),
                retry_ms: 1000,
            })? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// After a successful login, replace a hash from another directory (legacy scheme) or one
    /// `password::needs_rehash` flags (an Argon2id cost other than the configured one) with a new
    /// hash, recorded in history as `cn=talaan`. Only on the member that writes (a replica or
    /// follower leaves it for a login there), only if the value is unchanged meanwhile, and never
    /// failing the login: the outcome goes to `Observer::password_upgrade`.
    fn upgrade_legacy_hash(&self, dn: &str, pw: &str) {
        // Only where writes are made: a follower's write would be forwarded on every login.
        if self.ensure_writable().is_err() {
            return;
        }
        let legacy =
            |h: &String| password::scheme(h).is_some_and(|s| s.legacy) || password::needs_rehash(h);
        let Ok(Some(e)) = self.store.get(dn) else {
            return;
        };
        // The slow work (verify, Argon2) happens before taking the write lock.
        let Some(old) = e
            .get("userPassword")
            .and_then(|vs| {
                vs.iter()
                    .find(|h| legacy(h) && password::try_verify(pw, h) == Ok(true))
            })
            .cloned()
        else {
            return;
        };
        // Busy: left for the next login.
        let Ok(new) = password::try_hash(pw) else {
            self.observer.password_upgrade("busy");
            return;
        };
        let _w = self.write.lock().unwrap_or_else(|e| e.into_inner());
        // Swap exactly that value, and only if nobody changed it meanwhile.
        let Ok(Some(mut e)) = self.store.get(dn) else {
            return;
        };
        let Some(values) = e.get("userPassword").map(<[String]>::to_vec) else {
            return;
        };
        if !values.contains(&old) {
            self.observer.password_upgrade("changed_meanwhile");
            return;
        }
        let values = values
            .into_iter()
            .map(|h| if h == old { new.clone() } else { h })
            .collect();
        e.set("userPassword", values);
        let ev = self.pending(
            &Principal::Admin(SYSTEM_ACTOR.into()),
            dn.to_string(),
            EventKind::Modified,
            Some(e),
            None,
        );
        self.observer
            .password_upgrade(match self.commit_all(vec![ev]) {
                Ok(_) => "upgraded",
                Err(_) => "failed",
            });
    }

    fn lock_account(&self, dn: &str, until_ms: u64) -> Result<(), DirError> {
        let _w = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mut e) = self.store.get(dn)? else {
            return Ok(());
        };
        e.set(LOCKED_UNTIL, vec![generalized_time(until_ms)]);
        let ev = self.pending(
            &Principal::Admin(SYSTEM_ACTOR.into()),
            dn.to_string(),
            EventKind::Modified,
            Some(e),
            None,
        );
        self.commit_all(vec![ev]).map(|_| ())
    }

    /// Block until the log has an event after `after`, or `timeout` passes; returns the newest
    /// sequence number. Keyed on the sequence number, so any follower (replica, Raft learner)
    /// can long-poll with its own position.
    pub fn wait_for_events(&self, after: u64, timeout: Duration) -> Result<u64, DirError> {
        let current = self.store.head()?;
        let mut h = self.head_seen.lock().unwrap_or_else(|e| e.into_inner());
        *h = (*h).max(current);
        let deadline = Instant::now() + timeout;
        while *h <= after {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            h = self
                .advanced
                .wait_timeout(h, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        Ok(*h)
    }

    fn signal(&self, seq: u64) {
        let mut h = self.head_seen.lock().unwrap_or_else(|e| e.into_inner());
        *h = (*h).max(seq);
        self.advanced.notify_all();
    }

    /// SASL EXTERNAL (RFC 4422 App. A): the TLS layer already proved who the client is with a
    /// certificate; `bind_dn` is the login that certificate maps to. The account must exist and
    /// be neither disabled nor locked.
    pub fn bind_external(&self, bind_dn: &str) -> Result<Principal, DirError> {
        let norm = dn::normalize(bind_dn).map_err(|_| DirError::InvalidCredentials)?;
        if norm == self.admin_dn {
            return Ok(Principal::Admin(norm));
        }
        let now = generalized_time((self.clock)());
        let e = self.store.get(&norm)?.ok_or(DirError::InvalidCredentials)?;
        let locked = e.first(LOCKED_UNTIL).is_some_and(|u| u > now.as_str());
        if locked || e.get("pwdAccountLockedTime").is_some() {
            return Err(DirError::InvalidCredentials);
        }
        Ok(Principal::User(norm))
    }

    /// Authenticate an HTTP `Authorization` header: `Bearer <api token>` acts as the
    /// admin (`cn=api`); `Basic base64(login:password)` binds like LDAP does.
    pub fn authenticate_http(&self, c: &Client, header: &str) -> Result<Principal, DirError> {
        if let Some(given) = header.strip_prefix("Bearer ") {
            return match &self.api_token {
                Some(t) if password::ct_eq(given.as_bytes(), t.as_bytes()) => {
                    Ok(Principal::Admin(API_ACTOR.into()))
                }
                _ => {
                    // Only failures: a good token comes with every API request, so counting
                    // successes would only mirror the request rate.
                    self.observer.login_via(
                        "http_token",
                        Transport::of(c).as_str(),
                        "invalid_credentials",
                    );
                    Err(DirError::InvalidCredentials)
                }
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
            return match self.bind_via(c, "http", &self.login_dn(user), pw)? {
                Principal::Anonymous => Err(DirError::InvalidCredentials),
                p => Ok(p),
            };
        }
        Err(DirError::InvalidCredentials)
    }

    // ---------- access control ----------

    fn is_member(&self, group: &str, user: &str) -> bool {
        let direct = self.store.get(group).ok().flatten().is_some_and(|g| {
            let uid = dn::rdn(user).filter(|(a, _)| a == "uid").map(|(_, v)| v);
            ["member", "uniquemember"]
                .iter()
                .flat_map(|a| g.get(a).unwrap_or(&[]).iter())
                .any(|m| dn::normalize(m).is_ok_and(|n| n == user))
                || uid.is_some_and(|u| g.has_value("memberUid", &u))
        });
        // Nested: also through groups that are members of `group` (memberUid stays direct).
        direct
            || (self.nested_groups
                && dn::normalize(group)
                    .is_ok_and(|group| self.nested_groups_of(user).contains(&group)))
    }

    /// The normalised groups `user` is in, nested included. Access checks ask this once per
    /// rule and entry, so the answer is cached per user until the next change to the
    /// directory (any write moves the head; group membership only changes by writes).
    fn nested_groups_of(&self, user: &str) -> Vec<String> {
        let head = self.store.head().unwrap_or(0);
        {
            let cache = self.group_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((at, groups)) = cache.get(user)
                && *at == head
            {
                return groups.clone();
            }
        }
        // Look groups up by the member value as stored too, which may differ from the
        // normalised form (spaces, case).
        let shown = self
            .store
            .get(user)
            .ok()
            .flatten()
            .map_or_else(|| user.to_string(), |e| e.dn);
        let groups: Vec<String> = self
            .groups_at(&shown, user, None, true, None)
            .unwrap_or_default()
            .iter()
            .filter_map(|g| dn::normalize(g).ok())
            .collect();
        let mut cache = self.group_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= 1024 {
            cache.clear(); // shortcut: whole-cache reset, fine until thousands of active users
        }
        cache.insert(user.to_string(), (head, groups.clone()));
        groups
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
            .with("vendorVersion", &[self.vendor_version.as_str()])
            .with("subschemaSubentry", &[subschema::SUBSCHEMA_DN]);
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

    /// What `who` may do with the entry at `target`, from the same checks the server runs for
    /// each request (the admin: all but server-kept attributes). For a UI that hides what it
    /// can't do; every request is still checked. Answers from the rules only, so it doesn't
    /// tell whether `target` exists.
    pub fn rights(&self, who: &Principal, target: &str) -> Result<Rights, DirError> {
        self.ensure_no_pending_change(who)?;
        let norm = dn::normalize(target)?;
        let admin = matches!(who, Principal::Admin(_));
        let own = matches!(who, Principal::User(me) if *me == norm);
        // What modify() refuses whatever the rules say.
        let mut except: Vec<String> = OPERATIONAL.iter().map(|a| a.to_string()).collect();
        if own {
            except.push("userpassword".into());
        }
        if !admin && self.admin_only_account_state {
            except.extend(LOCKOUT.iter().map(|a| a.to_string()));
        }
        let raw = if admin {
            Visible::All
        } else {
            let r = Self::requester(who);
            self.acl
                .granted(&r, Right::Write, &norm, &|g, u| self.is_member(g, u))
        };
        let write = match raw {
            Visible::All => Writable::All { except },
            Visible::Only(list) => {
                let list: Vec<String> = list
                    .into_iter()
                    .map(|a| a.to_ascii_lowercase())
                    .filter(|a| !except.contains(a))
                    .collect();
                if list.is_empty() {
                    Writable::Nothing
                } else {
                    Writable::Only(list)
                }
            }
            Visible::Nothing => Writable::Nothing,
        };
        let pw_rule = self.allows(who, Right::Write, &norm, Some("userPassword"));
        let read = if admin {
            Visible::All
        } else {
            let r = Self::requester(who);
            self.acl
                .granted(&r, Right::Read, &norm, &|g, u| self.is_member(g, u))
        };
        Ok(Rights {
            read,
            write,
            add: self.allows(who, Right::Add, &norm, None),
            delete: self.allows(who, Right::Delete, &norm, None),
            change_own_password: own && pw_rule,
            reset_password: !own && *who != Principal::Anonymous && pw_rule,
        })
    }

    /// The span of the log a reader can travel in: the oldest position the directory can be read
    /// as of, and the newest, each with its time (for a time scrubber). Times are those of the
    /// first events at or after each position; 0 when the log is empty.
    pub fn timeline(&self, who: &Principal) -> Result<Timeline, DirError> {
        self.ensure_no_pending_change(who)?;
        if *who == Principal::Anonymous && !self.acl.anonymous_may_read() {
            return Err(DirError::InsufficientAccess);
        }
        let head = self.store.head()?;
        let first = self.store.first_seq()?.min(head);
        let at = |seq: u64| -> Result<u64, DirError> {
            Ok(self
                .store
                .events_after(seq.saturating_sub(1), 1)?
                .first()
                .map_or(0, |e| e.at_ms))
        };
        Ok(Timeline {
            first: LogPoint {
                seq: first,
                at_ms: if first == 0 { 0 } else { at(first)? },
            },
            head: LogPoint {
                seq: head,
                at_ms: if head == 0 { 0 } else { at(head)? },
            },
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
        Ok(self
            .search_refs(who, base, scope, filter, attrs, as_of, false)?
            .0)
    }

    /// The nearest entry at or above `norm` that is a referral (RFC 3296), as (its DN, URL).
    fn referral_at_or_above(&self, norm: &str) -> Result<Option<(String, String)>, DirError> {
        let mut cur = Some(norm.to_string());
        while let Some(d) = cur.filter(|d| !d.is_empty()) {
            if let Some(e) = self.store.get(&d)?
                && e.has_value("objectClass", "referral")
                && let Some(url) = e.first("ref")
            {
                return Ok(Some((d, url.to_string())));
            }
            cur = dn::parent(&d).map(str::to_string);
        }
        Ok(None)
    }

    /// Writes below a referral belong to the server it points to.
    fn ensure_not_referred(&self, norm: &str) -> Result<(), DirError> {
        match self.referral_at_or_above(norm)? {
            Some((rdn, url)) if rdn != norm => Err(DirError::Referral(url)),
            _ => Ok(()),
        }
    }

    /// Search, returning entries and the continuation references (RFC 3296) of subtrees held
    /// by other servers. With `manage_dsa_it`, referral entries are returned as plain entries.
    ///
    /// A search cut by [`SearchLimits`] is an error here, so a caller never shows a partial list
    /// as complete; [`Directory::search_bounded`] returns the partial result and how it ended.
    #[allow(clippy::too_many_arguments)]
    pub fn search_refs(
        &self,
        who: &Principal,
        base: &str,
        scope: Scope,
        filter: &Filter,
        attrs: &[String],
        as_of: Option<AsOf>,
        manage_dsa_it: bool,
    ) -> Result<(Vec<Entry>, Vec<String>), DirError> {
        let (entries, refs, end) =
            self.search_bounded(who, base, scope, filter, attrs, as_of, manage_dsa_it, false)?;
        match end {
            SearchEnd::Complete => Ok((entries, refs)),
            SearchEnd::SizeLimit => Err(DirError::Unwilling(format!(
                "more than {} entries match: narrow the search, page through it, or ask an \
                 administrator to exempt this account (limits.exempt)",
                self.search_limits.max_entries
            ))),
            SearchEnd::TimeLimit => Err(DirError::Unwilling(
                "the search took too long: narrow it (a more specific filter or base)".into(),
            )),
        }
    }

    /// [`Directory::search_refs`] within [`SearchLimits`] (the admin and `exempt` are not
    /// bounded, unless `paged`). Returns the entries (at most the limit, or what was found in
    /// time), the continuation references, and how the search ended. `paged`: the caller pages
    /// through the whole result, which may then hold up to `max_paged_entries`; the time limit
    /// and that cap apply to every principal.
    #[allow(clippy::too_many_arguments)]
    pub fn search_bounded(
        &self,
        who: &Principal,
        base: &str,
        scope: Scope,
        filter: &Filter,
        attrs: &[String],
        as_of: Option<AsOf>,
        manage_dsa_it: bool,
        paged: bool,
    ) -> Result<(Vec<Entry>, Vec<String>, SearchEnd), DirError> {
        // A paged search is bounded for everyone: each page re-runs the whole search.
        let bounded = paged || !self.search_exempt(who);
        let lim = &self.search_limits;
        let deadline = (bounded && lim.time_limit_ms > 0).then(|| {
            std::time::Instant::now() + std::time::Duration::from_millis(lim.time_limit_ms)
        });
        let base_norm = dn::normalize(base)?;
        // The root DSE stays readable (clients read it before anything else).
        if !(base_norm.is_empty() && scope == Scope::Base) {
            self.ensure_no_pending_change(who)?;
        }
        let mut refs: Vec<String> = Vec::new();
        let mut referred: Vec<String> = Vec::new();
        if !manage_dsa_it && !base_norm.is_empty() {
            if let Some((_, url)) = self.referral_at_or_above(&base_norm)? {
                return Err(DirError::Referral(url));
            }
            if scope != Scope::Base {
                let rf = Filter::Equal("objectClass".into(), "referral".into());
                for e in self.store.candidates(&base_norm, scope, &rf)? {
                    let d = dn::normalize(&e.dn)?;
                    if dn::in_scope(&d, &base_norm, scope) && e.has_value("objectClass", "referral")
                    {
                        refs.extend(e.get("ref").unwrap_or(&[]).iter().cloned());
                        referred.push(d);
                    }
                }
            }
        }
        let max = if paged {
            lim.max_paged_entries
        } else {
            lim.max_entries
        };
        // Stop collecting one past the limit: the limit bounds the work, not only the answer.
        let cap = (bounded && max > 0).then_some(max + 1);
        let (mut entries, late) = self.search_inner(
            who, base, scope, filter, attrs, as_of, deadline, cap, &referred,
        )?;
        let mut end = if late {
            SearchEnd::TimeLimit
        } else {
            SearchEnd::Complete
        };
        if bounded && max > 0 && entries.len() > max {
            entries.truncate(max);
            if end == SearchEnd::Complete {
                end = SearchEnd::SizeLimit;
            }
        }
        Ok((entries, refs, end))
    }

    #[allow(clippy::too_many_arguments)]
    fn search_inner(
        &self,
        who: &Principal,
        base: &str,
        scope: Scope,
        filter: &Filter,
        attrs: &[String],
        as_of: Option<AsOf>,
        deadline: Option<std::time::Instant>,
        cap: Option<usize>,
        referred: &[String],
    ) -> Result<(Vec<Entry>, bool), DirError> {
        let base = dn::normalize(base)?;
        if base.is_empty() && scope == Scope::Base {
            let dse = self.root_dse();
            let hit = filter.matches(&dse);
            return Ok((
                if hit {
                    vec![select(&dse, attrs)]
                } else {
                    vec![]
                },
                false,
            ));
        }
        // The subschema entry: readable by anyone, like the root DSE; it has no children.
        if base == "cn=subschema" {
            let e = subschema::subschema();
            let hit = matches!(scope, Scope::Base | Scope::Sub) && filter.matches(&e);
            return Ok((if hit { vec![select(&e, attrs)] } else { vec![] }, false));
        }
        if *who == Principal::Anonymous && !self.acl.anonymous_may_read() {
            return Err(DirError::InsufficientAccess);
        }
        let at_seq = match as_of {
            Some(a) => Some(self.resolve(a)?),
            None => None,
        };
        // Sorted before the cap is applied, so a capped search keeps the first N by this order
        // (the order results are returned in), not the first N the store happens to yield.
        let mut candidates = match at_seq {
            Some(seq) => {
                // The replay itself is bounded by the deadline: `None` means it was cut short.
                if !base.is_empty() {
                    let Some(at_base) = self.store.candidates_at_until(
                        seq,
                        &base,
                        Scope::Base,
                        &Filter::Present("objectClass".into()),
                        deadline,
                    )?
                    else {
                        return Ok((Vec::new(), true));
                    };
                    if at_base.is_empty() {
                        return Err(DirError::NoSuchObject);
                    }
                }
                match self
                    .store
                    .candidates_at_until(seq, &base, scope, filter, deadline)?
                {
                    Some(found) => found,
                    None => return Ok((Vec::new(), true)),
                }
            }
            None => {
                if !base.is_empty() && self.store.get(&base)?.is_none() {
                    return Err(DirError::NoSuchObject);
                }
                self.store.candidates(&base, scope, filter)?
            }
        };
        candidates.sort_by(|a, b| a.dn.len().cmp(&b.dn.len()).then_with(|| a.dn.cmp(&b.dn)));
        let want = |name: &str| {
            filter.mentions(name)
                || attrs
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(name) || a == "+")
        };
        let want_member_of = want("memberOf");
        // Whether the requester may see each group, asked once per group per search.
        let mut group_seen: std::collections::HashMap<String, bool> =
            std::collections::HashMap::new();
        let want_subs = want("hasSubordinates") || want("numSubordinates");
        let (want_dn, want_soc, want_ssse) = (
            want("entryDN"),
            want("structuralObjectClass"),
            want("subschemaSubentry"),
        );
        let mut late = false;
        let mut full = false;
        let mut kept = 0usize;
        // Per-entry lookups (memberOf, the children counts) each read the store, so with them the
        // clock is read for every candidate; otherwise every 256, as the clock costs more than a match.
        let every = if want_member_of || want_subs { 1 } else { 256 };
        let out: Vec<Entry> = candidates
            .into_iter()
            .enumerate()
            .filter_map(|(i, e)| {
                if full {
                    return None;
                }
                if late
                    || (i % every == every - 1
                        && deadline.is_some_and(|d| std::time::Instant::now() > d))
                {
                    late = true;
                    return None;
                }
                let d = dn::normalize(&e.dn).ok()?;
                // Under a referral: returned as a continuation, so it must not count toward the cap.
                if !dn::in_scope(&d, &base, scope) || referred.iter().any(|r| dn::is_within(&d, r))
                {
                    return None;
                }
                // Filters see only what the requester may read, so they cannot probe hidden values:
                // not attributes the rules hide, and never secrets (`userPassword` and its options),
                // which nobody reads back. Otherwise a substring filter walks out a hash.
                let mut e = self.readable(who, &d, e)?.redacted();
                if want_member_of
                    && self
                        .add_member_of(who, &mut e, &d, at_seq, &mut group_seen, deadline)
                        .is_none()
                {
                    late = true;
                    return None;
                }
                if want_subs {
                    // Count only children the requester may see, or hidden entries would show.
                    let Some(n) = self.visible_children(who, &d, at_seq, deadline) else {
                        late = true;
                        return None;
                    };
                    e.set(
                        "hasSubordinates",
                        vec![if n > 0 { "TRUE" } else { "FALSE" }.into()],
                    );
                    e.set("numSubordinates", vec![n.to_string()]);
                }
                if want_dn {
                    e.set("entryDN", vec![e.dn.clone()]);
                }
                if want_soc {
                    let classes = e
                        .get("objectClass")
                        .map(<[String]>::to_vec)
                        .unwrap_or_default();
                    if let Some(c) = subschema::structural_class(&classes) {
                        e.set("structuralObjectClass", vec![c]);
                    }
                }
                if want_ssse {
                    e.set("subschemaSubentry", vec![subschema::SUBSCHEMA_DN.into()]);
                }
                let hit = filter.matches(&e).then(|| select(&e, attrs));
                if hit.is_some() {
                    kept += 1;
                    full = cap.is_some_and(|c| kept >= c);
                }
                hit
            })
            .collect();
        Ok((out, late))
    }
    /// Fill the computed `memberOf`: every group whose `member` or `uniqueMember` is `norm`
    /// (and, with nested groups on, every group that contains one of those), now or (with `at`)
    /// as the groups were right after event `at`.
    /// Only groups `who` may read are listed, so `memberOf` (and filters on it) cannot reveal
    /// hidden groups. Access rules still use real membership (`is_member`).
    fn add_member_of(
        &self,
        who: &Principal,
        e: &mut Entry,
        norm: &str,
        at: Option<u64>,
        seen: &mut std::collections::HashMap<String, bool>,
        deadline: Option<std::time::Instant>,
    ) -> Option<()> {
        let mut groups = self.groups_at(&e.dn.clone(), norm, at, self.nested_groups, deadline)?;
        if !matches!(who, Principal::Admin(_)) {
            groups.retain(|g| {
                let Ok(gn) = dn::normalize(g) else {
                    return false;
                };
                *seen.entry(gn).or_insert_with_key(|gn| {
                    !matches!(
                        self.acl
                            .visible(&Self::requester(who), gn, &|g, u| self.is_member(g, u)),
                        Visible::Nothing
                    )
                })
            });
        }
        e.set("memberOf", groups);
        Some(())
    }

    /// The groups of the entry at `norm` (stored as `shown`), as stored DNs. With `transitive`,
    /// also the groups of those groups, breadth first; cycles are harmless, depth is capped.
    /// `None`: cut short at `deadline` (see [`EntryStore::candidates_at_until`]).
    fn groups_at(
        &self,
        shown: &str,
        norm: &str,
        at: Option<u64>,
        transitive: bool,
        deadline: Option<std::time::Instant>,
    ) -> Option<Vec<String>> {
        const MAX_DEPTH: usize = 16;
        let mut out: Vec<String> = Vec::new();
        let mut seen: Vec<String> = vec![norm.to_string()];
        let mut level: Vec<(String, String)> = vec![(shown.to_string(), norm.to_string())];
        for _ in 0..MAX_DEPTH {
            let mut next = Vec::new();
            for (shown, norm) in &level {
                for g in self.direct_groups(shown, norm, at, deadline)? {
                    let Ok(gn) = dn::normalize(&g) else { continue };
                    if !seen.contains(&gn) {
                        seen.push(gn.clone());
                        out.push(g.clone());
                        next.push((g, gn));
                    }
                }
            }
            if !transitive || next.is_empty() {
                break;
            }
            level = next;
        }
        Some(out)
    }

    /// Groups whose `member` or `uniqueMember` names `norm` directly.
    /// `None`: cut short at `deadline`.
    fn direct_groups(
        &self,
        shown: &str,
        norm: &str,
        at: Option<u64>,
        deadline: Option<std::time::Instant>,
    ) -> Option<Vec<String>> {
        let mut groups: Vec<String> = Vec::new();
        for attr in ["member", "uniqueMember"] {
            for value in [shown.to_string(), norm.to_string()] {
                let f = Filter::Equal(attr.into(), value);
                let found = match at {
                    Some(seq) => self
                        .store
                        .candidates_at_until(seq, "", Scope::Sub, &f, deadline)
                        .transpose()?,
                    None => self.store.candidates("", Scope::Sub, &f),
                };
                if let Ok(found) = found {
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
        Some(groups)
    }

    /// The groups an entry belongs to, as stored DNs: directly, or (with `transitive`) also
    /// through groups that are members of other groups.
    pub fn groups_of(&self, target: &str, transitive: bool) -> Result<Vec<String>, DirError> {
        let norm = dn::normalize(target)?;
        let shown = self.store.get(&norm)?.ok_or(DirError::NoSuchObject)?.dn;
        // No deadline, so no cut: the lookups all complete.
        Ok(self
            .groups_at(&shown, &norm, None, transitive, None)
            .unwrap_or_default())
    }

    /// How many entries directly below `norm` the requester may read.
    /// `None`: cut short at `deadline`.
    fn visible_children(
        &self,
        who: &Principal,
        norm: &str,
        at: Option<u64>,
        deadline: Option<std::time::Instant>,
    ) -> Option<usize> {
        let any = Filter::Present("objectClass".into());
        let kids = match at {
            Some(seq) => match self
                .store
                .candidates_at_until(seq, norm, Scope::One, &any, deadline)
            {
                Ok(None) => return None,
                other => other.map(Option::unwrap_or_default),
            },
            None => self.store.candidates(norm, Scope::One, &any),
        };
        Some(
            kids.unwrap_or_default()
                .into_iter()
                .filter(|k| {
                    dn::normalize(&k.dn).is_ok_and(|kd| {
                        dn::in_scope(&kd, norm, Scope::One)
                            && self.readable(who, &kd, k.clone()).is_some()
                    })
                })
                .count(),
        )
    }

    pub fn compare(
        &self,
        who: &Principal,
        target: &str,
        attr: &str,
        value: &str,
    ) -> Result<bool, DirError> {
        self.ensure_no_pending_change(who)?;
        if crate::domain::entry::is_secret(attr) {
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
        // An assertion the rule cannot read is FALSE here, not Undefined: compare has no
        // Undefined result. Filters still treat it as Undefined. Pinned at the entry level by
        // write_path_stays_exact_while_filters_match_by_rule (filter.rs).
        Ok(e.has_matching_value(attr, value))
    }

    /// Who changed an entry, when, and what it looked like after each change. Anyone but the
    /// admin sees only the attributes the rules let them read, and not the changes to the others.
    pub fn history(&self, who: &Principal, target: &str) -> Result<Vec<DirectoryEvent>, DirError> {
        self.ensure_no_pending_change(who)?;
        let norm = dn::normalize(target)?;
        let may = matches!(who, Principal::Admin(_))
            || (*who != Principal::Anonymous && who.dn() == norm)
            || self.allows(who, Right::Read, &norm, None);
        if !may {
            return Err(DirError::InsufficientAccess);
        }
        // Attributes the rules hide stay hidden in the past too, on your own entry as well.
        let admin = matches!(who, Principal::Admin(_));
        let mut seen: Option<Entry> = None;
        let mut out = Vec::new();
        for mut ev in self.store.history(&norm)? {
            if !admin {
                ev.entry = ev.entry.map(|e| {
                    let dn = e.dn.clone();
                    self.readable(who, &norm, e)
                        .unwrap_or_else(|| Entry::new(dn))
                });
                // A change only to what this reader can't see isn't shown, or its time and
                // actor would leak that a hidden attribute changed. Every write stamps
                // modifyTimestamp and modifiersName, so those don't count as a change.
                let now = ev.entry.as_ref().map(without_operational);
                let unseen = ev.kind == EventKind::Modified && seen.is_some() && now == seen;
                seen = now;
                if unseen {
                    continue;
                }
            }
            out.push(redact_event(ev));
        }
        Ok(out)
    }

    /// A directory manager: the configured admin, or a user the rules let read and write every
    /// attribute of every naming context. Worked out on each call from the current rules and group
    /// memberships, never stored, so narrowing a rule or leaving a group ends it at once. A user
    /// whose own entry is a suffix is never one through that suffix's `self` rule.
    ///
    /// It unlocks only what reading everything already gives (the change feed, admin views).
    /// Whatever is the configured admin's alone (export and backup, unlocking accounts, cluster
    /// membership, limit exemptions, config) keeps its admin check and never calls this, or a
    /// write-everything rule would quietly become full admin (Patrick). A test pins its callers.
    pub fn is_directory_manager(&self, who: &Principal) -> bool {
        match who {
            Principal::Admin(_) => true,
            Principal::User(me) => {
                !self.suffixes.contains(me)
                    && self.suffixes.iter().all(|s| {
                        matches!(
                            self.rights(who, s),
                            Ok(Rights {
                                read: Visible::All,
                                write: Writable::All { .. },
                                ..
                            })
                        )
                    })
            }
            _ => false,
        }
    }

    /// The change feed, for consumers that must not miss events (webhooks are best effort).
    /// Directory managers only; password hashes are left out.
    pub fn events_after(
        &self,
        who: &Principal,
        after: u64,
        limit: usize,
    ) -> Result<Vec<DirectoryEvent>, DirError> {
        self.ensure_no_pending_change(who)?;
        if !self.is_directory_manager(who) {
            return Err(DirError::InsufficientAccess);
        }
        Ok(self
            .store
            .events_after(after, limit.min(1000))?
            .into_iter()
            .map(redact_event)
            .collect())
    }

    /// The raw log, password hashes included, for backups and replicas. The configured admin
    /// only, never a directory manager.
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
        if let Some(c) = &self.consensus {
            // Sinks, signal and unlock bookkeeping run in apply_committed on every member.
            return c.propose(evs);
        }
        let done = self.store.commit_batch(evs)?;
        for ev in &done {
            for s in &self.sinks {
                s.publish(ev);
            }
        }
        if let Some(last) = done.last() {
            self.signal(last.seq);
        }
        Ok(done)
    }

    /// Apply events replicated from the primary (a snapshot, a page), together: the store
    /// imports them with [`EntryStore::import_batch`], and only once it has, accounts unlocked
    /// by them are let in and the event sinks hear of them. So with a store whose
    /// `import_batch` is atomic, a failed batch changes nothing at all, in the store or here.
    pub fn replicate_batch(&self, evs: &[DirectoryEvent]) -> Result<(), DirError> {
        let Some(last) = evs.last() else {
            return Ok(());
        };
        let last_seq = last.seq;
        // A primary on an older version may send values written under a protected OID.
        let clean: Vec<DirectoryEvent> = evs
            .iter()
            .map(|ev| {
                let mut ev = ev.clone();
                drop_protected_oids(&mut ev);
                ev
            })
            .collect();
        let _w = self.write.lock().unwrap_or_else(|e| e.into_inner());
        // Each event's "before": the store's state, or what an earlier event of this batch left.
        let mut now: std::collections::HashMap<String, Option<Entry>> =
            std::collections::HashMap::new();
        let mut before = Vec::with_capacity(clean.len());
        for ev in &clean {
            let b = match now.get(&ev.dn) {
                Some(b) => b.clone(),
                None => self.store.get(&ev.dn)?,
            };
            before.push(b);
            if let Some(from) = &ev.from {
                now.insert(from.clone(), None);
            }
            now.insert(ev.dn.clone(), ev.entry.clone());
        }
        self.store.import_batch(&clean)?;
        for (ev, b) in clean.iter().zip(&before) {
            self.note_unlock(&ev.dn, b.as_ref(), ev.entry.as_ref());
        }
        for ev in &clean {
            for s in &self.sinks {
                s.publish(ev);
            }
        }
        self.signal(last_seq);
        Ok(())
    }

    /// Apply an event replicated from the primary.
    pub fn replicate(&self, ev: &DirectoryEvent) -> Result<(), DirError> {
        // A primary on an older version may send values written under a protected OID.
        let mut clean = ev.clone();
        drop_protected_oids(&mut clean);
        let ev = &clean;
        let _w = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let before = self.store.get(&ev.dn)?;
        self.store.import(ev)?;
        self.note_unlock(&ev.dn, before.as_ref(), ev.entry.as_ref());
        for s in &self.sinks {
            s.publish(ev);
        }
        self.signal(ev.seq);
        Ok(())
    }

    pub fn add(&self, who: &Principal, entry: Entry) -> Result<DirectoryEvent, DirError> {
        self.ensure_no_pending_change(who)?;
        if let Some(r) = self.forward_if_follower(who, || WriteOp::Add {
            entry: entry.clone(),
        })? {
            return r.event();
        }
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
        self.ensure_not_referred(&norm)?;
        if !self.allows(who, Right::Add, &norm, None) {
            return Err(DirError::InsufficientAccess);
        }
        if let Some(e) = entry.attrs.keys().find_map(|k| option_on_protected(k)) {
            return Err(e);
        }
        if entry
            .attrs
            .keys()
            .any(|k| self.account_state_refused(who, k))
        {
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
        self.check_schema(&entry)?;
        if let Some(pw) = entry.get("userPassword").map(<[String]>::to_vec) {
            // Hashes the admin imports (a migration) aren't a reset: only new passwords are marked.
            let imported =
                matches!(who, Principal::Admin(_)) && pw.iter().all(|v| password::is_hashed(v));
            entry.set(
                "userPassword",
                hash_passwords(
                    pw,
                    matches!(who, Principal::Admin(_)),
                    &self.password_policy,
                    &own_names(&entry),
                )?,
            );
            if self.enforce_must_change
                && self.must_change_after_reset
                && !imported
                && entry.get(PWD_RESET).is_none()
                && who.dn() != norm
            {
                entry.set(PWD_RESET, vec!["TRUE".into()]);
            }
        }
        check_pwd_reset(&entry)?;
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
        self.ensure_no_pending_change(who)?;
        if let Some(r) = self.forward_if_follower(who, || WriteOp::Modify {
            dn: target.to_string(),
            mods: mods.to_vec(),
        })? {
            return r.event();
        }
        self.modify_here(who, target, mods)
    }

    fn modify_here(
        &self,
        who: &Principal,
        target: &str,
        mods: &[Modification],
    ) -> Result<DirectoryEvent, DirError> {
        self.ensure_writable()?;
        let norm = dn::normalize(target)?;
        self.ensure_not_referred(&norm)?;
        // Your own password only through Password Modify (or the web UI), which check the
        // current one: a plain modify (LDAP Modify, SCIM PATCH/PUT) would let anyone holding a
        // session or token change it and lock you out.
        if let Principal::User(me) = who
            && *me == norm
            && mods
                .iter()
                .any(|m| mod_attr(m).eq_ignore_ascii_case("userPassword"))
        {
            return Err(DirError::Unwilling(
                "change your own password with the Password Modify operation (e.g. \
                 `ldappasswd -A -S`) or the web UI: both check your current password"
                    .into(),
            ));
        }
        for m in mods {
            let a = mod_attr(m);
            // The configured admin may still delete one stored by 0.4.6 or earlier, to clean up.
            let admin_delete =
                matches!(who, Principal::Admin(_)) && matches!(m, Modification::Delete(..));
            if let Some(e) = option_on_protected(a)
                && !admin_delete
            {
                return Err(e);
            }
            if is_operational(a) {
                return Err(DirError::Unwilling(format!(
                    "{a} is maintained by the server"
                )));
            }
            if self.account_state_refused(who, a) {
                return Err(DirError::InsufficientAccess);
            }
            if !self.allows(who, Right::Write, &norm, Some(a)) {
                return Err(DirError::InsufficientAccess);
            }
        }
        let _w = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let mut entry = self.store.get(&norm)?.ok_or(DirError::NoSuchObject)?;
        let before = entry.clone();
        let (rattr, rval) = dn::rdn(&entry.dn).ok_or(DirError::InvalidDn)?;
        // The names a new password may not contain, as this modify leaves the entry (a new uid
        // in the same modify counts).
        let names = {
            let mut after = entry.clone();
            for m in mods {
                let _ = after.apply(m);
            }
            own_names(&after)
        };
        for m in mods {
            let m = match m {
                Modification::Add(n, v) if n.eq_ignore_ascii_case("userpassword") => {
                    Modification::Add(
                        n.clone(),
                        hash_passwords(
                            v.clone(),
                            matches!(who, Principal::Admin(_)),
                            &self.password_policy,
                            &names,
                        )?,
                    )
                }
                Modification::Replace(n, v) if n.eq_ignore_ascii_case("userpassword") => {
                    Modification::Replace(
                        n.clone(),
                        hash_passwords(
                            v.clone(),
                            matches!(who, Principal::Admin(_)),
                            &self.password_policy,
                            &names,
                        )?,
                    )
                }
                other => other.clone(),
            };
            entry.apply(&m).map_err(DirError::AttributeError)?;
        }
        // A new password: the user's own change clears pwdReset; one set by anyone else marks
        // it when must_change_after_reset is on. Written explicitly in the same modify, it's kept.
        let new_passwords: Vec<&String> = mods
            .iter()
            .filter_map(|m| match m {
                Modification::Add(n, v) | Modification::Replace(n, v)
                    if n.eq_ignore_ascii_case("userPassword") =>
                {
                    Some(v)
                }
                _ => None,
            })
            .flatten()
            .collect();
        let password_set = !new_passwords.is_empty();
        // Hashes the admin imports aren't a reset (Password Modify marks its own resets explicitly).
        let imported = matches!(who, Principal::Admin(_))
            && new_passwords.iter().all(|v| password::is_hashed(v));
        let explicit = mods.iter().any(|m| is_pwd_reset(mod_attr(m)));
        if self.enforce_must_change && password_set && !explicit {
            if who.dn() == norm {
                entry.set(PWD_RESET, vec![]);
            } else if self.must_change_after_reset && !imported {
                entry.set(PWD_RESET, vec!["TRUE".into()]);
            }
        }
        // Checked when written, so an imported odd value never blocks unrelated changes.
        if explicit {
            check_pwd_reset(&entry)?;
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
        self.check_schema(&entry)?;
        entry.set("modifyTimestamp", vec![generalized_time((self.clock)())]);
        entry.set("modifiersName", vec![who.dn().to_string()]);
        let after = entry.clone();
        let ev = self.pending(who, norm.clone(), EventKind::Modified, Some(entry), None);
        let done = self.commit_all(vec![ev])?.remove(0);
        self.note_unlock(&norm, Some(&before), Some(&after));
        Ok(done)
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
        self.ensure_no_pending_change(who)?;
        if let Some(r) = self.forward_if_follower(who, || WriteOp::Delete {
            dn: target.to_string(),
        })? {
            return r.events();
        }
        self.delete_here(who, target)
    }

    fn delete_here(&self, who: &Principal, target: &str) -> Result<Vec<DirectoryEvent>, DirError> {
        self.ensure_writable()?;
        let norm = dn::normalize(target)?;
        self.ensure_not_referred(&norm)?;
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
        self.ensure_no_pending_change(who)?;
        if let Some(r) = self.forward_if_follower(who, || WriteOp::Rename {
            dn: target.to_string(),
            new_rdn: new_rdn.to_string(),
            delete_old_rdn,
            new_superior: new_superior.map(str::to_string),
        })? {
            return r.events();
        }
        self.rename_here(who, target, new_rdn, delete_old_rdn, new_superior)
    }

    fn rename_here(
        &self,
        who: &Principal,
        target: &str,
        new_rdn: &str,
        delete_old_rdn: bool,
        new_superior: Option<&str>,
    ) -> Result<Vec<DirectoryEvent>, DirError> {
        self.ensure_writable()?;
        let old = dn::normalize(target)?;
        self.ensure_not_referred(&old)?;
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
        self.ensure_not_referred(&new)?;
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
        // A rename writes the new RDN's value into the entry (and may delete the old one), so it
        // follows modify's rules: server-kept attributes are nobody's, lockout is the admin's.
        if let Some(e) = option_on_protected(&new_attr) {
            return Err(e);
        }
        if is_operational(&new_attr) {
            return Err(DirError::Unwilling(format!(
                "{new_attr} is maintained by the server"
            )));
        }
        // dn::rdn reads one attribute per RDN: with multi-valued RDNs (a+b=...), check each part.
        let old_attr = dn::rdn(&entry.dn).map(|(a, _)| a);
        if !matches!(who, Principal::Admin(_))
            && (self.account_state_refused(who, &new_attr)
                || (delete_old_rdn
                    && old_attr.is_some_and(|a| self.account_state_refused(who, &a))))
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
        // Removing the old RDN value may remove an attribute a class requires.
        self.check_schema(&moved)?;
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
        // After a reset, changing your own password is the one thing you may do.
        let own = match target {
            None => true,
            Some(t) => dn::normalize(&self.login_dn(t)).is_ok_and(|d| d == who.dn()),
        };
        if !own {
            self.ensure_no_pending_change(who)?;
        }
        if let Some(r) = self.forward_if_follower(who, || WriteOp::PasswordModify {
            client: *c,
            target: target.map(str::to_string),
            old: old.map(str::to_string),
            new: new.map(str::to_string),
            must_change: false,
        })? {
            return r.password();
        }
        self.password_modify_here(c, who, target, old, new, false)
    }

    fn password_modify_here(
        &self,
        c: &Client,
        who: &Principal,
        target: Option<&str>,
        old: Option<&str>,
        new: Option<&str>,
        must_change: bool,
    ) -> Result<Option<String>, DirError> {
        self.ensure_writable()?;
        if must_change && !self.enforce_must_change {
            return Err(DirError::Unwilling(
                "must change at next login is off on this server".into(),
            ));
        }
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
        // Your own password: prove you know the current one, on every path (LDAP Password
        // Modify, the web UI). A wrong one is a failed login: lockout and throttling apply. An
        // access rule must allow it too (the built-in `self` rule does), so an operator can turn
        // self-service off, e.g. for shared or kiosk accounts.
        if who.dn() == norm && !matches!(who, Principal::Admin(_)) {
            let Some(o) = old else {
                return Err(DirError::Unwilling(
                    "to change your own password, give the current one (e.g. `ldappasswd -A -S`)"
                        .into(),
                ));
            };
            self.bind_via(c, "password_change", &norm, o)?;
            // After a reset, the change must be a real one: not the password they were given.
            if let Some(n) = new
                && self.try_must_change_password(&norm)?
                && (n == o || self.matches_stored(&norm, n)?)
            {
                return Err(DirError::AttributeError(
                    "password policy: choose a new password, not the one you were given".into(),
                ));
            }
        } else {
            // On the leader too (a forwarded reset): someone who must change their own password
            // first can't set anyone else's.
            self.ensure_no_pending_change(who)?;
        }
        if !self.allows(who, Right::Write, &norm, Some("userPassword")) {
            return Err(DirError::InsufficientAccess);
        }
        let (pw, generated) = self.new_password_value(who, &norm, new)?;
        let mut mods = vec![Modification::Replace("userPassword".into(), vec![pw])];
        // The write below carries a hash as the admin, which modify takes for an import: a reset
        // of someone else's password says so itself.
        let reset = who.dn() != norm && self.enforce_must_change && self.must_change_after_reset;
        if must_change || reset {
            mods.push(Modification::Replace(PWD_RESET.into(), vec!["TRUE".into()]));
        }
        self.modify(&Principal::Admin(who.dn().to_string()), &norm, &mods)?;
        Ok(generated)
    }

    /// The stored value for a new password of `norm` set by `who` (generated when `new` is
    /// `None`, then returned too), checked against the policy and hashed.
    fn new_password_value(
        &self,
        who: &Principal,
        norm: &str,
        new: Option<&str>,
    ) -> Result<(String, Option<String>), DirError> {
        let names = self
            .store
            .get(norm)?
            .map(|e| own_names(&e))
            .unwrap_or_default();
        let generated = match new {
            None => Some(generate_password(&self.password_policy, &names)?),
            Some(_) => None,
        };
        let pw = new
            .map(str::to_string)
            .or_else(|| generated.clone())
            .unwrap_or_default();
        // The write runs as the admin, which would keep a value that looks like a hash as is:
        // only the admin may store a hash, so anyone else's new password is hashed here.
        let pw = hash_passwords(
            vec![pw],
            matches!(who, Principal::Admin(_)),
            &self.password_policy,
            &names,
        )?
        .pop()
        .unwrap_or_default();
        Ok((pw, generated))
    }

    /// Set someone else's password (an admin or helpdesk reset), given or generated (returned
    /// when generated), and with `must_change` mark the account so they must change it at their
    /// next login (`pwdReset: TRUE`, in the same write). Needs the right to write `userPassword`
    /// of `target`; the policy applies as on every path. Your own password goes through
    /// [`Directory::password_modify`] with the current one.
    pub fn reset_password(
        &self,
        who: &Principal,
        target: &str,
        new: Option<&str>,
        must_change: bool,
    ) -> Result<Option<String>, DirError> {
        if *who == Principal::Anonymous {
            return Err(DirError::InsufficientAccess);
        }
        self.ensure_no_pending_change(who)?;
        let norm = dn::normalize(&self.login_dn(target))?;
        if who.dn() == norm && !matches!(who, Principal::Admin(_)) {
            return Err(DirError::Unwilling(
                "to change your own password, give the current one (Password Modify)".into(),
            ));
        }
        // A Password Modify with the real principal: on a follower it's forwarded as is, so the
        // leader checks the rights, the policy and the hashing with its own current state.
        let c = Client::default();
        if let Some(r) = self.forward_if_follower(who, || WriteOp::PasswordModify {
            client: c,
            target: Some(norm.clone()),
            old: None,
            new: new.map(str::to_string),
            must_change,
        })? {
            return r.password();
        }
        self.password_modify_here(&c, who, Some(&norm), None, new, must_change)
    }
}

pub fn redact_event(mut ev: DirectoryEvent) -> DirectoryEvent {
    ev.entry = ev.entry.map(|e| e.redacted());
    ev
}
