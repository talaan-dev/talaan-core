//! Password hashing. Stored as `{ARGON2}<PHC string>`, the scheme name OpenLDAP uses.

use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Duration;

const PREFIX: &str = "{ARGON2}";

/// Argon2id needs ~19 MiB per call by design. At most `max` checks run at once (default: the
/// number of CPUs, at most 4), which bounds memory under a flood of binds and costs no
/// throughput: the work is CPU-bound. Callers beyond that wait up to `wait`, at most `queue` of
/// them; the rest are refused at once ([`Busy`]), so a flood can't park every blocking thread.
struct Gate {
    max: usize,
    wait: Duration,
    queue: usize,
    state: Mutex<GateState>,
    freed: Condvar,
}

#[derive(Default)]
struct GateState {
    busy: usize,
    waiting: usize,
}

/// The password-check gate was full: answer "busy, try again" (LDAP 51, HTTP 429).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Busy;

/// Limits for [`configure_gate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateLimits {
    /// Checks running at once; 0 = the default (CPUs, at most 4).
    pub max_concurrent: usize,
    /// How long a check may wait for a free slot.
    pub wait: Duration,
    /// How many checks may wait at once.
    pub queue: usize,
}

impl Default for GateLimits {
    fn default() -> Self {
        Self {
            max_concurrent: 0,
            wait: Duration::from_secs(2),
            queue: 64,
        }
    }
}

/// Counters for metrics: checks that had to wait, timed out waiting, or were refused with the
/// queue full, and how many run right now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GateStats {
    pub max: usize,
    pub in_flight: usize,
    pub waited: u64,
    pub timed_out: u64,
    pub rejected: u64,
}

static WAITED: AtomicU64 = AtomicU64::new(0);
static TIMED_OUT: AtomicU64 = AtomicU64::new(0);
static REJECTED: AtomicU64 = AtomicU64::new(0);

/// Releases its slots when dropped, also when the check panics.
struct Permit<'a>(&'a Gate, usize);

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.lock().busy -= self.1;
        // All: a light check may fit where the next heavy one doesn't.
        self.0.freed.notify_all();
    }
}

impl Gate {
    fn new(l: GateLimits) -> Self {
        let cpus = std::thread::available_parallelism().map_or(2, |n| n.get());
        Self {
            max: if l.max_concurrent == 0 {
                cpus.min(4)
            } else {
                l.max_concurrent
            },
            wait: l.wait,
            queue: l.queue,
            state: Mutex::new(GateState::default()),
            freed: Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, GateState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `w` slots (a check's memory in units of the configured cost), waiting at most `self.wait`
    /// (or forever when not `bounded`). `w` is at most `self.max` (see `weight`).
    fn acquire(&self, bounded: bool, w: usize) -> Result<Permit<'_>, Busy> {
        let mut st = self.lock();
        if st.busy + w > self.max {
            if bounded && st.waiting >= self.queue {
                REJECTED.fetch_add(1, Ordering::Relaxed);
                return Err(Busy);
            }
            WAITED.fetch_add(1, Ordering::Relaxed);
            st.waiting += 1;
            let deadline = std::time::Instant::now() + self.wait;
            while st.busy + w > self.max {
                if !bounded {
                    st = self.freed.wait(st).unwrap_or_else(|e| e.into_inner());
                    continue;
                }
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    st.waiting -= 1;
                    TIMED_OUT.fetch_add(1, Ordering::Relaxed);
                    return Err(Busy);
                }
                st = self
                    .freed
                    .wait_timeout(st, left)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
            st.waiting -= 1;
        }
        st.busy += w;
        Ok(Permit(self, w))
    }

    fn try_run<T>(&self, f: impl FnOnce() -> T) -> Result<T, Busy> {
        self.try_run_weighted(1, f)
    }

    fn run<T>(&self, f: impl FnOnce() -> T) -> T {
        self.run_weighted(1, f)
    }

    fn try_run_weighted<T>(&self, w: usize, f: impl FnOnce() -> T) -> Result<T, Busy> {
        let _permit = self.acquire(true, w)?;
        Ok(f())
    }

    fn run_weighted<T>(&self, w: usize, f: impl FnOnce() -> T) -> T {
        let _permit = self
            .acquire(false, w)
            .expect("an unbounded wait always gets its slots");
        f()
    }
}

static LIMITS: OnceLock<GateLimits> = OnceLock::new();

fn gate() -> &'static Gate {
    static GATE: OnceLock<Gate> = OnceLock::new();
    GATE.get_or_init(|| Gate::new(LIMITS.get().copied().unwrap_or_default()))
}

/// Set the gate's limits. Call it once, before the first password is hashed or checked
/// (before building a `Directory`); returns false when it is too late or already set.
pub fn configure_gate(limits: GateLimits) -> bool {
    LIMITS.set(limits).is_ok() && {
        let g = gate();
        g.wait == limits.wait
            && g.queue == limits.queue
            && (limits.max_concurrent == 0 || g.max == limits.max_concurrent)
    }
}

/// The gate's counters (for metrics).
pub fn gate_stats() -> GateStats {
    let g = gate();
    GateStats {
        max: g.max,
        in_flight: g.lock().busy,
        waited: WAITED.load(Ordering::Relaxed),
        timed_out: TIMED_OUT.load(Ordering::Relaxed),
        rejected: REJECTED.load(Ordering::Relaxed),
    }
}

/// A value that is already a hash and is stored as given (Talaan's own, or, with the
/// `legacy-hashes` feature, one migrated from another directory).
///
/// A recognised scheme this build cannot verify (e.g. `{MD5}`) is stored as given too, so it
/// never verifies: hashing it as plain text would let anyone who knows the old hash log in.
pub fn is_hashed(v: &str) -> bool {
    v.starts_with(PREFIX) || scheme(v).is_some()
}

/// The scheme of a stored password value, e.g. `{SSHA}`, as found in other directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scheme {
    pub name: &'static str,
    /// This build can verify it (Talaan's own always; the others with `legacy-hashes`).
    pub supported: bool,
    /// Some Talaan build can verify it (a build with `legacy-hashes`). False for weak schemes
    /// and work factors past the caps: those are never kept.
    pub verifiable: bool,
    /// Replaced by Argon2id at the next successful login.
    pub legacy: bool,
}

/// Recognise the scheme of a stored value; `None` for plain text or an unknown `{...}`.
pub fn scheme(v: &str) -> Option<Scheme> {
    const LEGACY: bool = cfg!(feature = "legacy-hashes");
    let tag = v.strip_prefix('{')?.split_once('}')?.0.to_ascii_uppercase();
    let rest = &v[tag.len() + 2..];
    // A work factor past the caps never verifies: one stored hash must not stall logins.
    #[cfg(feature = "legacy-hashes")]
    let ok = legacy::cost_ok(&tag, rest);
    #[cfg(not(feature = "legacy-hashes"))]
    let ok = true;
    let known = |name, verifiable: bool| {
        Some(Scheme {
            name,
            supported: verifiable && ok && LEGACY,
            verifiable: verifiable && ok,
            legacy: true,
        })
    };
    match tag.as_str() {
        "ARGON2" if v.starts_with(PREFIX) => Some(Scheme {
            name: "ARGON2",
            supported: true,
            verifiable: true,
            legacy: false,
        }),
        "SSHA" => known("SSHA", true),
        "SSHA256" => known("SSHA256", true),
        "SSHA384" => known("SSHA384", true),
        "SSHA512" => known("SSHA512", true),
        "SHA" => known("SHA", true),
        "SHA256" => known("SHA256", true),
        "SHA384" => known("SHA384", true),
        "SHA512" => known("SHA512", true),
        "PBKDF2-SHA1" | "PBKDF2" => known("PBKDF2-SHA1", true),
        "PBKDF2-SHA256" => known("PBKDF2-SHA256", true),
        "PBKDF2-SHA512" => known("PBKDF2-SHA512", true),
        "PBKDF2_SHA256" => known("PBKDF2_SHA256", true),
        "CRYPT" => match rest.get(..3) {
            Some("$6$") => known("CRYPT-SHA512", true),
            Some("$5$") => known("CRYPT-SHA256", true),
            Some("$2a" | "$2b" | "$2y") => known("CRYPT-BCRYPT", true),
            // DES and MD5 crypt are too weak to keep: these users get a new password.
            _ => known("CRYPT-OTHER", false),
        },
        // Weak or not hashes at all: stored but never verified, users get a new password.
        "MD5" => known("MD5", false),
        "SMD5" => known("SMD5", false),
        "CLEARTEXT" => known("CLEARTEXT", false),
        "SASL" => known("SASL", false),
        "K5KEY" => known("K5KEY", false),
        "NS-MTA-MD5" => known("NS-MTA-MD5", false),
        "UNIX" => known("UNIX", false),
        "LANMAN" => known("LANMAN", false),
        // Our own marker for one of those, kept without its payload.
        "UNSUPPORTED" => known("UNSUPPORTED", false),
        // Not a scheme we know: a plain-text password that happens to start with `{`.
        _ => None,
    }
}

/// The Argon2id cost new hashes get: memory in KiB, iterations, lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Cost {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Argon2Cost {
    /// The floor (OWASP's minimum for Argon2id, and the default): a cost may only be stronger.
    pub const MIN: Argon2Cost = Argon2Cost {
        m_kib: 19456,
        t: 2,
        p: 1,
    };
    /// The ceiling, for configured costs and for stored hashes alike: a hash asking for more is
    /// refused (an import) or never verified (a login), so one hostile or mistaken hash can't make
    /// every login to its account allocate gigabytes or spin.
    pub const MAX: Argon2Cost = Argon2Cost {
        m_kib: 1024 * 1024,
        t: 10,
        p: 16,
    };

    fn within_max(&self) -> bool {
        self.m_kib <= Self::MAX.m_kib && self.t <= Self::MAX.t && self.p <= Self::MAX.p
    }

    /// Weaker than `other` in any of the three.
    fn weaker_than(&self, other: &Argon2Cost) -> bool {
        self.m_kib < other.m_kib || self.t < other.t || self.p < other.p
    }

    fn params(&self) -> Params {
        Params::new(self.m_kib, self.t, self.p, None).expect("checked against MIN and MAX")
    }
}

static COST: OnceLock<Argon2Cost> = OnceLock::new();

/// Set the Argon2id cost of new hashes, once, before the first password is hashed or checked
/// (like [`configure_gate`]). Refused below [`Argon2Cost::MIN`] in any part (stronger only) or
/// above [`Argon2Cost::MAX`]. `Ok(false)`: a cost was already set (and stays).
pub fn configure_argon2(cost: Argon2Cost) -> Result<bool, String> {
    if cost.weaker_than(&Argon2Cost::MIN) {
        return Err(format!(
            "argon2 cost below the minimum (memory {} KiB, {} iterations, {} lanes): it can only be raised",
            Argon2Cost::MIN.m_kib,
            Argon2Cost::MIN.t,
            Argon2Cost::MIN.p
        ));
    }
    if !cost.within_max() {
        return Err(format!(
            "argon2 cost above the maximum (memory {} KiB, {} iterations, {} lanes)",
            Argon2Cost::MAX.m_kib,
            Argon2Cost::MAX.t,
            Argon2Cost::MAX.p
        ));
    }
    Ok(COST.set(cost).is_ok())
}

/// The cost new hashes get.
pub fn argon2_cost() -> Argon2Cost {
    *COST.get().unwrap_or(&Argon2Cost::MIN)
}

/// How many gate slots checking a hash of cost `c` takes: its memory in units of the configured
/// cost's, so the checks running at once never hold more than the gate's size times the
/// configured memory (what the server budgets for at start-up). `None`: more than the whole gate,
/// so it's never checked (and an import of it is refused). Without `configure_argon2` (as up to
/// 0.4.12) nothing is refused: a big hash only waits for the whole gate.
fn weight(c: &Argon2Cost) -> Option<usize> {
    let w = c.m_kib.div_ceil(argon2_cost().m_kib).max(1) as usize;
    let max = gate().max;
    match COST.get() {
        Some(_) if w > max => None,
        _ => Some(w.min(max)),
    }
}

/// The cost a stored `{ARGON2}` hash was made with, without hashing anything.
fn stored_cost(phc: &PasswordHash) -> Option<Argon2Cost> {
    let p = Params::try_from(phc).ok()?;
    Some(Argon2Cost {
        m_kib: p.m_cost(),
        t: p.t_cost(),
        p: p.p_cost(),
    })
}

/// Why a stored `{ARGON2}` hash is never checked, for the server's warning: its cost and the
/// memory budget (`gate size × configured memory`, KiB). `None` when it is checked.
pub fn over_budget(stored: &str) -> Option<(Argon2Cost, u64)> {
    let c = PasswordHash::new(stored.strip_prefix(PREFIX)?)
        .ok()
        .and_then(|h| stored_cost(&h))?;
    let budget = gate().max as u64 * u64::from(argon2_cost().m_kib);
    (!c.within_max() || weight(&c).is_none()).then_some((c, budget))
}

/// Whether an `{ARGON2}` value can be checked here (anything else: true): within
/// [`Argon2Cost::MAX`] and, with a configured cost, within the memory budget. An import that
/// isn't is refused, and it would never verify.
pub fn within_cost_limits(stored: &str) -> bool {
    let Some(phc) = stored.strip_prefix(PREFIX) else {
        return true;
    };
    PasswordHash::new(phc)
        .ok()
        .and_then(|h| stored_cost(&h))
        .is_some_and(|c| c.within_max() && weight(&c).is_some())
}

/// An `{ARGON2}` hash made with a weaker cost than the configured one: re-hash it at the next
/// successful login.
pub fn needs_rehash(stored: &str) -> bool {
    stored
        .strip_prefix(PREFIX)
        .and_then(|phc| PasswordHash::new(phc).ok())
        .and_then(|h| stored_cost(&h))
        .is_some_and(|c| match COST.get() {
            // Configured: every hash is brought to that cost, a stronger one too (its memory is
            // over what each check is budgeted for).
            Some(cfg) => c != *cfg,
            None => c.weaker_than(&argon2_cost()),
        })
}

fn argon2_hash(plain: &str) -> String {
    let phc = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_cost().params())
        .hash_password(plain.as_bytes())
        .expect("argon2 within MIN..MAX cannot fail");
    format!("{PREFIX}{phc}")
}

/// Hash a new password, waiting as long as it takes for a slot.
pub fn hash(plain: &str) -> String {
    gate().run(|| argon2_hash(plain))
}

/// Hash a new password, or [`Busy`] when the gate stays full.
pub fn try_hash(plain: &str) -> Result<String, Busy> {
    gate().try_run(|| argon2_hash(plain))
}

thread_local! {
    static ARGON2_CHECKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Argon2id checks run on this thread so far (each runs on the calling thread). For tests that
/// a login costs the same whatever is stored; not a metric.
#[doc(hidden)]
pub fn argon2_checks_on_this_thread() -> u64 {
    ARGON2_CHECKS.with(std::cell::Cell::get)
}

/// Whether checking `stored` runs Argon2id: an `{ARGON2}` value within the caps and the memory
/// budget. A legacy scheme, an unknown one, or a hash over the budget checks for less.
pub fn runs_argon2(stored: &str) -> bool {
    stored
        .strip_prefix(PREFIX)
        .and_then(|phc| PasswordHash::new(phc).ok())
        .and_then(|h| stored_cost(&h))
        .is_some_and(|c| c.within_max() && weight(&c).is_some())
}

fn check(plain: &str, stored: &str, run: impl FnOnce(usize, &dyn Fn() -> bool) -> bool) -> bool {
    let Some(phc) = stored.strip_prefix(PREFIX) else {
        #[cfg(feature = "legacy-hashes")]
        return run(1, &|| legacy::verify(plain.as_bytes(), stored));
        #[cfg(not(feature = "legacy-hashes"))]
        return false;
    };
    let Ok(h) = PasswordHash::new(phc) else {
        return false;
    };
    // Over the ceiling, or more memory than the gate holds: never verified, nothing allocated.
    let Some(w) = stored_cost(&h)
        .filter(|c| c.within_max())
        .and_then(|c| weight(&c))
    else {
        return false;
    };
    run(w, &|| {
        ARGON2_CHECKS.with(|n| n.set(n.get() + 1));
        Argon2::default()
            .verify_password(plain.as_bytes(), &h)
            .is_ok()
    })
}

/// Constant-time check against a stored value. Unknown schemes never verify.
pub fn verify(plain: &str, stored: &str) -> bool {
    check(plain, stored, |w, f| gate().run_weighted(w, f))
}

/// [`verify`], or [`Busy`] when the gate stays full.
pub fn try_verify(plain: &str, stored: &str) -> Result<bool, Busy> {
    let mut busy = false;
    let ok = check(plain, stored, |w, f| match gate().try_run_weighted(w, f) {
        Ok(v) => v,
        Err(Busy) => {
            busy = true;
            false
        }
    });
    if busy { Err(Busy) } else { Ok(ok) }
}

/// Spend what a real check costs, for a login whose account doesn't exist or has no password,
/// so the answer's timing doesn't tell whether the account exists. Never verifies.
pub fn try_verify_dummy(plain: &str) -> Result<(), Busy> {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let stored = DUMMY.get_or_init(|| argon2_hash("talaan: no such account"));
    try_verify(plain, stored).map(|_| ())
}

/// A fingerprint of `plain` that is the same on every process and member (fixed salt) and
/// changes only when `plain` does: Argon2id with the default cost, so it is as slow to guess
/// from as a stored hash. For logins that must end when a password changes (the web UI's
/// admin session); never shown or sent anywhere.
pub fn epoch(plain: &str) -> String {
    let mut out = [0u8; 32];
    gate().run(|| {
        Argon2::default()
            .hash_password_into(plain.as_bytes(), b"talaan-epoch-v1", &mut out)
            .expect("argon2 with default params and a 15-byte salt cannot fail")
    });
    out.iter().map(|b| format!("{b:02x}")).collect()
}

/// Verification of hashes made by other directories (feature `legacy-hashes`).
#[cfg(feature = "legacy-hashes")]
mod legacy {
    use super::ct_eq;
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    use sha1::Sha1;
    use sha2::{Digest, Sha256, Sha384, Sha512};

    /// Work-factor caps for stored hashes, far above what real directories use.
    const MAX_PBKDF2_ROUNDS: u32 = 2_000_000;
    const MAX_SHACRYPT_ROUNDS: u32 = 5_000_000;
    const MAX_BCRYPT_COST: u32 = 16;

    /// The stored work factor is within the caps (true for schemes without one).
    pub fn cost_ok(tag: &str, rest: &str) -> bool {
        let rounds = |r: Option<&str>| r.and_then(|r| r.parse::<u32>().ok());
        match tag {
            "PBKDF2-SHA1" | "PBKDF2" | "PBKDF2-SHA256" | "PBKDF2-SHA512" => {
                rounds(rest.split('$').next()).is_some_and(|r| r <= MAX_PBKDF2_ROUNDS)
            }
            "PBKDF2_SHA256" => STANDARD
                .decode(rest.trim())
                .ok()
                .and_then(|raw| {
                    raw.get(..4)
                        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
                })
                .is_some_and(|r| r <= MAX_PBKDF2_ROUNDS),
            "CRYPT" => match rest.get(..3) {
                // `$6$rounds=N$salt$hash`; without `rounds=` the default is 5000.
                Some("$6$" | "$5$") => match rest[3..].strip_prefix("rounds=") {
                    Some(r) => {
                        rounds(r.split('$').next()).is_some_and(|r| r <= MAX_SHACRYPT_ROUNDS)
                    }
                    None => true,
                },
                // `$2b$NN$...`
                Some("$2a" | "$2b" | "$2y") => {
                    rounds(rest.get(4..6)).is_some_and(|c| c <= MAX_BCRYPT_COST)
                }
                _ => true,
            },
            _ => true,
        }
    }

    pub fn verify(pw: &[u8], stored: &str) -> bool {
        let Some((tag, rest)) = stored.strip_prefix('{').and_then(|s| s.split_once('}')) else {
            return false;
        };
        let tag = tag.to_ascii_uppercase();
        if !cost_ok(&tag, rest) {
            return false;
        }
        match tag.as_str() {
            "SSHA" => salted::<Sha1>(pw, rest),
            "SSHA256" => salted::<Sha256>(pw, rest),
            "SSHA384" => salted::<Sha384>(pw, rest),
            "SSHA512" => salted::<Sha512>(pw, rest),
            "SHA" => plain::<Sha1>(pw, rest),
            "SHA256" => plain::<Sha256>(pw, rest),
            "SHA384" => plain::<Sha384>(pw, rest),
            "SHA512" => plain::<Sha512>(pw, rest),
            "PBKDF2-SHA1" | "PBKDF2" => pbkdf2_mcf::<Sha1>(pw, rest),
            "PBKDF2-SHA256" => pbkdf2_mcf::<Sha256>(pw, rest),
            "PBKDF2-SHA512" => pbkdf2_mcf::<Sha512>(pw, rest),
            "PBKDF2_SHA256" => pbkdf2_389(pw, rest),
            "CRYPT" => crypt(pw, rest),
            _ => false,
        }
    }

    /// `{SSHA*}base64(digest(pw + salt) + salt)` (OpenLDAP, 389-DS).
    fn salted<D: Digest>(pw: &[u8], b64: &str) -> bool {
        let Ok(raw) = STANDARD.decode(b64.trim()) else {
            return false;
        };
        let n = <D as Digest>::output_size();
        if raw.len() <= n {
            return false;
        }
        let (want, salt) = raw.split_at(n);
        let got = D::new().chain_update(pw).chain_update(salt).finalize();
        ct_eq(&got, want)
    }

    /// `{SHA*}base64(digest(pw))`.
    fn plain<D: Digest>(pw: &[u8], b64: &str) -> bool {
        STANDARD
            .decode(b64.trim())
            .is_ok_and(|want| ct_eq(&D::digest(pw), &want))
    }

    /// Adapted base64 (passlib, OpenLDAP's pw-pbkdf2): `.` for `+`, no padding.
    fn ab64(s: &str) -> Option<Vec<u8>> {
        STANDARD_NO_PAD
            .decode(s.replace('.', "+").trim_end_matches('='))
            .ok()
    }

    /// `{PBKDF2-<hash>}<rounds>$<ab64 salt>$<ab64 key>` (OpenLDAP pw-pbkdf2, 389-DS 3, passlib).
    fn pbkdf2_mcf<D>(pw: &[u8], rest: &str) -> bool
    where
        D: pbkdf2::hmac::EagerHash,
    {
        let mut parts = rest.split('$');
        let (Some(r), Some(salt), Some(key), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        let (Ok(rounds), Some(salt), Some(want)) = (r.parse::<u32>(), ab64(salt), ab64(key)) else {
            return false;
        };
        if rounds == 0 || want.is_empty() {
            return false;
        }
        let mut got = vec![0u8; want.len()];
        pbkdf2::pbkdf2_hmac::<D>(pw, &salt, rounds, &mut got);
        ct_eq(&got, &want)
    }

    /// 389-DS 1.4 / 2.x `{PBKDF2_SHA256}base64(rounds u32 BE | salt[64] | key[256])`.
    fn pbkdf2_389(pw: &[u8], b64: &str) -> bool {
        let Ok(raw) = STANDARD.decode(b64.trim()) else {
            return false;
        };
        if raw.len() != 4 + 64 + 256 {
            return false;
        }
        let rounds = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let (salt, want) = raw[4..].split_at(64);
        let mut got = [0u8; 256];
        pbkdf2::pbkdf2_hmac::<Sha256>(pw, salt, rounds, &mut got);
        rounds > 0 && ct_eq(&got, want)
    }

    /// `{CRYPT}` with sha512crypt, sha256crypt or bcrypt.
    fn crypt(pw: &[u8], hash: &str) -> bool {
        use sha_crypt::{PasswordHashRef, PasswordVerifier, ShaCrypt};
        match hash.get(..3) {
            Some("$6$") | Some("$5$") => PasswordHashRef::new(hash)
                .is_ok_and(|h| ShaCrypt::default().verify_password(pw, h).is_ok()),
            Some("$2a" | "$2b" | "$2y") => bcrypt::verify(pw, hash).unwrap_or(false),
            _ => false,
        }
    }
}

/// Constant-time equality for secrets such as tokens.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaked(max: usize, wait_ms: u64, queue: usize) -> &'static Gate {
        Box::leak(Box::new(Gate::new(GateLimits {
            max_concurrent: max,
            wait: Duration::from_millis(wait_ms),
            queue,
        })))
    }

    #[test]
    fn gate_caps_concurrency() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let g = leaked(2, 5_000, 64);
        static NOW: AtomicUsize = AtomicUsize::new(0);
        static PEAK: AtomicUsize = AtomicUsize::new(0);
        let threads: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(move || {
                    g.try_run(|| {
                        let n = NOW.fetch_add(1, SeqCst) + 1;
                        PEAK.fetch_max(n, SeqCst);
                        std::thread::sleep(Duration::from_millis(20));
                        NOW.fetch_sub(1, SeqCst);
                    })
                    .unwrap()
                })
            })
            .collect();
        threads.into_iter().for_each(|t| t.join().unwrap());
        assert_eq!(PEAK.load(SeqCst), 2);
        assert_eq!(g.lock().busy, 0);
    }

    #[test]
    fn gate_refuses_when_the_wait_or_the_queue_runs_out() {
        let g = leaked(1, 100, 1);
        let (held, release) = (std::sync::mpsc::channel(), std::sync::mpsc::channel::<()>());
        let holder = std::thread::spawn(move || {
            g.try_run(|| {
                held.0.send(()).unwrap();
                release.1.recv().unwrap();
            })
        });
        held.1.recv().unwrap();
        let timed_out = TIMED_OUT.load(Ordering::Relaxed);
        // One waiter fits the queue and times out after 100 ms ...
        let waiter = std::thread::spawn(move || {
            let t = std::time::Instant::now();
            (g.try_run(|| ()), t.elapsed())
        });
        while g.lock().waiting == 0 {
            std::thread::yield_now();
        }
        // ... while a second caller finds the queue full and is refused at once.
        let t = std::time::Instant::now();
        assert_eq!(g.try_run(|| ()), Err(Busy));
        assert!(
            t.elapsed() < Duration::from_millis(50),
            "refused without waiting"
        );
        let (r, waited) = waiter.join().unwrap();
        assert_eq!(r, Err(Busy));
        assert!(
            waited >= Duration::from_millis(100),
            "waited the full {waited:?}"
        );
        assert!(TIMED_OUT.load(Ordering::Relaxed) > timed_out);
        release.0.send(()).unwrap();
        holder.join().unwrap().unwrap();
        assert_eq!(g.try_run(|| 7), Ok(7), "free again");
        let st = g.lock();
        assert_eq!((st.busy, st.waiting), (0, 0));
    }

    #[test]
    fn a_panic_inside_a_check_gives_its_slot_back() {
        let g = leaked(1, 100, 4);
        for _ in 0..3 {
            let r = std::panic::catch_unwind(|| g.run(|| panic!("boom")));
            assert!(r.is_err());
        }
        assert_eq!(g.lock().busy, 0);
        assert_eq!(g.try_run(|| 1), Ok(1));
    }

    #[test]
    fn dummy_check_never_verifies_and_costs_a_real_check() {
        assert_eq!(try_verify_dummy("anything"), Ok(()));
        let h = hash("right");
        assert_eq!(try_verify("right", &h), Ok(true));
        assert_eq!(try_verify("wrong", &h), Ok(false));
    }

    #[test]
    fn schemes_are_recognised() {
        assert!(!scheme("{ARGON2}$argon2id$x").unwrap().legacy);
        assert_eq!(scheme("{ssha}abc").unwrap().name, "SSHA");
        assert_eq!(scheme("{CRYPT}$6$s$h").unwrap().name, "CRYPT-SHA512");
        assert!(!scheme("{CRYPT}$1$md5$x").unwrap().supported);
        assert!(!scheme("{MD5}xyz").unwrap().supported);
        assert!(scheme("plain-text").is_none());
        assert!(
            scheme("{my}password").is_none(),
            "an unknown tag is just text"
        );
        // A known but unsupported hash is kept as is, so it can never be used as a password.
        assert!(is_hashed("{MD5}X03MO1qnZdYdgyfeuILPmQ=="));
        assert!(!verify(
            "{MD5}X03MO1qnZdYdgyfeuILPmQ==",
            "{MD5}X03MO1qnZdYdgyfeuILPmQ=="
        ));
        assert!(!is_hashed("{my}password"));
    }

    /// Hashes made by Python's hashlib and `openssl passwd`, not by this code.
    #[cfg(feature = "legacy-hashes")]
    #[test]
    fn migrated_hashes_verify() {
        let pw = "Juan-pass-123";
        let vectors = [
            "{SSHA}t1tCpPeFPvlK78E0HDsx0TF3pTQBAgMEBQYHCA==",
            "{SSHA256}i2Y8SJqfz8APMjk1VFPzsnFCUivCQs9YojtgWM1tmnIBAgMEBQYHCA==",
            "{SSHA512}I5mPS7GOUQTsbZLvcRp6o2CzQsv3YoHtD7wRJc15JiyNj1YavtUjJjFYdSHDytFcmXxJvpAVzA3kjodVkcgYqgECAwQFBgcI",
            "{SHA}i80AVVXqyoC3wG889ptYjhSM0ZM=",
            "{SHA256}ZmYvlK51RyiugXYEnnDWB/pAMz+qfFOBjL8WXRGwUm4=",
            "{PBKDF2-SHA512}10000$AAECAwQFBgcICQoLDA0ODw$l23WVNIUuekV3N3GKcpQ77RXM5JPeroGv/wWKaoFtTIZxHHv1dOTlRnHrmMeR1Jbi009N3TWndKKsrRWs/EnvA",
            "{PBKDF2-SHA256}10000$AAECAwQFBgcICQoLDA0ODw$0uvNjMX0xioJeiYiBl15bmTvcGy4fMjjZMz1jfED3TA",
            "{PBKDF2_SHA256}AAAgAAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj9bkZh6lCkUpGcqodk371LfqxvZJUuCACUCP98jxm1rYUYLtXvEYMOzfDutoAx4FLu9OlFhzxnh9TKh2/EP+SPtgr1y01qtwUEe1EunnuGfhVDXLjzv7FGKngaDRl583tHU+XeHE6jdczZL213y6L0tOGfdWQM/yyEb2k6w8vsOlYgXe5Bq2f5YD4BMbeWek381/Xgt+sh3YXuNNH1kVmQeqQgDQND01p67g90mlCzaeQCEBUF8UiMA39gCPUDIJkXFN6AkHIL3Nler0uI+Ggo4tFeOPb+9OCZp+x3kw49IM4oB0QF5hIgTZtkJrwg8DdSfFfkREg0mNaPDZZU2N6e3",
            "{CRYPT}$6$saltsalt$zETGSxVBUi8k4EjdiLxCpJxF4PKDQq.RY1LIiiOUQMdgVhyXCHIUyflXxPhoy8zV4Zgfgzqpcp.RgY.DuitG9/",
            "{CRYPT}$5$saltsalt$QL4ZJ11vTQOvReQkR2Avza5xEvMdmyDVAFwQ4dXVla.",
        ];
        for v in vectors {
            assert!(scheme(v).unwrap().supported, "{v}");
            assert!(verify(pw, v), "right password: {v}");
            assert!(!verify("wrong", v), "wrong password: {v}");
        }
        // OpenBSD's published bcrypt test vector.
        assert!(verify(
            "U*U",
            "{CRYPT}$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"
        ));
        assert!(!verify(
            "U*V",
            "{CRYPT}$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"
        ));
        // Work factors past the caps never verify (and are reported as unsupported).
        for v in [
            "{PBKDF2-SHA512}4294967295$AAECAwQFBgcICQoLDA0ODw$AAAA",
            "{CRYPT}$6$rounds=999999999$salt$hash",
            "{CRYPT}$2b$31$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW",
        ] {
            assert!(!scheme(v).unwrap().supported, "{v}");
            assert!(!verify(pw, v), "{v}");
        }
        assert!(
            scheme("{CRYPT}$6$rounds=5000$saltsalt$x")
                .unwrap()
                .supported
        );
        // Corrupt values never verify and never panic.
        for v in [
            "{SSHA}!!!",
            "{SSHA}AAAA",
            "{PBKDF2-SHA512}0$AA$AA",
            "{PBKDF2_SHA256}AAAA",
            "{CRYPT}$6$",
        ] {
            assert!(!verify(pw, v), "{v}");
        }
    }

    #[test]
    fn hash_and_verify() {
        let h = hash("s3cret!");
        assert!(is_hashed(&h));
        assert!(verify("s3cret!", &h));
        assert!(!verify("wrong", &h));
        assert!(!verify("s3cret!", "s3cret!"));
    }
}

/// Rules every new plain-text password must meet, on every path. Lengths count characters
/// (Unicode scalar values), not bytes; passwords aren't normalized. Classes are ASCII: lower
/// `a-z`, upper `A-Z`, digit `0-9`, and everything else counts as "other".
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PasswordPolicy {
    pub min_length: usize,
    /// Longer is refused: a huge value would only cost hashing time.
    pub max_length: usize,
    /// How many of the 4 classes (lower, upper, digit, other) it must contain.
    pub require_classes: u8,
    /// It may not contain the entry's own name: any `uid` or `cn` value, or a `mail` local part
    /// (each of 3 characters or more), compared case-insensitively.
    pub forbid_uid: bool,
}

/// The default accepts what 0.4.9 did (any non-empty password), so a 0.4.x update changes nothing;
/// the Talaan 0.6.0 binary sets 8 and 1024 from its `[password]` section.
impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: 1,
            max_length: usize::MAX,
            require_classes: 0,
            forbid_uid: false,
        }
    }
}

impl PasswordPolicy {
    /// Whether the policy itself makes sense.
    pub fn validate(&self) -> Result<(), String> {
        if self.min_length == 0 || self.min_length > self.max_length {
            return Err(
                "password policy: min_length must be at least 1 and at most max_length".into(),
            );
        }
        // Room for every required class, and for a generated password that can meet them (LOW-37).
        if self.max_length < 8 {
            return Err("password policy: max_length must be at least 8".into());
        }
        if self.require_classes > 4 {
            return Err("password policy: require_classes is at most 4".into());
        }
        Ok(())
    }

    /// Check `pw` for an entry whose own name values are `names` (uid, cn, mail local parts).
    /// The error says which rule failed, never the password.
    pub fn check(&self, pw: &str, names: &[String]) -> Result<(), String> {
        let n = pw.chars().count();
        if n < self.min_length {
            return Err(format!(
                "password policy: at least {} characters",
                self.min_length
            ));
        }
        if n > self.max_length {
            return Err(format!(
                "password policy: at most {} characters",
                self.max_length
            ));
        }
        let classes = [
            pw.chars().any(|c| c.is_ascii_lowercase()),
            pw.chars().any(|c| c.is_ascii_uppercase()),
            pw.chars().any(|c| c.is_ascii_digit()),
            pw.chars().any(|c| !c.is_ascii_alphanumeric()),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if classes < self.require_classes as usize {
            return Err(format!(
                "password policy: use at least {} of lowercase, uppercase, digits and other characters",
                self.require_classes
            ));
        }
        if self.forbid_uid {
            let lower = pw.to_lowercase();
            if names
                .iter()
                .filter(|v| v.chars().count() >= 3)
                .any(|v| lower.contains(&v.to_lowercase()))
            {
                return Err("password policy: it may not contain your user name or name".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn each_rule_and_its_edges() {
        let p = PasswordPolicy {
            min_length: 10,
            max_length: 12,
            require_classes: 3,
            forbid_uid: true,
        };
        let names = vec![
            "carla".to_string(),
            "Carla Ramos".to_string(),
            "cr".to_string(),
        ];
        assert!(
            p.check("Short1!", &names)
                .unwrap_err()
                .contains("at least 10")
        );
        assert!(
            p.check("Waytoolong123!", &names)
                .unwrap_err()
                .contains("at most 12")
        );
        assert!(
            p.check("alllowerok", &names)
                .unwrap_err()
                .contains("at least 3 of")
        );
        assert!(
            p.check("xCARLAx99Z", &names)
                .unwrap_err()
                .contains("may not contain")
        );
        assert!(
            p.check("cr-Good12!x", &names).is_ok(),
            "names under 3 characters don't count"
        );
        // Characters, not bytes: 10 'é' are 20 bytes but 10 characters ('é' is "other").
        let p2 = PasswordPolicy {
            min_length: 10,
            max_length: 10,
            require_classes: 1,
            forbid_uid: false,
        };
        assert!(p2.check(&"é".repeat(10), &[]).is_ok());
        assert!(
            PasswordPolicy {
                min_length: 0,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            PasswordPolicy {
                require_classes: 5,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(PasswordPolicy::default().validate().is_ok());
        // 0.4.x compatibility: the default refuses nothing 0.4.9 accepted.
        let d = PasswordPolicy::default();
        assert!(d.check("x", &["x".into()]).is_ok());
        assert!(d.check(&"y".repeat(5000), &[]).is_ok());
    }

    #[test]
    fn the_argon2_cost_is_bounded_both_ways() {
        let weak = Argon2Cost {
            m_kib: 8192,
            ..Argon2Cost::MIN
        };
        assert!(configure_argon2(weak).is_err());
        // Too short for every class, or for a generated password (LOW-37).
        let tiny = PasswordPolicy {
            min_length: 3,
            max_length: 3,
            require_classes: 4,
            forbid_uid: false,
        };
        assert!(tiny.validate().is_err());
        let huge = Argon2Cost {
            t: 11,
            ..Argon2Cost::MIN
        };
        assert!(configure_argon2(huge).is_err());
        // A stored hash over the ceiling never verifies (and nothing is allocated for it).
        let over = "{ARGON2}$argon2id$v=19$m=4194304,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";
        assert!(!within_cost_limits(over));
        assert!(!verify("x", over));
        assert!(within_cost_limits(&hash("ok")));
    }
}
