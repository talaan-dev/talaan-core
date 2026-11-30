//! Password hashing. Stored as `{ARGON2}<PHC string>`, the scheme name OpenLDAP uses.

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use std::sync::{Condvar, Mutex, OnceLock};

const PREFIX: &str = "{ARGON2}";

/// Argon2id needs ~19 MiB per call by design. Running at most one per CPU keeps memory
/// bounded under a flood of binds, and costs no throughput: the work is CPU-bound.
struct Gate {
    max: usize,
    busy: Mutex<usize>,
    freed: Condvar,
}

impl Gate {
    const fn new(max: usize) -> Self {
        Self {
            max,
            busy: Mutex::new(0),
            freed: Condvar::new(),
        }
    }

    fn run<T>(&self, f: impl FnOnce() -> T) -> T {
        let mut busy = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        while *busy >= self.max.max(1) {
            busy = self.freed.wait(busy).unwrap_or_else(|e| e.into_inner());
        }
        *busy += 1;
        drop(busy);
        let out = f();
        *self.busy.lock().unwrap_or_else(|e| e.into_inner()) -= 1;
        self.freed.notify_one();
        out
    }
}

fn gate() -> &'static Gate {
    static GATE: OnceLock<Gate> = OnceLock::new();
    GATE.get_or_init(|| Gate::new(std::thread::available_parallelism().map_or(2, |n| n.get())))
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

pub fn hash(plain: &str) -> String {
    let phc = gate().run(|| {
        Argon2::default()
            .hash_password(plain.as_bytes())
            .expect("argon2 with default params cannot fail")
    });
    format!("{PREFIX}{phc}")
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

/// Constant-time check against a stored value. Unknown schemes never verify.
pub fn verify(plain: &str, stored: &str) -> bool {
    let Some(phc) = stored.strip_prefix(PREFIX) else {
        #[cfg(feature = "legacy-hashes")]
        return gate().run(|| legacy::verify(plain.as_bytes(), stored));
        #[cfg(not(feature = "legacy-hashes"))]
        return false;
    };
    PasswordHash::new(phc)
        .map(|h| {
            gate().run(|| {
                Argon2::default()
                    .verify_password(plain.as_bytes(), &h)
                    .is_ok()
            })
        })
        .unwrap_or(false)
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

    #[test]
    fn gate_caps_concurrency() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        static G: Gate = Gate::new(2);
        static NOW: AtomicUsize = AtomicUsize::new(0);
        static PEAK: AtomicUsize = AtomicUsize::new(0);
        let threads: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| {
                    G.run(|| {
                        let n = NOW.fetch_add(1, SeqCst) + 1;
                        PEAK.fetch_max(n, SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        NOW.fetch_sub(1, SeqCst);
                    })
                })
            })
            .collect();
        threads.into_iter().for_each(|t| t.join().unwrap());
        assert_eq!(PEAK.load(SeqCst), 2);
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
