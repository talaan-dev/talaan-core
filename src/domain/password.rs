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

pub fn is_hashed(v: &str) -> bool {
    v.starts_with(PREFIX)
}

pub fn hash(plain: &str) -> String {
    let phc = gate().run(|| {
        Argon2::default()
            .hash_password(plain.as_bytes())
            .expect("argon2 with default params cannot fail")
    });
    format!("{PREFIX}{phc}")
}

/// Constant-time check against a stored value. Unknown schemes never verify.
pub fn verify(plain: &str, stored: &str) -> bool {
    let Some(phc) = stored.strip_prefix(PREFIX) else {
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
    fn hash_and_verify() {
        let h = hash("s3cret!");
        assert!(is_hashed(&h));
        assert!(verify("s3cret!", &h));
        assert!(!verify("wrong", &h));
        assert!(!verify("s3cret!", "s3cret!"));
    }
}
