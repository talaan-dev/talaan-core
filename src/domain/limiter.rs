//! Throttling and login lockout. Pure logic: time is passed in, so behaviour is testable.

use std::collections::HashMap;
use std::sync::Mutex;

/// Forget idle keys once the table grows past this, so memory stays bounded under a flood.
const MAX_KEYS: usize = 100_000;

/// Token bucket per key (e.g. client IP): `rate` operations per second, bursts up to `burst`.
pub struct RateLimiter {
    rate: f64,
    burst: f64,
    buckets: Mutex<HashMap<String, (f64, u64)>>,
}

impl RateLimiter {
    /// `rate` 0 disables the limiter.
    pub fn new(rate: f64, burst: f64) -> Self {
        Self {
            rate,
            burst: burst.max(rate).max(1.0),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn enabled(&self) -> bool {
        self.rate > 0.0
    }

    /// Take one token. `Err(ms)` says how long until one is available.
    pub fn check(&self, key: &str, now_ms: u64) -> Result<(), u64> {
        if !self.enabled() {
            return Ok(());
        }
        let mut b = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if b.len() > MAX_KEYS {
            let burst = self.burst;
            let rate = self.rate;
            b.retain(|_, (tokens, last)| {
                *tokens + (now_ms.saturating_sub(*last) as f64 / 1000.0) * rate < burst
            });
        }
        let (tokens, last) = b.entry(key.to_string()).or_insert((self.burst, now_ms));
        *tokens =
            (*tokens + (now_ms.saturating_sub(*last) as f64 / 1000.0) * self.rate).min(self.burst);
        *last = now_ms;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            Ok(())
        } else {
            Err((((1.0 - *tokens) / self.rate) * 1000.0).ceil() as u64)
        }
    }
}

/// Locks a key (an account, a client IP) after too many failed logins in a window.
pub struct FailureGuard {
    max_failures: u32,
    window_ms: u64,
    lockout_ms: u64,
    state: Mutex<HashMap<String, Failures>>,
}

#[derive(Clone, Copy)]
struct Failures {
    count: u32,
    first_ms: u64,
    locked_until: u64,
}

impl FailureGuard {
    /// `max_failures` 0 disables the guard.
    pub fn new(max_failures: u32, window_ms: u64, lockout_ms: u64) -> Self {
        Self {
            max_failures,
            window_ms,
            lockout_ms,
            state: Mutex::new(HashMap::new()),
        }
    }

    /// `Err(ms)` while the key is locked.
    pub fn check(&self, key: &str, now_ms: u64) -> Result<(), u64> {
        if self.max_failures == 0 {
            return Ok(());
        }
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match s.get(key) {
            Some(f) if f.locked_until > now_ms => Err(f.locked_until - now_ms),
            _ => Ok(()),
        }
    }

    /// Record a failure. Returns true when this failure locked the key.
    pub fn failure(&self, key: &str, now_ms: u64) -> bool {
        if self.max_failures == 0 {
            return false;
        }
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.len() > MAX_KEYS {
            let window = self.window_ms;
            s.retain(|_, f| f.locked_until > now_ms || now_ms.saturating_sub(f.first_ms) < window);
        }
        let f = s.entry(key.to_string()).or_insert(Failures {
            count: 0,
            first_ms: now_ms,
            locked_until: 0,
        });
        if now_ms.saturating_sub(f.first_ms) > self.window_ms {
            *f = Failures {
                count: 0,
                first_ms: now_ms,
                locked_until: 0,
            };
        }
        f.count += 1;
        if f.count >= self.max_failures {
            f.locked_until = now_ms + self.lockout_ms;
            f.count = 0;
            f.first_ms = now_ms;
            return true;
        }
        false
    }

    pub fn success(&self, key: &str) {
        if self.max_failures > 0 {
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket() {
        let r = RateLimiter::new(2.0, 2.0);
        assert!(r.check("ip", 0).is_ok());
        assert!(r.check("ip", 0).is_ok());
        let wait = r.check("ip", 0).unwrap_err();
        assert_eq!(wait, 500);
        assert!(r.check("other", 0).is_ok(), "keys are independent");
        assert!(r.check("ip", 500).is_ok(), "refilled after 500 ms");
        assert!(
            RateLimiter::new(0.0, 0.0).check("x", 0).is_ok(),
            "0 disables"
        );
    }

    #[test]
    fn lockout_window_and_reset() {
        let g = FailureGuard::new(3, 60_000, 300_000);
        assert!(!g.failure("dn", 0));
        assert!(!g.failure("dn", 1));
        assert!(g.failure("dn", 2), "third failure locks");
        assert_eq!(g.check("dn", 1_000).unwrap_err(), 300_000 + 2 - 1_000);
        assert!(g.check("dn", 300_003).is_ok(), "lock expires");
        // Failures spread beyond the window do not add up.
        let g = FailureGuard::new(2, 1_000, 5_000);
        g.failure("a", 0);
        assert!(!g.failure("a", 2_000));
        // A success clears the count.
        g.success("a");
        assert!(!g.failure("a", 2_001));
    }
}
