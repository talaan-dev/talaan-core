//! The password-check memory budget (security review MEDIUM-1). Its own test binary: the Argon2
//! cost and the gate are set once per process.
use std::time::{Duration, Instant};
use talaan_core::domain::password::{
    self, Argon2Cost, GateLimits, configure_argon2, configure_gate, gate_stats,
};

/// An `{ARGON2}` value with the given cost. Never meant to verify: the salt and hash are filler.
fn phc(m_kib: u32, t: u32, p: u32) -> String {
    format!(
        "{{ARGON2}}$argon2id$v=19$m={m_kib},t={t},p={p}$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"
    )
}

/// A real hash of `pw` at memory `m_kib` (t=2, p=1), as another server would have made it.
fn real(pw: &str, m_kib: u32) -> String {
    use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
    let params = Params::new(m_kib, 2, 1, None).unwrap();
    let phc = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(pw.as_bytes())
        .unwrap();
    format!("{{ARGON2}}{phc}")
}

#[test]
fn checks_never_hold_more_memory_than_the_gate_is_budgeted_for() {
    // The 0.6.0 server's defaults: 19456 KiB per check, 4 at once.
    assert!(configure_gate(GateLimits {
        max_concurrent: 4,
        ..GateLimits::default()
    }));
    assert!(configure_argon2(Argon2Cost::MIN).unwrap());
    assert_eq!(gate_stats().max, 4);

    // The review's case: an imported 1 GiB hash would make 4 wrong binds allocate 4 GiB. It's
    // refused on import and never checked (so nothing is allocated): it answers at once.
    let huge = phc(1024 * 1024, 10, 16);
    assert!(!password::within_cost_limits(&huge), "refused on import");
    let start = Instant::now();
    assert_eq!(password::try_verify("anything", &huge), Ok(false));
    assert!(start.elapsed() < Duration::from_millis(50), "not hashed");
    assert_eq!(gate_stats().in_flight, 0);

    // Five times the configured memory doesn't fit the 4-slot gate either; four times does.
    assert!(!password::within_cost_limits(&phc(5 * 19456, 2, 1)));
    let four = real("four-times", 4 * 19456);
    assert!(password::within_cost_limits(&four));
    assert_eq!(password::try_verify("four-times", &four), Ok(true));
    assert_eq!(password::try_verify("wrong", &four), Ok(false));

    // With a cost configured, a hash at another cost is re-made at the next login: a stronger
    // one too (its memory is over what each check is budgeted for), not only a weaker one.
    assert!(password::needs_rehash(&four));
    assert!(password::needs_rehash(&phc(8192, 1, 1)));
    assert!(!password::needs_rehash(&password::hash("at-the-cost")));
}
