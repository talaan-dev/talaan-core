//! Password hashing. Stored as `{ARGON2}<PHC string>`, the scheme name OpenLDAP uses.

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};

const PREFIX: &str = "{ARGON2}";

pub fn is_hashed(v: &str) -> bool {
    v.starts_with(PREFIX)
}

pub fn hash(plain: &str) -> String {
    let phc = Argon2::default()
        .hash_password(plain.as_bytes())
        .expect("argon2 with default params cannot fail");
    format!("{PREFIX}{phc}")
}

/// Constant-time check against a stored value. Unknown schemes never verify.
pub fn verify(plain: &str, stored: &str) -> bool {
    let Some(phc) = stored.strip_prefix(PREFIX) else {
        return false;
    };
    PasswordHash::new(phc)
        .map(|h| {
            Argon2::default()
                .verify_password(plain.as_bytes(), &h)
                .is_ok()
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
    fn hash_and_verify() {
        let h = hash("s3cret!");
        assert!(is_hashed(&h));
        assert!(verify("s3cret!", &h));
        assert!(!verify("wrong", &h));
        assert!(!verify("s3cret!", "s3cret!"));
    }
}
