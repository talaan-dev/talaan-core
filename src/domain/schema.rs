//! Schema rules for the standard object classes (RFC 4519, RFC 2798, RFC 2307, RFC 3296):
//! required attributes, and the syntax of well-known attributes. Unknown classes and
//! attributes are accepted as they are (an open schema), so applications can store their own.

use super::{dn, entry::Entry};

/// (class, required attributes). Superclasses are listed too; entries get them added on write.
pub(crate) const REQUIRED: &[(&str, &[&str])] = &[
    ("person", &["cn", "sn"]),
    ("organizationalunit", &["ou"]),
    ("organization", &["o"]),
    ("domain", &["dc"]),
    ("dcobject", &["dc"]),
    // RFC 4519 also requires `member`; like most servers we allow empty groups.
    ("groupofnames", &["cn"]),
    ("groupofuniquenames", &["cn"]),
    (
        "posixaccount",
        &["cn", "uid", "uidNumber", "gidNumber", "homeDirectory"],
    ),
    ("posixgroup", &["cn", "gidNumber"]),
    ("shadowaccount", &["uid"]),
    ("referral", &["ref"]),
];

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Syntax {
    Integer,
    Dn,
    GeneralizedTime,
    LdapUrl,
}

/// Well-known attributes and their syntax; anything else is free text.
pub(crate) const SYNTAX: &[(&str, Syntax)] = &[
    ("uidnumber", Syntax::Integer),
    ("gidnumber", Syntax::Integer),
    ("shadowlastchange", Syntax::Integer),
    ("shadowmin", Syntax::Integer),
    ("shadowmax", Syntax::Integer),
    ("shadowwarning", Syntax::Integer),
    ("shadowinactive", Syntax::Integer),
    ("shadowexpire", Syntax::Integer),
    ("shadowflag", Syntax::Integer),
    ("member", Syntax::Dn),
    ("owner", Syntax::Dn),
    ("manager", Syntax::Dn),
    ("seealso", Syntax::Dn),
    ("secretary", Syntax::Dn),
    ("roleoccupant", Syntax::Dn),
    ("talaanlockeduntil", Syntax::GeneralizedTime),
    ("pwdaccountlockedtime", Syntax::GeneralizedTime),
    ("ref", Syntax::LdapUrl),
];

/// The syntax of a well-known attribute; `None` for free text.
pub fn syntax_of(attr: &str) -> Option<Syntax> {
    let a = attr.to_ascii_lowercase();
    SYNTAX.iter().find(|(n, _)| *n == a).map(|(_, s)| *s)
}

fn valid(syntax: Syntax, v: &str) -> bool {
    match syntax {
        // Also a canonical integer, so every value written here has a matching form (`-0` is not one).
        Syntax::Integer => {
            v.trim().parse::<i64>().is_ok() && super::matching::Rule::Integer.canonical(v).is_some()
        }
        Syntax::Dn => dn::normalize(v).is_ok(),
        // RFC 4517 §3.3.13: YYYYMMDDHH[MM[SS]][(.|,)fraction](Z|+hhmm|-hhmm).
        Syntax::GeneralizedTime => {
            let digits = v.bytes().take_while(u8::is_ascii_digit).count();
            let rest = &v[digits..];
            let rest = rest
                .strip_prefix(['.', ','])
                .map(|r| r.trim_start_matches(|c: char| c.is_ascii_digit()))
                .unwrap_or(rest);
            matches!(digits, 10 | 12 | 14)
                && (rest == "Z"
                    || (rest.len() == 5
                        && rest.starts_with(['+', '-'])
                        && rest[1..].bytes().all(|b| b.is_ascii_digit())))
        }
        Syntax::LdapUrl => v.starts_with("ldap://") || v.starts_with("ldaps://"),
    }
}

/// Check required attributes and value syntax. The error names what to fix.
pub fn check(e: &Entry) -> Result<(), String> {
    let classes: Vec<String> = e
        .get("objectClass")
        .unwrap_or(&[])
        .iter()
        .map(|c| c.to_ascii_lowercase())
        .collect();
    for (class, required) in REQUIRED {
        if classes.iter().any(|c| c == class) {
            for attr in *required {
                if e.get(attr).is_none_or(|v| v.is_empty()) {
                    return Err(format!(
                        "object class {class} requires the attribute {attr}"
                    ));
                }
            }
        }
    }
    for a in e.attrs.values() {
        if let Some(s) = syntax_of(&a.name) {
            for v in &a.values {
                // uniqueMember may carry "#'0101'B" after the DN (RFC 4517 §3.3.21).
                if !valid(s, v) {
                    return Err(format!("{}: `{v}` is not a valid {s:?}", a.name));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_and_syntax() {
        let ok = Entry::new("uid=a,dc=x")
            .with("objectClass", &["inetOrgPerson", "person"])
            .with("cn", &["A"])
            .with("sn", &["A"]);
        assert!(check(&ok).is_ok());
        let no_sn = Entry::new("uid=a,dc=x")
            .with("objectClass", &["person"])
            .with("cn", &["A"]);
        assert_eq!(
            check(&no_sn).unwrap_err(),
            "object class person requires the attribute sn"
        );
        let posix = ok
            .clone()
            .with("objectClass", &["posixAccount"])
            .with("uid", &["a"])
            .with("uidNumber", &["x"]);
        assert!(
            check(&posix)
                .unwrap_err()
                .contains("requires the attribute gidNumber")
        );
        let bad_num = posix
            .with("gidNumber", &["10"])
            .with("homeDirectory", &["/home/a"]);
        assert!(check(&bad_num).unwrap_err().contains("uidNumber"));
        let bad_member = Entry::new("cn=g,dc=x")
            .with("objectClass", &["groupOfNames"])
            .with("cn", &["g"])
            .with("member", &["not a dn"]);
        assert!(check(&bad_member).unwrap_err().contains("member"));
        let forever = Entry::new("uid=a,dc=x").with("pwdAccountLockedTime", &["000001010000Z"]);
        assert!(
            check(&forever).is_ok(),
            "OpenLDAP's 'locked forever' value (minute precision)"
        );
        assert!(
            check(&Entry::new("x=y").with("talaanLockedUntil", &["20261130101500.5+0800"])).is_ok()
        );
        assert!(check(&Entry::new("x=y").with("talaanLockedUntil", &["2026-11-30"])).is_err());
        let custom = Entry::new("cn=c,dc=x")
            .with("objectClass", &["myAppThing"])
            .with("anything", &["goes"]);
        assert!(check(&custom).is_ok(), "open schema for unknown classes");
    }
}
