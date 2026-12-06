//! Distinguished names (RFC 4514), normalised for comparison.

use thiserror::Error;

#[derive(Debug, Error, PartialEq)]
#[error("invalid DN: {0}")]
pub struct DnError(pub String);

/// Split on commas that are not escaped with a backslash.
pub fn split_rdns(dn: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut escaped) = (0, false);
    for (i, c) in dn.char_indices() {
        match c {
            '\\' if !escaped => escaped = true,
            ',' if !escaped => {
                out.push(&dn[start..i]);
                start = i + 1;
            }
            _ => escaped = false,
        }
    }
    out.push(&dn[start..]);
    out
}

/// Normalise a DN: lower-case attribute types and values, trim spaces.
/// The empty DN is valid (it names the root DSE).
// shortcut: values are compared case-insensitively (caseIgnoreMatch) and
// multi-valued RDNs (a+b) are kept as one string; upgrade with a schema.
pub fn normalize(dn: &str) -> Result<String, DnError> {
    let dn = dn.trim();
    if dn.is_empty() {
        return Ok(String::new());
    }
    let mut parts = Vec::new();
    for rdn in split_rdns(dn) {
        let (attr, value) = rdn.split_once('=').ok_or_else(|| DnError(dn.to_string()))?;
        let (attr, value) = (attr.trim(), value.trim());
        if attr.is_empty() || value.is_empty() {
            return Err(DnError(dn.to_string()));
        }
        parts.push(format!("{}={}", attr.to_lowercase(), value.to_lowercase()));
    }
    Ok(parts.join(","))
}

/// The parent of a normalised DN, or `None` at the top.
pub fn parent(norm: &str) -> Option<&str> {
    let rdns = split_rdns(norm);
    if rdns.len() < 2 {
        return None;
    }
    Some(&norm[rdns[0].len() + 1..])
}

/// The first RDN of a DN as (attribute, value), keeping the original case of the value.
pub fn rdn(dn: &str) -> Option<(String, String)> {
    let first = split_rdns(dn.trim())[0];
    let (a, v) = first.split_once('=')?;
    Some((a.trim().to_lowercase(), v.trim().to_string()))
}

/// True when `dn` equals `base` or sits anywhere below it (both normalised).
pub fn is_within(dn: &str, base: &str) -> bool {
    base.is_empty() || dn == base || dn.ends_with(&format!(",{base}"))
}

/// Escape a value for use inside an RDN (RFC 4514 §2.4).
pub fn escape_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for (i, c) in v.chars().enumerate() {
        if matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=')
            || (i == 0 && (c == ' ' || c == '#'))
        {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// How far a search reaches below its base (RFC 4511 §4.5.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Base,
    One,
    Sub,
    Children,
}

/// True when `dn` (normalised) is within `scope` of `base` (normalised).
pub fn in_scope(dn: &str, base: &str, scope: Scope) -> bool {
    match scope {
        Scope::Base => dn == base,
        Scope::One => parent(dn).unwrap_or("") == base,
        Scope::Sub => is_within(dn, base),
        Scope::Children => dn != base && is_within(dn, base),
    }
}

/// A key that sorts every entry right after its ancestors: the RDNs root-first
/// (`dc=org,dc=example,ou=people`). A subtree is then one contiguous key range.
pub fn tree_key(norm: &str) -> String {
    if norm.is_empty() {
        return String::new();
    }
    let mut parts = split_rdns(norm);
    parts.reverse();
    parts.join(",")
}

/// Swap the `old_base` ending of `dn` for `new_base`, keeping the leading RDNs as written.
/// Both bases are compared normalised; `dn` must be within `old_base`.
pub fn rebase(dn: &str, old_base: &str, new_base: &str) -> Option<String> {
    let rdns = split_rdns(dn.trim());
    let depth = split_rdns(old_base.trim()).len();
    if rdns.len() < depth {
        return None;
    }
    let keep = rdns.len() - depth;
    let tail = rdns[keep..].join(",");
    if normalize(&tail).ok()? != normalize(old_base).ok()? {
        return None;
    }
    let head: Vec<&str> = rdns[..keep].iter().map(|r| r.trim()).collect();
    Some(if head.is_empty() {
        new_base.to_string()
    } else {
        format!("{},{}", head.join(","), new_base)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_case_and_spaces() {
        assert_eq!(
            normalize(" UID=Alice , ou=People,DC=Example,dc=org").unwrap(),
            "uid=alice,ou=people,dc=example,dc=org"
        );
        assert_eq!(normalize("").unwrap(), "");
        assert!(normalize("nonsense").is_err());
        assert!(normalize("cn=,dc=x").is_err());
    }

    #[test]
    fn escaped_comma_stays_in_value() {
        let n = normalize(r"cn=Doe\, John,dc=x").unwrap();
        assert_eq!(n, r"cn=doe\, john,dc=x");
        assert_eq!(parent(&n), Some("dc=x"));
    }

    #[test]
    fn parent_and_within() {
        assert_eq!(parent("uid=a,ou=p,dc=x"), Some("ou=p,dc=x"));
        assert_eq!(parent("dc=x"), None);
        assert!(is_within("uid=a,ou=p,dc=x", "dc=x"));
        assert!(is_within("dc=x", "dc=x"));
        assert!(!is_within("dc=xx", "dc=x"));
        assert_eq!(escape_value("a,b"), r"a\,b");
    }

    #[test]
    fn scopes_tree_keys_and_rebase() {
        assert!(in_scope("uid=a,ou=p,dc=x", "dc=x", Scope::Sub));
        assert!(!in_scope("uid=a,ou=p,dc=x", "dc=x", Scope::One));
        assert!(in_scope("ou=p,dc=x", "dc=x", Scope::One));
        assert!(!in_scope("dc=x", "dc=x", Scope::Children));
        assert_eq!(tree_key("uid=a,ou=p,dc=x"), "dc=x,ou=p,uid=a");
        assert!(tree_key("uid=a,ou=p,dc=x").starts_with(&format!("{},", tree_key("ou=p,dc=x"))));
        assert_eq!(
            rebase("uid=Juan,ou=People,dc=x", "ou=people,dc=x", "ou=Staff,dc=x").unwrap(),
            "uid=Juan,ou=Staff,dc=x"
        );
        assert_eq!(
            rebase("ou=People,dc=x", "ou=people,dc=x", "ou=Staff,dc=x").unwrap(),
            "ou=Staff,dc=x"
        );
        assert!(rebase("uid=a,dc=y", "ou=people,dc=x", "dc=z").is_none());
    }

    /// Captured from main before the matching change: `normalize` must not change (design B1).
    #[test]
    fn normalize_golden_table() {
        let table: &[(&str, Option<&str>)] = &[
            (
                r#"UID=Alice , ou=People,DC=Example,dc=org"#,
                Some(r#"uid=alice,ou=people,dc=example,dc=org"#),
            ),
            (
                r#"cn=John Smith,o=Example"#,
                Some(r#"cn=john smith,o=example"#),
            ),
            (r#"CN=A,O=X"#, Some(r#"cn=a,o=x"#)),
            (r#"  cn=a  ,  o=x  "#, Some(r#"cn=a,o=x"#)),
            (r#"cn=a\2Cb"#, Some(r#"cn=a\2cb"#)),
            (r#"cn=a\,b,o=x"#, Some(r#"cn=a\,b,o=x"#)),
            (r#"cn=a+sn=b"#, Some(r#"cn=a+sn=b"#)),
            (r#"uid=ÄRGER,dc=example"#, Some(r#"uid=ärger,dc=example"#)),
            (r#"cn=ΟΔΟΣ,dc=x"#, Some(r#"cn=οδος,dc=x"#)),
            (r#"cn=john  smith"#, Some(r#"cn=john  smith"#)),
            (r#"cn=a#'0101'B,o=x"#, Some(r#"cn=a#'0101'b,o=x"#)),
            (r#"a=b+c,dc=x"#, Some(r#"a=b+c,dc=x"#)),
            (r#"cn=x\"#, Some(r#"cn=x\"#)),
            (r#""#, Some(r#""#)),
            (r#"cn=,dc=x"#, None),
            (r#"=x"#, None),
            (r#"nonsense"#, None),
        ];
        for (input, want) in table {
            assert_eq!(
                normalize(input).ok().as_deref(),
                *want,
                "normalize({input:?})"
            );
        }
    }
}
