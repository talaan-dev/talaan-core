//! Directory entries and the changes that can be applied to them.

use super::matching;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Attributes maintained by the server and returned only on request (RFC 4512 §3.4).
pub const OPERATIONAL: &[&str] = &[
    "entryuuid",
    "createtimestamp",
    "modifytimestamp",
    "creatorsname",
    "modifiersname",
    // Computed on read from groups' `member` values (like OpenLDAP's memberof overlay).
    "memberof",
    // Computed on read when asked for (RFC 4512, 5020, X.501).
    "entrydn",
    "hassubordinates",
    "numsubordinates",
    "structuralobjectclass",
    "subschemasubentry",
    // Only on the subschema entry (RFC 4512 §4.2).
    "attributetypes",
    "objectclasses",
    "ldapsyntaxes",
    "matchingrules",
];

/// Attributes whose values are binary (RFC 4517, 4523, 2798). Stored base64-encoded and
/// compared exactly; the LDAP adapter converts them to and from raw bytes.
pub const BINARY: &[&str] = &[
    "jpegphoto",
    "photo",
    "audio",
    "usercertificate",
    "cacertificate",
    "certificaterevocationlist",
    "authorityrevocationlist",
    "crosscertificatepair",
    "userpkcs12",
    "usersmimecertificate",
    "objectguid",
    "objectsid",
];

/// True for binary attributes. Accepts transfer options such as `userCertificate;binary`.
pub fn is_binary(name: &str) -> bool {
    let base = name.split(';').next().unwrap_or(name).to_ascii_lowercase();
    BINARY.contains(&base.as_str())
}

/// Compare two values of `attr`: binary values exactly, text values ignoring ASCII case.
fn same(attr: &str, a: &str, b: &str) -> bool {
    if is_binary(attr) {
        a == b
    } else {
        a.eq_ignore_ascii_case(b)
    }
}

/// Never returned, never logged.
pub const SECRET: &[&str] = &["userpassword"];

/// userPassword's OID: a value stored under it (written before 0.4.13 refused that) is kept out
/// of reads and events like the password itself.
const SECRET_OIDS: &[&str] = &["2.5.4.35"];

/// The attribute name without `;options` and without a leading `OID.` (any case).
pub fn base_name(name: &str) -> &str {
    let base = name.split(';').next().unwrap_or_default().trim();
    match base.get(..4) {
        Some(p) if p.eq_ignore_ascii_case("oid.") => &base[4..],
        _ => base,
    }
}

/// Whether `name` is a secret attribute, whatever its `;options` (`userPassword;x` is one).
pub fn is_secret(name: &str) -> bool {
    let base = base_name(name);
    SECRET
        .iter()
        .chain(SECRET_OIDS)
        .any(|s| base.eq_ignore_ascii_case(s))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Attribute {
    /// Name as first written, for display.
    pub name: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// DN as given by the client.
    pub dn: String,
    /// Keyed by lower-case attribute name.
    pub attrs: BTreeMap<String, Attribute>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Modification {
    Add(String, Vec<String>),
    /// An empty list removes the whole attribute.
    Delete(String, Vec<String>),
    Replace(String, Vec<String>),
}

impl Entry {
    pub fn new(dn: impl Into<String>) -> Self {
        Self {
            dn: dn.into(),
            attrs: BTreeMap::new(),
        }
    }

    pub fn with(mut self, name: &str, values: &[&str]) -> Self {
        self.set(name, values.iter().map(|v| v.to_string()).collect());
        self
    }

    pub fn get(&self, name: &str) -> Option<&[String]> {
        self.attrs
            .get(&name.to_lowercase())
            .map(|a| a.values.as_slice())
    }

    pub fn first(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(|v| v.first()).map(String::as_str)
    }

    /// Set an attribute; an empty list removes it.
    pub fn set(&mut self, name: &str, values: Vec<String>) {
        let key = name.to_lowercase();
        if values.is_empty() {
            self.attrs.remove(&key);
        } else {
            self.attrs.insert(
                key,
                Attribute {
                    name: name.to_string(),
                    values,
                },
            );
        }
    }

    /// Whether a value is held exactly as written (`same`). Write-path and authorization checks
    /// use this; filters and compare use `has_matching_value`.
    pub fn has_value(&self, name: &str, value: &str) -> bool {
        self.get(name)
            .is_some_and(|vs| vs.iter().any(|v| same(name, v, value)))
    }

    /// Whether a value matches `value` under the attribute's matching rule (RFC 4517). A stored
    /// value that is not valid for the rule never matches.
    pub fn has_matching_value(&self, name: &str, value: &str) -> bool {
        let rule = matching::rules_for(name);
        let Some(want) = rule.canonical(value) else {
            return false;
        };
        self.get(name).is_some_and(|vs| {
            vs.iter()
                .any(|v| rule.canonical(v).as_deref() == Some(want.as_str()))
        })
    }

    /// Apply one modification (RFC 4511 §4.6). Returns an error message on a rule violation.
    pub fn apply(&mut self, m: &Modification) -> Result<(), String> {
        match m {
            Modification::Add(name, vals) => {
                let mut cur = self.get(name).map(<[String]>::to_vec).unwrap_or_default();
                for v in vals {
                    if cur.iter().any(|c| same(name, c, v)) {
                        return Err(format!("{name}: value already exists"));
                    }
                    cur.push(v.clone());
                }
                self.set(name, cur);
            }
            Modification::Delete(name, vals) => {
                let Some(cur) = self.get(name).map(<[String]>::to_vec) else {
                    return Err(format!("{name}: no such attribute"));
                };
                if vals.is_empty() {
                    self.set(name, vec![]);
                } else {
                    for v in vals {
                        if !cur.iter().any(|c| same(name, c, v)) {
                            return Err(format!("{name}: no such value"));
                        }
                    }
                    let left = cur
                        .into_iter()
                        .filter(|c| !vals.iter().any(|v| same(name, c, v)))
                        .collect();
                    self.set(name, left);
                }
            }
            Modification::Replace(name, vals) => self.set(name, vals.clone()),
        }
        Ok(())
    }

    /// A copy with secrets removed, for anything leaving the server. Matched on the name before
    /// any `;option`, so a `userPassword;x` stored by 0.4.6 or earlier stays hidden too.
    pub fn redacted(&self) -> Entry {
        let mut e = self.clone();
        e.attrs.retain(|k, _| !is_secret(k));
        e
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_drops_secrets_with_any_option() {
        let e = Entry::new("uid=a,dc=x")
            .with("userPassword", &["{ARGON2}x"])
            .with("userPassword;x", &["plain"])
            .with("USERPASSWORD;binary", &["plain"])
            .with("description;lang-en", &["kept"]);
        let r = e.redacted();
        assert!(
            r.attrs.keys().all(|k| !k.starts_with("userpassword")),
            "{:?}",
            r.attrs.keys()
        );
        assert!(r.get("description;lang-en").is_some());
    }

    #[test]
    fn modifications() {
        let mut e = Entry::new("cn=a,dc=x").with("mail", &["a@x"]);
        e.apply(&Modification::Add("Mail".into(), vec!["b@x".into()]))
            .unwrap();
        assert_eq!(e.get("MAIL").unwrap().len(), 2);
        assert!(
            e.apply(&Modification::Add("mail".into(), vec!["A@X".into()]))
                .is_err()
        );
        e.apply(&Modification::Delete("mail".into(), vec!["a@x".into()]))
            .unwrap();
        assert_eq!(e.get("mail").unwrap(), ["b@x"]);
        e.apply(&Modification::Delete("mail".into(), vec![]))
            .unwrap();
        assert!(e.get("mail").is_none());
        assert!(
            e.apply(&Modification::Delete("mail".into(), vec![]))
                .is_err()
        );
    }

    #[test]
    fn binary_values_compare_exactly() {
        assert!(is_binary("userCertificate;binary") && is_binary("jpegPhoto") && !is_binary("cn"));
        let mut e = Entry::new("uid=a").with("jpegPhoto", &["QUJD"]);
        e.apply(&Modification::Add("jpegPhoto".into(), vec!["qujd".into()]))
            .unwrap();
        assert_eq!(
            e.get("jpegphoto").unwrap().len(),
            2,
            "base64 is case-sensitive"
        );
        assert!(e.has_value("jpegPhoto", "QUJD") && !e.has_value("jpegPhoto", "quJD"));
    }

    #[test]
    fn redaction_drops_password() {
        let e = Entry::new("cn=a")
            .with("userPassword", &["x"])
            .with("cn", &["a"]);
        assert!(e.redacted().get("userpassword").is_none());
        assert!(e.redacted().get("cn").is_some());
    }
}
