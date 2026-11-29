//! Directory entries and the changes that can be applied to them.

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
];

/// Never returned, never logged.
pub const SECRET: &[&str] = &["userpassword"];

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

#[derive(Debug, Clone, PartialEq)]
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

    pub fn has_value(&self, name: &str, value: &str) -> bool {
        self.get(name)
            .is_some_and(|vs| vs.iter().any(|v| v.eq_ignore_ascii_case(value)))
    }

    /// Apply one modification (RFC 4511 §4.6). Returns an error message on a rule violation.
    pub fn apply(&mut self, m: &Modification) -> Result<(), String> {
        match m {
            Modification::Add(name, vals) => {
                let mut cur = self.get(name).map(<[String]>::to_vec).unwrap_or_default();
                for v in vals {
                    if cur.iter().any(|c| c.eq_ignore_ascii_case(v)) {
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
                        if !cur.iter().any(|c| c.eq_ignore_ascii_case(v)) {
                            return Err(format!("{name}: no such value"));
                        }
                    }
                    let left = cur
                        .into_iter()
                        .filter(|c| !vals.iter().any(|v| c.eq_ignore_ascii_case(v)))
                        .collect();
                    self.set(name, left);
                }
            }
            Modification::Replace(name, vals) => self.set(name, vals.clone()),
        }
        Ok(())
    }

    /// A copy with secrets removed, for anything leaving the server.
    pub fn redacted(&self) -> Entry {
        let mut e = self.clone();
        for s in SECRET {
            e.attrs.remove(*s);
        }
        e
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn redaction_drops_password() {
        let e = Entry::new("cn=a")
            .with("userPassword", &["x"])
            .with("cn", &["a"]);
        assert!(e.redacted().get("userpassword").is_none());
        assert!(e.redacted().get("cn").is_some());
    }
}
