//! Access-control rules. Allow-only: an action is permitted when any rule grants it.
//! The directory admin bypasses rules entirely.
//!
//! A rule says *who* may do *what* in *which subtree*, optionally only for some attributes:
//!
//! ```text
//! subtree = "ou=people,dc=example,dc=org"
//! who     = "group:cn=helpdesk,ou=groups,dc=example,dc=org"
//! allow   = ["read", "write"]
//! attributes = ["telephoneNumber", "mail"]   # omit for all attributes
//! ```

use super::dn;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Right {
    /// See entries and attribute values in search, compare and history.
    Read,
    /// Change attribute values of existing entries.
    Write,
    /// Create entries.
    Add,
    /// Remove and rename entries.
    Delete,
}

impl Right {
    pub fn parse(s: &str) -> Result<Right, String> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "read" => Right::Read,
            "write" => Right::Write,
            "add" => Right::Add,
            "delete" => Right::Delete,
            other => {
                return Err(format!(
                    "unknown right `{other}` (read, write, add, delete)"
                ));
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Who {
    /// Everyone, logged in or not.
    Anyone,
    Anonymous,
    /// Any logged-in user.
    Users,
    /// The user whose own entry is the target.
    SelfEntry,
    Dn(String),
    /// Members (`member` or `uniqueMember`) of this group.
    Group(String),
}

impl Who {
    pub fn parse(s: &str) -> Result<Who, String> {
        let t = s.trim();
        Ok(match t.to_ascii_lowercase().as_str() {
            "anyone" | "*" => Who::Anyone,
            "anonymous" => Who::Anonymous,
            "users" => Who::Users,
            "self" => Who::SelfEntry,
            _ => {
                if let Some(d) = t.strip_prefix("dn:") {
                    Who::Dn(dn::normalize(d).map_err(|e| e.to_string())?)
                } else if let Some(g) = t.strip_prefix("group:") {
                    Who::Group(dn::normalize(g).map_err(|e| e.to_string())?)
                } else {
                    return Err(format!(
                        "unknown subject `{t}` (anyone, anonymous, users, self, dn:<dn>, group:<dn>)"
                    ));
                }
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    /// Normalised base DN; the rule covers it and everything below. Empty: everything.
    pub subtree: String,
    pub who: Who,
    pub rights: Vec<Right>,
    /// Lower-case attribute names, or `None` for all attributes.
    pub attributes: Option<Vec<String>>,
}

impl Rule {
    pub fn new(
        subtree: &str,
        who: &str,
        rights: &[&str],
        attributes: Option<&[&str]>,
    ) -> Result<Rule, String> {
        Ok(Rule {
            subtree: dn::normalize(subtree).map_err(|e| e.to_string())?,
            who: Who::parse(who)?,
            rights: rights
                .iter()
                .map(|r| Right::parse(r))
                .collect::<Result<_, _>>()?,
            attributes: attributes.map(|a| a.iter().map(|x| x.to_ascii_lowercase()).collect()),
        })
    }
}

/// Who is asking. `dn` is normalised; empty for anonymous.
pub struct Requester<'a> {
    pub dn: &'a str,
    pub anonymous: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Acl {
    pub rules: Vec<Rule>,
}

/// What a requester may see of one entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Visible {
    Nothing,
    All,
    Only(Vec<String>),
}

impl Acl {
    /// Talaan's built-in rules: logged-in users read everything (secrets are never returned
    /// anyway) and may change their own password, through Password Modify with the current one
    /// (a plain modify of your own `userPassword` is refused whatever the rules say).
    pub fn defaults() -> Vec<Rule> {
        vec![
            Rule::new("", "users", &["read"], None).expect("valid"),
            Rule::new("", "self", &["write"], Some(&["userPassword"])).expect("valid"),
        ]
    }

    fn applies(
        rule: &Rule,
        who: &Requester,
        target: &str,
        is_member: &dyn Fn(&str, &str) -> bool,
    ) -> bool {
        if !dn::is_within(target, &rule.subtree) {
            return false;
        }
        match &rule.who {
            Who::Anyone => true,
            Who::Anonymous => who.anonymous,
            Who::Users => !who.anonymous,
            Who::SelfEntry => !who.anonymous && who.dn == target,
            Who::Dn(d) => !who.anonymous && who.dn == d,
            Who::Group(g) => !who.anonymous && is_member(g, who.dn),
        }
    }

    /// May `who` exercise `right` on `target`, for attribute `attr` (or the entry as a whole)?
    pub fn allows(
        &self,
        who: &Requester,
        right: Right,
        target: &str,
        attr: Option<&str>,
        is_member: &dyn Fn(&str, &str) -> bool,
    ) -> bool {
        self.rules.iter().any(|r| {
            r.rights.contains(&right)
                && Self::applies(r, who, target, is_member)
                && match (attr, &r.attributes) {
                    (_, None) => true,
                    (Some(a), Some(list)) => list.iter().any(|x| x.eq_ignore_ascii_case(a)),
                    // Entry-level checks need a rule that is not limited to some attributes.
                    (None, Some(_)) => false,
                }
        })
    }

    /// True when some rule lets clients that are not logged in read something.
    pub fn anonymous_may_read(&self) -> bool {
        self.rules.iter().any(|r| {
            r.rights.contains(&Right::Read) && matches!(r.who, Who::Anyone | Who::Anonymous)
        })
    }

    /// Which attributes of `target` `who` may read.
    pub fn visible(
        &self,
        who: &Requester,
        target: &str,
        is_member: &dyn Fn(&str, &str) -> bool,
    ) -> Visible {
        self.granted(who, Right::Read, target, is_member)
    }

    /// Which attributes of `target` `who` may exercise `right` on.
    pub fn granted(
        &self,
        who: &Requester,
        right: Right,
        target: &str,
        is_member: &dyn Fn(&str, &str) -> bool,
    ) -> Visible {
        let mut only: Vec<String> = Vec::new();
        for r in &self.rules {
            if !r.rights.contains(&right) || !Self::applies(r, who, target, is_member) {
                continue;
            }
            match &r.attributes {
                None => return Visible::All,
                Some(list) => only.extend(list.iter().cloned()),
            }
        }
        if only.is_empty() {
            Visible::Nothing
        } else {
            Visible::Only(only)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(dn: &str) -> Requester<'_> {
        Requester {
            dn,
            anonymous: false,
        }
    }
    const ANON: Requester<'static> = Requester {
        dn: "",
        anonymous: true,
    };

    #[test]
    fn defaults_match_v01_behaviour() {
        let acl = Acl {
            rules: Acl::defaults(),
        };
        let none = |_: &str, _: &str| false;
        let me = "uid=a,ou=people,dc=x";
        assert_eq!(
            acl.visible(&user(me), "uid=b,ou=people,dc=x", &none),
            Visible::All
        );
        assert_eq!(
            acl.visible(&ANON, "uid=b,ou=people,dc=x", &none),
            Visible::Nothing
        );
        // Users may change their own password (with the current one, through Password Modify;
        // Directory refuses a plain modify of it).
        assert!(acl.allows(&user(me), Right::Write, me, Some("userPassword"), &none));
        assert!(!acl.allows(&user(me), Right::Write, me, Some("mail"), &none));
        assert!(!acl.allows(
            &user(me),
            Right::Write,
            "uid=b,ou=people,dc=x",
            Some("userPassword"),
            &none
        ));
        assert!(!acl.allows(&user(me), Right::Delete, me, None, &none));
    }

    #[test]
    fn delegated_group_admin_for_a_subtree() {
        let rules = vec![
            Rule::new(
                "ou=child,dc=x",
                "group:cn=child-admins,ou=groups,dc=x",
                &["read", "write", "add", "delete"],
                None,
            )
            .unwrap(),
            Rule::new(
                "ou=people,dc=x",
                "group:cn=helpdesk,ou=groups,dc=x",
                &["read", "write"],
                Some(&["telephoneNumber"]),
            )
            .unwrap(),
        ];
        let acl = Acl { rules };
        let member = |g: &str, u: &str| {
            (g == "cn=child-admins,ou=groups,dc=x" && u == "uid=boss,dc=x")
                || (g == "cn=helpdesk,ou=groups,dc=x" && u == "uid=hd,dc=x")
        };
        assert!(acl.allows(
            &user("uid=boss,dc=x"),
            Right::Add,
            "uid=n,ou=child,dc=x",
            None,
            &member
        ));
        assert!(!acl.allows(
            &user("uid=boss,dc=x"),
            Right::Add,
            "uid=n,ou=people,dc=x",
            None,
            &member
        ));
        assert!(acl.allows(
            &user("uid=hd,dc=x"),
            Right::Write,
            "uid=n,ou=people,dc=x",
            Some("telephonenumber"),
            &member
        ));
        assert!(!acl.allows(
            &user("uid=hd,dc=x"),
            Right::Write,
            "uid=n,ou=people,dc=x",
            Some("mail"),
            &member
        ));
        assert!(!acl.allows(
            &user("uid=hd,dc=x"),
            Right::Delete,
            "uid=n,ou=people,dc=x",
            None,
            &member
        ));
        assert_eq!(
            acl.visible(&user("uid=hd,dc=x"), "uid=n,ou=people,dc=x", &member),
            Visible::Only(vec!["telephonenumber".into()])
        );
    }

    #[test]
    fn parse_errors_are_clear() {
        assert!(
            Who::parse("everyone")
                .unwrap_err()
                .contains("unknown subject")
        );
        assert!(Right::parse("own").unwrap_err().contains("unknown right"));
        assert_eq!(
            Who::parse("dn:UID=A, DC=X").unwrap(),
            Who::Dn("uid=a,dc=x".into())
        );
    }
}
