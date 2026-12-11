//! Search filters (RFC 4511 §4.5.1), independent of any wire format.

use super::entry::Entry;
use super::matching;
use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq)]
pub enum Filter {
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Box<Filter>),
    Equal(String, String),
    Present(String),
    Substring {
        attr: String,
        initial: Option<String>,
        any: Vec<String>,
        last: Option<String>,
    },
    GreaterOrEqual(String, String),
    LessOrEqual(String, String),
    /// Active Directory bitwise rules on an integer attribute: 1.2.840.113556.1.4.803 (`all`: every
    /// bit of `mask` is set) and 1.2.840.113556.1.4.804 (any bit of `mask` is set).
    Bits {
        attr: String,
        mask: u32,
        all: bool,
    },
    /// A filter the server cannot evaluate; it matches nothing (RFC 4511 "Undefined").
    Undefined,
}

const BIT_AND: &str = "1.2.840.113556.1.4.803";
const BIT_OR: &str = "1.2.840.113556.1.4.804";

impl Filter {
    /// An extensible match (RFC 4511 §4.5.1.7.7). Only the AD bitwise rules are evaluated; every
    /// other form is Undefined, as is a mask that is not an integer.
    pub fn extensible(
        attr: Option<&str>,
        rule: Option<&str>,
        value: &str,
        dn_attributes: bool,
    ) -> Filter {
        let attr = attr.filter(|a| !a.is_empty());
        let all = match (attr, rule, dn_attributes) {
            // No rule: the attribute's equality rule (RFC 4511 §4.5.1.7.7), e.g. `(cn:=x)`.
            (Some(a), None, false) => return Filter::Equal(a.to_string(), value.to_string()),
            (Some(_), Some(BIT_AND), false) => true,
            (Some(_), Some(BIT_OR), false) => false,
            _ => return Filter::Undefined,
        };
        match (attr, int(value)) {
            (Some(a), Some(mask)) => Filter::Bits {
                attr: a.to_string(),
                mask,
                all,
            },
            _ => Filter::Undefined,
        }
    }
}

/// A 32-bit flag word. AD stores flags as signed 32-bit, so -2 and 4294967294 are the same bits;
/// anything outside i32::MIN..=u32::MAX is not a flag word.
fn int(v: &str) -> Option<u32> {
    let i = v.trim().parse::<i64>().ok()?;
    u32::try_from(i)
        .ok()
        .or_else(|| i32::try_from(i).ok().map(|n| n as u32))
}

fn values<'a>(e: &'a Entry, attr: &str) -> &'a [String] {
    e.get(attr).unwrap_or(&[])
}

/// Ordering for an attribute with no ordering rule (decision 2 in the design): compare as
/// integers when both sides parse, else case-insensitively as text.
fn order(a: &str, b: &str) -> Ordering {
    match (a.parse::<i64>(), b.parse::<i64>()) {
        (Ok(x), Ok(y)) => x.cmp(&y),
        _ => a.to_lowercase().cmp(&b.to_lowercase()),
    }
}

/// `>=` or `<=` over the values of `attr`. An assertion value that is not valid for the
/// attribute's ordering rule is Undefined.
fn ordered(e: &Entry, attr: &str, q: &str, keep: fn(Ordering) -> bool) -> Option<bool> {
    match matching::ordering_rule(attr) {
        Some(rule) => {
            // Checked before the loop: an out-of-range date must be Undefined even when no entry
            // holds the attribute, or NOT would flip it to true.
            matching::compare(rule, q, q)?;
            Some(
                values(e, attr)
                    .iter()
                    .any(|x| matching::compare(rule, x, q).is_some_and(keep)),
            )
        }
        None => Some(values(e, attr).iter().any(|x| keep(order(x, q)))),
    }
}

impl Filter {
    /// True when the filter tests attribute `attr` anywhere.
    pub fn mentions(&self, attr: &str) -> bool {
        match self {
            Filter::And(fs) | Filter::Or(fs) => fs.iter().any(|f| f.mentions(attr)),
            Filter::Not(f) => f.mentions(attr),
            Filter::Equal(a, _)
            | Filter::Present(a)
            | Filter::GreaterOrEqual(a, _)
            | Filter::LessOrEqual(a, _) => a.eq_ignore_ascii_case(attr),
            Filter::Substring { attr: a, .. } | Filter::Bits { attr: a, .. } => {
                a.eq_ignore_ascii_case(attr)
            }
            Filter::Undefined => false,
        }
    }

    /// True only when the filter evaluates to TRUE; FALSE and Undefined both mean no match.
    pub fn matches(&self, e: &Entry) -> bool {
        self.eval(e) == Some(true)
    }

    /// RFC 4511 §4.5.1.7 three-valued result: `None` is Undefined.
    fn eval(&self, e: &Entry) -> Option<bool> {
        match self {
            // AND: FALSE if any is FALSE, else Undefined if any is Undefined, else TRUE. OR is the dual.
            Filter::And(fs) => fs
                .iter()
                .try_fold(Some(true), |acc, f| match f.eval(e) {
                    Some(false) => Err(()),
                    r => Ok(acc.and(r)),
                })
                .unwrap_or(Some(false)),
            Filter::Or(fs) => fs
                .iter()
                .try_fold(Some(false), |acc, f| match f.eval(e) {
                    Some(true) => Err(()),
                    r => Ok(acc.and(r)),
                })
                .unwrap_or(Some(true)),
            Filter::Not(f) => f.eval(e).map(|b| !b),
            Filter::Undefined => None,
            _ => self.leaf(e),
        }
    }

    fn leaf(&self, e: &Entry) -> Option<bool> {
        Some(match self {
            Filter::And(_) | Filter::Or(_) | Filter::Not(_) => unreachable!("handled in eval"),
            // Every entry has an objectClass; clients use (objectClass=*) to mean "all".
            Filter::Present(a) => a.eq_ignore_ascii_case("objectclass") || e.get(a).is_some(),
            Filter::Equal(a, v) => {
                // An assertion value the rule cannot read is Undefined (RFC 4511 4.5.1.7).
                matching::rules_for(a).canonical(v)?;
                e.has_matching_value(a, v)
            }
            Filter::Substring {
                attr,
                initial,
                any,
                last,
            } => {
                let rule = matching::rules_for(attr);
                // Substrings exist only for text rules; any other attribute is Undefined (RFC 4511 4.5.1.7).
                if !rule.is_text() {
                    return None;
                }
                values(e, attr)
                    .iter()
                    .any(|v| matching::substring(rule, v, initial.as_deref(), any, last.as_deref()))
            }
            Filter::GreaterOrEqual(a, v) => return ordered(e, a, v, Ordering::is_ge),
            Filter::LessOrEqual(a, v) => return ordered(e, a, v, Ordering::is_le),
            // TRUE if any value matches. A value that is not a 32-bit integer is Undefined for that
            // value (RFC 4511 §4.5.1.7.7), so the filter is Undefined unless some value matched.
            // Negative AD values are 32-bit signed.
            Filter::Bits { attr, mask, all } => {
                let mut unreadable = false;
                for v in values(e, attr) {
                    match int(v) {
                        Some(n) => {
                            let hit = if *all {
                                n & mask == *mask
                            } else {
                                n & mask != 0
                            };
                            if hit {
                                return Some(true);
                            }
                        }
                        None => unreadable = true,
                    }
                }
                return if unreadable { None } else { Some(false) };
            }
            Filter::Undefined => return None,
        })
    }
}

/// Parse an RFC 4515 filter string such as `(&(objectClass=person)(cn=jo*))`.
pub fn parse(s: &str) -> Result<Filter, String> {
    let mut p = Parser {
        b: s.trim().as_bytes(),
        i: 0,
    };
    let f = p.filter()?;
    if p.i != p.b.len() {
        return Err("trailing characters after filter".into());
    }
    Ok(f)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn eat(&mut self, c: u8) -> Result<(), String> {
        if self.b.get(self.i) == Some(&c) {
            self.i += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at position {}", c as char, self.i))
        }
    }

    fn filter(&mut self) -> Result<Filter, String> {
        self.eat(b'(')?;
        let f = match self.b.get(self.i) {
            Some(b'&') => {
                self.i += 1;
                Filter::And(self.list()?)
            }
            Some(b'|') => {
                self.i += 1;
                Filter::Or(self.list()?)
            }
            Some(b'!') => {
                self.i += 1;
                Filter::Not(Box::new(self.filter()?))
            }
            _ => self.item()?,
        };
        self.eat(b')')?;
        Ok(f)
    }

    fn list(&mut self) -> Result<Vec<Filter>, String> {
        let mut v = Vec::new();
        while self.b.get(self.i) == Some(&b'(') {
            v.push(self.filter()?);
        }
        Ok(v)
    }

    fn item(&mut self) -> Result<Filter, String> {
        let start = self.i;
        while self.i < self.b.len()
            && !matches!(self.b[self.i], b'=' | b'~' | b'<' | b'>' | b'(' | b')')
        {
            self.i += 1;
        }
        let attr = std::str::from_utf8(&self.b[start..self.i])
            .map_err(|e| e.to_string())?
            .trim()
            .to_string();
        if attr.is_empty() {
            return Err(format!("missing attribute at position {start}"));
        }
        let op = match self.b.get(self.i) {
            Some(b'~' | b'<' | b'>') => {
                let o = self.b[self.i];
                self.i += 1;
                self.eat(b'=')?;
                o
            }
            Some(b'=') => {
                self.i += 1;
                b'='
            }
            _ => return Err(format!("expected an operator at position {}", self.i)),
        };
        // Raw value up to ')', keeping '*' (unescaped) as the substring marker.
        let vstart = self.i;
        while self.i < self.b.len() && self.b[self.i] != b')' {
            self.i += 1;
        }
        let raw = &self.b[vstart..self.i];
        // Extensible match: attr ends with ':' (the ':' before '='), e.g. `uac:1.2.840.113556.1.4.803:`.
        // RFC 4515: [attr] [":dn"] [":" rule] ":=" value. Any other shape is Undefined.
        if attr.contains(':') {
            let Some(body) = attr.strip_suffix(':').filter(|_| op == b'=') else {
                return Ok(Filter::Undefined);
            };
            let mut parts = body.split(':');
            let a = parts.next().unwrap_or("");
            let mut rest: Vec<&str> = parts.collect();
            let dn = rest.first().is_some_and(|p| p.eq_ignore_ascii_case("dn"));
            if dn {
                rest.remove(0);
            }
            let ok = |p: &str| !p.is_empty() && !p.contains(char::is_whitespace);
            if rest.len() > 1 || !rest.iter().all(|p| ok(p)) || (!a.is_empty() && !ok(a)) {
                return Ok(Filter::Undefined);
            }
            return Ok(Filter::extensible(
                Some(a),
                rest.first().copied(),
                &unescape(raw)?,
                dn,
            ));
        }
        let pieces: Vec<String> = raw
            .split(|c| *c == b'*')
            .map(unescape)
            .collect::<Result<_, _>>()?;
        Ok(match op {
            b'>' => Filter::GreaterOrEqual(attr, unescape(raw)?),
            b'<' => Filter::LessOrEqual(attr, unescape(raw)?),
            b'~' => Filter::Equal(attr, unescape(raw)?),
            _ if raw == b"*" => Filter::Present(attr),
            _ if pieces.len() == 1 => Filter::Equal(attr, pieces[0].clone()),
            _ => {
                let n = pieces.len();
                Filter::Substring {
                    attr,
                    initial: Some(pieces[0].clone()).filter(|p| !p.is_empty()),
                    any: pieces[1..n - 1]
                        .iter()
                        .filter(|p| !p.is_empty())
                        .cloned()
                        .collect(),
                    last: Some(pieces[n - 1].clone()).filter(|p| !p.is_empty()),
                }
            }
        })
    }
}

/// RFC 4515 §3: `\XX` is a hex-escaped byte.
fn unescape(raw: &[u8]) -> Result<String, String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' {
            let hex = raw.get(i + 1..i + 3).ok_or("truncated escape")?;
            let s = std::str::from_utf8(hex).map_err(|e| e.to_string())?;
            out.push(u8::from_str_radix(s, 16).map_err(|_| format!("bad escape \\{s}"))?);
            i += 3;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alice() -> Entry {
        Entry::new("uid=alice,dc=x")
            .with("uid", &["alice"])
            .with("cn", &["Alice Santos"])
            .with("objectClass", &["inetOrgPerson"])
            .with("uidNumber", &["1001"])
    }

    #[test]
    fn evaluates_filters() {
        let e = alice();
        assert!(Filter::Equal("UID".into(), "ALICE".into()).matches(&e));
        assert!(Filter::Present("objectClass".into()).matches(&e));
        assert!(!Filter::Present("mail".into()).matches(&e));
        let sub = |i: Option<&str>, a: &[&str], l: Option<&str>| Filter::Substring {
            attr: "cn".into(),
            initial: i.map(Into::into),
            any: a.iter().map(|s| s.to_string()).collect(),
            last: l.map(Into::into),
        };
        assert!(sub(Some("ali"), &[], None).matches(&e));
        assert!(sub(None, &["ce s"], Some("tos")).matches(&e));
        assert!(!sub(Some("bob"), &[], None).matches(&e));
        assert!(Filter::GreaterOrEqual("uidNumber".into(), "999".into()).matches(&e));
        assert!(!Filter::LessOrEqual("uidNumber".into(), "999".into()).matches(&e));
        let and = Filter::And(vec![
            Filter::Equal("uid".into(), "alice".into()),
            Filter::Not(Box::new(Filter::Present("mail".into()))),
        ]);
        assert!(and.matches(&e));
        assert!(!Filter::Undefined.matches(&e));
    }

    #[test]
    fn undefined_is_three_valued() {
        let mut e = Entry::new("uid=alice,ou=people,dc=example,dc=org");
        e.set("uid", vec!["alice".into()]);
        let u = || Filter::Undefined;
        let t = || Filter::Equal("uid".into(), "alice".into());
        let f = || Filter::Equal("uid".into(), "bob".into());
        let not = |x: Filter| Filter::Not(Box::new(x));
        // NOT of Undefined is Undefined, so it matches nothing (it matched everything before).
        assert!(!not(u()).matches(&e));
        assert!(!not(not(u())).matches(&e));
        assert!(!Filter::And(vec![t(), u()]).matches(&e));
        assert!(!not(Filter::And(vec![t(), u()])).matches(&e));
        // AND with a FALSE operand is FALSE whatever else it holds, so its NOT is TRUE.
        assert!(not(Filter::And(vec![f(), u()])).matches(&e));
        assert!(not(Filter::And(vec![u(), f()])).matches(&e));
        // OR with a TRUE operand is TRUE; with only FALSE and Undefined it is Undefined.
        assert!(Filter::Or(vec![u(), t()]).matches(&e));
        assert!(!Filter::Or(vec![u(), f()]).matches(&e));
        assert!(!not(Filter::Or(vec![u(), f()])).matches(&e));
        // Empty AND is TRUE and empty OR is FALSE (RFC 4526), unchanged.
        assert!(Filter::And(vec![]).matches(&e));
        assert!(!Filter::Or(vec![]).matches(&e));
        assert!(not(Filter::Or(vec![])).matches(&e));
        // NOT of an extensible rule Talaan does not know is Undefined: it matches nothing.
        assert!(!parse("(!(cn:1.2.3.4:=x))").unwrap().matches(&e));
    }

    #[test]
    fn ad_bitwise_rules() {
        let mut on = Entry::new("uid=a,dc=x");
        on.set("userAccountControl", vec!["512".into()]);
        let mut off = Entry::new("uid=b,dc=x");
        off.set("userAccountControl", vec!["514".into()]);
        let none = Entry::new("uid=c,dc=x");
        let mut neg = Entry::new("uid=d,dc=x");
        neg.set("userAccountControl", vec!["-2".into()]);
        let enabled = parse("(!(userAccountControl:1.2.840.113556.1.4.803:=2))").unwrap();
        assert!(enabled.matches(&on));
        assert!(!enabled.matches(&off));
        // Absent attribute: the bit test is FALSE, so "enabled" is TRUE (RFC 4511 §4.5.1.7.7).
        assert!(enabled.matches(&none));
        assert!(!enabled.matches(&neg));
        let any = parse("(userAccountControl:1.2.840.113556.1.4.804:=6)").unwrap();
        assert!(any.matches(&off) && !any.matches(&on));
        let all = parse("(userAccountControl:1.2.840.113556.1.4.803:=514)").unwrap();
        assert!(all.matches(&off) && !all.matches(&on));
        // Not an integer, :dn:, no attribute, an unknown rule, two rules, a space, or another
        // operator than ':=': Undefined.
        for f in [
            "(userAccountControl:1.2.840.113556.1.4.803:=x)",
            "(userAccountControl:1.2.840.113556.1.4.803:=)",
            "(userAccountControl:dn:1.2.840.113556.1.4.803:=2)",
            "(userAccountControl:dn:=2)",
            "(:1.2.840.113556.1.4.803:=2)",
            "(cn:caseExactMatch:=x)",
            "(uac:1.2.840.113556.1.4.803:1.2.840.113556.1.4.804:=2)",
            "(uac :1.2.840.113556.1.4.803:=2)",
            "(uac:1.2.840.113556.1.4.803:>=2)",
            "(uac:1.2.840.113556.1.4.803:~=2)",
            "(uac:1.2.840.113556.1.4.803=2)",
        ] {
            assert_eq!(parse(f).unwrap(), Filter::Undefined, "{f}");
        }
        // No rule: equality with the attribute's own rule.
        assert_eq!(
            parse("(cn:=x)").unwrap(),
            Filter::Equal("cn".into(), "x".into())
        );
        assert!(parse("(userAccountControl:=514)").unwrap().matches(&off));
        // An escaped digit, a mixed-case name, and use inside AND/OR.
        let esc = parse(r"(USERACCOUNTCONTROL:1.2.840.113556.1.4.803:=\32)").unwrap();
        assert!(esc.matches(&off) && !esc.matches(&on));
        let both =
            parse("(&(userAccountControl=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))")
                .unwrap();
        assert!(both.matches(&on) && !both.matches(&off) && !both.matches(&none));
        // Multi-valued, spaces, values above 32 bits, and a value that is not an integer.
        let mut multi = Entry::new("uid=e,dc=x");
        multi.set("userAccountControl", vec!["x".into(), " 514 ".into()]);
        assert!(all.matches(&multi));
        // Outside 32 bits: not a flag word. A value is Undefined, so neither the test nor its NOT
        // matches (a corrupt flag word never counts as enabled); a mask makes the filter Undefined.
        let mut big = Entry::new("uid=f,dc=x");
        big.set("userAccountControl", vec!["4294967298".into()]);
        assert!(!enabled.matches(&big));
        assert!(!all.matches(&big));
        let mut junk = Entry::new("uid=g,dc=x");
        junk.set("userAccountControl", vec!["junk".into()]);
        assert!(!enabled.matches(&junk) && !all.matches(&junk));
        assert_eq!(
            parse("(userAccountControl:1.2.840.113556.1.4.803:=4294967296)").unwrap(),
            Filter::Undefined
        );
        // -2 and 4294967294 are the same 32 bits, as stored value and as mask.
        let mut unsigned = Entry::new("uid=h,dc=x");
        unsigned.set("userAccountControl", vec!["4294967294".into()]);
        let mut minus_one = Entry::new("uid=i,dc=x");
        minus_one.set("userAccountControl", vec!["-1".into()]);
        for m in ["-2", "4294967294"] {
            let f = parse(&format!("(userAccountControl:1.2.840.113556.1.4.803:={m})")).unwrap();
            assert!(
                f.matches(&neg) && f.matches(&unsigned) && f.matches(&minus_one),
                "{m}"
            );
            assert!(!f.matches(&off), "{m}");
        }
        // Zero mask: every integer has all of no bits, and none of them.
        let zero_all = parse("(userAccountControl:1.2.840.113556.1.4.803:=0)").unwrap();
        let zero_any = parse("(userAccountControl:1.2.840.113556.1.4.804:=0)").unwrap();
        assert!(zero_all.matches(&on) && !zero_any.matches(&on));
        // A negative mask is two's complement, as a stored negative value is.
        let neg_mask = parse("(userAccountControl:1.2.840.113556.1.4.803:=-2)").unwrap();
        assert!(neg_mask.matches(&neg) && !neg_mask.matches(&off));
        assert!(enabled.mentions("useraccountcontrol"));
    }

    #[test]
    fn parses_rfc4515_strings() {
        assert_eq!(
            parse("(uid=juan)").unwrap(),
            Filter::Equal("uid".into(), "juan".into())
        );
        assert_eq!(parse("(mail=*)").unwrap(), Filter::Present("mail".into()));
        assert_eq!(
            parse(r"(cn=a\2ab)").unwrap(),
            Filter::Equal("cn".into(), "a*b".into())
        );
        assert_eq!(
            parse("(cn=jo*n*dc)").unwrap(),
            Filter::Substring {
                attr: "cn".into(),
                initial: Some("jo".into()),
                any: vec!["n".into()],
                last: Some("dc".into())
            }
        );
        assert_eq!(
            parse("(&(objectClass=person)(!(uidNumber>=1000)))").unwrap(),
            Filter::And(vec![
                Filter::Equal("objectClass".into(), "person".into()),
                Filter::Not(Box::new(Filter::GreaterOrEqual(
                    "uidNumber".into(),
                    "1000".into()
                ))),
            ])
        );
        assert_eq!(parse("(cn:caseExactMatch:=x)").unwrap(), Filter::Undefined);
        for bad in [
            "uid=juan",
            "(uid=juan",
            "()",
            "(=x)",
            "(uid=a)(b=c)",
            r"(cn=\zz)",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn unreadable_assertions_are_undefined_even_under_not() {
        let e = alice();
        let bare = Entry::new("uid=b,dc=x").with("uid", &["b"]);
        for s in ["(uidNumber=abc)", "(!(uidNumber=abc))"] {
            assert_eq!(parse(s).unwrap().eval(&e), None, "{s}");
        }
        // An out-of-range date is Undefined whether or not the entry holds the attribute, so NOT
        // cannot turn it into a match.
        let not_after = parse("(!(createTimestamp>=20261305120000Z))").unwrap();
        assert!(!not_after.matches(&bare));
        let stamped = bare.clone().with("createTimestamp", &["20261205120000Z"]);
        assert!(!not_after.matches(&stamped));
    }

    #[test]
    fn ordering_on_integer_and_time_through_filters() {
        let e = alice().with("createTimestamp", &["20261205120000Z"]);
        assert!(parse("(uidNumber>=1000)").unwrap().matches(&e));
        assert!(parse("(uidNumber<=1001)").unwrap().matches(&e));
        assert!(!parse("(uidNumber<=1000)").unwrap().matches(&e));
        // Integers order numerically, not as text: "9" is below "1001".
        let numeric = Entry::new("uid=n,dc=x").with("uidNumber", &["9"]);
        assert!(!parse("(uidNumber>=1001)").unwrap().matches(&numeric));
        assert!(
            parse("(createTimestamp>=20261205120000Z)")
                .unwrap()
                .matches(&e)
        );
        assert!(
            parse("(createTimestamp<=20261205120000Z)")
                .unwrap()
                .matches(&e)
        );
        assert!(
            !parse("(createTimestamp>=20261205120001Z)")
                .unwrap()
                .matches(&e)
        );
        assert!(
            parse("(!(createTimestamp>=20261205120001Z))")
                .unwrap()
                .matches(&e)
        );
    }

    #[test]
    fn substrings_are_undefined_on_non_text_rules() {
        let e = alice().with("uidNumber", &["+1000"]);
        assert_eq!(parse("(uidNumber=1*)").unwrap().eval(&e), None);
        assert!(parse("(cn=Ali*)").unwrap().matches(&e));
    }

    #[test]
    fn write_path_stays_exact_while_filters_match_by_rule() {
        let e = alice();
        // `01001` is the same integer as the stored 1001: the rule matches it, the exact check does not.
        assert!(!e.has_value("uidNumber", "01001"));
        assert!(e.has_matching_value("uidNumber", "01001"));
        assert!(parse("(uidNumber=01001)").unwrap().matches(&e));
        // The write-path guard is `has_value`; `has_matching_value` is what compare and filters use.
        assert!(!e.has_matching_value("uidNumber", "abc"));
    }

    #[test]
    fn ad_integer_attributes_match_and_order_by_value() {
        let uac = |v: &str| Entry::new("cn=u,dc=x").with("userAccountControl", &[v]);
        let e = uac("512");
        assert!(parse("(userAccountControl=0512)").unwrap().matches(&e));
        assert!(parse("(userAccountControl=512)").unwrap().matches(&e));
        assert!(!parse("(userAccountControl=513)").unwrap().matches(&e));
        assert!(parse("(userAccountControl>=511)").unwrap().matches(&e));
        assert!(!parse("(userAccountControl>=513)").unwrap().matches(&e));
        assert!(parse("(userAccountControl<=0513)").unwrap().matches(&e));
        // Numeric, not text: "9" is below "10", and a negative value is below zero.
        assert!(
            !parse("(userAccountControl>=10)")
                .unwrap()
                .matches(&uac("9"))
        );
        assert!(
            parse("(userAccountControl<=-1)")
                .unwrap()
                .matches(&uac("-2"))
        );
        assert!(
            !parse("(userAccountControl>=-1)")
                .unwrap()
                .matches(&uac("-2"))
        );
        assert!(
            parse("(userAccountControl=-02)")
                .unwrap()
                .matches(&uac("-2"))
        );
        // Not an integer, and `-0` (RFC 4517: zero has no sign): Undefined, so NOT of them matches nothing.
        for bad in ["abc", "-0", "1x"] {
            let f = parse(&format!("(userAccountControl={bad})")).unwrap();
            assert_eq!(f.eval(&e), None, "{bad}");
            assert!(
                !parse(&format!("(!(userAccountControl={bad}))"))
                    .unwrap()
                    .matches(&e)
            );
            let o = parse(&format!("(userAccountControl>={bad})")).unwrap();
            assert_eq!(o.eval(&e), None, "{bad}");
        }
        // A stored `-0` never matches, as the write path would now refuse it.
        assert!(!parse("(userAccountControl=0)").unwrap().matches(&uac("-0")));
    }

    #[test]
    fn unique_member_matches_by_dn_through_filters() {
        let e = Entry::new("cn=g,dc=x").with("uniqueMember", &["uid=a,dc=x"]);
        assert!(parse("(uniqueMember=UID=A,DC=X)").unwrap().matches(&e));
        assert!(!parse("(uniqueMember=uid=b,dc=x)").unwrap().matches(&e));
    }

    #[test]
    fn unreadable_flag_values_are_undefined_under_bits_and_not() {
        let ent = |vals: &[&str]| Entry::new("uid=r,dc=x").with("userAccountControl", vals);
        let and = parse("(userAccountControl:1.2.840.113556.1.4.803:=2)").unwrap();
        let or = parse("(userAccountControl:1.2.840.113556.1.4.804:=2)").unwrap();
        let not_and = parse("(!(userAccountControl:1.2.840.113556.1.4.803:=2))").unwrap();
        let not_or = parse("(!(userAccountControl:1.2.840.113556.1.4.804:=2))").unwrap();
        // (a) and (b): a single unreadable value, junk or out of 32 bits, is Undefined; NOT too.
        for v in ["abc", "4294967296"] {
            let e = ent(&[v]);
            for f in [&and, &or, &not_and, &not_or] {
                assert!(!f.matches(&e), "{v}");
            }
        }
        // (c): one value matches (514 has bit 2), so TRUE despite the unreadable value.
        let c = ent(&["514", "abc"]);
        assert!(and.matches(&c) && or.matches(&c));
        assert!(!not_and.matches(&c) && !not_or.matches(&c));
        // (d): no readable value matches, so Undefined: neither the test nor its NOT.
        let d = ent(&["512", "abc"]);
        assert!(!and.matches(&d) && !or.matches(&d));
        assert!(!not_and.matches(&d) && !not_or.matches(&d));
        // (e): no rule is equality with the attribute's matching rule, not a bit test.
        let eq = parse("(userAccountControl:=512)").unwrap();
        assert!(eq.matches(&ent(&["512"])));
        assert!(!eq.matches(&ent(&["513"])));
    }
}
