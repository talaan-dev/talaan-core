//! Matching rules (RFC 4517, RFC 4518): one canonical form per value, shared by filter equality,
//! ordering and substrings, compare, and the store's index keys. Pure; no I/O.
//!
//! Stored values are not rewritten. Canonical forms are derived when a value is read or indexed.
//! `dn::normalize` is not a matching rule: it stays the key for entries, ACLs and groups.

use super::dn::{escape_value, split_rdns};
use super::entry::{base_name, is_binary};
use super::schema::{self, Syntax};
use super::subschema::ATTRIBUTE_TYPES;
use std::cmp::Ordering;

/// The value model of a matching rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// caseIgnoreMatch. caseIgnoreIA5Match uses it too (deviation: see `canonical`).
    CaseIgnore,
    /// caseExactMatch: spaces are insignificant, case is not folded.
    CaseExact,
    /// distinguishedNameMatch.
    Dn,
    /// uniqueMemberMatch: a DN and an optional `#'bits'B`, which must be present on both sides or absent on both.
    UniqueMember,
    /// integerMatch and integerOrderingMatch.
    Integer,
    /// generalizedTimeMatch and generalizedTimeOrderingMatch.
    Time,
    /// octetStringMatch: exact bytes.
    Octets,
}

impl Rule {
    /// The rule named by an EQUALITY name. Rules with no value model here (telephoneNumberMatch,
    /// objectIdentifierMatch, ...) keep the text rule they had before.
    pub fn from_equality(name: &str) -> Rule {
        match name {
            "caseExactMatch" => Rule::CaseExact,
            "distinguishedNameMatch" => Rule::Dn,
            "uniqueMemberMatch" => Rule::UniqueMember,
            "integerMatch" => Rule::Integer,
            "generalizedTimeMatch" => Rule::Time,
            "octetStringMatch" => Rule::Octets,
            _ => Rule::CaseIgnore,
        }
    }

    /// Text rules compare strings after RFC 4518 space handling; the substring rules apply to them.
    pub fn is_text(self) -> bool {
        matches!(self, Rule::CaseIgnore | Rule::CaseExact)
    }

    /// The canonical form of a value, or `None` when the value is not valid for the rule. A stored
    /// invalid value never matches; an asserted invalid value is Undefined (see `filter`).
    ///
    /// shortcut: caseIgnoreIA5Match is caseIgnoreMatch here, and non-ASCII values are accepted. The
    /// write path does not check IA5 today, so refusing them would hide stored mail addresses.
    pub fn canonical(self, raw: &str) -> Option<String> {
        match self {
            Rule::CaseIgnore => Some(spaced(&fold(raw))),
            Rule::CaseExact => Some(spaced(raw)),
            Rule::Dn => dn_key(raw),
            Rule::UniqueMember => unique_member_key(raw),
            Rule::Integer => integer(raw),
            Rule::Time => time(raw),
            Rule::Octets => Some(raw.to_string()),
        }
    }

    /// The order of two canonical forms of this rule, or `None` when they do not order.
    fn cmp_canonical(self, a: &str, b: &str) -> Option<Ordering> {
        match self {
            Rule::Integer => Some(cmp_integer(a, b)),
            Rule::Time => cmp_time(a, b),
            _ => None,
        }
    }

    /// The prefix a canonical value must start with for an initial substring, or `None` when the
    /// rule has no substring form (then the index is not used).
    pub fn initial_prefix(self, initial: &str) -> Option<String> {
        self.is_text()
            .then(|| piece(initial, Piece::Initial, self != Rule::CaseExact))
    }
}

/// The rule that orders values of `attr`. `None` keeps the legacy order (`order` in `filter`):
/// integers when both sides parse, else lower-case text (RFC 4511 4.5.1.7; decision 2).
pub fn ordering_rule(attr: &str) -> Option<Rule> {
    match rules_for(attr) {
        r @ (Rule::Integer | Rule::Time) => Some(r),
        _ => None,
    }
}

/// The matching rule for `attr`, from the attribute table. Unknown attributes are free text.
pub fn rules_for(attr: &str) -> Rule {
    let name = base_name(attr);
    if let Some(eq) = ATTRIBUTE_TYPES
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(name) || a.oid == name)
        .and_then(|a| a.equality)
    {
        return Rule::from_equality(eq);
    }
    if is_binary(attr) {
        return Rule::Octets;
    }
    match schema::syntax_of(name) {
        Some(Syntax::Dn) => Rule::Dn,
        Some(Syntax::Integer) => Rule::Integer,
        Some(Syntax::GeneralizedTime) => Rule::Time,
        _ => Rule::CaseIgnore,
    }
}

/// The ORDERING rule to advertise next to an EQUALITY rule, if this server orders by it.
pub fn ordering_name(equality: &str) -> Option<&'static str> {
    match equality {
        "integerMatch" => Some("integerOrderingMatch"),
        "generalizedTimeMatch" => Some("generalizedTimeOrderingMatch"),
        _ => None,
    }
}

/// The SUBSTR rule to advertise next to an EQUALITY rule, if this server matches substrings by it.
pub fn substr_name(equality: &str) -> Option<&'static str> {
    match equality {
        "caseIgnoreMatch" => Some("caseIgnoreSubstringsMatch"),
        "caseIgnoreIA5Match" => Some("caseIgnoreIA5SubstringsMatch"),
        _ => None,
    }
}

/// Whether `value` matches the substring assertion (`initial*any*last`). Pieces are prepared as
/// RFC 4518 2.6.1 says for substring values, and the value as for attribute values. The index
/// prefix (`Rule::initial_prefix`) uses the same preparation.
pub fn substring(
    rule: Rule,
    value: &str,
    initial: Option<&str>,
    any: &[String],
    last: Option<&str>,
) -> bool {
    let fold_case = rule != Rule::CaseExact;
    let v = spaced(&if fold_case {
        fold(value)
    } else {
        value.to_string()
    });
    let mut rest = v.as_str();
    if let Some(i) = initial {
        match rest.strip_prefix(piece(i, Piece::Initial, fold_case).as_str()) {
            Some(r) => rest = r,
            None => return false,
        }
    }
    for a in any {
        let p = piece(a, Piece::Any, fold_case);
        match rest.find(&p) {
            Some(k) => rest = &rest[k + p.len()..],
            None => return false,
        }
    }
    last.is_none_or(|l| rest.ends_with(&piece(l, Piece::Final, fold_case)))
}

/// Compare two raw values under `rule`: `None` when either is invalid or the rule has no order.
pub fn compare(rule: Rule, a: &str, b: &str) -> Option<Ordering> {
    rule.cmp_canonical(&rule.canonical(a)?, &rule.canonical(b)?)
}

#[derive(Clone, Copy, PartialEq)]
enum Piece {
    Initial,
    Any,
    Final,
}

/// Per-character lowercase; final sigma is folded to sigma, so `ΟΔΟΣ` and `οδος` agree.
fn fold(s: &str) -> String {
    s.chars()
        .flat_map(char::to_lowercase)
        .map(|c| if c == 'ς' { 'σ' } else { c })
        .collect()
}

/// RFC 4518 2.6.1 for attribute values: one leading and one trailing SPACE, inner runs of two.
/// A value with no non-space character becomes two SPACEs.
fn spaced(s: &str) -> String {
    let words: Vec<&str> = s.split(' ').filter(|w| !w.is_empty()).collect();
    if words.is_empty() {
        return "  ".to_string();
    }
    format!(" {} ", words.join("  "))
}

/// RFC 4518 2.6.1 for substring values. Initial pieces start with a SPACE, final pieces end with
/// one, and an any piece gets one at a boundary that is a SPACE. Inner runs become two SPACEs, as
/// in the values, so that `(cn=a * b)` finds the two SPACEs of `a  b`.
fn piece(s: &str, at: Piece, fold_case: bool) -> String {
    let s = if fold_case { fold(s) } else { s.to_string() };
    let words: Vec<&str> = s.split(' ').filter(|w| !w.is_empty()).collect();
    if words.is_empty() {
        return " ".to_string();
    }
    let lead = at == Piece::Initial || s.starts_with(' ');
    let trail = at == Piece::Final || s.ends_with(' ');
    format!(
        "{}{}{}",
        if lead { " " } else { "" },
        words.join("  "),
        if trail { " " } else { "" }
    )
}

/// Integer (RFC 4517 3.3.16): optional sign and digits, surrounding spaces allowed as the schema
/// check allows them. Leading zeros and a leading `+` are accepted on input (as before) and not
/// kept. Zero has no sign, so `-0` and `-00` are not integers. Stored without leading zeros, so
/// there is no overflow.
fn integer(raw: &str) -> Option<String> {
    let s = raw.trim();
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let d = digits.trim_start_matches('0');
    if d.is_empty() {
        return (!neg).then(|| "0".to_string());
    }
    Some(if neg { format!("-{d}") } else { d.to_string() })
}

fn cmp_integer(a: &str, b: &str) -> Ordering {
    fn split(s: &str) -> (bool, &str) {
        match s.strip_prefix('-') {
            Some(d) => (true, d),
            None => (false, s),
        }
    }
    match (split(a), split(b)) {
        ((false, x), (false, y)) => x.len().cmp(&y.len()).then_with(|| x.cmp(y)),
        ((true, x), (true, y)) => y.len().cmp(&x.len()).then_with(|| y.cmp(x)),
        ((false, _), (true, _)) => Ordering::Greater,
        ((true, _), (false, _)) => Ordering::Less,
    }
}

/// GeneralizedTime (RFC 4517 3.3.13) as UTC: `YYYYMMDDHH[MM[SS]][.fff]` then `Z` or `±hh[mm]`.
/// The canonical form is `YYYYMMDDHHMMSS[.fff]Z`, trailing zeros of the fraction removed.
/// Fractions are of the smallest unit present (an hour, a minute or a second). A date that is
/// out of range is kept as `?` plus the text, so it still matches itself and never orders.
fn time(raw: &str) -> Option<String> {
    let digits = raw.bytes().take_while(u8::is_ascii_digit).count();
    if !matches!(digits, 10 | 12 | 14) {
        return None;
    }
    let (head, rest) = raw.split_at(digits);
    let (frac, zone) = match rest.strip_prefix(['.', ',']) {
        Some(r) => {
            let n = r.bytes().take_while(u8::is_ascii_digit).count();
            (&r[..n], &r[n..])
        }
        None => ("", rest),
    };
    let zb = zone.as_bytes();
    let offset = if zone == "Z" {
        0
    } else if matches!(zb.first(), Some(b'+' | b'-'))
        && matches!(zb.len(), 3 | 5)
        && zb[1..].iter().all(u8::is_ascii_digit)
    {
        let num = |s: &str| s.parse::<i64>().unwrap_or(0);
        let hh = num(&zone[1..3]);
        let mm = if zb.len() == 5 { num(&zone[3..5]) } else { 0 };
        let secs = hh * 3600 + mm * 60;
        if zb[0] == b'-' { -secs } else { secs }
    } else {
        return None;
    };
    let num = |r: std::ops::Range<usize>| head[r].parse::<i64>().unwrap_or(0);
    let (y, mo, d) = (num(0..4), num(4..6), num(6..8));
    let (h, mi) = (num(8..10), if digits >= 12 { num(10..12) } else { 0 });
    let s = if digits == 14 { num(12..14) } else { 0 };
    if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 || s > 60 {
        return Some(format!("?{raw}"));
    }
    let unit = match digits {
        10 => 3600,
        12 => 60,
        _ => 1,
    };
    let (carry, frac) = scaled_fraction(frac, unit);
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s - offset + carry;
    // The UTC year must be 0000..=9999: outside that, the text would not print or order as four digits.
    if !(days_from_civil(0, 1, 1) * 86_400..days_from_civil(10_000, 1, 1) * 86_400).contains(&secs)
    {
        return Some(format!("?{raw}"));
    }
    let base = civil_string(secs);
    let frac = frac.trim_end_matches('0');
    // Written back as the UTC form `…Z`, so the canonical form is itself a valid time.
    Some(if frac.is_empty() {
        format!("{base}Z")
    } else {
        format!("{base}.{frac}Z")
    })
}

/// `f / 10^len × unit` as an exact decimal: the whole part (at most `unit`) and the fraction digits.
fn scaled_fraction(f: &str, unit: i64) -> (i64, String) {
    let n = f.len();
    let mut little = Vec::with_capacity(n + 4);
    let mut carry = 0;
    for b in f.bytes().rev() {
        let v = i64::from(b - b'0') * unit + carry;
        little.push(b'0' + (v % 10) as u8);
        carry = v / 10;
    }
    while carry > 0 {
        little.push(b'0' + (carry % 10) as u8);
        carry /= 10;
    }
    let whole = little[n.min(little.len())..]
        .iter()
        .rev()
        .fold(0, |acc, &d| acc * 10 + i64::from(d - b'0'));
    let frac = (0..n)
        .rev()
        .map(|i| char::from(little.get(i).copied().unwrap_or(b'0')))
        .collect();
    (whole, frac)
}

fn cmp_time(a: &str, b: &str) -> Option<Ordering> {
    if a.starts_with('?') || b.starts_with('?') {
        return None;
    }
    let (a, b) = (a.strip_suffix('Z')?, b.strip_suffix('Z')?);
    let (ab, af) = a.split_once('.').unwrap_or((a, ""));
    let (bb, bf) = b.split_once('.').unwrap_or((b, ""));
    let n = af.len().max(bf.len());
    // A shorter fraction is padded with zeros: `.25` sorts before `.5`.
    let pad = |f: &str, i: usize| f.as_bytes().get(i).copied().unwrap_or(b'0');
    Some(
        ab.cmp(bb)
            .then_with(|| (0..n).map(|i| pad(af, i)).cmp((0..n).map(|i| pad(bf, i)))),
    )
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        _ => 28,
    }
}

/// Days since 1970-01-01 (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_string(secs: i64) -> String {
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let rem = secs.rem_euclid(86_400);
    format!(
        "{y:04}{m:02}{d:02}{:02}{:02}{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// `NameAndOptionalUID` (RFC 4517 3.3.21): a DN, then optionally `#'bits'B`. The bits are kept
/// and must match when present on both sides.
fn unique_member_key(raw: &str) -> Option<String> {
    if let Some(p) = raw.rfind("#'").filter(|&p| p > 0) {
        let bits = raw[p + 2..]
            .strip_suffix("'B")
            .filter(|b| !b.is_empty() && b.bytes().all(|c| c == b'0' || c == b'1'));
        if let (Some(bits), Some(dn)) = (bits, dn_key(&raw[..p])) {
            return Some(format!("{dn}#'{bits}'B"));
        }
    }
    dn_key(raw)
}

/// Trims the spaces around an RDN value, but not a space that is escaped (`a\ ` keeps its space).
fn trim_value(v: &str) -> &str {
    let v = v.trim_start_matches(' ');
    let mut end = v.len();
    while end > 0 && v.as_bytes()[end - 1] == b' ' {
        let backslashes = v[..end - 1]
            .bytes()
            .rev()
            .take_while(|&b| b == b'\\')
            .count();
        if backslashes % 2 == 1 {
            break;
        }
        end -= 1;
    }
    &v[..end]
}

/// The DN canonical form, for matching only (design 2.2.3). Attribute names are lower-cased,
/// RDN values are unescaped and folded by their attribute's rule, multi-valued RDNs are sorted,
/// and the result is escaped again. Accepts every string `dn::normalize` accepts.
pub fn dn_key(raw: &str) -> Option<String> {
    let dn = raw.trim();
    if dn.is_empty() {
        return Some(String::new());
    }
    let mut rdns = Vec::new();
    for rdn in split_rdns(dn) {
        let parts = split_unescaped(rdn, '+');
        // A `+` without `=` after it is not a multi-valued RDN: keep the whole RDN, as normalize does.
        let parts = if parts.iter().all(|p| p.contains('=')) {
            parts
        } else {
            vec![rdn]
        };
        let mut comps = Vec::with_capacity(parts.len());
        for part in parts {
            let (attr, value) = part.split_once('=')?;
            let (attr, value) = (attr.trim().to_ascii_lowercase(), trim_value(value));
            if attr.is_empty() || value.is_empty() {
                return None;
            }
            let value = unescape(value);
            let canon = rules_for(&attr).canonical(&value).unwrap_or(value);
            comps.push(format!("{attr}={}", escape_value(&canon)));
        }
        comps.sort();
        rdns.push(comps.join("+"));
    }
    Some(rdns.join(","))
}

/// Split on `sep` where it is not escaped with a backslash.
fn split_unescaped(s: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut escaped) = (0, false);
    for (i, c) in s.char_indices() {
        match c {
            '\\' if !escaped => escaped = true,
            c if c == sep && !escaped => {
                out.push(&s[start..i]);
                start = i + c.len_utf8();
            }
            _ => escaped = false,
        }
    }
    out.push(&s[start..]);
    out
}

/// RFC 4514 2.4: `\` before a special character or a space, or `\XX` hex. Anything else keeps its
/// backslash, so every string normalize accepts also unescapes.
fn unescape(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            if i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("00");
                out.push(u8::from_str_radix(hex, 16).unwrap_or(0));
                i += 3;
                continue;
            }
            if b",+\"\\<>;= #".contains(&b[i + 1]) {
                out.push(b[i + 1]);
                i += 2;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering::{Equal, Greater, Less};

    fn eq(rule: Rule, a: &str, b: &str) -> bool {
        rule.canonical(a).is_some() && rule.canonical(a) == rule.canonical(b)
    }

    #[test]
    fn integer_padding_signs_and_order() {
        assert!(eq(Rule::Integer, "01000", "1000"));
        assert!(eq(Rule::Integer, " 1000", "1000"));
        assert!(eq(Rule::Integer, "+1000", "1000"));
        assert!(!eq(Rule::Integer, "-0", "0"));
        assert_eq!(Rule::Integer.canonical("-00"), None);
        assert_eq!(Rule::Integer.canonical("0"), Some("0".to_string()));
        assert_eq!(compare(Rule::Integer, "9", "10"), Some(Less));
        assert_eq!(compare(Rule::Integer, " 5", "-7"), Some(Greater));
        let big = "1234567890123456789012345";
        assert_eq!(compare(Rule::Integer, big, "9"), Some(Greater));
        assert_eq!(
            compare(Rule::Integer, "-1234567890123456789012345", "-9"),
            Some(Less)
        );
        assert_eq!(Rule::Integer.canonical("12a"), None);
        assert_eq!(Rule::Integer.canonical(""), None);
        assert_eq!(Rule::Integer.canonical("-"), None);
    }

    #[test]
    fn ad_integer_attributes_use_the_integer_rule() {
        for name in [
            "userAccountControl",
            "USERACCOUNTCONTROL",
            "primaryGroupID",
            "sAMAccountType",
            "groupType",
        ] {
            assert_eq!(rules_for(name), Rule::Integer, "{name}");
        }
        assert_eq!(ordering_rule("userAccountControl"), Some(Rule::Integer));
        assert!(eq(rules_for("userAccountControl"), "0512", "512"));
        assert!(eq(rules_for("primaryGroupID"), "-0002", "-2"));
        assert_eq!(
            compare(rules_for("userAccountControl"), "-2", "-1"),
            Some(Less)
        );
        assert_eq!(
            compare(rules_for("userAccountControl"), "9", "10"),
            Some(Less)
        );
        assert_eq!(compare(rules_for("userAccountControl"), "abc", "1"), None);
    }

    #[test]
    fn generalized_time_equality_and_order() {
        assert!(eq(Rule::Time, "20261205120000Z", "20261205120000.000Z"));
        assert!(eq(Rule::Time, "20261205130000+0100", "20261205120000Z"));
        assert!(eq(Rule::Time, "2026120512Z", "202612051200Z"));
        assert!(eq(Rule::Time, "2026120512.5Z", "20261205123000Z"));
        assert!(eq(Rule::Time, "202612051200.5Z", "20261205120030Z"));
        assert!(compare(Rule::Time, ".25", ".5").is_none());
        assert_eq!(
            compare(Rule::Time, "20261205120000.25Z", "20261205120000.5Z"),
            Some(Less)
        );
        assert_eq!(
            compare(Rule::Time, "20261205120000.5Z", "20261205120000Z"),
            Some(Greater)
        );
        assert_eq!(
            compare(Rule::Time, "20261205120000.5Z", "20261205120000.50Z"),
            Some(Equal)
        );
        assert_eq!(
            compare(Rule::Time, "20261205130000+0100", "20261205120000Z"),
            Some(Equal)
        );
        assert_eq!(Rule::Time.canonical("2026"), None);
        assert_eq!(Rule::Time.canonical("20261205120000"), None);
        // UTC year 0000..=9999 only: 0000-01-01 +0100 is year -1 in UTC, so it keeps the `?` form.
        let in_range = Rule::Time.canonical("000001010000Z").unwrap();
        assert_eq!(
            Rule::Time.canonical(&in_range).as_deref(),
            Some(in_range.as_str())
        );
        assert!(
            Rule::Time
                .canonical("000001010000+0100")
                .unwrap()
                .starts_with('?')
        );
    }

    #[test]
    fn dn_key_vectors() {
        let k = |s: &str| dn_key(s).unwrap();
        assert_eq!(k("cn=a, o=x"), k("cn=a,o=x"));
        assert_eq!(k("CN=A,O=X"), k("cn=a,o=x"));
        assert_eq!(k(r"cn=a\2Cb"), k(r"cn=a\,b"));
        // An escaped trailing space is part of the value; an unescaped one is trimmed.
        assert_eq!(k(r"cn=a\ ,o=x"), k("cn=a,o=x"));
        assert_eq!(k("cn=a ,o=x"), k("cn=a,o=x"));
        assert_eq!(trim_value(r"a\\ "), r"a\\");
        assert_eq!(k("cn=a+sn=b"), k("sn=b+cn=a"));
        assert_ne!(k("cn=a,o=x"), k("cn=a,o=y"));
        assert_eq!(dn_key("").as_deref(), Some(""));
        assert_eq!(dn_key("cn=,dc=x"), None);
        assert_eq!(dn_key("nonsense"), None);
    }

    #[test]
    fn unique_member_keeps_the_bit_suffix_on_both_sides() {
        let u = |s: &str| Rule::UniqueMember.canonical(s);
        assert!(u("cn=a,o=x#'0101'B").is_some());
        assert!(eq(
            Rule::UniqueMember,
            "cn=a,o=x#'0101'B",
            "CN=A, O=X#'0101'B"
        ));
        assert!(!eq(Rule::UniqueMember, "cn=a,o=x#'0101'B", "cn=a,o=x"));
        assert!(!eq(
            Rule::UniqueMember,
            "cn=a,o=x#'0101'B",
            "cn=a,o=x#'0100'B"
        ));
        assert!(eq(Rule::UniqueMember, "cn=a,o=x", "cn=A,o=X"));
    }

    #[test]
    fn case_folding_and_spaces() {
        assert!(eq(Rule::CaseIgnore, "John  Smith", "john smith"));
        assert!(eq(Rule::CaseIgnore, "Ärger", "ärger"));
        assert!(eq(Rule::CaseIgnore, "ΟΔΟΣ", "οδος"));
        assert!(!eq(Rule::CaseExact, "Ärger", "ärger"));
        assert!(eq(Rule::CaseExact, "John  Smith", "John Smith"));
        assert!(eq(Rule::CaseIgnore, "  x  ", "x"));
        assert!(eq(Rule::CaseIgnore, "", "   "));
    }

    fn sub(rule: Rule, v: &str, i: Option<&str>, any: &[&str], last: Option<&str>) -> bool {
        let any: Vec<String> = any.iter().map(|s| s.to_string()).collect();
        substring(rule, v, i, &any, last)
    }

    #[test]
    fn substrings_follow_rfc_4518_space_rules() {
        let c = Rule::CaseIgnore;
        assert!(!sub(c, "johnny", Some("john "), &[], None));
        assert!(sub(c, "John Smith", Some("john "), &[], None));
        assert!(sub(c, "John Smith", None, &[], Some("smith ")));
        assert!(sub(c, "John Smith", Some(" john"), &[], None));
        assert!(sub(c, "a b", Some("a "), &[], Some(" b")));
        assert!(sub(c, "John Smith", None, &["n s"], None));
        assert!(sub(c, "Ärger", Some("ä"), &[], None));
        assert!(sub(c, "ΟΔΟΣΑ", Some("ΟΔΟΣ"), &[], None));
        assert!(!sub(Rule::CaseExact, "Ärger", Some("ä"), &[], None));
        assert!(sub(Rule::CaseExact, "Ärger", Some("Ä"), &[], None));
    }

    #[test]
    fn canonical_forms_are_idempotent() {
        let samples = [
            (Rule::CaseIgnore, "  John   Smith "),
            (Rule::CaseExact, "Ärger  x"),
            (Rule::Integer, " -0010 "),
            (Rule::Time, "20261205130000+0100"),
            (Rule::Dn, r"CN=A\,B , o=X+sn=b"),
            (Rule::UniqueMember, "cn=a,o=x#'0101'B"),
            (Rule::Octets, "QUJD"),
        ];
        for (rule, raw) in samples {
            let once = rule.canonical(raw).unwrap();
            assert_eq!(
                rule.canonical(&once).as_deref(),
                Some(once.as_str()),
                "{rule:?} {raw}"
            );
        }
    }

    #[test]
    fn every_value_valid_for_the_schema_has_a_canonical_form() {
        use crate::domain::schema;
        let samples = [
            (
                schema::Syntax::Integer,
                vec!["1000", " 1000", "+1000", "-5", "01000"],
            ),
            (
                schema::Syntax::GeneralizedTime,
                vec![
                    "20261205120000Z",
                    "2026120512Z",
                    "20261205120000.Z",
                    "20261305120000Z",
                    "20261205120000+0100",
                ],
            ),
            (
                schema::Syntax::Dn,
                vec!["cn=a,o=x", "cn=a+sn=b", "a=b+c,dc=x", r"cn=x\", r"cn=a\,b"],
            ),
        ];
        for (syntax, values) in samples {
            for v in values {
                assert!(
                    match syntax {
                        schema::Syntax::Integer => Rule::Integer.canonical(v).is_some(),
                        schema::Syntax::GeneralizedTime => Rule::Time.canonical(v).is_some(),
                        _ => Rule::Dn.canonical(v).is_some(),
                    },
                    "{syntax:?} {v}"
                );
            }
        }
    }
}
