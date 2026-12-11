//! The subschema entry (RFC 4512 §4.2): the attribute types, object classes, syntaxes and
//! matching rules Talaan knows, so LDAP tools can read the schema. The schema stays open: an
//! attribute not listed here is still stored as written; this only describes the known ones.
//!
//! Equality rules describe how Talaan compares (text ignoring case, DNs normalised, integers as
//! numbers, binary values exactly), which for a few attributes is looser than their RFC says.

use super::entry::Entry;
use super::matching;

pub const SUBSCHEMA_DN: &str = "cn=Subschema";

// Syntaxes (RFC 4517 unless noted).
const DIR_STRING: &str = "1.3.6.1.4.1.1466.115.121.1.15";
const DN: &str = "1.3.6.1.4.1.1466.115.121.1.12";
const IA5: &str = "1.3.6.1.4.1.1466.115.121.1.26";
const INTEGER: &str = "1.3.6.1.4.1.1466.115.121.1.27";
const GENERALIZED_TIME: &str = "1.3.6.1.4.1.1466.115.121.1.24";
const NAME_AND_UID: &str = "1.3.6.1.4.1.1466.115.121.1.34"; // RFC 4517 3.3.21
const SUBSTRING_ASSERTION: &str = "1.3.6.1.4.1.1466.115.121.1.58";
const OID: &str = "1.3.6.1.4.1.1466.115.121.1.38";
const OCTETS: &str = "1.3.6.1.4.1.1466.115.121.1.40";
const BOOLEAN: &str = "1.3.6.1.4.1.1466.115.121.1.7";
const TELEPHONE: &str = "1.3.6.1.4.1.1466.115.121.1.50";
const JPEG: &str = "1.3.6.1.4.1.1466.115.121.1.28";
const CERTIFICATE: &str = "1.3.6.1.4.1.1466.115.121.1.8";
const CERT_LIST: &str = "1.3.6.1.4.1.1466.115.121.1.9";
const CERT_PAIR: &str = "1.3.6.1.4.1.1466.115.121.1.10";
const POSTAL: &str = "1.3.6.1.4.1.1466.115.121.1.41";
const AT_DESC: &str = "1.3.6.1.4.1.1466.115.121.1.3";
const OC_DESC: &str = "1.3.6.1.4.1.1466.115.121.1.37";
const SYNTAX_DESC: &str = "1.3.6.1.4.1.1466.115.121.1.54";
const MR_DESC: &str = "1.3.6.1.4.1.1466.115.121.1.30";
const UUID: &str = "1.3.6.1.1.16.1"; // RFC 4530
const PRINTABLE: &str = "1.3.6.1.4.1.1466.115.121.1.44";
const NUMERIC: &str = "1.3.6.1.4.1.1466.115.121.1.36";
const BIT_STRING: &str = "1.3.6.1.4.1.1466.115.121.1.6";
const GUIDE: &str = "1.3.6.1.4.1.1466.115.121.1.25";
const ENHANCED_GUIDE: &str = "1.3.6.1.4.1.1466.115.121.1.21";
const DELIVERY_METHOD: &str = "1.3.6.1.4.1.1466.115.121.1.14";
const TELETEX_ID: &str = "1.3.6.1.4.1.1466.115.121.1.51";
const TELEX: &str = "1.3.6.1.4.1.1466.115.121.1.52";
const NIS_TRIPLE: &str = "1.3.6.1.1.1.0.0"; // RFC 2307
const BOOT_PARAMETER: &str = "1.3.6.1.1.1.0.1"; // RFC 2307

const SYNTAXES: &[(&str, &str)] = &[
    (DIR_STRING, "Directory String"),
    (DN, "DN"),
    (IA5, "IA5 String"),
    (INTEGER, "INTEGER"),
    (GENERALIZED_TIME, "Generalized Time"),
    (OID, "OID"),
    (OCTETS, "Octet String"),
    (BOOLEAN, "Boolean"),
    (TELEPHONE, "Telephone Number"),
    (JPEG, "JPEG"),
    (CERTIFICATE, "Certificate"),
    (CERT_LIST, "Certificate List"),
    (CERT_PAIR, "Certificate Pair"),
    (POSTAL, "Postal Address"),
    (AT_DESC, "Attribute Type Description"),
    (OC_DESC, "Object Class Description"),
    (SYNTAX_DESC, "LDAP Syntax Description"),
    (MR_DESC, "Matching Rule Description"),
    (UUID, "UUID"),
    (PRINTABLE, "Printable String"),
    (NUMERIC, "Numeric String"),
    (BIT_STRING, "Bit String"),
    (GUIDE, "Guide"),
    (ENHANCED_GUIDE, "Enhanced Guide"),
    (DELIVERY_METHOD, "Delivery Method"),
    (TELETEX_ID, "Teletex Terminal Identifier"),
    (TELEX, "Telex Number"),
    (NIS_TRIPLE, "NIS Netgroup Triple"),
    (BOOT_PARAMETER, "Boot Parameter"),
    (NAME_AND_UID, "Name And Optional UID"),
    (SUBSTRING_ASSERTION, "Substring Assertion"),
];

// Matching rules: (oid, name, syntax).
const CASE_IGNORE: &str = "caseIgnoreMatch";
const CASE_IGNORE_IA5: &str = "caseIgnoreIA5Match";
const DN_MATCH: &str = "distinguishedNameMatch";
const UNIQUE_MEMBER_MATCH: &str = "uniqueMemberMatch";
const INTEGER_MATCH: &str = "integerMatch";
const TIME_MATCH: &str = "generalizedTimeMatch";
const OID_MATCH: &str = "objectIdentifierMatch";
const OCTET_MATCH: &str = "octetStringMatch";
const BOOL_MATCH: &str = "booleanMatch";
const PHONE_MATCH: &str = "telephoneNumberMatch";
const UUID_MATCH: &str = "uuidMatch";
const NUMERIC_MATCH: &str = "numericStringMatch";
const BIT_MATCH: &str = "bitStringMatch";

const MATCHING_RULES: &[(&str, &str, &str)] = &[
    ("2.5.13.2", CASE_IGNORE, DIR_STRING),
    ("1.3.6.1.4.1.1466.109.114.2", CASE_IGNORE_IA5, IA5),
    ("2.5.13.1", DN_MATCH, DN),
    ("2.5.13.14", INTEGER_MATCH, INTEGER),
    ("2.5.13.27", TIME_MATCH, GENERALIZED_TIME),
    ("2.5.13.0", OID_MATCH, OID),
    ("2.5.13.17", OCTET_MATCH, OCTETS),
    ("2.5.13.13", BOOL_MATCH, BOOLEAN),
    ("2.5.13.20", PHONE_MATCH, TELEPHONE),
    ("1.3.6.1.1.16.2", UUID_MATCH, UUID),
    ("2.5.13.8", NUMERIC_MATCH, NUMERIC),
    ("2.5.13.16", BIT_MATCH, BIT_STRING),
    // Declared by the rules this server implements (RFC 4517 4.2); OIDs checked against that text.
    ("2.5.13.5", "caseExactMatch", DIR_STRING),
    ("2.5.13.4", "caseIgnoreSubstringsMatch", SUBSTRING_ASSERTION),
    (
        "1.3.6.1.4.1.1466.109.114.3",
        "caseIgnoreIA5SubstringsMatch",
        SUBSTRING_ASSERTION,
    ),
    ("2.5.13.15", "integerOrderingMatch", INTEGER),
    (
        "2.5.13.28",
        "generalizedTimeOrderingMatch",
        GENERALIZED_TIME,
    ),
    ("2.5.13.23", UNIQUE_MEMBER_MATCH, NAME_AND_UID),
];

/// An attribute type. `oper`: server-maintained (USAGE directoryOperation, NO-USER-MODIFICATION).
pub struct At {
    pub oid: &'static str,
    pub name: &'static str,
    pub syntax: &'static str,
    pub equality: Option<&'static str>,
    pub single: bool,
    pub oper: bool,
}

const fn at(oid: &'static str, name: &'static str, syntax: &'static str, eq: &'static str) -> At {
    At {
        oid,
        name,
        syntax,
        equality: Some(eq),
        single: false,
        oper: false,
    }
}
const fn one(a: At) -> At {
    At { single: true, ..a }
}
const fn oper(a: At) -> At {
    At { oper: true, ..a }
}
/// No equality rule (RFC 4519 defines none for these syntaxes).
const fn plain(oid: &'static str, name: &'static str, syntax: &'static str) -> At {
    At {
        oid,
        name,
        syntax,
        equality: None,
        single: false,
        oper: false,
    }
}
const fn bin(oid: &'static str, name: &'static str, syntax: &'static str) -> At {
    At {
        oid,
        name,
        syntax,
        equality: Some(OCTET_MATCH),
        single: false,
        oper: false,
    }
}

pub const ATTRIBUTE_TYPES: &[At] = &[
    // RFC 4512 / 4519 core.
    at("2.5.4.0", "objectClass", OID, OID_MATCH),
    at("2.5.4.3", "cn", DIR_STRING, CASE_IGNORE),
    at("2.5.4.4", "sn", DIR_STRING, CASE_IGNORE),
    at("2.5.4.5", "serialNumber", DIR_STRING, CASE_IGNORE),
    at("2.5.4.6", "c", DIR_STRING, CASE_IGNORE),
    at("2.5.4.7", "l", DIR_STRING, CASE_IGNORE),
    at("2.5.4.8", "st", DIR_STRING, CASE_IGNORE),
    at("2.5.4.9", "street", DIR_STRING, CASE_IGNORE),
    at("2.5.4.10", "o", DIR_STRING, CASE_IGNORE),
    at("2.5.4.11", "ou", DIR_STRING, CASE_IGNORE),
    at("2.5.4.12", "title", DIR_STRING, CASE_IGNORE),
    at("2.5.4.13", "description", DIR_STRING, CASE_IGNORE),
    at("2.5.4.15", "businessCategory", DIR_STRING, CASE_IGNORE),
    at("2.5.4.16", "postalAddress", POSTAL, CASE_IGNORE),
    at("2.5.4.17", "postalCode", DIR_STRING, CASE_IGNORE),
    at("2.5.4.18", "postOfficeBox", DIR_STRING, CASE_IGNORE),
    at(
        "2.5.4.19",
        "physicalDeliveryOfficeName",
        DIR_STRING,
        CASE_IGNORE,
    ),
    at("2.5.4.20", "telephoneNumber", TELEPHONE, PHONE_MATCH),
    at(
        "2.5.4.23",
        "facsimileTelephoneNumber",
        TELEPHONE,
        PHONE_MATCH,
    ),
    at("2.5.4.26", "registeredAddress", POSTAL, CASE_IGNORE),
    at("2.5.4.31", "member", DN, DN_MATCH),
    at("2.5.4.32", "owner", DN, DN_MATCH),
    at("2.5.4.33", "roleOccupant", DN, DN_MATCH),
    at("2.5.4.34", "seeAlso", DN, DN_MATCH),
    bin("2.5.4.35", "userPassword", OCTETS),
    bin("2.5.4.36", "userCertificate", CERTIFICATE),
    bin("2.5.4.37", "cACertificate", CERTIFICATE),
    bin("2.5.4.38", "authorityRevocationList", CERT_LIST),
    bin("2.5.4.39", "certificateRevocationList", CERT_LIST),
    bin("2.5.4.40", "crossCertificatePair", CERT_PAIR),
    // The rest of RFC 4519. Clients check requested names against this schema before they send
    // a search (ldap3's check_names), so a missing standard name is an error there: Authentik
    // asks for distinguishedName.
    plain("2.5.4.14", "searchGuide", GUIDE),
    plain("2.5.4.21", "telexNumber", TELEX),
    plain("2.5.4.22", "teletexTerminalIdentifier", TELETEX_ID),
    at("2.5.4.24", "x121Address", NUMERIC, NUMERIC_MATCH),
    at(
        "2.5.4.25",
        "internationalISDNNumber",
        NUMERIC,
        NUMERIC_MATCH,
    ),
    at("2.5.4.27", "destinationIndicator", PRINTABLE, CASE_IGNORE),
    one(plain(
        "2.5.4.28",
        "preferredDeliveryMethod",
        DELIVERY_METHOD,
    )),
    at("2.5.4.45", "x500UniqueIdentifier", BIT_STRING, BIT_MATCH),
    plain("2.5.4.47", "enhancedSearchGuide", ENHANCED_GUIDE),
    at("2.5.4.49", "distinguishedName", DN, DN_MATCH),
    // RFC 4524 (COSINE) attributes not defined elsewhere here.
    at("0.9.2342.19200300.100.1.4", "info", DIR_STRING, CASE_IGNORE),
    at(
        "0.9.2342.19200300.100.1.5",
        "drink",
        DIR_STRING,
        CASE_IGNORE,
    ),
    at(
        "0.9.2342.19200300.100.1.8",
        "userClass",
        DIR_STRING,
        CASE_IGNORE,
    ),
    at("0.9.2342.19200300.100.1.9", "host", DIR_STRING, CASE_IGNORE),
    at(
        "0.9.2342.19200300.100.1.11",
        "documentIdentifier",
        DIR_STRING,
        CASE_IGNORE,
    ),
    at(
        "0.9.2342.19200300.100.1.12",
        "documentTitle",
        DIR_STRING,
        CASE_IGNORE,
    ),
    at(
        "0.9.2342.19200300.100.1.13",
        "documentVersion",
        DIR_STRING,
        CASE_IGNORE,
    ),
    at("0.9.2342.19200300.100.1.14", "documentAuthor", DN, DN_MATCH),
    at(
        "0.9.2342.19200300.100.1.15",
        "documentLocation",
        DIR_STRING,
        CASE_IGNORE,
    ),
    at(
        "0.9.2342.19200300.100.1.37",
        "associatedDomain",
        IA5,
        CASE_IGNORE_IA5,
    ),
    at("0.9.2342.19200300.100.1.38", "associatedName", DN, DN_MATCH),
    at(
        "0.9.2342.19200300.100.1.40",
        "personalTitle",
        DIR_STRING,
        CASE_IGNORE,
    ),
    at("0.9.2342.19200300.100.1.43", "co", DIR_STRING, CASE_IGNORE),
    at(
        "0.9.2342.19200300.100.1.44",
        "uniqueIdentifier",
        DIR_STRING,
        CASE_IGNORE,
    ),
    at(
        "0.9.2342.19200300.100.1.45",
        "organizationalStatus",
        DIR_STRING,
        CASE_IGNORE,
    ),
    at(
        "0.9.2342.19200300.100.1.48",
        "buildingName",
        DIR_STRING,
        CASE_IGNORE,
    ),
    at(
        "0.9.2342.19200300.100.1.56",
        "documentPublisher",
        DIR_STRING,
        CASE_IGNORE,
    ),
    // RFC 2307 (NIS) attributes not defined elsewhere here. RFC 2307 gives some of them
    // caseExactIA5Match; Talaan compares strings case-insensitively, so it advertises that.
    at(
        "1.3.6.1.1.1.1.13",
        "memberNisNetgroup",
        IA5,
        CASE_IGNORE_IA5,
    ),
    plain("1.3.6.1.1.1.1.14", "nisNetgroupTriple", NIS_TRIPLE),
    one(at(
        "1.3.6.1.1.1.1.15",
        "ipServicePort",
        INTEGER,
        INTEGER_MATCH,
    )),
    at(
        "1.3.6.1.1.1.1.16",
        "ipServiceProtocol",
        IA5,
        CASE_IGNORE_IA5,
    ),
    one(at(
        "1.3.6.1.1.1.1.17",
        "ipProtocolNumber",
        INTEGER,
        INTEGER_MATCH,
    )),
    one(at(
        "1.3.6.1.1.1.1.18",
        "oncRpcNumber",
        INTEGER,
        INTEGER_MATCH,
    )),
    at("1.3.6.1.1.1.1.19", "ipHostNumber", IA5, CASE_IGNORE_IA5),
    one(at(
        "1.3.6.1.1.1.1.20",
        "ipNetworkNumber",
        IA5,
        CASE_IGNORE_IA5,
    )),
    one(at(
        "1.3.6.1.1.1.1.21",
        "ipNetmaskNumber",
        IA5,
        CASE_IGNORE_IA5,
    )),
    at("1.3.6.1.1.1.1.22", "macAddress", IA5, CASE_IGNORE_IA5),
    plain("1.3.6.1.1.1.1.23", "bootParameter", BOOT_PARAMETER),
    at("1.3.6.1.1.1.1.24", "bootFile", IA5, CASE_IGNORE_IA5),
    at("1.3.6.1.1.1.1.26", "nisMapName", DIR_STRING, CASE_IGNORE),
    one(at("1.3.6.1.1.1.1.27", "nisMapEntry", IA5, CASE_IGNORE_IA5)),
    // Asked for by the clients we test against (389-DS-style lock flag, SSSD's access filter).
    one(at(
        "2.16.840.1.113730.3.1.610",
        "nsAccountLock",
        DIR_STRING,
        CASE_IGNORE,
    )),
    at(
        "1.3.6.1.4.1.5322.17.2.1",
        "authorizedService",
        IA5,
        CASE_IGNORE_IA5,
    ),
    at("2.5.4.41", "name", DIR_STRING, CASE_IGNORE),
    at("2.5.4.42", "givenName", DIR_STRING, CASE_IGNORE),
    at("2.5.4.43", "initials", DIR_STRING, CASE_IGNORE),
    at("2.5.4.44", "generationQualifier", DIR_STRING, CASE_IGNORE),
    at("2.5.4.46", "dnQualifier", DIR_STRING, CASE_IGNORE),
    at(
        "2.5.4.50",
        "uniqueMember",
        NAME_AND_UID,
        UNIQUE_MEMBER_MATCH,
    ),
    at("2.5.4.51", "houseIdentifier", DIR_STRING, CASE_IGNORE),
    // RFC 4519 / 1274 (COSINE).
    one(at("0.9.2342.19200300.100.1.25", "dc", IA5, CASE_IGNORE_IA5)),
    at("0.9.2342.19200300.100.1.1", "uid", DIR_STRING, CASE_IGNORE),
    at("0.9.2342.19200300.100.1.3", "mail", IA5, CASE_IGNORE_IA5),
    at(
        "0.9.2342.19200300.100.1.6",
        "roomNumber",
        DIR_STRING,
        CASE_IGNORE,
    ),
    bin("0.9.2342.19200300.100.1.7", "photo", OCTETS),
    at("0.9.2342.19200300.100.1.10", "manager", DN, DN_MATCH),
    at(
        "0.9.2342.19200300.100.1.20",
        "homePhone",
        TELEPHONE,
        PHONE_MATCH,
    ),
    at("0.9.2342.19200300.100.1.21", "secretary", DN, DN_MATCH),
    at(
        "0.9.2342.19200300.100.1.39",
        "homePostalAddress",
        POSTAL,
        CASE_IGNORE,
    ),
    at(
        "0.9.2342.19200300.100.1.41",
        "mobile",
        TELEPHONE,
        PHONE_MATCH,
    ),
    at(
        "0.9.2342.19200300.100.1.42",
        "pager",
        TELEPHONE,
        PHONE_MATCH,
    ),
    bin("0.9.2342.19200300.100.1.55", "audio", OCTETS),
    bin("0.9.2342.19200300.100.1.60", "jpegPhoto", JPEG),
    // RFC 2798 (inetOrgPerson).
    at(
        "2.16.840.1.113730.3.1.1",
        "carLicense",
        DIR_STRING,
        CASE_IGNORE,
    ),
    at(
        "2.16.840.1.113730.3.1.2",
        "departmentNumber",
        DIR_STRING,
        CASE_IGNORE,
    ),
    one(at(
        "2.16.840.1.113730.3.1.3",
        "employeeNumber",
        DIR_STRING,
        CASE_IGNORE,
    )),
    at(
        "2.16.840.1.113730.3.1.4",
        "employeeType",
        DIR_STRING,
        CASE_IGNORE,
    ),
    one(at(
        "2.16.840.1.113730.3.1.39",
        "preferredLanguage",
        DIR_STRING,
        CASE_IGNORE,
    )),
    bin("2.16.840.1.113730.3.1.40", "userSMIMECertificate", OCTETS),
    bin("2.16.840.1.113730.3.1.216", "userPKCS12", OCTETS),
    one(at(
        "2.16.840.1.113730.3.1.241",
        "displayName",
        DIR_STRING,
        CASE_IGNORE,
    )),
    at(
        "1.3.6.1.4.1.250.1.57",
        "labeledURI",
        DIR_STRING,
        CASE_IGNORE,
    ),
    // Active Directory integer attributes (MS-ADTS), with the integer matching rule: `0512` is `512`,
    // and ordering is numeric. Stored as written; the rule applies to filters and compare.
    one(at(
        "1.2.840.113556.1.4.8",
        "userAccountControl",
        INTEGER,
        INTEGER_MATCH,
    )),
    one(at(
        "1.2.840.113556.1.4.98",
        "primaryGroupID",
        INTEGER,
        INTEGER_MATCH,
    )),
    one(at(
        "1.2.840.113556.1.4.302",
        "sAMAccountType",
        INTEGER,
        INTEGER_MATCH,
    )),
    one(at(
        "1.2.840.113556.1.4.750",
        "groupType",
        INTEGER,
        INTEGER_MATCH,
    )),
    // RFC 2307 (NIS / POSIX).
    one(at("1.3.6.1.1.1.1.0", "uidNumber", INTEGER, INTEGER_MATCH)),
    one(at("1.3.6.1.1.1.1.1", "gidNumber", INTEGER, INTEGER_MATCH)),
    one(at("1.3.6.1.1.1.1.2", "gecos", IA5, CASE_IGNORE_IA5)),
    one(at("1.3.6.1.1.1.1.3", "homeDirectory", IA5, CASE_IGNORE_IA5)),
    one(at("1.3.6.1.1.1.1.4", "loginShell", IA5, CASE_IGNORE_IA5)),
    one(at(
        "1.3.6.1.1.1.1.5",
        "shadowLastChange",
        INTEGER,
        INTEGER_MATCH,
    )),
    one(at("1.3.6.1.1.1.1.6", "shadowMin", INTEGER, INTEGER_MATCH)),
    one(at("1.3.6.1.1.1.1.7", "shadowMax", INTEGER, INTEGER_MATCH)),
    one(at(
        "1.3.6.1.1.1.1.8",
        "shadowWarning",
        INTEGER,
        INTEGER_MATCH,
    )),
    one(at(
        "1.3.6.1.1.1.1.9",
        "shadowInactive",
        INTEGER,
        INTEGER_MATCH,
    )),
    one(at(
        "1.3.6.1.1.1.1.10",
        "shadowExpire",
        INTEGER,
        INTEGER_MATCH,
    )),
    one(at("1.3.6.1.1.1.1.11", "shadowFlag", INTEGER, INTEGER_MATCH)),
    at("1.3.6.1.1.1.1.12", "memberUid", IA5, CASE_IGNORE_IA5),
    // RFC 3296 (referrals).
    at("2.16.840.1.113730.3.1.34", "ref", IA5, CASE_IGNORE_IA5),
    // Active Directory identifiers kept as binary by Talaan.
    one(bin("1.2.840.113556.1.4.2", "objectGUID", OCTETS)),
    one(bin("1.2.840.113556.1.4.146", "objectSid", OCTETS)),
    // Locks (draft-behera-ldap-password-policy, and Talaan's own).
    one(at(
        "1.3.6.1.4.1.42.2.27.8.1.17",
        "pwdAccountLockedTime",
        GENERALIZED_TIME,
        TIME_MATCH,
    )),
    one(at(
        "1.3.6.1.4.1.42.2.27.8.1.22",
        "pwdReset",
        BOOLEAN,
        BOOL_MATCH,
    )),
    one(at(
        "2.25.203361157072571637504597907948600948491.1.1",
        "talaanLockedUntil",
        GENERALIZED_TIME,
        TIME_MATCH,
    )),
    one(at(
        "2.25.203361157072571637504597907948600948491.1.2",
        "scimExternalId",
        DIR_STRING,
        CASE_IGNORE,
    )),
    // Server-maintained (RFC 4512, 4530, 5020, X.501), computed or kept by Talaan.
    oper(one(at(
        "2.5.18.1",
        "createTimestamp",
        GENERALIZED_TIME,
        TIME_MATCH,
    ))),
    oper(one(at(
        "2.5.18.2",
        "modifyTimestamp",
        GENERALIZED_TIME,
        TIME_MATCH,
    ))),
    oper(one(at("2.5.18.3", "creatorsName", DN, DN_MATCH))),
    oper(one(at("2.5.18.4", "modifiersName", DN, DN_MATCH))),
    oper(one(at("2.5.18.9", "hasSubordinates", BOOLEAN, BOOL_MATCH))),
    oper(one(at("2.5.18.10", "subschemaSubentry", DN, DN_MATCH))),
    oper(one(at("2.5.21.9", "structuralObjectClass", OID, OID_MATCH))),
    oper(one(at("1.3.6.1.1.16.4", "entryUUID", UUID, UUID_MATCH))),
    oper(one(at("1.3.6.1.1.20", "entryDN", DN, DN_MATCH))),
    oper(one(at(
        "1.3.6.1.4.1.453.16.2.103",
        "numSubordinates",
        INTEGER,
        INTEGER_MATCH,
    ))),
    // Computed from groups' `member` values (the OID OpenLDAP's memberof overlay uses).
    oper(at("1.2.840.113556.1.2.102", "memberOf", DN, DN_MATCH)),
    // The subschema entry's own attributes (RFC 4512 §4.2).
    oper(at("2.5.21.4", "matchingRules", MR_DESC, OID_MATCH)),
    oper(at("2.5.21.5", "attributeTypes", AT_DESC, OID_MATCH)),
    oper(at("2.5.21.6", "objectClasses", OC_DESC, OID_MATCH)),
    oper(at(
        "1.3.6.1.4.1.1466.101.120.16",
        "ldapSyntaxes",
        SYNTAX_DESC,
        OID_MATCH,
    )),
    // Root DSE (RFC 4512 §5.1, RFC 3045).
    oper(at(
        "1.3.6.1.4.1.1466.101.120.5",
        "namingContexts",
        DN,
        DN_MATCH,
    )),
    oper(at(
        "1.3.6.1.4.1.1466.101.120.7",
        "supportedExtension",
        OID,
        OID_MATCH,
    )),
    oper(at(
        "1.3.6.1.4.1.1466.101.120.13",
        "supportedControl",
        OID,
        OID_MATCH,
    )),
    oper(at(
        "1.3.6.1.4.1.1466.101.120.14",
        "supportedSASLMechanisms",
        DIR_STRING,
        CASE_IGNORE,
    )),
    oper(at(
        "1.3.6.1.4.1.1466.101.120.15",
        "supportedLDAPVersion",
        INTEGER,
        INTEGER_MATCH,
    )),
    oper(one(at(
        "1.3.6.1.1.4",
        "vendorName",
        DIR_STRING,
        CASE_IGNORE,
    ))),
    oper(one(at(
        "1.3.6.1.1.5",
        "vendorVersion",
        DIR_STRING,
        CASE_IGNORE,
    ))),
];

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Abstract,
    Structural,
    Auxiliary,
}

pub struct Oc {
    pub oid: &'static str,
    pub name: &'static str,
    pub sup: Option<&'static str>,
    pub kind: Kind,
    pub must: &'static [&'static str],
    pub may: &'static [&'static str],
}

use Kind::*;

/// MUST lists match what Talaan enforces (schema::REQUIRED), e.g. groups may be empty.
pub const OBJECT_CLASSES: &[Oc] = &[
    Oc {
        oid: "2.5.6.0",
        name: "top",
        sup: None,
        kind: Abstract,
        must: &["objectClass"],
        may: &[],
    },
    Oc {
        oid: "1.3.6.1.4.1.1466.101.120.111",
        name: "extensibleObject",
        sup: Some("top"),
        kind: Auxiliary,
        must: &[],
        may: &[],
    },
    Oc {
        oid: "2.5.17.0",
        name: "subentry",
        sup: Some("top"),
        kind: Structural,
        must: &["cn"],
        may: &[],
    },
    Oc {
        oid: "2.5.20.1",
        name: "subschema",
        sup: None,
        kind: Auxiliary,
        must: &[],
        may: &[
            "ldapSyntaxes",
            "matchingRules",
            "attributeTypes",
            "objectClasses",
        ],
    },
    Oc {
        oid: "2.5.6.6",
        name: "person",
        sup: Some("top"),
        kind: Structural,
        must: &["sn", "cn"],
        may: &["userPassword", "telephoneNumber", "seeAlso", "description"],
    },
    Oc {
        oid: "2.5.6.7",
        name: "organizationalPerson",
        sup: Some("person"),
        kind: Structural,
        must: &[],
        may: &[
            "title",
            "registeredAddress",
            "telephoneNumber",
            "facsimileTelephoneNumber",
            "street",
            "postOfficeBox",
            "postalCode",
            "postalAddress",
            "physicalDeliveryOfficeName",
            "ou",
            "st",
            "l",
        ],
    },
    Oc {
        oid: "2.16.840.1.113730.3.2.2",
        name: "inetOrgPerson",
        sup: Some("organizationalPerson"),
        kind: Structural,
        must: &[],
        may: &[
            "audio",
            "businessCategory",
            "carLicense",
            "departmentNumber",
            "displayName",
            "employeeNumber",
            "employeeType",
            "givenName",
            "homePhone",
            "homePostalAddress",
            "initials",
            "jpegPhoto",
            "labeledURI",
            "mail",
            "manager",
            "mobile",
            "o",
            "pager",
            "photo",
            "roomNumber",
            "secretary",
            "uid",
            "userCertificate",
            "preferredLanguage",
            "userSMIMECertificate",
            "userPKCS12",
        ],
    },
    Oc {
        oid: "2.5.6.5",
        name: "organizationalUnit",
        sup: Some("top"),
        kind: Structural,
        must: &["ou"],
        may: &[
            "userPassword",
            "seeAlso",
            "businessCategory",
            "description",
            "telephoneNumber",
            "l",
            "st",
            "street",
            "postalAddress",
            "postalCode",
        ],
    },
    Oc {
        oid: "2.5.6.4",
        name: "organization",
        sup: Some("top"),
        kind: Structural,
        must: &["o"],
        may: &[
            "userPassword",
            "seeAlso",
            "businessCategory",
            "description",
            "telephoneNumber",
            "l",
            "st",
            "street",
            "postalAddress",
            "postalCode",
        ],
    },
    Oc {
        oid: "0.9.2342.19200300.100.4.13",
        name: "domain",
        sup: Some("top"),
        kind: Structural,
        must: &["dc"],
        may: &[
            "userPassword",
            "seeAlso",
            "businessCategory",
            "description",
            "o",
            "l",
            "st",
            "street",
        ],
    },
    Oc {
        oid: "1.3.6.1.4.1.1466.344",
        name: "dcObject",
        sup: Some("top"),
        kind: Auxiliary,
        must: &["dc"],
        may: &[],
    },
    Oc {
        oid: "2.5.6.9",
        name: "groupOfNames",
        sup: Some("top"),
        kind: Structural,
        must: &["cn"],
        may: &[
            "member",
            "businessCategory",
            "seeAlso",
            "owner",
            "ou",
            "o",
            "description",
        ],
    },
    Oc {
        oid: "2.5.6.17",
        name: "groupOfUniqueNames",
        sup: Some("top"),
        kind: Structural,
        must: &["cn"],
        may: &[
            "uniqueMember",
            "businessCategory",
            "seeAlso",
            "owner",
            "ou",
            "o",
            "description",
        ],
    },
    Oc {
        oid: "1.3.6.1.1.1.2.0",
        name: "posixAccount",
        sup: Some("top"),
        kind: Auxiliary,
        must: &["cn", "uid", "uidNumber", "gidNumber", "homeDirectory"],
        may: &["userPassword", "loginShell", "gecos", "description"],
    },
    Oc {
        oid: "1.3.6.1.1.1.2.1",
        name: "shadowAccount",
        sup: Some("top"),
        kind: Auxiliary,
        must: &["uid"],
        may: &[
            "userPassword",
            "shadowLastChange",
            "shadowMin",
            "shadowMax",
            "shadowWarning",
            "shadowInactive",
            "shadowExpire",
            "shadowFlag",
            "description",
        ],
    },
    // AUXILIARY as in RFC 2307bis, so it can sit next to groupOfNames (what SSSD's rfc2307bis wants).
    Oc {
        oid: "1.3.6.1.1.1.2.2",
        name: "posixGroup",
        sup: Some("top"),
        kind: Auxiliary,
        must: &["cn", "gidNumber"],
        may: &["userPassword", "memberUid", "description"],
    },
    Oc {
        oid: "2.16.840.1.113730.3.2.6",
        name: "referral",
        sup: Some("top"),
        kind: Structural,
        must: &["ref"],
        may: &[],
    },
];

fn list(v: &[&str]) -> String {
    match v {
        [one] => one.to_string(),
        _ => format!("( {} )", v.join(" $ ")),
    }
}

pub fn attribute_type(a: &At) -> String {
    let mut s = format!("( {} NAME '{}'", a.oid, a.name);
    if let Some(eq) = a.equality {
        s += &format!(" EQUALITY {eq}");
        if let Some(ord) = matching::ordering_name(eq) {
            s += &format!(" ORDERING {ord}");
        }
        if let Some(sub) = matching::substr_name(eq) {
            s += &format!(" SUBSTR {sub}");
        }
    }
    s += &format!(" SYNTAX {}", a.syntax);
    if a.single {
        s += " SINGLE-VALUE";
    }
    if a.oper {
        s += " NO-USER-MODIFICATION USAGE directoryOperation";
    }
    s + " )"
}

pub fn object_class(o: &Oc) -> String {
    let mut s = format!("( {} NAME '{}'", o.oid, o.name);
    if let Some(sup) = o.sup {
        s += &format!(" SUP {sup}");
    }
    s += match o.kind {
        Abstract => " ABSTRACT",
        Structural => " STRUCTURAL",
        Auxiliary => " AUXILIARY",
    };
    if !o.must.is_empty() {
        s += &format!(" MUST {}", list(o.must));
    }
    if !o.may.is_empty() {
        s += &format!(" MAY {}", list(o.may));
    }
    s + " )"
}

/// The subschema entry served at `cn=Subschema`.
pub fn subschema() -> Entry {
    let at: Vec<String> = ATTRIBUTE_TYPES.iter().map(attribute_type).collect();
    let oc: Vec<String> = OBJECT_CLASSES.iter().map(object_class).collect();
    let syn: Vec<String> = SYNTAXES
        .iter()
        .map(|(oid, d)| format!("( {oid} DESC '{d}' )"))
        .collect();
    let mr: Vec<String> = MATCHING_RULES
        .iter()
        .map(|(oid, n, syn)| format!("( {oid} NAME '{n}' SYNTAX {syn} )"))
        .collect();
    let mut e = Entry::new(SUBSCHEMA_DN)
        .with(
            "objectClass",
            &["top", "subentry", "subschema", "extensibleObject"],
        )
        .with("cn", &["Subschema"]);
    e.set("attributeTypes", at);
    e.set("objectClasses", oc);
    e.set("ldapSyntaxes", syn);
    e.set("matchingRules", mr);
    e
}

/// The most specific known structural class of an entry, else its first class that isn't `top`.
pub fn structural_class(classes: &[String]) -> Option<String> {
    let known = |c: &str| {
        OBJECT_CLASSES
            .iter()
            .find(|o| o.kind == Structural && o.name.eq_ignore_ascii_case(c))
    };
    let depth = |mut o: &Oc| {
        let mut d = 0;
        while let Some(sup) = o
            .sup
            .and_then(|s| OBJECT_CLASSES.iter().find(|x| x.name == s))
        {
            d += 1;
            o = sup;
        }
        d
    };
    classes
        .iter()
        .filter_map(|c| known(c))
        .max_by_key(|o| depth(o))
        .map(|o| o.name.to_string())
        .or_else(|| {
            classes
                .iter()
                .find(|c| !c.eq_ignore_ascii_case("top"))
                .cloned()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every user attribute type of RFC 4519 (section 2).
    const RFC4519: &[&str] = &[
        "businessCategory",
        "c",
        "cn",
        "dc",
        "description",
        "destinationIndicator",
        "distinguishedName",
        "dnQualifier",
        "enhancedSearchGuide",
        "facsimileTelephoneNumber",
        "generationQualifier",
        "givenName",
        "houseIdentifier",
        "initials",
        "internationalISDNNumber",
        "l",
        "member",
        "name",
        "o",
        "ou",
        "owner",
        "physicalDeliveryOfficeName",
        "postalAddress",
        "postalCode",
        "postOfficeBox",
        "preferredDeliveryMethod",
        "registeredAddress",
        "roleOccupant",
        "searchGuide",
        "seeAlso",
        "serialNumber",
        "sn",
        "st",
        "street",
        "telephoneNumber",
        "teletexTerminalIdentifier",
        "telexNumber",
        "title",
        "uid",
        "uniqueMember",
        "userPassword",
        "x121Address",
        "x500UniqueIdentifier",
    ];

    /// RFC 2798 (inetOrgPerson), RFC 4524 (COSINE), RFC 2307 (NIS), and what the integration
    /// tests' clients ask for (Authentik, Gitea, Grafana, Nextcloud, SSSD defaults).
    const MORE: &[&str] = &[
        "audio",
        "carLicense",
        "departmentNumber",
        "displayName",
        "employeeNumber",
        "employeeType",
        "homePhone",
        "homePostalAddress",
        "jpegPhoto",
        "labeledURI",
        "mail",
        "manager",
        "mobile",
        "pager",
        "photo",
        "roomNumber",
        "secretary",
        "preferredLanguage",
        "userSMIMECertificate",
        "userPKCS12",
        "associatedDomain",
        "associatedName",
        "buildingName",
        "co",
        "documentAuthor",
        "documentIdentifier",
        "documentLocation",
        "documentPublisher",
        "documentTitle",
        "documentVersion",
        "drink",
        "host",
        "info",
        "organizationalStatus",
        "personalTitle",
        "uniqueIdentifier",
        "userClass",
        "uidNumber",
        "gidNumber",
        "gecos",
        "homeDirectory",
        "loginShell",
        "shadowLastChange",
        "shadowMin",
        "shadowMax",
        "shadowWarning",
        "shadowInactive",
        "shadowExpire",
        "shadowFlag",
        "memberUid",
        "memberNisNetgroup",
        "nisNetgroupTriple",
        "ipServicePort",
        "ipServiceProtocol",
        "ipProtocolNumber",
        "oncRpcNumber",
        "ipHostNumber",
        "ipNetworkNumber",
        "ipNetmaskNumber",
        "macAddress",
        "bootParameter",
        "bootFile",
        "nisMapName",
        "nisMapEntry",
        "entryUUID",
        "memberOf",
        "createTimestamp",
        "modifyTimestamp",
        "nsAccountLock",
        "authorizedService",
    ];

    #[test]
    fn rfc4519_is_complete_and_every_syntax_and_rule_is_published() {
        for n in RFC4519.iter().chain(MORE) {
            assert!(
                ATTRIBUTE_TYPES
                    .iter()
                    .any(|a| a.name.eq_ignore_ascii_case(n)),
                "RFC 4519 attribute {n} is missing: schema-checking clients refuse to ask for it"
            );
        }
        for a in ATTRIBUTE_TYPES {
            assert!(
                SYNTAXES.iter().any(|(oid, _)| *oid == a.syntax),
                "{} uses syntax {}, which ldapSyntaxes does not list",
                a.name,
                a.syntax
            );
            if let Some(eq) = a.equality {
                assert!(
                    MATCHING_RULES.iter().any(|(_, name, _)| *name == eq),
                    "{} uses matching rule {eq}, which matchingRules does not list",
                    a.name
                );
            }
        }
        let mut oids = std::collections::HashSet::new();
        for a in ATTRIBUTE_TYPES {
            assert!(oids.insert(a.oid), "OID {} is defined twice", a.oid);
        }
    }
    use crate::domain::{entry, schema};
    use std::collections::HashSet;

    fn defined(name: &str) -> bool {
        ATTRIBUTE_TYPES
            .iter()
            .any(|a| a.name.eq_ignore_ascii_case(name))
    }

    #[test]
    fn every_known_name_is_defined() {
        let mut names: Vec<&str> = vec![];
        for (_, req) in schema::REQUIRED {
            names.extend(req.iter());
        }
        names.extend(entry::BINARY.iter());
        names.extend(entry::OPERATIONAL.iter());
        names.extend(entry::SECRET.iter());
        names.extend(schema::SYNTAX.iter().map(|(n, _)| *n));
        for n in names {
            assert!(defined(n), "{n} has no attribute type in the subschema");
        }
        for o in OBJECT_CLASSES {
            for n in o.must.iter().chain(o.may) {
                assert!(defined(n), "{} lists {n}, which is not defined", o.name);
            }
            if let Some(s) = o.sup {
                assert!(
                    OBJECT_CLASSES.iter().any(|x| x.name == s),
                    "{} has unknown SUP {s}",
                    o.name
                );
            }
        }
    }

    #[test]
    fn must_lists_match_what_is_enforced() {
        for (class, req) in schema::REQUIRED {
            let o = OBJECT_CLASSES
                .iter()
                .find(|o| o.name.eq_ignore_ascii_case(class))
                .unwrap_or_else(|| panic!("{class} has no object class"));
            // The class's own MUST plus its superclasses' (minus top's objectClass).
            let mut must: HashSet<String> = HashSet::new();
            let mut cur = Some(o);
            while let Some(c) = cur {
                must.extend(c.must.iter().map(|m| m.to_ascii_lowercase()));
                cur = c
                    .sup
                    .and_then(|s| OBJECT_CLASSES.iter().find(|x| x.name == s));
            }
            must.remove("objectclass");
            let want: HashSet<String> = req.iter().map(|m| m.to_ascii_lowercase()).collect();
            assert_eq!(must, want, "{class}");
        }
    }

    #[test]
    fn syntaxes_and_matching_follow_how_values_are_checked() {
        for a in ATTRIBUTE_TYPES {
            match schema::syntax_of(a.name) {
                Some(schema::Syntax::Integer) => {
                    assert_eq!(a.equality, Some(INTEGER_MATCH), "{}", a.name)
                }
                Some(schema::Syntax::Dn) => assert_eq!(a.equality, Some(DN_MATCH), "{}", a.name),
                Some(schema::Syntax::GeneralizedTime) => {
                    assert_eq!(a.equality, Some(TIME_MATCH), "{}", a.name)
                }
                Some(schema::Syntax::LdapUrl) => assert_eq!(a.syntax, IA5, "{}", a.name),
                None => {}
            }
            if entry::is_binary(a.name) || a.name.eq_ignore_ascii_case("userPassword") {
                assert_eq!(
                    a.equality,
                    Some(OCTET_MATCH),
                    "{} is compared exactly",
                    a.name
                );
            }
            if entry::OPERATIONAL.contains(&a.name.to_ascii_lowercase().as_str()) {
                assert!(a.oper, "{} is server-maintained", a.name);
            }
            if let Some(eq) = a.equality {
                assert!(
                    MATCHING_RULES.iter().any(|(_, n, _)| *n == eq),
                    "{eq} not listed"
                );
            }
            assert!(
                SYNTAXES.iter().any(|(o, _)| *o == a.syntax),
                "{}: syntax not listed",
                a.name
            );
        }
    }

    #[test]
    fn oids_and_names_are_unique() {
        let mut oids = HashSet::new();
        let all = ATTRIBUTE_TYPES
            .iter()
            .map(|a| a.oid)
            .chain(OBJECT_CLASSES.iter().map(|o| o.oid))
            .chain(SYNTAXES.iter().map(|s| s.0))
            .chain(MATCHING_RULES.iter().map(|m| m.0));
        for oid in all {
            assert!(oids.insert(oid), "OID {oid} is used twice");
            assert!(
                oid.split('.')
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())),
                "bad OID {oid}"
            );
        }
        let mut names = HashSet::new();
        for n in ATTRIBUTE_TYPES
            .iter()
            .map(|a| a.name)
            .chain(OBJECT_CLASSES.iter().map(|o| o.name))
        {
            assert!(
                names.insert(n.to_ascii_lowercase()),
                "name {n} is used twice"
            );
        }
        // Talaan's own attributes live under the arc of its as-of control.
        for a in ["talaanLockedUntil", "scimExternalId"] {
            let oid = ATTRIBUTE_TYPES.iter().find(|x| x.name == a).unwrap().oid;
            assert!(
                oid.starts_with(&format!("{}.", crate::AS_OF_CONTROL_OID)),
                "{a}"
            );
        }
    }

    #[test]
    fn descriptions_and_structural_class() {
        let e = subschema();
        let at = e.get("attributeTypes").unwrap();
        assert!(at.contains(&"( 2.5.4.3 NAME 'cn' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )".to_string()));
        assert!(
            at.iter()
                .any(|s| s.starts_with("( 1.3.6.1.1.16.4 NAME 'entryUUID'")
                    && s.ends_with("NO-USER-MODIFICATION USAGE directoryOperation )"))
        );
        let oc = e.get("objectClasses").unwrap();
        assert!(oc.contains(&"( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) MAY ( userPassword $ telephoneNumber $ seeAlso $ description ) )".to_string()));
        let c = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            structural_class(&c(&[
                "top",
                "person",
                "inetOrgPerson",
                "organizationalPerson",
                "posixAccount"
            ])),
            Some("inetOrgPerson".into())
        );
        assert_eq!(
            structural_class(&c(&["top", "groupOfNames", "posixGroup"])),
            Some("groupOfNames".into())
        );
        assert_eq!(
            structural_class(&c(&["top", "myAppThing"])),
            Some("myAppThing".into())
        );
    }

    #[test]
    fn advertises_ordering_substr_and_unique_member_syntax() {
        let e = subschema();
        let at = e.get("attributeTypes").unwrap();
        let line = |oid: &str| {
            at.iter()
                .find(|s| s.starts_with(&format!("( {oid} ")))
                .unwrap()
        };
        assert!(line("1.3.6.1.1.1.1.0").contains("ORDERING integerOrderingMatch"));
        assert!(line("2.5.18.1").contains("ORDERING generalizedTimeOrderingMatch"));
        let unique = line("2.5.4.50");
        assert!(unique.contains("EQUALITY uniqueMemberMatch"));
        assert!(
            unique.contains("SYNTAX 1.3.6.1.4.1.1466.115.121.1.34"),
            "{unique}"
        );
        assert!(line("2.5.4.3").contains("SUBSTR caseIgnoreSubstringsMatch"));
        let uac = line("1.2.840.113556.1.4.8");
        assert!(
            uac.contains("EQUALITY integerMatch ORDERING integerOrderingMatch"),
            "{uac}"
        );
        assert!(
            uac.contains("SYNTAX 1.3.6.1.4.1.1466.115.121.1.27"),
            "{uac}"
        );
    }
}
