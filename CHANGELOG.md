# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.4.24] - 2026-12-12

### Changed
- Paged searches apply the search time limit and the paged entry cap to every principal, exempt ones included.
  Unpaged searches by exempt principals are unchanged.
- The search time limit now also covers reading past states: a search as of an earlier point in the log stops at the
  limit while it reads, not only after the read has finished, including the per-entry lookups behind `memberOf` and
  the children counts. The time limit applies to non-exempt principals and to every paged search; unpaged searches by
  exempt principals are unchanged. `EntryStore` gains `candidates_at_until` and `entries_at_until`, which take a
  deadline and return `None` when the read was cut short. A store that overrides them keeps the bound while it reads.
  The default implementations check the deadline only before they call the existing methods, so a store that keeps
  the defaults is bounded only at the start of each read.

## [0.4.23] - 2026-12-12

### Changed
- `userAccountControl`, `primaryGroupID`, `sAMAccountType` and `groupType` are in the schema with the INTEGER
  syntax and integer matching: `0512` matches `512`, and `>=` and `<=` compare them as numbers. Writes of a
  non-integer value to them are refused. `-0` is no longer an integer: writes of it to integer attributes are
  refused, and a stored `-0` no longer matches `0`.
- Filter equality, `>=`, `<=`, substrings and the compare operation follow each attribute's matching rule
  (RFC 4517, RFC 4518). Integers compare by value: `01000`, `+1000` and ` 1000` match `1000`, and `>=` compares
  them as numbers. DNs compare as normalised DNs: spacing, case, escapes and the order of the parts of a
  multi-valued RDN do not matter. `createTimestamp` and `modifyTimestamp` compare as times, whatever their zone
  and fraction. Text folds every letter (not only ASCII), and spaces follow RFC 4518: `(cn=john *)` no longer
  matches `johnny`, and `(cn=*smith )` and `(cn= john*)` match `John Smith`. `uniqueMember` compares its
  `#'bits'B` suffix, which must be on both sides or on neither. Stored values are not changed. Writes, RDN checks,
  group membership and access checks compare as before. Attributes with no ordering rule keep the old `>=` order.
- `cn=Subschema` advertises the ORDERING and SUBSTR rules of each attribute that has them, and the rules this
  release implements are listed in `matchingRules`. `uniqueMember` now uses the `uniqueMemberMatch` rule and the
  NameAndOptionalUID syntax (`1.3.6.1.4.1.1466.115.121.1.34`) in place of DN. Clients that read the schema will see
  the new syntax. The `#'bits'B` semantics are not in RFC 4517 text and are not confirmed against it yet.
- A value that is not valid for its attribute's rule makes the filter Undefined, so NOT of it matches nothing.
  That covers `(uidNumber=abc)` and out-of-range dates such as `20261305120000Z`, whether or not the entry holds
  the attribute. Before, NOT of these matched every entry. A time whose UTC year is outside 0000 to 9999 is kept as
  written: it matches an identical stored value and never orders.
- A substring filter on an attribute with no text matching rule (such as `(uidNumber=1*)`) is Undefined. Before, it
  compared the raw text.
  This includes every DN-valued attribute (such as `member`, `uniqueMember`, `memberOf`, `owner`, `manager`):
  substring filters on them are Undefined, so NOT of them matches nothing. Before, they compared the raw text.
- The compare operation returns FALSE for an assertion its attribute's rule cannot read, because compare has no
  Undefined result. Before, it also returned FALSE.
- Release this together with talaan-store-redb LAYOUT 4, which rebuilds the index keys by rule on first start.
  Core alone with the old store can drop a match on an indexed attribute: a stored `01000` is not found by
  `(uidNumber=1000)`. Do not tag or release one without the other.

### Security
- Updated serde_json to 1.0.157, which fixes RUSTSEC-2026-0649 and RUSTSEC-2026-0650.

## [0.4.22] - 2026-12-07

This release reaches every Talaan release from 0.4.1 on when it is built without its Cargo.lock (`cargo install talaan` without `--locked`), which takes the newest talaan-core 0.4.x. It is published together with talaan-ldap 0.4.3 (for Talaan 0.4.1 to 0.6.x) and talaan-ldap 0.5.1 (for Talaan 0.7.x), which send LDAP extensible matches to the new rules. Update talaan-core and talaan-ldap together: with this release and an older talaan-ldap, a NOT over an extensible match, such as the AD "enabled users" filter, matches nothing.

The same filter rules apply to the HTTP API's `?filter=` search (talaan-api), which parses filters with this crate.

`Filter` gains the public variant `Filter::Bits`. `Filter` is not `#[non_exhaustive]`, so code outside this crate that matches every variant without a `_` arm must add one. Talaan 0.4.4, 0.5.3, 0.6.4 and 0.7.1 (default features) build with it unchanged.

### Added
- Filters can use the Active Directory bitwise matching rules 1.2.840.113556.1.4.803 (every bit of the value is set) and 1.2.840.113556.1.4.804 (any bit is set) on integer attributes, as `Filter::Bits`. `Filter::extensible` builds a filter from an extensible match, and the string parser uses it. The "enabled users" filter `(!(userAccountControl:1.2.840.113556.1.4.803:=2))` now selects entries whose userAccountControl does not have bit 2 set, including entries with no userAccountControl. Values are 32-bit flag words, as AD stores them: -2 and 4294967294 are the same bits. A stored value that is not a 32-bit integer is Undefined for the rule (RFC 4511), so neither the test nor its NOT selects an entry with only such values: a corrupt userAccountControl never counts as enabled. A mask outside the 32-bit range makes the filter Undefined. Other extensible matches, and malformed ones, stay Undefined.

### Fixed
- An extensible match with no rule, such as `(cn:=x)`, is now an equality match with the attribute's own rule, as RFC 4511 says. Before, it matched nothing.
- A NOT over a filter Talaan cannot evaluate now matches nothing, as RFC 4511 §4.5.1.7 requires. Before, it matched every entry the search could otherwise return. A filter Talaan cannot evaluate is an extensible match (`attr:rule:=value`) with a rule other than the AD bitwise rules below, or an AND/OR that contains one without being settled by its other parts. AND and OR now use the RFC's three-valued rules: an AND with a false part is false, and an OR with a true part is true. Searches return only entries the caller may read, as before.
- A search with more matches than its size limit now returns the first entries in DN order (shortest DN first, then by DN), as an unlimited search does. Before, the entries returned were whichever the store yielded first, so paged searches over a capped result could also give different entries from one page to the next. Entries under a referral no longer use up the limit: they are left out before the cap is applied, so a capped search returns the full number of local entries when there are more of them.

## [0.4.21] - 2026-12-05

This release also reaches Talaan 0.6.x installs built without its Cargo.lock (`cargo install talaan` without `--locked`), which take the newest talaan-core 0.4.x: the fail-closed check below applies there too.

### Added
- `Directory::try_must_change_password`: like `must_change_password`, but a DN that doesn't parse or a failed
  store read is an error rather than `false`.

### Fixed
- The must-change-password refusal now fails closed. If a user's own entry can't be read from the store, the
  operations that refuse a user with a pending change (searches other than of the root DSE, compares, `rights`,
  history, timeline, `events_after`, adds, modifies, deletes, renames, and setting someone else's password) are
  refused with the store's error (an internal error; unwillingToPerform for compacted history), where before they
  went ahead. The user's own password change, which that refusal always allows, now also fails with the error when
  it gives a new password, rather than skip the "not the password you were given" check. The admin and anonymous
  are not affected, and a user whose entry doesn't exist is not refused for this. It needs a failing store read for
  that entry; no way to cause one from outside is known.
  `must_change_password` still returns `false` on such an error and is meant only as a hint, for example for a
  UI deciding which page to show.

## [0.4.20] - 2026-12-05

This release also reaches Talaan 0.6.x installs built without its Cargo.lock (`cargo install talaan` without `--locked`), which take the newest talaan-core 0.4.x: the history filter below applies there too.

### Changed
- `Directory::history` leaves out, for anyone but the admin, a change only to attributes the rules hide from them,
  so its time and author no longer show that a hidden attribute changed. modifyTimestamp and modifiersName, stamped
  on every write, don't count as a change. Additions, renames and deletions are always listed. Known limitations:
  an entry's current modifyTimestamp, if the rules let you read it, still shows when it last changed, hidden or not;
  a search with `as_of` returns each past state's modifyTimestamp, so stepping through past positions reveals when
  hidden-only changes happened; `Directory::timeline` gives the time of every log position to any reader; and `seq`
  numbers in history are global, so gaps can hint at dropped events (weakly, since other entries' writes also make
  gaps); and after `compact`, an entry's first kept event is always listed, so if it changed only hidden attributes
  its time still shows.

## [0.4.19] - 2026-12-04

### Added
- `EntryStore::import_batch(&[DirectoryEvent])`: several imported events, all or nothing. A store should override it
  with one transaction; the default imports them one by one and isn't atomic. And `Directory::replicate_batch`,
  which applies them together: values under protected OIDs are dropped as by `replicate`, and accounts unlocked by
  the batch and the event sinks follow only once the store has it, so with an atomic store a failed batch leaves no
  trace. For installing a Raft snapshot safely.

## [0.4.18] - 2026-12-04

### Added
- `EntryStore::compacted_before()`: where compaction cut a store's history (0, the default, when never compacted),
  so a primary can tell its replicas, which must not answer time travel below it either.
- `EntryStore::raise_compacted_before(seq)`: a replica records its primary's boundary, so its own store refuses time
  travel below it, as the primary does. It only ever raises the boundary; the default fails, so a store that can't
  enforce it says so.

## [0.4.17] - 2026-12-04

### Added
- `Directory::check_login_guards(&Client, dn)`: what the login guards answer for an account from a client without
  checking a password (`Throttled` while the address or the account is locked in memory, as a bind answers before
  its password check; each refusal counts in `talaan_throttled_total`, as for a bind). A lock replicated from
  another member (`talaanLockedUntil`) isn't checked: it changes the entry. For callers that reuse an earlier
  successful login, such as the API gateway's decision cache. A bind uses the same checks.

## [0.4.16] - 2026-12-04

### Changed
- **A failed login no longer answers faster when the stored hash is cheap, missing or can't be checked.** It runs at
  least one Argon2id check at the configured cost: for an account with a legacy hash (`{SSHA}`, `{CRYPT}`, PBKDF2,
  bcrypt), with a hash too costly to check, with no password, or with no account at all, as for one with an ordinary
  hash. A legacy hash still verifies, and is still replaced at the next successful login.
- **A lock replicated from another member answers like a wrong password** (LDAP 49 `invalidCredentials`, HTTP 401),
  also after a restart: the login is still refused, the right password too, until the lock expires, and it counts
  towards this server's account and address lockouts like any failed login. A lock this server counted itself still
  answers "busy" (LDAP 51, HTTP 429), as before. Both are counted as `locked`.
- An account with several `userPassword` values gets a log warning (at most every 10 minutes): each login checks
  every value, so its logins take longer than other accounts'.

## [0.4.15] - 2026-12-04

### Security
- **A replica no longer brings back values under a protected OID** (security review N1, LOW):
  `Directory::replicate` drops values stored under the numeric OIDs of `userPassword`, `pwdReset`,
  `pwdAccountLockedTime` and `talaanLockedUntil` (with options or an `OID.` prefix) from the events it imports, and
  `drop_protected_oids(&mut DirectoryEvent)` lets a restore do the same (a talaan release calls it for `talaan restore`). They came from a server that didn't refuse
  them yet (0.5.3 or earlier). 0.4.13 already hid such a `userPassword` value from every read; now it isn't stored
  again.

## [0.4.14] - 2026-12-04

### Added
- **A login whose stored hash is never checked is no longer silent**: when a stored `{ARGON2}` hash needs more
  memory than the password checks are budgeted for (or more than the caps), the failed login is counted
  (`Observer::password_check_skipped("over_budget")`) and, with `Directory::with_warnings(sink)`, the sink gets a
  message naming the account, the hash's cost and the budget, and the fix (raise `argon2_memory_kib` or
  `max_concurrent_hashes`, or reset the password). At most one message per account every 10 minutes. Both are
  additive: without a sink nothing is logged, and an observer written for 0.4.13 is unaffected.

## [0.4.13] - 2026-12-04

### Security
- **Password checks stay within the memory the server budgets for** (security review MEDIUM-1). Each check holds
  gate slots in proportion to its hash's memory (in units of the configured cost), so the checks running at once
  never hold more than the gate's size times `argon2_memory_kib`. With `configure_argon2`, a stored or imported
  `{ARGON2}` hash needing more memory than the whole gate is refused on import and never checked (nothing is
  allocated): one imported 1 GiB hash can no longer make a few wrong binds allocate gigabytes. Such hashes are also
  re-made at the configured cost at the next login, a stronger one too, not only a weaker one. Without
  `configure_argon2` (as up to 0.4.12) nothing is refused or re-made: a big hash only waits for the whole gate.
- **After a reset, the change must be a real one** (MEDIUM-2): with `with_enforce_must_change`, a user whose
  password must change can't set the password they were given again (`AttributeError("password policy: …")`, LDAP
  19), and `pwdReset` stays. Without a pending change, setting the same password again is allowed as before.
- A reset forwarded by a cluster follower is checked again on the leader: someone who must change their own password
  first can't set anyone else's (LOW-1).
- **The protected attributes can't be written by OID** (security review LOW-5, rated MEDIUM): `2.5.4.35`
  (userPassword), and the OIDs of `pwdReset`, `pwdAccountLockedTime` and `talaanLockedUntil`, with or without
  `;options` or an `OID.` prefix, are refused in add, modify and rename ("use the attribute name"). By number,
  userPassword was stored in clear text, readable by anyone who could read the entry, and didn't change the
  password; the others were stored but had no effect. A value already stored under `2.5.4.35` is kept out of reads,
  history, the change feed, filters and compare like a password; the admin can still delete it. Writing them by name
  is unchanged. It stays in the event log and in backups, so treat any such value as disclosed: delete it, and
  change that user's password. Only the admin or a rule that writes every attribute could store one.

### Fixed
- `forbid_uid` checks a new password against the names the whole modify leaves (a `uid` added in the same modify
  counts), not those before it (LOW-4).
- A weaker or legacy hash is re-made only on the member that writes: a cluster follower no longer tries it at every
  login, which also ended the user's other web sessions (LOW-3). Logins that only ever reach followers upgrade once
  they reach the leader.

## [0.4.12] - 2026-12-04

### Added
- **Logins counted by transport**: `Directory::bind_via_transport(c, protocol, transport, dn, pw)` with `Transport`
  (`Plain`, `StartTls`, `Ldaps`, `Tls`), for a caller that knows more than `Client::tls` (the LDAP listener);
  `bind_via` passes `plain` or `tls` from the client. Observers get `Observer::login_via(protocol, transport,
  result)`, whose default calls `login(protocol, result)`, so an observer written for 0.4.11 still counts every
  login. A fixed set of values, so metric labels stay bounded.

### Fixed
- **`with_must_change_after_reset` no longer marks hashes the admin imports** (a migration, an LDIF restore): an add
  or modify by the admin whose new `userPassword` values are all hashes isn't a reset, so a directory migrated into
  a server with it on doesn't make every user change their password. Plain-text passwords (provisioning) and resets
  through Password Modify or `reset_password` are still marked.

## [0.4.11] - 2026-12-03

### Added
- **Must change at next login**, behind `with_enforce_must_change(true)` (off by default: `pwdReset` stays an
  ordinary attribute, so nothing changes on update, also for entries imported with a stale `pwdReset: TRUE`). When
  on, an entry with `pwdReset: TRUE` (draft-behera's attribute) may still bind, but every other operation made as
  that user (searches included) is refused with `Unwilling` starting with `MUST_CHANGE_FIRST` (LDAP
  unwillingToPerform, 53; `DirError::is_password_change_required()`) until they change their own password (Password
  Modify with the current one), which clears it. The root DSE stays readable, and the admin and API tokens are never
  held back. Apps that only check a bind (Gitea, Grafana, SSSD's login) still let the user in. A reset asks for it
  with `Directory::reset_password(who, target, new, must_change)` (a given or generated password, returned when
  generated, and `pwdReset: TRUE` in the same write), or over LDAP by writing `pwdReset: TRUE` with the new
  `userPassword`: whoever may write `pwdReset` (only the admin with `with_admin_only_account_state`, the default). A
  reset through `reset_password` sets it for anyone allowed to reset that password, even with
  `with_admin_only_account_state` on: it only adds a restriction to a password they may set anyway. Clearing it
  stays with the user's own change or the admin. `with_must_change_after_reset(true)` marks every password someone
  other than the user sets, LDAP and SCIM provisioning included. `must_change_password(dn)` tells a UI to go
  straight to the change form, and `must_change_enforced()` whether to offer the option. `pwdReset` takes TRUE or
  FALSE.

### Changed
- **Source-breaking for code that builds or fully matches `WriteOp::PasswordModify`:** it gains `must_change`
  (`#[serde(default)]`; add `must_change: false`, or match with `..`). Nothing in Talaan's own crates builds it. A
  reset made on a cluster follower is forwarded with the real principal, so the leader checks the rights, the policy
  and the hashing with its own current state (Patrick). During a rolling upgrade, an older leader ignores the field
  (the reset then doesn't mark the account).

## [0.4.10] - 2026-12-03

### Added
- **Password policy**: `Directory::with_password_policy(PasswordPolicy { min_length, max_length, require_classes,
  forbid_uid })`, read back with `password_policy()` for a form that shows its rules.
  Every new plain-text password must meet it, on every path (Password Modify, LDAP add and modify, SCIM, the web
  UI), the admin's resets and provisioning included; a refusal is `AttributeError("password policy: …")`, LDAP
  constraintViolation (19), naming the rule, never the password. Lengths count characters, not bytes; passwords
  aren't normalized. `require_classes` counts ASCII lowercase, uppercase, digits and everything else; `forbid_uid`
  refuses a password containing the entry's uid, cn or mail local part (each of 3+ characters, any case). A password
  the server generates meets it (or, if the policy can't be met by one, the request is refused). A hash the admin
  imports is exempt. `max_length` is at least 8 and at least `min_length`. The default (1 character, no maximum, no
  classes, no name check) accepts what 0.4.9 did, so updating within 0.4.x refuses nothing new; Talaan 0.6.0 sets
  8 and 1024 from its `[password]` section.
- **A stronger Argon2id cost**: `password::configure_argon2(Argon2Cost { m_kib, t, p })`, set once before the first
  password is hashed. It can only be raised: below 19456 KiB / 2 iterations / 1 lane (parallelism) it's refused, and
  above 1 GiB / 10 / 16 too. Old hashes keep working; one made with a weaker cost is re-made at the user's next
  successful login, through the normal write path and never failing the login
  (`Observer::password_upgrade(outcome)`). That changes the stored password, so the user's other web sessions end
  once.

### Security
- A stored or imported `{ARGON2}` hash asking for more than 1 GiB, 10 iterations or 16 lanes (parallelism) is
  refused on import and never verified (nothing is allocated for it), so one hostile or mistaken hash can't make
  every login to that account allocate gigabytes (found by Patrick).

## [0.4.9] - 2026-12-03

### Added
- `Observer::login(protocol, result)`: every login with a password is counted once, whatever the path, so failed
  logins over HTTP (the API, SCIM, the web UI, MCP, the API gateway's forward-auth) are visible, not only once an
  account or address locks (found by Patrick). `protocol`: `ldap`, `http`, `password_change` (the current
  password checked by a password change) or `http_token` (a wrong API token; failures only, since a good token comes
  with every request); `result`: `success`, `invalid_credentials`, `locked`, `busy` or `error` (any other refusal,
  such as a name with an empty password, not only a server fault). Anonymous binds aren't counted.
- `Directory::bind_via(client, protocol, dn, password)`: a login that names its protocol. `bind()` is `bind_via`
  with `ldap`, and HTTP Basic (`authenticate_http`) uses `http`.

## [0.4.8] - 2026-12-01

### Added
- `Directory::with_admin_only_account_state(bool)`: whether only the configured admin (and the API token) may set or
  clear the lockout and disable attributes (`talaanLockedUntil`, `pwdAccountLockedTime`, so also SCIM `active`).
  **On by default**, as in 0.4.6: embedders keep admin-only unless they turn it off. Off, the access rules decide on
  modify, add and rename, and `rights()` reports it the same way, as up to 0.4.5, so a delegated helpdesk may unlock
  and disable. talaan 0.5.2 turns it off by default (`[access] admin_only_account_state`), so a patch release
  doesn't stop helpdesks from disabling leavers; talaan 0.6.0 turns it on. Attribute options on these attributes
  stay refused either way, and the server still locks accounts after failed logins either way.

## [0.4.7] - 2026-12-01

### Security
- **Search filters could read password hashes** (GHSA-g898-9h32-wpw2, High; found by Patrick). Filters were matched
  before secrets were removed, so any logged-in user could tell whether a filter on `userPassword` matched: a
  substring filter such as `(&(uid=alice)(userPassword={ARGON2}$argon2id$…a*))`, one character at a time, read out
  every user's stored hash for offline cracking (fast for hashes imported from other directories), and
  `(userPassword;x=…)` read a value stored with an option in plain text. Filters now see only what the reader can
  read back: never `userPassword` (with any option), for anyone, the admin included, and no attribute the access
  rules hide. A filter on them matches no entry, now and as of any past time (`asOf`), on every path that searches
  (LDAP, `/api/v1/search`, the web UI, MCP). `compare()` refuses `userPassword` whatever its options (it was the
  exact name only). Affected since talaan-core 0.1.0.
- Attribute options on `userPassword`, the lockout attributes and server-kept attributes (`userPassword;x`,
  `talaanLockedUntil;x`, `modifiersName;x`) are refused on modify, add and rename, for everyone. A user with a
  write-everything rule could store `userPassword;x`: it skipped hashing and redaction, so its value came back to
  every reader and in the change feed and backups (logins were unaffected: they read `userPassword` itself). Options
  on other attributes (`description;lang-en`, `;binary`) still work (found by Patrick, confirmed by Franco).
- Secrets are redacted by the name before any `;option`, so a `userPassword;x` already stored by 0.4.6 or earlier no
  longer leaves the server (search, history, the change feed, webhooks) as soon as you upgrade. The admin's backup
  (`export_after`) still holds it, and the configured admin may delete it (deleting is the only change allowed). If
  non-admins had write-everything rules, or a tool ever wrote `userPassword` with an option: take a backup
  (`talaan backup -o backup.jsonl`), `grep -i 'userpassword;' backup.jsonl` for the entries, delete those values as
  the admin, and change those users' passwords. The old values stay stored (no longer shown) in each entry's history
  and in older backups until you compact (`talaan compact`) and replace the backups (found by Carl).

## [0.4.6] - 2026-12-01

### Added
- `Directory::is_directory_manager(who)`: the configured admin, or a user the access rules let read and write every
  attribute of every naming context (from `rights()` at each suffix). Worked out on each call, never stored: leaving
  a group or narrowing a rule ends it at once. A user whose own entry is a suffix doesn't become one through that
  suffix's `self` rule.

### Changed
- `events_after()` (the change feed) accepts directory managers, not only the configured admin. Password hashes stay
  out of it. `export_after()` (the raw log, for backups and replicas) stays the configured admin's.

### Security
- Lockout is the configured admin's: only the admin (and the server, after failed logins) may set or clear
  `talaanLockedUntil` and `pwdAccountLockedTime`, on modify, on add and on rename (as the new RDN, or an old RDN
  value deleted with `deleteoldrdn`). Access rules never grant them, so a user with a write-everything rule (a
  directory manager) can no longer unlock or disable accounts with a plain LDAP modify or SCIM. `rights()` leaves
  them out of `write` for everyone but the admin (found by Carl). This changes behaviour: a delegated helpdesk (any
  non-admin with write rules) can no longer unlock or disable accounts, and a SCIM `active` change (which maps to
  `pwdAccountLockedTime`) by a non-admin caller now gets 403. Unlocking and disabling are the configured admin's. A
  server-kept attribute (`modifiersName`, …) can no longer name an entry, for anyone (found by Carl).

## [0.4.5] - 2026-12-01

### Added
- `Directory::rights(who, dn)`: what a requester may do with one entry, from the same checks the server runs for each
  request, so it never reports more than the server allows: `read` (`Visible`), `write` (`Writable`: what a modify
  would be accepted for, without server-kept attributes, and without your own `userPassword`, which changes only
  through Password Modify), `add`, `delete`, `change_own_password` and `reset_password` (someone else's entry, by the
  admin or a user an access rule lets write `userPassword` there: password resets are delegable by rule). It answers
  from the rules only, so it doesn't tell whether the entry exists. `Acl::granted(who, right, target)` generalises
  `Acl::visible`. A test checks `rights()` against `modify()` for a set of cases.
- `Directory::timeline(who)`: the oldest and newest log positions a reader can travel between, with their times, for
  a time scrubber. `EntryStore::first_seq()` (a default for every store; a compacting store returns where its
  history is whole).
- `Rights`, `Writable`, `Timeline`, `LogPoint` and `Visible` are exported; `Visible` is `Eq`.
- Tested: a search on `manager` as of a past time returns the reports of that time (org trees in the 0.6.0 web UI).

### Changed
- crates.io metadata: `homepage` (the new site) and `categories`.

### Security
- `history()` of your own entry hides the attributes the access rules hide from you, as search does (found by
  Patrick).

## [0.4.4] - 2026-12-01

### Security
- **Your own password needs the current one, on every path** (found by Franco and Louie; one policy, per Kyle): a
  non-admin changing their own password through Password Modify must give the old one, which is checked like a bind
  (a wrong one counts toward lockout and throttling), and an access rule must still allow it (the built-in `self`
  rule does, so the default is unchanged; without it, e.g. `keep_default_rules = false`, self-service is off). A
  plain modify of your own `userPassword` (LDAP Modify, SCIM PATCH/PUT) is refused whatever the rules say, and
  points to Password Modify. Resetting someone else's password (admin, or a user with an access rule) is unchanged.
- **Password Modify by a user always stores a new hash** (found by Franco; in every earlier release): it wrote as the
  admin, so a new password that looked like a hash was kept as is, and a user (or a helpdesk role) could store a weak
  legacy hash such as `{MD5}` or `{CRYPT}` instead of Argon2id. Only the admin may store a hash; anyone else's text
  is hashed.
- **Bind timing no longer tells whether an account exists** (found by Patrick): a bind to a missing account, one
  without a password, or a locked or disabled one runs one Argon2id check too (against a fixed dummy hash).
- **Password checks are bounded** (found by Patrick): at most `min(CPUs, 4)` run at once (19 MiB each); up to 64
  more wait at most 2 s, and the rest are refused at once with "busy" (LDAP 51, HTTP 429), counted by
  `Observer::throttled(.., "hash_busy")`. `password::configure_gate(GateLimits)` sets the limits before the first
  check; `password::gate_stats()` gives waits, timeouts, refusals and checks in flight. A panic inside a check gives
  its slot back. `password::try_hash` / `try_verify` are the bounded forms; `hash` / `verify` still wait.
- **Searches by anyone but the admin can be bounded** (found by Patrick; opt-in in 0.4.x, per Kyle):
  `Directory::with_search_limits(SearchLimits)`. Off by default (every bound 0), because a sync account that silently
  got part of the users would be worse; `SearchLimits::recommended()` is 5,000 entries per search, 50,000 for a
  paged search, 10 s, with sync accounts in `exempt` (DNs and groups). `Directory::search_bounded(.., paged)` returns
  what was found and a `SearchEnd` (`Complete`, `SizeLimit`, `TimeLimit`), so LDAP answers with the entries up to the
  limit and sizeLimitExceeded (4) / timeLimitExceeded (3). A bounded search stops collecting one past the limit, so
  the limit bounds the work too. Paging still re-runs the search per page (a cursor is planned for 0.7.0).

### Changed
- A plain modify of **your own** `userPassword` (LDAP Modify, SCIM PATCH/PUT) is refused: use Password Modify
  (`ldappasswd -A -S`) or the web UI, which check the current password.
- Password Modify on your own DN without the current password is refused.
- With search limits on, `Directory::search` / `search_refs` refuse a result cut by them (rather than return part of
  it as if complete); `search_bounded` returns the part and says so.
- A full password-check gate answers "busy" (`DirError::Throttled`: LDAP 51, HTTP 429) instead of making the
  request wait without end.

### Added
- `Directory::with_vendor_version(..)`: the server sets the root DSE's `vendorVersion` to its own version. It used to
  be this crate's version (0.4.3 on Talaan 0.5.0). The default is unchanged, so existing callers behave as before.
- `Directory::admin_epoch()`: a fingerprint of the configured admin password (Argon2id, fixed salt). It is the same
  on every member and after a restart, and changes when the password does. talaan-web uses it to end admin logins
  after an admin password change. Use it only as key material inside a MAC, never show it.
- `password::epoch(..)`, the function behind it.

## [0.4.3] - 2026-11-30

### Added
- **Write forwarding in a cluster:** `Directory::with_forwarder(Arc<dyn Forwarder>)`. A follower sends a write
  (`WriteOp`: add, modify, delete, rename, password modify) to the leader instead of answering with a referral; the
  leader runs it with the same checks (`Directory::apply_forwarded`, which never forwards again), and the follower
  waits up to 2 s until it has applied the result, so a client reading back from the same member sees its write.
  Read-only replicas still refer. The transport is talaan-raft's (by Franco; design and transport by Carl).
- `Observer::forwarded_write(outcome)`: ok, stale (committed on the leader, but this member had not caught up
  within 2 s, so a read here right after may not show it yet), refused (the leader said no) or unavailable (no
  leader, or no answer). The write is reported as successful
  either way.
- `Principal`, `Client`, `DirError` and `Modification` are serializable.

## [0.4.2] - 2026-11-30

### Fixed
- `cn=Subschema` now defines every attribute type of RFC 4519, RFC 4524 (COSINE) and RFC 2307 (NIS), plus
  `nsAccountLock` and `authorizedService`, with their syntaxes and matching rules. Clients that check requested
  attribute names against the server's schema before searching (Python's ldap3, used by Authentik) refused names
  the schema didn't list: Authentik's group sync asks for `distinguishedName` and failed with "invalid attribute
  type distinguishedName" against Talaan 0.4.0–0.4.3. A test now asserts every name of those RFCs (and the ones our
  integration clients ask for) is defined, and that every syntax and matching rule used is published. Found by the
  Authentik integration test; root cause by Franco (by Carl). The four attributes RFC 2307 gives `caseExactIA5Match`
  advertise `caseIgnoreIA5Match`, because Talaan compares strings case-insensitively.

## [0.4.1] - 2026-11-30

### Security
- `memberOf` lists only groups the reader may read (direct and nested), and filters on `memberOf` see only
  those, so neither reveals hidden groups. Access rules still use the real membership. By Carl.

### Upgrade note
- With `keep_default_rules = false`, a non-admin service account that cannot read the groups (for example the bind
  DN of Keycloak or SSSD) now gets an empty `memberOf`: give it read access to `ou=groups`. The default rules let
  users read groups, so nothing changes there.

## [0.4.0] - 2026-11-30

### Added
- Feature `legacy-hashes`: verify password hashes migrated from other directories ({SSHA}, {SSHA256/384/512},
  {SHA*}, {CRYPT} with sha512crypt, sha256crypt or bcrypt, {PBKDF2-SHA1/256/512} in the OpenLDAP and passlib
  form, and 389-DS's {PBKDF2_SHA256}). They are stored as given, and the first successful login replaces them
  with Argon2id (recorded in history as `cn=talaan`). `password::scheme()` tells migration tools which hashes a
  build can verify.

### Security
- Only the admin (imports, restores, SCIM provisioning) may store a value that is already a hash. Anyone else's
  new `userPassword` is hashed as the text it is, so nobody can plant a weak or hostile hash.
- Stored work factors are capped (PBKDF2 2,000,000 rounds, sha-crypt 5,000,000, bcrypt cost 16): a hash past a
  cap never verifies, so one stored value cannot stall logins.
- A recognised hash this build cannot verify (`{MD5}`, `{CLEARTEXT}`, `{CRYPT}` with DES or MD5, ...) is
  replaced by the marker `{UNSUPPORTED}<scheme>`: no clear text or weak hash is kept, and it never verifies.
  A good hash that only this build cannot verify (no `legacy-hashes`) is kept byte for byte.
  Before, it was hashed as if it were the password.
- The upgrade to Argon2id at login hashes outside the write lock and swaps only the exact old value.

## [0.3.0] - 2026-11-30

### Added
- `Consensus` port (`writable`, `propose`) and `Directory::with_consensus` / `apply_committed`: a cluster layer
  (talaan-raft) orders every write; `DirError::Unavailable` while there is no leader.
- `FailureReporter` port and `with_failure_reporter`: replicas and cluster followers send failed logins to the
  writer, which writes the account lock (`talaanLockedUntil`) into the log, so a lock applies on every server.
  A leader still catching up counts locally only. `record_remote_bind_failure` (admin).
- Schema rules (`domain::schema`, `with_schema`): required attributes of standard classes and the syntax of
  well-known attributes; unknown classes stay open.
- Binary attributes (`is_binary`, exact comparison) and `;binary` / `;option` handling in attribute names.
- Referral entries (RFC 3296): `search_refs` returns continuation references; writes below a referral get
  `Referral`; `manage_dsa_it` treats them as plain entries.
- SASL EXTERNAL support: `bind_external`.
- Historical `memberOf` in time travel; `wait_for_events` for long-poll replication.

### Changed
- `person` and other standard classes now require their attributes (turn off with `with_schema(false)`).

## [0.2.0] - 2026-11-29

### Changes
- Access rules (`domain::acl`): allow-only rules per subtree, subject (anyone, anonymous, users, self, dn, group) and attribute.
- Login lockout per account and per client address, and a per-IP token-bucket rate limit (`domain::limiter`, `Directory::throttle`).
- `Directory::rename` (modrdn): entries and whole subtrees, atomically, with references in `member`/`uniqueMember`/`owner`/... updated.
- Deletes also remove references to the deleted entry (referential integrity); `delete` now returns every event.
- `Directory::password_modify` (RFC 3062), with generated passwords.
- Read-only replica mode (`read_only`, `replicate`) and `DirError::Referral`.
- Several naming contexts (`with_suffixes`); bootstrap creates each.
- Standard object-class inheritance (inetOrgPerson ⊂ organizationalPerson ⊂ person ⊂ top, ...).
- Computed `memberOf`, filterable.
- Disabled accounts: `pwdAccountLockedTime` refuses logins.
- Argon2id runs at most once per CPU (bounded memory under login floods).
- Ports: `EntryStore::candidates`, `candidates_at`, `commit_batch`, `import`; `Observer::throttled`, `Observer::replication`.
- Events: `EventKind::Renamed` and the `from` field.
- Breaking: `bind` and `authenticate_http` take a `Client`; `bootstrap` takes all suffixes; `Scope` moved to `domain::dn`.

## [0.1.1] - 2026-11-29

### Changed
- Follow talaan-core 0.1.1.

## [0.1.0] - 2026-11-29

### Added
- First release, split out of the Talaan workspace.
