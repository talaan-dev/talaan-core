# talaan-core

Talaan's directory model and use cases: no I/O, no protocols.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. This crate holds the domain model (DNs, entries, RFC 4515 filters, events, Argon2id passwords) and the `Directory` use cases. It has no I/O and no protocol code; every other Talaan crate builds on it through its ports (`EntryStore`, `EventSink`, `Observer`, `Consensus`, `Forwarder`).

In 0.4: the `cn=Subschema` entry, computed operational attributes, optional nested groups (`with_nested_groups`), `memberOf` limited to groups the reader may see (0.4.1), and the `legacy-hashes` feature, which verifies password hashes migrated from OpenLDAP, 389-DS and FreeIPA and upgrades them to Argon2id at login.

Since 0.4.3: write forwarding in a cluster (additive; Talaan 0.5 uses it). With `Directory::with_forwarder`, a follower sends a write (`WriteOp`) to the leader through a `Forwarder` (talaan-raft provides one), the leader runs it with `apply_forwarded`, and the follower waits until it has applied the result, so a client sees its own write on any member.

Since 0.4.15: `drop_protected_oids` (used by `Directory::replicate`; call it on each event when restoring) drops values stored under a protected attribute's numeric OID from replayed events.

Since 0.4.14: a login whose stored hash is too costly to check is counted (`Observer::password_check_skipped`) and, with `Directory::with_warnings`, reported with the account and the fix.

Since 0.4.13: password checks stay within the configured memory budget (a hash needing more is refused on import and never checked), a reset's change must be a real one, and the protected attributes can't be written by OID (security fixes).

Since 0.4.12: logins counted by transport (`Directory::bind_via_transport`, `Observer::login_via`: plain, starttls, ldaps or tls), and `with_must_change_after_reset` leaves hashes the admin imports unmarked.

Since 0.4.11: must change at next login (`Directory::with_enforce_must_change`, off by default; with it on, `reset_password(.., must_change)` marks the account `pwdReset: TRUE`, and the user may then only change their own password).

Since 0.4.10: password rules for every new plain-text password (`Directory::with_password_policy`, read back with `password_policy()`) and a stronger-only Argon2id cost (`password::configure_argon2`), with weaker hashes re-made at the next login. Since 0.4.8: `with_admin_only_account_state` (only the admin locks, unlocks or disables accounts).

Docs: https://talaan-dev.github.io/docs/

```toml
[dependencies]
talaan-core = "0.4"
```

License: Apache-2.0
