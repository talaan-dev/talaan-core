# talaan-core

Talaan's directory model and use cases: no I/O, no protocols.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. This crate holds the domain model (DNs, entries, RFC 4515 filters, events, Argon2id passwords) and the `Directory` use cases. It has no I/O and no protocol code; every other Talaan crate builds on it through its ports (`EntryStore`, `EventSink`, `Observer`).

In 0.4: the `cn=Subschema` entry, computed operational attributes, optional nested groups (`with_nested_groups`), `memberOf` limited to groups the reader may see (0.4.1), and the `legacy-hashes` feature, which verifies password hashes migrated from OpenLDAP, 389-DS and FreeIPA and upgrades them to Argon2id at login.

Docs: https://talaan-dev.github.io/docs/

```toml
[dependencies]
talaan-core = "0.4"
```

License: Apache-2.0
