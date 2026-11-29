# talaan-core

Talaan's directory model and use cases: no I/O, no protocols.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. This crate holds the domain model (DNs, entries, RFC 4515 filters, events, Argon2id passwords) and the `Directory` use cases. It has no I/O and no protocol code; every other Talaan crate builds on it through its ports (`EntryStore`, `EventSink`, `Observer`).

```toml
[dependencies]
talaan-core = { git = "https://github.com/talaan-dev/talaan-core", tag = "v0.2.0" }
```

License: Apache-2.0
