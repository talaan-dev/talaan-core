//! Use-case tests for `Directory` against an in-memory store.

use std::sync::{Arc, Mutex};
use talaan_core::domain::event::replay;
use talaan_core::*;

/// The simplest correct store: the log, with the projection rebuilt on every read.
#[derive(Default)]
struct MemStore {
    log: Mutex<Vec<DirectoryEvent>>,
}

impl MemStore {
    fn state(&self) -> std::collections::BTreeMap<String, Entry> {
        replay(self.log.lock().unwrap().iter())
    }
}

impl EntryStore for MemStore {
    fn get(&self, dn: &str) -> Result<Option<Entry>, StoreError> {
        Ok(self.state().get(dn).cloned())
    }
    fn all(&self) -> Result<Vec<Entry>, StoreError> {
        Ok(self.state().into_values().collect())
    }
    fn has_children(&self, dn: &str) -> Result<bool, StoreError> {
        Ok(self
            .state()
            .keys()
            .any(|k| talaan_core::domain::dn::parent(k) == Some(dn)))
    }
    fn commit_batch(&self, evs: Vec<PendingEvent>) -> Result<Vec<DirectoryEvent>, StoreError> {
        let mut log = self.log.lock().unwrap();
        let mut out = vec![];
        for p in evs {
            let ev = DirectoryEvent {
                seq: log.len() as u64 + 1,
                at_ms: p.at_ms,
                actor: p.actor,
                dn: p.dn,
                kind: p.kind,
                entry: p.entry,
                from: p.from,
            };
            log.push(ev.clone());
            out.push(ev);
        }
        Ok(out)
    }
    fn import(&self, ev: &DirectoryEvent) -> Result<(), StoreError> {
        let mut log = self.log.lock().unwrap();
        if ev.seq != log.len() as u64 + 1 {
            return Err(StoreError("gap".into()));
        }
        log.push(ev.clone());
        Ok(())
    }
    fn head(&self) -> Result<u64, StoreError> {
        Ok(self.log.lock().unwrap().len() as u64)
    }
    fn events_after(&self, after: u64, limit: usize) -> Result<Vec<DirectoryEvent>, StoreError> {
        Ok(self
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.seq > after)
            .take(limit)
            .cloned()
            .collect())
    }
    fn seq_at_time(&self, at_ms: u64) -> Result<u64, StoreError> {
        Ok(self
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.at_ms <= at_ms)
            .map(|e| e.seq)
            .max()
            .unwrap_or(0))
    }
    fn entries_at(&self, seq: u64) -> Result<Vec<Entry>, StoreError> {
        Ok(
            replay(self.log.lock().unwrap().iter().filter(|e| e.seq <= seq))
                .into_values()
                .collect(),
        )
    }
    fn history(&self, dn: &str) -> Result<Vec<DirectoryEvent>, StoreError> {
        Ok(self
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.dn == dn || e.from.as_deref() == Some(dn))
            .cloned()
            .collect())
    }
    fn count(&self) -> Result<u64, StoreError> {
        Ok(self.state().len() as u64)
    }
}

const ADMIN_PW: &str = "admin-password-long";

fn admin() -> Principal {
    Principal::Admin("cn=admin,dc=x".into())
}

fn dir_with(f: impl FnOnce(Directory) -> Directory) -> (Arc<MemStore>, Directory) {
    let store = Arc::new(MemStore::default());
    let d = Directory::new(store.clone(), vec![], "dc=x", "cn=admin,dc=x", ADMIN_PW).unwrap();
    let d = f(d);
    d.bootstrap(&["dc=x".into()]).unwrap();
    (store, d)
}

fn person(uid: &str) -> Entry {
    Entry::new(format!("uid={uid},ou=people,dc=x"))
        .with("objectClass", &["inetOrgPerson"])
        .with("sn", &[uid])
        .with("userPassword", &[&format!("{uid}-password")])
}

fn all() -> Filter {
    Filter::Present("objectClass".into())
}

#[test]
fn rename_moves_subtree_and_fixes_group_members() {
    let (_, d) = dir_with(|d| d);
    let a = admin();
    d.add(
        &a,
        Entry::new("ou=sales,dc=x").with("objectClass", &["organizationalUnit"]),
    )
    .unwrap();
    d.add(
        &a,
        Entry::new("uid=ana,ou=sales,dc=x")
            .with("objectClass", &["inetOrgPerson"])
            .with("sn", &["A"]),
    )
    .unwrap();
    d.add(
        &a,
        Entry::new("cn=team,ou=groups,dc=x")
            .with("objectClass", &["groupOfNames"])
            .with("member", &["uid=ana,ou=sales,dc=x"]),
    )
    .unwrap();

    // Rename the OU: the child follows, the group's member value follows.
    let evs = d
        .rename(&a, "ou=sales,dc=x", "ou=Revenue", true, None)
        .unwrap();
    assert_eq!(evs.len(), 3, "ou + child + group");
    assert!(d.store().get("ou=sales,dc=x").unwrap().is_none());
    let ou = d.store().get("ou=revenue,dc=x").unwrap().unwrap();
    assert!(
        ou.has_value("ou", "Revenue") && !ou.has_value("ou", "sales"),
        "old RDN value deleted"
    );
    assert!(d.store().get("uid=ana,ou=revenue,dc=x").unwrap().is_some());
    let team = d.store().get("cn=team,ou=groups,dc=x").unwrap().unwrap();
    assert_eq!(team.get("member").unwrap(), ["uid=ana,ou=Revenue,dc=x"]);

    // Move a leaf to another parent.
    d.rename(
        &a,
        "uid=ana,ou=revenue,dc=x",
        "uid=ana",
        true,
        Some("ou=people,dc=x"),
    )
    .unwrap();
    assert!(d.store().get("uid=ana,ou=people,dc=x").unwrap().is_some());

    // History follows the entry across the rename.
    let h = d.history(&a, "uid=ana,ou=people,dc=x").unwrap();
    assert_eq!(h.last().unwrap().kind, EventKind::Renamed);

    // Rules: no overwrite, no moving below itself, target parent must exist.
    d.add(&a, person("bob")).unwrap();
    assert_eq!(
        d.rename(&a, "uid=bob,ou=people,dc=x", "uid=ana", true, None),
        Err(DirError::AlreadyExists)
    );
    assert!(matches!(
        d.rename(
            &a,
            "ou=people,dc=x",
            "ou=p2",
            true,
            Some("uid=bob,ou=people,dc=x")
        ),
        Err(DirError::Unwilling(_))
    ));
    assert_eq!(
        d.rename(
            &a,
            "uid=bob,ou=people,dc=x",
            "uid=bob",
            true,
            Some("ou=nowhere,dc=x")
        ),
        Err(DirError::NoSuchObject)
    );
}

#[test]
fn delete_removes_group_references() {
    let (_, d) = dir_with(|d| d);
    let a = admin();
    d.add(&a, person("cy")).unwrap();
    d.add(
        &a,
        Entry::new("cn=g,ou=groups,dc=x")
            .with("objectClass", &["groupOfNames"])
            .with("member", &["uid=cy,ou=people,dc=x", "uid=z,dc=x"]),
    )
    .unwrap();
    let evs = d.delete(&a, "UID=cy, ou=people,dc=x").unwrap();
    assert_eq!(evs.len(), 2);
    assert_eq!(
        d.store()
            .get("cn=g,ou=groups,dc=x")
            .unwrap()
            .unwrap()
            .get("member")
            .unwrap(),
        ["uid=z,dc=x"]
    );
}

#[test]
fn access_rules_delegate_a_subtree_and_hide_attributes() {
    let rules = vec![
        AclRule::new(
            "ou=branch,dc=x",
            "group:cn=branch-admins,ou=groups,dc=x",
            &["read", "write", "add", "delete"],
            None,
        )
        .unwrap(),
        AclRule::new("ou=people,dc=x", "anonymous", &["read"], Some(&["cn"])).unwrap(),
    ];
    let (_, d) = dir_with(|d| d.with_acl(rules, true));
    let a = admin();
    let c = Client::default();
    d.add(
        &a,
        Entry::new("ou=branch,dc=x").with("objectClass", &["organizationalUnit"]),
    )
    .unwrap();
    d.add(&a, person("boss").with("cn", &["Boss"])).unwrap();
    d.add(
        &a,
        Entry::new("cn=branch-admins,ou=groups,dc=x")
            .with("objectClass", &["groupOfNames"])
            .with("member", &["uid=boss,ou=people,dc=x"]),
    )
    .unwrap();
    let boss = d
        .bind(&c, "uid=boss,ou=people,dc=x", "boss-password")
        .unwrap();
    // Delegated admin inside the branch, not outside.
    d.add(
        &boss,
        Entry::new("uid=new,ou=branch,dc=x")
            .with("objectClass", &["inetOrgPerson"])
            .with("sn", &["N"]),
    )
    .unwrap();
    assert_eq!(d.add(&boss, person("x")), Err(DirError::InsufficientAccess));
    d.delete(&boss, "uid=new,ou=branch,dc=x").unwrap();
    // Default rule: a user may change their own password, not their mail.
    d.modify(
        &boss,
        "uid=boss,ou=people,dc=x",
        &[Modification::Replace(
            "userPassword".into(),
            vec!["n3w-password".into()],
        )],
    )
    .unwrap();
    assert_eq!(
        d.modify(
            &boss,
            "uid=boss,ou=people,dc=x",
            &[Modification::Replace("mail".into(), vec!["a@b".into()])]
        ),
        Err(DirError::InsufficientAccess)
    );
    // Anonymous may read only `cn` under people, and cannot filter on hidden attributes.
    let anon = Principal::Anonymous;
    let r = d
        .search(
            &anon,
            "ou=people,dc=x",
            Scope::One,
            &Filter::Equal("cn".into(), "Boss".into()),
            &[],
            None,
        )
        .unwrap();
    assert_eq!(r.len(), 1);
    assert!(r[0].get("sn").is_none() && r[0].get("cn").is_some());
    assert!(
        d.search(
            &anon,
            "ou=people,dc=x",
            Scope::One,
            &Filter::Equal("sn".into(), "boss".into()),
            &[],
            None
        )
        .unwrap()
        .is_empty()
    );
}

#[test]
fn failed_logins_lock_the_account_then_the_ip() {
    static NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1_000);
    fn clock() -> u64 {
        NOW.load(std::sync::atomic::Ordering::SeqCst)
    }
    let policy = BindPolicy {
        account_failures: 3,
        account_lockout_ms: 60_000,
        ip_failures: 5,
        ip_lockout_ms: 120_000,
        window_ms: 60_000,
    };
    let (_, d) = dir_with(|d| d.with_bind_policy(policy).with_clock(clock));
    d.add(&admin(), person("dee")).unwrap();
    d.add(&admin(), person("eve")).unwrap();
    let c = Client {
        ip: Some("10.0.0.9".parse().unwrap()),
        tls: false,
    };
    for _ in 0..3 {
        assert_eq!(
            d.bind(&c, "uid=dee,ou=people,dc=x", "wrong"),
            Err(DirError::InvalidCredentials)
        );
    }
    // Locked even with the right password, until the lockout passes.
    assert!(matches!(
        d.bind(&c, "uid=dee,ou=people,dc=x", "dee-password"),
        Err(DirError::Throttled { .. })
    ));
    NOW.store(1_000 + 60_001, std::sync::atomic::Ordering::SeqCst);
    assert!(d.bind(&c, "uid=dee,ou=people,dc=x", "dee-password").is_ok());
    // Spraying several accounts from one IP locks the IP (5 failures in the new window).
    for _ in 0..2 {
        let _ = d.bind(&c, "uid=eve,ou=people,dc=x", "wrong");
    }
    for _ in 0..3 {
        let _ = d.bind(&c, "uid=nobody,ou=people,dc=x", "wrong");
    }
    assert!(matches!(
        d.bind(&c, "uid=eve,ou=people,dc=x", "eve-password"),
        Err(DirError::Throttled { .. })
    ));
    let other_ip = Client {
        ip: Some("10.0.0.10".parse().unwrap()),
        tls: false,
    };
    assert!(
        d.bind(&other_ip, "uid=eve,ou=people,dc=x", "eve-password")
            .is_ok(),
        "other clients unaffected"
    );
}

#[test]
fn rate_limit_per_ip() {
    let (_, d) = dir_with(|d| d.with_rate_limit(1.0, 2.0));
    let c = Client {
        ip: Some("192.0.2.1".parse().unwrap()),
        tls: false,
    };
    assert!(d.throttle(&c).is_ok());
    assert!(d.throttle(&c).is_ok());
    assert!(matches!(d.throttle(&c), Err(DirError::Throttled { .. })));
    assert!(
        d.throttle(&Client::default()).is_ok(),
        "no IP (in-process) is never limited"
    );
}

#[test]
fn password_modify_generates_or_sets() {
    let (_, d) = dir_with(|d| d);
    let c = Client::default();
    d.add(&admin(), person("fe")).unwrap();
    let fe = d.bind(&c, "uid=fe,ou=people,dc=x", "fe-password").unwrap();
    // Own password, with the old one.
    assert_eq!(
        d.password_modify(&c, &fe, None, Some("fe-password"), Some("fe-new-password"))
            .unwrap(),
        None
    );
    assert!(
        d.bind(&c, "uid=fe,ou=people,dc=x", "fe-new-password")
            .is_ok()
    );
    assert_eq!(
        d.password_modify(&c, &fe, None, Some("wrong"), Some("x-y-z-long")),
        Err(DirError::InvalidCredentials)
    );
    // Admin resets by short name, a password is generated.
    let generated = d
        .password_modify(&c, &admin(), Some("fe"), None, None)
        .unwrap()
        .unwrap();
    assert!(generated.len() >= 20);
    assert!(d.bind(&c, "uid=fe,ou=people,dc=x", &generated).is_ok());
    // A user cannot reset someone else's.
    d.add(&admin(), person("gi")).unwrap();
    assert_eq!(
        d.password_modify(&c, &fe, Some("gi"), None, Some("hijacked-password")),
        Err(DirError::InsufficientAccess)
    );
}

#[test]
fn replica_refuses_writes_and_applies_the_primary_log() {
    let (primary_store, primary) = dir_with(|d| d);
    primary.add(&admin(), person("ha")).unwrap();
    // A replica: empty store, no bootstrap, read-only.
    let store = Arc::new(MemStore::default());
    let replica = Directory::new(store.clone(), vec![], "dc=x", "cn=admin,dc=x", ADMIN_PW)
        .unwrap()
        .read_only("ldap://primary:3389".into());
    for ev in primary_store.events_after(0, 100).unwrap() {
        replica.replicate(&ev).unwrap();
    }
    assert_eq!(store.head().unwrap(), primary_store.head().unwrap());
    let found = replica
        .search(
            &admin(),
            "dc=x",
            Scope::Sub,
            &Filter::Equal("uid".into(), "ha".into()),
            &[],
            None,
        )
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(
        replica.add(&admin(), person("x")),
        Err(DirError::Referral("ldap://primary:3389".into()))
    );
    // Users log in on the replica with the replicated hashes.
    assert!(
        replica
            .bind(&Client::default(), "uid=ha,ou=people,dc=x", "ha-password")
            .is_ok()
    );
}

#[test]
fn object_class_superclasses_are_added() {
    let (_, d) = dir_with(|d| d);
    d.add(&admin(), person("ivy")).unwrap();
    let ivy = d.store().get("uid=ivy,ou=people,dc=x").unwrap().unwrap();
    for c in ["inetOrgPerson", "organizationalPerson", "person", "top"] {
        assert!(ivy.has_value("objectClass", c), "{c}");
    }
    // The filter Keycloak uses by default.
    let kc = Filter::And(vec![
        Filter::Equal("objectClass".into(), "inetOrgPerson".into()),
        Filter::Equal("objectclass".into(), "organizationalPerson".into()),
    ]);
    assert_eq!(
        d.search(&admin(), "ou=people,dc=x", Scope::One, &kc, &[], None)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn disabled_accounts_cannot_log_in() {
    let (_, d) = dir_with(|d| d);
    let c = Client::default();
    d.add(&admin(), person("jo")).unwrap();
    d.modify(
        &admin(),
        "uid=jo,ou=people,dc=x",
        &[Modification::Replace(
            "pwdAccountLockedTime".into(),
            vec!["000001010000Z".into()],
        )],
    )
    .unwrap();
    assert_eq!(
        d.bind(&c, "uid=jo,ou=people,dc=x", "jo-password"),
        Err(DirError::InvalidCredentials)
    );
    d.modify(
        &admin(),
        "uid=jo,ou=people,dc=x",
        &[Modification::Delete("pwdAccountLockedTime".into(), vec![])],
    )
    .unwrap();
    assert!(d.bind(&c, "uid=jo,ou=people,dc=x", "jo-password").is_ok());
}

#[test]
fn member_of_is_computed_and_filterable() {
    let (_, d) = dir_with(|d| d);
    d.add(&admin(), person("kim")).unwrap();
    d.add(&admin(), person("lee")).unwrap();
    d.add(
        &admin(),
        Entry::new("cn=admins,ou=groups,dc=x")
            .with("objectClass", &["groupOfNames"])
            .with("member", &["uid=kim,ou=people,dc=x"]),
    )
    .unwrap();
    let mo = Filter::Equal("memberOf".into(), "cn=admins,ou=groups,dc=x".into());
    let r = d
        .search(
            &admin(),
            "ou=people,dc=x",
            Scope::One,
            &mo,
            &["memberOf".into()],
            None,
        )
        .unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].get("memberOf").unwrap(), ["cn=admins,ou=groups,dc=x"]);
    // Not returned unless asked for, like other server-managed attributes.
    let r = d
        .search(
            &admin(),
            "uid=kim,ou=people,dc=x",
            Scope::Base,
            &all(),
            &[],
            None,
        )
        .unwrap();
    assert!(r[0].get("memberOf").is_none());
}

#[test]
fn several_naming_contexts() {
    let store = Arc::new(MemStore::default());
    let d = Directory::new(store, vec![], "dc=x", "cn=admin,dc=x", ADMIN_PW)
        .unwrap()
        .with_suffixes(&["dc=child,dc=x".into(), "dc=other,dc=org".into()])
        .unwrap();
    d.bootstrap(&[
        "dc=x".into(),
        "dc=child,dc=x".into(),
        "dc=other,dc=org".into(),
    ])
    .unwrap();
    assert_eq!(d.root_dse().get("namingContexts").unwrap().len(), 3);
    d.add(
        &admin(),
        Entry::new("uid=o,ou=people,dc=other,dc=org")
            .with("objectClass", &["inetOrgPerson"])
            .with("sn", &["O"]),
    )
    .unwrap();
    let r = d
        .search(&admin(), "dc=other,dc=org", Scope::Sub, &all(), &[], None)
        .unwrap();
    assert_eq!(r.len(), 4, "suffix, people, groups, user");
    assert!(matches!(
        d.add(
            &admin(),
            Entry::new("uid=n,dc=nope").with("objectClass", &["top"])
        ),
        Err(DirError::Unwilling(_))
    ));
}
