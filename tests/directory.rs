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
        .with("cn", &[uid])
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
            .with("cn", &["ana"])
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
            .with("cn", &["new"])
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
    // In the past: before kim was added to the group, memberOf was empty.
    let before = d.store().head().unwrap() - 1;
    d.modify(
        &admin(),
        "cn=admins,ou=groups,dc=x",
        &[Modification::Add(
            "member".into(),
            vec!["uid=lee,ou=people,dc=x".into()],
        )],
    )
    .unwrap();
    let then = d
        .search(
            &admin(),
            "uid=lee,ou=people,dc=x",
            Scope::Base,
            &all(),
            &["memberOf".into()],
            Some(talaan_core::AsOf::Seq(before)),
        )
        .unwrap();
    assert!(
        then[0].get("memberOf").is_none(),
        "lee was not a member then"
    );
    let now = d
        .search(
            &admin(),
            "uid=lee,ou=people,dc=x",
            Scope::Base,
            &all(),
            &["memberOf".into()],
            None,
        )
        .unwrap();
    assert_eq!(
        now[0].get("memberOf").unwrap(),
        ["cn=admins,ou=groups,dc=x"]
    );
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
            .with("cn", &["o"])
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

#[test]
fn lockout_is_cluster_wide_through_the_log() {
    let policy = BindPolicy {
        account_failures: 2,
        account_lockout_ms: 60_000,
        ip_failures: 0,
        ip_lockout_ms: 0,
        window_ms: 60_000,
    };
    let (primary_store, primary) = dir_with(|d| d.with_bind_policy(policy));
    primary.add(&admin(), person("max")).unwrap();
    // A replica that reports failures to "the primary" (here: straight into it).
    struct ToPrimary(Arc<Directory>);
    impl FailureReporter for ToPrimary {
        fn report_bind_failure(&self, dn: &str, ip: Option<std::net::IpAddr>) {
            self.0
                .record_remote_bind_failure(&Principal::Admin("cn=admin,dc=x".into()), dn, ip)
                .unwrap();
        }
    }
    let primary = Arc::new(primary);
    let replica_store = Arc::new(MemStore::default());
    let replica = Directory::new(
        replica_store.clone(),
        vec![],
        "dc=x",
        "cn=admin,dc=x",
        ADMIN_PW,
    )
    .unwrap()
    .with_bind_policy(policy)
    .read_only("ldap://primary".into())
    .with_failure_reporter(Arc::new(ToPrimary(primary.clone())));
    let sync = |r: &Directory| {
        let have = replica_store.head().unwrap();
        for ev in primary_store.events_after(have, 100).unwrap() {
            r.replicate(&ev).unwrap();
        }
    };
    sync(&replica);
    let c = Client::default();
    // Two failures on the replica lock the account on the primary...
    for _ in 0..2 {
        assert_eq!(
            replica.bind(&c, "uid=max,ou=people,dc=x", "wrong"),
            Err(DirError::InvalidCredentials)
        );
    }
    let locked = primary
        .store()
        .get("uid=max,ou=people,dc=x")
        .unwrap()
        .unwrap();
    assert!(
        locked.first(LOCKED_UNTIL).is_some(),
        "primary wrote the lock"
    );
    // ...the lock replicates, and the replica refuses even the right password.
    sync(&replica);
    assert!(matches!(
        replica.bind(&c, "uid=max,ou=people,dc=x", "max-password"),
        Err(DirError::Throttled { .. })
    ));
    assert!(matches!(
        primary.bind(&c, "uid=max,ou=people,dc=x", "max-password"),
        Err(DirError::Throttled { .. })
    ));
    // The admin can unlock by removing the attribute.
    primary
        .modify(
            &admin(),
            "uid=max,ou=people,dc=x",
            &[Modification::Delete(LOCKED_UNTIL.into(), vec![])],
        )
        .unwrap();
    sync(&replica);
    assert!(
        replica
            .bind(&c, "uid=max,ou=people,dc=x", "max-password")
            .is_ok()
    );
}

#[test]
fn long_poll_wakes_on_a_new_event() {
    let (_, d) = dir_with(|d| d);
    let d = Arc::new(d);
    let head = d.store().head().unwrap();
    // Nothing new: returns after the timeout with the same head.
    let t = std::time::Instant::now();
    assert_eq!(
        d.wait_for_events(head, std::time::Duration::from_millis(100))
            .unwrap(),
        head
    );
    assert!(t.elapsed() >= std::time::Duration::from_millis(90));
    // A write from another thread wakes the waiter early.
    let d2 = d.clone();
    let writer = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(50));
        d2.add(&admin(), person("nia")).unwrap();
    });
    let t = std::time::Instant::now();
    let new_head = d
        .wait_for_events(head, std::time::Duration::from_secs(5))
        .unwrap();
    writer.join().unwrap();
    assert!(new_head > head && t.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn referrals_point_a_subtree_at_another_server() {
    let (_, d) = dir_with(|d| d);
    let a = admin();
    d.add(
        &a,
        Entry::new("ou=branch,dc=x")
            .with("objectClass", &["referral", "extensibleObject"])
            .with("ref", &["ldap://branch.example.org/ou=branch,dc=x"]),
    )
    .unwrap();
    d.add(&a, person("hq")).unwrap();
    // A subtree search returns local entries plus a continuation reference.
    let (entries, refs) = d
        .search_refs(&a, "dc=x", Scope::Sub, &all(), &[], None, false)
        .unwrap();
    assert_eq!(
        refs,
        vec!["ldap://branch.example.org/ou=branch,dc=x".to_string()]
    );
    assert!(
        entries.iter().all(|e| !e.dn.contains("ou=branch")),
        "the referral entry itself is not returned"
    );
    // Inside the referred subtree: a referral result.
    assert_eq!(
        d.search(&a, "uid=x,ou=branch,dc=x", Scope::Base, &all(), &[], None),
        Err(DirError::Referral(
            "ldap://branch.example.org/ou=branch,dc=x".into()
        ))
    );
    assert!(matches!(
        d.add(&a, person("x").with("ou", &["b"]))
            .map(|_| ())
            .and_then(|_| d.add(
                &a,
                Entry::new("uid=y,ou=branch,dc=x").with("objectClass", &["top"])
            )),
        Err(DirError::Referral(_))
    ));
    assert!(matches!(
        d.rename(
            &a,
            "uid=hq,ou=people,dc=x",
            "uid=hq",
            true,
            Some("ou=branch,dc=x")
        ),
        Err(DirError::Referral(_))
    ));
    // ManageDsaIT: the admin sees and edits the referral entry itself.
    let (entries, refs) = d
        .search_refs(
            &a,
            "ou=branch,dc=x",
            Scope::Base,
            &all(),
            &["ref".into()],
            None,
            true,
        )
        .unwrap();
    assert!(refs.is_empty() && entries.len() == 1);
    d.modify(
        &a,
        "ou=branch,dc=x",
        &[Modification::Replace(
            "ref".into(),
            vec!["ldap://new.example.org/ou=branch,dc=x".into()],
        )],
    )
    .unwrap();
}

#[test]
fn consensus_applies_every_write_on_every_member() {
    use std::sync::OnceLock;
    // A toy "cluster": proposing applies the batch on both members, leader last.
    struct Toy {
        members: OnceLock<Vec<Arc<Directory>>>,
        leader: bool,
    }
    impl Consensus for Toy {
        fn writable(&self) -> Result<(), DirError> {
            if self.leader {
                Ok(())
            } else {
                Err(DirError::Referral("ldap://leader".into()))
            }
        }
        fn propose(&self, batch: Vec<PendingEvent>) -> Result<Vec<DirectoryEvent>, DirError> {
            let m = self.members.get().unwrap();
            m[1].apply_committed(batch.clone())?;
            m[0].apply_committed(batch)
        }
    }
    let make = |toy: Arc<Toy>| {
        let store = Arc::new(MemStore::default());
        (
            store.clone(),
            Arc::new(
                Directory::new(store, vec![], "dc=x", "cn=admin,dc=x", ADMIN_PW)
                    .unwrap()
                    .with_consensus(toy),
            ),
        )
    };
    let leader_toy = Arc::new(Toy {
        members: OnceLock::new(),
        leader: true,
    });
    let follower_toy = Arc::new(Toy {
        members: OnceLock::new(),
        leader: false,
    });
    let (ls, leader) = make(leader_toy.clone());
    let (fs, follower) = make(follower_toy.clone());
    leader_toy
        .members
        .set(vec![leader.clone(), follower.clone()])
        .ok()
        .unwrap();
    follower_toy
        .members
        .set(vec![follower.clone(), leader.clone()])
        .ok()
        .unwrap();
    leader.bootstrap(&["dc=x".into()]).unwrap();
    leader.add(&admin(), person("ray")).unwrap();
    assert_eq!(
        ls.head().unwrap(),
        fs.head().unwrap(),
        "both members hold the same log"
    );
    assert_eq!(
        ls.events_after(0, 100).unwrap(),
        fs.events_after(0, 100).unwrap()
    );
    assert!(
        follower
            .bind(&Client::default(), "uid=ray,ou=people,dc=x", "ray-password")
            .is_ok()
    );
    assert_eq!(
        follower.add(&admin(), person("no")),
        Err(DirError::Referral("ldap://leader".into()))
    );
}

#[test]
fn failed_logins_on_a_cluster_follower_lock_the_account_through_the_leader() {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let policy = BindPolicy {
        account_failures: 2,
        account_lockout_ms: 60_000,
        ip_failures: 0,
        ip_lockout_ms: 0,
        window_ms: 60_000,
    };
    // A toy two-member cluster: proposing applies the batch on both members.
    struct Toy {
        members: OnceLock<Vec<Arc<Directory>>>,
        writable: Result<(), DirError>,
    }
    impl Consensus for Toy {
        fn writable(&self) -> Result<(), DirError> {
            self.writable.clone()
        }
        fn propose(&self, batch: Vec<PendingEvent>) -> Result<Vec<DirectoryEvent>, DirError> {
            self.writable.clone()?;
            let m = self.members.get().unwrap();
            m[1].apply_committed(batch.clone())?;
            m[0].apply_committed(batch)
        }
    }
    struct ToLeader(OnceLock<Arc<Directory>>, AtomicUsize);
    impl FailureReporter for ToLeader {
        fn report_bind_failure(&self, dn: &str, ip: Option<std::net::IpAddr>) {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0
                .get()
                .unwrap()
                .record_remote_bind_failure(&Principal::Admin("cn=admin,dc=x".into()), dn, ip)
                .unwrap();
        }
    }
    let member = |w: Result<(), DirError>, reporter: Arc<ToLeader>| {
        let toy = Arc::new(Toy {
            members: OnceLock::new(),
            writable: w,
        });
        let d = Arc::new(
            Directory::new(
                Arc::new(MemStore::default()),
                vec![],
                "dc=x",
                "cn=admin,dc=x",
                ADMIN_PW,
            )
            .unwrap()
            .with_bind_policy(policy)
            .with_consensus(toy.clone())
            .with_failure_reporter(reporter),
        );
        (toy, d)
    };
    let reports = Arc::new(ToLeader(OnceLock::new(), AtomicUsize::new(0)));
    let (lt, leader) = member(Ok(()), reports.clone());
    let (ft, follower) = member(
        Err(DirError::Referral("ldap://leader".into())),
        reports.clone(),
    );
    reports.0.set(leader.clone()).ok().unwrap();
    lt.members
        .set(vec![leader.clone(), follower.clone()])
        .ok()
        .unwrap();
    ft.members
        .set(vec![follower.clone(), leader.clone()])
        .ok()
        .unwrap();
    leader.bootstrap(&["dc=x".into()]).unwrap();
    leader.add(&admin(), person("max")).unwrap();
    let c = Client::default();
    for _ in 0..2 {
        assert_eq!(
            follower.bind(&c, "uid=max,ou=people,dc=x", "wrong"),
            Err(DirError::InvalidCredentials)
        );
    }
    assert_eq!(
        reports.1.load(Ordering::SeqCst),
        2,
        "the follower told the leader"
    );
    // The leader wrote the lock through consensus, so both members hold it.
    for d in [&leader, &follower] {
        assert!(matches!(
            d.bind(&c, "uid=max,ou=people,dc=x", "max-password"),
            Err(DirError::Throttled { .. })
        ));
    }

    // A leader still catching up (Unavailable) counts locally and reports to nobody.
    let quiet = Arc::new(ToLeader(OnceLock::new(), AtomicUsize::new(0)));
    let (_, catching_up) = member(
        Err(DirError::Unavailable("catching up".into())),
        quiet.clone(),
    );
    for _ in 0..2 {
        let _ = catching_up.bind(&c, "uid=nobody,ou=people,dc=x", "wrong");
    }
    assert_eq!(quiet.1.load(Ordering::SeqCst), 0);
    assert!(matches!(
        catching_up.bind(&c, "uid=nobody,ou=people,dc=x", "wrong"),
        Err(DirError::Throttled { .. })
    ));
}

fn search_one(d: &Directory, who: &Principal, base: &str, attrs: &[&str]) -> Entry {
    let attrs: Vec<String> = attrs.iter().map(|a| a.to_string()).collect();
    d.search(who, base, Scope::Base, &all(), &attrs, None)
        .unwrap()
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("{base} not found"))
}

#[test]
fn subschema_entry_and_root_dse() {
    let (_, d) = dir_with(|d| d);
    let anon = Principal::Anonymous;
    // Clients ask for it by name or with "+" (e.g. `ldapsearch -b "" -s base +`).
    for ask in [&["subschemaSubentry"][..], &["+"][..]] {
        let dse = search_one(&d, &anon, "", ask);
        assert_eq!(
            dse.get("subschemaSubentry").unwrap(),
            &["cn=Subschema".to_string()]
        );
    }
    assert!(
        search_one(&d, &anon, "", &[])
            .get("namingContexts")
            .is_some(),
        "root DSE unchanged"
    );
    // Anyone may read the schema; its definitions are operational, returned when asked for.
    let s = search_one(
        &d,
        &anon,
        "cn=subschema",
        &["attributeTypes", "objectClasses"],
    );
    assert!(
        s.get("attributeTypes")
            .unwrap()
            .iter()
            .any(|a| a.contains("NAME 'mail'"))
    );
    assert!(
        s.get("objectClasses")
            .unwrap()
            .iter()
            .any(|o| o.contains("NAME 'inetOrgPerson'"))
    );
    let plain = search_one(&d, &anon, "CN=Subschema", &[]);
    assert!(plain.get("attributeTypes").is_none());
    assert!(plain.has_value("objectClass", "subschema"));
    let f = talaan_core::domain::filter::parse("(objectClass=subschema)").unwrap();
    assert_eq!(
        d.search(&anon, "cn=subschema", Scope::Base, &f, &[], None)
            .unwrap()
            .len(),
        1
    );
    // It is not part of the tree.
    let tree = d
        .search(&admin(), "dc=x", Scope::Sub, &all(), &[], None)
        .unwrap();
    assert!(
        !tree
            .iter()
            .any(|e| e.dn.eq_ignore_ascii_case("cn=subschema"))
    );
}

#[test]
fn computed_operational_attributes() {
    let rules = vec![AclRule::new("dc=x", "self", &["read"], None).unwrap()];
    let (_, d) = dir_with(|d| d.with_acl(rules, false));
    let a = admin();
    d.add(&a, person("boss")).unwrap();
    d.add(&a, person("ann")).unwrap();
    d.add(
        &a,
        Entry::new("cn=laptop,uid=boss,ou=people,dc=x")
            .with("objectClass", &["device"])
            .with("cn", &["laptop"]),
    )
    .unwrap();
    let ops = [
        "entryDN",
        "hasSubordinates",
        "numSubordinates",
        "structuralObjectClass",
        "subschemaSubentry",
    ];
    let p = search_one(&d, &a, "ou=people,dc=x", &ops);
    assert_eq!(p.get("numSubordinates").unwrap(), &["2".to_string()]);
    assert_eq!(p.get("hasSubordinates").unwrap(), &["TRUE".to_string()]);
    assert_eq!(
        p.get("structuralObjectClass").unwrap(),
        &["organizationalUnit".to_string()]
    );
    assert_eq!(
        p.get("subschemaSubentry").unwrap(),
        &["cn=Subschema".to_string()]
    );
    assert_eq!(p.get("entryDN").unwrap(), std::slice::from_ref(&p.dn));
    let boss = search_one(&d, &a, "uid=boss,ou=people,dc=x", &["+"]);
    assert_eq!(
        boss.get("structuralObjectClass").unwrap(),
        &["inetOrgPerson".to_string()]
    );
    assert_eq!(boss.get("numSubordinates").unwrap(), &["1".to_string()]);
    // Not returned unless asked for.
    assert!(
        search_one(&d, &a, "uid=boss,ou=people,dc=x", &[])
            .get("entryDN")
            .is_none()
    );
    // Counts include only what the requester may read: boss sees his own entry, not the laptop.
    let me = d
        .bind(
            &Client::default(),
            "uid=boss,ou=people,dc=x",
            "boss-password",
        )
        .unwrap();
    let mine = search_one(
        &d,
        &me,
        "uid=boss,ou=people,dc=x",
        &["numSubordinates", "hasSubordinates"],
    );
    assert_eq!(mine.get("numSubordinates").unwrap(), &["0".to_string()]);
    assert_eq!(mine.get("hasSubordinates").unwrap(), &["FALSE".to_string()]);
    // Filters can use them; nobody can write them.
    let f = talaan_core::domain::filter::parse("(hasSubordinates=TRUE)").unwrap();
    let parents = d
        .search(&a, "ou=people,dc=x", Scope::Sub, &f, &[], None)
        .unwrap();
    assert_eq!(
        parents.iter().map(|e| e.dn.as_str()).collect::<Vec<_>>(),
        ["ou=people,dc=x", "uid=boss,ou=people,dc=x"]
    );
    assert!(matches!(
        d.modify(
            &a,
            "uid=ann,ou=people,dc=x",
            &[Modification::Replace("entryDN".into(), vec!["x".into()])]
        ),
        Err(DirError::Unwilling(_))
    ));
}

fn nested_world(nested: bool, rules: Vec<AclRule>) -> Directory {
    nested_world_acl(nested, rules, true)
}

fn nested_world_acl(nested: bool, rules: Vec<AclRule>, keep_default_rules: bool) -> Directory {
    let (_, d) = dir_with(|d| {
        d.with_nested_groups(nested)
            .with_acl(rules, keep_default_rules)
    });
    let a = admin();
    d.add(&a, person("ann")).unwrap();
    d.add(&a, person("bob")).unwrap();
    let g = |cn: &str, members: &[&str]| {
        Entry::new(format!("cn={cn},ou=groups,dc=x"))
            .with("objectClass", &["groupOfNames"])
            .with("cn", &[cn])
            .with("member", members)
    };
    // ann ∈ devs ∈ staff ∈ everyone ∈ staff (a cycle on purpose).
    d.add(&a, g("devs", &["uid=ann,ou=people,dc=x"])).unwrap();
    d.add(&a, g("staff", &["cn=devs,ou=groups,dc=x"])).unwrap();
    d.add(&a, g("everyone", &["cn=staff,ou=groups,dc=x"]))
        .unwrap();
    d.modify(
        &a,
        "cn=staff,ou=groups,dc=x",
        &[Modification::Add(
            "member".into(),
            vec!["cn=everyone,ou=groups,dc=x".into()],
        )],
    )
    .unwrap();
    d
}

#[test]
fn nested_groups_in_member_of_and_filters() {
    let a = admin();
    let flat = nested_world(false, vec![]);
    assert_eq!(
        flat.groups_of("uid=ann,ou=people,dc=x", false).unwrap(),
        ["cn=devs,ou=groups,dc=x"]
    );
    let m = search_one(&flat, &a, "uid=ann,ou=people,dc=x", &["memberOf"]);
    assert_eq!(
        m.get("memberOf").unwrap().len(),
        1,
        "off by default: direct groups only"
    );

    let d = nested_world(true, vec![]);
    let mut got = d.groups_of("uid=ann,ou=people,dc=x", true).unwrap();
    got.sort();
    assert_eq!(
        got,
        [
            "cn=devs,ou=groups,dc=x",
            "cn=everyone,ou=groups,dc=x",
            "cn=staff,ou=groups,dc=x"
        ],
        "cycle-safe"
    );
    let m = search_one(&d, &a, "uid=ann,ou=people,dc=x", &["memberOf"]);
    assert_eq!(m.get("memberOf").unwrap().len(), 3);
    let f = talaan_core::domain::filter::parse("(memberOf=cn=everyone,ou=groups,dc=x)").unwrap();
    let hits = d
        .search(&a, "ou=people,dc=x", Scope::Sub, &f, &[], None)
        .unwrap();
    assert_eq!(
        hits.iter().map(|e| e.dn.as_str()).collect::<Vec<_>>(),
        ["uid=ann,ou=people,dc=x"]
    );
}

#[test]
fn nested_groups_widen_access_rules_only_when_on() {
    // A rule for `everyone` lets its members add entries under ou=projects.
    let rules = || {
        vec![
            AclRule::new(
                "ou=projects,dc=x",
                "group:cn=everyone,ou=groups,dc=x",
                &["read", "add"],
                None,
            )
            .unwrap(),
        ]
    };
    let project = |n: &str| {
        Entry::new(format!("ou={n},ou=projects,dc=x")).with("objectClass", &["organizationalUnit"])
    };
    for (nested, allowed) in [(false, false), (true, true)] {
        let d = nested_world(nested, rules());
        d.add(
            &admin(),
            Entry::new("ou=projects,dc=x").with("objectClass", &["organizationalUnit"]),
        )
        .unwrap();
        let ann = d
            .bind(&Client::default(), "uid=ann,ou=people,dc=x", "ann-password")
            .unwrap();
        let bob = d
            .bind(&Client::default(), "uid=bob,ou=people,dc=x", "bob-password")
            .unwrap();
        assert_eq!(
            d.add(&ann, project("a")).is_ok(),
            allowed,
            "ann via devs ∈ staff ∈ everyone, nested={nested}"
        );
        assert_eq!(
            d.add(&bob, project("b")),
            Err(DirError::InsufficientAccess),
            "bob is in no group"
        );
    }
}

#[test]
fn nested_access_follows_stored_member_forms_and_later_changes() {
    let rules = vec![
        AclRule::new(
            "ou=projects,dc=x",
            "group:cn=everyone,ou=groups,dc=x",
            &["read", "add"],
            None,
        )
        .unwrap(),
    ];
    let (_, d) = dir_with(|d| d.with_nested_groups(true).with_acl(rules, true));
    let a = admin();
    d.add(&a, person("ann")).unwrap();
    d.add(
        &a,
        Entry::new("ou=projects,dc=x").with("objectClass", &["organizationalUnit"]),
    )
    .unwrap();
    let g = |cn: &str, members: &[&str]| {
        Entry::new(format!("cn={cn},ou=groups,dc=x"))
            .with("objectClass", &["groupOfNames"])
            .with("cn", &[cn])
            .with("member", members)
    };
    // The member value is stored with a space and capitals; the parent group still counts.
    d.add(&a, g("devs", &["uid=ann, ou=People,dc=x"])).unwrap();
    d.add(&a, g("everyone", &["cn=devs,ou=groups,dc=x"]))
        .unwrap();
    let ann = d
        .bind(&Client::default(), "uid=ann,ou=people,dc=x", "ann-password")
        .unwrap();
    let p = |n: &str| {
        Entry::new(format!("ou={n},ou=projects,dc=x")).with("objectClass", &["organizationalUnit"])
    };
    d.add(&ann, p("one")).unwrap();
    // Leaving the group takes effect at once (the cached membership is dropped on any write).
    d.modify(
        &a,
        "cn=devs,ou=groups,dc=x",
        &[Modification::Replace("member".into(), vec![])],
    )
    .unwrap();
    assert_eq!(d.add(&ann, p("two")), Err(DirError::InsufficientAccess));
}

/// A user migrated with a hash from OpenLDAP keeps their password, and the first login replaces
/// the old hash with Argon2id; history shows that Talaan did it.
#[cfg(feature = "legacy-hashes")]
#[test]
fn migrated_password_hashes_log_in_and_are_upgraded() {
    let (store, d) = dir_with(|d| d);
    d.bootstrap(&["dc=x".into()]).unwrap();
    // {SSHA} of "Juan-pass-123" made by Python's hashlib, as OpenLDAP stores it.
    let ssha = "{SSHA}t1tCpPeFPvlK78E0HDsx0TF3pTQBAgMEBQYHCA==";
    let mut juan = person("juan");
    juan.set("userPassword", vec![ssha.to_string()]);
    d.add(&admin(), juan).unwrap();
    let stored = |s: &MemStore| {
        s.get("uid=juan,ou=people,dc=x")
            .unwrap()
            .unwrap()
            .get("userPassword")
            .unwrap()
            .to_vec()
    };
    assert_eq!(stored(&store), vec![ssha.to_string()], "imported as given");
    let c = Client::default();
    assert_eq!(
        d.bind(&c, "uid=juan,ou=people,dc=x", "wrong"),
        Err(DirError::InvalidCredentials)
    );
    assert_eq!(
        stored(&store),
        vec![ssha.to_string()],
        "a failed login changes nothing"
    );
    assert!(
        d.bind(&c, "uid=juan,ou=people,dc=x", "Juan-pass-123")
            .is_ok()
    );
    let now = stored(&store);
    assert!(now[0].starts_with("{ARGON2}"), "upgraded: {now:?}");
    let last = d
        .history(&admin(), "uid=juan,ou=people,dc=x")
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(last.actor, "cn=talaan");
    assert!(
        d.bind(&c, "uid=juan,ou=people,dc=x", "Juan-pass-123")
            .is_ok(),
        "still works"
    );

    // A hash this build cannot verify becomes an unusable marker: no clear text is kept, and
    // the old value never works as a password.
    let mut ann = person("ann");
    ann.set("userPassword", vec!["{CLEARTEXT}ann-secret".into()]);
    d.add(&admin(), ann).unwrap();
    let ann_pw = store
        .get("uid=ann,ou=people,dc=x")
        .unwrap()
        .unwrap()
        .get("userPassword")
        .unwrap()
        .to_vec();
    assert_eq!(ann_pw, vec!["{UNSUPPORTED}CLEARTEXT".to_string()]);
    for pw in [
        "ann-secret",
        "{CLEARTEXT}ann-secret",
        "{UNSUPPORTED}CLEARTEXT",
    ] {
        assert_eq!(
            d.bind(&c, "uid=ann,ou=people,dc=x", pw),
            Err(DirError::InvalidCredentials)
        );
    }

    // Only the admin may store a hash. A user who sets their own password to something that
    // looks like a hash gets exactly that text as the password (Argon2id), not the hash.
    let juan_p = Principal::User("uid=juan,ou=people,dc=x".into());
    d.modify(
        &juan_p,
        "uid=juan,ou=people,dc=x",
        &[Modification::Replace(
            "userPassword".into(),
            vec![ssha.into()],
        )],
    )
    .unwrap();
    assert!(stored(&store)[0].starts_with("{ARGON2}"));
    assert!(
        d.bind(&c, "uid=juan,ou=people,dc=x", ssha).is_ok(),
        "the literal text is the password"
    );
    assert_eq!(
        d.bind(&c, "uid=juan,ou=people,dc=x", "Juan-pass-123"),
        Err(DirError::InvalidCredentials),
        "the planted hash does not work"
    );
}

/// Without `legacy-hashes`, a good migrated hash is still kept byte for byte (it cannot log in
/// with this build, but a full build can later); only weak schemes become a marker.
#[cfg(not(feature = "legacy-hashes"))]
#[test]
fn a_build_without_legacy_hashes_keeps_good_hashes() {
    let (store, d) = dir_with(|d| d);
    d.bootstrap(&["dc=x".into()]).unwrap();
    let ssha = "{SSHA}t1tCpPeFPvlK78E0HDsx0TF3pTQBAgMEBQYHCA==";
    let mut juan = person("juan");
    juan.set(
        "userPassword",
        vec![ssha.into(), "{MD5}X03MO1qnZdYdgyfeuILPmQ==".into()],
    );
    d.add(&admin(), juan).unwrap();
    let pw = store
        .get("uid=juan,ou=people,dc=x")
        .unwrap()
        .unwrap()
        .get("userPassword")
        .unwrap()
        .to_vec();
    assert_eq!(pw, vec![ssha.to_string(), "{UNSUPPORTED}MD5".to_string()]);
    assert_eq!(
        d.bind(
            &Client::default(),
            "uid=juan,ou=people,dc=x",
            "Juan-pass-123"
        ),
        Err(DirError::InvalidCredentials),
        "this build cannot verify it"
    );
}

#[test]
fn member_of_lists_only_groups_the_reader_may_see() {
    let rules = vec![
        AclRule::new("ou=people,dc=x", "users", &["read"], None).unwrap(),
        AclRule::new("cn=devs,ou=groups,dc=x", "users", &["read"], None).unwrap(),
        AclRule::new("cn=staff,ou=groups,dc=x", "users", &["read"], None).unwrap(),
    ];
    let d = nested_world_acl(true, rules, false);
    let ann = Principal::User("uid=ann,ou=people,dc=x".into());
    let mut got = search_one(&d, &ann, "uid=ann,ou=people,dc=x", &["memberOf"])
        .get("memberOf")
        .unwrap()
        .to_vec();
    got.sort();
    assert_eq!(
        got,
        ["cn=devs,ou=groups,dc=x", "cn=staff,ou=groups,dc=x"],
        "cn=everyone is hidden from ann, so it is not listed (nested path included)"
    );
    let f = talaan_core::domain::filter::parse("(memberOf=cn=everyone,ou=groups,dc=x)").unwrap();
    assert!(
        d.search(&ann, "ou=people,dc=x", Scope::Sub, &f, &[], None)
            .unwrap()
            .is_empty(),
        "a filter cannot probe a hidden group"
    );
    let head = d.store().head().unwrap();
    let past = d
        .search(
            &ann,
            "ou=people,dc=x",
            Scope::Sub,
            &f,
            &[],
            Some(talaan_core::AsOf::Seq(head)),
        )
        .unwrap();
    assert!(past.is_empty(), "time travel uses the same check");
    let a = admin();
    assert_eq!(
        search_one(&d, &a, "uid=ann,ou=people,dc=x", &["memberOf"])
            .get("memberOf")
            .unwrap()
            .len(),
        3,
        "the admin sees every group"
    );
    assert_eq!(
        d.search(&a, "ou=people,dc=x", Scope::Sub, &f, &[], None)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_follower_forwards_writes_to_the_leader() {
    use std::sync::OnceLock;
    struct Toy {
        members: OnceLock<Vec<Arc<Directory>>>,
        leader: bool,
    }
    impl Consensus for Toy {
        fn writable(&self) -> Result<(), DirError> {
            if self.leader {
                Ok(())
            } else {
                Err(DirError::Referral("ldap://leader".into()))
            }
        }
        fn propose(&self, batch: Vec<PendingEvent>) -> Result<Vec<DirectoryEvent>, DirError> {
            let m = self.members.get().unwrap();
            m[1].apply_committed(batch.clone())?;
            m[0].apply_committed(batch)
        }
    }
    /// Runs the op on the leader, through JSON both ways, like the Raft port does.
    struct ToLeader(OnceLock<Arc<Directory>>);
    impl Forwarder for ToLeader {
        fn forward(&self, who: &Principal, op: WriteOp) -> Result<(WriteResult, u64), DirError> {
            let wire = serde_json::to_string(&(who, &op)).unwrap();
            let (who, op): (Principal, WriteOp) = serde_json::from_str(&wire).unwrap();
            let answer = self.0.get().unwrap().apply_forwarded(&who, op);
            serde_json::from_str(&serde_json::to_string(&answer).unwrap()).unwrap()
        }
    }
    let leader_toy = Arc::new(Toy {
        members: OnceLock::new(),
        leader: true,
    });
    let follower_toy = Arc::new(Toy {
        members: OnceLock::new(),
        leader: false,
    });
    let fwd = Arc::new(ToLeader(OnceLock::new()));
    let mk = |toy: Arc<Toy>| {
        let store = Arc::new(MemStore::default());
        let d = Directory::new(store.clone(), vec![], "dc=x", "cn=admin,dc=x", ADMIN_PW)
            .unwrap()
            .with_consensus(toy);
        (store, d)
    };
    let (ls, leader) = mk(leader_toy.clone());
    let leader = Arc::new(leader);
    let (fs, plain_follower) = mk(follower_toy.clone());
    let follower = Arc::new(plain_follower.with_forwarder(fwd.clone()));
    fwd.0.set(leader.clone()).ok().unwrap();
    leader_toy
        .members
        .set(vec![leader.clone(), follower.clone()])
        .ok()
        .unwrap();
    follower_toy
        .members
        .set(vec![follower.clone(), leader.clone()])
        .ok()
        .unwrap();
    leader.bootstrap(&["dc=x".into()]).unwrap();

    // Every kind of write, sent to the follower, runs once on the leader and is visible here.
    let before = ls.head().unwrap();
    let ev = follower.add(&admin(), person("fwd")).unwrap();
    assert_eq!(ev.dn, "uid=fwd,ou=people,dc=x");
    follower
        .modify(
            &admin(),
            "uid=fwd,ou=people,dc=x",
            &[Modification::Replace("mail".into(), vec!["f@x".into()])],
        )
        .unwrap();
    let pw = follower
        .password_modify(
            &Client::default(),
            &admin(),
            Some("uid=fwd,ou=people,dc=x"),
            None,
            None,
        )
        .unwrap();
    assert!(
        pw.is_some(),
        "a generated password comes back from the leader"
    );
    let moved = follower
        .rename(&admin(), "uid=fwd,ou=people,dc=x", "uid=fwd2", true, None)
        .unwrap();
    assert_eq!(moved[0].dn, "uid=fwd2,ou=people,dc=x");
    follower
        .delete(&admin(), "uid=fwd2,ou=people,dc=x")
        .unwrap();
    assert_eq!(ls.head().unwrap(), fs.head().unwrap(), "same log on both");
    assert_eq!(
        ls.head().unwrap() - before,
        5,
        "each write applied exactly once"
    );
    assert!(
        follower
            .add(&Principal::Anonymous, person("nope"))
            .is_err_and(|e| e == DirError::InsufficientAccess),
        "the leader's access rules decide"
    );

    // The leader never forwards again: a forwarded op that reaches a follower is a referral.
    let again = follower.apply_forwarded(
        &admin(),
        WriteOp::Delete {
            dn: "uid=x,ou=people,dc=x".into(),
        },
    );
    assert!(matches!(again, Err(DirError::Referral(_))), "{again:?}");

    // Without a forwarder, a follower still refers.
    assert!(matches!(
        plain_follower_referral(&follower_toy),
        Err(DirError::Referral(_))
    ));
}

fn plain_follower_referral(
    toy: &Arc<impl Consensus + 'static>,
) -> Result<DirectoryEvent, DirError> {
    let d = Directory::new(
        Arc::new(MemStore::default()),
        vec![],
        "dc=x",
        "cn=admin,dc=x",
        ADMIN_PW,
    )
    .unwrap()
    .with_consensus(toy.clone());
    d.add(&admin(), person("nope"))
}

#[test]
fn vendor_version_is_the_servers_when_given() {
    let (_, d) = dir_with(|d| d);
    assert_eq!(
        d.root_dse().get("vendorVersion"),
        Some(&[env!("CARGO_PKG_VERSION").to_string()][..]),
        "default: this crate's version"
    );
    let (_, d) = dir_with(|d| d.with_vendor_version("9.8.7"));
    assert_eq!(
        d.root_dse().get("vendorVersion"),
        Some(&["9.8.7".to_string()][..]),
        "replaced, not added to"
    );
}

#[test]
fn admin_epoch_is_stable_and_follows_the_password() {
    let a = Directory::new(
        Arc::new(MemStore::default()),
        vec![],
        "dc=x",
        "cn=admin,dc=x",
        ADMIN_PW,
    )
    .unwrap();
    let b = Directory::new(
        Arc::new(MemStore::default()),
        vec![],
        "dc=x",
        "cn=admin,dc=x",
        ADMIN_PW,
    )
    .unwrap();
    let c = Directory::new(
        Arc::new(MemStore::default()),
        vec![],
        "dc=x",
        "cn=admin,dc=x",
        "another-admin-pw",
    )
    .unwrap();
    assert_eq!(
        a.admin_epoch(),
        b.admin_epoch(),
        "same on every member and restart"
    );
    assert_ne!(
        a.admin_epoch(),
        c.admin_epoch(),
        "changes with the password"
    );
    assert_eq!(a.admin_epoch().len(), 64);
    assert!(!a.admin_epoch().contains(ADMIN_PW));
}
