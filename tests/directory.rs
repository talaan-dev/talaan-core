//! Use-case tests for `Directory` against an in-memory store.

use std::sync::{Arc, Mutex};
use talaan_core::domain::event::replay;
use talaan_core::*;

/// The simplest correct store: the log, with the projection rebuilt on every read.
#[derive(Default)]
struct MemStore {
    log: Mutex<Vec<DirectoryEvent>>,
    /// A DN whose `get` fails, to test what happens when the store can't be read.
    fail_get: Mutex<Option<String>>,
    /// Slow replays: each `candidates_at` and `candidates_at_until` sleeps this long before it reads.
    replay_pause: Mutex<Option<std::time::Duration>>,
    /// When each `candidates_at` and `candidates_at_until` call started.
    /// One flag per as-of candidates call: true when the call was cut by its deadline.
    candidate_calls: Mutex<Vec<bool>>,
}

impl MemStore {
    fn state(&self) -> std::collections::BTreeMap<String, Entry> {
        replay(self.log.lock().unwrap().iter())
    }
}

impl MemStore {
    fn pause(&self) {
        if let Some(p) = *self.replay_pause.lock().unwrap() {
            std::thread::sleep(p);
        }
    }
    /// What the trait's default `candidates_at` returns: the whole past, or its base for `Base`.
    fn replay_candidates(
        &self,
        seq: u64,
        base: &str,
        scope: Scope,
    ) -> Result<Vec<Entry>, StoreError> {
        let all = self.entries_at(seq)?;
        Ok(match scope {
            Scope::Base => all
                .into_iter()
                .filter(|e| talaan_core::domain::dn::normalize(&e.dn).is_ok_and(|d| d == base))
                .collect(),
            _ => all,
        })
    }
}

impl EntryStore for MemStore {
    fn get(&self, dn: &str) -> Result<Option<Entry>, StoreError> {
        if self.fail_get.lock().unwrap().as_deref() == Some(dn) {
            return Err(StoreError("injected read failure".into()));
        }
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
    fn candidates_at(
        &self,
        seq: u64,
        base: &str,
        scope: Scope,
        _filter: &Filter,
    ) -> Result<Vec<Entry>, StoreError> {
        self.candidate_calls.lock().unwrap().push(false);
        self.pause();
        self.replay_candidates(seq, base, scope)
    }
    fn candidates_at_until(
        &self,
        seq: u64,
        base: &str,
        scope: Scope,
        _filter: &Filter,
        deadline: Option<std::time::Instant>,
    ) -> Result<Option<Vec<Entry>>, StoreError> {
        self.pause();
        let cut = deadline.is_some_and(|d| std::time::Instant::now() > d);
        self.candidate_calls.lock().unwrap().push(cut);
        if cut {
            return Ok(None);
        }
        self.replay_candidates(seq, base, scope).map(Some)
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
    // A user may not change their mail, nor their own password with a plain modify (0.4.4).
    assert!(matches!(
        d.modify(
            &boss,
            "uid=boss,ou=people,dc=x",
            &[Modification::Replace(
                "userPassword".into(),
                vec!["n3w-password".into()],
            )],
        ),
        Err(DirError::Unwilling(_))
    ));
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

#[test]
fn a_lock_from_elsewhere_answers_like_a_wrong_password() {
    // A server that didn't count the failures itself (another member, or this one after a
    // restart) sees only the replicated `talaanLockedUntil`: there, a login to the locked
    // account answers and counts like any failed login.
    let policy = BindPolicy {
        account_failures: 2,
        account_lockout_ms: 60_000,
        ip_failures: 0,
        ip_lockout_ms: 0,
        window_ms: 60_000,
    };
    let store = Arc::new(MemStore::default());
    let open = || {
        Directory::new(store.clone(), vec![], "dc=x", "cn=admin,dc=x", ADMIN_PW)
            .unwrap()
            .with_bind_policy(policy)
    };
    let first = open();
    first.bootstrap(&["dc=x".into()]).unwrap();
    first.add(&admin(), person("max")).unwrap();
    let c = Client::default();
    for _ in 0..2 {
        let _ = first.bind(&c, "uid=max,ou=people,dc=x", "wrong");
    }
    // Locked where it was counted, as before: "busy", for a real name and a made-up one alike.
    assert!(matches!(
        first.bind(&c, "uid=max,ou=people,dc=x", "wrong"),
        Err(DirError::Throttled { .. })
    ));

    let restarted = open();
    assert_eq!(
        restarted.bind(&c, "uid=max,ou=people,dc=x", "wrong"),
        Err(DirError::InvalidCredentials),
        "a replicated lock answers like a wrong password"
    );
    assert_eq!(
        restarted.bind(&c, "uid=nobody,ou=people,dc=x", "wrong"),
        Err(DirError::InvalidCredentials)
    );
    // Still locked: the right password is refused too, until the lock expires.
    assert_eq!(
        restarted.bind(&c, "uid=max,ou=people,dc=x", "max-password"),
        Err(DirError::InvalidCredentials)
    );

    // Counted like any failed login there too, so the lockout that follows doesn't tell them
    // apart either: 49, 49, then this server's own lock (51), for both names.
    let fresh = open();
    for dn in ["uid=max,ou=people,dc=x", "uid=nobody,ou=people,dc=x"] {
        let answers: Vec<bool> = (0..4)
            .map(|_| matches!(fresh.bind(&c, dn, "wrong"), Err(DirError::Throttled { .. })))
            .collect();
        assert_eq!(answers, [false, false, true, true], "{dn}: 49, 49, 51, 51");
    }

    // And towards the address lockout: tries against the locked account trip it.
    let by_ip = Directory::new(store.clone(), vec![], "dc=x", "cn=admin,dc=x", ADMIN_PW)
        .unwrap()
        .with_bind_policy(BindPolicy {
            account_failures: 100,
            ip_failures: 2,
            ip_lockout_ms: 60_000,
            ..policy
        });
    let from = Client {
        ip: Some("192.0.2.7".parse().unwrap()),
        ..Client::default()
    };
    for _ in 0..2 {
        assert_eq!(
            by_ip.bind(&from, "uid=max,ou=people,dc=x", "wrong"),
            Err(DirError::InvalidCredentials)
        );
    }
    assert!(
        matches!(
            by_ip.bind(&from, "uid=nobody,ou=people,dc=x", "wrong"),
            Err(DirError::Throttled { .. })
        ),
        "the address is locked"
    );
}

#[test]
fn a_failed_login_costs_one_argon2_check_whatever_is_stored() {
    let (store, d) = dir_with(|d| d);
    // Stored as they may be after a migration or by an older version (an import would refuse
    // the over-budget hash today): written to the log directly.
    let put = |uid: &str, values: &[&str]| {
        let mut e = person(uid);
        e.set(
            "userPassword",
            values.iter().map(|v| v.to_string()).collect(),
        );
        store
            .commit_batch(vec![PendingEvent {
                at_ms: 1,
                actor: "cn=admin,dc=x".into(),
                dn: e.dn.clone(),
                kind: EventKind::Added,
                entry: Some(e),
                from: None,
            }])
            .unwrap();
    };
    use talaan_core::domain::password;
    let argon2 = password::hash("not-the-password");
    let other = password::hash("not-this-either");
    let ssha = "{SSHA}t1tCpPeFPvlK78E0HDsx0TF3pTQBAgMEBQYHCA==";
    // Over the caps (2 GiB): never checked.
    let huge = "{ARGON2}$argon2id$v=19$m=2097152,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";
    put("one", &[&argon2]);
    put("legacy", &[ssha]);
    put("huge", &[huge]);
    put("unknown", &["{MD4}abc"]);
    put("nopw", &[]);
    put("two", &[&argon2, &other]);
    let c = Client::default();
    let cost = |dn: &str| {
        let before = password::argon2_checks_on_this_thread();
        assert_eq!(
            d.bind(&c, dn, "wrong"),
            Err(DirError::InvalidCredentials),
            "{dn}"
        );
        password::argon2_checks_on_this_thread() - before
    };
    for uid in ["nobody", "one", "legacy", "huge", "unknown", "nopw"] {
        assert_eq!(
            cost(&format!("uid={uid},ou=people,dc=x")),
            1,
            "a failed login as {uid} costs exactly one Argon2id check"
        );
    }
    // Several values: each is checked (none is dropped); the warning names the account.
    assert_eq!(cost("uid=two,ou=people,dc=x"), 2);
}

#[test]
fn login_guards_answer_as_bind_does_before_its_password_check() {
    let (_, d) = dir_with(|d| {
        d.with_bind_policy(BindPolicy {
            account_failures: 2,
            account_lockout_ms: 60_000,
            ip_failures: 3,
            ip_lockout_ms: 60_000,
            window_ms: 60_000,
        })
    });
    d.add(&admin(), person("max")).unwrap();
    d.add(&admin(), person("eve")).unwrap();
    let from = |ip: &str| Client {
        ip: Some(ip.parse().unwrap()),
        ..Client::default()
    };
    let (max, eve) = ("uid=max,ou=people,dc=x", "uid=eve,ou=people,dc=x");
    let throttled = |r: Result<(), DirError>| matches!(r, Err(DirError::Throttled { .. }));
    assert_eq!(d.check_login_guards(&from("192.0.2.1"), max), Ok(()));

    // The account locks after 2 failures: the guards and a bind (even with the right
    // password) refuse it, for any address; another account is unaffected.
    for _ in 0..2 {
        let _ = d.bind(&from("192.0.2.1"), max, "wrong");
    }
    assert!(throttled(d.check_login_guards(&from("192.0.2.9"), max)));
    assert!(matches!(
        d.bind(&from("192.0.2.9"), max, "max-password"),
        Err(DirError::Throttled { .. })
    ));
    assert_eq!(d.check_login_guards(&from("192.0.2.9"), eve), Ok(()));

    // The address locks after 3 failures: refused for every account from it, not from others.
    let _ = d.bind(&from("192.0.2.1"), eve, "wrong");
    assert!(throttled(d.check_login_guards(&from("192.0.2.1"), eve)));
    assert!(matches!(
        d.bind(&from("192.0.2.1"), eve, "eve-password"),
        Err(DirError::Throttled { .. })
    ));
    assert_eq!(d.check_login_guards(&from("192.0.2.9"), eve), Ok(()));
    assert!(d.bind(&from("192.0.2.9"), eve, "eve-password").is_ok());
    // A name that isn't a DN is refused, not let through.
    assert!(
        d.check_login_guards(&Client::default(), "not a dn")
            .is_err()
    );
}

/// A batch from the primary is applied together, and its side effects (accounts unlocked, the
/// event sinks) follow only once the store has it: a failed batch leaves no trace here.
#[test]
fn a_replicated_batch_unlocks_and_notifies_only_once_stored() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Count(AtomicUsize);
    impl EventSink for Count {
        fn publish(&self, _: &DirectoryEvent) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let heard = Arc::new(Count(AtomicUsize::new(0)));
    let store = Arc::new(MemStore::default());
    let policy = BindPolicy {
        account_failures: 2,
        account_lockout_ms: 60_000,
        ip_failures: 0,
        ip_lockout_ms: 0,
        window_ms: 60_000,
    };
    // The entry comes from a writer; the batch is applied on a replica, where failed binds lock
    // the account in memory only (the store never holds the lock).
    let w = Directory::new(store.clone(), vec![], "dc=x", "cn=admin,dc=x", ADMIN_PW).unwrap();
    w.bootstrap(&["dc=x".into()]).unwrap();
    w.add(&admin(), person("max")).unwrap();
    let d = Directory::new(
        store.clone(),
        vec![heard.clone() as Arc<dyn EventSink>],
        "dc=x",
        "cn=admin,dc=x",
        ADMIN_PW,
    )
    .unwrap()
    .with_bind_policy(policy)
    .read_only("ldap://primary".into());
    let max = "uid=max,ou=people,dc=x";
    let c = Client::default();
    for _ in 0..2 {
        let _ = d.bind(&c, max, "wrong");
    }
    let locked = |d: &Directory| {
        matches!(
            d.bind(&c, max, "max-password"),
            Err(DirError::Throttled { .. })
        )
    };
    assert!(locked(&d), "locked in memory here");
    let base = heard.0.load(Ordering::SeqCst);
    let head = store.head().unwrap();
    let state = store.get(max).unwrap().unwrap();
    assert!(
        state.get(LOCKED_UNTIL).is_none(),
        "the store never had the lock"
    );
    let ev = |seq: u64, entry: Entry| DirectoryEvent {
        seq,
        at_ms: 1,
        actor: "cn=admin,dc=x".into(),
        dn: max.into(),
        kind: EventKind::Modified,
        entry: Some(entry),
        from: None,
    };
    let with_lock = state.clone().with(LOCKED_UNTIL, &["29991231000000Z"]);

    // A batch the store refuses (a gap before its first event): nothing stored, nobody told,
    // and the account still locked here.
    let bad = [ev(head + 2, with_lock.clone()), ev(head + 3, state.clone())];
    assert!(d.replicate_batch(&bad).is_err());
    assert_eq!(store.head().unwrap(), head);
    assert_eq!(
        heard.0.load(Ordering::SeqCst),
        base,
        "no sink heard of a failed batch"
    );
    assert!(locked(&d), "a failed batch unlocks nobody");

    // The primary locked and then unlocked it within one batch: the unlock is seen against the
    // batch's own earlier event (the store never had the lock), and lets the account in.
    let good = [ev(head + 1, with_lock), ev(head + 2, state)];
    d.replicate_batch(&good).unwrap();
    assert_eq!(store.head().unwrap(), head + 2);
    assert_eq!(heard.0.load(Ordering::SeqCst), base + 2);
    assert!(!locked(&d), "unlocked by the batch");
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
    // looks like a hash gets exactly that text as the password (Argon2id), not the hash; their
    // own password changes only through Password Modify, with the current one (0.4.4).
    let juan_p = Principal::User("uid=juan,ou=people,dc=x".into());
    assert!(matches!(
        d.modify(
            &juan_p,
            "uid=juan,ou=people,dc=x",
            &[Modification::Replace(
                "userPassword".into(),
                vec![ssha.into()],
            )],
        ),
        Err(DirError::Unwilling(_))
    ));
    d.password_modify(
        &c,
        &juan_p,
        Some("uid=juan,ou=people,dc=x"),
        Some("Juan-pass-123"),
        Some(ssha),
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
    // A delegated helpdesk may reset passwords in ou=people (for the forwarded reset below).
    let helpdesk = || {
        vec![
            AclRule::new(
                "ou=people,dc=x",
                "group:cn=helpdesk,ou=groups,dc=x",
                &["read", "write"],
                None,
            )
            .unwrap(),
        ]
    };
    let mk = |toy: Arc<Toy>| {
        let store = Arc::new(MemStore::default());
        let d = Directory::new(store.clone(), vec![], "dc=x", "cn=admin,dc=x", ADMIN_PW)
            .unwrap()
            .with_consensus(toy)
            .with_acl(helpdesk(), true)
            .with_enforce_must_change(true);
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

    // A helpdesk reset on the follower goes to the leader as Password Modify with the real
    // principal: the leader checks the rights and hashes it as a non-admin, so a value that
    // looks like a weak hash is stored as an Argon2 hash of that text (Patrick), and pwdReset
    // is set in the same write.
    follower.add(&admin(), person("hd")).unwrap();
    follower.add(&admin(), person("vic")).unwrap();
    follower
        .add(
            &admin(),
            Entry::new("cn=helpdesk,ou=groups,dc=x")
                .with("objectClass", &["groupOfNames"])
                .with("member", &["uid=hd,ou=people,dc=x"]),
        )
        .unwrap();
    let c = Client::default();
    let hd = follower
        .bind(&c, "uid=hd,ou=people,dc=x", "hd-password")
        .unwrap();
    let vic = "uid=vic,ou=people,dc=x";
    assert_eq!(
        follower
            .reset_password(&hd, vic, Some("{SSHA}weak-looking-1"), true)
            .unwrap(),
        None
    );
    let stored = ls.get(vic).unwrap().unwrap();
    assert!(
        stored
            .first("userPassword")
            .unwrap()
            .starts_with("{ARGON2}"),
        "{stored:?}"
    );
    assert_eq!(stored.first("pwdReset"), Some("TRUE"));
    assert!(follower.must_change_password(vic) && leader.must_change_password(vic));
    let v = follower.bind(&c, vic, "{SSHA}weak-looking-1").unwrap();
    assert!(
        follower
            .search(&v, "dc=x", Scope::Sub, &all(), &[], None)
            .unwrap_err()
            .is_password_change_required()
    );
    // Without the right, the leader refuses (vic can't reset hd).
    follower
        .password_modify(
            &c,
            &v,
            None,
            Some("{SSHA}weak-looking-1"),
            Some("vics-own-new-1"),
        )
        .unwrap();
    let v = follower.bind(&c, vic, "vics-own-new-1").unwrap();
    assert!(matches!(
        follower.reset_password(&v, "uid=hd,ou=people,dc=x", Some("hd-reset-new-1"), false),
        Err(DirError::InsufficientAccess)
    ));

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
fn own_password_needs_the_current_one_on_every_path() {
    let rules = vec![
        AclRule::new("", "users", &["read"], None).unwrap(),
        AclRule::new(
            "ou=people,dc=x",
            "dn:uid=help,ou=people,dc=x",
            &["write"],
            Some(&["userPassword"]),
        )
        .unwrap(),
    ];
    let (_, d) = dir_with(|d| d.with_acl(rules, true));
    let a = admin();
    let c = Client::default();
    d.add(&a, person("ana")).unwrap();
    d.add(&a, person("help")).unwrap();
    let ana = d
        .bind(&c, "uid=ana,ou=people,dc=x", "ana-password")
        .unwrap();
    let me = Some("uid=ana,ou=people,dc=x");
    let set = |who: &Principal, old: Option<&str>, new: &str| {
        d.password_modify(&c, who, me, old, Some(new))
    };

    // Password Modify without the current password: refused, nothing changed.
    assert!(matches!(
        set(&ana, None, "n3w-password-1"),
        Err(DirError::Unwilling(_))
    ));
    // With a wrong one: a failed login.
    assert_eq!(
        set(&ana, Some("wrong"), "n3w-password-1"),
        Err(DirError::InvalidCredentials)
    );
    assert!(d.bind(&c, "uid=ana,ou=people,dc=x", "ana-password").is_ok());
    // With the right one: changed.
    set(&ana, Some("ana-password"), "n3w-password-1").unwrap();
    assert!(
        d.bind(&c, "uid=ana,ou=people,dc=x", "n3w-password-1")
            .is_ok()
    );

    // A plain modify of your own password (LDAP Modify, SCIM PATCH/PUT): refused.
    for m in [
        Modification::Replace("userPassword".into(), vec!["x-password-2".into()]),
        Modification::Add("UserPassword".into(), vec!["x-password-2".into()]),
        Modification::Delete("userpassword".into(), vec![]),
    ] {
        assert!(
            matches!(
                d.modify(&ana, "uid=ana,ou=people,dc=x", std::slice::from_ref(&m)),
                Err(DirError::Unwilling(_))
            ),
            "{m:?}"
        );
    }

    // Someone else's password: an access rule, no current password needed.
    let help = d
        .bind(&c, "uid=help,ou=people,dc=x", "help-password")
        .unwrap();
    set(&help, None, "reset-by-help-1").unwrap();
    assert!(
        d.bind(&c, "uid=ana,ou=people,dc=x", "reset-by-help-1")
            .is_ok()
    );
    // ... and the admin, always.
    set(&a, None, "reset-by-admin-1").unwrap();
    assert!(
        d.bind(&c, "uid=ana,ou=people,dc=x", "reset-by-admin-1")
            .is_ok()
    );
    // Without a rule, a user can't reset someone else's.
    assert_eq!(
        d.password_modify(
            &c,
            &ana,
            Some("uid=help,ou=people,dc=x"),
            None,
            Some("hijack-1234")
        ),
        Err(DirError::InsufficientAccess)
    );
}

#[test]
fn a_wrong_current_password_counts_toward_lockout() {
    let (_, d) = dir_with(|d| d);
    let a = admin();
    let c = Client::default();
    d.add(&a, person("bo")).unwrap();
    let bo = d.bind(&c, "uid=bo,ou=people,dc=x", "bo-password").unwrap();
    let me = Some("uid=bo,ou=people,dc=x");
    let mut throttled = false;
    for _ in 0..10 {
        if let Err(DirError::Throttled { .. }) =
            d.password_modify(&c, &bo, me, Some("guess"), Some("new-password-1"))
        {
            throttled = true;
            break;
        }
    }
    assert!(
        throttled,
        "guessing the current password locks the account like failed binds"
    );
}

#[test]
fn a_missing_account_costs_as_much_as_a_wrong_password() {
    use std::time::{Duration, Instant};
    let (_, d) = dir_with(|d| d);
    d.add(&admin(), person("cy")).unwrap();
    // Different client addresses, so address throttling doesn't kick in.
    let time = |dn: &str, n: u8| {
        let c = Client {
            ip: Some(std::net::IpAddr::from([10, 9, 9, n])),
            ..Client::default()
        };
        let t = Instant::now();
        assert_eq!(
            d.bind(&c, dn, "wrong-password"),
            Err(DirError::InvalidCredentials)
        );
        t.elapsed()
    };
    let mut existing = Duration::MAX;
    let mut missing = Duration::MAX;
    for n in 0..3 {
        existing = existing.min(time("uid=cy,ou=people,dc=x", n));
        missing = missing.min(time("uid=nobody,ou=people,dc=x", 100 + n));
    }
    // Coarse: the missing account must pay a real Argon2 check too (before: microseconds).
    assert!(
        missing * 3 > existing,
        "missing {missing:?} vs existing {existing:?}"
    );
}

#[test]
fn searches_by_users_are_bounded_and_the_admin_and_exempt_are_not() {
    let limits = SearchLimits {
        max_entries: 3,
        max_paged_entries: 5,
        time_limit_ms: 0,
        exempt: vec![
            "uid=svc,ou=people,dc=x".into(),
            "cn=readers,ou=groups,dc=x".into(),
        ],
    };
    let (_, d) = dir_with(|d| d.with_search_limits(limits));
    let a = admin();
    let c = Client::default();
    for u in ["u0", "svc", "inreaders"] {
        d.add(&a, person(u)).unwrap();
    }
    d.add(
        &a,
        Entry::new("cn=readers,ou=groups,dc=x")
            .with("objectClass", &["groupOfNames"])
            .with("member", &["uid=inreaders,ou=people,dc=x"]),
    )
    .unwrap();
    let group = |i: u32| {
        Entry::new(format!("cn=g{i},ou=groups,dc=x"))
            .with("objectClass", &["groupOfNames"])
            .with("member", &["uid=u0,ou=people,dc=x"])
            .with("description", &["bounded"])
    };
    for i in 1..6 {
        d.add(&a, group(i)).unwrap();
    }
    let u = d.bind(&c, "uid=u0,ou=people,dc=x", "u0-password").unwrap();
    let marked = Filter::Equal("description".into(), "bounded".into());
    let s = |who: &Principal, paged: bool| {
        d.search_bounded(who, "dc=x", Scope::Sub, &marked, &[], None, false, paged)
            .map(|(e, _, end)| (e.len(), end))
    };
    // A user: the first 3, and "size limit exceeded".
    assert_eq!(s(&u, false).unwrap(), (3, SearchEnd::SizeLimit));
    // The plain search API refuses rather than show a partial list as complete.
    assert!(matches!(
        d.search(&u, "dc=x", Scope::Sub, &marked, &[], None),
        Err(DirError::Unwilling(_))
    ));
    // Paged: up to max_paged_entries (5) in all, then the first 5 and "size limit exceeded".
    assert_eq!(s(&u, true).unwrap(), (5, SearchEnd::Complete));
    d.add(&a, group(6)).unwrap();
    assert_eq!(s(&u, true).unwrap(), (5, SearchEnd::SizeLimit));
    // Not bounded: the admin, an exempt DN, and a member of an exempt group.
    let svc = d
        .bind(&c, "uid=svc,ou=people,dc=x", "svc-password")
        .unwrap();
    let member = d
        .bind(&c, "uid=inreaders,ou=people,dc=x", "inreaders-password")
        .unwrap();
    for who in [&a, &svc, &member] {
        assert_eq!(s(who, false).unwrap(), (6, SearchEnd::Complete), "{who:?}");
        assert_eq!(
            d.search(who, "dc=x", Scope::Sub, &marked, &[], None)
                .unwrap()
                .len(),
            6
        );
    }
}

#[test]
fn a_paged_search_is_capped_for_exempt_principals_and_an_unpaged_one_is_not() {
    let limits = SearchLimits {
        max_entries: 3,
        max_paged_entries: 5,
        time_limit_ms: 0,
        exempt: vec!["uid=svc,ou=people,dc=x".into()],
    };
    let (_, d) = dir_with(|d| d.with_search_limits(limits));
    let a = admin();
    let c = Client::default();
    for u in ["u0", "svc"] {
        d.add(&a, person(u)).unwrap();
    }
    for i in 1..9 {
        d.add(
            &a,
            Entry::new(format!("cn=g{i},ou=groups,dc=x"))
                .with("objectClass", &["groupOfNames"])
                .with("member", &["uid=u0,ou=people,dc=x"])
                .with("description", &["bounded"]),
        )
        .unwrap();
    }
    let marked = Filter::Equal("description".into(), "bounded".into());
    let s = |who: &Principal, paged: bool| {
        d.search_bounded(who, "dc=x", Scope::Sub, &marked, &[], None, false, paged)
            .map(|(e, _, end)| (e.len(), end))
    };
    let svc = d
        .bind(&c, "uid=svc,ou=people,dc=x", "svc-password")
        .unwrap();
    // Exempt and paged: cut at max_paged_entries.
    assert_eq!(s(&svc, true).unwrap(), (5, SearchEnd::SizeLimit));
    assert_eq!(s(&a, true).unwrap(), (5, SearchEnd::SizeLimit));
    // Exempt and unpaged: not bounded, as before.
    assert_eq!(s(&svc, false).unwrap(), (8, SearchEnd::Complete));
    assert_eq!(s(&a, false).unwrap(), (8, SearchEnd::Complete));
    // Not exempt: paged is capped at 5, unpaged at 3, as before.
    let u = d.bind(&c, "uid=u0,ou=people,dc=x", "u0-password").unwrap();
    assert_eq!(s(&u, true).unwrap(), (5, SearchEnd::SizeLimit));
    assert_eq!(s(&u, false).unwrap(), (3, SearchEnd::SizeLimit));
}

#[test]
fn a_capped_search_returns_the_first_entries_in_dn_order() {
    // The store yields DNs in lexicographic order; results sort by DN length, then DN. The
    // long CNs come first in the store and last in the sort, so a cap taken in store order
    // would return them instead of z1 and z2.
    let limits = SearchLimits {
        max_entries: 2,
        max_paged_entries: 2,
        time_limit_ms: 0,
        exempt: vec![],
    };
    let (_, d) = dir_with(|d| d.with_search_limits(limits));
    let a = admin();
    d.add(&a, person("u0")).unwrap();
    let group = |cn: &str| {
        Entry::new(format!("cn={cn},ou=groups,dc=x"))
            .with("objectClass", &["groupOfNames"])
            .with("member", &["uid=u0,ou=people,dc=x"])
            .with("description", &["capped"])
    };
    for cn in [
        "aaaaaaaaaaaaaaaaaaaa1",
        "aaaaaaaaaaaaaaaaaaaa2",
        "aaaaaaaaaaaaaaaaaaaa3",
        "z1",
        "z2",
    ] {
        d.add(&a, group(cn)).unwrap();
    }
    let u = d
        .bind(&Client::default(), "uid=u0,ou=people,dc=x", "u0-password")
        .unwrap();
    let marked = Filter::Equal("description".into(), "capped".into());
    for paged in [false, true] {
        let (got, _, end) = d
            .search_bounded(&u, "dc=x", Scope::Sub, &marked, &[], None, false, paged)
            .unwrap();
        let dns: Vec<&str> = got.iter().map(|e| e.dn.as_str()).collect();
        assert_eq!(
            dns,
            ["cn=z1,ou=groups,dc=x", "cn=z2,ou=groups,dc=x"],
            "paged={paged}"
        );
        assert_eq!(end, SearchEnd::SizeLimit, "paged={paged}");
    }
}

#[test]
fn a_capped_search_skips_referred_entries_before_the_cap() {
    // The referred DNs sort first, so they fall inside the first max+1 entries. They must not
    // use up the cap: the search still returns the first 2 local entries and "size limit".
    let limits = SearchLimits {
        max_entries: 2,
        max_paged_entries: 2,
        time_limit_ms: 0,
        exempt: vec![],
    };
    let (_, d) = dir_with(|d| d.with_search_limits(limits));
    let a = admin();
    d.add(&a, person("u0")).unwrap();
    let group = |dn: &str| {
        Entry::new(dn)
            .with("objectClass", &["groupOfNames"])
            .with("member", &["uid=u0,ou=people,dc=x"])
            .with("description", &["capped"])
    };
    // The branch starts as a plain container and becomes a referral after its children exist,
    // since adds below a referral are refused.
    d.add(
        &a,
        Entry::new("ou=branch,dc=x")
            .with("objectClass", &["organizationalUnit"])
            .with("ou", &["branch"]),
    )
    .unwrap();
    for dn in ["cn=a,ou=branch,dc=x", "cn=b,ou=branch,dc=x"] {
        d.add(&a, group(dn)).unwrap();
    }
    for i in 1..=3 {
        d.add(
            &a,
            group(&format!("cn=aaaaaaaaaaaaaaaaaaaa{i},ou=groups,dc=x")),
        )
        .unwrap();
    }
    d.modify(
        &a,
        "ou=branch,dc=x",
        &[
            Modification::Replace(
                "objectClass".into(),
                vec!["referral".into(), "extensibleObject".into()],
            ),
            Modification::Replace(
                "ref".into(),
                vec!["ldap://branch.example.org/ou=branch,dc=x".into()],
            ),
        ],
    )
    .unwrap();
    let u = d
        .bind(&Client::default(), "uid=u0,ou=people,dc=x", "u0-password")
        .unwrap();
    let marked = Filter::Equal("description".into(), "capped".into());
    for paged in [false, true] {
        let (got, refs, end) = d
            .search_bounded(&u, "dc=x", Scope::Sub, &marked, &[], None, false, paged)
            .unwrap();
        let dns: Vec<&str> = got.iter().map(|e| e.dn.as_str()).collect();
        assert_eq!(
            dns,
            [
                "cn=aaaaaaaaaaaaaaaaaaaa1,ou=groups,dc=x",
                "cn=aaaaaaaaaaaaaaaaaaaa2,ou=groups,dc=x"
            ],
            "paged={paged}"
        );
        assert_eq!(end, SearchEnd::SizeLimit, "paged={paged}");
        assert_eq!(
            refs,
            vec!["ldap://branch.example.org/ou=branch,dc=x".to_string()],
            "paged={paged}"
        );
    }
}

#[test]
fn a_search_that_runs_too_long_returns_what_it_found() {
    let limits = SearchLimits {
        time_limit_ms: 1,
        ..SearchLimits::default()
    };
    let (_, d) = dir_with(|d| d.with_search_limits(limits));
    let a = admin();
    let c = Client::default();
    d.add(&a, person("t0")).unwrap();
    for i in 0..600 {
        d.add(
            &a,
            Entry::new(format!("cn=n{i},ou=groups,dc=x"))
                .with("objectClass", &["groupOfNames"])
                .with("member", &["uid=t0,ou=people,dc=x"]),
        )
        .unwrap();
    }
    let u = d.bind(&c, "uid=t0,ou=people,dc=x", "t0-password").unwrap();
    let (found, _, end) = d
        .search_bounded(&u, "dc=x", Scope::Sub, &all(), &[], None, false, true)
        .unwrap();
    assert_eq!(end, SearchEnd::TimeLimit);
    assert!(found.len() < 600, "partial: {}", found.len());
    assert!(matches!(
        d.search(&u, "dc=x", Scope::Sub, &all(), &[], None),
        Err(DirError::Unwilling(m)) if m.contains("too long")
    ));
    // The admin is not bounded (unpaged; a paged search is bounded for everyone).
    let (all_of_it, _, end) = d
        .search_bounded(&a, "dc=x", Scope::Sub, &all(), &[], None, false, false)
        .unwrap();
    assert_eq!(end, SearchEnd::Complete);
    assert!(all_of_it.len() > 600);
}

#[test]
fn an_as_of_search_is_cut_at_the_time_limit_during_the_replay() {
    let limits = SearchLimits {
        time_limit_ms: 50,
        ..SearchLimits::default()
    };
    let (store, d) = dir_with(|d| d.with_search_limits(limits));
    let a = admin();
    let c = Client::default();
    d.add(&a, person("r0")).unwrap();
    let head = store.head().unwrap();
    let u = d.bind(&c, "uid=r0,ou=people,dc=x", "r0-password").unwrap();
    // Each replay now takes longer than the limit: the search must stop, not wait for it.
    *store.replay_pause.lock().unwrap() = Some(std::time::Duration::from_millis(200));
    let started = std::time::Instant::now();
    let (found, _, end) = d
        .search_bounded(
            &u,
            "dc=x",
            Scope::Sub,
            &all(),
            &[],
            Some(AsOf::Seq(head)),
            false,
            false,
        )
        .unwrap();
    assert_eq!(end, SearchEnd::TimeLimit);
    assert!(found.is_empty());
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    // The admin is not bounded, so the same as-of search completes.
    *store.replay_pause.lock().unwrap() = None;
    let (_, _, end) = d
        .search_bounded(
            &a,
            "dc=x",
            Scope::Sub,
            &all(),
            &[],
            Some(AsOf::Seq(head)),
            false,
            false,
        )
        .unwrap();
    assert_eq!(end, SearchEnd::Complete);
}

#[test]
fn an_as_of_search_with_per_entry_lookups_makes_no_store_call_after_its_deadline() {
    let limits = SearchLimits {
        time_limit_ms: 50,
        ..SearchLimits::default()
    };
    let (store, d) = dir_with(|d| d.with_search_limits(limits));
    let a = admin();
    let c = Client::default();
    d.add(&a, person("k0")).unwrap();
    for i in 0..1000 {
        d.add(
            &a,
            Entry::new(format!("cn=k{i},ou=groups,dc=x"))
                .with("objectClass", &["groupOfNames"])
                .with("member", &["uid=k0,ou=people,dc=x"]),
        )
        .unwrap();
    }
    let head = store.head().unwrap();
    let u = d.bind(&c, "uid=k0,ou=people,dc=x", "k0-password").unwrap();
    // "+" asks for every operational attribute: memberOf and the children counts, each of which
    // looks the store up once per entry.
    *store.replay_pause.lock().unwrap() = Some(std::time::Duration::from_millis(2));
    store.candidate_calls.lock().unwrap().clear();
    let started = std::time::Instant::now();
    let (found, _, end) = d
        .search_bounded(
            &u,
            "dc=x",
            Scope::Sub,
            &all(),
            &["+".to_string()],
            Some(AsOf::Seq(head)),
            false,
            false,
        )
        .unwrap();
    assert_eq!(end, SearchEnd::TimeLimit);
    assert!(found.len() < 1000, "partial: {}", found.len());
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    // The first store call cut by the deadline ends the search: no store call follows it.
    let calls = store.candidate_calls.lock().unwrap().clone();
    let first_cut = calls.iter().position(|c| *c);
    assert!(
        first_cut.is_none_or(|i| i + 1 == calls.len()),
        "{} store calls after the first cut",
        calls.len() - first_cut.unwrap() - 1
    );
}

#[test]
fn parallel_wrong_binds_never_exceed_the_hash_cap() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let (_, d) = dir_with(|d| d);
    d.add(&admin(), person("pp")).unwrap();
    let d = Arc::new(d);
    let cap = talaan_core::domain::password::gate_stats().max;
    let peak = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let watcher = {
        let (peak, stop) = (peak.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let n = talaan_core::domain::password::gate_stats().in_flight;
                peak.fetch_max(n, Ordering::Relaxed);
                std::thread::yield_now();
            }
        })
    };
    let binds: Vec<_> = (0..(cap * 4).max(8))
        .map(|i| {
            let d = d.clone();
            std::thread::spawn(move || {
                let c = Client {
                    ip: Some(std::net::IpAddr::from([
                        10,
                        8,
                        (i / 250) as u8,
                        (i % 250) as u8,
                    ])),
                    ..Client::default()
                };
                // Wrong password, or "busy" when the gate's queue or wait runs out: never more.
                let r = d.bind(&c, "uid=pp,ou=people,dc=x", "wrong-password");
                assert!(
                    matches!(
                        r,
                        Err(DirError::InvalidCredentials | DirError::Throttled { .. })
                    ),
                    "{r:?}"
                );
            })
        })
        .collect();
    binds.into_iter().for_each(|t| t.join().unwrap());
    stop.store(true, Ordering::Relaxed);
    watcher.join().unwrap();
    let p = peak.load(Ordering::Relaxed);
    assert!(p <= cap, "{p} checks ran at once, cap {cap}");
}

#[test]
fn self_service_passwords_can_be_turned_off() {
    // Without the built-in rules (keep_defaults = false), only an explicit rule lets users change
    // their own password: here only reading is allowed, so a kiosk account can't, even with the
    // right current password.
    let rules = vec![AclRule::new("", "users", &["read"], None).unwrap()];
    let (_, d) = dir_with(|d| d.with_acl(rules, false));
    let c = Client::default();
    d.add(&admin(), person("kiosk")).unwrap();
    let k = d
        .bind(&c, "uid=kiosk,ou=people,dc=x", "kiosk-password")
        .unwrap();
    assert_eq!(
        d.password_modify(
            &c,
            &k,
            Some("uid=kiosk,ou=people,dc=x"),
            Some("kiosk-password"),
            Some("new-kiosk-pw-1")
        ),
        Err(DirError::InsufficientAccess)
    );
    assert!(
        d.bind(&c, "uid=kiosk,ou=people,dc=x", "kiosk-password")
            .is_ok()
    );
    // The admin still can.
    d.password_modify(
        &c,
        &admin(),
        Some("uid=kiosk,ou=people,dc=x"),
        None,
        Some("new-kiosk-pw-1"),
    )
    .unwrap();
}

#[test]
fn search_limits_are_off_by_default_and_bound_the_work_when_on() {
    // 0.4.x: off unless set (a sync that silently got part of the users would be worse).
    assert_eq!(
        (
            SearchLimits::default().max_entries,
            SearchLimits::default().max_paged_entries
        ),
        (0, 0)
    );
    assert_eq!(SearchLimits::recommended().max_entries, 5_000);
    let (_, d) = dir_with(|d| d);
    let a = admin();
    let c = Client::default();
    d.add(&a, person("w0")).unwrap();
    for i in 0..20 {
        d.add(
            &a,
            Entry::new(format!("cn=w{i},ou=groups,dc=x"))
                .with("objectClass", &["groupOfNames"])
                .with("member", &["uid=w0,ou=people,dc=x"]),
        )
        .unwrap();
    }
    let u = d.bind(&c, "uid=w0,ou=people,dc=x", "w0-password").unwrap();
    let groups = Filter::Equal("objectClass".into(), "groupOfNames".into());
    let (all, _, end) = d
        .search_bounded(&u, "dc=x", Scope::Sub, &groups, &[], None, false, false)
        .unwrap();
    assert_eq!(
        (all.len(), end),
        (20, SearchEnd::Complete),
        "no limits by default"
    );
    // On: the result is cut at the limit (the search stops collecting one past it).
    let limited = SearchLimits {
        max_entries: 4,
        ..SearchLimits::recommended()
    };
    let (_, d2) = dir_with(|d| d.with_search_limits(limited));
    d2.add(&a, person("w0")).unwrap();
    for i in 0..20 {
        d2.add(
            &a,
            Entry::new(format!("cn=w{i},ou=groups,dc=x"))
                .with("objectClass", &["groupOfNames"])
                .with("member", &["uid=w0,ou=people,dc=x"]),
        )
        .unwrap();
    }
    let u = d2.bind(&c, "uid=w0,ou=people,dc=x", "w0-password").unwrap();
    let (cut, _, end) = d2
        .search_bounded(&u, "dc=x", Scope::Sub, &groups, &[], None, false, false)
        .unwrap();
    assert_eq!((cut.len(), end), (4, SearchEnd::SizeLimit));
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

#[test]
fn rights_say_what_a_user_may_do_with_an_entry() {
    let rules = vec![
        AclRule::new(
            "ou=people,dc=x",
            "dn:uid=hr,ou=people,dc=x",
            &["write"],
            Some(&["title", "manager", "userPassword", "entryUUID"]),
        )
        .unwrap(),
    ];
    let (_, d) = dir_with(|d| d.with_acl(rules, true));
    let a = admin();
    let c = Client::default();
    for u in ["ann", "hr"] {
        d.add(&a, person(u)).unwrap();
    }
    let ann = d
        .bind(&c, "uid=ann,ou=people,dc=x", "ann-password")
        .unwrap();
    let hr = d.bind(&c, "uid=hr,ou=people,dc=x", "hr-password").unwrap();
    // Your own entry, by the built-in rules: read all, write nothing by modify (your password
    // only through Password Modify), change your own password: yes, reset it: no.
    let own = d.rights(&ann, "uid=ann,ou=people,dc=x").unwrap();
    assert_eq!(own.read, Visible::All);
    assert_eq!(own.write, Writable::Nothing);
    assert!(own.change_own_password && !own.reset_password && !own.add && !own.delete);
    // Someone else's: nothing.
    let other = d.rights(&ann, "uid=hr,ou=people,dc=x").unwrap();
    assert_eq!(other.write, Writable::Nothing);
    assert!(!other.change_own_password && !other.reset_password);
    // A delegated helpdesk: its attributes, minus server-kept ones; it may reset the password.
    let r = d.rights(&hr, "uid=ann,ou=people,dc=x").unwrap();
    assert_eq!(
        r.write,
        Writable::Only(vec![
            "title".into(),
            "manager".into(),
            "userpassword".into()
        ])
    );
    assert!(r.reset_password && !r.change_own_password);
    // The admin: everything but server-kept attributes; resets anyone's password.
    let all = d.rights(&a, "uid=ann,ou=people,dc=x").unwrap();
    assert!(all.write.allows("mail") && !all.write.allows("entryUUID") && all.add && all.delete);
    assert!(all.reset_password);
}

#[test]
fn rights_match_what_modify_accepts() {
    let rules = vec![
        AclRule::new(
            "ou=people,dc=x",
            "dn:uid=hr,ou=people,dc=x",
            &["write"],
            Some(&["title", "userPassword", "modifyTimestamp"]),
        )
        .unwrap(),
        AclRule::new("", "self", &["write"], Some(&["mail"])).unwrap(),
    ];
    let (_, d) = dir_with(|d| d.with_acl(rules, true));
    let a = admin();
    let c = Client::default();
    for u in ["ann", "hr"] {
        d.add(&a, person(u)).unwrap();
    }
    let ann = d
        .bind(&c, "uid=ann,ou=people,dc=x", "ann-password")
        .unwrap();
    let hr = d.bind(&c, "uid=hr,ou=people,dc=x", "hr-password").unwrap();
    let cases: &[(&Principal, &str, &str)] = &[
        (&ann, "uid=ann,ou=people,dc=x", "mail"),
        (&ann, "uid=ann,ou=people,dc=x", "userPassword"),
        (&ann, "uid=ann,ou=people,dc=x", "title"),
        (&ann, "uid=hr,ou=people,dc=x", "mail"),
        (&hr, "uid=ann,ou=people,dc=x", "title"),
        (&hr, "uid=ann,ou=people,dc=x", "userPassword"),
        (&hr, "uid=ann,ou=people,dc=x", "modifyTimestamp"),
        (&hr, "uid=ann,ou=people,dc=x", "mail"),
        (&a, "uid=ann,ou=people,dc=x", "title"),
        (&a, "uid=ann,ou=people,dc=x", "entryUUID"),
    ];
    for (who, target, attr) in cases {
        let said = d.rights(who, target).unwrap().write.allows(attr);
        let value = if attr.eq_ignore_ascii_case("userPassword") {
            "new-Passw0rd-123"
        } else {
            "x"
        };
        let did = d
            .modify(
                who,
                target,
                &[Modification::Replace((*attr).into(), vec![value.into()])],
            )
            .is_ok();
        assert_eq!(
            said, did,
            "{who:?} on {target} {attr}: rights said {said}, modify {did}"
        );
    }
}

#[test]
fn your_own_history_hides_what_the_rules_hide() {
    // Users read only cn and sn of people (no built-in rules).
    let rules =
        vec![AclRule::new("ou=people,dc=x", "users", &["read"], Some(&["cn", "sn"])).unwrap()];
    let (_, d) = dir_with(|d| d.with_acl(rules, false));
    let a = admin();
    let c = Client::default();
    d.add(&a, person("hd").with("employeeNumber", &["42"]))
        .unwrap();
    let me = d.bind(&c, "uid=hd,ou=people,dc=x", "hd-password").unwrap();
    let h = d.history(&me, "uid=hd,ou=people,dc=x").unwrap();
    let e = h.last().and_then(|ev| ev.entry.clone()).unwrap();
    assert!(e.get("cn").is_some(), "{e:?}");
    assert!(
        e.get("employeeNumber").is_none(),
        "hidden by the rules: {e:?}"
    );
    // The admin sees all of it.
    let h = d.history(&a, "uid=hd,ou=people,dc=x").unwrap();
    assert!(
        h.last()
            .unwrap()
            .entry
            .as_ref()
            .unwrap()
            .get("employeeNumber")
            .is_some()
    );
}

#[test]
fn your_own_history_leaves_out_changes_you_cannot_see() {
    // Users read cn and sn of people, plus who changed them and when (as sync tools need),
    // which every write stamps; no built-in rules.
    let attrs = ["cn", "sn", "modifyTimestamp", "modifiersName"];
    let rules = vec![AclRule::new("ou=people,dc=x", "users", &["read"], Some(&attrs)).unwrap()];
    // A second passes between writes, so each one stamps a new modifyTimestamp.
    fn ticking() -> u64 {
        static NOW: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1_700_000_000_000);
        NOW.fetch_add(1000, std::sync::atomic::Ordering::Relaxed)
    }
    let (_, d) = dir_with(|d| d.with_acl(rules, false).with_clock(ticking));
    let a = admin();
    let set = |dn: &str, attr: &str, v: &str| {
        d.modify(
            &a,
            dn,
            &[Modification::Replace(attr.into(), vec![v.into()])],
        )
        .unwrap();
    };
    let kinds = |who, dn| {
        d.history(who, dn)
            .unwrap()
            .iter()
            .map(|ev| ev.kind)
            .collect::<Vec<_>>()
    };
    use talaan_core::domain::event::EventKind::*;

    let me_dn = "uid=hh,ou=people,dc=x";
    d.add(&a, person("hh").with("employeeNumber", &["1"]))
        .unwrap();
    set(me_dn, "employeeNumber", "2"); // hidden from hh
    set(me_dn, "sn", "Changed"); // visible to hh
    set(me_dn, "employeeNumber", "3"); // hidden from hh
    let me = d.bind(&Client::default(), me_dn, "hh-password").unwrap();
    let evs = d.history(&me, me_dn).unwrap();
    assert_eq!(
        evs.iter().map(|ev| ev.kind).collect::<Vec<_>>(),
        [Added, Modified],
        "only the sn change"
    );
    // The premise: the reader's projection carries modifyTimestamp, which every write changes,
    // so only leaving operational attributes out of the comparison hides the hidden-only changes.
    assert!(
        evs[0]
            .entry
            .as_ref()
            .unwrap()
            .get("modifyTimestamp")
            .is_some()
    );
    // The kept change shows the visible attribute's new value, and not the hidden one.
    let changed = evs[1].entry.as_ref().unwrap();
    assert!(changed.has_value("sn", "Changed"));
    assert!(changed.get("employeeNumber").is_none());
    // The admin sees every event.
    assert_eq!(kinds(&a, me_dn), [Added, Modified, Modified, Modified]);

    // A rename followed by a hidden-only change: the rename shows, the change doesn't.
    d.rename(&a, me_dn, "uid=hh2", true, None).unwrap();
    let hh2 = "uid=hh2,ou=people,dc=x";
    set(hh2, "employeeNumber", "4"); // hidden
    let me = d.bind(&Client::default(), hh2, "hh-password").unwrap();
    assert_eq!(
        kinds(&me, hh2),
        [Renamed],
        "rename shown, hidden change not"
    );
    // Delete is always shown; then the DN is recreated, and its Added is shown too.
    d.delete(&a, hh2).unwrap();
    d.add(&a, person("hh2").with("employeeNumber", &["5"]))
        .unwrap();
    set(hh2, "employeeNumber", "6"); // hidden
    assert_eq!(kinds(&me, hh2), [Renamed, Deleted, Added]);

    // An entry the reader can't see at all (outside the rules, but its own, so it may read the
    // history): only its Added and Deleted are shown; hidden-only changes are not.
    d.add(
        &a,
        Entry::new("ou=staff,dc=x")
            .with("objectClass", &["organizationalUnit"])
            .with("ou", &["staff"]),
    )
    .unwrap();
    let st_dn = "uid=st,ou=staff,dc=x";
    d.add(
        &a,
        Entry::new(st_dn)
            .with("objectClass", &["inetOrgPerson"])
            .with("cn", &["st"])
            .with("sn", &["st"])
            .with("userPassword", &["st-password"]),
    )
    .unwrap();
    let st = d.bind(&Client::default(), st_dn, "st-password").unwrap();
    set(st_dn, "employeeNumber", "1"); // hidden
    set(st_dn, "employeeNumber", "2"); // hidden
    d.delete(&a, st_dn).unwrap();
    assert_eq!(kinds(&st, st_dn), [Added, Deleted]);
}

#[test]
fn the_timeline_spans_the_log() {
    let (_, d) = dir_with(|d| d);
    let a = admin();
    let t0 = d.timeline(&a).unwrap();
    assert!(t0.first.seq >= 1 && t0.first.seq <= t0.head.seq, "{t0:?}");
    d.add(&a, person("tl")).unwrap();
    let t1 = d.timeline(&a).unwrap();
    assert_eq!(t1.first, t0.first, "the oldest point doesn't move");
    assert_eq!(t1.head.seq, t0.head.seq + 1);
    assert!(t1.head.at_ms >= t1.first.at_ms && t1.first.at_ms > 0);
    assert_eq!(
        d.timeline(&Principal::Anonymous),
        Err(DirError::InsufficientAccess)
    );
}

#[test]
fn reports_by_manager_can_be_searched_as_of_a_past_time() {
    let (_, d) = dir_with(|d| d);
    let a = admin();
    for u in ["alice", "carol"] {
        d.add(&a, person(u)).unwrap();
    }
    d.add(
        &a,
        person("bob").with("manager", &["uid=alice,ou=people,dc=x"]),
    )
    .unwrap();
    let then = d.timeline(&a).unwrap().head.seq;
    d.modify(
        &a,
        "uid=bob,ou=people,dc=x",
        &[Modification::Replace(
            "manager".into(),
            vec!["uid=carol,ou=people,dc=x".into()],
        )],
    )
    .unwrap();
    let reports = |boss: &str, as_of| {
        d.search(
            &a,
            "ou=people,dc=x",
            Scope::One,
            &Filter::Equal("manager".into(), format!("uid={boss},ou=people,dc=x")),
            &["uid".into()],
            as_of,
        )
        .unwrap()
        .into_iter()
        .map(|e| e.dn)
        .collect::<Vec<_>>()
    };
    let bob = vec!["uid=bob,ou=people,dc=x".to_string()];
    assert_eq!(
        reports("alice", Some(AsOf::Seq(then))),
        bob,
        "alice's team then"
    );
    assert!(reports("alice", None).is_empty(), "and not now");
    assert_eq!(reports("carol", None), bob);
    assert!(reports("carol", Some(AsOf::Seq(then))).is_empty());
}

#[test]
fn a_directory_manager_reads_and_writes_everything_and_only_while_the_rules_say_so() {
    let rule = |attrs: Option<&[&str]>| {
        AclRule::new(
            "",
            "group:cn=managers,ou=groups,dc=x",
            &["read", "write"],
            attrs,
        )
        .unwrap()
    };
    let (store, d) = dir_with(|d| d.with_acl(vec![rule(None)], true));
    let a = admin();
    let c = Client::default();
    for u in ["mia", "ann"] {
        d.add(&a, person(u)).unwrap();
    }
    d.add(
        &a,
        Entry::new("cn=managers,ou=groups,dc=x")
            .with("objectClass", &["groupOfNames"])
            .with("member", &["uid=mia,ou=people,dc=x"]),
    )
    .unwrap();
    let mia = d
        .bind(&c, "uid=mia,ou=people,dc=x", "mia-password")
        .unwrap();
    let ann = d
        .bind(&c, "uid=ann,ou=people,dc=x", "ann-password")
        .unwrap();
    assert!(d.is_directory_manager(&a));
    assert!(d.is_directory_manager(&mia));
    // Reading everything (the built-in `users read`) without writing everything is not enough.
    assert!(!d.is_directory_manager(&ann));
    assert!(!d.is_directory_manager(&Principal::Anonymous));
    // The change feed is for managers; the raw log (hashes) stays the admin's.
    let feed = d.events_after(&mia, 0, 100).unwrap();
    assert!(!feed.is_empty());
    assert!(feed.iter().all(|e| {
        e.entry
            .as_ref()
            .is_none_or(|e| e.get("userPassword").is_none())
    }));
    assert_eq!(
        d.events_after(&ann, 0, 100),
        Err(DirError::InsufficientAccess)
    );
    assert_eq!(
        d.export_after(&mia, 0, 100),
        Err(DirError::InsufficientAccess)
    );
    // Leaving the group ends it at once.
    d.modify(
        &a,
        "cn=managers,ou=groups,dc=x",
        &[Modification::Replace(
            "member".into(),
            vec!["uid=ann,ou=people,dc=x".into()],
        )],
    )
    .unwrap();
    assert!(!d.is_directory_manager(&mia));
    assert!(d.is_directory_manager(&ann));
    // So does narrowing the rule: the same data under a rule limited to some attributes.
    let narrowed = Directory::new(store, vec![], "dc=x", "cn=admin,dc=x", ADMIN_PW)
        .unwrap()
        .with_acl(vec![rule(Some(&["mail"]))], true);
    assert!(!narrowed.is_directory_manager(&ann));
    // A user whose entry is the suffix gains nothing from a `self` rule there.
    let (_, s) = dir_with(|d| {
        d.with_acl(
            vec![AclRule::new("", "self", &["read", "write"], None).unwrap()],
            true,
        )
    });
    assert!(!s.is_directory_manager(&Principal::User("dc=x".into())));
}

/// `is_directory_manager` unlocks read-equivalent things only: its callers are pinned, so a new one
/// (which could turn a write-everything rule into admin powers) has to change this test and be
/// reviewed. The configured admin's own checks stay as they are.
#[test]
fn directory_manager_has_only_its_reviewed_callers() {
    let src = include_str!("../src/application/directory.rs");
    assert_eq!(
        src.matches("is_directory_manager(").count(),
        2,
        "definition + events_after"
    );
    assert_eq!(
        src.matches("Self::require_admin(who)?").count(),
        2,
        "admin-only checks kept"
    );
}

#[test]
fn only_the_admin_changes_lockout_whatever_the_rules_say() {
    // A write-everything rule (a directory manager) still can't lock, unlock or disable anyone.
    let rules = vec![
        AclRule::new(
            "",
            "dn:uid=mia,ou=people,dc=x",
            &["read", "write", "add", "delete"],
            None,
        )
        .unwrap(),
    ];
    let (store, d) = dir_with(|d| d.with_acl(rules, true));
    let a = admin();
    let c = Client::default();
    for u in ["mia", "ann"] {
        d.add(&a, person(u)).unwrap();
    }
    let mia = d
        .bind(&c, "uid=mia,ou=people,dc=x", "mia-password")
        .unwrap();
    let ann = "uid=ann,ou=people,dc=x";
    let when = vec!["20991231235959Z".to_string()];
    // The admin may set and clear both.
    for attr in ["talaanLockedUntil", "pwdAccountLockedTime"] {
        d.modify(&a, ann, &[Modification::Replace(attr.into(), when.clone())])
            .unwrap();
    }
    for (attr, m) in [
        (
            "talaanLockedUntil",
            Modification::Delete("talaanLockedUntil".into(), vec![]),
        ),
        (
            "pwdAccountLockedTime",
            Modification::Delete("pwdAccountLockedTime".into(), vec![]),
        ),
        (
            "talaanlockeduntil",
            Modification::Replace("talaanlockeduntil".into(), when.clone()),
        ),
        (
            "pwdAccountLockedTime",
            Modification::Add("pwdAccountLockedTime".into(), when.clone()),
        ),
    ] {
        assert_eq!(
            d.modify(&mia, ann, &[m]),
            Err(DirError::InsufficientAccess),
            "{attr}"
        );
        assert!(!d.rights(&mia, ann).unwrap().write.allows(attr), "{attr}");
    }
    // Other attributes stay writable for her, and the lock is still there.
    d.modify(
        &mia,
        ann,
        &[Modification::Replace("title".into(), vec!["x".into()])],
    )
    .unwrap();
    assert!(d.rights(&mia, ann).unwrap().write.allows("title"));
    let e = store.get(ann).unwrap().unwrap();
    assert!(e.get("talaanLockedUntil").is_some() && e.get("pwdAccountLockedTime").is_some());
    // Nor on a new entry.
    assert_eq!(
        d.add(
            &mia,
            person("bob").with("pwdAccountLockedTime", &["20991231235959Z"])
        ),
        Err(DirError::InsufficientAccess)
    );
    d.add(&mia, person("bob")).unwrap();
    // Nor through a rename, which writes the new RDN's value into the entry.
    assert_eq!(
        d.rename(
            &mia,
            "uid=bob,ou=people,dc=x",
            "pwdAccountLockedTime=20991231235959Z",
            false,
            None
        ),
        Err(DirError::InsufficientAccess)
    );
    d.rename(&mia, "uid=bob,ou=people,dc=x", "uid=rob", true, None)
        .unwrap();
    d.rename(&mia, "uid=rob,ou=people,dc=x", "uid=bob", true, None)
        .unwrap();
    // Server-kept attributes can't name an entry, for anyone.
    assert!(matches!(
        d.rename(&a, "uid=bob,ou=people,dc=x", "modifiersName=x", false, None),
        Err(DirError::Unwilling(_))
    ));
    // The admin may; then a non-admin can't drop that value with delete_old_rdn.
    d.rename(
        &a,
        "uid=bob,ou=people,dc=x",
        "talaanLockedUntil=20991231235959Z",
        false,
        None,
    )
    .unwrap();
    assert_eq!(
        d.rename(
            &mia,
            "talaanLockedUntil=20991231235959Z,ou=people,dc=x",
            "uid=bob",
            true,
            None
        ),
        Err(DirError::InsufficientAccess)
    );
    // The admin's rights still include them.
    assert!(d.rights(&a, ann).unwrap().write.allows("talaanLockedUntil"));
}

#[test]
fn attribute_options_never_reach_passwords_lockout_or_server_kept_attributes() {
    // `userPassword;x` would skip hashing and redaction; `talaanLockedUntil;x` the admin-only rule.
    let rules = vec![
        AclRule::new(
            "",
            "dn:uid=mia,ou=people,dc=x",
            &["read", "write", "add", "delete"],
            None,
        )
        .unwrap(),
    ];
    let (store, d) = dir_with(|d| d.with_acl(rules, true));
    let a = admin();
    let c = Client::default();
    for u in ["mia", "ann"] {
        d.add(&a, person(u)).unwrap();
    }
    let mia = d
        .bind(&c, "uid=mia,ou=people,dc=x", "mia-password")
        .unwrap();
    let ann = "uid=ann,ou=people,dc=x";
    for who in [&mia, &a] {
        for attr in [
            "userPassword;x",
            "USERPASSWORD;binary",
            "talaanLockedUntil;x",
            "pwdAccountLockedTime;y",
            "modifiersName;z",
        ] {
            assert!(
                matches!(
                    d.modify(
                        who,
                        ann,
                        &[Modification::Replace(
                            attr.into(),
                            vec!["20991231235959Z".into()]
                        )]
                    ),
                    Err(DirError::Unwilling(_))
                ),
                "{who:?} {attr}"
            );
        }
        assert!(matches!(
            d.add(who, person("bob").with("userPassword;x", &["plain"])),
            Err(DirError::Unwilling(_))
        ));
        assert!(matches!(
            d.rename(who, ann, "userPassword;x=plain", false, None),
            Err(DirError::Unwilling(_))
        ));
    }
    assert!(matches!(
        d.modify(
            &mia,
            ann,
            &[Modification::Delete("userPassword;x".into(), vec![])]
        ),
        Err(DirError::Unwilling(_))
    ));
    // Options on other attributes still work (e.g. language tags, ;binary).
    d.modify(
        &mia,
        ann,
        &[Modification::Replace(
            "description;lang-en".into(),
            vec!["hi".into()],
        )],
    )
    .unwrap();
    let e = store.get(ann).unwrap().unwrap();
    assert!(
        e.attrs
            .keys()
            .all(|k| !k.contains("userpassword;") && !k.contains("lockeduntil;"))
    );
    assert!(!format!("{:?}", d.events_after(&a, 0, 1000).unwrap()).contains("plain"));
}

#[test]
fn an_optioned_password_stored_before_the_fix_stays_hidden_except_in_backups() {
    let (store, d) = dir_with(|d| d);
    let a = admin();
    d.add(&a, person("ann")).unwrap();
    let ann = "uid=ann,ou=people,dc=x";
    // What a 0.4.6 log may hold: replayed as-is after the upgrade.
    let mut old = store.get(ann).unwrap().unwrap();
    old.set("userPassword;x", vec!["plain-old".into()]);
    store
        .import(&DirectoryEvent {
            seq: store.head().unwrap() + 1,
            at_ms: 1,
            actor: "uid=mia,ou=people,dc=x".into(),
            dn: ann.into(),
            kind: EventKind::Modified,
            entry: Some(old),
            from: None,
        })
        .unwrap();
    let leaks = |s: String| s.contains("plain-old");
    let found = d
        .search(&a, ann, talaan_core::Scope::Base, &all(), &[], None)
        .unwrap();
    assert!(!leaks(format!("{found:?}")), "search");
    assert!(
        !leaks(format!("{:?}", d.history(&a, ann).unwrap())),
        "history"
    );
    assert!(
        !leaks(format!("{:?}", d.events_after(&a, 0, 1000).unwrap())),
        "change feed"
    );
    // The admin's backup keeps it, so it can be found and deleted.
    assert!(
        leaks(format!("{:?}", d.export_after(&a, 0, 1000).unwrap())),
        "backup"
    );
    // Only the configured admin may delete it; nobody may add or replace one.
    assert!(matches!(
        d.modify(
            &a,
            ann,
            &[Modification::Replace(
                "userPassword;x".into(),
                vec!["n".into()]
            )]
        ),
        Err(DirError::Unwilling(_))
    ));
    d.modify(
        &a,
        ann,
        &[Modification::Delete("userPassword;x".into(), vec![])],
    )
    .unwrap();
    assert!(
        store
            .get(ann)
            .unwrap()
            .unwrap()
            .get("userPassword;x")
            .is_none()
    );
}

#[test]
fn filters_never_see_password_hashes_now_or_in_the_past() {
    // HIGH-34: a filter on userPassword was evaluated before redaction, so substring filters
    // walked out every user's stored hash. Filters now see what the reader can read back.
    let (store, d) = dir_with(|d| d);
    let a = admin();
    let c = Client::default();
    for u in ["alice", "eve"] {
        d.add(&a, person(u)).unwrap();
    }
    let eve = d
        .bind(&c, "uid=eve,ou=people,dc=x", "eve-password")
        .unwrap();
    let then = store.head().unwrap();
    // A value stored with an option by 0.4.6 or earlier.
    let alice = "uid=alice,ou=people,dc=x";
    let mut old = store.get(alice).unwrap().unwrap();
    old.set("userPassword;x", vec!["plain-old".into()]);
    store
        .import(&DirectoryEvent {
            seq: then + 1,
            at_ms: 1,
            actor: "uid=mia,ou=people,dc=x".into(),
            dn: alice.into(),
            kind: EventKind::Modified,
            entry: Some(old),
            from: None,
        })
        .unwrap();
    let sub = |attr: &str, initial: &str| Filter::Substring {
        attr: attr.into(),
        initial: Some(initial.into()),
        any: vec![],
        last: None,
    };
    let hash = store
        .get(alice)
        .unwrap()
        .unwrap()
        .get("userPassword")
        .unwrap()[0]
        .clone();
    let probes = [
        Filter::Present("userPassword".into()),
        Filter::Equal("userPassword".into(), hash.clone()),
        sub("userPassword", "{ARGON2}"),
        sub("USERPASSWORD", &hash[..20]),
        Filter::GreaterOrEqual("userPassword".into(), "{".into()),
        Filter::LessOrEqual("userPassword".into(), "{ZZZ".into()),
        Filter::Present("userPassword;x".into()),
        Filter::Equal("userPassword;x".into(), "plain-old".into()),
        sub("userPassword;x", "pl"),
    ];
    for who in [&eve, &a] {
        for f in &probes {
            for as_of in [None, Some(AsOf::Seq(then))] {
                let hits = d
                    .search(who, "ou=people,dc=x", Scope::Sub, f, &[], as_of)
                    .unwrap();
                assert!(hits.is_empty(), "{who:?} {f:?} {as_of:?}: {}", hits.len());
            }
        }
        // Wrapped in And/Or, with a last-part substring, and on the reader's own entry.
        let wrapped = [
            Filter::And(vec![
                Filter::Equal("uid".into(), "alice".into()),
                sub("userPassword", "{"),
            ]),
            Filter::Or(vec![
                Filter::Equal("uid".into(), "nobody".into()),
                Filter::Present("userPassword".into()),
            ]),
            Filter::Substring {
                attr: "userPassword".into(),
                initial: None,
                any: vec!["argon".into()],
                last: Some(hash[hash.len() - 3..].into()),
            },
            Filter::And(vec![
                Filter::Equal("uid".into(), "eve".into()),
                sub("userPassword", "{ARGON2}"),
            ]),
        ];
        for f in &wrapped {
            let hits = d
                .search(who, "ou=people,dc=x", Scope::Sub, f, &[], None)
                .unwrap();
            assert!(hits.is_empty(), "{who:?} {f:?}");
        }
        // Negations can't tell entries apart either. A substring on a binary attribute is
        // Undefined, so NOT of it matches nothing, for every entry alike.
        let not = Filter::Not(Box::new(sub("userPassword", "{ARGON2}")));
        let n = d
            .search(who, "ou=people,dc=x", Scope::Sub, &not, &[], None)
            .unwrap();
        assert!(n.is_empty(), "{n:?}");
        // compare refuses secrets whatever the options.
        for attr in ["userPassword", "userPassword;x", " USERPASSWORD ;binary"] {
            assert_eq!(
                d.compare(who, alice, attr, "plain-old"),
                Err(DirError::InsufficientAccess),
                "{attr}"
            );
        }
    }
    // Other filters still work, now and in the past.
    let f = Filter::Equal("uid".into(), "alice".into());
    assert_eq!(
        d.search(&eve, "ou=people,dc=x", Scope::Sub, &f, &[], None)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        d.search(
            &eve,
            "ou=people,dc=x",
            Scope::Sub,
            &f,
            &[],
            Some(AsOf::Seq(then))
        )
        .unwrap()
        .len(),
        1
    );
}

#[test]
fn a_filter_on_an_attribute_the_rules_hide_matches_nothing() {
    // Users read only cn and sn of people; a filter on mail can't tell who has which address.
    let rules =
        vec![AclRule::new("ou=people,dc=x", "users", &["read"], Some(&["cn", "sn"])).unwrap()];
    let (_, d) = dir_with(|d| d.with_acl(rules, false));
    let a = admin();
    let c = Client::default();
    d.add(&a, person("alice").with("mail", &["alice@x"]))
        .unwrap();
    d.add(&a, person("eve")).unwrap();
    let eve = d
        .bind(&c, "uid=eve,ou=people,dc=x", "eve-password")
        .unwrap();
    for f in [
        Filter::Present("mail".into()),
        Filter::Equal("mail".into(), "alice@x".into()),
        Filter::Substring {
            attr: "mail".into(),
            initial: Some("al".into()),
            any: vec![],
            last: None,
        },
    ] {
        let hits = d
            .search(&eve, "ou=people,dc=x", Scope::Sub, &f, &[], None)
            .unwrap();
        assert!(hits.is_empty(), "{f:?}");
    }
    assert_eq!(
        d.search(
            &a,
            "ou=people,dc=x",
            Scope::Sub,
            &Filter::Present("mail".into()),
            &[],
            None
        )
        .unwrap()
        .len(),
        1,
        "the admin still filters on it"
    );
}

#[test]
fn account_state_follows_the_rules_when_the_admin_only_switch_is_off() {
    // talaan 0.5.x keeps 0.5.1's behaviour: a delegated helpdesk may unlock and disable.
    let rules = vec![
        AclRule::new(
            "",
            "dn:uid=mia,ou=people,dc=x",
            &["read", "write", "add", "delete"],
            None,
        )
        .unwrap(),
    ];
    let (_, d) = dir_with(|d| d.with_acl(rules, true).with_admin_only_account_state(false));
    let a = admin();
    let c = Client::default();
    for u in ["mia", "ann", "bob"] {
        d.add(&a, person(u)).unwrap();
    }
    let mia = d
        .bind(&c, "uid=mia,ou=people,dc=x", "mia-password")
        .unwrap();
    let ann = "uid=ann,ou=people,dc=x";
    let when = vec!["20991231235959Z".to_string()];
    // rights() and modify() agree, attribute by attribute (SCIM active=false is this Replace).
    for (attr, m) in [
        (
            "pwdAccountLockedTime",
            Modification::Replace("pwdAccountLockedTime".into(), when.clone()),
        ),
        (
            "pwdAccountLockedTime",
            Modification::Delete("pwdAccountLockedTime".into(), vec![]),
        ),
        (
            "talaanLockedUntil",
            Modification::Replace("talaanLockedUntil".into(), when.clone()),
        ),
        (
            "talaanLockedUntil",
            Modification::Delete("talaanLockedUntil".into(), vec![]),
        ),
    ] {
        assert!(d.rights(&mia, ann).unwrap().write.allows(attr), "{attr}");
        d.modify(&mia, ann, &[m]).unwrap();
    }
    // add and rename follow the rules too.
    d.add(
        &mia,
        person("cy").with("pwdAccountLockedTime", &["20991231235959Z"]),
    )
    .unwrap();
    d.rename(
        &mia,
        "uid=bob,ou=people,dc=x",
        "pwdAccountLockedTime=20991231235959Z",
        false,
        None,
    )
    .unwrap();
    // Someone without the rule still can't.
    let ann_p = d.bind(&c, ann, "ann-password").unwrap();
    assert_eq!(
        d.modify(
            &ann_p,
            "uid=mia,ou=people,dc=x",
            &[Modification::Replace(
                "pwdAccountLockedTime".into(),
                when.clone()
            )]
        ),
        Err(DirError::InsufficientAccess)
    );
    // Options stay refused whatever the switch says.
    for attr in ["talaanLockedUntil;x", "pwdAccountLockedTime;x"] {
        assert!(matches!(
            d.modify(
                &mia,
                ann,
                &[Modification::Replace(attr.into(), when.clone())]
            ),
            Err(DirError::Unwilling(_))
        ));
    }
}

/// Records `Observer::login` calls as "protocol result".
#[derive(Default)]
struct Logins(Mutex<Vec<String>>);
impl talaan_core::Observer for Logins {
    fn login(&self, protocol: &str, result: &str) {
        self.0.lock().unwrap().push(format!("{protocol} {result}"));
    }
}

#[test]
fn every_login_is_counted_once_with_its_protocol_and_result() {
    let seen = Arc::new(Logins::default());
    let obs: Arc<dyn talaan_core::Observer> = seen.clone();
    let (_, d) = dir_with(|d| {
        d.with_observer(obs)
            .with_bind_policy(talaan_core::BindPolicy {
                account_failures: 2,
                account_lockout_ms: 60_000,
                ip_failures: 100,
                ip_lockout_ms: 60_000,
                window_ms: 60_000,
            })
    });
    let a = admin();
    d.add(&a, person("ann")).unwrap();
    d.add(&a, person("bob")).unwrap();
    let c = Client::default();
    let ann = "uid=ann,ou=people,dc=x";
    let take = || std::mem::take(&mut *seen.0.lock().unwrap());
    take();
    // LDAP: a success, then wrong passwords until the account locks.
    d.bind(&c, ann, "ann-password").unwrap();
    assert!(d.bind(&c, ann, "wrong").is_err());
    assert!(d.bind(&c, ann, "wrong").is_err());
    assert!(d.bind(&c, ann, "ann-password").is_err(), "locked now");
    assert_eq!(
        take(),
        [
            "ldap success",
            "ldap invalid_credentials",
            "ldap invalid_credentials",
            "ldap locked"
        ]
    );
    // HTTP Basic (the API, SCIM, MCP, the gateway): counted as http.
    use base64::Engine;
    let basic = |u: &str, p: &str| {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"))
        )
    };
    let bob = "uid=bob,ou=people,dc=x";
    d.authenticate_http(&c, &basic(bob, "bob-password"))
        .unwrap();
    assert!(d.authenticate_http(&c, &basic(bob, "nope")).is_err());
    assert_eq!(take(), ["http success", "http invalid_credentials"]);
    // A wrong API token: counted (failures only); a name with an empty password is an error.
    assert!(d.authenticate_http(&c, "Bearer not-the-token").is_err());
    assert!(d.bind(&c, bob, "").is_err());
    assert_eq!(take(), ["http_token invalid_credentials", "ldap error"]);
    // A caller names its protocol; anonymous binds aren't logins.
    d.bind_via(&c, "http", bob, "bob-password").unwrap();
    d.bind(&c, "", "").unwrap();
    assert_eq!(take(), ["http success"]);
    // The current password in a password change is a login check too.
    let bob_p = d.bind(&c, bob, "bob-password").unwrap();
    take();
    assert!(
        d.password_modify(&c, &bob_p, Some(bob), Some("wrong"), Some("New-passw0rd-1"))
            .is_err()
    );
    assert_eq!(take(), ["password_change invalid_credentials"]);
}

#[test]
fn the_password_policy_applies_to_every_new_plain_text_password() {
    let policy = talaan_core::PasswordPolicy {
        min_length: 12,
        max_length: 64,
        require_classes: 3,
        forbid_uid: true,
    };
    let (store, d) = dir_with(|d| d.with_password_policy(policy.clone()).unwrap());
    let a = admin();
    let c = Client::default();
    assert_eq!(d.password_policy(), &policy);
    fn refused<T: std::fmt::Debug>(r: Result<T, DirError>, what: &str) {
        match r {
            Err(DirError::AttributeError(m)) => assert!(m.contains(what), "{m}"),
            other => panic!("expected the policy to refuse ({what}), got {other:?}"),
        }
    }
    // LDAP add, the admin's plain text included.
    refused(
        d.add(&a, person("ann").with("userPassword", &["short"])),
        "at least 12",
    );
    d.add(
        &a,
        person("ann")
            .with("userPassword", &["Good-Passw0rd-x"])
            .with("mail", &["annie@x.org"]),
    )
    .unwrap();
    let ann = "uid=ann,ou=people,dc=x";
    // LDAP modify (as the admin): every rule.
    let set = |pw: &str| {
        d.modify(
            &a,
            ann,
            &[Modification::Replace(
                "userPassword".into(),
                vec![pw.into()],
            )],
        )
    };
    refused(set("alllowercaseletters"), "at least 3 of");
    refused(set("Xann-and-more-123"), "may not contain");
    refused(set("Xannie-and-more-123"), "may not contain");
    refused(set(&format!("Aa1-{}", "x".repeat(70))), "at most 64");
    set("Good-Passw0rd-y").unwrap();
    // Password Modify: a reset and your own change.
    refused(
        d.password_modify(&c, &a, Some(ann), None, Some("Short1!")),
        "at least 12",
    );
    let ann_p = d.bind(&c, ann, "Good-Passw0rd-y").unwrap();
    refused(
        d.password_modify(
            &c,
            &ann_p,
            Some(ann),
            Some("Good-Passw0rd-y"),
            Some("nouppernodigits"),
        ),
        "at least 3 of",
    );
    // A generated password meets the policy.
    let generated = d
        .password_modify(&c, &a, Some(ann), None, None)
        .unwrap()
        .unwrap();
    assert!(
        policy
            .check(&generated, &["ann".into(), "annie".into()])
            .is_ok(),
        "{generated}"
    );
    d.bind(&c, ann, &generated).unwrap();
    // The admin's import of a hash is exempt from the policy; one over the Argon2 ceiling isn't accepted.
    let weak = "{ARGON2}$argon2id$v=19$m=8192,t=1,p=1$3hogh3BZ2FoZMf1w+elD5g$ih8irZakuefNLoBSgh9ySblX/9yDmpmGIKZB4fRe2+I";
    d.add(&a, person("bob").with("userPassword", &[weak]))
        .unwrap();
    let over = "{ARGON2}$argon2id$v=19$m=4194304,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";
    refused(
        d.add(&a, person("eve").with("userPassword", &[over])),
        "above the cost limits",
    );
    let _ = store;
}

/// Records `Observer::password_upgrade` outcomes.
#[derive(Default)]
struct Upgrades(Mutex<Vec<String>>);
impl talaan_core::Observer for Upgrades {
    fn password_upgrade(&self, outcome: &str) {
        self.0.lock().unwrap().push(outcome.into());
    }
}

#[test]
fn a_weaker_argon2_hash_is_remade_at_the_next_login() {
    let seen = Arc::new(Upgrades::default());
    let obs: Arc<dyn talaan_core::Observer> = seen.clone();
    let (store, d) = dir_with(|d| d.with_observer(obs));
    let a = admin();
    // An imported hash made with m=8192, t=1 (weaker than the minimum the server hashes with).
    let weak = "{ARGON2}$argon2id$v=19$m=8192,t=1,p=1$3hogh3BZ2FoZMf1w+elD5g$ih8irZakuefNLoBSgh9ySblX/9yDmpmGIKZB4fRe2+I";
    d.add(&a, person("bob").with("userPassword", &[weak]))
        .unwrap();
    let bob = "uid=bob,ou=people,dc=x";
    // A wrong password changes nothing; the right one logs in and re-makes the hash.
    assert!(d.bind(&Client::default(), bob, "wrong-password-x").is_err());
    assert!(seen.0.lock().unwrap().is_empty());
    d.bind(&Client::default(), bob, "ann-weak-pass-1").unwrap();
    assert_eq!(*seen.0.lock().unwrap(), ["upgraded"]);
    let now = store
        .get(bob)
        .unwrap()
        .unwrap()
        .get("userPassword")
        .unwrap()[0]
        .clone();
    assert!(now.contains("m=19456,t=2,p=1"), "{now}");
    // It still logs in, and nothing is re-made again.
    d.bind(&Client::default(), bob, "ann-weak-pass-1").unwrap();
    assert_eq!(seen.0.lock().unwrap().len(), 1);
}

#[test]
fn must_change_fails_closed_when_the_entry_cannot_be_read() {
    let (store, d) = dir_with(|d| d.with_enforce_must_change(true));
    let a = admin();
    let c = Client::default();
    d.add(&a, person("bob")).unwrap();
    let bob = "uid=bob,ou=people,dc=x";
    let generated = d.reset_password(&a, "bob", None, true).unwrap().unwrap();
    let p = d.bind(&c, bob, &generated).unwrap();
    *store.fail_get.lock().unwrap() = Some(bob.into());
    // The hint says no, but enforcement refuses rather than let the search through.
    assert!(!d.must_change_password(bob));
    assert!(d.try_must_change_password(bob).is_err());
    match d.search(&p, "dc=x", Scope::Sub, &all(), &[], None) {
        Err(DirError::Internal(m)) => assert!(m.contains("injected read failure"), "{m}"),
        other => panic!("the failed read must refuse the search: {other:?}"),
    }
    // With the read back, the same search gets the ordinary must-change refusal.
    *store.fail_get.lock().unwrap() = None;
    assert!(d.try_must_change_password(bob).unwrap());
    match d.search(&p, "dc=x", Scope::Sub, &all(), &[], None) {
        Err(e) => assert!(e.is_password_change_required(), "{e:?}"),
        Ok(_) => panic!("expected the must-change refusal"),
    }
}

#[test]
fn a_reset_can_require_a_change_at_the_next_login() {
    let (_, d) = dir_with(|d| d.with_enforce_must_change(true));
    let a = admin();
    assert!(d.must_change_enforced());
    let c = Client::default();
    d.add(&a, person("bob")).unwrap();
    let bob = "uid=bob,ou=people,dc=x";
    let unwilling = |r: Result<(), DirError>, what: &str| match r {
        Err(e) => assert!(e.is_password_change_required(), "{what}: {e:?}"),
        Ok(()) => panic!("{what}: expected the must-change refusal"),
    };

    // A reset without must_change (the default, switch off): nothing changes for Bob.
    d.reset_password(&a, bob, Some("plain-reset-1"), false)
        .unwrap();
    assert!(!d.must_change_password(bob));
    let p = d.bind(&c, bob, "plain-reset-1").unwrap();
    d.search(&p, "dc=x", Scope::Sub, &all(), &[], None).unwrap();

    // A reset asking for it: the bind still succeeds, everything else is refused (LDAP 53).
    let generated = d.reset_password(&a, "bob", None, true).unwrap().unwrap();
    assert!(d.must_change_password(bob));
    let p = d.bind(&c, bob, &generated).unwrap();
    unwilling(
        d.search(&p, "dc=x", Scope::Sub, &all(), &[], None)
            .map(|_| ()),
        "search",
    );
    unwilling(d.compare(&p, bob, "cn", "bob").map(|_| ()), "compare");
    unwilling(d.history(&p, bob).map(|_| ()), "history");
    unwilling(
        d.modify(
            &p,
            bob,
            &[Modification::Replace("sn".into(), vec!["B".into()])],
        )
        .map(|_| ()),
        "modify",
    );
    unwilling(
        d.password_modify(
            &c,
            &p,
            Some("uid=nobody,ou=people,dc=x"),
            None,
            Some("x-x-x-x-x-x"),
        )
        .map(|_| ()),
        "someone else's password",
    );
    // The root DSE stays readable.
    d.search(&p, "", Scope::Base, &all(), &[], None).unwrap();
    // pwdReset is the admin's: Bob can't clear it himself.
    assert!(
        d.modify(&p, bob, &[Modification::Delete("pwdReset".into(), vec![])])
            .is_err()
    );
    assert!(d.must_change_password(bob));

    // His own change (with the current password) clears it, in the same write.
    d.password_modify(&c, &p, None, Some(&generated), Some("bobs-own-new-1"))
        .unwrap();
    assert!(!d.must_change_password(bob));
    let p = d.bind(&c, bob, "bobs-own-new-1").unwrap();
    d.search(&p, "dc=x", Scope::Sub, &all(), &[], None).unwrap();

    // Over LDAP, the admin writes pwdReset: TRUE with the new password; only TRUE or FALSE.
    d.modify(
        &a,
        bob,
        &[
            Modification::Replace("userPassword".into(), vec!["admin-set-pw-1".into()]),
            Modification::Replace("pwdReset".into(), vec!["TRUE".into()]),
        ],
    )
    .unwrap();
    assert!(d.must_change_password(bob));
    assert!(matches!(
        d.modify(
            &a,
            bob,
            &[Modification::Replace("pwdReset".into(), vec!["yes".into()])]
        ),
        Err(DirError::AttributeError(_))
    ));
    // The admin may also clear it by hand.
    d.modify(&a, bob, &[Modification::Delete("pwdReset".into(), vec![])])
        .unwrap();
    assert!(!d.must_change_password(bob));
}

#[test]
fn must_change_after_reset_marks_every_password_someone_else_sets() {
    let (_, d) = dir_with(|d| {
        d.with_enforce_must_change(true)
            .with_must_change_after_reset(true)
    });
    let a = admin();
    let c = Client::default();
    // Provisioning (an add with a password) and an LDAP modify by the admin both mark it.
    d.add(&a, person("cy")).unwrap();
    let cy = "uid=cy,ou=people,dc=x";
    assert!(d.must_change_password(cy));
    let p = d.bind(&c, cy, "cy-password").unwrap();
    d.password_modify(&c, &p, None, Some("cy-password"), Some("cys-own-new-1"))
        .unwrap();
    assert!(!d.must_change_password(cy));
    d.modify(
        &a,
        cy,
        &[Modification::Replace(
            "userPassword".into(),
            vec!["admin-set-pw-2".into()],
        )],
    )
    .unwrap();
    assert!(d.must_change_password(cy));
    // A plain reset (must_change false) marks it too while the switch is on.
    d.modify(&a, cy, &[Modification::Delete("pwdReset".into(), vec![])])
        .unwrap();
    d.reset_password(&a, cy, Some("admin-set-pw-3"), false)
        .unwrap();
    assert!(d.must_change_password(cy));
    // Other writes don't, and the admin is never held back.
    d.modify(&a, cy, &[Modification::Delete("pwdReset".into(), vec![])])
        .unwrap();
    d.modify(
        &a,
        cy,
        &[Modification::Replace("sn".into(), vec!["C".into()])],
    )
    .unwrap();
    assert!(!d.must_change_password(cy));
}

#[test]
fn without_enforcement_pwd_reset_is_an_ordinary_attribute() {
    // Core's default (0.4.10 behaviour): an imported pwdReset: TRUE changes nothing.
    let (_, d) = dir_with(|d| d.with_must_change_after_reset(true));
    let a = admin();
    assert!(!d.must_change_enforced());
    let c = Client::default();
    d.add(&a, person("dee").with("pwdReset", &["TRUE"]))
        .unwrap();
    let dee = "uid=dee,ou=people,dc=x";
    assert!(!d.must_change_password(dee));
    let p = d.bind(&c, dee, "dee-password").unwrap();
    d.search(&p, "dc=x", Scope::Sub, &all(), &[], None).unwrap();
    // Nothing is marked or cleared, and asking a reset for it says it's off.
    d.reset_password(&a, dee, Some("reset-pw-dee-1"), false)
        .unwrap();
    let e = d
        .reset_password(&a, dee, Some("reset-pw-dee-2"), true)
        .unwrap_err();
    assert!(
        matches!(&e, DirError::Unwilling(m) if m.contains("is off")),
        "{e:?}"
    );
    assert!(!e.is_password_change_required());
    d.add(&a, person("eve")).unwrap();
    let ent = d
        .search(&a, "uid=eve,ou=people,dc=x", Scope::Base, &all(), &[], None)
        .unwrap();
    assert!(
        ent[0].get("pwdReset").is_none(),
        "after_reset alone marks nothing"
    );
}

/// Records `Observer::login_via` calls as "protocol transport result".
#[derive(Default)]
struct LoginsVia(Mutex<Vec<String>>);
impl talaan_core::Observer for LoginsVia {
    fn login_via(&self, protocol: &str, transport: &str, result: &str) {
        self.0
            .lock()
            .unwrap()
            .push(format!("{protocol} {transport} {result}"));
    }
}

#[test]
fn logins_are_counted_with_their_transport() {
    let seen = Arc::new(LoginsVia::default());
    let (_, d) = dir_with(|d| d.with_observer(seen.clone()));
    d.add(&admin(), person("tia")).unwrap();
    let tia = "uid=tia,ou=people,dc=x";
    let plain = Client::default();
    let tls = Client {
        tls: true,
        ..Client::default()
    };
    // The LDAP listener names the transport; bind_via derives plain or tls from the client.
    d.bind_via_transport(&plain, "ldap", Transport::Plain, tia, "tia-password")
        .unwrap();
    d.bind_via_transport(&tls, "ldap", Transport::StartTls, tia, "tia-password")
        .unwrap();
    d.bind_via_transport(&tls, "ldap", Transport::Ldaps, tia, "wrong")
        .unwrap_err();
    d.bind_via(&tls, "http", tia, "tia-password").unwrap();
    d.bind_via(&plain, "http", tia, "tia-password").unwrap();
    assert_eq!(
        *seen.0.lock().unwrap(),
        [
            "ldap plain success",
            "ldap starttls success",
            "ldap ldaps invalid_credentials",
            "http tls success",
            "http plain success",
        ]
    );
}

#[test]
fn imported_hashes_are_not_resets_even_with_must_change_after_reset() {
    let (_, d) = dir_with(|d| {
        d.with_enforce_must_change(true)
            .with_must_change_after_reset(true)
    });
    let a = admin();
    let c = Client::default();
    let hash = talaan_core::domain::password::hash("migrated-pw-1");
    // A migration: the admin adds entries with the hashes they had. Not a reset: unmarked.
    d.add(&a, person("mig").with("userPassword", &[&hash]))
        .unwrap();
    let mig = "uid=mig,ou=people,dc=x";
    assert!(!d.must_change_password(mig));
    let p = d.bind(&c, mig, "migrated-pw-1").unwrap();
    d.search(&p, "dc=x", Scope::Sub, &all(), &[], None).unwrap();
    // ... nor a modify bringing a hash.
    let hash2 = talaan_core::domain::password::hash("migrated-pw-2");
    d.modify(
        &a,
        mig,
        &[Modification::Replace("userPassword".into(), vec![hash2])],
    )
    .unwrap();
    assert!(!d.must_change_password(mig));
    // Plain-text provisioning is still marked, by add and by modify.
    d.add(&a, person("prov")).unwrap();
    assert!(d.must_change_password("uid=prov,ou=people,dc=x"));
    d.modify(
        &a,
        mig,
        &[Modification::Replace(
            "userPassword".into(),
            vec!["plain-set-pw-1".into()],
        )],
    )
    .unwrap();
    assert!(d.must_change_password(mig));
    // Resets through Password Modify and reset_password (which write a hash internally) too.
    d.modify(&a, mig, &[Modification::Delete("pwdReset".into(), vec![])])
        .unwrap();
    d.password_modify(&c, &a, Some(mig), None, Some("reset-by-pm-1"))
        .unwrap();
    assert!(d.must_change_password(mig), "Password Modify reset");
    d.modify(&a, mig, &[Modification::Delete("pwdReset".into(), vec![])])
        .unwrap();
    d.reset_password(&a, mig, Some("reset-by-rp-1"), false)
        .unwrap();
    assert!(d.must_change_password(mig), "reset_password");
    // The user's own change still clears it.
    let p = d.bind(&c, mig, "reset-by-rp-1").unwrap();
    d.password_modify(&c, &p, None, Some("reset-by-rp-1"), Some("mig-own-new-1"))
        .unwrap();
    assert!(!d.must_change_password(mig));
}

#[test]
fn after_a_reset_the_change_must_be_a_real_one() {
    // Security review MEDIUM-2: a must-change user can't "change" to the password they were given.
    let (_, d) = dir_with(|d| d.with_enforce_must_change(true));
    let a = admin();
    let c = Client::default();
    d.add(&a, person("gil")).unwrap();
    let gil = "uid=gil,ou=people,dc=x";
    d.reset_password(&a, gil, Some("given-pw-123"), true)
        .unwrap();
    let p = d.bind(&c, gil, "given-pw-123").unwrap();
    let same = d.password_modify(&c, &p, None, Some("given-pw-123"), Some("given-pw-123"));
    assert!(
        matches!(&same, Err(DirError::AttributeError(m)) if m.starts_with("password policy:")),
        "{same:?}"
    );
    assert!(d.must_change_password(gil), "still marked");
    // A real change clears it.
    d.password_modify(&c, &p, None, Some("given-pw-123"), Some("gils-own-pw-9"))
        .unwrap();
    assert!(!d.must_change_password(gil));
    // Without a pending change, setting the same password again is allowed (as before).
    let p = d.bind(&c, gil, "gils-own-pw-9").unwrap();
    d.password_modify(&c, &p, None, Some("gils-own-pw-9"), Some("gils-own-pw-9"))
        .unwrap();
}

#[test]
fn a_forwarded_reset_by_a_must_change_user_is_refused_on_the_leader() {
    // Security review LOW-1: the leader re-checks, not only the follower that forwarded it.
    let (_, d) = dir_with(|d| d.with_enforce_must_change(true));
    let a = admin();
    d.add(&a, person("hal")).unwrap();
    d.add(&a, person("ivy")).unwrap();
    d.reset_password(&a, "uid=hal,ou=people,dc=x", Some("hal-given-1"), true)
        .unwrap();
    let hal = Principal::User("uid=hal,ou=people,dc=x".into());
    let r = d.apply_forwarded(
        &hal,
        WriteOp::PasswordModify {
            client: Client::default(),
            target: Some("uid=ivy,ou=people,dc=x".into()),
            old: None,
            new: Some("ivy-new-pw-1".into()),
            must_change: false,
        },
    );
    assert!(
        matches!(&r, Err(e) if e.is_password_change_required()),
        "{r:?}"
    );
}

#[test]
fn forbid_uid_sees_a_uid_changed_in_the_same_modify() {
    // Security review LOW-4: the names come from the entry as the whole modify leaves it.
    let (_, d) = dir_with(|d| {
        d.with_password_policy(talaan_core::PasswordPolicy {
            min_length: 8,
            max_length: 64,
            require_classes: 0,
            forbid_uid: true,
        })
        .unwrap()
    });
    let a = admin();
    d.add(&a, person("jo").with("userPassword", &["jo-start-pw-1"]))
        .unwrap();
    let r = d.modify(
        &a,
        "uid=jo,ou=people,dc=x",
        &[
            Modification::Add("uid".into(), vec!["josephine".into()]),
            Modification::Replace("userPassword".into(), vec!["josephine-2024".into()]),
        ],
    );
    assert!(
        matches!(&r, Err(DirError::AttributeError(m)) if m.contains("may not contain")),
        "{r:?}"
    );
}

#[test]
fn protected_attributes_by_oid_are_refused_and_old_values_stay_hidden() {
    // Security review LOW-5 (rated MEDIUM): by number, userPassword was stored in clear text and
    // readable, and the lock and pwdReset attributes slipped past their rules.
    let (store, d) = dir_with(|d| d);
    let a = admin();
    let c = Client::default();
    d.add(&a, person("ora")).unwrap();
    d.add(&a, person("pat")).unwrap();
    let ora = "uid=ora,ou=people,dc=x";
    let refused = |r: Result<DirectoryEvent, DirError>, what: &str| match r {
        Err(DirError::Unwilling(m)) => assert!(m.contains("use the attribute name"), "{what}: {m}"),
        other => panic!("{what}: expected a refusal, got {other:?}"),
    };
    for name in [
        "2.5.4.35",
        "OID.2.5.4.35",
        "2.5.4.35;x-tag",
        "1.3.6.1.4.1.42.2.27.8.1.22",
        "1.3.6.1.4.1.42.2.27.8.1.17",
        "2.25.203361157072571637504597907948600948491.1.1",
    ] {
        // Modify (the admin's too), and add.
        refused(
            d.modify(
                &a,
                ora,
                &[Modification::Replace(name.into(), vec!["x".into()])],
            ),
            name,
        );
        refused(
            d.add(&a, person(&format!("n{}", name.len())).with(name, &["x"])),
            name,
        );
    }
    // A rename to an RDN by number.
    let r = d.rename(&a, ora, "2.5.4.35=x", false, None);
    assert!(
        matches!(&r, Err(DirError::Unwilling(m)) if m.contains("use the attribute name")),
        "{r:?}"
    );

    // A value stored that way before 0.4.13 (imported straight into the log): hidden from
    // readers, from history, and from filters and compare.
    let mut e = store.get(ora).unwrap().unwrap();
    e.set("2.5.4.35", vec!["old-clear-text".into()]);
    store
        .import(&DirectoryEvent {
            seq: store.head().unwrap() + 1,
            at_ms: 1,
            actor: "cn=admin,dc=x".into(),
            dn: ora.into(),
            kind: EventKind::Modified,
            entry: Some(e),
            from: None,
        })
        .unwrap();
    let pat = d
        .bind(&c, "uid=pat,ou=people,dc=x", "pat-password")
        .unwrap();
    for who in [&pat, &a] {
        let got = d.search(who, ora, Scope::Base, &all(), &[], None).unwrap();
        assert!(got[0].get("2.5.4.35").is_none(), "read by {who:?}");
        let hist = d.history(who, ora).unwrap();
        assert!(
            hist.iter().all(|ev| ev
                .entry
                .as_ref()
                .is_none_or(|e| e.get("2.5.4.35").is_none())),
            "history for {who:?}"
        );
    }
    let probe = Filter::Equal("2.5.4.35".into(), "old-clear-text".into());
    assert!(
        d.search(&pat, "dc=x", Scope::Sub, &probe, &[], None)
            .unwrap()
            .is_empty()
    );
    assert!(d.compare(&pat, ora, "2.5.4.35", "old-clear-text").is_err());
    // The admin can still delete it (the cleanup the upgrade notes give).
    d.modify(&a, ora, &[Modification::Delete("2.5.4.35".into(), vec![])])
        .unwrap();
    assert!(store.get(ora).unwrap().unwrap().get("2.5.4.35").is_none());
}

/// Counts `Observer::password_check_skipped`.
#[derive(Default)]
struct Skipped(Mutex<Vec<String>>);
impl talaan_core::Observer for Skipped {
    fn password_check_skipped(&self, reason: &str) {
        self.0.lock().unwrap().push(reason.to_string());
    }
}

#[test]
fn a_hash_too_costly_to_check_is_counted_and_warned_about() {
    // Kyle: a login failing silently like a wrong password is a support trap.
    let seen = Arc::new(Skipped::default());
    let warnings = Arc::new(Mutex::new(Vec::<String>::new()));
    let w = warnings.clone();
    let (store, d) = dir_with(|d| {
        d.with_observer(seen.clone())
            .with_warnings(Arc::new(move |m: &str| {
                w.lock().unwrap().push(m.to_string())
            }))
    });
    d.add(&admin(), person("ted")).unwrap();
    let ted = "uid=ted,ou=people,dc=x";
    // Imported before the caps: t=11 is over them, so it's never checked.
    let mut e = store.get(ted).unwrap().unwrap();
    e.set(
        "userPassword",
        vec!["{ARGON2}$argon2id$v=19$m=19456,t=11,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g".into()],
    );
    store
        .import(&DirectoryEvent {
            seq: store.head().unwrap() + 1,
            at_ms: 1,
            actor: "cn=admin,dc=x".into(),
            dn: ted.into(),
            kind: EventKind::Modified,
            entry: Some(e),
            from: None,
        })
        .unwrap();
    let c = Client::default();
    assert!(d.bind(&c, ted, "whatever").is_err());
    assert!(d.bind(&c, ted, "whatever").is_err());
    // Counted every time, warned once per account (rate-limited).
    assert_eq!(*seen.0.lock().unwrap(), ["over_budget", "over_budget"]);
    let got = warnings.lock().unwrap();
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(
        got[0].contains(ted) && got[0].contains("t=11") && got[0].contains("reset this password"),
        "{}",
        got[0]
    );
    // A normal wrong password warns about nothing.
    d.add(&admin(), person("uma")).unwrap();
    assert!(d.bind(&c, "uid=uma,ou=people,dc=x", "wrong").is_err());
    assert_eq!(seen.0.lock().unwrap().len(), 2);
}

#[test]
fn replicated_and_restored_events_lose_values_under_protected_oids() {
    // Security review N1: a restore or a replica replays events an older server wrote, when
    // values under a protected attribute's OID weren't refused yet.
    let (store, d) = dir_with(|d| d);
    let mut e = Entry::new("uid=old,ou=people,dc=x")
        .with("objectClass", &["inetOrgPerson"])
        .with("uid", &["old"])
        .with("cn", &["Old"])
        .with("sn", &["O"])
        .with("2.5.4.35", &["clear-text"])
        .with("OID.2.5.4.35;x", &["clear-text"])
        .with("1.3.6.1.4.1.42.2.27.8.1.22", &["TRUE"])
        .with("1.3.6.1.4.1.42.2.27.8.1.17", &["20261204000000Z"])
        .with(
            "2.25.203361157072571637504597907948600948491.1.1",
            &["4102444800"],
        );
    e.set(
        "userPassword",
        vec![talaan_core::domain::password::hash("old-pw-1")],
    );
    let ev = DirectoryEvent {
        seq: store.head().unwrap() + 1,
        at_ms: 1,
        actor: "cn=admin,dc=x".into(),
        dn: "uid=old,ou=people,dc=x".into(),
        kind: EventKind::Added,
        entry: Some(e.clone()),
        from: None,
    };
    // The helper the restore uses.
    let mut copy = ev.clone();
    assert_eq!(drop_protected_oids(&mut copy), 5);
    // A replica applying it.
    d.replicate(&ev).unwrap();
    let got = store.get("uid=old,ou=people,dc=x").unwrap().unwrap();
    for name in [
        "2.5.4.35",
        "OID.2.5.4.35;x",
        "1.3.6.1.4.1.42.2.27.8.1.22",
        "1.3.6.1.4.1.42.2.27.8.1.17",
        "2.25.203361157072571637504597907948600948491.1.1",
    ] {
        assert!(got.get(name).is_none(), "{name} kept");
    }
    // Everything else, the real password included, arrives as it was.
    assert_eq!(got.first("cn"), Some("Old"));
    assert!(
        d.bind(&Client::default(), "uid=old,ou=people,dc=x", "old-pw-1")
            .is_ok()
    );
}

#[test]
fn compare_follows_the_matching_rule() {
    let (_, d) = dir_with(|d| d);
    d.add(&admin(), person("kim")).unwrap();
    d.add(
        &admin(),
        Entry::new("uid=num,ou=people,dc=x")
            .with("objectClass", &["inetOrgPerson"])
            .with("cn", &["num"])
            .with("sn", &["num"])
            .with("uidNumber", &["1001"]),
    )
    .unwrap();
    let kim = "uid=kim,ou=people,dc=x";
    let num = "uid=num,ou=people,dc=x";
    // Text folds case and insignificant spaces; integers compare by value.
    assert_eq!(d.compare(&admin(), kim, "cn", "KIM"), Ok(true));
    assert_eq!(d.compare(&admin(), kim, "cn", " kim "), Ok(true));
    assert_eq!(d.compare(&admin(), num, "uidNumber", "01001"), Ok(true));
    assert_eq!(d.compare(&admin(), num, "uidNumber", "1002"), Ok(false));
    // An assertion the rule cannot read is FALSE: compare has no Undefined result (see
    // directory.rs compare).
    assert_eq!(d.compare(&admin(), num, "uidNumber", "abc"), Ok(false));
    // A missing attribute is FALSE, not an error.
    assert_eq!(d.compare(&admin(), kim, "uidNumber", "1001"), Ok(false));
    // DN values compare as normalised DNs.
    d.add(
        &admin(),
        Entry::new("cn=admins,ou=groups,dc=x")
            .with("objectClass", &["groupOfNames"])
            .with("member", &["uid=kim,ou=people,dc=x"]),
    )
    .unwrap();
    assert_eq!(
        d.compare(
            &admin(),
            "cn=admins,ou=groups,dc=x",
            "member",
            "UID=KIM,OU=PEOPLE,DC=X"
        ),
        Ok(true)
    );
}
