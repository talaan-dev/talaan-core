# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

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
