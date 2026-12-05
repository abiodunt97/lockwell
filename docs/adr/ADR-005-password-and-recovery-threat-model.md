# ADR-005: Password and recovery threat model

- **Status:** Proposed
- **Date:** 2026-12-04
- **Plan sections:** 4.1, 4.2, 4.3, 4.4
- **Full threat model:** [threat-model.md](../threat-model.md)

## Context

Each protected item has its own password. The password must work on every OS, must never
be stored, and must be the only thing (besides an explicit recovery key) that can unlock
the item. Users will forget passwords, change them after a leak, and expect that changing
a password locks out the old one.

## Decision (as proposed by the plan)

### Keys

- Every item gets a new master key from the engine, from the OS's strong random
  generator. Keys are never shared between items, never derived from a path or UUID, and
  there's no global key by default.
- Password-based derivation (scrypt with upstream parameters and a random salt), key
  wrapping, file authentication and name encryption are all done by the pinned upstream
  implementation. No substitute KDF or cipher settings in a standard format.
- The worker checks KDF parameters from untrusted key files before running scrypt
  (cost 2^14 to 2^17, block size 1 to 8).

### Passwords

Implemented in `crates/core/src/secret.rs`:

- New passwords: confirmation required, at least 12 characters (`NEW_PASSWORD_MIN_CHARS`),
  at most 1024 UTF-8 bytes (`PASSWORD_MAX_BYTES`), no NUL, no trimming or truncation,
  spaces and Unicode allowed, no forced character categories.
- Existing or imported passwords: structural checks only (not empty, not too long, no
  NUL). The engine decides.
- The engine worker normalises passwords to Unicode NFC, like the upstream Cryptomator
  desktop app.
- `Secret` is wiped on drop, has redacted `Debug` output and no `Clone`, `Display` or
  serde support.
- Passwords travel only over the per-user IPC channel and the worker's stdin. Never in
  arguments, environment variables, files, logs, the catalogue, journals or the clipboard.
- Verification is cryptographic: the engine unwraps the key. A local verifier alone
  can't unlock anything.
- Wrong password and damaged key metadata share 1 error code
  (`AUTH_FAILED_OR_KEY_METADATA_INVALID`). Missing storage or drivers are never shown as a
  wrong password.
- Interactive retries are rate-limited locally (planned). Offline guessing remains
  possible, and the UI says so.
- No password remembering by default. An optional OS keychain mode is a later feature and
  must be labelled as weakening protection.

### Password change

Require the current password, lock other sessions, take the maintenance claim, rewrap the
key with the upstream API (no re-encryption), stage and verify the new key file, commit
atomically, and confirm the old password is rejected by the live key file. The worker
steps are `rewrapStage`, `rewrapCommit`, `rewrapFinish` and `rewrapAbort`.

### Recovery

- Use upstream recovery-key support where it's validated. An explicit **Export recovery
  key** action needs the password again and warns that the key unlocks the item on its
  own. Recommend offline storage outside the protected share.
- No silent escrow, no central password list, no backdoor. Without the password or
  recovery material, recovery isn't possible.
- A damaged package is handled on a copy with upstream tools, never by destructive
  automatic repair.

## Consequences

- Forgotten passwords without an exported recovery key mean lost data. Users must be told
  this before they protect anything.
- A password change doesn't revoke old backups, snapshots, exports or key file copies.
  Revocation after a leak means moving the data into a new, independently keyed item.
- Memory wiping is best effort. The JVM and OS may keep copies.
- The 12-character minimum may annoy some users. It's enforced in code today for new
  passwords. The plan calls it a proposal.

## Decision needed from the product owner

- [ ] Confirm the 12-character minimum as a hard rule for new passwords, or make it a
      recommendation with a warning.
- [ ] Confirm the 1024-byte upper bound after testing with the engine.
- [ ] Choose the retry rate-limit policy (delays after repeated failures).
- [ ] Choose the recovery key format and how it's shown or saved (printable words, file,
      both), after checking upstream recovery-key support.
- [ ] Decide whether a recovery key is offered during protection or only on request.
- [ ] Decide whether the optional keychain mode (P1) is wanted at all.
- [ ] Approve the user-facing wording about forgotten passwords and old backups.
