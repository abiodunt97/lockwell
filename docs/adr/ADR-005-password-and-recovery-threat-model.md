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

- New passwords: confirmation required, not empty, at most 1024 UTF-8 bytes
  (`PASSWORD_MAX_BYTES`), no NUL, no trimming or truncation, spaces and Unicode allowed,
  no forced character categories. No minimum length: a password's strength is the user's
  choice (decided 2026-12-12, replacing the earlier minimum of 12 characters). The
  dialogs suggest a few unrelated words.
- Existing or imported passwords: structural checks only (not empty, not too long, no
  NUL). The engine decides.
- The engine worker normalises passwords to Unicode NFC, like the upstream Cryptomator
  desktop app.
- `Secret` is wiped on drop, has redacted `Debug` output and no `Clone`, `Display` or
  serde support.
- Passwords travel only over the per-user IPC channel and the worker's stdin. Never in
  arguments, environment variables, files, logs, the catalogue, journals or the clipboard.
  The one exception is the opt-in Touch ID unlock below, which keeps a sealed copy.
- Verification is cryptographic: the engine unwraps the key. A local verifier alone
  can't unlock anything.
- Wrong password and damaged key metadata share 1 error code
  (`AUTH_FAILED_OR_KEY_METADATA_INVALID`). Missing storage or drivers are never shown as a
  wrong password.
- Interactive retries are rate-limited locally (planned). Offline guessing remains
  possible, and the UI says so.
- No password remembering by default. The optional convenience unlock exists on macOS as
  Touch ID unlock (decided 2026-12-05, see below), labelled as weakening protection.

### Touch ID unlock (macOS)

Off unless the user turns on "Allow unlocking with Touch ID on this Mac" in Settings, then
chosen per item with "Unlock this item with Touch ID next time" in the unlock dialog. The
settings text says what it costs.

- After a successful unlock, the desktop app seals the item's password with a new Secure
  Enclave key (`native/macos-touchid`): ECIES with P-256, HKDF-SHA256 and AES-GCM, bound to
  the package ID. The key works only on this Mac, only while it's unlocked, and only after
  Touch ID with the fingerprints enrolled at that time (`biometryCurrentSet`). No Mac
  password fallback. The sealed copy is a file in `<data dir>/touch-id`, private to the user.
- Unlocking with it goes through the same checks as a typed password, the delay after
  wrong passwords included. A cancel, a changed fingerprint set or a stored password that no
  longer works leaves the user at the password field, and the last 2 forget the seal.
- A password change seals the new password. Remove protection that deletes the package, and
  turning the setting off, forget the seals.
- The Secure Enclave route needs no Apple developer signature. The keychain with a biometric
  lock would, so it isn't used.
- What it weakens: anyone with a fingerprint enrolled on the Mac can open those items without
  the password. Malware running as the user can't read the seal without Touch ID, but could
  ask for it.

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
- [x] Decide whether the optional keychain mode (P1) is wanted at all. Yes, as Touch ID unlock
      on macOS, opt-in per item behind a setting (2026-12-05).
- [ ] Approve the user-facing wording about forgotten passwords and old backups.
