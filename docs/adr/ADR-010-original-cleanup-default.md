# ADR-010: What happens to the original after a lock

- **Status:** Accepted (2026-12-05, by the product owner)
- **Date:** 2026-12-05
- **Plan sections:** 6.2 step 8, 10
- **Related:** [ADR-006](ADR-006-conversion-and-crash-recovery.md) (conversion and
  recovery), [ADR-007](ADR-007-file-primary-content-and-sidecars.md) (protected files),
  [threat-model.md](../threat-model.md)

## Context

A lock makes an encrypted copy of a folder or a file and verifies it. Then the
unencrypted original is either deleted or kept next to the launcher as
`<name>.lockwell-retired-<operationId>`. Earlier builds kept it unless `--delete-original`
was passed, which differed from plan section 6.2 step 8.

A kept original is unprotected plaintext. Anyone who can open the parent folder can read
it, and the item isn't protected until the copy is deleted. Some users still want a
backup while they try Lockwell.

## Decision

- By default the original is deleted once the encrypted copy is verified. This holds for
  folders and files, from the CLI, the desktop app and the Explorer verbs.
- Keeping it is a setting, **Keep the original after locking**, off by default. The
  desktop Settings tab always shows this disclaimer under it, and `lockwell settings`
  prints it while the setting is on. The product owner picked the wording on 2026-12-05:

  > Lockwell won't delete the original. It stays unprotected next to the locked copy.
  > Anyone who can open it can read your files until you delete it yourself.

- The lock dialogs still offer both choices each time, pre-selected from the setting
  (delete while it's off). If the setting can't be read, nothing is pre-selected and the
  user has to choose.
- The CLI follows the setting unless `--keep-original` or `--delete-original` is passed.
  The 2 flags can't be combined. With neither flag and a setting that can't be read,
  `protect` and `protect-file` stop with exit code 2 before anything changes. Before the
  password prompt they print which policy applies.
  `lockwell settings --keep-original on|off` changes the setting.

## Why

- Deleting by default matches what "lock" means to users and what plan 6.2 step 8
  describes. Keeping by default left plaintext on the share after a lock that looked
  finished.
- The deletion only happens after verification, so the only verified copy is never
  deleted.
- A setting with a disclaimer serves users who want a backup without making the unsafe
  state the default.
- The dialogs and the CLI show the policy every time, so a setting the user forgot about
  can't keep plaintext without anyone noticing.
- When the setting can't be read, Lockwell doesn't guess. Guessing could delete what the
  user wanted kept, or keep what the user wanted gone.

## Consequences

- Deleting isn't secure erasure. Backups, snapshots, recycle bins and SSDs may still hold
  old copies. The dialogs, the CLI and [threat-model.md](../threat-model.md) say so.
- Scripts that relied on the old default have to pass `--keep-original`.
- The setting is stored in the local catalogue, which is a cache. If the catalogue is
  damaged and recreated, the setting goes back to off, so the next lock deletes the
  original. The policy line before the password prompt and the pre-selected choice in the
  dialogs show this before anything happens.
- A stored value that isn't `true` or `false` counts as missing, so the default applies.
