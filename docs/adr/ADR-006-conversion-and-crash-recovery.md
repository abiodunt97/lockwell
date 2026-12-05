# ADR-006: Conversion and crash-recovery protocol

- **Status:** Proposed
- **Date:** 2026-12-04
- **Plan sections:** 6, 6.1, 6.2, 6.5, 6.6, 14.1 (AC-10, AC-11, AC-12)

## Context

Protecting a folder means encrypting a copy and then deleting the original. Remove
protection does the reverse. Both run on storage that can disconnect, fill up or deny a
rename halfway through, sometimes while other programs write to the same folder. Multiple
renames aren't 1 atomic transaction, and `fsync` doesn't prove a NAS has written to its
disks. The rule that can't be broken: never destroy the only verified readable copy.

## Decision (as proposed by the plan)

### Per-item state machine

Implemented in `crates/core/src/state.rs` with the states `Unprotected`, `Protecting`,
`Locked`, `Unlocking`, `Unlocked`, `Locking`, `RemovingProtection`, `Maintenance` and
`RecoveryRequired`. `Maintenance` extends the plan's diagram for password change, managed
move, export and delete. Uncertain outcomes always go to `RecoveryRequired`. An item is
never marked `Locked` because a window closed, a timer fired or a worker exited.

### Durable journal and shared marker

- Each operation has a unique operation ID and idempotent steps.
- A versioned, non-secret journal lives in local app data. A minimal marker,
  `coordination/txn.json`, lives in the package so other clients can see an interrupted
  operation.
- Neither holds inner file names, plaintext hashes, passwords or keys. Outer paths may
  appear in local journals.
- Metadata is written to a temporary file, flushed, atomically renamed and read back.
  Intent is recorded before each destructive step.
- Staging names are exclusive and never overwrite. Every rename, write, close, flush and
  remove result is checked. After a network error, recovery inspects the real filesystem
  rather than assuming the request failed.
- Ambiguous evidence means `RecoveryRequired`: keep both candidates, and require the
  password again before any destructive recovery step.
- Journals from shared storage are hints, never authority to delete. An unfamiliar
  staging directory is never deleted just because its name looks like Lockwell's.

### Protect (plan section 6.2)

1. Validate the selection with a no-follow scanner. Refuse roots, system folders,
   Lockwell's own data, links, nested protected items and unsupported entries. Check
   permissions and free space.
2. Collect the password twice and show what will happen to the original.
3. Take the coordination claim.
4. Build the vault in `.lockwell-data/.staging-<operationId>/` with bounded buffers.
   No generic recursive copy, no link following, no overwrites.
5. Verify: reopen the vault and compare the inventory and the SHA-256 of every file read
   back through the engine with the source. Detect changes during the copy.
6. Rename the original to `<name>.lockwell-retired-<operationId>`. Check it again
   against the verified vault.
7. Commit: promote staging to `.lockwell-data/<packageId>/`, publish the launcher with
   a no-replace rename, reopen through the launcher and verify.
8. Clean up: only after verification and the user's permission, remove the retired
   original with a bounded no-follow removal that first checks the tree still matches. If
   it fails midway: `PLAINTEXT_CLEANUP_INCOMPLETE`, the encrypted copy stays.
9. Finish: confirm no plaintext remains at the original path and no app staging is left,
   clear the marker, record the item.

Cancelling before commit removes only verified app-owned staging. During retirement and
commit, cancelling becomes a recovery action. After cleanup starts, ciphertext is never
deleted to roll back.

### Remove protection (plan section 6.5)

Password, exclusive claim, free space and explicit confirmation. Restore into
`<name>.lockwell-restoring-<operationId>`, verify inventory and hashes, publish with a
no-replace rename. Refuse a name conflict. Keep the encrypted package until the user
separately confirms its removal, which is its own journaled commit.

### Change password (plan section 6.6)

Rewrap with staged `lockwell-new-` and backup `lockwell-old-` key files, as in
[engine-worker-protocol.md](../engine-worker-protocol.md) sections 4.8 to 4.10.

### Recovery

[recovery-runbook.md](../recovery-runbook.md) covers manual recovery for every leftover
name.

## Consequences

- Protection needs free space for the original and the encrypted copy at the same time,
  plus a margin, and takes time in proportion to the data.
- The user has to keep other programs from writing to the folder. Lockwell can detect
  many changes but can't prevent them.
- Every interruption boundary needs a fault-injection test (AC-10, AC-12). This is the
  exit criterion of WP2.
- Deleting the original isn't secure erasure.

## Decision needed from the product owner

- [ ] Default cleanup policy: delete the original after verification (with confirmation),
      or keep it and report **Encrypted copy created, original still exists**.
- [ ] Wording and form of the acknowledgement that other programs are closed and that
      backups and snapshots may still hold plaintext.
- [ ] Whether a server snapshot workflow is needed for shares that can't be made quiet.
- [ ] Verification policy for managed moves across volumes (sample or full).
- [ ] Accept the free space margin used by the estimate (ciphertext overhead plus 5% plus
      64 MiB, per `crates/storage/src/space.rs`).
