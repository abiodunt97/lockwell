# ADR-003: Storage capabilities and coordination guarantees

- **Status:** Proposed
- **Date:** 2026-12-04
- **Plan sections:** 6.1, 7.1, 7.2

## Context

Lockwell writes to local disks and to SMB shares on NAS devices, sometimes over
Tailscale. Safe conversion and safe multi-device use depend on what the server really
does: whether it can create a directory exclusively, rename without replacing, replace a
file atomically and flush data. SMB servers differ, and the plan forbids assuming these
behaviours. Several devices of the same user may reach the same package. POSIX `flock` and
Windows file locks aren't known to work together over SMB.

## Decision (as proposed by the plan)

### Storage requirements

- P0 storage: a local filesystem path, or an OS-mounted SMB share (Windows drive letters
  and UNC paths, macOS `/Volumes`, Linux kernel CIFS mounts). Linux GVfs `smb://` URIs
  aren't paths and are refused.
- Required semantics: exclusive create, no-replace rename for files and directories,
  atomic replace for app-owned metadata, durable write and flush, and enumeration.
- Lockwell uses the OS's existing SMB session. It never collects NAS or Tailscale
  credentials and doesn't need the same drive letter or path on every device.

### Storage capability probe

The storage crate tests these semantics for real instead of assuming them:

- `lockwell_storage::probe::probe_capabilities(dir, op)` creates a throwaway directory
  `.lockwell-probe-<operationId>` inside `dir`, runs each test there and removes it. It
  reports `exclusive_dir_create`, `no_replace_file_rename`, `no_replace_dir_rename`,
  `atomic_replace_file`, `case_insensitive`, `preserves_unicode_names` and `is_network`.
- `lockwell_storage::probe::require_safe_semantics(caps)` returns `UNSUPPORTED_FS`
  unless exclusive create, both no-replace renames and atomic file replace are available.
- `rename_no_replace` never falls back to check-then-rename. If no-replace can't be
  guaranteed it reports `Unsupported` and renames nothing.

The probe API and its contract are defined in `crates/storage/src/probe.rs`. The
implementation is part of WP1. Results on real NAS devices aren't available yet.

### Coordination

- At most 1 cooperating active mount (read-write or read-only) or maintenance operation
  per physical package.
- The claim is a directory, `coordination/claim/`, created with a server-mediated
  exclusive create. Only 1 client can create it. `claim.json` inside records a random
  token, purpose, app version, creation time, device label and session or operation ID.
- Ownership is never decided by a local PID, drive letter, wall-clock expiry or the local
  catalogue alone. A heartbeat can help diagnosis but never makes a stale claim safe to
  take.
- Releasing a claim needs a matching token and a known clean unmount.
- After a crash or network loss the claim stays. Other devices show **Possibly in use /
  recovery required**. A guided recovery step can clear it after the user confirms the
  old session is closed everywhere. No automatic expiry or force takeover in v1.
- An incomplete operation leaves `coordination/txn.json`, which makes other cooperating
  clients refuse a normal unlock.
- If the storage can't guarantee exclusive create, writable sessions aren't supported on
  it.

## Consequences

- Some SMB servers or configurations will be refused. That's intended: the alternative
  is silent data loss.
- Claims are advisory. They don't stop upstream Cryptomator, other tools or a hostile
  administrator.
- A stale claim needs a user action to clear. That's slower than a timeout but never
  lets 2 writers in.
- A durable claim alone doesn't fence a stale engine that resumes writing after someone
  clears the claim by hand. The backend has to be proven safe on disconnect and reconnect
  before release.
- `fsync` and flushes don't prove the NAS wrote to its disks. Journals record intent
  before each destructive step and recovery inspects the real filesystem.

## Decision needed from the product owner

- [ ] Which NAS models, firmware and SMB server versions are in the supported matrix, and
      who provides the test devices (the plan names UGREEN NASync over LAN and Tailscale).
- [ ] Whether storage that fails the probe should be refused entirely or allowed for
      read-only unlock.
- [ ] Accept the guided stale-claim recovery (no automatic expiry) and its wording.
- [ ] Whether to fund testing server-held locks (SMB oplocks or leases, byte-range locks)
      as an extra defence.
- [ ] Whether to support Linux GVfs locations later through verified path conversion.
