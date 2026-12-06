# Architecture

Status: describes the design in the implementation plan (sections 3, 6, 9, 11 and 12)
and how far the code has got. Lockwell is an engineering build in progress. Only the
`core` crate and the storage API contract are finished. Most components below are being
built in WP1 or are planned for later work packages, and each section says which.

## 1. The idea in 1 paragraph

A protected folder is a small launcher file (`Personal.lwfolder`) plus an encrypted
Cryptomator vault in a hidden sibling directory (`.lockwell-data/<packageId>/vault/`).
Double-clicking the launcher asks for the password. The right password mounts a
decrypted view in a private local location and opens it in the file manager. Locking
removes the mount. The original folder path doesn't stay a folder: that's the main
trade-off of this design (Option A, see [ADR-001](adr/ADR-001-package-launcher-and-ux.md)).

## 2. Components

```mermaid
flowchart TD
  FM["Explorer / Finder / Nautilus"] --> NI["Native integration (planned): menus, file association"]
  NI --> LA["Launcher: lockwell binary (apps/launcher)"]
  UI["Desktop UI (planned): Tauri prompts and settings"] <--> CT
  LA --> CT["Controller (crates/controller): IPC, sessions, catalogue"]
  CT --> OPS["Operations (crates/operations): journaled workflows, recovery"]
  OPS --> DS["Descriptor (crates/descriptor)"]
  OPS --> ST["Storage (crates/storage): safe file operations"]
  OPS --> CO["Coordinator (crates/coordinator): claims, markers"]
  OPS --> EA["Engine API (crates/engine-api): worker client"]
  CT --> PA["Platform API (crates/platform-api): mount paths, OS events, open file manager"]
  EA -->|"stdin / stdout JSON lines"| WK["Engine worker (engine/cryptomator-worker, Java)"]
  WK --> VFS["Mount provider: WinFsp, macFUSE or FUSE-T, libfuse"]
  WK --> PKG["Package on local disk or SMB share"]
  ST --> PKG
  CO --> PKG
  DS --> PKG
  VFS --> FM
  CT --> CAT["Local catalogue (SQLite, no secrets)"]
```

Every Rust crate depends on `core`. Nothing in `core` does I/O.

### 2.1 Crate and component responsibilities

| Path | Responsibility | Status |
| --- | --- | --- |
| `crates/core` | Strict IDs (package, vault, operation, session, claim token), item kinds, the error taxonomy with user actions and retry policies, the per-item state machine, the `Secret` password type and password policy, layout constants and computed paths, progress reporting and cancellation | First version done |
| `crates/storage` | No-follow metadata, no-replace renames, durable writes and atomic publish, exclusive directory create, bounded reads, tree scanning that rejects links and unsupported metadata, cross-platform name rules, SHA-256 hashing, verified removal, free space, storage capability probe | Public API and contracts fixed. Implementation in WP1 |
| `crates/descriptor` | Launcher schema, parsing and validation, safe resolution of the payload path | WP1 |
| `crates/coordinator` | Exclusive claims under `coordination/claim/`, the shared `txn.json` marker, session records | WP1 and WP3 |
| `crates/engine-api` | Rust client for the worker protocol: starting the JVM with hardening flags, framing, request IDs, events, cancellation, error mapping | WP1 |
| `crates/operations` | Durable workflows: protect, remove protection, change password, later move, export and import. Local journal, reconciliation after interruptions | WP1 groundwork, WP2 and later |
| `crates/platform-api` | Private mount locations, OS session and sleep events, opening the file manager without a shell | WP1 groundwork, WP3 and WP4 |
| `crates/controller` | Per-user single-instance service: IPC server, session supervisor, catalogue, inactivity locks | WP1 groundwork, WP3 |
| `apps/launcher` | The `lockwell` binary: thin command line and open-file activation that forwards requests to the controller | WP1 |
| `engine/cryptomator-worker` | Java worker that wraps the upstream Cryptomator CryptoFS library and mount integrations. Speaks [engine-worker-protocol.md](engine-worker-protocol.md) | WP1. Shipped under Lockwell's AGPL-3.0-or-later once the release checklist is done |
| `apps/desktop` | Tauri 2 UI: password prompts, progress, management, settings | Planned (WP4) |
| `native/*` | Windows Explorer command, macOS Finder Sync extension, Linux Nautilus extension | Planned (WP4) |
| `packaging/*` | Installers, file associations, signing | Planned (WP6) |
| `tests/*` | Fixtures, integration, SMB, interoperability, fault injection, end-to-end | Planned. Unit tests live next to the code for now |

## 3. Process model

```mermaid
sequenceDiagram
  participant OS as File manager
  participant LA as Launcher (lockwell)
  participant CT as Controller (per user)
  participant WK as Worker (JVM, per item or operation)
  participant MP as Mount provider
  OS->>LA: open Personal.lwfolder (path only)
  LA->>CT: OpenProtectedItem(path) over local IPC
  Note over LA,CT: on a cold start the launcher starts the controller first
  CT->>CT: validate launcher, compute payload path, check marker and claim
  CT-->>LA: needs password
  LA->>CT: password (trusted prompt, local IPC)
  CT->>WK: start java -jar (no arguments with data)
  CT->>WK: authenticate {vaultDir, password} on stdin
  WK-->>CT: handle + verified engineVaultId
  CT->>CT: compare vault ID, take claim
  CT->>WK: mount {handle, mountPoint}
  WK->>MP: local, single-user mount
  WK-->>CT: mounted
  CT->>OS: open mount in file manager (argument array)
```

### 3.1 Launcher

- Started by the OS file association with the launcher path, or by a user from a
  terminal. It gets a path, never a password.
- Forwards a typed request to the running controller. If no controller runs, it starts
  one (cold start).
- Native shell extensions (planned) stay thin: menu entries and request forwarding only.
  No encryption, password dialogs, network calls or recursive scans inside the file
  manager process.

### 3.2 Controller

- 1 per OS user. Runs only while it's needed: active mounts, lock timers, pending
  recovery. When everything is locked and idle it can exit.
- IPC: a per-user named pipe on Windows, a Unix-domain socket on macOS and Linux. Frames
  are at most 64 KiB (`IPC_MAX_FRAME_BYTES`). The controller checks the peer's identity,
  accepts only enumerated, versioned commands and validates every path again itself.
- Planned commands (plan section 12.2): `Protect`, `OpenProtectedItem`, `Lock`,
  `ChangePassword`, `RemoveProtection`, `Move`, `Export`, `Import`, `Locate`, `Recover`,
  `ListKnownItems`, `UpdateSettings`. Long operations return an operation ID and send
  progress events. Cancellation is a request that the operation honours only at safe
  points.
- Keeps a local SQLite catalogue of known items, operations and preferences. It's a
  cache, not the source of truth: deleting it never makes a vault unusable, because
  double-clicking a launcher rediscovers the item. It never holds passwords or keys.
- Supervises workers and owns the state of each local unlock session.

### 3.3 Engine worker

- A Java process started as `java <hardening flags> -jar lockwell-worker.jar`
  with no other arguments. 1 worker per operation or per unlocked item.
- Requests on stdin, responses and events on stdout, diagnostics on stderr. 1 JSON object
  per line, at most 1 MiB (`WORKER_MAX_LINE_BYTES`).
- Hardening flags: `-XX:+DisableAttachMechanism`, `-XX:-CreateCoredumpOnCrash`, a private
  `-XX:ErrorFile`, `-Xmx512m`, `-Xss2m`, `-XX:+UseSerialGC`.
- Owns all cryptography and the master key while a vault is open. The controller only
  sees an opaque 32-hex-character handle.
- If its stdin closes (the controller died), it tries a graceful unmount of every mount
  and exits. It never force-unmounts. A busy mount stays and is retried every 10 seconds.
- Full contract: [engine-worker-protocol.md](engine-worker-protocol.md).

### 3.4 Mount provider

The worker uses the upstream Cryptomator mount integrations. Only local, single-user
providers are allowed: WinFsp (local, not network mode) on Windows, macFUSE or FUSE-T on
macOS, libfuse on Linux without `allow_other`. WebDAV providers are never used. If no
provider is available the result is `DEPENDENCY_MISSING`, never a plaintext fallback.

## 4. Data flows

### 4.1 Protect a folder (plan section 6.2)

```mermaid
flowchart TD
  A["Validate selection: real folder, not reserved, no links, portable names"] --> B["Collect password twice"]
  B --> C["Check free space and storage capabilities"]
  C --> D["Create .staging-opId, worker initialize + importTree"]
  D --> E["Reopen and listTree with hashes, compare with source hashes"]
  E --> F["Rename original to name.lockwell-retired-opId, rescan and compare"]
  F --> G["Promote staging to packageId, publish launcher with no-replace rename"]
  G --> H["Reopen through the launcher and verify"]
  H --> I["Delete retired original with verified no-follow removal"]
  I --> J["Clear marker, record in catalogue, Locked"]
```

Before step G, cancelling removes only verified app-owned staging and leaves the source
alone. From step F on, an interruption is a recovery case, not a simple abort. After
cleanup has started, Lockwell never rolls back by deleting ciphertext.

Verification compares the inventory and the SHA-256 of every file read back through the
engine with the source. Hashes stay in memory, or in protected local state if recovery
needs them. They're never written to the share.

### 4.2 Unlock and lock (plan sections 6.3 and 6.4)

- Unlock: validate the launcher and payload, check the marker, ask for the password,
  `authenticate`, compare the verified vault ID, take the claim, `mount` at a fresh
  private location, open the file manager.
- Lock: stop new work, `unmount` (graceful only), check the result. `clean` means the
  mount is gone and data was flushed. Then `close` the handle, stop the worker and
  release the claim. `openHandles`, `storageUnavailable` or `uncertain` leave the item
  unlocked with a visible warning.

### 4.3 Change password (plan section 6.6)

`rewrapStage`, `rewrapCommit`, `rewrapFinish`, each journaled. The same master key is
rewrapped, no file is re-encrypted. Interruptions are covered in
[recovery-runbook.md](recovery-runbook.md), section 6.

## 5. Item states

The state machine in `crates/core/src/state.rs` follows plan section 6. It adds a
`Maintenance` state for password change, managed move, export and delete.

```mermaid
stateDiagram-v2
  [*] --> Unprotected
  Unprotected --> Protecting: BeginProtect
  Protecting --> Locked: ProtectCommitted
  Protecting --> RecoveryRequired: ProtectUncertain
  Protecting --> Unprotected: ProtectRolledBack
  Locked --> Unlocking: BeginUnlock
  Unlocking --> Locked: UnlockFailed
  Unlocking --> Unlocked: UnlockSucceeded
  Unlocked --> Locking: BeginLock
  Locking --> Locked: LockSucceeded
  Locking --> Unlocked: LockAborted
  Locking --> RecoveryRequired: LockUncertain
  Locked --> RemovingProtection: BeginRemoveProtection
  RemovingProtection --> Unprotected: RemoveSucceeded
  RemovingProtection --> RecoveryRequired: RemoveUncertain
  RemovingProtection --> Locked: RemoveAborted
  Locked --> Maintenance: BeginMaintenance
  Maintenance --> Locked: MaintenanceDone
  Maintenance --> RecoveryRequired: MaintenanceUncertain
  Maintenance --> Unprotected: MaintenanceDeleted
  Locked --> RecoveryRequired: PackageProblem
  RecoveryRequired --> Locked: RecoveryRepaired
  RecoveryRequired --> Unprotected: RecoveryRolledBack
```

The state machine only says which transitions are legal. Callers fire `LockSucceeded`
only with evidence: the mount is gone and writes are committed. A closed window, a timer
or an exited worker is never enough. A decrypted view may exist in `Unlocking`,
`Unlocked` and `Locking`.

## 6. Where secrets live and travel

| Secret | Where it exists | How it travels | When it's gone |
| --- | --- | --- | --- |
| Password | Prompt process memory, in a `Secret` (wiped on drop, redacted `Debug`, no `Clone` or serde). Controller memory for the length of 1 request. Worker memory as a `char[]` | Prompt to controller over the per-user IPC channel. Controller to worker inside 1 request line on stdin | Wiped after the request. The worker wipes its `char[]` copies and the request buffer |
| Raw master key | Worker JVM memory only, while a handle is open | Never leaves the worker | `close`, lock, or worker exit |
| Wrapped master key | `vault/masterkey.cryptomator` on the share. During a password change also `lockwell-new-` and `lockwell-old-` files | Read by the worker only | `lockwell-` files deleted by `rewrapFinish`. The live file stays |
| Recovery key (planned) | Wherever the user saves the export | Shown or saved once after the password is typed again | Under the user's control |
| Claim token | `claim.json` on the share, controller memory | Not a secret. Proves claim ownership | When the claim is released |
| Decrypted file data | The mount (through the driver), worker buffers of at most 1 MiB, apps that open files | Through the mount only. Conversion streams from the source into the vault with bounded buffers, no extracted temporary tree | On unmount for Lockwell's part. Apps and the OS may keep copies (see the threat model) |

Never allowed anywhere: passwords or keys in command-line arguments, environment
variables, the catalogue, journals, descriptors, claims, markers, logs, crash reports,
browser storage or the clipboard. Engineering tools and tests follow the same rules:
a password is read from a terminal prompt or a pipe, never from an argument.

The worker normalises passwords to Unicode NFC before it derives a key. The Rust side
never stores a normalised password. It normalises one only to compare it, and then 1
character at a time, never into a buffer: `Secret::same_after_nfc` checks that a new
password differs from the current one, and the password reminder check
(`crates/operations/src/reminder.rs`) checks that a reminder doesn't hold the password.
The normaliser keeps a few combining marks in a small internal buffer while it runs. So
the Rust side never makes an extra copy that isn't wiped. Managed runtimes and the OS may
still keep transient copies. Lockwell doesn't claim perfect memory erasure.

## 7. Storage and coordination

- Supported storage: local filesystems and OS-mounted SMB shares (Windows drive letters
  and UNC paths, macOS `/Volumes`, Linux CIFS mounts). Linux GVfs `smb://` URIs aren't
  paths and aren't supported.
- Before writable use Lockwell checks that the location really supports exclusive
  directory create, no-replace renames and atomic file replace, with the capability
  probe in `crates/storage/src/probe.rs`. If not: `UNSUPPORTED_FS`.
- At most 1 cooperating session or maintenance operation per package, enforced by an
  exclusive claim directory on the share. Claims never expire by themselves.
- Details: [package-format-v1.md](package-format-v1.md) and
  [ADR-003](adr/ADR-003-storage-capability-and-coordination.md).

## 8. UI behaviour (planned)

From plan section 11.1. None of this exists yet.

| Screen | Content |
| --- | --- |
| Protect | Item name and location, size estimate, new password and confirmation, warnings about other programs writing, space and original cleanup |
| Protect progress | Enumerating, Encrypting, Verifying, Finalising, Cleaning up. Bytes and files. Clear cancel rules |
| Unlock | Name, location, password with show and hide, Unlock and Cancel. Wrong password and unavailable storage shown as different errors |
| Busy or disconnected | Open files or network state, Retry, Cancel and recovery guidance. Shows clearly if still unlocked |
| Management | Known items with name, type, path and status, plus actions. Never shows passwords |
| Settings | Inactivity timeout, lock on session lock, tray, startup, dependency status, recovery and export, diagnostics. No credential remembering and no telemetry by default |

Progress phases already exist in `core` (`ProgressPhase`): `enumerating`, `encrypting`,
`verifying`, `finalising`, `cleaningUp`, `decrypting`, `restoring`, `rewrapping`. Progress
events carry counts only, never names from inside a vault.

## 9. Related documents

- [package-format-v1.md](package-format-v1.md): exact on-disk format
- [threat-model.md](threat-model.md): assets, actors, trust boundaries, risks
- [engine-worker-protocol.md](engine-worker-protocol.md): binding worker contract
- [error-codes.md](error-codes.md): every error code with user action and retry policy
- [limitations.md](limitations.md): what Lockwell can't do
- [adr/](adr/README.md): decisions waiting for approval
