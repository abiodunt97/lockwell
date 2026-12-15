# Architecture

Status: describes how Lockwell is built, from the implementation plan (sections 3, 6, 9,
11 and 12). Every component below exists as an engineering build for Windows, macOS and
Linux (checked on 2026-12-09). Work that's still planned is marked as planned. Windows code
last ran on 2026-12-05: see [audit-2026-12-09.md](audit-2026-12-09.md).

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
  FM["Explorer / Finder / Nautilus, Dolphin, Nemo"] --> NI["File manager entries and file association"]
  NI --> LA["Launcher: lockwell binary (apps/launcher)"]
  NI --> UI
  UI["Desktop app (apps/desktop): Tauri dialogs, management, settings"] <--> CT
  LA --> CT["Controller (crates/controller): IPC, sessions, catalogue"]
  CT --> OPS["Operations (crates/operations): journaled workflows, recovery"]
  OPS --> DS["Descriptor (crates/descriptor)"]
  OPS --> ST["Storage (crates/storage): safe file operations"]
  OPS --> CO["Coordinator (crates/coordinator): claims, markers"]
  OPS --> EA["Engine API (crates/engine-api): worker client"]
  CT --> PA["Platform API (crates/platform-api): mount paths, OS events, open file manager"]
  EA -->|"stdin / stdout JSON lines"| WK["Engine worker (engine/cryptomator-worker, Java)"]
  WK --> VFS["Mount provider: WinFsp, macFUSE (FSKit), FUSE 3"]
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
| `crates/core` | Strict IDs (package, vault, operation, session, claim token), item kinds, the error taxonomy with user actions and retry policies, the per-item state machine, the `Secret` password type and password policy, layout constants and computed paths, progress reporting and cancellation | Done |
| `crates/storage` | No-follow metadata, no-replace renames, durable writes and atomic publish, exclusive directory create, bounded reads, tree scanning that rejects links, mounts and unsupported metadata, cross-platform name rules, SHA-256 hashing, verified removal, free space, storage capability probe | Done for local disks and SMB shares. The file systems it supports are in [limitations.md](limitations.md) section 11 |
| `crates/descriptor` | Launcher schema, parsing and validation, safe resolution of the payload path | Done |
| `crates/coordinator` | Exclusive claims under `coordination/claim/`, heartbeats, the shared `txn.json` marker, guided stale-claim recovery | Done |
| `crates/engine-api` | Rust client for the worker protocol: starting the JVM with hardening flags, framing, request IDs, events, cancellation, error mapping | Done |
| `crates/operations` | Durable workflows: protect, remove protection and change password, for folders and single files. Local journal, recovery after interruptions, a crash matrix that stops each workflow at every fault point | Done. Managed move, export and import are planned |
| `crates/platform-api` | App folders, private mount locations, sync-folder detection, safely opening a single unlocked file in its app, file associations and file manager entries, the administrator check, logoff and shutdown events | Done. Noticing a screen lock or a user switch is planned |
| `crates/controller` | Per-user single-instance service: IPC server, session supervisor (each item checked on its own task, a check at once after a wake from sleep, told from a clock change by 2 clocks of which only 1 stops in sleep), catalogue, the lock after sleep (there's no lock for inactivity), locks before it stops at logout and shutdown (1 round of locks at a time, stopped within about 15 seconds). Tells the right-click entries which items are unlocked, so a locked item offers Unlock and an unlocked one Lock (`lockwell_platform::menus`). A panic while 1 item locks or unlocks leaves a notice that says what to do, keeps an item that may still be mounted listed, and leaves the other items alone | Done |
| `apps/launcher` | The `lockwell` binary: command line and open-file activation that forwards requests to the controller | Done |
| `engine/cryptomator-worker` | Java worker that wraps the upstream Cryptomator CryptoFS library and mount integrations. Speaks [engine-worker-protocol.md](engine-worker-protocol.md) | Done. Shipped under Lockwell's AGPL-3.0-or-later once the release checklist is done |
| `apps/desktop` | Tauri 2 app: a dialog for each action with its progress, the main window (items, recovery, settings), macFUSE setup on a Mac, opt-in Touch ID unlock on a Mac (section 8) | Engineering build |
| `native/*` | macOS Finder Sync extension (`native/macos-finder`) and Touch ID helper (`native/macos-touchid`). The Windows Explorer verbs and the Linux Nautilus scripts, Dolphin service menus and Nemo actions are written by `crates/platform-api` | Engineering build. A Windows 11 modern-menu command is planned |
| `packaging/*` | Notes for each OS, the Linux desktop entry and MIME type, and the installers' own steps (`packaging/windows/installer-hooks.nsh`, `packaging/linux/setup.sh`). The macOS app bundle is made by `scripts/bundle-macos.sh` (ad-hoc signed). `scripts/build-installer.ps1` and `scripts/build-installer.sh` build the installers, and `.github/workflows/release.yml` builds them all from a version tag ([releasing.md](releasing.md)) | macOS signing and notarisation are ready but haven't run yet. Windows signing is planned (SignPath) |
| `tests/*` | Fixture generator, the Windows end-to-end CLI suite (`tests/e2e`), a disposable Samba share (`tests/smb`), fault-injection notes. Unit and crash-matrix tests live next to the code | Partly in place. Interoperability across 3 OSes and a full SMB suite are planned ([tests/README.md](../tests/README.md)) |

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
- File manager entries stay thin: menu entries and request forwarding only. No encryption,
  password dialogs, network calls or recursive scans inside the file manager process. They
  open the desktop app's dialog for the item, and the Linux ones refuse 0 or several items
  with a message.

### 3.2 Controller

- 1 per OS user. Runs only while it's needed: active mounts, lock timers, pending
  recovery. When everything is locked and nothing has asked for it for 10 minutes, it
  exits.
- IPC: a per-user named pipe on Windows, a Unix-domain socket on macOS and Linux. Frames
  are at most 64 KiB (`IPC_MAX_FRAME_BYTES`). The controller checks the peer's identity,
  accepts only enumerated, versioned commands and validates every path again itself.
- A reply says what the user must be told, not only that a command worked. A `lock` reply
  carries `failedWrites` (files whose last changes didn't reach storage) and
  `claimTakenOver` (another device had cleared or taken over the claim before the lock). A
  `lockAll` reply lists both, item by item. A session that needs attention carries a
  `needsAttentionMessage` that says why and what to do. An `inspectConversionClaim` reply
  carries `movedProtect` when an unfinished protect in this computer's journal ran in a
  folder that was renamed or moved here, because clearing the claim points that protect at
  this folder. An `inspectClaim` reply carries `interruptedOperation` for an operation this
  computer's journal doesn't know, and `clearStaleClaim` clears its marker only when the request
  names it. A `protected` reply says in `original.retained.changed` when a kept original may hold
  the only copy of the newest changes. A client and a controller of different protocol versions
  refuse each other before anything runs. The types are in `crates/controller/src/protocol.rs`.
- Commands: protect a folder or a file (each with a preflight), inspect, open (unlock),
  lock, lock all, list sessions and lock notices, dismiss a notice, change
  password, remove protection, password reminders, list known items and interrupted
  operations, recover, the 2-step guided clear of a stale claim and of a protect claim,
  settings, cancel and shutdown. Long operations first send an `operationStarted` event with
  their operation ID, then progress events. Cancellation is a request that the operation
  honours only at safe points. Managed move, export, import and locate (plan section 12.2)
  are planned.
- Keeps a local SQLite catalogue of known items, operations and preferences. It's a
  cache, not the source of truth: deleting it never makes a vault unusable, because
  double-clicking a launcher rediscovers the item. It never holds passwords or keys.
- Supervises workers and owns the state of each local unlock session.

### 3.3 Engine worker

- A Java process started as `java <hardening flags> [-XX:AOTCache=lockwell-worker.aot] -jar lockwell-worker.jar`
  with no other arguments. 1 worker per operation or per unlocked item.
- Requests on stdin, responses and events on stdout, diagnostics on stderr. 1 JSON object
  per line, at most 1 MiB (`WORKER_MAX_LINE_BYTES`).
- Hardening flags: `-XX:+DisableAttachMechanism`, `-XX:-CreateCoredumpOnCrash`, a private
  `-XX:ErrorFile` and `-XX:ReplayDataFile`, `-Xmx512m`, `-Xss2m`, `-XX:+UseSerialGC`, and
  on macOS and Linux `-Xrs`, so the worker outlives the SIGTERM that logout sends every
  process and can still lock. At start it turns off its own core files and, on Linux, makes
  itself not dumpable. The environment it gets is an allow-list.
- Owns all cryptography and the master key while a vault is open. The controller only
  sees an opaque 32-hex-character handle.
- If its stdin closes (the controller died), it tries a graceful unmount of every mount
  and exits. It never force-unmounts, except a Windows drive that failed the privacy check
  right after it was mounted. A busy mount stays and is retried every 10 seconds.
- Full contract: [engine-worker-protocol.md](engine-worker-protocol.md).

### 3.4 Mount provider

The worker uses the upstream Cryptomator mount integrations. Only local, single-user
providers are allowed: WinFsp (local, not network mode) on Windows, macFUSE 5 on macOS
(through its FSKit backend from macOS 15.4, never the kernel extension there, and FUSE-T
only behind an opt-in that's off), FUSE 3 on Linux without `allow_other`. WebDAV providers
are never used. If no provider is available the result is `DEPENDENCY_MISSING`, with the
driver to install named for each OS, never a plaintext fallback. The desktop app offers to
install macFUSE on a Mac. On Windows and Linux the user installs WinFsp or FUSE 3.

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

## 8. Desktop app

`apps/desktop` is a Tauri 2 app (`lockwell-desktop`) with a TypeScript page and no
framework. It's a client of the controller like the CLI, and the file manager entries open
its dialogs. Each dialog is a small window for 1 item and 1 action. Asking for the same one
again brings it forward, and only a page that can go out of date ("already locked", a lock
notice, an error) runs again. A page that reports
what an action did never does, because it may hold the only copy of a warning.

| Window | Content |
| --- | --- |
| Lock a folder or a file | Name and location, size and the space it needs, preflight warnings, new password with the 12-character rule and confirmation, optional reminder, keep or delete the original, a confirmation that other programs are closed. Mistakes, and anything the controller refuses before it starts, show in the form, which keeps the user's choices |
| Progress | Counting files, Encrypting, Checking the encrypted copy, Finishing, Cleaning up, with files and bytes. Cancel until the encrypted copy is committed |
| Unlock | Name, location, password with show and hide, the reminder on request, how to open an item in a sync folder, Touch ID on a Mac where the user turned it on. The cost of wrong passwords is said after one |
| Lock now, the notice of a lock nobody asked for | Says when an item stays unlocked and why, when changes didn't reach storage, and when another device had taken the item over |
| Change password, remove protection, password reminder | The current password, the new one with the same rules, the restored name, keep or delete the encrypted copy |
| Main window | Protected items with what each one is doing (locked, unlocked, open on another device, needs recovery) and its actions. Recovery, with what each choice does. Settings: lock after sleep, sync folders, keep the original, Touch ID on a Mac, and what Lockwell uses (engine, Java, drive support, log folder) |
| macFUSE setup (Mac) | Offers to install macFUSE, checks its notarisation and pinned SHA-256, then shows how to turn it on |

The app follows the system's light or dark mode, keeps keyboard focus where the user was,
and sends passwords to the controller as bytes it wipes at once. A tray icon, starting at
login, recovery-key export and a diagnostics export (plan section 11.1) are planned.

Progress phases are in `core` (`ProgressPhase`): `enumerating`, `encrypting`,
`verifying`, `finalising`, `cleaningUp`, `decrypting`, `restoring`, `rewrapping`. Progress
events carry counts only, never names from inside a vault.

## 9. Related documents

- [package-format-v1.md](package-format-v1.md): exact on-disk format
- [threat-model.md](threat-model.md): assets, actors, trust boundaries, risks
- [engine-worker-protocol.md](engine-worker-protocol.md): binding worker contract
- [error-codes.md](error-codes.md): every error code with user action and retry policy
- [limitations.md](limitations.md): what Lockwell can't do
- [adr/](adr/README.md): decisions, accepted and waiting for approval
- [audit-2026-12-15.md](audit-2026-12-15.md): the latest audit and what was fixed
