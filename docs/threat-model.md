# Threat model

Status: draft for review. Written from plan sections 4.1 to 4.4, 5, 6 and 7 and the
contracts in `crates/core`, `crates/storage` and
[engine-worker-protocol.md](engine-worker-protocol.md). Release gate 3 in the plan needs
a security review of this model and of the implementation. That review hasn't happened.

Most mitigations below are in the code on all 3 OSes. Some are planned for later work
packages. The **Status** column says which. 5 internal audits (latest
[audit-2026-12-15.md](audit-2026-12-15.md)) checked the implementation against this model.
They don't replace the independent review.

## 1. Scope

Lockwell adds password protection to folders and files on a local disk or an
OS-mounted SMB share, for example a UGREEN NAS reached over Tailscale. Encryption happens
on the client. The NAS only ever stores ciphertext for a locked item. The password is
checked by cryptography (the engine has to unwrap the key), not by an entry in a local
database.

The security goal is **confidentiality of locked contents and inner names** against
people who can read the stored data but don't have the password. Lockwell doesn't
promise availability, doesn't detect every kind of tampering and doesn't hide all
metadata.

## 2. Assets

| ID | Asset | Where it lives |
| --- | --- | --- |
| A1 | Contents of protected files | Encrypted in `vault/d/` on the share. Decrypted only in the mounted view and in apps that open files |
| A2 | Inner file and folder names, and the folder structure inside an item | Encrypted in `vault/d/` |
| A3 | Passwords | Typed by the user. In memory only, for the length of 1 request |
| A4 | Raw master keys | Only in the worker process memory while an item is open |
| A5 | Wrapped master keys | `masterkey.cryptomator` and, during a password change, `lockwell-new-` and `lockwell-old-` key files |
| A6 | Recovery keys (planned) | Wherever the user stores an export |
| A7 | Original plaintext during conversion and remove protection | The source folder, `*.lockwell-retired-*` and `*.lockwell-restoring-*` on the share |
| A8 | Integrity and availability of the ciphertext | The package on the share |
| A9 | The decrypted mount while unlocked | A local mount on the client |
| A10 | Location metadata in the local catalogue and journals | Per-user app data on the client |

## 3. Actors

| ID | Actor | Trust |
| --- | --- | --- |
| U | The owner, using Lockwell on their own client | Trusted |
| C | The owner's other devices running Lockwell | Trusted to follow the coordination rules. Can crash or lose the network |
| R | Other ordinary NAS users with read access to the share | Untrusted |
| W | Anyone with write access to the share: other users with write permission, a NAS administrator, malware on another device | Untrusted. Can delete, replace, roll back or rename anything on the share |
| T | Someone who steals NAS disks, backup media or snapshots | Untrusted. Sees what R sees, at the time of the copy |
| N | Someone watching network traffic between client and NAS | Untrusted. Sees at most what R sees. SMB and Tailscale handle transport security |
| L | Other OS user accounts on the same client | Untrusted |
| X | Independent tools on the vault, such as upstream Cryptomator | Not coordinated. Not hostile, but can cause conflicts |
| S | Other processes running as the same OS user as U | Out of scope (section 7) |
| M | Malware or an attacker with admin rights on the client | Out of scope (section 7) |

## 4. Trust boundaries

```mermaid
flowchart LR
  subgraph Client["Client device (trusted while not compromised)"]
    UI["Prompt and UI"] -->|local IPC, same user| CT["Controller"]
    LA["Launcher / shell extension"] -->|local IPC, same user| CT
    CT -->|stdin and stdout pipes| WK["Engine worker (JVM)"]
    WK --> MT["Decrypted mount, this user only"]
  end
  subgraph Share["Shared storage (untrusted)"]
    PK["Launcher, vault, coordination files"]
  end
  CT -->|SMB or local filesystem| PK
  WK -->|SMB or local filesystem| PK
```

| ID | Boundary | What crosses it | Rule |
| --- | --- | --- | --- |
| TB1 | Client and shared storage | Descriptors, claims, markers, vault metadata, ciphertext | Everything read from the share is untrusted input. Validate it, bound its size, never follow links in it, never run anything it names |
| TB2 | Controller and engine worker | Requests with paths and passwords, results, events | Child process over pipes only. Secrets go over stdin, never in arguments or environment variables. Lines bounded at 1 MiB |
| TB3 | Launcher, UI or shell extension and controller | Typed commands, paths, passwords | Per-user named pipe with a random name (Windows) or Unix-domain socket in a private folder (macOS, Linux). Peer identity checked in both directions. Enumerated commands only. Frames bounded at 64 KiB, lists in replies cut to fit |
| TB4 | Decrypted mount and other local users | Plaintext files | Mount restricted to the logged-in user. No `allow_other`, no network or WebDAV endpoint |
| TB5 | Lockwell and upstream components | Library calls into CryptoFS, mount drivers | Pinned, reviewed versions. Format work delegated to upstream |
| TB6 | User and prompt | Password | Native password control, no secret in window titles or accessibility labels |

## 5. Threats and mitigations (in scope)

Status values: **Contract** means the rule is fixed in a written contract (core code,
storage API docs or the worker protocol) and is being implemented in WP1. **Done** means
it exists in finished code in `crates/core`. **Planned** means a later work package.

### 5.1 Confidentiality of stored data

| ID | Threat | Mitigation | Status |
| --- | --- | --- | --- |
| T1 | R, T or N reads ciphertext and wants contents or names | Client-side encryption with Cryptomator vault format 8 (cipher combo `SIV_GCM`) through the upstream library. Names are encrypted too | Contract (worker) |
| T2 | Offline password guessing against `masterkey.cryptomator` | scrypt with upstream parameters and a random salt. There's no minimum length: the user chooses how strong a password is (decided 2026-12-12). The UI recommends a few unrelated words. Interactive retries are rate-limited locally | Done (policy in core). KDF: Contract. Rate limit: Planned |
| T3 | Keys reused between items, so 1 password or key opens several items | Every item gets a new 512-bit master key from the strong random generator. Keys are never derived from paths or IDs. The same password on 2 items still gives independent keys | Contract (worker) |
| T4 | A wrong password produces a readable mount or partial plaintext | The worker authenticates the key file and the signed vault configuration before opening anything. Mounting needs a handle that only a successful `authenticate` returns. Unauthenticated plaintext is never returned | Contract (worker), state machine Done |
| T5 | Plaintext left on the share after conversion | Verified cleanup of the retired original through a bounded no-follow traversal, by default for folders and files ([ADR-010](adr/ADR-010-original-cleanup-default.md)). Lockwell never reports an item as protected while the original exists. If cleanup fails, the status is `PLAINTEXT_CLEANUP_INCOMPLETE`. A user can keep the original (a setting with a disclaimer, or `--keep-original`). That copy is unprotected plaintext, see section 6.6 | Done (operations, Windows local disk). SMB Planned |
| T6 | The decrypted mount is visible to other local users or the network | Only local, single-user mount providers. No FUSE `allow_other`, no WebDAV, no localhost server. On Windows every mount gets an owner-only permission mask (`-oumask=0077`, `0277` read-only), and after mounting the worker reads the access list Windows reports for the drive (the owner compared by security ID with the worker's own account) and removes the drive by force if any other account (SYSTEM aside) could read, write, run or change anything, also while that account holds a file open on it ([protocol](engine-worker-protocol.md) 4.11). Without the mask, Everyone could read and run the files (measured on WinFsp 2.2) | Done (Windows, tested with real WinFsp mounts. The comparison by security ID and the forced removal aren't tested with a mount yet: CI only reads the security IDs). Linux: tested with FUSE 3, mounted without `allow_other`, so another account and root both get "Permission denied". macOS: FSKit mounts show `noowners`, so every account sees itself as the owner. The mount sits inside folders only the user can open (`0700`, under `~/Library`), and every item is owner-only (`umask=0077`). Not yet tested with a second account |

### 5.2 Secrets in transit and at rest on the client

| ID | Threat | Mitigation | Status |
| --- | --- | --- | --- |
| T7 | Password leaks through command-line arguments, environment variables, logs, journals, the catalogue, crash reports or the clipboard | Passwords travel only in IPC messages and on the worker's stdin. The `Secret` type has redacted `Debug` output, no `Clone`, `Display` or serde support, and is wiped on drop. Error messages never carry secrets. An IPC message is encoded into 1 wiped buffer of the largest frame's size that never grows: a request too large for a frame (a very long reminder or name) stops while it's encoded, so no reallocation leaves an unwiped copy of its password. Crash dumps of the CLI, the controller and the desktop app are off (the app calls the same hardening at start): no core file on macOS and Linux (`RLIMIT_CORE` 0, which the workers inherit), not dumpable on Linux, and no Windows Error Reporting for a fault. The worker turns off its own core files at start and, on Linux, makes itself non-dumpable, because that flag goes back on when a program starts: a crash collector that a `core_pattern` pipes to (apport, systemd-coredump) ignores the core size limit. A panic unwinds (`panic = "unwind"`), so the code that wipes a password still runs. The controller logs a panic's source file and line, never its message, which may hold a path or a name from inside a vault. Residual: on Windows the named pipe goes through mio's own read and write buffers, which keep a copy of each message until they're reused or freed, unwiped. Only a process of the same user, or a memory dump an administrator set up (`LocalDumps`), can read them | Done (`Secret`, IPC framing on macOS and Linux, crash dumps of the CLI, controller, desktop app and worker), Partly done (IPC framing on Windows: mio's pipe buffers), Contract (worker) |
| T8 | Secrets survive in worker memory or crash files | The worker parses the password into a `char[]`, wipes it and the request buffer after use. The JVM runs with `-XX:+DisableAttachMechanism`, `-XX:-CreateCoredumpOnCrash` and a private `-XX:ErrorFile` path. The master key copy is destroyed on `close` | Contract (worker) |
| T9 | Another local user talks to the controller, or stops it from starting | Per-user IPC endpoint, peer identity check in both directions, enumerated commands, size limits and timeouts. Paths in requests are validated again by the controller. The pipe also refuses a client of the same user that runs at a lower integrity level than the controller, and a client sends nothing to a pipe whose process runs as another user or below the client's own integrity level. Lockwell refuses to start with administrator rights (an elevated token, the Administrators group turned on, or SYSTEM, which also covers User Account Control off and the built-in Administrator account) or as root, so a normal program can't steer an elevated controller. Windows pipe names are global, so the controller's pipe gets a new random name (128 bits) at every start, created as its first instance, and the name is published in a file in the private runtime folder: another account can't take it first to keep the controller from starting. A name left by a controller that's gone, and taken since by someone else, fails the client's checks and counts as no controller running, so a new controller starts with a new name. On macOS and Linux the socket is in the private (0700) runtime folder. On Linux that folder is in `$XDG_RUNTIME_DIR` only when it's this user's and private (0700), else in `/run/user/<uid>` when that is, else in Lockwell's data folder, so a shared `XDG_RUNTIME_DIR` such as `/tmp` doesn't let another account take it first | Done (Windows named pipe, macOS and Linux socket). The squatter cases need a second account and are tested only with the same user |
| T10 | Path strings turn into shell commands | Processes are started with argument arrays or OS APIs only. No shell strings anywhere. The macFUSE install's AppleScript and its root shell program are fixed text, and the package path reaches them only as an argument | Contract (all crates) |
| T25 | Another local account receives what a launch of the desktop app hands to the running one (item paths, the notices of locks nobody asked for), or makes the app quit at every launch | Linux: the single-instance plugin's D-Bus name on the user's session bus. macOS and Windows: not the plugin, whose socket is a fixed path in the shared `/tmp` on macOS, and which on Windows sends to the first window with its class name whoever owns it. Instead, the controller's own transport in Lockwell's private runtime folder. macOS: a socket in that 0700 folder, and a stale socket is removed only when it's this user's and nobody answers. Windows: a pipe with a new random name, published in that folder, with a DACL for the user only and remote clients refused, 1 per Windows session. Both sides check that the other runs as this user (on Windows also at the same integrity level or higher) before anything is sent. Documents and URLs macOS opens reach the running app as an event, not through the socket | Done, tested on macOS (the second account case by reasoning: the folder is private). Windows by reading: the pipe is the controller's, tested on Windows before, and only its use here is new |
| T26 | A process of the user swaps the macFUSE package between Lockwell's checks and the install that runs as root (macOS, privilege escalation) | The checks before the password prompt (pinned SHA-256 of the disk image and of the package in it, Gatekeeper's verdict) run on a disk image the user mounted in a folder the user owns. So the root script copies the package into a new folder only root can open, checks the copy there against the pinned SHA-256 of the package, so an older macFUSE that Apple notarized too doesn't pass, and with `pkgutil --check-signature` (signed for distribution with a Developer ID Installer certificate of team `3T5GSNBU6W`, notarized), installs that same copy and removes it. Each install downloads into a new private folder of its own, and 1 runs at a time | Done. The root script's checks are tested on the real macFUSE 5.5.0 package and on other files and altered reports, and its refusal path runs in the tests. An install through it, which needs an administrator's password, hasn't been run yet |

### 5.3 Hostile input from shared storage

| ID | Threat | Mitigation | Status |
| --- | --- | --- | --- |
| T11 | A crafted descriptor points Lockwell at other data (traversal, absolute path, URL, program name) | The descriptor holds no paths. The payload path is computed from the launcher's parent and a canonical UUID. Descriptor limited to 16 KiB. Kind must match the extension | Done (layout, IDs), Contract (descriptor) |
| T12 | A crafted key file makes scrypt use huge memory or CPU | The worker checks `scryptCostParam` (2^14 to 2^17) and `scryptBlockSize` (1 to 8) before running scrypt. Key and config files are read with a 64 KiB bound | Contract (worker) |
| T13 | W swaps a folder for a symbolic link, junction or reparse point so Lockwell copies or deletes something else | Scanning, reading and deleting never follow links. Each entry is checked again with a no-follow stat right before it's deleted. Cleanup compares the tree with the verified inventory first and stops on any difference. A link made on a file server that follows its links is invisible to clients, so it isn't covered: the share must have `follow symlinks = no` ([limitations.md](limitations.md) section 11). Lockwell warns on every network share and refuses 2 paths to 1 file ID where the client shows the server's file IDs | Contract (storage), partial on shares that follow links |
| T14 | W plants a launcher whose data belongs to another item | After authentication the vault ID from the signed vault configuration must equal `engineVaultId` in the launcher, else `VAULT_ID_MISMATCH` | Contract (descriptor, worker) |
| T15 | W edits coordination files to make Lockwell delete data | Claims and markers are hints, never authority to delete. Lockwell never deletes an unfamiliar staging directory because it looks like an app file. Destructive recovery needs the user to authenticate again | Planned (operations, coordinator) |
| T16 | An old or unknown format makes Lockwell misread data | Unknown `schemaVersion` or `engine` values are refused. No automatic vault format upgrades | Contract (descriptor), Planned (updates) |

### 5.4 Data safety

| ID | Threat | Mitigation | Status |
| --- | --- | --- | --- |
| T17 | A crash, power loss or network drop during conversion destroys the only good copy | Build a staged vault, verify it by reading every file back through the engine and comparing SHA-256 hashes with the source, journal every phase, keep the original until the encrypted package is committed and verified. Uncertain outcomes go to `RecoveryRequired` | Contract (storage, worker), Planned (operations, WP2) |
| T27 | The only key file of an item is damaged or deleted (a bad disk, a sync conflict), and the right password opens nothing | A spare copy next to it, byte for byte, which the next unlock puts in place when the live one is missing or unreadable. A password change deletes it before the new key file goes live, so it never keeps an old password working. It's as secret as the key file itself: both need the password | Done |
| T18 | A rename or copy overwrites existing data | No-replace renames and `CREATE_NEW` everywhere. If the storage can't guarantee no-replace semantics, writable use is refused with `UNSUPPORTED_FS`. Never a check-then-rename fallback | Contract (storage, worker) |
| T19 | 2 cooperating clients write the same vault at once | 1 exclusive claim per package, taken with a server-mediated atomic directory create. No automatic expiry or takeover | Contract (layout), Planned (coordinator) |
| T20 | A password change is interrupted and leaves the vault unopenable, or recovery reports the wrong password as active | Stage the new key file, keep a copy of the old one, replace atomically, verify the new password works and the old one fails before deleting the backup. Recovery decides whether the commit happened from the change's own key files (`rewrapStatus`), never from which password opens the vault, so passwords entered the other way round can't make it report a change that didn't happen. A live key file that a replace that isn't crash-safe (FAT, exFAT, some SMB servers) left missing is put back from the backup or the staged file before anything is deleted. The only working key file is never deleted | Contract (worker), Done (operations) |
| T21 | A lock nobody asked for (after sleep, a shutdown) kills a worker with unsaved data | There's no lock for inactivity. Locking is a graceful unmount only. Busy mounts stay unlocked and say so. No force unmount in v1 | Contract (worker), Planned (controller) |
| T24 | Someone uses the Touch ID seal of an item's password on a Mac (macOS only, opt-in) | Off unless turned on in Settings and chosen per item. The seal opens only through this Mac's Secure Enclave, only while the Mac is unlocked and only after Touch ID with the fingerprints enrolled when it was made: a copy of the file is useless elsewhere, and adding a fingerprint ends it. Bound to the item's package ID. No Mac password fallback. The unlock it gives goes through the delay after wrong passwords like a typed one. A seal ends when it no longer opens its item: it keeps the SHA-256 of the item's key file, which changes with every password change, and is forgotten before Touch ID is asked when the key file differs (a change from the CLI, by recovery or on another device). A password the controller refuses forgets it too, and so does a complete list of known items without the item (its package deleted from the CLI or by recovery). The password goes to the helper and comes back in buffers made in advance and wiped after use, with no JSON library copy in between. Residual risk, said in the settings text: anyone with an enrolled fingerprint can open the item, and the password leaves the Secure Enclave in the desktop app's memory for 1 unlock | Done, ADR-005. The Touch ID prompt itself is tested by hand |
| T23 | Another program, or a web page, asks the app to act on an item: shell verbs on Windows, the Nautilus scripts, Dolphin service menus and Nemo actions on Linux, `lockwell://` URLs on macOS (what the Finder extension sends) | Every entry point gives the same routes: a verb and an absolute path, checked by the desktop app and again by the controller. On Linux every file manager entry runs 1 script, which passes the item to the app as 1 absolute argument, never inside a command, and refuses no item, or 2 or more, with a message. Each route opens a dialog. Only Lock acts without a password, and locking refuses while files are open. A `lockwell://` URL must name 1 of the Finder verbs and exactly 1 `path` with nothing else, or it opens the "Invalid request" page. Browsers ask before they open such a URL. An unlock dialog a `lockwell://` URL opened never asks for Touch ID by itself: the user clicks "Unlock with Touch ID" first, so a URL and 1 touch are never enough to unlock an item. Finder's own document opens and the app's own windows still ask at once. For an item that's unlocked already, such a dialog only says so: the item isn't shown again and its idle time isn't reset until the user clicks, so a web page can't keep an item from locking. A window a URL asked for keeps that mark until it closes, also when a later request runs it again. The Finder extension runs sandboxed, reads only the list of unlocked items and never sees a password. That list, and on Windows the conditions of the Explorer entries in the user's own registry, name the paths of the items unlocked right now, which other programs of the same user can read, as they can the catalogue. They hold no password or file contents, and are emptied when the controller stops | Done (desktop app), Tested (macOS URLs, and the Touch ID and unlocked-item rules in the dialog tests) |

### 5.5 Supply chain

| ID | Threat | Mitigation | Status |
| --- | --- | --- | --- |
| T22 | A dependency is compromised or vulnerable | Versions pinned (`Cargo.lock`, pinned toolchain, pinned worker dependencies). SBOM, vulnerability scanning and signed releases are release requirements | Partly done (pins), Planned (SBOM, scanning, signing) |

## 6. Residual risks

These remain after every mitigation above. Users and reviewers should know them.

### 6.1 Metadata leakage

Anyone who can read the share sees: the launcher name, that an item exists, its package
and vault IDs, the number of encrypted files and folders, how many entries each folder
has, approximate file sizes, approximate name lengths, ciphertext timestamps and which
files change over time. Claim and marker files show a device label, app version, times
and operation kinds. Local journals may hold outer folder paths. The full list is in
[package-format-v1.md](package-format-v1.md), section 10.

The launcher name may itself be sensitive (`Personal`, `Tax 2025`). Users can rename it
to something neutral.

### 6.2 Filename swapping within a directory

Cryptomator format 8 binds an encrypted name to its parent directory, but the content of
a file isn't bound to its name. Someone with write access can swap 2 encrypted files in
the same directory, so `a.pdf` shows the contents of `b.pdf`. Authenticated encryption
doesn't detect this. Upstream lists this as an accepted risk of the format.

### 6.3 Rollback and deletion

Nothing authenticates the list of files in a vault or the vault as a whole. Someone with
write access can:

- put back an older valid copy of the whole vault, which still opens with the password
  that was valid for that copy
- put back older encrypted copies of single files
- delete encrypted files or the whole package

Lockwell doesn't detect these. Confidentiality holds, integrity of the file set and
availability don't. Backups are the defence against deletion, not encryption.

A related case: if 2 items were protected with the same password, someone who swaps both
the launcher and the vault of 1 item for those of the other gets a matching pair that
opens without error. The vault ID check can't catch a swap of a complete matching pair.

### 6.4 TOCTOU against hostile share writers

Lockwell checks paths without following links and checks each entry again right before
deleting it. On SMB it can't always use handle-relative operations, so there's still a
short window between check and use. A writer with access to the share can also change the
source folder during conversion. Renaming a folder on SMB doesn't prove that no other
client still holds a writable handle.

Mitigations reduce the window: the quiescence requirement, inventory comparison before
cleanup, a fresh no-follow check per entry, and stopping on any difference. They don't
close it. Conversion assumes nobody else writes to the source until cleanup ends.
Lockwell can't enforce that against other applications or SMB clients.

### 6.5 Transient copies made by the OS and applications

While an item is unlocked, and during conversion and remove protection, plaintext exists
on the client. Thumbnails, editor temporary and backup files, search indexes, recent
file lists, swap or page files, hibernation files, crash dumps of other applications and
copies the user makes are outside Lockwell's control. The JVM and the OS may keep
transient copies of secrets in memory that Lockwell can't wipe. Full-disk encryption on
every client is strongly recommended.

### 6.6 Other residual risks

- **Original data on the share before protection.** Deleting the original after
  conversion isn't secure erasure. SSD wear levelling, copy-on-write filesystems, NAS
  snapshots, NAS recycle bins and backups can keep the old plaintext. Lockwell never
  purges snapshots or backups.
- **A kept original.** With the keep-original setting on, or with `--keep-original`, the
  unencrypted original stays next to the launcher as
  `<name>.lockwell-retired-<operationId>` after the encrypted copy is verified. It's
  unprotected plaintext: anyone who can open the parent folder can read it, over the
  share too, and the item isn't protected until the user deletes it. The setting is off
  by default and shows a disclaimer, protect prints the policy before the password
  prompt, and Lockwell reports the copy as unprotected. When the catalogue had to be
  recreated or can't be read, the saved settings are unknown, so the setting is on until the
  user saves it again, and Lockwell says why
  ([ADR-010](adr/ADR-010-original-cleanup-default.md)).
- **Old key files after a password change.** Backups, snapshots and exports of the vault
  made before the change still open with the old password. Upstream Cryptomator
  releases may also keep backup copies of key files when they open a vault. Real
  revocation after a password leak needs a new, independently keyed vault.
- **Wrong password or damaged key file.** The engine can't always tell these apart. The
  error says so instead of guessing.
- **Advisory coordination.** Claims coordinate Lockwell clients only. Upstream
  Cryptomator, other tools and hostile writers ignore them. A stale engine that resumes
  writing after someone clears its claim by hand isn't fenced off. The guided clear refuses
  while anything in the claim was written in the last 3 minutes by the share's clock,
  whatever state the claim is in, and while its heartbeat can't be read. An unlock writes
  its first heartbeat at once.
- **Weak passwords.** Local rate limiting doesn't stop offline guessing against a copied
  key file.
- **hs_err files.** If the JVM crashes, its error file goes to a private per-user
  directory. Such files can hold fragments of process memory. Core dumps are disabled, for the
  worker and for the CLI, the controller and the desktop app. On Windows, Windows Error
  Reporting is off for the CLI, the controller and the desktop app, and the workers inherit
  that, but an administrator's `LocalDumps` setting can still make Windows write a dump.
- **Unlocked files under the home folder on Linux.** When neither `XDG_RUNTIME_DIR` nor
  `/run/user/<uid>` is a private folder, Lockwell mounts unlocked items in its data folder,
  `~/.local/state/lockwell/mounts`. A home backup or a sync service could then read the
  decrypted files there. Mitigations: the private runtime folders come first, unlocking is
  refused when the mount folder is inside a synced folder, and the mount folder carries a
  `CACHEDIR.TAG`. What remains: a backup that crosses into other file systems and ignores
  cache tags reads every unlocked item.

## 7. Out of scope

Lockwell doesn't protect against these. Saying so is part of the product, not a gap to
hide.

- A compromised or privileged client: malware, an administrator or root on the device
- Other processes running as the same OS user while an item is unlocked. IPC checks don't
  protect against the same user
- Keyloggers, screenshots, screen sharing and memory dumps
- OS or application temporary files, caches and backups (section 6.5)
- Passwords the user shares or reuses elsewhere
- Deletion, ransomware and loss of availability on the share
- Rollback of a whole valid older vault (section 6.3)
- Physical attacks on an unlocked client
- A NAS administrator with write access deleting, replacing or rolling back ciphertext
- Concurrent use of the same package through other tools

## 8. Recovery and secrets

- Each item's key is wrapped by its own password. There's no global master password, no
  escrow and no backdoor. Without the password or recovery material, recovery isn't
  possible.
- An explicit **Export recovery key** action is planned. It will need the password again,
  warn that the export unlocks the item on its own, and recommend offline storage outside
  the protected share. Nothing is ever sent anywhere.
- A damaged package is handled on a copy with upstream tools, never by automatic
  destructive repair. See [recovery-runbook.md](recovery-runbook.md).

## 9. Open questions for review

- Can the chosen mount providers be verified to deny other local users on all 3 OSes?
- Which SMB servers give real exclusive create and no-replace rename? The storage
  capability probe tests this per location (ADR-003), but the supported list isn't
  decided.
- Should Lockwell ever offer read-only use on storage that fails the probe?
- What recovery key format will be used, and how is it tested with upstream tools?
- How are JVM error files cleaned up, and should they be disabled entirely?
