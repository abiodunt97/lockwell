# Error codes

Every failure that reaches a user maps to 1 code from `lockwell_core::ErrorCode`
(`crates/core/src/error.rs`). This page lists each code with the exact user action text
and retry policy from that file. If this page and the code disagree, the code wins and
this page needs fixing.

The list follows plan section 11.2. Lockwell adds 1 code the plan doesn't list:
`INTERNAL`, for a broken internal invariant (a bug). It always fails closed.

## Rules that apply to every code

- An error is a code plus a short diagnostic message (`LwError`). The message may name
  outer paths. It never holds a password, key material, a decrypted inner file name or a
  raw engine exception.
- User action texts never mention secrets. Only `AUTH_FAILED_OR_KEY_METADATA_INVALID`
  mentions the password at all.
- A wrong password and damaged key metadata can look the same to the engine, so they
  share 1 code. Missing storage, a missing driver or corrupt data are never reported as
  a wrong password.
- On the wire (worker protocol, IPC, journals) codes are written in
  `SCREAMING_SNAKE_CASE`, exactly as in the first column below.

## Retry policies

| Policy | Serialised as | Meaning (from `RetryPolicy`) |
| --- | --- | --- |
| Safe | `safe` | Retrying the same request is safe and may succeed. |
| After user action | `afterUserAction` | Retry only after the user changes something (frees space, closes files, picks another name). |
| Recovery only | `recoveryOnly` | Don't retry the normal operation. Run the guided recovery flow instead. |
| Never | `never` | Retrying can't help. |

## Codes

| Code | User action (exact text) | Retry policy |
| --- | --- | --- |
| `INVALID_SELECTION` | Check what you picked. Lockwell protects regular folders and files that aren't a drive root, a system folder or already protected. | After user action |
| `UNSUPPORTED_FS` | This storage location doesn't support the operations Lockwell needs. Use a local drive or a supported SMB share. | Never |
| `PATH_UNSAFE` | The item contains links, special files or names that can't be protected safely. Remove or rename them and try again. | After user action |
| `DESTINATION_EXISTS` | Something with that name already exists. Choose a different name or location. | After user action |
| `INSUFFICIENT_SPACE` | Free up space on the storage location and try again. | After user action |
| `PERMISSION_DENIED` | Your account can't read, create, rename or delete items here. Check the folder or share permissions. | After user action |
| `NETWORK_UNAVAILABLE` | The storage location can't be reached. Check the network or NAS connection and retry. | Safe |
| `INVALID_DESCRIPTOR` | This protected item's launcher file is damaged or not a Lockwell file. | Never |
| `PAYLOAD_MISSING` | The encrypted data for this item wasn't found in the .lockwell-data folder next to its launcher. Put the launcher back next to that folder, or restore both from a backup. | After user action |
| `VAULT_ID_MISMATCH` | The encrypted data next to this launcher belongs to another item. Open the item from its own launcher, or restore the launcher and its .lockwell-data folder together from a backup. | After user action |
| `UNSUPPORTED_FORMAT` | This item was made by a newer or unknown version. Update Lockwell. | Never |
| `DEPENDENCY_MISSING` | A part of Lockwell is missing or couldn't start. Try again. If it keeps happening, restart the computer, then reinstall Lockwell. A missing driver has its own text, see below. | After user action |
| `AUTH_FAILED_OR_KEY_METADATA_INVALID` | The password is wrong or the item's key file is damaged. Try again. If the password is right, restore the item's .lockwell-data folder from a backup. | After user action |
| `ITEM_BUSY` | Something is using this item, on this computer or another one. The details say what. Close it there, then try again. If Lockwell stopped while the item was unlocked (a crash, a power cut, a forced restart), clear the claim it left: in the Lockwell app, or with lockwell recover-claim and the item's launcher. | Safe |
| `SOURCE_CHANGED` | Files changed while Lockwell was working. Close every program using them and start again. | After user action |
| `VERIFICATION_FAILED` | The encrypted copy didn't match the original. Nothing was deleted. Try again. | After user action |
| `MOUNT_FAILED` | 1 text per platform, see below. | Safe |
| `OPEN_HANDLES` | Close the files and programs using this item, then lock it again. | After user action |
| `WRITE_OUTCOME_UNKNOWN` | Lockwell can't confirm that the last changes were saved. Reconnect the storage, check the files you changed last and try again. If the operation is listed under Recovery in the Lockwell app or by lockwell pending, finish it there or with lockwell recover. | Recovery only |
| `PLAINTEXT_CLEANUP_INCOMPLETE` | The encrypted copy is safe, but some original files are still there. Finish the cleanup under Recovery in the Lockwell app, or with lockwell pending and lockwell recover. | Recovery only |
| `RECOVERY_REQUIRED` | This item needs recovery before it can be used. The details say which kind. Finish an interrupted operation under Recovery in the Lockwell app, or with lockwell pending and lockwell recover. Clear a claim left behind with lockwell recover-claim and the item's launcher. | Recovery only |
| `CANCELLED` | The operation was cancelled. | After user action |
| `INTERNAL` | Something unexpected went wrong. Check under Recovery in the Lockwell app, or with lockwell pending, whether an operation needs to be finished. Please report this issue. | Never |

`DEPENDENCY_MISSING` says to reinstall Lockwell when a part of Lockwell itself is missing or
won't start, such as its Java runtime, its engine worker or its controller. When this
computer has no driver that can show unlocked files, the error's details end in the
sentence that names the driver (`MOUNT_PROVIDER_NEEDED`), and the action names the driver
too (`user_action_for`). So a missing Java runtime never sends the user to install WinFsp.
That action and `MOUNT_FAILED`'s name the driver, so their text depends on the platform
Lockwell was built for:

| Code | Platform | User action (exact text) |
| --- | --- | --- |
| `DEPENDENCY_MISSING`, no driver | Windows | A component Lockwell needs is missing. To unlock items, install WinFsp from https://winfsp.dev/rel/. If it's installed, reinstall Lockwell. |
| `DEPENDENCY_MISSING`, no driver | macOS | A component Lockwell needs is missing. To unlock items, Lockwell needs macFUSE: unlock the item in the Lockwell app, which offers to set it up. If it's set up, reinstall Lockwell. |
| `DEPENDENCY_MISSING`, no driver | Linux | A component Lockwell needs is missing. To unlock items, install FUSE 3 (the fuse3 package of your distribution). If it's installed, reinstall Lockwell. |
| `VERIFICATION_FAILED`, a damaged file inside the item | All | Something inside the item is damaged, and the encrypted copy was kept. Get the rest back: remove protection again and leave out what's damaged (the Lockwell app offers it, or lockwell restore --skip-damaged), or unlock the item and copy what you need. Look for the damaged file in a backup. |
| `UNSUPPORTED_FORMAT`, another version's controller runs | All | Lock your items and stop the Lockwell that's running, then try again. Signing out and in again does both. |
| `MOUNT_FAILED` | Windows | The unlocked view couldn't be opened. Try again. If it keeps failing, reinstall WinFsp from https://winfsp.dev/rel/. |
| `MOUNT_FAILED` | macOS | The unlocked view couldn't be opened. Try again. If it keeps failing, check that macFUSE is turned on in System Settings, General, Login Items & Extensions. |
| `MOUNT_FAILED` | Linux | The unlocked view couldn't be opened. Try again. If it keeps failing, check that FUSE 3 (the fuse3 package) is installed and that your account can use /dev/fuse. |

An `INSUFFICIENT_SPACE` refusal before protect or remove protection says in its message how
much space the item needs and how much is free, in units such as MiB and GiB, and how much to
free up. It also says what the estimate counts: the data, the encryption overhead and the
space each file and folder takes on that drive, plus 5% and a fixed 64 MiB margin
([limitations.md](limitations.md), section 9).

## How I/O errors map to codes

`lockwell_core::error::classify_io` maps an operating system error to a code when the
mapping is clear. Otherwise the caller picks a fallback code that fits its step.

| I/O error kind | Code |
| --- | --- |
| Network errors: `HostUnreachable`, `NetworkUnreachable`, `NetworkDown`, `ConnectionReset`, `ConnectionAborted`, `NotConnected`, `TimedOut`, `StaleNetworkFileHandle`, `BrokenPipe`. On Windows also the raw codes 51, 53, 54, 55, 58, 59, 64, 67, 121, 1201, 1222, 1231, 1232, 1236 and 2250 | `NETWORK_UNAVAILABLE` |
| `PermissionDenied`, `ReadOnlyFilesystem` | `PERMISSION_DENIED` |
| `StorageFull`, `QuotaExceeded`, `FileTooLarge` | `INSUFFICIENT_SPACE` |
| `AlreadyExists`, `DirectoryNotEmpty` | `DESTINATION_EXISTS` |
| `ResourceBusy`, `ExecutableFileBusy` | `ITEM_BUSY` |
| Anything else, including `NotFound` and `Interrupted` | The caller's fallback code |

On macOS and Linux a disconnected share isn't a network error: every path under it is
just "not found" (`NotFound`). A device that holds a claim and can't find its
coordination folder any more checks the folders above it. When they're gone too, or what's
left is on another volume than the one the claim was taken on, the result is
`NETWORK_UNAVAILABLE` and the claim is kept for a later retry, not reported as cleared
([package-format-v1.md](package-format-v1.md) section 6.1).

A step that may have partly completed on remote storage (a rename, write, flush or close)
can't treat a network error as a clean failure. The caller maps it to
`WRITE_OUTCOME_UNKNOWN` itself, then inspects the real filesystem after reconnecting
(plan section 6.1).

## Worker protocol errors

The engine worker reports the same codes, plus `PROTOCOL` for malformed requests and
unknown handles. `PROTOCOL` isn't a Lockwell `ErrorCode` and isn't meant for users. See
[engine-worker-protocol.md](engine-worker-protocol.md), section 3.

An error from the worker's `importTree`, `listTree` or `exportTree` that stops at 1 entry also
names that entry in a `path` field next to the message, whatever its code except `CANCELLED`
([engine-worker-protocol.md](engine-worker-protocol.md), section 2): a `PATH_UNSAFE` for a
name that isn't portable, 2 names that differ only in letter case or a link, a
`PERMISSION_DENIED` for an encrypted file Lockwell can't read, a `VERIFICATION_FAILED` for
one that fails its integrity check, and so on. So remove protection can tell the user which
item to rename, move or check. An error about the item's top folder names nothing. The
`path` can hold decrypted names, so it never goes into an `LwError` message or a log. The
Rust client keeps it apart as the error's entry (`InnerPath`, whose `Debug` form hides it and
which is never serialized with the error), and the controller sends it to its client in the
reply's `entry` field. The CLI prints it as `Inside the item: <path>` after the details, and
the desktop app shows it under the message.

## Codes and item states

Some codes come with a state change in the per-item state machine
(`crates/core/src/state.rs`):

- `WRITE_OUTCOME_UNKNOWN`, `PLAINTEXT_CLEANUP_INCOMPLETE` and `RECOVERY_REQUIRED` go with
  the `RecoveryRequired` state. The item can't be unlocked until guided recovery has run.
- `OPEN_HANDLES` during a lock leaves the item `Unlocked`. The UI shows it as still
  unlocked and needing attention.
- A lock whose last changes to some files didn't reach storage isn't an error: the item is
  `Locked` and its vault is consistent. The lock reply carries `failedWrites`, the UI warns,
  and the CLI exits with 4 ([engine-worker-protocol.md](engine-worker-protocol.md) section 6).
  The same goes for a lock that finds another device had taken the item over before: the
  reply carries `claimTakenOver`, the UI warns that changes saved after the takeover may
  conflict, and the CLI exits with 4.
- `AUTH_FAILED_OR_KEY_METADATA_INVALID` and `CANCELLED` during unlock return the item to
  `Locked`. No mount exists.
