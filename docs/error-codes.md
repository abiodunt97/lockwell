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
| `INVALID_SELECTION` | Pick a regular folder or file that isn't a drive root, a system folder or already protected. | After user action |
| `UNSUPPORTED_FS` | This storage location doesn't support the operations Lockwell needs. Use a local drive or a supported SMB share. | Never |
| `PATH_UNSAFE` | The item contains links, special files or names that can't be protected safely. Remove or rename them and try again. | After user action |
| `DESTINATION_EXISTS` | Something with that name already exists. Choose a different name or location. | After user action |
| `INSUFFICIENT_SPACE` | Free up space on the storage location and try again. | After user action |
| `PERMISSION_DENIED` | Your account can't read, create, rename or delete items here. Check the folder or share permissions. | After user action |
| `NETWORK_UNAVAILABLE` | The storage location can't be reached. Check the network or NAS connection and retry. | Safe |
| `INVALID_DESCRIPTOR` | This protected item's launcher file is damaged or not a Lockwell file. | Never |
| `PAYLOAD_MISSING` | The encrypted data for this item wasn't found next to it. Use Locate backing data or restore it from a backup. | After user action |
| `VAULT_ID_MISMATCH` | The encrypted data doesn't belong to this launcher. Use Locate backing data to pick the right one. | After user action |
| `UNSUPPORTED_FORMAT` | This item was made by a newer or unknown version. Update Lockwell. | Never |
| `DEPENDENCY_MISSING` | A required component isn't installed. Open Lockwell settings to install or repair it. | After user action |
| `AUTH_FAILED_OR_KEY_METADATA_INVALID` | The password is wrong or the item's key file is damaged. Try again or use your recovery key. | After user action |
| `ITEM_BUSY` | This item is in use or being changed on this or another device. Try again later. | Safe |
| `SOURCE_CHANGED` | Files changed while Lockwell was working. Close every program using them and start again. | After user action |
| `VERIFICATION_FAILED` | The encrypted copy didn't match the original. Nothing was deleted. Try again. | After user action |
| `MOUNT_FAILED` | The unlocked view couldn't be opened. Check Lockwell settings and try again. | Safe |
| `OPEN_HANDLES` | Close the files and programs using this item, then lock it again. | After user action |
| `WRITE_OUTCOME_UNKNOWN` | Lockwell can't confirm that the last changes were saved. Reconnect the storage and run recovery. | Recovery only |
| `PLAINTEXT_CLEANUP_INCOMPLETE` | The encrypted copy is safe, but some original files are still there. Run recovery to finish the cleanup. | Recovery only |
| `RECOVERY_REQUIRED` | This item needs recovery before it can be used. Open Lockwell to run the guided recovery. | Recovery only |
| `CANCELLED` | The operation was cancelled. | After user action |
| `INTERNAL` | Something unexpected went wrong. No data was deleted. Please report this issue. | Never |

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
- `AUTH_FAILED_OR_KEY_METADATA_INVALID` and `CANCELLED` during unlock return the item to
  `Locked`. No mount exists.
