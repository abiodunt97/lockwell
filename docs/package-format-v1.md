# Package format, version 1

Status: draft. Lockwell writes this format on Windows, macOS and Linux. This page
describes the on-disk layout that the code in
`crates/core/src/layout.rs`, `crates/core/src/ids.rs`, `crates/core/src/kind.rs` and
`crates/core/src/secret.rs` defines, plus the engine vault that the worker creates
([engine-worker-protocol.md](engine-worker-protocol.md)). The constants below are copied
from that code. If this page and the code disagree, the code wins and this page needs
fixing. Machine-readable JSON schemas, where they exist, live in `docs/schemas/`.

Nothing here is a stable public format yet. Lockwell hasn't been released.

## 1. What a protected item is

A protected item (a "package") has 2 parts that sit in the same parent directory:

1. A **launcher**: a small regular JSON file with the extension `.lwfolder` (a protected
   folder) or `.lwfile` (a protected file). The OS associates this extension with
   Lockwell. Double-clicking it starts the unlock prompt.
2. A **payload directory** under the reserved data root `.lockwell-data`, named after
   the package ID. It holds a standard Cryptomator vault (format 8) and non-secret
   coordination state.

The launcher isn't a shortcut to plaintext, and it doesn't hold any path. Lockwell
computes the payload path from the launcher's parent directory and the package ID.

## 2. Layout

```text
<parent>/
  Personal.lwfolder                          launcher (descriptor JSON)
  Passport.pdf.lwfile                        launcher of a protected file
  .lockwell-data/                            reserved data root
    <packageId>/                             final package
      vault/                                 engine-owned Cryptomator vault (opaque)
        vault.cryptomator
        masterkey.cryptomator
        d/                                   encrypted file tree
      reminder.json                          optional password reminder, not encrypted (5.3)
      coordination/                          non-secret coordination state
        claim/                               exists only while a claim is held
          claim.json
          heartbeat.json                     written every 30 seconds while the item is unlocked
        txn.json                             exists only while an operation is incomplete
        clock-probe-<32 hex>                 for a moment during a guided claim clear (7)
    .staging-<operationId>/                  package being built, same inner layout
  Personal.lockwell-retired-<operationId>    original plaintext during conversion
```

Every `<packageId>` and `<operationId>` is a canonical UUID (section 3).

A protected file has the same 2 parts. Its launcher is `<file name>.lwfile`, its package
sits in the same data root as any other, and its vault holds the file as described in
section 5.2.

### 2.1 Constants

| Constant (`lockwell_core::layout`) | Value | Use |
| --- | --- | --- |
| `DESCRIPTOR_MAGIC` | `Lockwell` | Required `magic` field of every descriptor |
| `DESCRIPTOR_SCHEMA_VERSION` | `1` | The only descriptor schema version this build writes and reads |
| `DESCRIPTOR_MAX_BYTES` | `16384` (16 KiB) | Largest descriptor file accepted |
| `ENGINE_CRYPTOMATOR_V8` | `cryptomator-v8` | The only `engine` value this build accepts |
| `RESERVED_DATA_DIR` | `.lockwell-data` | Data root in the launcher's parent |
| `VAULT_DIR` | `vault` | Engine vault inside a package or staging directory |
| `COORDINATION_DIR` | `coordination` | Coordination state inside a package or staging directory |
| `CLAIM_DIR` | `claim` | Claim directory inside `coordination/` |
| `CLAIM_FILE` | `claim.json` | Claim record inside `claim/` |
| `TXN_MARKER_FILE` | `txn.json` | Shared incomplete-operation marker inside `coordination/` |
| `STAGING_DIR_PREFIX` | `.staging-` | Prefix of a package being built, inside the data root |
| `RETIRED_INFIX` | `.lockwell-retired-` | Original plaintext during conversion |
| `RESTORING_INFIX` | `.lockwell-restoring-` | Plaintext being restored by remove protection |
| `TEMP_INFIX` | `.lockwell-tmp-` | Temporary file before an atomic publish |
| `MAX_GENERATED_NAME_BYTES` | `240` | Longest sibling name Lockwell generates, in UTF-8 bytes |

Related limits from the same crate:

| Constant | Value | Use |
| --- | --- | --- |
| `secret::PASSWORD_MAX_BYTES` | `1024` | Maximum password length, in UTF-8 bytes |
| `layout::IPC_MAX_FRAME_BYTES` | `65536` | Largest controller IPC frame |
| `layout::WORKER_MAX_LINE_BYTES` | `1048576` | Largest engine worker protocol line |

## 3. Identifiers

`PackageId`, `EngineVaultId`, `OperationId` and `SessionId` all use 1 strict grammar:

- exactly 36 characters
- lowercase hexadecimal digits `0-9` and `a-f`
- hyphens at offsets 8, 13, 18 and 23 and nowhere else
- not the nil UUID `00000000-0000-0000-0000-000000000000`

Uppercase, braces, `urn:uuid:` prefixes and the 32-character form without hyphens are all
rejected. Lowercase matters because package directories are named after the package ID,
and on a case-insensitive SMB share 2 spellings of 1 UUID would name the same directory.

Lockwell generates new IDs as random (version 4) UUIDs from the OS random number
generator.

A **claim token** is 32 random bytes written as 64 lowercase hex characters. It isn't a
secret: anyone who can read the share can read it. It only lets a client prove that a
claim is the one it created. Clients compare tokens in constant time.

## 4. Launcher (descriptor)

### 4.1 Example

File `Personal.lwfolder`:

```json
{
  "magic": "Lockwell",
  "schemaVersion": 1,
  "kind": "directory",
  "packageId": "8c3e7ab9-5f94-4b76-a0a5-786cba9888bd",
  "engine": "cryptomator-v8",
  "engineVaultId": "b5d77645-c6e4-4b1a-9b75-292837438940"
}
```

### 4.2 Fields

| Field | Type | Rule |
| --- | --- | --- |
| `magic` | string | Exactly `Lockwell` |
| `schemaVersion` | integer | Exactly `1`. Any other value is refused with `UNSUPPORTED_FORMAT` |
| `kind` | string | `directory` or `file`. Must match the launcher extension |
| `packageId` | string | Canonical UUID (section 3). Names the payload directory |
| `engine` | string | Exactly `cryptomator-v8`. Any other value is refused with `UNSUPPORTED_FORMAT` |
| `engineVaultId` | string | Canonical UUID. Compared with the vault ID the engine reports after authentication |

No other fields are part of version 1. A writer never adds any.

### 4.3 Kind and extension

| `kind` | Extension | Holds |
| --- | --- | --- |
| `directory` | `.lwfolder` | A protected folder |
| `file` | `.lwfile` | A protected individual file (section 5.2) |

Extension matching is ASCII case-insensitive (`Personal.LWFOLDER` counts as `.lwfolder`),
because Windows and default macOS volumes treat those names as the same file.

### 4.4 Validation rules

A reader refuses the descriptor unless every rule below holds. These rules come from plan
section 5.1 and the storage crate's contracts. Enforcing them is the job of the
descriptor crate, which is being written in WP1.

1. The launcher is a regular file. Not a symbolic link, junction or other reparse point,
   and not a directory. It's opened without following links.
2. It's at most 16384 bytes. A reader never reads more than that limit plus 1 byte.
3. It's valid UTF-8 JSON with exactly the fields in section 4.2, each with the right type.
4. `magic`, `schemaVersion`, `kind` and `engine` have the values in section 4.2.
5. `packageId` and `engineVaultId` match the canonical UUID grammar.
6. `kind` matches the launcher's extension.
7. The payload path is computed as `<launcher parent>/.lockwell-data/<packageId>`. The
   reader checks that the data root, the package directory and `vault/` are real
   directories, not links or reparse points, and that each is contained in the one
   before it. If safe resolution isn't possible on the backing filesystem, it fails.
8. `engineVaultId` is only an expectation until the password is verified. After
   authentication the engine reports the vault ID from the signed vault configuration
   (the `jti` claim in `vault.cryptomator`). A mismatch fails with `VAULT_ID_MISMATCH`.

What a descriptor can never contain: paths of any kind, URLs, program names, key file
names, user credentials, inner file names, file lists or absolute SMB paths. Lockwell
never runs anything a descriptor names.

The display name is the launcher's file name without the extension (`Personal`). It
isn't stored anywhere else. Renaming the launcher in the same parent renames the item.

### 4.5 Error mapping

| Problem | Code |
| --- | --- |
| Not JSON, wrong field, wrong type, bad UUID, bad magic, kind doesn't match extension, too large | `INVALID_DESCRIPTOR` |
| Unknown `schemaVersion` or `engine` | `UNSUPPORTED_FORMAT` |
| Payload directory or vault missing | `PAYLOAD_MISSING` |
| The launcher, the data root, the package directory or `vault/` is a link or reparse point | `PATH_UNSAFE` |
| Vault ID after authentication differs from `engineVaultId` | `VAULT_ID_MISMATCH` |

## 5. The vault directory

`vault/` is a standard Cryptomator vault in format 8. It belongs to the engine.
Lockwell code never parses or changes the encrypted files. Only the Java worker
touches them, through the upstream CryptoFS library.

A vault created by the Lockwell worker (`initialize`, protocol section 4.2) has:

| Item | What it is |
| --- | --- |
| `vault.cryptomator` | Vault configuration as a signed token. Vault format 8, cipher combo `SIV_GCM`, name shortening threshold 220, key ID `masterkeyfile:masterkey.cryptomator`, and the vault ID (`jti`). Signed with the master key, readable without it |
| `masterkey.cryptomator` | The master key, wrapped with a key derived from the password by scrypt (upstream default parameters, random salt). Masterkey file version 999 |
| `d/` | Encrypted directories and files |

The master key is 512 bits from the Java strong random number generator, new for every
package. Lockwell never shares keys between items and never derives keys from a path
or ID.

When the worker reads a vault, it checks the scrypt parameters before running scrypt:
`scryptCostParam` must be a power of 2 from 2^14 to 2^17 and `scryptBlockSize` from 1
to 8. Anything outside that range is refused with `UNSUPPORTED_FORMAT`. This bounds the
memory and CPU an untrusted key file can make Lockwell spend.

### 5.1 Key files during a password change

A password change rewraps the same master key with a new password. It doesn't re-encrypt
any file. While it runs, the vault directory can hold these extra files:

| File | Written by | Holds |
| --- | --- | --- |
| `masterkey.cryptomator.lockwell-new-<operationId>` | `rewrapStage` | The master key wrapped with the new password |
| `masterkey.cryptomator.lockwell-old-<operationId>` | `rewrapCommit` | A copy of the key file as it was before the change (old password) |

`rewrapFinish` deletes both after checking that the live key file accepts the new
password and rejects the old one, and any such file an earlier interrupted change left.
`rewrapAbort` deletes the staged file and a backup that equals the live key file. Whether a
change was committed is read from these 2 files compared with the live one
(`rewrapStatus`). When a replace that isn't crash-safe left no live key file, a copy of the
backup (or, without a backup, of the staged file) is written in its place before anything
is deleted. Each key file is written to `<name>.lockwell-tmp` first and then renamed, so a
stop never leaves a partly written key file under its real name. Leftover files after an interruption are covered in
[recovery-runbook.md](recovery-runbook.md), section 6.

Each of these files unlocks the whole vault with its password. Treat them as key files.

### 5.1.1 The spare key file

`masterkey.cryptomator.lockwell-spare` is a copy of the live key file, byte for byte, next to
it. Without a key file nobody can open the vault, so 1 damaged or deleted file of a few hundred
bytes must not be enough to lose everything. Lockwell writes it when the item is made, after a
password change, and at the next unlock for editing of an item that has none. A password change
deletes it before the new key file goes live, so it never keeps an old password working. When
the live key file is missing or can't be read as a key file, the next unlock with the right
password puts the spare in its place and says so. A damaged one is kept as
`masterkey.cryptomator.lockwell-damaged`. When the live file can be read but refuses a password
that the spare accepts, another program changed the password or the file is damaged: Lockwell
then changes nothing and says so ([recovery-runbook.md](recovery-runbook.md), section 6).
Upstream Cryptomator ignores both files.

### 5.2 Inside a protected file's vault

The vault of a protected file holds 2 folders. Both are encrypted like any other vault
content:

```text
content/
  Passport.pdf          the file, under its original name in Unicode NFC
  ~$ssport.pdf          anything a program saved next to it while it was unlocked
.lockwell/
  item.json             Lockwell's metadata about the file
```

A mount shows only `content/`, so the drive holds the file and whatever was saved next to
it, and never `.lockwell/`.

`.lockwell/item.json` is a JSON object with exactly these fields:

| Field | Type | Value |
| --- | --- | --- |
| `schemaVersion` | number | `1`, the only version this build writes and reads |
| `kind` | string | `file` |
| `primaryName` | string | The original file name in NFC. It must be a portable name (section 10 of [limitations.md](limitations.md) lists the rules), not a reserved name (section 8) and not a launcher name |
| `createdAtUnix` | number | When the file was protected, in seconds since 1970 |

For example `{"schemaVersion":1,"kind":"file","primaryName":"Passport.pdf","createdAtUnix":1764936000}`.

Parsing is strict. Another field, version or kind, or a name that breaks those rules, is
refused with `UNSUPPORTED_FORMAT`, and the error never repeats the document. The original
name is kept only here, inside the encrypted vault, and in the local journal of the
computer that runs an operation. It's never written to the descriptor, a claim or the
shared marker. The launcher's own name shows it until the user renames the launcher
(section 10).

A restore names the file after `primaryName`, unless the user picks another name. Any
other file found in `content/` is restored next to it, in a new folder
`<name>.lockwell-extra-files` (section 7).

### 5.3 Password reminder

`<packageId>/reminder.json` holds the optional password reminder the user chose when they
locked the item, changed its password, or set it later (which needs the password). It sits
next to `vault/` so it moves, and is deleted, with the package.

```json
{
  "schemaVersion": 1,
  "reminder": "the street I grew up on"
}
```

- `reminder` is 1 to 200 characters, without whitespace at its ends, and without the
  characters a device label can't have either: control characters, line and paragraph
  separators, every format character (Unicode category Cf: zero width characters, direction
  marks, embeddings, overrides and isolates, the byte order mark, the Arabic letter mark,
  the deprecated formatting characters U+206A to U+206F, tag characters and the like), and
  the Hangul fillers, which show as nothing. It never holds the password (compared
  without case after Unicode NFC normalisation). Lockwell refuses one that does. A
  password change also refuses one that holds the current password, which still opens
  older backups of the item.
- It isn't encrypted: it has to be readable before the password is typed. Anyone who can
  read the share can read it. The dialogs say so.
- Lockwell only writes it for someone who knows the password, but anyone who can write to
  the share can replace it. So a reader checks it with the same rules, and one that breaks
  them counts as no reminder. It's a hint, never proof of anything.
- The unlock, change password and remove protection dialogs show it only when the user
  asks. `lockwell reminder <launcher>` prints it.
- It's written with an atomic durable replace. A missing, damaged or oversized file (over
  4 KiB) counts as no reminder. Nothing depends on it, and deleting it by hand is safe.
- A password change replaces it with the reminder for the new password, or removes it. The
  change journals that choice on the computer that runs it, so recovery puts it in place
  too when it finishes an interrupted change.

## 6. Coordination state

During a conversion (of a folder or a file), `.lockwell-data/.conversion/` holds a claim
for the parent directory. It serializes cooperating conversions under that parent,
including conversions of items with different names. The package's own transaction marker moves with the staging
directory when the package is promoted. A claim there whose `claim.json` is missing or
damaged matches no conversion, so none removes it: `lockwell recover-claim <folder>`
clears it once it's at least 3 minutes old by the share's clock
([recovery-runbook.md](recovery-runbook.md) section 4.3). Recovery of a conversion doesn't
need the claim to be its own: every folder it removes or renames carries the operation ID
and is checked against the local journal and the verified vault first.

`coordination/` holds non-secret state that lets cooperating Lockwell clients on
different devices avoid stepping on each other. It's never part of the decrypted view,
never used for authentication and never trusted to contain instructions. Clients treat
everything in it as untrusted input from shared storage: hints, not authority to delete.

### 6.1 Claim

At most 1 cooperating unlock session or maintenance operation runs per package (plan
section 7.2).

- A client takes the claim by creating the directory `coordination/claim/` with an
  exclusive create. The server either creates it or reports that it already exists. Only
  1 client can succeed.
- Right after that, the client writes `claim/claim.json` describing itself.
- The claim is released by removing `claim.json` and `claim/`, and only after the client
  has checked that the token in `claim.json` is its own and the mount is cleanly gone.
- A claim never expires by itself. A missing heartbeat, a wall-clock age, a local process
  ID or a drive letter never makes a claim safe to take over. Clearing a stale claim is
  an explicit, guided recovery step (`clearStaleClaim`).
- A `claim/` directory with a missing or unreadable `claim.json` is still a held claim.
  Its owner is unknown.
- A holder that can't find its coordination folder any more tells storage that went away
  from a folder that was removed. If the package folder is still there, or the nearest
  folder above it that's still there is on the volume the claim was taken on, the claim is
  lost. Otherwise the storage is unreachable (`NETWORK_UNAVAILABLE`, as when a share is
  disconnected on macOS or Linux, which makes every path under it "not found"), and the
  holder keeps its claim and tries again. Without volume IDs, the folder that holds the
  launcher decides.
- A client writes `claim/heartbeat.json` as it takes a session claim, and then every 25 to
  30 seconds.
- The guided clear refuses while anything in the claim was written less than 3 minutes
  ago, whatever state the claim is in (a missing or unreadable `claim.json` too). The age is
  taken by the share's clock: the modification time of each of `claim/`, `claim.json` and
  `heartbeat.json` is compared, on its own, with that of a `clock-probe-<32 hex>` file
  written to `coordination/` just then and removed again. One far in the future never hides
  another that's recent. The times inside `claim.json` and the heartbeat count too, compared
  with the local clock. A heartbeat that can't be read at all makes it refuse too, until it
  can.

`claim.json` fields:

| Field | Meaning |
| --- | --- |
| `schemaVersion` | Version of the claim record format |
| `token` | Claim token, 64 lowercase hex characters (section 3) |
| `purpose` | What the claim is for: an unlock session or a maintenance operation |
| `appVersion` | Lockwell version that wrote it |
| `createdAtUnix` | Creation time, seconds since the Unix epoch. For people reading it, never for expiry |
| `deviceLabel` | Short non-secret label of the device that holds the claim, so people can tell which device to check |
| `sessionId` | Canonical UUID of the local unlock session, for a session claim |
| `operationId` | Canonical UUID of the operation, for a maintenance claim |

The exact `purpose` values and which of `sessionId` and `operationId` must be present are
defined by the coordinator crate (and by its JSON schema in `docs/schemas/` once that
exists).

These claims are advisory. They coordinate Lockwell clients only. They don't stop
upstream Cryptomator, other tools, or anyone with write access to the share.

### 6.2 Transaction marker

`coordination/txn.json` exists while an operation on the package is incomplete. A
cooperating client that sees it refuses a normal unlock and offers recovery instead.

| Field | Meaning |
| --- | --- |
| `schemaVersion` | Version of the marker format |
| `operationId` | Canonical UUID of the incomplete operation |
| `kind` | Operation kind (below) |
| `phase` | The phase the operation had reached. Values are defined by the operations crate |
| `appVersion` | Lockwell version that wrote it |
| `packageId` | Canonical UUID of the package. Must match the directory it's in |

`kind` values (`lockwell_core::OperationKind`): `protect`, `removeProtection`,
`changePassword`, `move`, `duplicate`, `export`, `import`, `delete`, `clearStaleClaim`.

The marker never holds inner file names, plaintext hashes, file lists, passwords or key
material. Verification inventories stay in memory, or in protected local state if
recovery needs them.

A staging directory carries its own `coordination/txn.json`. Recovery uses it to confirm
that a staging directory really belongs to a given operation before removing it.

### 6.3 How metadata files are written

- New files that must never replace anything (a launcher) are written to a temporary
  sibling, flushed, read back, then renamed with a no-replace rename.
- App-owned metadata that may be replaced (markers, journals) is written to a temporary
  sibling, flushed, then atomically renamed over the old file and read back.
- On storage where exclusive create, no-replace rename or atomic replace can't be
  guaranteed, Lockwell refuses writable use with `UNSUPPORTED_FS` (see the storage
  capability probe in [ADR-003](adr/ADR-003-storage-capability-and-coordination.md)).

## 7. Generated names

Lockwell creates these names next to user data. Each carries an operation ID, so it's
unique and never collides with another operation.

| Pattern | Where | What it is |
| --- | --- | --- |
| `.staging-<operationId>` | Inside `.lockwell-data/` | A package being built. Same inner layout as a final package |
| `<name>.lockwell-retired-<operationId>` | Next to the original | The original plaintext, renamed during conversion. Removed only after the encrypted package is verified and the user allowed it |
| `<name>.lockwell-restoring-<operationId>/content/` | Next to the launcher | Plaintext staging for a restore. The `content/` directory is renamed to publish the restored folder. For a protected file, `content` is the restored file itself, and the other files of its vault wait in `extra/` |
| `<name>.lockwell-extra-files` | Next to a restored file | The other files of a protected file's vault (editor lock files, backups), published after the file. It names no operation, so the restore needs the name to be free and never replaces anything there. After the restore it's an ordinary folder |
| `.deleting-<operationId>` | In `.lockwell-data/` | Quarantined ciphertext after the restored plaintext was verified and package deletion was authorised |
| `.<name>.lockwell-tmp-<operationId>` | Next to the file being published | Temporary file before an atomic publish |
| `.lockwell-probe-<operationId>` | In the directory being probed | Throwaway directory for the storage capability probe. Removed again by the probe |
| `clock-probe-<32 hex>` | In a package's `coordination/`, or in `.lockwell-data/.conversion/` | Throwaway file a guided claim clear writes to read the share's clock (section 6.1). Removed again right away. It holds nothing, and a leftover is safe to delete |

Rules for the `<name>` part (`bounded_name` in `layout.rs`):

- The whole generated name stays within 240 UTF-8 bytes, below the 255 limit of NTFS,
  APFS, ext4 and SMB.
- If needed, `<name>` is cut at a character boundary. The operation ID suffix is never cut.
- Trailing dots and spaces are trimmed from the cut `<name>`, because Windows strips them.

So a retired name may show a shortened form of the original name. The operation ID in the
suffix still identifies it.

## 8. Reserved names

`lockwell_core::layout::is_reserved_name` returns true for:

- `.lockwell-data`, compared ASCII case-insensitively
- any name that contains `.lockwell-retired-`, `.lockwell-restoring-` or
  `.lockwell-tmp-`, compared ASCII case-insensitively

Lockwell refuses to protect an item with a reserved name and never treats one as user
content. The `.staging-` prefix only has meaning inside `.lockwell-data/`.

`is_reserved_name` doesn't match `.lockwell-probe-` names. Probe directories exist only
for the length of a probe. It doesn't match `.lockwell-extra-files` either: that folder
belongs to the user once a restore created it.

## 9. Passwords

| Rule | Value |
| --- | --- |
| Minimum for a new password | None: 1 character is accepted, and the user decides how strong it is |
| Maximum | 1024 UTF-8 bytes, as typed |
| Empty password | Refused |
| NUL character | Refused |
| Spaces, Unicode, any characters | Allowed. No forced character categories |
| Trimming or truncation | Never |
| Confirmation | A new password must be typed twice. The 2 entries are compared in constant time |
| Existing or imported items | Only the structural rules apply (not empty, not over 1024 bytes, no NUL). The engine decides whether the password is right |

**Unicode normalisation.** The engine worker normalises every password to Unicode NFC
before it derives a key, the same way the upstream Cryptomator desktop password field
does. The Rust side only normalises to compare (a new password with the current one, a
reminder with the password), 1 character at a time and never into a buffer, so it never
makes an extra copy that isn't wiped. In practice this means that a password typed on macOS (which may produce decomposed
characters) and the same password typed on Windows unlock the same vault. A tool that
doesn't normalise to NFC may reject a password that contains accented or other composed
characters.

The length limits apply to the password as typed, before normalisation.

## 10. What is and isn't encrypted

Encrypted (Cryptomator format 8, done by the upstream library):

| Data | How |
| --- | --- |
| File contents | Authenticated encryption in chunks, with a random content key per file |
| File and folder names inside the item | Deterministic authenticated encryption, bound to the parent directory |
| Folder structure inside the item | Directories are stored flat under `d/`. Which folder sits inside which is only known with the key |
| Master key | Wrapped with a key derived from the password by scrypt |

Not encrypted, visible to anyone who can read the share:

| Data | Where |
| --- | --- |
| The launcher name (for example `Personal`), its size and timestamps. For a protected file the launcher is named after the file (`Passport.pdf`) until the user renames it | Launcher |
| `packageId`, `engineVaultId`, `kind`, `engine` | Launcher |
| The parent folder's path and name | Share |
| That an item is protected, and its rough total size | Share |
| The number of encrypted files and folders, and how many entries each folder has | `vault/d/` |
| Approximate size of each file (ciphertext size grows with plaintext size) | `vault/d/` |
| Approximate length of each name (longer names give longer encrypted names) | `vault/d/` |
| Timestamps of the encrypted files, and which files change when | `vault/d/` |
| Vault ID, vault format and cipher settings | `vault/vault.cryptomator` (signed, not encrypted) |
| scrypt parameters and salt | `vault/masterkey.cryptomator` |
| The password reminder, if the user set one | `reminder.json` |
| Claim token, device label (the computer's name), app version, creation time, session or operation ID | `coordination/claim/claim.json` |
| When the device holding the claim last wrote its heartbeat | `coordination/claim/heartbeat.json` |
| Operation ID and kind, phase, app version, package ID | `coordination/txn.json` |
| The original plaintext, while a conversion or removal is in progress | `*.lockwell-retired-*`, `*.lockwell-restoring-*` |

The launcher name can itself be sensitive. Users can rename the launcher to a neutral
name. See [threat-model.md](threat-model.md) for what this leakage means.

## 11. Compatibility

- Readers refuse any `schemaVersion` or `engine` they don't know (`UNSUPPORTED_FORMAT`).
  They never guess.
- Lockwell never upgrades a vault format automatically.
- The same descriptor and vault work on Windows, macOS and Linux without re-encryption.
- The vault stays a standard Cryptomator vault, so it can be opened without Lockwell.
  See [recovery-runbook.md](recovery-runbook.md).
