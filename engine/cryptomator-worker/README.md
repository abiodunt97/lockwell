# Lockwell engine worker

A small Java process that does every vault operation for the Rust controller: create a
vault, unlock it, copy a tree or a single file in and out, list it with hashes, keep small
encrypted metadata documents, change the password and mount it (the whole vault, or only one
folder of it for a protected file). It talks the line protocol in `docs/engine-worker-protocol.md` over stdin and stdout.
All cryptography is upstream vault format 8 code (cryptofs and cryptolib). The worker never
parses or writes an encrypted format itself.

Distribution is blocked: read `LICENSE-GATE.md` first.

## Build and test

Needs JDK 25 and Maven 3.9.2 or later.

```powershell
$env:JAVA_HOME = "$env:USERPROFILE\.jdks\jdk-25.0.5.1+2"
$env:Path = "$env:JAVA_HOME\bin;$env:Path"
mvn -B verify
```

`mvn verify` runs the unit tests, builds `target/lockwell-worker.jar` (shaded,
with merged `META-INF/services` files) and then runs the end-to-end tests (`*IT.java`), which
start that jar as a child process and talk the protocol over pipes.
`independent.IndependentRecoveryIT` reopens a worker-made vault with upstream APIs only.

Every `mvn` in this folder checks each Maven artifact against its SHA-256 in
`.mvn/checksums/checksums.sha256`, because `.mvn/maven.config` holds the options for it. A file
with another hash, or one that isn't listed, fails the build. `scripts\build-worker.ps1` and
`bash scripts/build-worker.sh` (what CI runs) from the repository root run `mvn -B -ntp verify` with
the newest JDK 25 they find, and check that both files are there. They compile into
`target/script-classes`, so nothing an editor put in `target/classes` gets into the jar. After a
version change,
`bash scripts/build-worker.sh --update-pins` adds the new hashes
([docs/dev-setup.md](../../docs/dev-setup.md), section 2b).

## Layout

| Class | Role |
| --- | --- |
| `Main` | Entry point. Keeps a private handle on stdout and points `System.out` at stderr. |
| `Hardening` | Keeps the worker's memory out of crash dumps: no core file, and on Linux not dumpable. On Windows, has it ended after the programs and the controller at shutdown. |
| `Worker` | Reader thread plus one executor thread. Answers `cancel` at once. Cleans up on EOF. |
| `LineReader` | `\n` framing with a hard 1 MiB limit. Wipes consumed bytes. |
| `RequestParser`, `Request` | Strict Jackson streaming parse. Passwords copied out as `char[]`. |
| `Passwords` | Structural checks, NFC normalisation, wiping. |
| `MasterkeyFiles` | KDF bounds check before any scrypt, then cryptolib load, persist and rewrap. |
| `VaultOps` | `initialize`, `authenticate`, `rewrapStage`, `rewrapCommit`, `rewrapFinish`, `rewrapAbort`, and the spare copy of the key file. |
| `TreeOps` | No-follow, no-replace tree copy and listing with SHA-256, progress and cancel. Can skip damaged entries. Also the one-file copy. |
| `VaultAudit`, `StoredSizes` | `auditVault`: counts the storage, so nothing a listing leaves out goes unnoticed. The sizes an encrypted file can have. |
| `FileOps` | `importFile` and `exportFile`: one regular file in or out, never following a link, never overwriting. |
| `Metadata` | `writeMetadata` and `readMetadata` under `.lockwell/`: the strict JSON rule, atomic replace, bounded read. |
| `VaultPaths` | The grammar of vault paths in requests, and folder checks that never follow a link. |
| `Names` | Cross-platform name rules, same as `lockwell_storage::names`. |
| `NameGuard` | Refuses new names on a mount that remove protection couldn't restore, with a lock per folder. |
| `MountProviders`, `MountOps` | Allowlisted local mount providers, graceful unmount only. |
| `CountingFileSystem`, `CountingChannels`, `OpenHandles` | The view of the vault that is mounted. Counts open files, so `unmount` refuses while a program has one open. With a mount `root` it's confined to that folder and never follows a link. |
| `Errors` | Exception to error code mapping with fixed, secret-free messages. |

## Behaviour details

Every behaviour the Rust client relies on is part of `docs/engine-worker-protocol.md`:
malformed request handling (section 2), password limits, portable names and reparse points
(section 3), the order of the `importTree` checks, `INVALID_SELECTION` for a missing parent,
forced writes, the rewrap retry, backup and abort rules, the volume name rule, the mount root
and what can't be reached through it, `unmount` of a handle that isn't mounted, how open files
block an unmount, the single file copies and the metadata rules (section 4), and what the
client checks itself (section 6). Change the document and both sides together.

`MountIT` really mounts synthetic test vaults (a whole vault, and a protected file's vault with
`root: "content"`) when a local mount provider (WinFsp, macFUSE or FUSE) is installed, and
skips otherwise. Set `LOCKWELL_EXPECT_MOUNT=1` to make a missing
provider fail it.

`crates/engine-api/tests/real_worker.rs` checks the Rust client against this jar. Run it from
the repository root after `mvn -B verify`:

```powershell
$env:LOCKWELL_JAVA = "$env:USERPROFILE\.jdks\jdk-25.0.5.1+2\bin\java.exe"
$env:LOCKWELL_WORKER_JAR = "$PWD\engine\cryptomator-worker\target\lockwell-worker.jar"
$env:LOCKWELL_REQUIRE_WORKER = "1"
cargo test -p lockwell-engine-api --features mock
```