# End-to-end tests

Windows local integration tests exercise the controller over a named pipe, including
conversion, unlock, a simulated busy mount, lock retry and shutdown. The operations
suite covers conversion, password change and restore with the Java worker. Native and
SMB end-to-end suites are still open, as are the P0 acceptance runs below.

## CLI suite (`run_e2e.ps1`)

`run_e2e.ps1` drives the debug `lockwell.exe` with the real Java worker on a local
disk, in fresh folders under `%TEMP%`, with `LOCKWELL_HOME` set to a temp folder,
fixtures from `scripts/make_fixtures.py`, `--password-stdin` and `--yes`. It covers
protect, inspect, change-password, restore, killed-process recovery at 16 points
(following [the recovery runbook](../../docs/recovery-runbook.md)), password isolation,
hostile launchers, an original that changes during protect or before an interrupted
cleanup is recovered, an unreadable journal record next to a readable one,
`recover-claim` refusing while an operation is pending, and the keep-original setting.
The p scenarios do the same for single files (`protect-file`, `.lwfile` launchers): leak
checks, password change, isolation between 2 files and a folder, restore with the extra
files, and killed-process recovery at 5 more points. It exits non-zero on any failure.
[COVERAGE.md](COVERAGE.md) says what each scenario checks and which AC ids it covers.
Each run writes `RESULTS.md` here (date, machine, versions, result per scenario, paths
shown as `<repo>` and `<temp>`). It isn't committed.

At the start it runs `lockwell doctor`. With a mount driver (WinFsp), scenario c unlocks
for real: a wrong password mounts nothing, the right one mounts the item at a free drive
letter, the drive is checked against the manifest, edits are made through it, and lock,
reopen, a lock refused while a file is open (`OPEN_HANDLES`) and a restore follow. Scenario
l kills the controller while the item is unlocked, checks that the worker unmounts by
itself (and keeps the drive while a file on it is open), that the claim stays
(`ITEM_BUSY`), and that `recover-claim` clears it only once the drive is gone. Without a
mount driver, c checks that `open` gives `DEPENDENCY_MISSING` before any password prompt,
and l is listed as skipped. The file scenarios p2, p3 and p9 mount a protected file the
same way: the drive holds only the file, an editor-style save (a temporary file renamed
over it) and an editor's lock file survive lock and reopen, and the extra files come back
next to the restored file.

Every `open` runs with `--no-launch`: it unlocks and prints the session, the drive and,
for a protected file, the file's path, but starts no file manager and no app.

Mount safety: a scenario mounts only its own synthetic vault in the run's temp folder. Its
`finally` block closes every file the test holds open on the drive, locks the item
(graceful, retried) and waits until the drive letter is gone, also after a failed check.
The drive letters that existed before the run are never read or written, and the run
fails if it leaves a new drive letter or a worker process behind.

```powershell
.\scripts\build-worker.ps1
. .\scripts\dev-env.ps1 -RequireWorker
.\tests\e2e\run_e2e.ps1                 # everything, about 22 minutes
.\tests\e2e\run_e2e.ps1 -Only a,f03 -KeepTemp
.\tests\e2e\run_e2e.ps1 -Only p         # every single-file scenario
```

`e2e_tools.py` holds the helpers it calls: the byte-level leak checks (fixture names and
content, a single file's name and content, passwords), file hashes, a cleanup that handles
long paths and read-only files, `derive-manifest`, which writes the manifest a tree must
match after known edits (sizes and hashes from the edit sources, never from the mounted
drive), and `save-replace`, which saves over a file the way many editors do. The suite
needs no administrator rights. Installing the mount driver does.

End-to-end means the real thing on a real OS: native file manager, file association,
password prompt, real worker, real mount driver, and local or SMB storage. UI
automation alone doesn't count (plan section 14). Every run records the OS version,
mount driver version, engine and worker version, storage (filesystem, or Samba or NAS
firmware version) and network path (local, LAN, Tailscale).

## Planned suites

| Suite | What it does | Runs where |
| --- | --- | --- |
| `e2e/local` | Protect, unlock, edit, lock, reopen, change password and remove protection on a local folder, driven through the controller commands and checked with fixture manifests. | Lab machine per OS with the mount driver installed. Could run on self-hosted CI runners later. |
| `e2e/smb` | The same flows on the disposable Samba share and on the real NAS (drive letter and UNC on Windows, `/Volumes` on macOS, CIFS on Linux). | Lab |
| `e2e/shell` | Native entry points: right-click Lock folder, double-click the launcher from a cold start, the prompt, the file manager opening the mount. Manual checklist first, automated where the OS allows. | Lab, manual |
| `e2e/interop` | AC-05 orders: Windows to macOS to Linux to Windows, and the other orders, same package and password. Uses `tests/interoperability`. | Lab, 3 machines |
| `e2e/files` | The `.lwfile` flows (AC-21 to AC-24) on SMB, with real editors that save by temp file and rename, and from the Explorer context menu. The local CLI part runs in `run_e2e.ps1` (p scenarios). | Lab |

Inputs come from `scripts/make_fixtures.py` (`small` in every run, `medium` and `large`
in lab runs). A flow passes only when the final tree verifies against the manifest
(`--names nfc` for trees read back from a vault) and the state checks in the table
below hold.

## Acceptance criteria checklist (plan section 14.1)

Status values:

- **not started**: no code for this yet.
- **building blocks**: some of the code it needs exists (named in the last column).
  The native acceptance criterion still needs a full run.
- **CLI part passed**: `run_e2e.ps1` passed the part of the criterion that the CLI can
  reach on a local Windows disk, with WinFsp for the mount scenarios. What runs and what
  doesn't is in [COVERAGE.md](COVERAGE.md). The native, shell and SMB parts still need
  their runs.

The **CLI part passed** results come from the Windows run of `run_e2e.ps1` on
2026-12-05, and the building blocks from the repository on that day. Since then the same
workflows pass their Rust and worker tests with real mounts on macOS and Linux
(2026-12-09), but `run_e2e.ps1` hasn't run again, and it runs on Windows only. Update this
table when a suite lands, and link the run evidence.

| AC | Scenario | Pass condition (short) | Suites | Status | Building blocks today |
| --- | --- | --- | --- | --- | --- |
| AC-01 | Lock an empty or populated folder from the file manager | Prompt opens, matched password creates the package and same-parent launcher, mismatched password changes nothing. | shell, local, smb | CLI part passed | Worker `initialize` and `importTree`, `crates/storage` scanner, `crates/engine-api` client |
| AC-02 | Direct SMB or NAS access, uninstalled client | No live original plaintext, no plaintext names or contents in the package. Recycle bins and snapshots documented. | smb | CLI part passed | Engine encrypts names and contents, `crates/storage` no-follow removal |
| AC-03 | Double-click while locked | Prompt from a cold start, wrong or cancelled password never mounts, correct password opens the file manager on the mount. | shell, local | CLI part passed | c: a wrong or missing password mounts nothing, the right one mounts a drive that matches the manifest. The desktop prompt from a cold start still needs its shell run |
| AC-04 | Normal file operations | Read, create, modify, rename, move, delete, nested and empty folders, large files, editor atomic save, random writes, then lock, reopen, verify bytes. | local, smb | CLI part passed | c: change, a 3 MiB file, a new folder, a rename and a delete through the drive, kept across lock, reopen and restore. p2: an editor's atomic save on a protected file. Move and random writes not run yet |
| AC-05 | Interoperability | Create, edit and reopen across Windows, macOS and Linux in several orders on one SMB package. Hashes match. | interop | not started | Fixture generator and manifests |
| AC-06 | Password isolation | 2 folders, 2 passwords: A fails for B. The same password for 2 items still gives independent keys. | local | CLI part passed | Worker `initialize` makes a new masterkey per vault |
| AC-07 | Lock and session lifecycle | Explicit, automatic and session lock, app exit. After success: no mount, no worker, next open prompts. A busy mount reports the failure. | local, shell | CLI part passed | c, l: explicit lock removes the drive, session, claim and worker, a file held open gives `OPEN_HANDLES`. Automatic and session lock not run |
| AC-08 | Password change | Current password required, new one works on every OS, old one rejected, ciphertext unchanged except allowed key metadata. | local, interop | CLI part passed | Journaled rewrap and recovery tested on a Windows local folder |
| AC-09 | Remove protection | Verified restore, destination conflict never overwritten, package kept until verified restore and confirmation. | local, smb | CLI part passed | Windows local restore with retained and deleted ciphertext, verified with the Java worker |
| AC-10 | Interrupted protect | Every boundary and fault type keeps the verified copy. No premature `Locked`. | fault-injection | CLI part passed | Windows local [interruption tests](../fault-injection/README.md) |
| AC-11 | Changed original | Concurrent changes detected, completion refused, candidates kept. | fault-injection | CLI part passed | `crates/storage` inventories for before and after comparison |
| AC-12 | Interrupted mounted write | No false committed or locked status, no competing writer, safe recovery state. | fault-injection, smb | CLI part passed (process death) | l: controller killed with a file open, no false lock, no second writer, the file kept. Disconnects not run |
| AC-13 | Two clients | At most 1 cooperating mount across every OS pair. Crash keeps the claim, guided recovery only. | smb, interop | CLI part passed (1 device) | l, m: a crash keeps the claim (`ITEM_BUSY`), nothing expires, `recover-claim` clears it only after confirmation and refuses while a drive or a pending operation remains. 2 devices not run |
| AC-14 | Missing driver or share | Actionable dependency or network error, no plaintext fallback, no empty replacement vault. | local, smb, fault-injection | CLI part passed | `crates/core` error codes, worker `hello` mount providers, `crates/engine-api` worker discovery |
| AC-15 | Portability and aliases | Same-parent rename works, parent move works when locked, launcher-only move fails safely, managed move, duplicate, export and restore keep all data. | local, smb | not started | None |
| AC-16 | Catalogue loss, uninstall | Data intact, reinstall rediscovers the item, recovery with upstream tools works. | local | not started | None |
| AC-17 | Tampering and hostile input | Bad descriptors, UUID traversal, links, unauthorised IPC, swapped vault ID, corrupted ciphertext all fail safely. | local, smb, fault-injection | CLI part passed | `crates/core` strict IDs, worker KDF bounds, `crates/engine-api` line limits, fixture verifier refuses links |
| AC-18 | Secret and cache inspection | No stored passwords or keys, no decrypted cache after lock, no secrets in arguments, logs or journals. | local, fault-injection | CLI part passed | `crates/core` `Secret` with redacted `Debug`, passwords over worker stdin only |
| AC-19 | Recovery key and backup | Explicit export, restore with documented tools, no automatic escrow, corrupted package handled on a copy. | local | not started | None |
| AC-20 | Native UX and packaging | Clean install, default-handler consent, right-click on supported locations, cold open, uninstall and reinstall keep user data. | shell | building blocks | `crates/platform-api` association registration |
| AC-21 | Lock a single file | Original cleaned up, wrong password reveals nothing, correct one opens the default app. Extensionless names and spaces. | files, shell | CLI part passed | p1, p2: `protect-file --delete-original`, no name or content in the package, a wrong password mounts or restores nothing, `open --no-launch` shows only the file. The context menu and the default app opening need the shell run |
| AC-22 | Edit and replace the primary file | Atomic replace, close, lock, reopen, same bytes. Sidecars kept or a clear warning. | files | CLI part passed | p2: a temporary file renamed over the file and an editor's lock file kept across lock and reopen, the lock file restored to `<name>.lockwell-extra-files`. Real editors not run |
| AC-23 | Independent file and folder passwords | 2 files and a folder: independent keys, locking one doesn't touch the others, a busy file can't show locked. | files | CLI part passed | p3: separate keys and salts, each password refused by the others, locking 1 file leaves the other unlocked, a file in use gives `OPEN_HANDLES` |
| AC-24 | File protection, full matrix | Password change, restore, backup and import, interruption and interop for files too. | files, fault-injection, interop | CLI part passed (password change, restore, interruption) | p2 to p9 on a local disk. Backup and import aren't built, interop not run |
