# End-to-end coverage

What `run_e2e.ps1` checks, scenario by scenario, which acceptance criteria (AC) each
scenario covers, and which criteria this suite doesn't run, with the reason. Each run
writes its results to `RESULTS.md` next to this file. That file isn't committed.

Every scenario runs the debug `lockwell.exe` with the real Java worker on a local NTFS
disk on Windows, in a fresh folder under `%TEMP%`, with synthetic data only,
`LOCKWELL_HOME` in that folder and passwords on standard input. Scenarios marked "mount"
need a mount driver (WinFsp). Every `open` runs with `--no-launch`, so no file manager and
no app is ever started.

## Acceptance criteria

The 24 criteria of the implementation plan (section 14.1), 1 line each.

| AC | What it asks |
| --- | --- |
| AC-01 | Lock a folder from the file manager: the prompt opens, a matched password creates the package and the launcher in the same parent, a mismatched one changes nothing. |
| AC-02 | Someone reads the share directly, without Lockwell: no live plaintext original, and no plaintext names or contents in the package. |
| AC-03 | Double-click a locked item: the prompt opens from a cold start, a wrong or cancelled password never mounts, the right one opens the file manager on the mount. |
| AC-04 | Normal file operations on an unlocked item (create, change, rename, move, delete, large files, an editor's atomic save, random writes), then lock, reopen and the same bytes. |
| AC-05 | Interoperability: create, edit and reopen 1 package on an SMB share from Windows, macOS and Linux in several orders, with matching hashes. |
| AC-06 | Password isolation: 2 folders with 2 passwords, and the password of A fails on B. The same password on 2 items still gives independent keys. |
| AC-07 | Lock and session lifecycle: explicit, automatic and session lock, and app exit. After a lock no mount and no worker remain, and the next open asks again. A busy mount reports the failure. |
| AC-08 | Password change: the current password is required, the new one works, the old one is refused, and the ciphertext is unchanged except the key metadata. |
| AC-09 | Remove protection: a verified restore, a destination conflict is never overwritten, and the package is kept until the restore is verified and confirmed. |
| AC-10 | Interrupted operations: at every boundary and fault type the verified copy is kept, and nothing shows Locked too early. |
| AC-11 | Changed original: a change during protection is detected, completion is refused and the copies are kept. |
| AC-12 | Interrupted mounted write: no false committed or locked state, no second writer, and a safe state to recover from. |
| AC-13 | Two clients: at most 1 mount across devices. A crash keeps the claim, and only guided recovery clears it. |
| AC-14 | Missing driver or share: an error that says what to do, no plaintext fallback and no empty replacement vault. |
| AC-15 | Portability and aliases: renaming and moving the launcher and its parent work or fail safely, and managed moves, duplicates, export and restore keep all data. |
| AC-16 | Catalogue loss and uninstall: the data stays intact, a reinstall finds the item again, and recovery with upstream tools works. |
| AC-17 | Tampering and hostile input: bad launchers, path traversal, links, unauthorised IPC, a swapped vault ID and corrupted ciphertext all fail safely. |
| AC-18 | Secrets and caches: no stored passwords or keys, no decrypted cache after a lock, and no secrets in arguments, logs or journals. |
| AC-19 | Recovery key and backup: an explicit export, a restore with documented tools, no automatic escrow, and a damaged package handled on a copy. |
| AC-20 | Native UX and packaging: a clean install, consent for the default handler, the context menu where supported, a cold open, and an uninstall and reinstall that keep user data. |
| AC-21 | Lock a single file from the context menu: the original is cleaned up, a wrong password reveals nothing, the right one opens the default app. Names with spaces and without an extension work. |
| AC-22 | Edit a protected file: an editor's atomic replace, close, lock, reopen and the same bytes. Sidecar files are kept, or there's a clear warning. |
| AC-23 | Independent files and folders: 2 files and a folder with their own passwords and keys. Locking 1 doesn't lock or reveal the others, and a busy file is never shown as locked. |
| AC-24 | The full matrix for files too: password change, restore, backup and import, interruption and interoperability. |

## Scenarios

| Id | What it checks | AC |
| --- | --- | --- |
| a | `protect --delete-original` on a fixture folder. Preflight counts every file and byte, and a mismatched confirmation changes nothing. Then there's 1 launcher and 1 package, the parent holds nothing else, and a byte-level search of `.lockwell-data` finds no fixture name, no content sample and no password. The same search finds them in the plaintext first, as a control. | AC-01, AC-02, AC-18 |
| b | `protect --keep-original`. The original stays as `<name>.lockwell-retired-<id>` and matches the manifest, the output names it and says the folder isn't protected yet, and nothing is pending. After a check restore and deleting that copy, the item is fully protected. | AC-01 |
| c (mount) | A missing or wrong password mounts nothing and leaves no claim or session. The right one mounts the folder at a free drive letter that matches the manifest. Edits through the drive (a changed file, a 3 MiB file, a new folder, a rename, a delete) survive lock and reopen. Lock gives `OPEN_HANDLES` while a file is open and keeps the drive, then works once it's closed. The restore holds every edit. The double-click form ends at once and points to the desktop app. | AC-03, AC-04, AC-07 |
| c (no mount) | Runs only without a mount driver. `open` gives `DEPENDENCY_MISSING` before any password prompt, with or without a password, and leaves no claim and no session. | AC-03 (partial), AC-14 |
| d | `change-password` on the item from a. The current password is required, a mismatched confirmation is refused, only `masterkey.cryptomator` changes, and the old password is refused afterwards. | AC-08 |
| e | `restore --delete-package` on the item from a. A folder already at the destination is never touched (`DESTINATION_EXISTS`). Then the restore matches the manifest, and the launcher, the package and the empty `.lockwell-data` are gone. | AC-09 |
| f01 to f07 | `protect` killed at 7 fault points: before retiring, after retired, after promoted, after published, after cleaning (twice, once with part of the retired copy removed) and before complete. `pending` names the phase, the runbook step recovers, and the end is either the original back at its name or a protected item that restores. A launcher with a pending marker doesn't open. | AC-10 |
| f08 | The controller process is killed (TerminateProcess) while protect copies. No password is in the command line of the controller or the worker, the worker exits by itself, and recovery brings the original back. | AC-10, AC-18 |
| f09 to f11 | `change-password` killed at 3 fault points. The runbook step leaves exactly the key file and its spare copy, and the password the journal phase says is active opens the item. | AC-10, AC-08 |
| f12 to f16 | `restore --delete-package` killed at 5 fault points. Before the publish, recovery rolls the restore back and the package stays. After it, the package deletion finishes only once the restored folder matches the manifest. | AC-10, AC-09 |
| g | 2 folders with the same password get different package IDs, vault IDs, salts and wrapped keys. After 1 changes its password, each password fails on the other item, and each restores with its own. | AC-06 |
| h | Hostile launchers (malformed, oversized, an uppercase or traversal package ID, a folder, a swapped vault ID) and a package folder that's a junction fail with the right error through inspect, open, restore and the double-click form. Nothing is written through the junction, and the same controller answers every request. | AC-17 |
| i | A file changes while protect copies. Protect refuses (`SOURCE_CHANGED` or `VERIFICATION_FAILED`), and the original stays in place with the change. | AC-11 |
| j | A retired file changes before an interrupted cleanup is recovered. Recovery finishes the protect, keeps the changed retired copy and says so. Once that copy is deleted by hand, the item verifies. | AC-11, AC-10 |
| k | An unreadable journal record is listed next to a readable one and never deleted, and the readable one still recovers. | AC-10 |
| l (mount) | The controller is killed while the folder is unlocked. The worker unmounts by itself, the claim stays (`ITEM_BUSY`), `recover-claim --yes` refuses while the claim is less than 3 minutes old and clears it once it's older. Again with a file open: the worker keeps the drive until the file closes, `recover-claim` refuses until the drive is gone, and the file written before the kill is kept. | AC-13, AC-07, AC-12 |
| m | `recover-claim` refuses while an operation is pending (`RECOVERY_REQUIRED`), and finds nothing to clear after the runbook recovery. | AC-13, AC-10 |
| n | The keep-original setting is off by default. On, `protect` without a flag says before the password prompt that the original is kept, and keeps it. Off, it says the original is deleted after verification, and deletes it. Both items restore. | AC-01 |
| p1 | `protect-file --delete-original` on a PDF-like file with spaces in its name and on a file without an extension. Preflight names a file and its size, and a mismatched confirmation changes nothing. Each file becomes 1 `.lwfile` launcher and 1 package, and the parent holds nothing else. A byte-level search of `.lockwell-data` finds neither file's name, its name without the extension, nor 8 samples of its content, after a control run on the plaintext. No password is on disk, a wrong password restores nothing, and both files restore under their own names with the same bytes. | AC-21, AC-02, AC-18 |
| p2 (mount) | `open --no-launch` on a protected file. No password or a wrong one mounts nothing and leaves no claim. The right one mounts a drive that holds only the file and prints its path. An editor-style save (a temporary file renamed over the file with a native rename) and an editor's lock file survive lock and reopen. Lock gives `OPEN_HANDLES` while the file is open, prints no Locked line and keeps the drive, then works once it's closed. After the edit the package still holds no name or content. The restore puts the file back with the saved bytes, and the lock file in the new folder `<name>.lockwell-extra-files`. | AC-21, AC-22, AC-07, AC-24 |
| p2 (no mount) | Runs only without a mount driver. `open --no-launch` on a protected file gives `DEPENDENCY_MISSING` before any password prompt, and the file restores with its bytes. | AC-21 (partial), AC-14 |
| p3 | 2 files and a folder in 1 parent with 3 passwords. They get different package IDs, vault IDs and salts, and each password fails on the 2 other items, which restore nothing. With a mount driver, both files are unlocked at once and each drive shows only its own file. Locking 1 leaves the other unlocked and the folder locked, and a file in use gives `OPEN_HANDLES` and stays unlocked. All 3 restore with their own passwords. | AC-23, AC-06, AC-24 |
| p4 | `change-password` on a protected file. The current password is required, only the key file and its spare copy change, the old password is refused afterwards, and the new one restores the file with its bytes. | AC-24, AC-08 |
| p5 to p8 | `protect-file` killed at 4 fault points: before retiring, after retired, after promoted and after cleaning. `pending` says "Protecting the file … was interrupted", and the runbook step either brings the file back at its name with its bytes or finishes the protection, which then restores. | AC-24, AC-10 |
| p9 (mount) | `restore --delete-package` of a file with another file saved next to it on its drive, killed between publishing the file and publishing the other files. The item doesn't open before recovery. `recover --finish --with-password` publishes the other file to `<name>.lockwell-extra-files`, says where it is, and deletes the package. | AC-24, AC-10, AC-09 |

`-Only` takes these ids, plus `f` for every f scenario and `p` for every p scenario.

## Each criterion here

| AC | Run here | Not run here, and why |
| --- | --- | --- |
| AC-01 | a, b, n | The prompt from the file manager's context menu: it needs Explorer and the desktop app, which the tests never start. That's the manual shell checklist. |
| AC-02 | a, p1, p2 | Reading the package over SMB or on a NAS: this suite uses a local NTFS disk. Recycle bins and snapshots are documented in the threat model, not tested. |
| AC-03 | c | The desktop prompt from a cold start and the file manager opening the drive: the tests never start them. |
| AC-04 | c, p2 | Moves between folders and random writes inside a large file. Any of it over SMB. |
| AC-05 | none | It needs macOS and Linux clients on 1 SMB package, and this suite runs on 1 Windows machine. |
| AC-06 | g, p3 | Nothing left out. |
| AC-07 | c, l, p2, p3 | The lock after sleep, the lock on a locked Windows session (not supported in this build) and app exit. There's no automatic idle lock to test: an item stays unlocked until it's locked. |
| AC-08 | d, f09 to f11, p4 | The new password on macOS and Linux. |
| AC-09 | e, f12 to f16, p9 | A restore over SMB. |
| AC-10 | f01 to f16, j, k, m, p5 to p9 | Fault types other than a killed process (I/O errors, a full disk). The Rust crash matrix in `crates/operations` injects those. Power loss on a NAS. |
| AC-11 | i, j | Nothing left out on a local disk. |
| AC-12 | l | A lost network connection while writing: it needs an SMB share. |
| AC-13 | l, m | A second device: it needs 2 machines on 1 share. |
| AC-14 | c and p2, only on a machine without a mount driver | A missing or unreachable share: it needs SMB. |
| AC-15 | none | Managed move, duplicate and export aren't built yet. |
| AC-16 | none | Catalogue loss and a reinstall aren't scripted here. Recovery with the upstream Cryptomator libraries is tested by the worker's `IndependentRecoveryIT`, not by this suite. |
| AC-17 | h | Unauthorised IPC is tested by the controller's own tests. Corrupted ciphertext isn't tested here. |
| AC-18 | a, f08, p1, and the password search in c, e, g, p2 and p3 | Memory and the page file. |
| AC-19 | none | The recovery key export isn't built yet. |
| AC-20 | none | Install, the default-handler consent, the context menu and uninstall are on the manual shell checklist (`packaging/windows/README.md`). The registry entries are tested in a separate test key by `crates/platform-api`. |
| AC-21 | p1, p2 | The Explorer context menu and the default app opening the file: the tests never start an app (`--no-launch`), and the desktop app's routes are tested with Playwright. |
| AC-22 | p2 | Real editors such as Word or LibreOffice: the save is the same native rename they use, made by a script. |
| AC-23 | p3 | Nothing left out on a local disk. |
| AC-24 | p2, p3, p4, p5 to p9 | Backup and import (not built yet), and files on macOS and Linux or over SMB. |

Not run anywhere in this suite: SMB and NAS storage, macOS, Linux, and a second device.
Those runs need the lab machines and the share described in [README.md](README.md).
