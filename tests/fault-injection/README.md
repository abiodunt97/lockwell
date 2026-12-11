# Fault-injection tests

The crash matrix in `crates/operations/src/crash_matrix.rs` stops protect, remove
protection and password change, for folders and single files, at every fault point below
with both a crash and a network failure, then checks recovery. It runs in CI on Windows,
macOS and Linux. `tests/e2e/run_e2e.ps1` adds 21 killed-process recoveries on Windows. The
remaining storage, mount and fault combinations below (SMB disconnects, a full disk, power
loss) are planned. Run the local workflow tests with `cargo test -p lockwell-operations`.

The point of these tests (plan sections 6, 13 WP2 and 14.2): interrupt every operation
at every point where state changes, then show that Lockwell never loses the only
verified readable copy, never reports a false success, and can always recover or
explain the safe manual step.

## Acceptance rules for every fault case

1. **No verified copy lost.** After the fault and after recovery, the fixture tree
   verifies against its manifest from at least 1 place: the original, the vault (read
   back through the engine) or the restored copy. Checked with
   `make_fixtures.py --verify` (`--names nfc` for trees read back from a vault).
2. **No false status.** The item is never `Locked` (or protection "complete") unless the
   vault verified and the original live path holds no plaintext. A lock never succeeds
   while the mount still exists or writes are in an unknown state.
3. **Exactly the intended paths change.** A snapshot of the parent folder before and
   after (names, sizes, hashes) shows no change outside the item, its launcher and the
   reserved `.lockwell-data` folder.
4. **Recovery is restartable.** Running recovery, then faulting recovery itself, then
   running it again, ends in the same verified state.
5. **Ambiguity stops.** When the outcome can't be proven, the result is
   `RecoveryRequired` with both candidates kept. Nothing is deleted on a guess.
6. **No secrets leak.** Logs, journals, crash files and the shared marker written
   during the fault contain no password, key or decrypted file name (shared with AC-18).

## Fault points

The operations crate exposes scripted faults for tests. Transaction phase transitions
use `<kind>:before-<phase>` and `<kind>:after-<phase>`. The tables below describe the
full planned fault matrix. Worker-side interruption tests kill the worker process or
cancel at the protocol level.

### Protect (plan section 6.2)

| Point | Where |
| --- | --- |
| `protect.after-intent` | Journal intent written, nothing else done. |
| `protect.staging-created` | Staging package folder created, vault not initialised. |
| `protect.vault-initialised` | Vault initialised, nothing copied. |
| `protect.copy-mid-file` | Inside a large file during import (also: between 2 files). |
| `protect.copy-done` | Import finished, not verified. |
| `protect.verify-mid` | During read-back verification. |
| `protect.retire-before-rename` / `protect.retire-after-rename` | Around renaming the original to its retired name. |
| `protect.promote-before` / `protect.promote-after` | Around promoting staging to the final package folder. |
| `protect.descriptor-before` / `protect.descriptor-after` | Around publishing the launcher. |
| `protect.cleanup-mid-tree` | Part of the retired original removed. |
| `protect.finish` | Before the journal and shared marker are cleared. |

### Unlock, lock and password change (sections 6.3, 6.4, 6.6)

| Point | Where |
| --- | --- |
| `unlock.claim-created` | Claim folder created, before authentication. |
| `unlock.mount-ready` | Mount up, before the file manager opens. |
| `lock.unmount-requested` | Unmount sent, result not yet seen. |
| `lock.mid-write` | A large write or editor save in progress on the mount. |
| `rewrap.staged` / `rewrap.committed` / `rewrap.finished` | Between the worker's `rewrapStage`, `rewrapCommit` and `rewrapFinish` steps. |

### Remove protection, move, export (sections 6.5, 8)

| Point | Where |
| --- | --- |
| `restore.export-mid` | Inside `exportTree`. |
| `restore.publish-before` / `restore.publish-after` | Around renaming the restored folder into place. |
| `restore.delete-package-mid` | Part of the package removed after the user confirmed. |
| `move.copy-mid` / `move.commit-before` / `move.retire-source` | Managed move steps. |

## Fault types

| Fault | How | Where it runs |
| --- | --- | --- |
| Controller crash | Hook calls `process::abort` at the point, test restarts and runs recovery. | CI, all OSes |
| Worker crash | Kill the worker process at the point (protocol events give the timing). | CI, all OSes |
| I/O error | Hook returns `EACCES`, `ENOSPC`, `EIO` or a network error from the storage layer. | CI, all OSes |
| Full disk | Small dedicated volume: a RAM disk or loop device (Linux), a small VHD (Windows), a small disk image (macOS). | Lab, or CI where a runner allows it |
| Permission revoked | Remove write or delete rights on the parent between steps. | CI on Linux and macOS, lab on Windows |
| Source changed | Add, change or delete a source file during copy and before retire (AC-11). | CI, all OSes |
| SMB drop | `docker compose pause samba` (hang), `restart` (drop sessions) or a firewall rule, see [../smb/README.md](../smb/README.md). | Lab |
| Power loss | VM hard reset at the point, then boot and recover. | Lab, where feasible |

## Acceptance criteria covered

Status of every row: not started.

| AC | Scenario | Fault-injection part | Status |
| --- | --- | --- | --- |
| AC-10 | Interrupted protect | Every `protect.*` point with every fault type, including reboot, SMB drop and full disk. | not started |
| AC-11 | Changed original | Source changes during copy, before retire and before cleanup. Completion refused, candidates kept. | not started |
| AC-12 | Interrupted mounted write | `lock.mid-write` and `lock.unmount-requested` with SMB drop. No false committed or locked status. | not started |
| AC-13 | Two clients | Crash or disconnect while holding a claim. The claim stays, no timeout takeover. | not started |
| AC-14 | Missing driver or share | Share gone or driver missing at each step. Actionable error, no plaintext fallback, no empty vault created. | not started |
| AC-17 | Tampering and hostile input | Journal, marker or claim files altered between crash and recovery. Treated as hints, never as permission to delete. | not started |
| AC-18 | Secret and cache inspection | After each crash: logs, journals, `hs_err` files and markers hold no secrets or plaintext names. | not started |
| AC-24 | File protection | The same points and faults for `.lwfile` items. | not started |
