# Lockwell for developers

The project status, test results, repository layout, build steps and the full reference
for the `lockwell` command-line tool. The user guide is the [README](../README.md).

> **Don't use Lockwell with real data.** This is an unfinished engineering build. It
> encrypts files and deletes originals, so a bug can lose data. Use synthetic test data
> only, and keep backups of anything that matters.

## Status

**Windows engineering build for disposable folders and files.**

- The CLI and per-user controller implement folder and single-file conversion, unlock and
  lock through a WinFsp drive, password changes, verified plaintext restore, and local
  journal recovery.
- Single files (plan section 10): `protect-file` turns `Passport.pdf` into
  `Passport.pdf.lwfile`, with its own vault and password. Unlocking it mounts a drive that
  shows only that file, and `open` starts the file's default app, never a program or a
  script. Restore brings the file back under its name, and anything else saved next to it
  goes to a new `<name>.lockwell-extra-files` folder.
- After the encrypted copy is verified, the original is deleted by default, for folders
  and files ([ADR-010](adr/ADR-010-original-cleanup-default.md)). Keeping it is a
  setting with a warning, off by default.
- The Windows desktop app adds password dialogs for folders and files, conversion
  progress, recovery, item management and settings. Its Explorer verbs launch the same
  dialogs.
- Tests (2026-12-05): `cargo test --workspace --all-features --locked` with the real
  Java worker and WinFsp gives **748 passed, 0 failed, 1 ignored**, with clippy
  (`-D warnings`) and `cargo fmt --check` clean. The Java worker has its own 126 unit and
  26 integration tests, including a real WinFsp mount test (2 of them skip on a machine
  with WinFsp and without symlink rights). The desktop app has 11 Vitest and 18
  Playwright tests.
  The real-worker tests only run when the worker paths are set (see [Building](#building)),
  and skip otherwise unless `LOCKWELL_REQUIRE_WORKER=1`. The `lockwell` CLI has tests
  in `apps/launcher/tests`. The conversion workflows have a crash matrix that injects a
  crash and a network failure at every fault point.
- End to end: [`tests/e2e/run_e2e.ps1`](../tests/e2e/run_e2e.ps1) drives the real CLI and the
  real worker on synthetic data in `%TEMP%`. The latest full run (2026-12-05) passed
  **38 of 38 scenarios** in about 22 minutes, including real unlock, edit and lock
  through a WinFsp drive, protected files (AC-21 to AC-24), a refused lock while a file is
  open, guided stale-claim recovery, and 21 killed-process recoveries that follow the
  recovery runbook. [tests/e2e/COVERAGE.md](../tests/e2e/COVERAGE.md) maps them to the plan's
  acceptance criteria. Each run writes its machine, versions and timings to
  `tests/e2e/RESULTS.md`, which isn't committed.
- `open` needs a mount driver (WinFsp on Windows). Without one it reports
  `DEPENDENCY_MISSING`. Real mounting has only been tested on Windows 11 with WinFsp 2.2,
  on a local disk.
- macOS and Linux (2026-12-05): the full Rust suite with the real worker, the worker's own
  tests, clippy and fmt pass on macOS 26 (Apple Silicon, no mount driver) and on Ubuntu 24.04
  (arm64, in a container with FUSE 3 and no locale set). On Linux that includes real FUSE
  mounts, and a run of the CLI that checks mount privacy (another account and root are
  refused) and the recovery after a killed worker. On macOS the app bundle opens a
  double-clicked `.lwfolder` in its unlock prompt, and with macFUSE 5.5 (FSKit) the real
  mount tests pass and a round trip of creating, editing, copying, renaming and deleting
  files through an unlocked item works.
- Not tested yet: SMB shares and a second device, reboots, a full disk, denied writes,
  real Explorer and Nautilus activation and default apps, and mount privacy on macOS with a
  second account.
- OS session-lock events and NAS validation are open.
- Open items found in testing (details in [docs/limitations.md](limitations.md)):
  - Restore doesn't bring back the read-only state of a file. The vault can't keep it
    safely, so protecting a folder now warns about every read-only file instead.
  - On Windows the Java runtime and the worker must be installed in a folder whose path
    uses only ASCII characters. Lockwell checks that before it starts the engine and
    stops with `DEPENDENCY_MISSING` (see
    [packaging/windows/README.md](../packaging/windows/README.md)).
  - On a Linux CIFS mount, alternate data streams aren't visible, so they're dropped
    without a warning.
  - On macOS SMB, protection may be refused when the server doesn't support a no-replace
    rename (`renamex_np` with `RENAME_EXCL`). That fails closed. Not tested on a real share.
  - On a Lockwell drive, a Java program's `Files.move` with `REPLACE_EXISTING` does
    nothing and reports success, because the mount layer (fuse-nio-adapter 7.1.0) gives
    every file the same file index. Native renames, as most programs use, work.
  - 2 controllers (2 Windows users, or 2 `LOCKWELL_HOME` values) can pick the same free
    drive letter at the same moment. The second unlock then fails and keeps its claim,
    so the item needs `recover-claim` before it opens again.
- Licence: open source under AGPL-3.0-or-later (decided 2026-12-04). Releases wait for the
  remaining checklist in [docs/licensing-gate.md](licensing-gate.md): an SBOM, complete
  notices and a published source for every release. See [NOTICE.md](../NOTICE.md).
- No security review has taken place.

Lockwell was built from a private implementation plan that isn't published. References
such as "plan 6.2" in the docs and code point to its sections. The work-package exit
criteria and release gates still need platform and hardware evidence.

### Handoff checklist (plan section 17)

| Item | State |
| --- | --- |
| Review the spec, record accepted trade-offs | Open. 10 ADRs in [docs/adr/](adr/README.md): ADR-009 and ADR-010 Accepted, ADR-002 Accepted for the licence route, the others Proposed |
| Create ADRs, pin versions, settle licensing | ADRs drafted. Rust toolchain and worker dependencies pinned. Licence route decided (AGPL-3.0-or-later), the release checklist is open |
| 3-OS SMB proof of concept with file association and prompt | Open |
| Prove interoperable encryption, writable mount, safe close, password change, independent recovery | Windows local disk: writable WinFsp mount, safe close and password change pass end to end, and the worker reopens a vault with the upstream libraries only. Recovery with the Cryptomator desktop app and the other OSes are open |
| Repo structure, test fixtures, CI per OS | Repository, fixture generator and 3-OS CI configuration exist |
| Descriptor validation, storage capabilities, engine protocol, coordination, state machine | Implemented for the folder and file workflows. Platform and storage matrix open |
| Journaled conversion with verification and cleanup, fault-tested | Windows local conversion of folders and files, the crash matrix (every fault point) and 21 killed-process recoveries pass. SMB open |
| Unlock, lock, auto-lock, remove protection, password change | Controller and CLI implemented for folders and files. Real WinFsp unlock, edit and lock pass on Windows. OS session-event validation open |
| Native menus, file association, prompt, management settings | Windows legacy Explorer verbs for `.lwfolder` and `.lwfile`, desktop dialogs and settings implemented. Real Explorer activation and signed modern menu work are open |
| Managed move, export, restore, orphan recovery | Open |
| File protection slice | Implemented on Windows local disk: protect, open, lock, password change, restore with extra files and recovery. AC-21 to AC-24 pass in the CLI suite. The Explorer and default-app steps aren't run in tests. SMB, macOS and Linux open |
| Real UGREEN SMB and Tailscale validation, security review, profiling, signed packages | Open |
| Deliver source, build instructions, test results, installers, SBOM and licences, format spec, recovery runbook | Build instructions, format spec and runbook exist as drafts. The rest is open |

## How it works

A protected folder has 2 parts in the same parent folder:

```text
Shared/
  Personal.lwfolder            launcher: a small JSON file the OS opens with Lockwell
  .lockwell-data/
    <packageId>/
      vault/                   a standard Cryptomator vault holding the encrypted files
      coordination/            non-secret state that stops 2 devices clashing
```

A protected file `Passport.pdf` has the same 2 parts: the launcher `Passport.pdf.lwfile`
and a package in `.lockwell-data`. When it's unlocked, its drive shows only that file
(see [docs/package-format-v1.md](package-format-v1.md) section 5.2).

A Rust controller runs the workflows and a Java worker does all cryptography through the
upstream Cryptomator libraries. See [docs/architecture.md](architecture.md).

## Repository map

Layout from plan section 12. Rows marked planned have no code yet.

| Path | What it is | Status |
| --- | --- | --- |
| `README.md`, `NOTICE.md` | User guide and third-party notices | |
| `docs/developers.md` | This file | |
| `docs/` | Architecture, threat model, package format, recovery runbook, limitations, error codes, ADRs, developer setup | Draft |
| `apps/launcher/` | `lockwell` binary and cold-start controller client | Development CLI for Windows, macOS and Linux |
| `apps/desktop/` | Tauri 2 desktop client and TypeScript UI | Development build for Windows, macOS and Linux |
| `crates/core/` | Domain types, state machine, errors, secrets, layout | First version done |
| `crates/operations/` | Durable workflows and reconciliation | Protect, unlock and lock, password change, restore and recovery for folders and single files |
| `crates/descriptor/` | Launcher schema and safe path resolution | WP1 |
| `crates/storage/` | Safe file operations on local disks and SMB, capability probe | WP1 |
| `crates/coordinator/` | Exclusive claims and shared operation markers | WP1 |
| `crates/engine-api/` | Rust client for the worker protocol | WP1 |
| `crates/platform-api/` | App directories, mount paths, OS events, opening the file manager | WP1 |
| `crates/controller/` | IPC, session supervisor, catalogue | WP1 and later |
| `engine/cryptomator-worker/` | Java worker around upstream Cryptomator libraries | WP1. AGPLv3 libraries, shipped under Lockwell's AGPL-3.0-or-later |
| `native/macos-touchid/` | Touch ID unlock helper: Secure Enclave sealing and the Touch ID prompt | Built by `scripts/bundle-macos.sh`. Opt-in (ADR-005). The prompt is tested by hand |
| `native/macos-finder/` | Finder Sync extension: Finder's right-click entries | Built by `scripts/bundle-macos.sh`, turned on by `lockwell register-shell`. Accepted by macOS 26 with an ad-hoc signature. No badges yet |
| `native/windows-shell/`, `native/linux-nautilus/` | File manager integrations | Planned. Until then: Explorer verbs in the registry, and a Nautilus script |
| `packaging/windows/`, `packaging/macos/`, `packaging/linux/` | Installers and signing | Notes for each OS. Linux desktop entry and MIME file, per-user registration (`lockwell register-shell`), and a macOS app bundle script (`scripts/bundle-macos.sh`, ad-hoc signed) exist. Installers and release signing planned |
| `tests/fixtures/`, `tests/integration/`, `tests/smb/`, `tests/interoperability/`, `tests/fault-injection/`, `tests/e2e/` | Cross-crate and system tests | `tests/e2e/` holds the end-to-end CLI suite and its coverage map. READMEs, a disposable Samba share setup and a fixture generator test exist. The other suites are planned |
| `scripts/` | Developer tools, such as the synthetic fixture generator | WP1 |
| `.github/workflows/` | CI | Windows, macOS and Linux configuration |

## Building

See [docs/dev-setup.md](dev-setup.md). In short: Rust 1.100.1 through rustup
(pinned by `rust-toolchain.toml`), Temurin JDK 25 and Maven 3.9.9 for the worker.

```powershell
.\scripts\build-worker.ps1
. .\scripts\dev-env.ps1 -RequireWorker
npm --prefix apps/desktop ci
npm --prefix apps/desktop run build
cargo test --workspace --all-features
```

On Windows, run the 2 npm commands (Node 22) before any `cargo build`, `cargo test` or
`cargo clippy` on a fresh checkout. They build `apps/desktop/dist`, which isn't in git, and
compiling the desktop crate fails without it. `--all-features` matches CI and includes the
tests behind the `mock` and `testing` features. Loading `dev-env.ps1` with `-RequireWorker`
sets the worker paths and makes the real-worker tests fail instead of skipping when the
worker can't be found.

### Windows desktop development build

Build the frontend before building or testing the Windows desktop crate. The desktop
executable starts `lockwell.exe` from the same directory when it needs a controller.

```powershell
.\scripts\build-worker.ps1
. .\scripts\dev-env.ps1 -RequireWorker
npm --prefix apps/desktop ci
npm --prefix apps/desktop run build
cargo build -p lockwell-desktop -p lockwell-launcher
.\target\debug\lockwell-desktop.exe
```

Run `npm --prefix apps/desktop test` for frontend logic. The browser suite uses a
mocked command layer. Set `LOCKWELL_PLAYWRIGHT_CHANNEL=msedge` to use installed Edge
(`chrome` for installed Google Chrome, which also works on a Mac whose Playwright browser
download doesn't match the pinned Playwright), then run `npm --prefix apps/desktop run test:ui`. See the [Explorer registration notes](../packaging/windows/README.md).

### Windows development CLI

Run these commands against a synthetic temporary folder.

```powershell
.\scripts\build-worker.ps1
. .\scripts\dev-env.ps1 -RequireWorker
cargo build -p lockwell-launcher
.\target\debug\lockwell.exe doctor
.\target\debug\lockwell.exe preflight "C:\path\to\disposable-folder"
.\target\debug\lockwell.exe protect "C:\path\to\disposable-folder"
.\target\debug\lockwell.exe protect-file "C:\path\to\disposable-file.pdf"
```

`protect-file <file>` protects a single file. Its launcher is `<file name>.lwfile` next to
it, for example `Passport.pdf.lwfile`. `preflight` takes a folder or a file.

After the encrypted copy is verified, `protect` and `protect-file` delete the original by
default ([ADR-010](adr/ADR-010-original-cleanup-default.md)). `--keep-original` keeps
it next to the launcher as `<name>.lockwell-retired-<operationId>`. **The item isn't
protected until that copy is gone.** `--delete-original` deletes it whatever the setting
says. The 2 flags can't be combined. Without either, the keep-original setting decides
(off by default). If that setting can't be read, the command stops with exit code `2`
before it changes anything. The policy that applies is printed before the password
prompt, for example `The original will be deleted after verification. Backups and
snapshots may still contain plaintext.` Deleting doesn't securely wipe the data.

`settings` shows the settings. `--keep-original on|off`, `--idle-timeout <seconds>` and
`--lock-on-session-lock on|off` change them. While keep-original is on, `settings` also
prints the warning that the desktop app shows under that setting:

> Lockwell won't delete the original. It stays unprotected next to the locked copy.
> Anyone who can open it can read your files until you delete it yourself.

`restore` always needs `--acknowledge-plaintext`, because it creates unencrypted files. It
keeps the encrypted package unless you also pass `--delete-package`. A protected file is
restored under its original name (or `--destination-name`). Other files that were saved
next to it while it was unlocked, such as an editor's lock file, go to a new
`<name>.lockwell-extra-files` folder next to it. Nothing is ever replaced.

`open` (and double-clicking a launcher) checks for a mount driver before it asks for the
password. Without one, it stops with `DEPENDENCY_MISSING` and no prompt. A missing driver is
remembered for 30 seconds. With WinFsp installed, `open` mounts the item at a free drive
letter (`V:` first), prints `<session ID>  <drive>` and opens Explorer there. For a
protected file it also prints `File: <path>` and opens the file with its default app.
Programs, scripts, installers and shortcuts never start: Explorer shows the drive instead,
with a notice. `--no-launch` only unlocks and prints, and starts nothing. A wrong password
mounts nothing. `lockwell doctor` shows whether a mount driver was found.

`lock <launcher or session ID>` unmounts gracefully and prints `Locked <name>`. While a
program has a file open on the drive, it stops with `OPEN_HANDLES` (exit code `1`) and the
item stays unlocked. Close the file and run `lock` again. For an item this computer hasn't
unlocked it prints `Error INVALID_SELECTION: This item isn't unlocked on this computer, so
there's nothing to lock.` (exit code `1`). When the item's claim is still held, the details
say so and point to `recover-claim`.

`recover-claim <launcher>` is the guided recovery for a claim that a crash, a killed
controller or a reboot left behind, after which every `open` says `ITEM_BUSY`. It shows the
claim (purpose, creation time, device label if any), then asks for a confirmation that no
other device has the item open (`--yes` answers it). It refuses while this controller has
the item unlocked, while an operation on the item is pending (run `pending` and `recover`
instead), while a Lockwell drive it can't account for is still mounted on this computer,
and when the claim changed since it was shown. Nothing ever clears a claim by itself. See
the [recovery runbook](recovery-runbook.md) section 8.

`change-password` and `restore` first lock the item if this controller has it unlocked. If
files are open in it, they stop with `OPEN_HANDLES` and change nothing. If another device
has it open, they stop with `ITEM_BUSY`.

`pending` lists interrupted operations for `recover`, then any journal file it can't read,
as `Unreadable journal record <path> (<CODE>): <message>`. Those files are never deleted
and need a person to look at them. `pending` still exits with `0` in that case, so scripts
should look for that line. See the [recovery runbook](recovery-runbook.md).

`restore --delete-package` of the last protected item in a folder also removes the empty
`.lockwell-data` folder.

The CLI starts the per-user controller in the background when a command needs it, and
`shutdown` stops it (locking every item first, and refusing while an item stays unlocked
or an operation runs). `shutdown` with no controller running does nothing and succeeds.
The controller also exits by itself after 10 minutes with nothing unlocked, no operation
running and no client connected. It never exits while an item is unlocked. When it's
already handling 32 requests, a new command fails with `ITEM_BUSY`, which is safe to retry.

The controller writes a diagnostic log, `controller.log` (rolled over to
`controller.old.log` at 5 MiB), in the log folder: `%LOCALAPPDATA%\Lockwell\logs` on
Windows, or `logs` under `LOCKWELL_HOME`. It holds error codes and short path tags, never
paths, file names or passwords.

A command that needs a password, run without a console window and without
`--password-stdin`, fails at once with `DEPENDENCY_MISSING`, and its message points to the
Lockwell desktop app (`lockwell-desktop.exe`), which has its own password prompt. For a
graphical prompt, open the document with the desktop app or use the Explorer association.

#### Automation and tests

These flags work before or after the command name:

- `--password-stdin` reads every password from standard input instead of the terminal, 1
  line per password, in the order the prompts would appear (`protect` and
  `protect-file`: password, then confirmation. `change-password`: current, new, confirmation. `recover-password-change`:
  original, replacement. `open`, `restore` and `recover --with-password`: 1 line). An
  `open` of an item that is already unlocked reads no line. Only 1 trailing `\n` or `\r\n`
  is removed. Nothing else is trimmed, so spaces and tabs are part of the password. A
  missing line ends the command with `CANCELLED` before anything changes. A line that
  starts with a UTF-8 byte order mark is refused with a message that says so. PowerShell can add one when it pipes
  text, so set `$OutputEncoding` and `[Console]::InputEncoding` to UTF-8 without one first
  (see the example). Passwords are never taken from arguments or environment variables.
- `--yes` answers the confirmation that programs writing to the folder or file are closed
  (the same as `--acknowledge-quiescence` for `protect` and `protect-file`). Without it or
  that flag, both refuse when standard input isn't a terminal. For `recover-claim` it confirms that no other device
  has the item open. Without it, `recover-claim` refuses when there's no terminal to ask in.

Exit codes: `0` success, `1` error, `2` usage error, `3` the error needs recovery
(`RECOVERY_REQUIRED`, `PLAINTEXT_CLEANUP_INCOMPLETE` or `WRITE_OUTCOME_UNKNOWN`), `4` `lock`
locked the item, but the last changes to some files didn't reach storage (a full disk, a share
that went away while they were saved). An error prints `Error CODE: <user action>` and then
`Details: <message>` on standard error. Exit code `4` prints `Warning: <message>`, which says how
many files, never which.

`LOCKWELL_HOME=<absolute folder>` keeps the catalogue, journals, crash files and the
controller endpoint under that folder, so a test never touches the real profile or its
controller. Every value gets its own controller.

The controller's endpoint lives in the private `run` folder. On macOS and Linux it's the
socket `control.sock`. On Windows the pipe gets a new random name at every start, which the
controller writes to `control.pipe` there, so look for the pipe through that file. Both hold
`control.lock` while they run, so 1 controller runs per folder. The controller starts in a
session of its own (`setsid`) on macOS and Linux, so Ctrl-C in the terminal that started it,
or closing that terminal, doesn't stop it: stop it with `lockwell shutdown`. The macOS
desktop app keeps its own `desktop.sock` there to hand a second start to the first.

```powershell
$env:LOCKWELL_HOME = "$env:TEMP\lockwell-e2e-home"
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
"pass phrase 1`npass phrase 1" | .\target\debug\lockwell.exe protect "C:\path\to\disposable-folder" --yes --password-stdin --delete-original
.\target\debug\lockwell.exe shutdown
```

Crash simulation, debug builds only (it doesn't exist in release builds):
`LOCKWELL_DEBUG_CRASH_AT=<fault point>` makes every workflow of that process end the
process with exit code `86` the moment it reaches that point: a real process death with no
cleanup. Point names are `<kind>:before-<phase>` and `<kind>:after-<phase>` around each
journal phase (for example `protect:after-retired`, `changePassword:before-committed`,
`removeProtection:after-published`), plus `protect:before-create-stage`,
`protect:after-create-stage` and `removeProtection:after-publish-file` (a file restore,
between publishing the file and its extra files). `protect-file` uses the `protect:`
names. See `crates/operations/src/tx.rs` and the `tx.phase(...)`
calls for the full list. The name must match exactly. The controller inherits the
variable when the CLI starts it, but a controller that is already running keeps its old
environment. So run `shutdown` first (or use a fresh `LOCKWELL_HOME`), then set the
variable and run the command. The CLI that loses its controller reports
`WRITE_OUTCOME_UNKNOWN` and exits with `3`. Clear the variable, and the next command starts
a fresh controller where `pending` and `recover` continue. For a controller you start
yourself in the foreground, run `lockwell controller` (a hidden command) with the
variable set and watch for exit code `86`. `recover-password-change` runs in the CLI
process itself and honours the variable there.

## Documentation

| Document | What it covers |
| --- | --- |
| [docs/architecture.md](architecture.md) | Components, processes, data flows, where secrets live |
| [docs/threat-model.md](threat-model.md) | Assets, attackers, trust boundaries, mitigations, residual risks |
| [docs/package-format-v1.md](package-format-v1.md) | Exact on-disk format and what is and isn't encrypted |
| [docs/recovery-runbook.md](recovery-runbook.md) | Getting files back without Lockwell, cleaning up after interruptions |
| [docs/limitations.md](limitations.md) | What Lockwell can't do |
| [docs/error-codes.md](error-codes.md) | Every error code, its user action and retry policy |
| [docs/engine-worker-protocol.md](engine-worker-protocol.md) | Contract between the Rust controller and the Java worker |
| [docs/adr/](adr/README.md) | 10 decisions: ADR-009 and ADR-010 accepted, ADR-002 accepted for the licence route, the others waiting for product owner approval |
| [docs/dev-setup.md](dev-setup.md) | Toolchain, building, testing, environment variables |
| [docs/licensing-gate.md](licensing-gate.md) | The licence decision and what each release needs |

User guides (first use, NAS setup, moving items, backups, uninstall) are planned for the
release work package.

## Licence

Lockwell is free and open source software under the GNU Affero General Public License,
version 3 or any later version (AGPL-3.0-or-later). See [LICENSE](../LICENSE),
[NOTICE.md](../NOTICE.md) for third-party components, and
[ADR-002](adr/ADR-002-engine-and-licence.md) for the decision.
