# Windows packaging notes

## The setup program

`scripts/build-installer.ps1` builds `target\installer\Lockwell_<version>_x64-setup.exe`
with Tauri's NSIS bundler (`tauri bundle`, from the `@tauri-apps/cli` dev dependency). The
script generates the bundler's settings in `target\installer\windows\`, so
`tauri.conf.json` keeps `bundle.active` off and development builds don't need the installer
files.

The welcome and finish pages use [sidebar.bmp](sidebar.bmp). Setup and uninstall use
[header.bmp](header.bmp) above the other pages. To regenerate these images and the macOS
backgrounds from the app's chrome artwork, run `scripts\chrome-plates\make.ps1` on Windows.

It installs for all users (`perMachine`, admin rights) in `C:\Program Files\Lockwell`:

```text
lockwell-desktop.exe       the app (mainBinaryName keeps the cargo name: Tauri would
                           otherwise install it as Lockwell.exe, the same file as lockwell.exe)
lockwell.exe               the CLI and controller, a Tauri sidecar
engine\lockwell-worker.jar
engine\lockwell-worker.aot the worker's startup cache, made by scripts\worker_aot.py when
                           Python is on PATH (a Java ahead-of-time cache: the worker starts
                           about half a second sooner, and Java only uses it with the exact
                           runtime and jar it was made from)
runtime\                   Java 25 trimmed with jlink: the modules jdeps finds, plus
                           jdk.charsets for the East Asian ANSI code pages
LICENSE.txt                Lockwell's licence (the repository's LICENSE)
NOTICE.md                  the third-party notices
uninstall.exe
```

and a Start menu entry. Before packaging, the script runs `lockwell.exe doctor` from the
staged folder, which starts the worker on the trimmed runtime.

Lockwell's own steps are in [`installer-hooks.nsh`](installer-hooks.nsh), which Tauri's
installer runs at its 4 hook points:

| When | What |
| --- | --- |
| Before installing | Refuses an install folder outside Program Files, and one whose path isn't ASCII (see below). Then, if Lockwell runs from the install folder (the Restart Manager finds `lockwell.exe` or `runtime\java.exe` in use), asks before it closes the app and stops Lockwell (see below). No stops the install. |
| After installing | If WinFsp is missing (no `InstallDir` in `HKLM\SOFTWARE\WOW6432Node\WinFsp`), asks, then runs the WinFsp 2.2 MSI it carries with `/passive /norestart`. Then runs `lockwell-desktop.exe register-shell` as the signed-in user. |
| Before uninstalling | Says once that locked items stay locked, that Lockwell or Cryptomator opens them, and that an interrupted operation should be finished first. Cancel stops the uninstall. Then the same check whether Lockwell runs. An update (`/UPDATE`) and a passive run (`/P`) skip the message. |
| After uninstalling | Removes the current user's registration (the keys below) when its `open` command names this install. Not for an update (`/UPDATE`). |

The install folder must be in Program Files. Anywhere else, such as a folder on `D:\`,
another account could usually replace `lockwell.exe` or the worker, which handle every
password. The folder page says so and turns Install off for other folders
(`.onVerifyInstDir`), and a silent run with `/D=` stops. Setting permissions on the folder
instead wouldn't be enough: the folder above it may belong to someone else, and exFAT and
FAT32 disks have no permissions.

To stop Lockwell, the setup program closes the app, which stops an operation the app runs,
and then starts `lockwell.exe shutdown --unattended` as the signed-in user. That locks every
item and keeps what the locks have to say, such as changes that didn't reach storage, as
notices the app shows the next time it opens. A `lockwell.exe` from before that option
answers with exit code 2 and gets `shutdown` instead. The controller refuses while an
operation is still being undone, so the setup program asks again every 10 seconds. After 30
seconds it says what can still hold Lockwell up (an open file, or an operation being undone)
and offers to try again.

The setup program runs as administrator, and Lockwell refuses that, so it starts Lockwell
as the signed-in user with `nsis_tauri_utils::RunAsUser` (Explorer's token). That doesn't
wait. `lockwell-desktop.exe register-shell` and `unregister-shell` do what the CLI commands
do, without a console window, and show a message only when they fail. The uninstaller
can't start Lockwell and wait for it, so it removes the registry keys itself, the same ones
`remove_registry` removes. A silent install (`/S`) answers no to every question: it doesn't
install WinFsp, and it stops when Lockwell is running.

The registration is per user. Other accounts run `lockwell.exe register-shell` once, and
uninstalling leaves their entries in place. When a standard user types an administrator's
password to uninstall, the uninstaller runs as that administrator, so the user's own entries
stay too.

The setup program isn't signed, so SmartScreen warns about it (ADR-008). The plan is free
signing by SignPath Foundation from the release workflow, once it approves Lockwell
([docs/releasing.md](../../docs/releasing.md#windows-signing-with-signpath-planned)).
GitHub's runners run as administrator, so the release workflow builds with `-SkipCheck`:
Lockwell's release build refuses to run there.

## Install location of the runtime and the worker

Install the bundled Java runtime (`runtime\bin\java.exe`) and the engine worker
(`engine\lockwell-worker.jar`) in a folder whose full path uses only ASCII
characters, for example `C:\Program Files\Lockwell`.

Why: `java.exe` reads its own location and its arguments in the Windows ANSI code page, not
in Unicode. Measured with Temurin 25.0.5.1:

- a runtime in a folder whose path has a character outside that code page stops with
  "could not find java.dll",
- a jar path with such a character gives "Unable to access jarfile".

Which characters fail depends on the machine's code page (1252 on Western European
systems, 932 on Japanese ones, and so on). ASCII works with every code page. A per-user
install under `%LOCALAPPDATA%` puts the user name in the path, so it fails for a user name
like `Łukasz` on a 1252 system. Per-user installs need an ASCII install root of their own,
or a per-machine install under `Program Files`.

Lockwell checks both paths against the active code page before it starts the worker
(`WorkerConfig` in `crates/engine-api`). A path that doesn't fit gives `DEPENDENCY_MISSING`
with a message that names the runtime or the worker and asks for an ASCII path, instead of
a Java start failure. The same applies to `LOCKWELL_JAVA` and `LOCKWELL_WORKER_JAR` in
development. With the system-wide UTF-8 code page (65001, the "Beta: Use Unicode UTF-8"
setting) every path works.

The worker gets 30 seconds to answer its first request after it starts. A worker that
doesn't is stopped, and the start fails with `DEPENDENCY_MISSING`.

## Shell registration

Lockwell registers its file types and context menu verbs per user, under
`HKEY_CURRENT_USER\Software\Classes`. That is the per-user part of `HKEY_CLASSES_ROOT`,
so no admin rights are needed and other accounts on the machine aren't affected.

The data comes from `crates/platform-api/src/assoc.rs` (`windows_desktop_registration`). The
`registry` module of the same crate writes it (`apply_registry`) and removes it
(`remove_registry`). After a change it calls `SHChangeNotify(SHCNE_ASSOCCHANGED)` so
Explorer picks up the new icons and verbs without a restart.

The development CLI exposes `lockwell register-shell` and `lockwell unregister-shell`.
Registration enables `.lwfolder` and `.lwfile`, the "Lock folder" verb on folders and
the "Lock file" verb on files. Shell actions open desktop dialogs. The lock dialogs
pre-select what happens to the original from the keep-original setting (delete after
verification unless it's on) and the user can still change it.
`register-shell` (`registry::register_for_current_user`) first removes everything Lockwell
registered before, exactly as `remove_registry` does (see below), and then writes the
values in the next table. So on a machine registered by an older build every verb runs
the desktop app afterwards, and the console verbs are gone. The values are checked
before anything is removed, so a refused registration leaves the old one in place.
Explorer inherits its own environment. It needs either the bundled runtime and worker
beside the launcher or configured worker paths that Explorer can inherit.

### What gets written

All keys are relative to `HKCU\Software\Classes`. `<exe>` is the full desktop path,
always in double quotes, for example `"C:\Program Files\Lockwell\lockwell-desktop.exe"`.

| Key | Value | Data |
| --- | --- | --- |
| `.lwfolder` | (default) | `Lockwell.ProtectedFolder` |
| `.lwfolder` | `Content Type` | `application/x-lockwell-folder` |
| `.lwfolder\OpenWithProgids` | `Lockwell.ProtectedFolder` | empty (`REG_NONE`) |
| `Lockwell.ProtectedFolder` | (default), `FriendlyTypeName` | `Lockwell protected folder` |
| `Lockwell.ProtectedFolder\DefaultIcon` | (default) | `<exe>,0` |
| `Lockwell.ProtectedFolder\shell` | (default) | `open,Lockwell.Open` |
| `Lockwell.ProtectedFolder\shell\open` | (default) | `Unlock` |
| `Lockwell.ProtectedFolder\shell\open\command` | (default) | `<exe> open "%1"` |
| `Lockwell.ProtectedFolder\shell\Lockwell.Open` | (default) | `Open` |
| `Lockwell.ProtectedFolder\shell\Lockwell.Open` | `AppliesTo` | `System.ItemPathDisplay:="\|"` until the controller names the unlocked items |
| `Lockwell.ProtectedFolder\shell\Lockwell.Open\command` | (default) | `<exe> open "%1"` |
| `Lockwell.ProtectedFolder\shell\Lockwell.LockNow` | (default) | `Lock` |
| `Lockwell.ProtectedFolder\shell\Lockwell.LockNow` | `AppliesTo` | the same as `Lockwell.Open` |
| `Lockwell.ProtectedFolder\shell\Lockwell.LockNow\command` | (default) | `<exe> lock "%1"` |
| `Lockwell.ProtectedFolder\shell\Lockwell.RemoveProtection` | (default) | `Remove protection` |
| `Lockwell.ProtectedFolder\shell\Lockwell.RemoveProtection\command` | (default) | `<exe> restore "%1"` |
| `Directory\shell\Lockwell.Lock` | (default) | `Lock folder` |
| `Directory\shell\Lockwell.Lock\command` | (default) | `<exe> protect-folder "%1"` |
| `.lwfile` | (default) | `Lockwell.ProtectedFile` |
| `.lwfile` | `Content Type` | `application/x-lockwell-file` |
| `.lwfile\OpenWithProgids` | `Lockwell.ProtectedFile` | empty (`REG_NONE`) |
| `Lockwell.ProtectedFile` | (default), `FriendlyTypeName` | `Lockwell protected file` |
| `Lockwell.ProtectedFile\DefaultIcon` | (default) | `<exe>,0` |
| `Lockwell.ProtectedFile\shell` | (default) | `open,Lockwell.Open` |
| `Lockwell.ProtectedFile\shell\open` | (default) | `Unlock` |
| `Lockwell.ProtectedFile\shell\open\command` | (default) | `<exe> open "%1"` |
| `Lockwell.ProtectedFile\shell\Lockwell.Open` | (default) | `Open` |
| `Lockwell.ProtectedFile\shell\Lockwell.Open` | `AppliesTo` | `System.ItemPathDisplay:="\|"` until the controller names the unlocked items |
| `Lockwell.ProtectedFile\shell\Lockwell.Open\command` | (default) | `<exe> open "%1"` |
| `Lockwell.ProtectedFile\shell\Lockwell.LockNow` | (default) | `Lock` |
| `Lockwell.ProtectedFile\shell\Lockwell.LockNow` | `AppliesTo` | the same as `Lockwell.Open` |
| `Lockwell.ProtectedFile\shell\Lockwell.LockNow\command` | (default) | `<exe> lock "%1"` |
| `Lockwell.ProtectedFile\shell\Lockwell.RemoveProtection` | (default) | `Remove protection` |
| `Lockwell.ProtectedFile\shell\Lockwell.RemoveProtection\command` | (default) | `<exe> restore "%1"` |
| `*\shell\Lockwell.LockFile` | (default) | `Lock file` |
| `*\shell\Lockwell.LockFile` | `AppliesTo` | `NOT System.FileExtension:=.lwfolder AND NOT System.FileExtension:=.lwfile` |
| `*\shell\Lockwell.LockFile\command` | (default) | `<exe> protect-file "%1"` |

Every verb has the desktop icon beside it (its `Icon` value is `<exe>,0`) and uses
`MultiSelectModel` (`Single`): it shows for 1 selected item. No label has "…".
"Lock file" has an `AppliesTo` condition (Advanced Query Syntax, Windows 7 and later) that
keeps it off `.lwfolder` and `.lwfile` items, so a protected item only ever shows its own
verbs: "Lock folder" and "Lock file" protect an ordinary item, "Lock" closes an unlocked one.

### Locked and unlocked items

A locked item shows **Unlock** and **Remove protection**. An unlocked item shows **Open**,
**Lock** and **Remove protection**. Open shows the unlocked view, like Unlock does on an
unlocked item. Change password is in the desktop app's main window, not in the menu.

Explorer's verbs are fixed registry entries, so the controller keeps their `AppliesTo`
conditions in step with the unlocked items (`registry::show_unlocked`, called through
`lockwell_platform::menus`): as it starts, after every request, every 5 seconds, and as it
stops, when every item counts as locked again. The condition names each unlocked item's
path, `System.ItemPathDisplay:="<path>" OR …`, which compares without case. Unlock gets
`NOT (…)` of it, and no condition when nothing is unlocked. Explorer reads the conditions
each time it opens a menu, so nothing needs a restart. A controller that `LOCKWELL_HOME`
moved, a test's for example, never changes them.

Open is there because Explorer always makes 1 shown verb the double-click action: the first
in the `shell` key's list (`open,Lockwell.Open`) that the item gets. Without Open, hiding
Unlock on an unlocked item would make Lock its double-click action. The conditions change
in an order that gives every item Unlock or Open at every moment. A registration from an
older build, without `Lockwell.Open`, is never changed: its items keep every verb.

Older builds also registered `Lockwell.ChangePassword`. Registering removes it with the rest
of the ProgID.

Unlocking a `.lwfile` opens the protected file with its default app from the unlocked
drive. A program or script is never started: the unlocked folder opens instead, with a
message that says why.

When **Lock** (the verb, or **Lock now** in the desktop app's list of protected items)
has locked the item, a Windows message box titled Lockwell says "<name> is locked." with
1 OK button, for a folder and for a file. The lock window closes after OK. The lock
after sleep has no window, so it shows no message.

### Rules the registration follows

- `UserChoice` is never written or deleted. Windows protects it, and the user's choice
  of default app always wins. The `OpenWithProgids` entries only offer Lockwell in
  the Open with list.
- No global folder open handler is registered. Double-clicking an ordinary folder still
  opens it in Explorer.
- Every command is the quoted launcher path, one subcommand and `"%1"`. Paths are never
  built into a shell command string. The registration refuses a launcher path that
  isn't an absolute drive or UNC path, doesn't end in `.exe`, or contains a double
  quote, a percent sign or a control character, because the shell would expand `%1`
  and friends inside the path.
- The launcher validates every path it gets from the shell again. It never trusts
  the path, the extension or the file's content.

### Removing the registration

`remove_registry` deletes the 2 ProgIDs and the 2 verb keys
(`Directory\shell\Lockwell.Lock` and `*\shell\Lockwell.LockFile`) with everything
inside them. In `.lwfolder` and `.lwfile` it removes only Lockwell's own values
(the default value and `Content Type` when they still hold Lockwell's data, and the
`OpenWithProgids` entry). It deletes an extension key only when nothing else is left in
it. Shared parents such as `Directory\shell` are never deleted. Protected data is never
touched by uninstalling.

### Tests

Tests never write to the real `HKCU\Software\Classes`. They use a throwaway root named
`HKCU\Software\Lockwell-Test-<random>` and delete it afterwards. The registry code
refuses any root other than `Software\Classes` and these test roots.

### The modern context menu needs a sparse package (WP4)

The verbs above are legacy verbs. On Windows 11 they appear under
**Show more options**, not in the compact menu. The compact Windows 11 menu only shows
commands from an `IExplorerCommand` COM handler that belongs to an app with package
identity. For a desktop app that means a sparse package (an MSIX package with an
external location) that declares the handler and is signed.

That work belongs to WP4 (`native/windows-shell`): the `IExplorerCommand` DLL, the
sparse package manifest, signing, and installer steps to register and remove the
package. Until then the legacy verbs are the supported fallback, as the plan allows
during development or when modern packaging isn't available.

### Icons

The desktop app (`lockwell-desktop.exe`) has 1 icon resource, the app icon at index 0, and
Explorer uses it for `.lwfolder` and `.lwfile` documents and for both verbs. So protected
folders and protected files look the same. Giving them their own icons needs:

1. 2 icon files, for example `apps/desktop/src-tauri/icons/protected-folder.ico` and
   `protected-file.ico` (16, 24, 32, 48 and 256 pixel images each).
2. Either icon resources at indexes 1 and 2 of `lockwell-desktop.exe` (a resource script
   compiled in its `build.rs`, which Tauri's own resource step doesn't offer), or the 2
   `.ico` files installed next to the program.
3. `DefaultIcon` of `Lockwell.ProtectedFolder` and `Lockwell.ProtectedFile` pointing at
   them (`windows_desktop_registration` in `crates/platform-api/src/assoc.rs`, which now
   writes `<exe>,0` for both): `<exe>,1` and `<exe>,2`, or the `.ico` paths.

The console registration (`windows_registration`) already names indexes 1 and 2 of
`lockwell.exe`, but that program has no icon resources either.
