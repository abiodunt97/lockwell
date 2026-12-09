# macOS packaging notes

## The app bundle

`scripts/bundle-macos.sh` builds `target/bundle/macos/Lockwell.app` for the Mac it runs on:

```text
Lockwell.app/Contents/
    Info.plist                  CFBundleExecutable lockwell-desktop, the 2 document types
    MacOS/
        lockwell-desktop        the app
        lockwell                the CLI and the controller the app starts
        lockwell-touchid        Touch ID unlock (native/macos-touchid)
    PlugIns/
        LockwellFinder.appex    the Finder right-click entries (native/macos-finder)
    Resources/
        runtime/                a Java runtime made with jlink from JDK 25
        engine/lockwell-worker.jar
        Lockwell.icns, ProtectedFolder.icns, ProtectedFile.icns
```

The runtime and the worker are in `Resources`, not next to the programs: code signing
reserves `Contents/MacOS` for signed code. A release build finds them there
(`WorkerConfig::discover` in `crates/engine-api`), and ignores `LOCKWELL_JAVA` and
`LOCKWELL_WORKER_JAR`.

`Info.plist` gets `CFBundleDocumentTypes`, `UTExportedTypeDeclarations` and the `lockwell`
URL scheme (`CFBundleURLTypes`) from [`Info.plist.fragment.xml`](Info.plist.fragment.xml),
which `crates/platform-api/src/assoc.rs` generates (a test checks that they match). Both
types are regular files that conform to `public.data`, not packages. The document icons
reuse the app icon for now.

## Registration and the Finder right-click entries

```bash
/Applications/Lockwell.app/Contents/MacOS/lockwell register-shell
```

This registers the app with LaunchServices (`lsregister -f`), adds its Finder Sync
extension and turns it on (`pluginkit -a`, then `pluginkit -e use -i app.lockwell.desktop.finder`).
`unregister-shell` turns the extension off and removes both registrations. The user can also
turn the entries off in System Settings, General, Login Items & Extensions.

Finder then shows, for 1 selected item:

| Selection | Entries |
| --- | --- |
| A `.lwfolder` or `.lwfile` item | Unlock, Lock now, Change password…, Remove protection… |
| Any other folder | Lock folder… |
| Any other file | Lock file… |
| An app, a bundle or a document package (`.app`, `.rtfd`, `.pages`) | Nothing |

Nothing is shown for more than 1 item. Finder shows a package as 1 file, so "Lock folder…"
would be wrong there. The extension tells packages by their extension through the system's
type list (`com.apple.package`), without reading the disk. A folder that's a package only
through its bundle bit still gets the entry, and the app's own checks then decide. The labels
and verbs are the Windows Explorer ones.
The extension ([`native/macos-finder`](../../native/macos-finder)) monitors every local
folder (`/`), so the entries appear everywhere, other volumes included (see its README for
why not a narrower set, and what that costs). It runs sandboxed,
reads no files and never sees a password: a choice opens
`lockwell://<verb>?path=<percent-encoded path>`, which the app turns into the same dialog as
`lockwell-desktop <verb> <path>` and checks the same way (threat model T23).

The bundle script runs the menu checks (`native/macos-finder/tests/main.swift`), compiles the
extension with `swiftc` and signs it with its sandbox entitlement before it seals the app.
Tested on macOS 26: the extension is accepted with an ad-hoc signature and Finder starts it,
and each URL the menu sends opens the right dialog.

## Touch ID unlock

Off by default. Settings has "Allow unlocking with Touch ID on this Mac", shown only on a Mac
with a fingerprint and a Secure Enclave. With it on, the unlock dialog offers "Unlock this
item with Touch ID next time". From then on that item's dialog asks for Touch ID straight
away, and the password field stays as the other way in. A dialog that a `lockwell://` URL
opened waits for a click on "Unlock with Touch ID" instead: any program, and a web page once
the browser asked, can send such a URL (threat model T23). Seals are forgotten when the
setting is turned off, also when that happened outside this app and the controller says so.
A controller that doesn't answer only makes the dialog ask for the password this time. A seal
also ends when it no longer opens its item. It keeps the SHA-256 of the item's key file, which
changes with every password change: when the key file differs (the password was changed from
the CLI, by recovery or on another device), the seal is forgotten before Touch ID is asked. A
password the controller refuses forgets its seal, and opening the **Protected items** list
forgets the seals of items no longer in it (a package deleted from the CLI or by recovery).

`lockwell-touchid` ([`native/macos-touchid`](../../native/macos-touchid)) seals the password
with a Secure Enclave key, and the desktop app keeps the sealed copy, with the key file's
digest, in `<data dir>/touch-id/<package ID>.json`, private to the user. The password goes to
the helper and comes back in buffers made in advance and wiped after use. It works with the ad-hoc signature:
the Secure Enclave needs no keychain entitlement, unlike a keychain item with a biometric
lock (tested on macOS 26: that one fails with "A required entitlement isn't present"). Design
and what it weakens: [ADR-005](../../docs/adr/ADR-005-password-and-recovery-threat-model.md),
threat model T24.

## 1 app at a time

A second start of `lockwell-desktop` (the controller starts one for the warning before an
automatic lock, for example) hands its arguments to the running app and quits. Linux uses
Tauri's single-instance plugin. On macOS that plugin uses a socket with a fixed name in the
shared `/tmp`, which another account could create first and so receive every item path, and on
Windows it sends them to the first window with its class name, whoever owns it. So on macOS
and Windows the app uses the controller's transport in Lockwell's private run folder instead
(`apps/desktop/src-tauri/src/single_instance.rs`): `desktop.sock` on macOS, with a stale socket
removed only when it's this user's and nobody answers, and on Windows a pipe with a random
name for the user only, 1 per Windows session. Both sides check that the other runs as this
user (threat model T25). Finder's open requests and `lockwell://` URLs don't start a second
process: they reach the running app as an event.

A request for a dialog that's already open brings it forward. Its page runs again, so it shows
what's true now (Lock now locks an item unlocked since, a newer warning or notice shows), but
only when it's idle: no field to type in, and no operation, request or message box under way.

## File association and opening

macOS learns the types when the app is first opened or copied to `/Applications`. Finder
then opens `.lwfolder` and `.lwfile` items with Lockwell. It sends them as an "open
documents" event, not as arguments. The desktop app handles that event, including on a
cold launch: a double-click shows only the unlock prompt, not the main window too. Tested
on macOS 26 with `open`, which takes the same route as a double-click.

To unregister a development bundle:

```bash
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister \
  -u target/bundle/macos/Lockwell.app
```

## Mounting

Unlocking needs [macFUSE](https://macfuse.github.io/) 5 or later. Without it, `lockwell doctor`
says "No supported mount provider detected" and unlocking fails with `DEPENDENCY_MISSING`.
Locking, password changes and remove protection work without it.

The desktop app sets it up when an unlock needs it (`apps/desktop/src-tauri/src/macfuse.rs`):

1. "Install macFUSE" says what it will do. Nothing happens until the user clicks.
2. It downloads macFUSE 5.5.0 from its GitHub release into a new folder of its own in
   Lockwell's private run folder (1 install runs at a time), and checks the pinned SHA-256 of
   the disk image and of the installer package inside, and Gatekeeper's verdict on that
   package: accepted, notarized, signed by "Developer ID Installer: Benjamin Fleischer
   (3T5GSNBU6W)".
3. macOS asks for an administrator's password. A fixed shell program then runs as root: it
   copies the package into a new folder only root can open (`mktemp -d` in `/private/tmp`),
   checks the copy against the pinned SHA-256 and with `pkgutil --check-signature` (signed
   for distribution with a Developer ID Installer certificate of team 3T5GSNBU6W, notarized),
   installs that same copy with Apple's `installer` and removes the folder. The disk image is
   mounted in a folder the user owns, so without the copy another process of the user could
   swap the package between the checks of step 2 and the install, even for an older macFUSE
   that Apple notarized too. The path reaches the program as an argument, not inside the
   command string (threat model T26).
4. "Turn on macFUSE" opens System Settings at Login Items & Extensions, lists the 3 clicks,
   and continues the unlock once FSKit's list of enabled modules has macFUSE.

The worker treats macFUSE as missing while that list says it's off, so an unlock fails at once
with `DEPENDENCY_MISSING` instead of waiting. The list
(`~/Library/Group Containers/group.com.apple.fskit.settings/enabledModules.plist`) isn't a
documented interface: when it's missing or unreadable, the mount is tried as before.

Moving the pin to a newer macFUSE: wait the usual 14 days, then update `VERSION`, `URL` and
`SHA256` in `macfuse.rs` from the release's `.sha256` file, and `PACKAGE_SHA256` from the
`Install macFUSE.pkg` inside that disk image (`shasum -a 256`). Then run
`cargo test -p lockwell-desktop -- --ignored macfuse_download`. It downloads the release
and runs every check without installing it, the root program's SHA-256 and `pkgutil` checks
included (they pass for 5.5.0). FUSE-T is supported by
the worker only behind an opt-in that's off: it serves mounts through a local network
server (threat model T6).

On macOS 15.4 and later the worker mounts through macFUSE's FSKit backend
(`-o backend=fskit`). Its kernel extension would need the Mac's security lowered in
Recovery on Apple Silicon, which Lockwell never asks for. FSKit needs the macFUSE file
system extension turned on once: System Settings, General, Login Items & Extensions, File
System Extensions, macFUSE. The app walks the user through it (above).

FSKit asks more of a file system than the kernel extension does, so the worker serves
fuse-nio-adapter's file system through its own `MacFuseMount` (which serves the kernel
extension before macOS 15.4 too) and `FskitAdapter` (`engine/cryptomator-worker`). Found with macFUSE 5.5 on macOS 26 and the libfuse debug log:

- Right after it creates a file or folder, FSKit sets the new item's creation time and
  owner. fuse-nio-adapter 7.1.0 with jfuse 0.8.1 handles the creation time. It doesn't offer
  `chown` (a vault keeps no owners), so libfuse answered "Function not implemented" and every
  new file or folder failed, although it had been created. `FskitAdapter` accepts and
  ignores `chown`.
- FSKit ignores `noappledouble`. A vault keeps no extended attributes, so macOS falls back
  to AppleDouble files (`._name`), which would end up in the vault. `FskitAdapter` hides
  `._*` and `.DS_Store` and refuses to create them, as `noappledouble` does with the kernel
  extension. Setting an extended attribute on an unlocked file fails, as it does there.

Every mount also gets an owner-only `umask=0077`. FSKit mounts show `noowners`, so every
account sees itself as the owner, and the mask alone doesn't keep another account out. The
folders above the mount do: Lockwell's folders are `0700`, inside `~/Library`, which is
`0700` too. An administrator can read anything, which is out of scope (threat model,
attacker M). Not yet tested with a second account on the Mac.

Tested on macOS 26 (Apple Silicon, macFUSE 5.5): creating files and folders, a save through a
temporary file and a rename, `cp -p`, `ditto`, deleting and renaming, a lock that's refused
while a file is open, a clean lock, reopening with every change kept, and remove protection
with exactly the expected files. The worker's real-mount tests (`MountIT`) pass too.

## Not done yet

- Developer ID signing with the hardened runtime, and notarisation ([ADR-008](../../docs/adr/ADR-008-distribution-signing-and-updates.md)).
  The script signs ad hoc, which only runs on the Mac that built it.
- A disk image or installer.
- Badges on protected items, and a Quick Action for Macs where the Finder extension is off.
- Universal (Apple Silicon and Intel) builds. The script builds for the Mac it runs on.
