# Finder right-click entries (macOS)

A Finder Sync extension that adds Lockwell's entries to Finder's right-click menu (plan
section 9.2). It stays thin: it offers the entries and hands the choice to the Lockwell app as
`lockwell://<verb>?path=<percent-encoded path>`. It runs sandboxed, reads only the app's
list of unlocked items (so a locked item offers Unlock and an unlocked one Lock) and never
sees a password.

| File | What it is |
| --- | --- |
| `LockwellMenu.swift` | Which entries a selection gets and the URL each sends. No Finder or AppKit, so it's checked on its own |
| `FinderSync.swift` | The extension class (`LockwellFinderSync`): monitors `/`, builds the menu, opens the URL |
| `LockwellFinder.entitlements` | The App Sandbox, which Finder Sync extensions need, and read access to the list of unlocked items |
| `tests/main.swift` | Checks for `LockwellMenu` |

Build: `scripts/bundle-macos.sh` runs the checks, compiles the extension into
`Lockwell.app/Contents/PlugIns/LockwellFinder.appex` and signs it. Run the checks alone with:

```bash
swiftc native/macos-finder/LockwellMenu.swift native/macos-finder/tests/main.swift -o /tmp/menu-checks && /tmp/menu-checks
```

A folder whose extension makes it a package (an app, a bundle, a document such as `.rtfd`)
gets no entry: Finder shows it as 1 file. `LockwellMenu.isPackage` asks the system's type
list (`UTType`, `com.apple.package`) by name, so the sandboxed extension reads nothing.
Frameworks aren't packages: Finder opens them as folders.

## Why it monitors `/`

Finder asks a Finder Sync extension for menu entries only in the folders it monitors, and
Lockwell's entries belong wherever people keep files. A narrower set, the home folder and
`/Volumes`, was considered and not taken:

- It wouldn't avoid what monitoring `/` risks. Apple's engineers say Finder Sync was made
  for sync apps that claim their own folder, and that when 2 extensions claim the same folder
  Finder picks one, predictably, and the other one's badges and entries don't show there
  ([Apple developer forums](https://developer.apple.com/forums/thread/766680)). The sync
  apps that still use Finder Sync (Nextcloud's classic mode, Synology Drive, MEGA, Seafile,
  older Dropbox) keep their folders in the home folder, which the narrower set monitors too.
  Dropbox, OneDrive, Google Drive, Box and iCloud Drive now use File Provider
  (`~/Library/CloudStorage`), which doesn't collide.
- It would lose folders outside the home folder: `/Users/Shared`, and volumes mounted
  elsewhere than `/Volumes`.

What it costs: in a folder another Finder Sync extension also claims, either that app's
badges and entries or Lockwell's may not show. Not tested with those apps installed, and which one wins isn't
documented. The way out is a Quick Action or Services entry, which doesn't depend on Finder
Sync (packaging/macos/README.md, "Not done yet"). Apple also says some folders Finder shows,
`/Applications` among them, never get Finder Sync entries.

## Matching the other platforms

The labels and verbs match the Windows Explorer entries and the desktop app's verbs. A test
in `crates/platform-api/src/assoc.rs` reads `LockwellMenu.swift` and checks that they still
do. The desktop app's `finder_request_route` reads the URLs. See
[packaging/macos/README.md](../../packaging/macos/README.md) for registration.
