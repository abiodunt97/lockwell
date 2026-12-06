# Finder right-click entries (macOS)

A Finder Sync extension that adds Lockwell's entries to Finder's right-click menu (plan
section 9.2). It stays thin: it offers the entries and hands the choice to the Lockwell app as
`lockwell://<verb>?path=<percent-encoded path>`. It runs sandboxed, reads no files and never
sees a password.

| File | What it is |
| --- | --- |
| `LockwellMenu.swift` | Which entries a selection gets and the URL each sends. No Finder or AppKit, so it's checked on its own |
| `FinderSync.swift` | The extension class (`LockwellFinderSync`): monitors `/`, builds the menu, opens the URL |
| `LockwellFinder.entitlements` | The App Sandbox, which Finder Sync extensions need |
| `tests/main.swift` | Checks for `LockwellMenu` |

Build: `scripts/bundle-macos.sh` runs the checks, compiles the extension into
`Lockwell.app/Contents/PlugIns/LockwellFinder.appex` and signs it. Run the checks alone with:

```bash
swiftc native/macos-finder/LockwellMenu.swift native/macos-finder/tests/main.swift -o /tmp/menu-checks && /tmp/menu-checks
```

The labels and verbs match the Windows Explorer entries and the desktop app's verbs. A test
in `crates/platform-api/src/assoc.rs` reads `LockwellMenu.swift` and checks that they still
do. The desktop app's `finder_request_route` reads the URLs. See
[packaging/macos/README.md](../../packaging/macos/README.md) for registration.
