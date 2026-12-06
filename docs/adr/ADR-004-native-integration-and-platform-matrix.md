# ADR-004: Native integration and supported platform matrix

- **Status:** Proposed
- **Date:** 2026-12-04
- **Plan sections:** 3.1, 9, 14.2, 16

## Context

The product lives in the file manager: right-click to lock, double-click to unlock. Each
OS offers different, limited extension points, and mounting needs a filesystem driver
that Lockwell doesn't ship itself. No single integration reaches every file manager.

## Decision (as proposed by the plan)

Native shell code stays thin: menu entries, file association and forwarding requests to
the launcher. No encryption, password dialogs, blocking network calls or recursive scans
inside Explorer, Finder or Nautilus.

### Windows (first platform)

- Windows 11 x64 first. Windows on ARM and other versions after driver and build tests.
- `.lwfolder` and `.lwfile` ProgIDs, icon and Open handler registered by the installer.
  Respect user defaults. Never touch the protected `UserChoice` registry values.
- An `IExplorerCommand` COM extension for the Windows 11 context menu, with app identity
  from a package or sparse package. A legacy **Show more options** verb as a fallback.
  No global folder open handler.
- WinFsp through the chosen engine integration, local mode only. Guided signed driver
  installation with user consent.
- Run as the interactive standard user. Mapped drives may be missing in elevated
  sessions.

### macOS

- Apple Silicon and Intel only where the engine and mount driver are verified.
- `UTExportedTypeDeclarations` and `CFBundleDocumentTypes` for regular `.lwfolder` and
  `.lwfile` documents (not package directories in v1).
- A signed Finder Sync extension for menus and badges in registered locations. A Quick
  Action, Services entry or drag-and-drop fallback where Finder Sync doesn't reach.
- macFUSE or FUSE-T, depending on test results. Never tell users to turn off OS security
  as a default.
- Signed, hardened runtime, notarised. Distribution outside the Mac App Store at first.

### Linux

- GNOME and Nautilus on 1 Ubuntu LTS release first.
- Shared MIME type, `.desktop` entry with `MimeType`, icons, defaults through XDG.
- A Nautilus extension or action using a supported binding. Dolphin, Thunar and Nemo
  separately. A launcher fallback for other file managers.
- FUSE with normal user privileges, a private per-user mount, no `allow_other`.
- Native packages (deb) first. AppImage and Flatpak need separate checks.

### All platforms

- The management UI can select a folder when native integration isn't available.
- Prompts are keyboard accessible and screen-reader friendly, with no secrets in window
  titles or accessibility labels.

## Consequences

- Right-click reach differs per OS and per location. Lockwell publishes a supported
  matrix with fallbacks and makes no universal promise.
- Mount drivers are external dependencies with their own licences, installers and OS
  approval steps.
- Each platform needs its own signing, packaging and test effort.
- Status today: Windows has legacy Explorer verbs and file types, registered per user. macOS
  has the 2 document types and a Finder Sync extension in an app bundle built by
  `scripts/bundle-macos.sh`, registered with `lockwell register-shell`. It opens a
  double-clicked item in its unlock prompt, and the extension monitors `/` and hands choices to
  the app as `lockwell://` URLs (tested on macOS 26, ad-hoc signed). Linux has a per-user
  desktop entry, MIME types and a Nautilus script (`lockwell register-shell`). The modern
  Windows menu, a Quick Action, Finder badges, a Nautilus extension and signed packages don't
  exist yet. Tests run on all 3 OSes. Mounting is tested with WinFsp, with FUSE 3 on Linux and
  with macFUSE 5.5 on macOS 26. On macOS 15.4 and later Lockwell mounts through macFUSE's
  FSKit backend, never its kernel extension, with its own adapter for what FSKit needs
  (owners, AppleDouble files). The route tested so far is macFUSE through FSKit.

## Decision needed from the product owner

- [ ] The exact Ubuntu LTS release for the Linux baseline.
- [ ] The macOS versions and CPU types to support, and macFUSE or FUSE-T.
- [ ] Whether Windows on ARM is in the first release.
- [ ] Which Linux file managers beyond Nautilus, and in which order.
- [ ] Windows packaging route for app identity (MSIX or sparse package).
- [x] Driver installation policy: bundled installer, guided download, or user installs it.
      macOS: a guided download (2026-12-06). When an unlock finds no usable macFUSE, the app
      offers to install 1 pinned release. After the user clicks, it downloads it, checks the
      SHA-256, Apple's notarization and the author's signature (team `3T5GSNBU6W`), and
      installs it through macOS's own password prompt. Then it opens System Settings, where
      the user turns on the file system extension, and continues the unlock once it's on.
      Windows (WinFsp) and Linux (FUSE 3) aren't decided yet.
- [ ] Accept that macOS menus only appear in locations registered with Finder Sync.
