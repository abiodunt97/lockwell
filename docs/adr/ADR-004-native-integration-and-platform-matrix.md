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
- Status today: none of the native integrations exist. The WP1 work runs on Windows only.

## Decision needed from the product owner

- [ ] The exact Ubuntu LTS release for the Linux baseline.
- [ ] The macOS versions and CPU types to support, and macFUSE or FUSE-T.
- [ ] Whether Windows on ARM is in the first release.
- [ ] Which Linux file managers beyond Nautilus, and in which order.
- [ ] Windows packaging route for app identity (MSIX or sparse package).
- [ ] Driver installation policy: bundled installer, guided download, or user installs it.
- [ ] Accept that macOS menus only appear in locations registered with Finder Sync.
