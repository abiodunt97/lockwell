# ADR-008: Distribution, signing and update policy

- **Status:** Proposed, partly decided (see "Decisions made" below). ADR-002 (licensing)
  is Accepted.
- **Date:** 2026-12-04
- **Plan sections:** 4.4, 15, 16

## Context

Lockwell ships native code, a Java worker and runtime, shell extensions and file
associations to 3 OSes, and depends on third-party mount drivers. It handles people's
only copies of their files. Users need to trust that a build is genuine, that an update
won't break an open session or a vault, and that uninstalling won't delete their data.

## Decision (as proposed by the plan)

### Builds

- Pinned engine, library, runtime and driver versions. Reproducible release builds per
  supported architecture.
- Signed artefacts and published checksums. Dependency notices, an SBOM and a
  vulnerability scan for every release.
- Tauri sidecars and resources (such as the worker and its runtime) are packaged
  explicitly and tested on clean systems.

### Installer

- Registers the document types and native integration, checks dependencies, gives the
  user a choice and clear instructions.
- Never installs privileged drivers silently or changes security settings. Normal use as
  a standard user. No remote services and no NAS components. On macOS the app can install
  macFUSE, but only after the user clicks Install, through macOS's password prompt, and only
  a pinned release that passes its checks (ADR-004). The user turns on its file system
  extension in System Settings: no app can.

### Updates

- Only when active mounts have closed safely, or after the user defers.
- No automatic engine format migration. Older descriptor versions stay readable, or a
  safe migrator is provided.
- Signed updates are verified. An offline installer where licensing allows.

### Uninstall

- Removes the app, its handlers and extensions, and the local catalogue only if the user
  chooses.
- **Never** deletes protected packages or recovery material.
- Warns about active mounts and pending recovery. Doesn't remove shared drivers other
  apps may use.

### Diagnostics and documentation

- Diagnostics are opt-in: app version, OS, engine and driver versions, redacted error
  codes and times. Paths and IDs are redacted by default and the user can inspect an
  export first. Never contents, inner names, passwords or keys. No telemetry by default.
- User documentation: first use, NAS setup, native integration, lock compared with
  permanent removal, moving the 2-part object, password changes, metadata leaks, a busy
  lock, backups, recovery without the app, uninstall and issue reporting.

### Security review

A security review is required before general availability (release gate 3).

## Consequences

- No build can be distributed until ADR-002 settles the licence route.
- Signing needs certificates and developer accounts per OS.
- Update logic has to coordinate with the controller's session state.

## Decisions made (2026-12-12)

The product owner chose, for the first installers:

- **Java is bundled**, trimmed with jlink to the modules the worker uses. Nobody installs
  Java for Lockwell.
- **WinFsp is included** in the Windows setup program, and installed only when the user
  says yes. A silent install never installs it.
- **Windows installs for all users** in `C:\Program Files\Lockwell`, an ASCII path. The
  File Explorer entries stay per user, written by `register-shell` as the signed-in user.
- **1 installer per OS**: an NSIS setup program on Windows, a `.pkg` on macOS, and a
  self-extracting `.run` on Linux. `scripts/build-installer.ps1` and
  `scripts/build-installer.sh` build them, and the packaging notes for each OS describe them.

Before an installer replaces or removes Lockwell's files, it checks whether Lockwell runs
from them. If it does, it asks, then locks every item and stops Lockwell, or stops itself.

## Decisions made (2026-12-13)

- **Releases come from GitHub Actions.** `.github/workflows/release.yml` builds every
  installer (Windows x64, macOS on Apple silicon and Intel, Linux x86_64 and aarch64) and
  puts them in a draft GitHub release with `SHA256SUMS.txt`, the SBOMs, `LICENSE.txt` and
  `NOTICE.md`. The maintainer publishes the draft by hand. Since 2026-12-15 it runs
  after every merge into `main`, chooses the version and tags the commit it built. A version
  tag pushed by hand starts it too.
  [docs/releasing.md](../releasing.md) has the steps.
- **macOS: Developer ID and notarisation.** The product owner has an Apple Developer Program
  membership. The build scripts sign with the hardened runtime and notarise the package
  when the signing variables are set, and the release workflow sets them from its secrets
  (packaging/macos/README.md, "Signing and notarisation").
- **Windows: SignPath Foundation**, free code signing for open source projects, once it
  approves Lockwell's application. Its certificate names SignPath Foundation as the
  publisher. Until then the setup program isn't signed and SmartScreen warns.
- **Linux: checksums.** `SHA256SUMS.txt` in each release. No package signing key yet.

The licensing gate's checklist ([licensing-gate.md](../licensing-gate.md)) still applies
before a release is published.

## Decision needed from the product owner

- [ ] Signing identities: Windows code signing (and MSIX or sparse package identity),
      Apple Developer ID with notarisation, Linux package signing keys. Partly decided
      (2026-12-13): Apple Developer ID, SignPath Foundation for Windows once approved, and
      checksums for Linux. The sparse package identity for the compact Windows 11 menu
      waits for a Windows certificate.
- [ ] Distribution channels per OS (website download, package repositories, stores).
      Partly decided (2026-12-13): GitHub releases.
- [ ] Update mechanism and whether updates are automatic, prompted or manual.
- [x] Whether the Java runtime is bundled and trimmed or required separately: bundled
      and trimmed (2026-12-12).
- [ ] Whether an offline installer is offered.
- [ ] Who runs the security review and when.
