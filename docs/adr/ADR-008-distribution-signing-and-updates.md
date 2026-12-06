# ADR-008: Distribution, signing and update policy

- **Status:** Proposed. Blocked by ADR-002 (licensing).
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
  permanent removal, moving the 2-part object, password changes, metadata leaks, busy
  auto-lock, backups, recovery without the app, uninstall and issue reporting.

### Security review

A security review is required before general availability (release gate 3).

## Consequences

- No build can be distributed until ADR-002 settles the licence route.
- Signing needs certificates and developer accounts per OS.
- Update logic has to coordinate with the controller's session state.

## Decision needed from the product owner

- [ ] Signing identities: Windows code signing (and MSIX or sparse package identity),
      Apple Developer ID with notarisation, Linux package signing keys.
- [ ] Distribution channels per OS (website download, package repositories, stores).
- [ ] Update mechanism and whether updates are automatic, prompted or manual.
- [ ] Whether the Java runtime is bundled and trimmed or required separately.
- [ ] Whether an offline installer is offered.
- [ ] Who runs the security review and when.
