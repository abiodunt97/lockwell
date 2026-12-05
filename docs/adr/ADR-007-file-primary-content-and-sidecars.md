# ADR-007: Protected file primary content and sidecars

- **Status:** Proposed
- **Date:** 2026-12-04
- **Plan sections:** 1.2, 10, 13 (WP7), 14.1 (AC-21 to AC-24)

## Context

Users also want to protect single files, each with its own password. A protected file
should open in its normal app on double-click. Editors don't behave alike: many save
through a temporary file and a rename, some create sidecar or backup files, and an
editor's process may stay alive after a document closes or may hand the document to an
already running process.

## Decision (as proposed by the plan)

- `Passport.pdf` becomes `Passport.pdf.lwfile` with its own UUID-backed vault and its
  own password. No shared vault that would unlock other protected files.
- The vault holds exactly 1 primary regular file at first, plus an encrypted, versioned
  app metadata record that identifies it.
- The metadata record lives in a reserved namespace outside the user-facing content root
  of the mount. Whether the mount can hide such a namespace has to be prototyped in WP0.
  If it can't, an equally safe way to pick the primary file must be chosen and documented
  before WP7.
- The decrypted target must be a regular file inside that root. Links or ambiguity are
  refused.
- The original file name is kept inside the encrypted storage, never in the launcher. The
  launcher name can reveal it, so a neutral display name is allowed.
- Unlock mounts the vault and opens the primary file with the OS default app, without
  making a plaintext copy elsewhere. Dangerous file types aren't run automatically where
  the OS would normally ask.
- Lock only after handles are closed and writes are committed. The controller never
  assumes a file is closed because the launched process exited.
- Editor sidecar and backup files in the mount are preserved or handled explicitly under
  a preservation policy. Never silently deleted.
- Save As outside the mount creates plaintext and the UI says so.
- Permanent restore uses the authenticated internal file name or the user's choice.
- No protected files inside protected folders in v1.
- Same conversion and recovery rules as folders (ADR-006). Same engine format (ADR-002).

## Consequences

- Each protected file is a full package with its own vault, so many small protected files
  cost more space and more claims than 1 protected folder.
- Editor behaviour has to be tested app by app (AC-22).
- Both files and folders are required for the full initial release. A folder-only build
  is an engineering preview and must be labelled that way.
- Status today (2026-12-05): built for Windows on a local disk, while this ADR stays
  Proposed. The vault holds `content/<name>` and a strict `.lockwell/item.json` record
  ([package-format-v1.md](../package-format-v1.md) section 5.2), and a mount shows only
  `content`. The launcher is named after the file. The operations layer accepts a neutral
  name, but the CLI and the desktop app don't offer one yet. Unlock opens the file with
  its default app and never starts a program or a script. Lock refuses while a file is
  open (`OPEN_HANDLES`). Until there's a sidecar policy, every other file found in the
  vault is kept, and restore puts it in `<name>.lockwell-extra-files`. No real editor has
  been tested yet: the e2e suite only simulates a save through a renamed temporary file
  and an editor's `~$` lock file.

## Decision needed from the product owner

- [ ] Sidecar policy: which editor-created files to keep, and what to do with unknown
      ones.
- [ ] Default launcher name for a protected file: keep the original name or suggest a
      neutral one.
- [ ] The list of editors and file types to test (office documents, PDFs, images, text).
- [ ] Whether a folder-only engineering preview may be shown to testers before WP7, and
      how it's labelled.
