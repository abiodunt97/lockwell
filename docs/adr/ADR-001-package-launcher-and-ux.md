# ADR-001: Package, launcher and UX

- **Status:** Proposed
- **Date:** 2026-12-04
- **Plan sections:** 1, 2, 8, 11, 16

## Context

Users want to right-click a folder, lock it with a password, and later double-click it to
get a password prompt. An ordinary directory has no cross-platform double-click handler an
app can register. Explorer, Finder and Linux file managers open folders themselves.
Context menu extensions alone don't solve that. Hooking global mouse events, replacing
the system folder-open verb, filesystem filter drivers or security through shell
customisation are all off the table.

The data has to stay readable on Windows, macOS and Linux with the same password, and
has to be recoverable without Lockwell.

## Decision (as proposed by the plan)

**Option A: a protected-folder object made of a launcher file and a separate encrypted
data directory, opened through a temporary decrypted mount.**

- The launcher is a regular small JSON file with a custom extension: `.lwfolder` for
  folders, `.lwfile` for files. The OS associates the extension with Lockwell and
  shows a locked-folder document icon. It's a document association, not a folder class.
- The encrypted data lives in a reserved sibling directory,
  `.lockwell-data/<packageId>/`, addressed by a UUID and not by the launcher's name. The
  launcher holds no path. See [package-format-v1.md](../package-format-v1.md).
- Per-file encrypted storage (a Cryptomator vault) instead of a single disk image: no huge
  fixed container, streaming, incremental backups, and editing 1 file changes little data.
- Unlocking mounts a decrypted view at a private local location (a free drive letter on
  Windows, a private per-user folder on macOS and Linux) and opens it in the file manager.
- The file manager is the main interface. The management app is secondary: known items,
  password changes, remove protection, lock policy, locate, export, errors.
- Managed actions solve the 2-part problem: **Move protected item**, **Export backup**,
  **Locate backing data**, **Delete protected item** and **Recreate launcher**.
- A password is asked for each locked-to-unlocked transition, not for every double-click
  while an item is unlocked.

## Consequences

- The original folder path stops being a folder. Opening the item goes to a different
  path. Shortcuts into the old path break.
- Moving or copying only the launcher with the OS leaves the data behind. Lockwell must
  detect that (**Backing data not found**) and offer Locate or a guided move. It never
  creates new data or binds to another item silently.
- Copying a launcher within the same parent creates an alias, not a new item.
- Deleting the launcher leaves the data. Lockwell never deletes data because a launcher
  is missing.
- The data directory can be hidden, but other OSes and NAS web interfaces may show it.
- The launcher name is visible metadata. Users can rename it.
- A self-contained editable format isn't part of v1. Replacing this design with a
  monolithic container needs its own ADR covering random I/O and corruption risk.

## Alternatives considered in the plan

- Hooking folder double-clicks or replacing the folder-open verb: rejected, not possible
  in a supported way and unsafe.
- Mounting the decrypted view over the original SMB folder: rejected, it would mix
  plaintext into the share and break for other clients.
- A monolithic disk image: rejected for v1 (fixed size, poor incremental backup, larger
  blast radius on corruption).

## Decision needed from the product owner

- [ ] Accept the Option A representation: a `.lwfolder` file plus a decrypted view at a
      different path. If keeping the exact original directory path is non-negotiable,
      Option A isn't enough and the project should stop here. This is release gate 1.
- [ ] Accept the 2-part object and its move, copy and delete behaviour (plan section 8)
      before UI development starts.
- [x] Choose the final product name and launcher extensions after a collision check.
      Done 2026-12-04: "Lockwell", `.lwfolder` and `.lwfile`, with an accepted name risk
      ([ADR-009](ADR-009-product-name.md)).
- [ ] Decide whether a double-click on an already unlocked item should ask for the
      password again (a separate reauthentication policy).
- [ ] Decide whether `.lockwell-data` is hidden by default on Windows SMB shares, where
      the hidden attribute depends on the server.
- [x] Decide the default lock policy: inactivity timeout (proposed 5 minutes) and lock on
      session lock. Done 2026-12-12: no inactivity timeout. An unlocked item stays
      unlocked until the user locks it. The lock after sleep stays, on by default.
