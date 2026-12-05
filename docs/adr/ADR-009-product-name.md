# ADR-009: Product name

- **Status:** Accepted (2026-12-04, by the product owner)
- **Date:** 2026-12-04
- **Replaces:** the working name "FolderLock"
- **Related:** [ADR-001](ADR-001-package-launcher-and-ux.md) (final name and launcher
  extensions after a collision check), [ADR-002](ADR-002-engine-and-licence.md) (no
  upstream branding)

## Context

The product was built under the working name "FolderLock". 2 problems came up before the
first release:

- It clashed with "Folder Lock", a paid Windows app from NewSoftwares that does the same
  job. Users would confuse the 2, and the paid app's owner could object.
- It was too narrow. Single files can be locked too (plan section 10), so a name about
  folders no longer fits.

Nothing has been released and no real user data exists, so a rename costs only
engineering time. No migration code is needed.

## Decision

The product is called **Lockwell**. Every name below changed in 1 pass on 2026-12-04.

| Old | New |
| --- | --- |
| FolderLock (product name in text, UI, titles, docs) | Lockwell |
| Crates `folderlock-core`, `-storage`, `-descriptor`, `-coordinator`, `-engine-api`, `-operations`, `-platform`, `-controller`, `-launcher`, `-desktop` and `folderlock_*` Rust paths | `lockwell-*` and `lockwell_*` |
| Binaries `folderlock.exe` and `folderlock-desktop.exe` | `lockwell.exe` and `lockwell-desktop.exe` |
| Launcher extensions `.flockdir` and `.flockfile` | `.lwfolder` and `.lwfile` |
| Reserved data folder `.folderlock-data` | `.lockwell-data` |
| Sibling and temp infixes `.folderlock-retired-`, `.folderlock-restoring-`, `.folderlock-tmp-`, `.folderlock-probe-` | `.lockwell-retired-`, `.lockwell-restoring-`, `.lockwell-tmp-`, `.lockwell-probe-` |
| Password change key files `masterkey.cryptomator.flock-new-` and `.flock-old-` | `masterkey.cryptomator.lockwell-new-` and `.lockwell-old-` |
| Descriptor `"magic": "FolderLock"` | `"magic": "Lockwell"` |
| Registry ProgIDs `FolderLock.ProtectedFolder` and `FolderLock.ProtectedFile`, verbs `FolderLock.Lock`, `FolderLock.LockFile`, `FolderLock.LockNow`, `FolderLock.ChangePassword`, `FolderLock.RemoveProtection` | `Lockwell.ProtectedFolder`, `Lockwell.ProtectedFile`, `Lockwell.Lock`, `Lockwell.LockFile`, `Lockwell.LockNow`, `Lockwell.ChangePassword`, `Lockwell.RemoveProtection` |
| MIME types `application/x-folderlock-dir` and `application/x-folderlock-file`, Linux desktop file, macOS UTIs | `application/x-lockwell-folder` and `application/x-lockwell-file`, `lockwell.desktop`, `app.lockwell.*` UTIs |
| App data folders `%LOCALAPPDATA%\FolderLock`, `~/Library/Application Support/FolderLock`, `$XDG_*/folderlock`, and log names | `Lockwell` and `lockwell` |
| Named pipe `folderlock-<hash>` and socket names | `lockwell-<hash>` |
| Environment variables `FOLDERLOCK_HOME`, `FOLDERLOCK_JAVA`, `FOLDERLOCK_WORKER_JAR`, `FOLDERLOCK_REQUIRE_WORKER`, `FOLDERLOCK_EXPECT_MOUNT`, `FOLDERLOCK_DEBUG_CRASH_AT`, `FOLDERLOCK_PLAYWRIGHT_CHANNEL` and every other `FOLDERLOCK_*` | `LOCKWELL_*` with the same suffix |
| Java groupId `dev.folderlock`, package `dev.folderlock.worker`, artifactId `folderlock-cryptomator-worker`, jar `target/folderlock-cryptomator-worker.jar`, JVM property `folderlock.mount.allowFuseT` | `dev.lockwell`, `dev.lockwell.worker`, `lockwell-worker`, `target/lockwell-worker.jar`, `lockwell.mount.allowFuseT` |
| Tauri productName and identifier `app.folderlock.desktop`, window titles | `Lockwell` and `app.lockwell.desktop` |
| Mount volume label `FolderLock` | `Lockwell`, from 1 constant (`lockwell_operations::session::VOLUME_NAME`) that the controller uses too |
| npm package `folderlock-desktop` | `lockwell-desktop` |
| e2e and test temp prefixes (`folderlock-e2e-`, `fl-*`) and the dependency-age cache folder | `lockwell-e2e-`, `lw-*` and `lockwell-dep-ages-<user>` |

Unchanged on purpose:

- The engine id `cryptomator-v8`. It names the vault format, not the product.
- The engine folder `engine/cryptomator-worker`. It says what it wraps. Lockwell's own
  product names don't use the word Cryptomator, so the jar is `lockwell-worker.jar`.
- The repository folder name. The spec was renamed separately and stays private, so it
  isn't part of the repository (product owner, 2026-12-05).

## Accepted risk

Lockwell Inc is a US security company with a password manager app and a USPTO
application for LOCKWELL (serial 90979537). The product owner knows this and accepted the
risk for an open-source product. The name search was a first pass, not a trademark
clearance. README and NOTICE say this project isn't affiliated with Lockwell Inc.

If the name has to change again, the table above is the list to work through.

## Consequences

- Launchers, packages, app data and registry entries made by a build from before the
  rename aren't recognised by Lockwell. That's acceptable because nothing was released. A
  developer with old test items should remove them with the old build (or delete them by
  hand) and run `unregister-shell` from the old build before registering the new one.
- `Cargo.lock` changed only in the names of the workspace crates. Every registry package
  and version stayed the same, so the dependency-age downgrades are kept.
- The user-facing name in dialogs, messages, the Explorer menu, the desktop window title
  and the docs is Lockwell.
