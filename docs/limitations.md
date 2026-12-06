# Known limitations

Everything the implementation plan says must be documented, in 1 place. Some limits come
from the design and will stay. Others come from the current stage of the project. Each
section says which plan section it comes from.

## 1. Current stage of the project

- Lockwell is an engineering build in progress. Nothing is released. Don't use it on real
  data.
- The test suite runs on Windows 11, macOS 26 (Apple Silicon) and Ubuntu 24.04. Mounting is
  tested with WinFsp on a local Windows disk, with macFUSE 5.5 (FSKit) on macOS 26 and with
  FUSE 3 on Linux (in a container). The Windows Explorer verbs haven't been tested in Explorer
  itself, and the Nautilus script hasn't been tested in Nautilus itself. NAS validation
  isn't done yet.
- The independent recovery route (opening a Lockwell vault with upstream Cryptomator)
  is documented in [recovery-runbook.md](recovery-runbook.md) but hasn't been tested on a
  clean system yet.
- Lockwell is AGPL-3.0-or-later ([ADR-002](adr/ADR-002-engine-and-licence.md)). No release
  has been published yet. Each release needs the checklist in
  [licensing-gate.md](licensing-gate.md) done first.
- The performance numbers in plan section 14.3 are targets, not measurements. No
  installer size, memory use or speed figure has been measured.
- Protecting single files (`.lwfile`) works on Windows on a local disk (section 15). No
  real editor has been tested with it yet (AC-22), and neither has the Explorer side:
  the context menu and the default app opening.

## 2. It's a 2-part object, not a folder (plan sections 2, 8)

- A protected folder is a launcher file plus a separate data directory
  (`.lockwell-data`). Moving, copying or deleting only the launcher with the normal
  file manager doesn't move, copy or delete the data. The OS can't make Cut, Copy, Paste
  or Delete transactional for a 2-part object.
- Moving the launcher alone to another folder gives **Backing data not found**. Lockwell
  never creates new data, binds the launcher to a different item or deletes the old data
  on its own.
- A copy of the launcher in the same folder is an alias of the same item, not a second
  protected folder.
- Deleting the launcher leaves the encrypted data. Lockwell never deletes data because a
  launcher is missing or the network is down.
- Renaming the launcher in the same folder works. Moving the whole parent folder
  (launcher and `.lockwell-data` together) works while the item is locked.
- Managed Move, Duplicate, Export, Import, Locate backing data, Delete and Recreate
  launcher actions are planned (WP5). None exist yet.
- Hiding `.lockwell-data` is cosmetic. Other OSes and NAS web interfaces may show it.
  Lockwell doesn't change server permissions.

## 3. Opening goes somewhere else (plan section 2.2)

- The unlocked view is a separate local mount, for example a drive letter such as `V:\`
  on Windows or a private folder on macOS and Linux. It isn't the original path.
- Shortcuts, recent-file entries and app settings that pointed into the original folder
  stop working after protection.
- The mount is local to 1 client. It isn't a new network share.

## 4. What stays visible (plan sections 4.1, 6.1)

- The launcher name, the fact that an item exists, its package and vault IDs, the number
  of encrypted files and folders, approximate file sizes and name lengths, ciphertext
  timestamps, and which files change.
- Claim and marker files on the share show a device label, app version, times and
  operation kinds.
- Local journals may contain outer folder paths.
- The launcher name may be sensitive. Rename it to something neutral if needed. For a
  protected file the launcher name can reveal the original file name.
- Full list: [package-format-v1.md](package-format-v1.md), section 10.

## 5. Tampering and availability (plan section 4.1)

- Anyone with write access to the share can delete, replace or roll back ciphertext,
  including putting back an older valid copy of the whole vault.
- Swapping encrypted files within 1 directory isn't detected (a limit of the vault
  format).
- Encryption protects confidentiality, not availability. Backups protect against
  deletion and ransomware.

## 6. Not protected at all (plan section 4.1)

A compromised or privileged client, other processes running as the same user while an
item is unlocked, keyloggers, screenshots, memory dumps, passwords that are shared,
deletion and ransomware, rollback of a whole valid older vault, and physical attacks on an
unlocked client. See [threat-model.md](threat-model.md), section 7.

## 7. Passwords and keys (plan sections 4.2, 4.3)

- There's no password recovery service and no backdoor. Without the password or an
  exported recovery key, the data is lost.
- An exported recovery key unlocks the item on its own, without the password. Keep it
  offline and away from the protected share. The export feature is planned.
- Local retry delays don't stop offline guessing against a copied key file. Use a long,
  unique passphrase.
- The desktop app waits before it checks the next password for a launcher after a wrong
  one: 1, 2, 4, 8 and 16 seconds, then 30 seconds for every further try. A correct
  password resets the wait. The count lives in the desktop app's memory, so it starts
  again when the last Lockwell window closes, and the command-line tool doesn't use it.
- A wrong password and a damaged key file can look the same. The error says
  "The password is wrong or the item's key file is damaged".
- New passwords need at least 12 characters. All passwords are limited to 1024 UTF-8
  bytes and can't contain a NUL character. Nothing is trimmed or truncated.
- Passwords are normalised to Unicode NFC by the engine. Tools that don't normalise may
  reject a password with accented or other composed characters.
- Changing a password doesn't re-encrypt files. Old backups, snapshots and exports of the
  vault still open with the old password. Upstream Cryptomator may also keep backup key
  files when it opens a vault. After a password leak, move the data into a new protected
  item instead of only changing the password.
- Lockwell never remembers passwords by default. On a Mac, Touch ID unlock can keep a sealed
  copy of an item's password, if the user turns it on in Settings and then asks for it per
  item. Anyone with a fingerprint enrolled on that Mac can then open the item without the
  password ([ADR-005](adr/ADR-005-password-and-recovery-threat-model.md)). It works only on the
  Mac that set it up, so items used from other devices still need their password there.
  Adding or removing a fingerprint ends every seal. Windows Hello and Linux aren't supported.
- Memory wiping is best effort. The JVM and the OS may keep transient copies of secrets.
- In the desktop app, the password field's value and the request text built from it are
  JavaScript strings, which can't be wiped. The request goes to the desktop process as
  bytes, and the page zeroes its byte array right after sending, but the WebView and Tauri
  keep their own copies of those bytes until they free them, unwiped. From there the
  password goes straight into a buffer that's wiped after use.
- The worker refuses vaults whose key file asks for scrypt settings outside a safe range
  (cost 2^14 to 2^17, block size 1 to 8). A vault made by another tool with heavier
  settings gives `UNSUPPORTED_FORMAT`.

## 8. Plaintext outside Lockwell's control (plan sections 4.4, 6.2, 10)

- The original plaintext exists during protection, and restored plaintext exists during
  remove protection.
- Thumbnails, editor temporary files, swap, search indexes, recent-file lists and copies
  made by other programs can't be fully controlled. Use full-disk encryption on every
  client.
- Deleting the original after protection isn't secure erasure. SSDs, copy-on-write
  filesystems, NAS snapshots, NAS recycle bins and backups may keep old plaintext.
  Lockwell doesn't move originals to a recycle bin and never purges snapshots or
  backups. Review them yourself.
- By default Lockwell deletes the original once the encrypted copy is verified
  ([ADR-010](adr/ADR-010-original-cleanup-default.md)). If you keep it (the setting **Keep
  the original after locking**, or `--keep-original`), it stays next to the launcher as
  unencrypted `<name>.lockwell-retired-<operationId>`. Anyone who can open that folder can
  read it, and Lockwell reports **Encrypted copy created, original still exists**, not full
  protection. The item isn't protected until you delete that copy.
- The keep-original setting is stored in the local catalogue. If the catalogue is damaged
  and Lockwell recreates it, the setting goes back to off, so the next lock deletes the
  original. The lock dialogs and the CLI show the policy before they ask for a password.
- Save As to a location outside the unlocked view creates an unencrypted file.

## 9. Protecting takes time and space (plan section 6.2)

- Protection copies and verifies every byte. It takes time in proportion to the amount of
  data. It isn't instant.
- The original and the encrypted copy exist side by side until cleanup. You need free
  space for both, plus a margin.
- Nothing else may write to the folder while it's being protected. Lockwell can't stop
  other programs or other SMB clients from writing, and can't prove that all of them have
  stopped. Close every program that uses the folder, and pause sync and backup tools.
- Renaming a folder on SMB doesn't prove that nobody holds an open file in it.
- `fsync` and flushes don't guarantee that a NAS has written data to its disks.

## 10. What can be protected (plan sections 6.2, 14.2)

Only regular files and folders. Contents, folder structure and supported timestamps are
kept. Arbitrary OS metadata isn't.

| Found in the folder | What happens |
| --- | --- |
| Symbolic links, junctions, other reparse points | Refused before anything changes |
| Cloud placeholders (OneDrive and similar) | Refused |
| Special files (FIFOs, sockets, devices) | Refused |
| Hard links | Refused, never silently flattened |
| A separate drive, disk image or share mounted inside the folder (SMB, sshfs, rclone, a disk image, a Linux bind mount), or a folder that is itself the root of one | Refused before anything changes. When Linux reports mount IDs, a btrfs subvolume that shares its parent's mount is treated as a directory. The encrypted copy keeps ordinary files and directories |
| Items Lockwell couldn't delete after protecting them: Finder's Locked box (`uchg`) and other macOS flags (`uappnd`, `schg`, `sappnd`, `sunlnk`, `restricted`), Linux immutable or append-only attributes, a folder another account owns that yours can't change, a sticky folder that protects another owner's entries, or delete restrictions in an ACL | **Delete the original** requires the cleanup checks. **Keep the original** requires Lockwell to be able to read the contents and rename the selection. On Windows, the early delete-access check covers directories and explicitly selected files. A restriction on an individual file within a folder can stop cleanup after verification, with the encrypted copy kept |
| Alternate data streams | Refused, except `Zone.Identifier` (the "downloaded from the internet" mark), which is dropped with a warning |
| Extended attributes, including macOS resource forks | Refused, except metadata that describes a file without being its content. These are dropped with a warning, grouped into 1 line per kind: the "downloaded from the internet" mark (`com.apple.quarantine`), Spotlight metadata (`com.apple.metadata:*`, which holds Finder tags, the address a file was downloaded from, Finder comments and screenshot details), Finder's flags (`com.apple.FinderInfo`: the colour label of older macOS, the hidden extension) and the text encoding an app noted (`com.apple.TextEncoding`). A vault has no place for extended attributes, so these are gone from the unlocked view and after remove protection: Finder tags have to be added again. `com.apple.provenance`, `com.apple.lastuseddate#PS`, `com.apple.macl` and `security.selinux` are dropped without a warning: the OS puts them on almost every file and they hold no user data. `Zone.Identifier` (how macOS shows that stream for a file on an SMB share) and `user.Zone.Identifier` (how Linux tools such as ntfs-3g show it) are the same warning as the Windows stream. On Linux the freedesktop.org descriptive attributes (`user.xdg.*`: the address Chrome downloaded a file from, KDE's tags and comments, the language) are the same kind of warning, and so are POSIX ACLs (`system.posix_acl_access`, `system.posix_acl_default`), which only give other accounts access. Resource forks (`com.apple.ResourceFork`) and every other attribute are refused. Names match exactly, apart from the `com.apple.metadata:` and `user.xdg.` prefixes. NTFS extended attributes (EAs) on Windows are refused too, except the ones Windows keeps for itself (`$KERNEL.*`, `$CI.*`) and the Linux owner and mode WSL stores (`$LXUID`, `$LXGID`, `$LXMOD`, `$LXDEV`), which are dropped without a warning |
| Read-only files (the Windows attribute, or no write permission on macOS and Linux) | Accepted with a warning for each file. The file comes back writable after restore and shows as writable in the unlocked view |
| ACLs, owners, Unix permission bits, hidden and other attributes, sparse file layout | Not preserved. Linux POSIX ACLs give a warning (see extended attributes). Windows and macOS ACLs are dropped without one |
| Names invalid on any of Windows, macOS or Linux (`< > : " \| ? *`, control characters, trailing dot or space, `CON`, `NUL`, `COM1` and the other device names, longer than 255 UTF-16 units or 255 UTF-8 bytes) | Refused |
| 2 names in 1 folder that differ only in case or Unicode normalisation | Refused |
| Names that aren't valid UTF-8 | Refused |
| A Lockwell reserved name (`.lockwell-data`, names with `.lockwell-retired-`, `.lockwell-restoring-` or `.lockwell-tmp-`) | Refused |
| More than 128 folder levels or 5,000,000 entries | Refused (default scan limits) |

- The vault keeps each file's bytes and last-modified time, nothing else. The read-only
  state in particular can't travel with an item. cryptofs 2.8.0, the vault library, has no
  place for it inside the encrypted data. Its DOS attribute view only sets or reads the
  read-only flag of the ciphertext file in the vault folder, as unencrypted storage metadata:
  - anyone who can see the share would see which encrypted files are read-only,
  - macOS has no DOS attributes, so the flag is lost when a Mac writes the vault, and Java on
    Linux keeps it in a `user.DOSATTRIB` extended attribute instead,
  - SMB servers store it in their own way (Samba can turn it into missing write permission
    on the server's copy),
  - the vault format (Cryptomator format 8) doesn't define it, so another Cryptomator
    client may show or change it differently.

  So Lockwell doesn't use it. Protecting a folder warns about every read-only file, and
  after restore those files are writable. Folders aren't warned about: on Windows the
  read-only attribute of a folder only marks a customised folder, and it's dropped too.
- Names are stored in Unicode NFC inside the vault. A name written in decomposed form
  (common on macOS) comes back in composed form.
- Generated temporary names are cut to 240 bytes, so a very long folder name may appear
  shortened while a conversion is in progress.
- Drive roots, system folders, Lockwell's own mounts and data, and items that are
  already protected can't be selected. On macOS that includes Desktop, Documents,
  Downloads and the other folders macOS keeps in the home folder: macOS gives each an
  access control list entry that stops it from being deleted, so it can't be renamed aside
  or removed. Protect a folder inside it instead.
- Nested protection (a protected item inside another) isn't supported in v1.
- Symbolic links inside a vault made by another tool are treated as unsupported.

## 11. Storage (plan sections 7.1, 7.2, 9.3)

- Supported: local filesystems and OS-mounted SMB shares (Windows drive letters and UNC
  paths, macOS `/Volumes`, Linux CIFS mounts).
- Linux GVfs `smb://` locations aren't filesystem paths and aren't supported. Mount the
  share first.
- A location must support exclusive create, no-replace rename and atomic replace.
  Lockwell tests this and refuses writable use if it fails (`UNSUPPORTED_FS`).
- Hidden attributes, case sensitivity, Unicode handling and long paths vary between SMB
  servers. Only tested servers will be listed as supported.
- The Linux CIFS client lists SMB extended attributes but not alternate data streams. On a
  CIFS mount Lockwell can't see a stream at all, so a stream on a file there (a
  `Zone.Identifier` or any other) is dropped without a warning. Windows and macOS see them
  and refuse every stream except `Zone.Identifier`. Protect such folders from Windows or
  macOS if streams matter.
- Lockwell doesn't ask for NAS or Tailscale credentials. The OS's SMB connection and
  the share's permissions decide who can read, replace or delete ciphertext.
- Lockwell never works across a mount. On macOS and Linux a folder on another device
  (and on Linux any mount, bind mounts of the same file system included) is refused when
  an item is protected, and every cleanup Lockwell does (the original after protecting,
  staging, removed packages) stops before it would enter one. On Windows a volume mounted
  in a folder is a reparse point, which is refused anyway.

## 12. 1 device at a time (plan section 7.2)

- At most 1 Lockwell device can have an item unlocked or under maintenance at a time.
  Concurrent access is a later design project.
- The claim is advisory. It doesn't stop upstream Cryptomator, other tools or anyone with
  write access. Don't open the same item with other tools while Lockwell uses it.
- If a device crashes or loses the network, its claim stays and other devices show
  **Possibly in use / recovery required**. Claims never expire on a timer and there's no
  automatic takeover. Clearing a stale claim is a guided step after you've checked that
  the other device has closed the item.
- A device with an item unlocked writes a heartbeat into its claim every 30 seconds and
  checks that it still holds the claim. The guided step shows when the other device was
  last seen (by that device's clock) and refuses while that was less than 3 minutes ago. A
  device that finds its claim was cleared or taken over (say, a laptop that wakes up after
  another device cleared its claim) locks the item at once, or as soon as its files are
  closed, and leaves the other device's claim alone. Until then, programs on the waking
  device may still write to the item for up to 30 seconds.
- A copied package is a separate item with the same IDs. Import rules for duplicates are
  planned.

## 13. Locking (plan section 6.4)

- Locking fails while files are open. Lockwell shows **Close files to lock** and keeps
  the item unlocked. There's no force unmount in v1.
- The inactivity timer (default 5 minutes, 0 turns it off) counts use of the item: a file
  or folder on its drive opened or closed, or the item opened through Lockwell. A file that
  stays open counts as in use, and an item with open files never locks. A program that
  keeps unsaved changes in memory without touching the drive (Notepad while you type, for
  example) isn't seen. So before an automatic lock, Lockwell shows a warning with **Keep
  unlocked** and **Lock now**, and locks about a minute later unless the item is used or
  kept unlocked. If nobody is at the computer, the item locks, and the program then can't
  save to it until the item is unlocked again (unlock it and save again: the drive usually
  gets the same letter). Turn the timer off, or make it longer, if that doesn't suit you.
- Screen lock protects the desktop but doesn't prove the mount is gone. If the OS sleeps
  before an unmount finishes, Lockwell reconciles on resume.
- If the NAS or Tailscale drops during a session, Lockwell never reports writes as
  saved without confirmation. The item may need recovery.
- A save can fail after the program closed the file, for example on a full disk or a share
  that went away. On Linux the program gets an error when it closes the file. On macOS
  (macFUSE's FSKit backend drops that error) and Windows (closing a file there can't report
  one) the program thinks the save worked. Lockwell counts such files either way. Locking
  then still works, because the vault is consistent, but it warns that the last changes to
  some files didn't reach storage (the CLI exits with 4). It says how many files, never which:
  check the files you changed last. After a lock nobody asked for (inactivity, a lost claim, a
  shutdown), the desktop app shows that warning, or without it `lockwell sessions` shows it
  the next time it runs.
- If an unlocked item's drive goes away without Lockwell (ejected, or its file system stopped
  responding), or Lockwell can't confirm the final flush, locking ends the session and keeps
  the claim. Check the item's files, then clear the claim with `lockwell recover-claim`.
- On macOS and Linux, locking writes out everything cached for the volume that holds the item
  (1 call, about 0.1 seconds on a Mac's internal disk), so new folders and renames survive a
  power cut right after the lock. On Windows a lock forces each changed file, but not the
  folder changes.

## 14. Platforms and integration (plan sections 9, 14.2)

- Windows 11 x64 comes first. Windows on ARM, other Windows versions, macOS versions and
  CPU types, and Linux distributions are supported only after they're tested.
- Linux: the first target is GNOME and Nautilus on 1 Ubuntu LTS release. Dolphin, Thunar,
  Nemo and others need their own extensions. Other file managers get a fallback.
- macOS Finder menus come from a Finder Sync extension, turned on by `lockwell
  register-shell` ([packaging/macos/README.md](../packaging/macos/README.md)). It monitors
  every local folder, so its entries appear everywhere, but only while it's turned on in
  System Settings. There's no Quick Action fallback for when it's off: lock items from the
  app's **Lock folder** and **Lock file** buttons then. The extension shows no badges.
- `lockwell://` URLs reach the macOS app from any program, and from web pages after the
  browser asks. They can only open Lockwell's dialogs, or lock an item now (threat model T23).
  An unlock dialog such a URL opened doesn't ask for Touch ID until the user clicks
  **Unlock with Touch ID**.
- The app's **Protected items** list forgets an item only while you open the list, and only
  when the item's folder answers without its launcher (the launcher was renamed, moved or
  deleted). An item on a share that's offline or doesn't answer, or in a folder that's empty
  or can't be read, stays in the list. The list waits at most 3 seconds for folders to
  answer. Lockwell never reads those folders in the background, so on a Mac a request for
  access to a removable volume or a protected folder (Desktop, Documents) only comes while
  you open the list.
- Windows: a launcher given by its 8.3 short name (`PERSON~1.LWF`, as some programs pass
  paths) is opened under its long name, so it has 1 entry in the list, 1 dialog per action
  and 1 wait after wrong passwords. When the long name can't be read (a share that doesn't
  let your account list a folder on the way), the short name is used as it was given.
- Linux: `lockwell register-shell` adds a Nautilus script (right-click, **Scripts**, **Lock
  with Lockwell**), not an entry in the main menu. The desktop app needs WebKitGTK 4.1.
  Without `XDG_RUNTIME_DIR` (no desktop login session) Lockwell refuses to start.
- macOS and Linux: the controller's socket path must fit in 103 bytes. The default
  location (`~/Library/Application Support/Lockwell/run` on macOS, `$XDG_RUNTIME_DIR` on
  Linux) fits for any usual home folder. A long `LOCKWELL_HOME` may not, and then Lockwell
  stops with `PATH_UNSAFE` ("the runtime folder path is too long for a local socket").
- macOS: everything under `/private` is a system location and can't be protected. That
  includes `/tmp`, `/var` and the per-user temp folders, which are links into it. Keep
  items to protect in your home folder or on another volume.
- Multi-selection in the context menu is disabled at first.
- Mounting needs a driver: WinFsp on Windows, macFUSE 5 on macOS (FUSE-T only behind an
  opt-in that's off), FUSE (libfuse3) on Linux. Before macOS 15.4 Lockwell mounts through
  macFUSE's kernel extension, the same way as through FSKit, but that path isn't tested yet. On macOS 15.4 and later Lockwell mounts
  through macFUSE's FSKit backend, which the user turns on once in System Settings (File
  System Extensions). It never uses the kernel extension there, which would need lowered
  security. The desktop app offers to install macFUSE and walks the user through turning it on
  ([packaging/macos/README.md](../packaging/macos/README.md)). The CLI only says it's missing.
  Without a driver, Lockwell shows a dependency error and never falls back to extracting
  plaintext.
- In an unlocked item on macOS, `._*` (AppleDouble) and `.DS_Store` files are hidden and
  can't be created, and extended attributes (Finder tags among them) can't be set: a vault
  keeps neither ([packaging/macos/README.md](../packaging/macos/README.md)). Items protected
  with such files in them keep them, but they don't show while unlocked. They come back with
  remove protection. On exFAT, FAT and SMB shares without stream support, macOS also writes
  `._` files next to the encrypted files in the item's storage. They aren't part of the vault
  and Lockwell ignores them.
- On Linux, a rename with flags (`renameat2` with `RENAME_EXCHANGE` or `RENAME_NOREPLACE`,
  for example `mv --exchange`) fails with "Invalid argument" in an unlocked item. Programs
  that use them fall back to a plain rename or to their own check.
- macOS unlocked views are mounted with `noowners`, so permissions don't separate accounts
  there. The private folders above the mount do: Lockwell gives them mode 0700 and removes
  any access control list from them, because an inherited "allow" entry (from a folder above
  `LOCKWELL_HOME`, for example) would override that mode. Not yet tested with a second
  account.
- Lockwell's private folders must belong to the signed-in user on every platform. If
  another account made one first (possible when `LOCKWELL_HOME` points at a shared disk),
  Lockwell refuses to use it (`PATH_UNSAFE`), because the owner of a folder can always give
  itself access again. On Windows a folder owned by SYSTEM or the Administrators group is
  accepted: they can change any folder anyway.
- If the engine worker stops (a crash or a killed process) while an item is unlocked, its
  FUSE mount on macOS and Linux stays behind, dead. Locking the item then detaches that
  mount (`fusermount3 -u -z` or `umount`), ends the session and keeps the claim, as on
  Windows, where the drive ends with the worker. A worker that stops while an item is being
  unlocked is handled the same way. Changes still being saved when it stopped may be lost.
  Clear the claim with `lockwell recover-claim` to open the item again.
- Lockwell doesn't run as administrator: started from a window with administrator rights
  (or as root on macOS and Linux), it stops with a message. Run it as the normal signed-in
  user. Its controller also refuses requests from programs with fewer rights than itself.
- Double-clicking a protected item while it's already unlocked opens the existing view
  without asking again. A per-click password policy would be a separate setting.
- Each controller knows only the drive letters it handed out itself. 2 controllers of the
  same Windows user (each `LOCKWELL_HOME` value starts its own, so this happens in tests
  or next to a development build) can pick the same free letter when they unlock at the
  same moment. The second mount then fails. Lockwell can't prove that letter is free of
  its own mount, so it keeps that item's claim, and the next `open` says `ITEM_BUSY`.
  Lock the other item, then clear the claim with `lockwell recover-claim`
  ([recovery-runbook.md](recovery-runbook.md) section 8). Unlock 1 item at a time when
  more than 1 controller runs.
- On WinFsp drives, fuse-nio-adapter 7.1.0 (the mount layer the engine uses) reports file
  index 0 for every file. Java programs compare that index to tell files apart, so
  `Files.isSameFile` gives wrong answers there, and `Files.move` with `REPLACE_EXISTING`
  takes the temporary file and the target for the same file and returns without moving
  anything. A Java program that saves that way keeps the old content without an error.
  Native renames, which most Windows programs use, work (`MoveFileEx`, Python's
  `os.replace`, tested end to end). The layer below (jfuse 0.8.1) can't report a file
  number, so Lockwell can't fix this itself. It tells you once, on the first unlock on a
  computer. In JetBrains IDEs, turn off "safe write" in the system settings.

- Items in a folder that a sync service copies to other devices (OneDrive, Dropbox,
  Google Drive, iCloud Drive, Syncthing, Nextcloud and others) unlock read-only by default.
  Claims keep 2 devices apart only when both see the same storage at the same moment, like
  a NAS share. A sync service gives each device its own copy, so a device that's offline
  can unlock its copy while another device has the item open, and edits made on both
  before they sync can conflict. A read-only unlock can't conflict. The setting **Items in
  sync folders** can instead ask at each unlock (starting on the item's last choice,
  read-only the first time) or allow editing with a warning. Locking such an item shows a
  warning too. Lockwell knows the common services by the folders, settings and marker files
  they keep:
  - Windows: every sync root registered with the system's Cloud Files API (each OneDrive
    account, the SharePoint and Teams libraries synced through it, iCloud for Windows,
    Dropbox, Box, Nextcloud), the OneDrive folders in `%OneDrive%` and its relatives,
    Google Drive's drive (labelled `Google Drive`, `G:` by default, with `My Drive` and
    `Shared drives`) and its mirrored `My Drive` folder in the profile. Paths compare in
    their long, canonical form, so short (8.3) names and `\\?\` paths are found too.
  - macOS: iCloud Drive, the services in `~/Library/CloudStorage` (Google Drive, OneDrive,
    Dropbox and other File Provider services), and `~/Desktop` and `~/Documents` while
    iCloud's **Desktop & Documents Folders** is on (Finder's setting for it, or iCloud
    Drive's link to the folder). After it's turned off, the folders that stay in iCloud
    Drive count, the new ones in the home folder don't.
  - Everywhere: the marker files of Dropbox, Syncthing, Resilio Sync, Nextcloud, ownCloud
    and a mirrored Google Drive.

  One it doesn't know is treated like any other folder. A read-only unlock doesn't
  change the item's files, with 1 exception: when it lists a folder that holds a conflict copy
  a sync service made of an encrypted file (`<name> (1).c9r`, for example), the encryption
  library (cryptofs 2.8.0) tidies it up on the share. It renames the copy so it shows as a
  file of its own, moves it to the original's name when the original is missing, or deletes
  it when it duplicates a folder or link record. The sync service then copies that change to
  the other devices. cryptofs has no switch for this: its read-only mode doesn't
  cover it, and it could only be chosen before the password is checked anyway.
- A password reminder isn't encrypted: anyone who can see the item's folder can read it.
  Lockwell refuses a reminder that holds the password, and during a password change one
  that holds the current password, which still opens older backups. It can't tell whether
  a reminder gives too much away. Anyone who can write to the item's folder can also
  replace the reminder, so it's only a hint. Lockwell shows it only if it has no control,
  invisible or direction-changing characters, the same rules as for device names.

## 15. Protected files (plan section 10)

- Each protected file is a package with its own vault and its own password. Many small
  protected files take more space and more claims than 1 protected folder.
- The launcher is named after the file (`Passport.pdf.lwfile`), so the file name stays
  visible on the share. Rename the launcher to hide it. A restore still uses the name kept
  inside the vault.
- Unlocking mounts the file's vault at a drive letter that shows only that file, then
  the desktop app opens it with its default app. `lockwell open --no-launch` only mounts.
- Editors that save through a temporary file and a native rename work (see section 14 for
  Java programs). Files an editor saves next to the file, such as lock files and backups,
  are kept in the vault. A restore puts them in a new folder,
  `<name>.lockwell-extra-files`, next to the restored file. Nothing is dropped or
  replaced: if that name is taken, the restore stops and keeps its verified copy.
- That folder and the folders in it don't keep their times. They show when the restore
  ran.
- Lockwell can't tell a file is closed just because the editor's process exited.
  Editors often reuse a running process. Lock waits until every handle on the drive is
  closed (`OPEN_HANDLES`).
- Protected files can't be created inside protected folders in v1.

## 16. Install, update and uninstall (plan section 15)

- On Windows the bundled Java runtime and the engine worker must be installed in a folder
  whose path uses only ASCII characters (strictly: characters of the active ANSI code
  page). `java.exe` reads its own location and its arguments in that code page. Lockwell
  checks both paths before it starts the engine and stops with `DEPENDENCY_MISSING` and a
  message that says so. See [packaging/windows/README.md](../packaging/windows/README.md).
- The JVM's crash log folder is in the per-user data folder and is passed to Java the same
  way. If that path has characters outside the ANSI code page, the engine still runs, but a
  JVM crash log may land in the install folder or not be written at all.
- An engine worker that doesn't answer within 30 seconds of starting is stopped, and the
  operation fails with `DEPENDENCY_MISSING`. A very slow machine (for example during a
  full antivirus scan) may hit that limit. Try again.
- Updates wait until active mounts close. Vault formats are never migrated automatically.
- Uninstalling never deletes protected data or recovery material. Mount drivers that
  other apps may use aren't removed automatically.
- Diagnostics are opt-in and redacted by default, but paths and IDs can still be
  sensitive. Review an export before sharing it.
