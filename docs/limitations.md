# Known limitations

Everything the implementation plan says must be documented, in 1 place. Some limits come
from the design and will stay. Others come from the current stage of the project. Each
section says which plan section it comes from.

## 1. Current stage of the project

- Lockwell is an engineering build in progress. Nothing is released. Don't use it on real
  data.
- The test suite runs on Windows 11, macOS 26 (Apple Silicon) and Ubuntu 24.04. Mounting is
  tested with WinFsp on a local Windows disk, with macFUSE 5.5 (FSKit) on macOS 26 and with
  FUSE 3 on Linux (in a container). Windows last ran on 2026-12-05: the code changed since
  then has only been type-checked for Windows. The Windows Explorer verbs haven't been tested in Explorer
  itself, and the Linux file manager entries (Nautilus scripts, Dolphin service menus, Nemo
  actions) haven't been tried in a real desktop session. NAS validation isn't done yet.
- The independent recovery route (opening a Lockwell vault with upstream Cryptomator)
  is documented in [recovery-runbook.md](recovery-runbook.md) but hasn't been tested on a
  clean system yet.
- Lockwell is AGPL-3.0-or-later ([ADR-002](adr/ADR-002-engine-and-licence.md)). No release
  has been published yet. Each release needs the checklist in
  [licensing-gate.md](licensing-gate.md) done first, and [releasing.md](releasing.md) has
  the steps.
- The performance numbers in plan section 14.3 are targets. The only measurements so far
  are from 1 Windows 11 laptop (Intel Core i7-12700H, NVMe SSD, Microsoft Defender on), with
  the setup program's build, on 2026-12-13. Locking a 1 GB folder of 40 files takes about
  13 s, a folder of 2,000 small files (16 MB) about 27 s, an unlock about 2 s and locking
  again about 0.2 s. A simple copy of the same 1 GB folder takes about 1.5 s: a lock reads
  the original and the encrypted copy several times to check them before it deletes
  anything. Up to 4 files are copied and checked at once. The Windows setup program is
  about 40 MB. Memory use, macOS and Linux haven't been measured.
- Protecting single files (`.lwfile`) works on a local disk on all 3 OSes (section 15). No
  real editor has been tested with it yet (AC-22), and neither has the file manager side:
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
- Lockwell sets no minimum length for a new password: its strength is the user's choice.
  A short password is easy to guess offline from a copied key file. A new password can't
  be empty, and its confirmation must match. All passwords are limited to 1024 UTF-8 bytes
  and can't contain a NUL character. Nothing is trimmed or truncated.
- Passwords are normalised to Unicode NFC by the engine. Tools that don't normalise may
  reject a password with accented or other composed characters.
- Changing a password doesn't re-encrypt files. Old backups, snapshots and exports of the
  vault still open with the old password. Upstream Cryptomator may also keep backup key
  files when it opens a vault. After a password leak, move the data into a new protected
  item instead of only changing the password.
- On storage whose replacing rename isn't crash-safe (FAT, exFAT, some SMB servers), a crash
  during a password change can leave no live key file. The change's other key files hold
  the same key, and recovery puts the right one back before it deletes anything
  ([recovery-runbook.md](recovery-runbook.md), section 6).
- Lockwell never remembers passwords by default. On a Mac, Touch ID unlock can keep a sealed
  copy of an item's password, if the user turns it on in Settings and then asks for it per
  item. Anyone with a fingerprint enrolled on that Mac can then open the item without the
  password ([ADR-005](adr/ADR-005-password-and-recovery-threat-model.md)). It works only on the
  Mac that set it up, so items used from other devices still need their password there.
  Adding or removing a fingerprint ends every seal. A seal also ends when it no longer opens
  its item: after a password change made anywhere (the CLI, recovery, another device), which
  the item's key file shows before Touch ID is asked, when the password is refused, and once
  the item leaves the **Protected items** list (its package was deleted, or its launcher is
  gone). Windows Hello and Linux aren't supported.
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
- An original that changes while it's being protected (Finder adds `.DS_Store`, a program
  still writes to a file it has open) is never deleted. Before the encrypted copy is
  committed, the protect puts the original back under its name, with the change, and keeps
  the encrypted copy it had made in `.lockwell-data\.staging-<operationId>`. After that, the
  protect finishes, and when the original is to be deleted, it deletes only what still matches
  the encrypted copy. It keeps what changed or is new, and anything it couldn't read,
  unencrypted, under `<name>.lockwell-retired-<operationId>`, and names it. A protected file
  that changed is kept whole. In both cases what's kept may be the only copy of the newest
  changes: compare it with the protected item before you delete anything. A file another program
  still has open for writing, or mapped into its memory, isn't touched at all: on Windows the
  protect stops before it copies anything and says which file it is. It does the same for a
  folder that a command prompt or a File Explorer window has open, because Windows wouldn't let
  Lockwell move the original aside. File Explorer showing the selected folder itself is fine. macOS and Linux don't tell
  Lockwell about such programs, so close them first.
- The keep-original setting is stored in the local catalogue. If the catalogue is damaged
  and Lockwell recreates it, or can't open it (it was made by a newer Lockwell, or it can't be
  read), the saved settings are gone. Keep the original is then on until you save it again, and
  the settings page, `lockwell settings` and `protect` say why. The lock dialogs and the CLI
  show the policy before they ask for a password.
- Save As to a location outside the unlocked view creates an unencrypted file.

## 9. Protecting takes time and space (plan section 6.2)

- Protection copies and verifies every byte. It takes time in proportion to the amount of
  data. It isn't instant.
- The original and the encrypted copy exist side by side until cleanup. You need free
  space for both, plus a margin. The estimate uses the drive's own cluster size (128 KiB on
  most exFAT drives), counted between 4 KiB and 1 MiB: every file can take up to 1 cluster
  more than its bytes, and every folder takes 4 clusters in the encrypted copy. NFS reports
  its transfer size there instead of a block size (Ceph on Linux its object size), so on
  those each file counts as 4 KiB. The estimate then adds 5% and a fixed 64 MiB margin. A
  refusal (`INSUFFICIENT_SPACE`) gives both sizes in units such as MiB and GiB, how much to
  free up and what the estimate counts.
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
| Symbolic links, junctions, other reparse points | Refused before anything changes. Exception: a link made on a file server that follows its links (Samba's default) looks like an ordinary file or folder to every client, so Lockwell can't refuse it (section 11) |
| 2 paths to the same file or folder (the same file ID), or a folder that leads back to the selected folder or a folder above it | Refused before anything changes. That's how a link made on a file server looks where the client shows the server's file IDs (section 11). On a network share 2 items inside the folder count as 1 only when their kind, size and times match too (a Mac makes up file IDs where the server sends none). Linux FAT, exFAT and CIFS mounted with `noserverino` keep no file IDs, so nothing is compared there |
| Cloud placeholders (OneDrive and similar): files that are online-only | Refused. Files and folders that are downloaded are ordinary ones. Checked on Windows 11 with real placeholders. A locked item in such a folder opens also when the service made its encrypted files online-only: they're downloaded as they're read |
| Special files (FIFOs, sockets, devices) | Refused |
| Hard links | Refused, never silently flattened |
| A separate drive, disk image or share mounted inside the folder (SMB, sshfs, rclone, a disk image, a Linux bind mount), or a folder that is itself the root of one | Refused before anything changes. When Linux reports mount IDs, a btrfs subvolume that shares its parent's mount is treated as a directory. On Windows a folder on another volume (another volume serial number, as with a Windows 11 bind link) counts as one. The encrypted copy keeps ordinary files and directories |
| Items Lockwell couldn't delete after protecting them: Finder's Locked box (`uchg`) and other macOS flags (`uappnd`, `schg`, `sappnd`, `sunlnk`, `restricted`), Linux immutable or append-only attributes, a folder another account owns that yours can't change, a sticky folder that protects another owner's entries, or delete restrictions in an ACL | **Delete the original** requires the cleanup checks. **Keep the original** requires Lockwell to be able to read the contents and rename the selection. On Windows, the early delete-access check covers directories and explicitly selected files. A restriction on an individual file within a folder can stop cleanup after verification, with the encrypted copy kept |
| Alternate data streams | Refused, except `Zone.Identifier` (the "downloaded from the internet" mark), which is dropped with a warning |
| Extended attributes, including macOS resource forks | Refused, except metadata that describes a file without being its content. These are dropped with a warning, grouped into 1 line per kind: the "downloaded from the internet" mark (`com.apple.quarantine`), Spotlight metadata (`com.apple.metadata:*`, which holds Finder tags, the address a file was downloaded from, Finder comments and screenshot details), Finder's flags (`com.apple.FinderInfo`: the colour label of older macOS, the hidden extension) and the text encoding an app noted (`com.apple.TextEncoding`). A vault has no place for extended attributes, so these are gone from the unlocked view and after remove protection: Finder tags have to be added again. `com.apple.provenance`, `com.apple.lastuseddate#PS`, `com.apple.macl` and `security.selinux` are dropped without a warning: the OS puts them on almost every file and they hold no user data. `Zone.Identifier` (how macOS shows that stream for a file on an SMB share) and `user.Zone.Identifier` (how Linux tools such as ntfs-3g show it) are the same warning as the Windows stream. On Linux the freedesktop.org descriptive attributes (`user.xdg.*`: the address Chrome downloaded a file from, KDE's tags and comments, the language) are the same kind of warning, and so are POSIX ACLs (`system.posix_acl_access`, `system.posix_acl_default`), which only give other accounts access. Resource forks (`com.apple.ResourceFork`) and every other attribute are refused. Names match exactly, apart from the `com.apple.metadata:` and `user.xdg.` prefixes. NTFS extended attributes (EAs) on Windows are refused too, except the ones Windows keeps for itself (`$KERNEL.*`, `$CI.*`) and the Linux owner and mode WSL stores (`$LXUID`, `$LXGID`, `$LXMOD`, `$LXDEV`), which are dropped without a warning |
| Read-only files (the Windows attribute, or no write permission on macOS and Linux) | Accepted with a warning for each file. The file comes back writable after restore and shows as writable in the unlocked view |
| The hidden and system attributes on Windows | Not preserved, with a warning that names the items |
| Creation dates | Kept where the disk supports it. They aren't checked like the contents are. On macOS, opening a file in the unlocked view moves a creation date that is later than the file's last change back to that change, as a copied or downloaded file has. Lockwell's own reads don't |
| Windows permissions set on a file or folder itself | Not preserved, with a warning that names the items. Inherited permissions aren't mentioned: a restored item takes them from the folder it's in, as before. Neither are the default ones Windows gives a new item in a folder that has nothing to inherit |
| Owners, macOS ACLs, Unix permission bits, other attributes, encryption by Windows (EFS), sparse file layout | Not preserved. Linux POSIX ACLs give a warning (see extended attributes). The others are dropped without one |
| Names invalid on any of Windows, macOS or Linux (`< > : " \| ? *`, control characters, trailing dot or space, `CON`, `NUL`, `COM1` and the other device names, longer than 255 UTF-16 units or 255 UTF-8 bytes) | Refused |
| 2 names in 1 folder that differ only in case or Unicode normalisation | Refused |
| Names that aren't valid UTF-8 | Refused |
| A Lockwell reserved name (`.lockwell-data`, names with `.lockwell-retired-`, `.lockwell-restoring-` or `.lockwell-tmp-`) | Refused |
| More than 128 folder levels or 5,000,000 entries | Refused (default scan limits) |

- The vault keeps each file's bytes, its last-modified time and, where the disk supports it, its
  creation date, nothing else. The read-only
  state in particular can't travel with an item. cryptofs 2.12.1, the vault library, has no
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
- A folder that contains one of your account's own folders can't be selected either, wherever
  that folder was moved to: with Documents at `D:\Sam\Documents`, `D:\Sam` is refused. The
  check compares the folders themselves, so a `subst` drive or a `\\localhost` path doesn't
  get around it.
- Nested protection (a protected item inside another) isn't supported in v1.
- Symbolic links inside a vault made by another tool are treated as unsupported.

## 11. Storage (plan sections 7.1, 7.2, 9.3)

- Supported: local filesystems and OS-mounted SMB shares (Windows drive letters and UNC
  paths, macOS `/Volumes`, Linux CIFS mounts).
- Linux GVfs `smb://` locations aren't filesystem paths and aren't supported. Mount the
  share first.
- A location must support exclusive create, no-replace rename and atomic replace.
  Lockwell tests this and refuses writable use if it fails (`UNSUPPORTED_FS`).
- From a Mac, protecting on an SMB share or an exFAT drive isn't supported. macOS 26
  refuses a rename that won't replace (`renamex_np` with `RENAME_EXCL`) and hard links
  there (tested with Samba 4.23 and FSKit exFAT). So the check fails before anything
  changes: protecting stops with `UNSUPPORTED_FS` and "the storage doesn't support file
  rename without replacing, folder rename without replacing". Lockwell doesn't fall back to
  a rename that could replace an existing item. Move such items to a local disk to protect
  them, or protect them from Windows or Linux if the check passes there. FAT32 drives pass
  the check on a Mac.
- Hidden attributes, case sensitivity, Unicode handling and long paths vary between SMB
  servers. Only tested servers will be listed as supported.
- The Linux CIFS client lists SMB extended attributes but not alternate data streams. On a
  CIFS mount Lockwell can't see a stream at all, so a stream on a file there (a
  `Zone.Identifier` or any other) is dropped without a warning. Windows and macOS see them
  and refuse every stream except `Zone.Identifier`. Protect such folders from Windows or
  macOS if streams matter.
- Lockwell doesn't ask for NAS or Tailscale credentials. The OS's SMB connection and
  the share's permissions decide who can read, replace or delete ciphertext.
- Links made on a file server: set `follow symlinks = no` on every Samba or NAS share you
  protect items on. With Samba's default (`follow symlinks = yes`) a link made on the
  server looks like an ordinary file or folder to every client, with its target's content.
  Lockwell would protect that content as part of the folder, and cleanup would then delete
  the target, outside the folder. With `follow symlinks = no` Samba hides links from
  clients: they aren't protected, and cleanup stops at the folder itself (the original
  folder stays, holding only the links) until you delete them on the server and run
  recovery. Only a client that uses the SMB3 POSIX extensions sees links as links: Linux
  mounted with `mount -t cifs -o posix`, where Samba 4.23 turns them on by default
  (`smb3 unix extensions`). Lockwell then refuses them like local links. A Mac and Windows
  don't use them, and `smb1 unix extensions` doesn't help over SMB 2 or 3.
- What Lockwell does about such links: protecting anything on a network share shows a
  warning that says the above. 2 paths to the same item, or a folder that leads back to the
  selected folder or above it, are refused, but only where the client shows the server's
  file IDs: Windows (not tested), Linux CIFS with the default `serverino`, and a Mac when
  Samba runs without `fruit` or with `fruit:zero_file_id = no`. A Mac with Samba's `fruit`
  defaults makes file IDs up from the path instead, so a link there gets an ID of its own,
  and 2 different folders can share one (`A/B` and `B/A`). So on a network share 2 items
  inside the folder count as 1 only when their kind, size and times match too. A folder with
  the file ID of the selected folder or a folder above it is always refused. Linux CIFS
  mounted with `noserverino` (or once the client stopped using the server's inode numbers)
  keeps no file IDs, so nothing shows there. A link to anything else on the share can't be
  seen by any client.
- Linux FAT and exFAT drives, and CIFS mounted with `noserverino`, give an item a new inode
  number each time the kernel loads it. Lockwell doesn't compare file IDs there. It checks
  the size, the modification and creation times, and the content's digests. FAT and exFAT
  don't keep the change time they show, so that isn't compared there either. A FUSE file
  system that numbers items the same way (exfat-fuse, sshfs) may still make protecting stop
  with `SOURCE_CHANGED` after the copy.
- Lockwell never works across a mount. On macOS and Linux a folder on another device
  (and on Linux any mount, bind mounts of the same file system included) is refused when
  an item is protected, and every cleanup Lockwell does (the original after protecting,
  staging, removed packages) stops before it would enter one. On Windows a volume mounted
  in a folder is a reparse point, which is refused anyway, and a folder on another volume
  (another volume serial number, as with a Windows 11 bind link) is refused the same way. A
  bind link to a folder on the same volume can't be told from a folder.
- On Linux only the mount ID tells a bind mount of the same file system from a folder.
  Lockwell reads it with `statx` (Linux 5.8) or from `/proc/self/fdinfo` (older kernels,
  and sandboxes that refuse `statx`). Where neither works, for example without `/proc`,
  protecting refuses with `UNSUPPORTED_FS` and no cleanup deletes anything. Scanning
  doesn't trigger automounts (Linux reads entries with `statx` and `AT_NO_AUTOMOUNT`). An
  automount point that isn't mounted yet counts as a mount and is refused.

## 12. 1 device at a time (plan section 7.2)

- At most 1 Lockwell device can have an item unlocked or under maintenance at a time.
  Concurrent access is a later design project.
- The claim is advisory. It doesn't stop upstream Cryptomator, other tools or anyone with
  write access. Don't open the same item with other tools while Lockwell uses it.
- If a device crashes or loses the network, its claim stays and other devices show
  **Possibly in use / recovery required**. Claims never expire on a timer and there's no
  automatic takeover. Clearing a stale claim is a guided step after you've checked that
  the other device has closed the item.
- A device with an item unlocked writes a heartbeat into its claim as it unlocks, then every
  30 seconds, and checks that it still holds the claim, each item on its own, so a share that
  doesn't answer holds back no other item. It checks at once when the computer wakes from
  sleep. The guided step shows when the other device was last seen (by that device's clock)
  and refuses while anything in the claim was written less than 3 minutes ago, by the share's
  clock or by the times written in it, whatever state the claim is in: one still being taken,
  or one whose record can't be read (a newer Lockwell's, say), counts too. A heartbeat that
  can't be read means try again. If 3 heartbeats in a row fail, or a check doesn't end within
  45 seconds, the user is told: other devices may soon see the item as unused.
- A device that finds its claim was cleared or taken over (say, a laptop that wakes up after
  another device cleared its claim) makes the item's drive read-only at once and tells the
  user. If the drive can't be made read-only, that's tried again at every check. It locks the
  item as soon as its files are closed, says so, and leaves the other device's claim alone.
  Until it's locked its status stays **Recovery required**, it can't be opened again, and the
  lock reports every refused change that would have saved data (a write, a truncation, a new
  file or a copy) as a change that wasn't saved. Opening a file for writing, changing its
  times, deleting, moving or making a folder is refused without being counted. Before that
  check, programs on that device may still write to the item for up to 30 seconds (up to 5
  more after a wake from sleep). macOS may take a refused write into its own cache, so a
  program there may not hear that its save failed: check the files you changed last.
- A lock that finds another device took the item over before the check did says so too,
  whoever asked for it: the CLI warns and exits with 4, the desktop app shows a warning, and a
  lock nobody asked for keeps a notice. Changes saved after the takeover may conflict with the
  other device's.
- A worker that stops while an item is unlocked ends the item's session at the next check:
  its heartbeat stops and its claim stays for the guided recovery, and the user is told.
- In a folder that a sync service uploads, the heartbeat is written about every 2 minutes
  instead of every 30 seconds, because each one is an upload. The claim is still checked every
  30 seconds.
- A computer that crashed or lost power with an item unlocked finds its own claim when it
  starts again. The desktop app says that the item was left unlocked on this computer and
  clears the claim after a confirmation, about 3 minutes after Lockwell stopped. A notice says
  so at the next start.
- An operation whose computer is gone can be cleared from another computer, after a confirmation
  ([recovery-runbook.md](recovery-runbook.md), section 8). That gives up finishing it.
- A copied package is a separate item with the same IDs. Import rules for duplicates are
  planned.

## 13. Locking (plan section 6.4)

- Locking fails while files are open. Lockwell shows **Close files to lock** and keeps
  the item unlocked. There's no force unmount in v1.
- There's no lock for inactivity. An unlocked item stays unlocked until the user locks it,
  however long nobody uses it. Lockwell locks an item without being asked only after the
  computer sleeps (below, a setting), at logout and shutdown (below), and when another
  device takes the item over (section 12).
- Sleep, screen lock, user switching and logout:
  - Lockwell can't act before the computer sleeps. It notices a wake within about 5 seconds
    by comparing a clock that stops while the computer sleeps with one that doesn't (Linux
    `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME`, macOS `CLOCK_UPTIME_RAW` and `CLOCK_MONOTONIC`,
    Windows `QueryUnbiasedInterruptTime` and `QueryInterruptTime`). Setting the wall clock (an
    NTP step, for example) never counts as sleep, and a sleep of less than about 10 seconds
    isn't noticed. After a wake it checks every item's claim and drive at once, and with the
    setting **Lock items after my computer sleeps** (`--lock-after-sleep` in the CLI, on by
    default) locks every item. One with open files stays unlocked, and the user is told.
  - A locked screen or a switch to another user without sleep isn't noticed. The items stay
    unlocked.
  - Logout and shutdown: on macOS and Linux the controller locks every item it can when it
    gets SIGTERM (or SIGHUP or SIGINT), then exits. It waits for an unlock that's still
    running, and tries again while programs close their files, 1 round of locks at a time,
    for about 9 seconds. It stops within about 15 seconds in all. Its workers ignore these
    signals, so they're still there to unmount. An item that's still unlocked when time is up
    stays mounted until its files close, without a clean lock. The user gets a notice for it that
    says how to clear its claim, which works once its files are closed and about 3 minutes after
    Lockwell stopped.
  - Windows gives a program without a window about 5 seconds at a logoff or a shutdown, then ends
    it. Lockwell asks Windows to end the apps first, then itself, then its workers, and locks
    what it can in about 3.5 seconds. An item that isn't locked in time keeps its claim, changes
    still being written may be lost, and the next start of Lockwell says so. Lock your items
    before you shut down. Not tested with a real shutdown yet. Ctrl-C in a foreground controller
    gets the longer time above.
  - Windows: closing the console window of a controller started in the foreground
    (`lockwell controller`) leaves it about 5 seconds before Windows ends it. Lockwell locks
    what it can in that time and leaves a notice for each item still unlocked. Stop it with
    Ctrl-C or `lockwell shutdown` instead.
  - On Linux, logind keeps a user's processes running after logout unless it's set to end
    them (`KillUserProcesses`). Then nothing locks at logout, and the items stay unlocked
    until the user locks them.
- If the NAS or Tailscale drops during a session, Lockwell never reports writes as
  saved without confirmation. The item may need recovery.
- A save can fail after the program closed the file, for example on a full disk or a share
  that went away. On Linux the program gets an error when it closes the file. On macOS
  (macFUSE's FSKit backend drops that error) and Windows (closing a file there can't report
  one) the program thinks the save worked. Lockwell counts such files either way, and also a
  file whose write failed on its own while it was open (a share that went away for a moment),
  which macOS and Windows may already have reported to the program as saved. Locking
  then still works, because the vault is consistent, but it warns that the last changes to
  some files didn't reach storage (the CLI exits with 4). It says how many files, never which:
  check the files you changed last. After a lock nobody asked for (after sleep, a lost claim, a
  shutdown), the desktop app shows that warning, or without it `lockwell sessions` shows it
  the next time it runs.
- If an unlocked item's drive goes away without Lockwell (ejected, or its file system stopped
  responding), or Lockwell can't confirm the final flush, locking ends the session and keeps
  the claim. Check the item's files, then clear the claim with `lockwell recover-claim`.
- On macOS and Linux a drive is mounted on an empty private folder. Once the drive went away,
  that folder is an ordinary one, and a program that saves by path would write there,
  unencrypted. At its next check (within 30 seconds) Lockwell makes the folder read-only,
  moves anything saved there to `<folder>.unsaved` next to it, never deleting it, tells the
  user where, and locks the item, which ends the session. Move those files into the item and
  delete that folder. On Linux it's usually in the runtime folder (`XDG_RUNTIME_DIR` or
  `/run/user/<uid>`), which the system empties at logout (section 14).
- On macOS and Linux, locking writes out everything cached for the volume that holds the item
  (1 call, about 0.1 seconds on a Mac's internal disk), so new folders and renames survive a
  power cut right after the lock. On Windows a lock forces each changed file, but not the
  folder changes.

## 14. Platforms and integration (plan sections 9, 14.2)

- Windows 11 x64 comes first. Windows on ARM, other Windows versions, macOS versions and
  CPU types, and Linux distributions are supported only after they're tested.
- Linux: the first target is GNOME and Nautilus on 1 Ubuntu LTS release. `lockwell
  register-shell` gives Nautilus 3 scripts (right-click, **Scripts**: **Lock with
  Lockwell**, **Unlock with Lockwell** and **Remove protection with Lockwell**), not entries
  in the main menu. Dolphin and Nemo get right-click entries: **Lock folder** and **Lock
  file**, and **Unlock**, **Lock** and **Remove protection** on a protected item, with the
  app's icon. None of them can show an entry on 1 file and not on another, so a protected
  item gets both Unlock and Lock whether it's locked or not, unlike on Windows and macOS.
  Thunar and Caja get none. Several selected items, or a remote (GVfs)
  folder the file manager opened itself, show a message instead, and so does an entry that
  doesn't fit the item (a Lock entry on a protected item names the right one). None of these
  have been tried in a real desktop session. `lockwell unregister-shell` removes them, and takes
  Lockwell out of the default apps in `mimeapps.list`.
- macOS Finder menus come from a Finder Sync extension, turned on by `lockwell
  register-shell` ([packaging/macos/README.md](../packaging/macos/README.md)). It monitors
  every local folder (`/`), so its entries appear everywhere, but only while it's turned on in
  System Settings. There's no Quick Action fallback for when it's off: lock items from the
  app's **Lock folder** and **Lock file** buttons then. The extension shows no badges.
  Packages (apps, bundles, documents such as `.rtfd`) get no Lockwell entries. When 2 Finder
  Sync extensions claim 1 folder, Finder picks 1 of them, so in the folders of sync apps that
  still use Finder Sync (Nextcloud's classic mode, Synology Drive, MEGA) either their entries
  or Lockwell's may not show.
- Windows: protected items don't show **Lock file**. A locked item shows **Unlock** and an
  unlocked one **Open** and **Lock**, because the controller rewrites the entries' conditions
  as items lock and unlock. A change made while the controller can't write to the registry
  shows from its next try, 5 seconds later at most. An item unlocked through another path to
  the same file, a mapped drive and its share name for example, shows **Unlock**, which then
  shows its unlocked view. Windows 11 shows Lockwell's entries
  only under **Show more options**: the compact menu needs a signed sparse package
  ([packaging/windows/README.md](../packaging/windows/README.md)). Protected files and
  protected folders still share 1 icon.
- `lockwell://` URLs reach the macOS app from any program, and from web pages after the
  browser asks. They can only open Lockwell's dialogs, or lock an item now (threat model T23).
  An unlock dialog such a URL opened doesn't ask for Touch ID until the user clicks
  **Unlock with Touch ID**. For an item that's unlocked already, it only says so: the item is
  shown again only after a click on **Show folder** or **Open file**.
- A request for a dialog that's already open (the same action on the same item) brings it
  forward. It runs it again, so it shows what's true now, only when its page can go out of
  date (the item is already locked or unlocked, a lock notice, an error) and nobody may be
  typing in it or waiting for an operation or a message box.
  A page that says what an action did (a warning that changes weren't saved, where the files
  went, where the original was kept) never runs again: it stays until you close it.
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
- Linux: the desktop app needs WebKitGTK 4.1. Without `XDG_RUNTIME_DIR` (no desktop login
  session) Lockwell refuses to start. It uses that folder only when it's yours and private
  (mode `0700`), as the XDG spec requires. When it isn't (`/tmp`, for example), another
  account could take Lockwell's folder there first. Then the login session's own runtime
  folder, `/run/user/<uid>`, is used if it's private, and only without one Lockwell's data
  folder (`~/.local/state/lockwell` by default, so mounts go in
  `~/.local/state/lockwell/mounts`). A runtime folder is outside the home folder and is
  emptied at logout. The data folder is inside it, where a home backup that crosses into
  other file systems, or a sync of the whole home folder, could read the unlocked files.
- macOS and Linux: unlocking is refused (`MOUNT_FAILED`) when the folder Lockwell mounts
  items in is inside a folder a sync service copies to other devices. That folder carries a
  `CACHEDIR.TAG`, so backup tools that honour cache tags (borg, restic and GNU tar with
  `--exclude-caches`) skip the unlocked views.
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
- macOS: the engine loads macFUSE's library (`/usr/local/lib/libfuse.2.dylib`), and the parts
  of macFUSE it loads and runs (in `/Library/Filesystems/macfuse.fs`), only when each of them
  and every folder above belongs to root or to you, and no account other than the
  administrators can change it. The engine gets every password, and the library runs inside
  it. Otherwise unlocking fails with `DEPENDENCY_MISSING`. The error names the folder or file,
  what's wrong with it (another account owns it, for example) and the command that fixes it,
  such as `sudo chown -h root /usr/local/lib` when another account set up Homebrew on an
  Intel Mac.
- In an unlocked item on macOS, `._*` (AppleDouble) and `.DS_Store` files are hidden and
  can't be created, and extended attributes (Finder tags among them) can't be set: a vault
  keeps neither ([packaging/macos/README.md](../packaging/macos/README.md)). Items protected
  with such files in them keep them, but they don't show while unlocked. They come back with
  remove protection. A folder that holds only such files looks empty, but deleting it fails
  with "Directory not empty": an unlocked item never deletes what a folder holds along with
  the folder, on any platform. Delete such a folder after remove protection. On exFAT, FAT
  and SMB shares without stream support, macOS also writes `._` files next to the encrypted
  files in the item's storage. They aren't part of the vault and Lockwell ignores them. In a
  folder you protect on such a drive, macOS keeps each item's extended attributes in a `._`
  file next to it. Those are protected as ordinary files, and cleanup deletes each one right
  after its item (macOS often deletes it first).
- On Linux, a rename with flags (`renameat2` with `RENAME_EXCHANGE` or `RENAME_NOREPLACE`,
  for example `mv --exchange`) fails with "Invalid argument" in an unlocked item. Programs
  that use them fall back to a plain rename or to their own check.
- Making a link in an unlocked item fails with "Operation not permitted" (a hard link on
  macOS: "Function not implemented"), because remove protection couldn't restore it. Windows
  still shows an input/output error.
- On macOS, swapping 2 items in an unlocked item (`renamex_np` with `RENAME_SWAP`) replaces
  the second with the first and reports success: the second item's old content is lost. FSKit
  passes the swap to macFUSE as a plain rename over the target, although the drive reports
  that it can't swap, so Lockwell can't tell it apart or refuse it (measured with macFUSE 5.5
  on macOS 26). Apple's safe save in Cocoa apps wasn't affected in testing. `RENAME_EXCL` and
  `exchangedata` are refused as they should be. This needs a fix in macFUSE or FSKit.
- A new name in an unlocked item that remove protection couldn't restore is refused when a
  program makes it: a name that isn't valid on Windows, macOS and Linux (section 10, such as
  `Meeting 12:08.txt` or `aux.c`) or that Lockwell reserves fails with "Invalid argument", and
  a name that differs from another one in its folder only in letter case or Unicode form
  (`Report.txt` next to `report.txt`) fails with "File exists". Windows refuses most such names
  itself. Names already in the item, from another client or an older Lockwell, keep working,
  and renaming them to a valid name fixes them. If remove protection still finds one, it
  stops with `PATH_UNSAFE` and names the entry: the CLI prints `Inside the item: <path>`,
  and the desktop app shows it under the error. Unlock the item, rename or move that entry,
  and try again. Only the first such entry is named each time. While an item is unlocked,
  names in a folder of more than 1,000,000 items aren't checked for letter-case or Unicode
  twins: listing it again and again would stall every program that uses it. Remove
  protection still refuses them and names them.
- Changing permissions in an unlocked item (`chmod`) is accepted and changes nothing: a vault
  keeps no permissions (section 10), so files keep showing the same ones.
- A new file in an unlocked item always gets read and write permission for you (and a new
  folder search permission too), whatever mode the program asks for. git makes its objects
  read-only, for example. Files an older Lockwell let a program make with no read permission
  can stop remove protection with `PERMISSION_DENIED`, and the error names the file. Give the
  item's encrypted files back read and write permission (`chmod -R u+rw` on its package folder
  in `.lockwell-data`) and try again.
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
- Lockwell doesn't run as administrator: started with administrator rights (or as root on
  macOS and Linux), it stops with a message. Run it as the normal signed-in user. On Windows
  that covers an elevated window, a token with the Administrators group turned on, and SYSTEM.
  So with User Account Control off, or as the built-in Administrator account, where every
  program runs with full rights, Lockwell refuses to start: use a standard account. Its
  controller also refuses requests from programs with fewer rights than itself.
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
  number, so Lockwell can't fix this itself. The README tells users what to do
  ([Good to know before you start](../README.md#good-to-know-before-you-start)): in
  JetBrains IDEs, turn off "safe write" in the system settings.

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
    their long, canonical form and by file ID, so short (8.3) names, `\\?\` paths and
    junctions are found too.
  - macOS: iCloud Drive, the services in `~/Library/CloudStorage` (Google Drive, OneDrive,
    Dropbox and other File Provider services), and `~/Desktop` and `~/Documents` while
    iCloud's **Desktop & Documents Folders** is on (Finder's setting for it, or iCloud
    Drive's link to the folder). After it's turned off, the folders that stay in iCloud
    Drive count, the new ones in the home folder don't.
  - Linux: the folder the OneDrive client for Linux syncs: `sync_dir` in
    `~/.config/onedrive/config`, or `~/OneDrive` once the client is set up. A second account
    set up with its own settings folder (`--confdir`) isn't found.
  - Everywhere: the marker files of Dropbox, Syncthing, Resilio Sync, Nextcloud and
    ownCloud (their sync journal, `.sync_<hex>.db`), a mirrored Google Drive, Synology Drive
    (`.SynologyWorkingDirectory`), MEGA (`.debris`), FreeFileSync (`.sync.ffs_db`, or
    `sync.ffs_db` from older versions) and OneDrive's classic client (the GUID file in the
    folder it syncs). To find the journal, Lockwell lists the item's folder and the folders
    above it. `~/.dropbox` (Dropbox's settings folder) doesn't count, and neither does a
    `.sync` folder that isn't Resilio Sync's.

  Lockwell checks the item's folder as given and with every link resolved, so a link into
  a sync folder (`~/Dropbox` on a Mac is one) counts. So do another letter case and the
  `/System/Volumes/Data/Users/…` form of a path on a Mac: names compare without case, and
  the home folder compares by device and inode. When a link on the way leads nowhere or
  can't be followed, a sync folder behind it can't be ruled out, and the item counts as
  synced ("a sync service"). A Linux bind mount of a folder inside a sync folder isn't
  recognised: nothing on the way leads to the sync folder's top.

  One it doesn't know is treated like any other folder. A read-only unlock doesn't
  change the content of the item's files, but it changes 2 things. Each encrypted file a
  program reads gets a new access time when the file closes (cryptofs 2.12.1 sets it, read-only
  or not), which changes the file's change time too: on a share that's a small write, and a
  sync service that watches those times may upload the file again. And when it lists a
  folder that holds a conflict copy
  a sync service made of an encrypted file (`<name> (1).c9r`, for example), the encryption
  library (cryptofs 2.12.1) tidies it up on the share. It renames the copy so it shows as a
  file of its own, moves it to the original's name when the original is missing, or deletes
  it when it duplicates a folder or link record. The sync service then copies that change to
  the other devices. cryptofs has no switch for this: its read-only mode doesn't
  cover it, and it could only be chosen before the password is checked anyway.
- Lockwell remembers for 2 minutes whether a folder is synced, so a sync service that was just
  set up is noticed a little later.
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
  the desktop app opens it with its default app. A program, script or installer never starts
  that way: its folder opens instead. That's judged by the name too: on macOS and Linux a name
  made only of an extension (`.jar`, `.msi`, `.desktop`) counts as that type, as on Windows,
  and Office add-in manifests (`.vsto`), Windows provisioning packages (`.ppkg`) and Access
  macros (`.mam`) count as programs. `lockwell open --no-launch` only mounts.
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
- On Linux, a package upgrade while Lockwell runs replaces the files the running Lockwell
  started from. It then starts the engine from where it was started, which holds the new
  version's files. When that fails, the error says Lockwell was updated while it was running:
  lock every item, then quit Lockwell and start it again.
- Uninstalling never deletes protected data or recovery material. Mount drivers that
  other apps may use aren't removed automatically.
- Diagnostics are opt-in and redacted by default, but paths and IDs can still be
  sensitive. Review an export before sharing it.
