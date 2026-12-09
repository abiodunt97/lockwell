# Linux packaging notes

## Install layout

Put the 2 programs, the worker and a Java runtime in 1 folder, the same layout as on
Windows:

```text
<install folder>/
    lockwell                    the CLI and the controller
    lockwell-desktop            the app
    engine/lockwell-worker.jar
    runtime/bin/java            a Java 25 runtime (a JRE, or one made with jlink)
```

A release build only ever starts the runtime and worker in that folder. Debug builds also
honour `LOCKWELL_JAVA` and `LOCKWELL_WORKER_JAR`.

The desktop app needs WebKitGTK 4.1 and GTK 3 at run time (`libwebkit2gtk-4.1-0` on
Ubuntu 24.04). File dialogs go through the XDG desktop portal, which GNOME and KDE
provide. Mounting needs FUSE 3 (`fuse3`) and access to `/dev/fuse`.

## Registration for 1 user

```bash
<install folder>/lockwell register-shell
```

This writes these files under `$XDG_DATA_HOME` (default `~/.local/share`) and needs no root
rights:

| File | What it does |
| --- | --- |
| `applications/lockwell.desktop` | Opens `.lwfolder` and `.lwfile` items with the desktop app, and lists Lockwell in the app menu |
| `mime/packages/lockwell.xml` | The types `application/x-lockwell-folder` and `application/x-lockwell-file` |
| `icons/hicolor/256x256/apps/lockwell.png` | The icon |
| `lockwell/file-manager-action` | The script every file manager entry below runs |
| `nautilus/scripts/Lock with Lockwell…`, `Unlock with Lockwell`, `Lock now with Lockwell` | Nautilus (GNOME Files): right-click, **Scripts** |
| `kio/servicemenus/lockwell-folder.desktop`, `lockwell-file.desktop`, `lockwell-item.desktop` | Dolphin (KDE Plasma 5.24 and later, KIO 5.85): right-click, **Actions** |
| `nemo/actions/lockwell-*.nemo_action` (6 files) | Nemo (Cinnamon): right-click |

Then it runs `update-mime-database`, `update-desktop-database` and
`xdg-mime default lockwell.desktop` for the 2 types, each only if it's installed. The
desktop entry runs the app by its full path, in double quotes. A path with `"`, `` ` ``,
`$`, `\`, `%` or a control character is refused. When the data folder's own path has 1 of
those, the Dolphin and Nemo entries are left out (their `Exec` lines can't hold it) and
`register-shell` says so. Everything else is still written.

### The right-click entries

Each entry says what it does on the item it's shown for. "Lock" always means protecting a
folder or file, "Lock now" closing an unlocked item, as on Windows and macOS.

| File manager | Ordinary folder | Ordinary file | Protected item (`.lwfolder`, `.lwfile`) |
| --- | --- | --- | --- |
| Dolphin | Lock folder… | Lock file… | Unlock, Lock now, Change password…, Remove protection… |
| Nemo | Lock folder… | Lock file… | Unlock, Lock now, Change password…, Remove protection… |
| Nautilus, under Scripts | Lock with Lockwell… | Lock with Lockwell… | Unlock with Lockwell, Lock now with Lockwell |

Dolphin leaves the protected item types out of "Lock file…" (`ExcludeServiceTypes`), and
shows the entries only for 1 local item (`X-KDE-MaxNumberOfUrls=1`,
`X-KDE-Protocols=file`). Nemo shows them for 1 item, but can't leave the protected types out
of "Lock file…". Nautilus shows every script for every item. Where an entry can't be hidden,
the script refuses the wrong kind of item with a message that names the right entry.

The script (`file-manager-action`) gets the action and the selection. It runs the desktop
app with `protect-folder`, `protect-file`, `open`, `lock`, `change-password` or `restore`
and the item's full path as 1 argument, never as part of a command. It refuses, with a
message instead of doing nothing:

- more than 1 selected item (Lockwell works on 1 at a time),
- no item, which is what Nautilus and Nemo pass for a remote location they opened
  themselves (`sftp://`, `smb://` through GVfs). Mount the share as a folder instead,
- an item that's gone, and an item of the wrong kind (above).

The message shows with `zenity`, `kdialog` or `notify-send`, whichever is installed first in
that order. Without any of them the desktop app opens its "Invalid Lockwell request" page.

Thunar (Xfce) and Caja (MATE) get no entries. Thunar keeps its custom actions in 1 file,
`~/.config/Thunar/uca.xml`, that the user edits in its settings, so Lockwell doesn't write
into it. To add one by hand: Edit, Configure custom actions, a new action whose command is
the script's full path followed by `protect %F` (for example
`/home/sam/.local/share/lockwell/file-manager-action protect %F`), shown for directories and
other files, and 1 more per verb (`open`, `lock`) shown for `*.lwfolder;*.lwfile`. Caja runs scripts
from `~/.config/caja/scripts` the way Nautilus does: copying the 3 Nautilus scripts there
works.

### Unregistering

`lockwell unregister-shell` removes every file above, the script from older builds
(`nautilus/scripts/Lock with Lockwell`, which locked a protected item now), and the
`lockwell` folder when nothing else is in it. It refreshes the databases. It also takes
`lockwell.desktop` out of the `[Default Applications]` and `[Added Associations]` sections of
`$XDG_CONFIG_HOME/mimeapps.list` (default `~/.config/mimeapps.list`) and of the older
`$XDG_DATA_HOME/applications/mimeapps.list`. A line that named only Lockwell goes, other
apps on the same line stay, and nothing else in the file changes. A `mimeapps.list` that's a
link (a dotfiles folder) is changed where it leads and keeps its mode. When a list can't be
changed, unregistering still finishes and says which one.

The files are generated by `crates/platform-api/src/assoc.rs` and written by
`crates/platform-api/src/xdg.rs`. [`lockwell.desktop`](lockwell.desktop) and
[`lockwell-mime.xml`](lockwell-mime.xml) here are the system-wide versions for a package,
which run `lockwell-desktop` from `PATH`. A test checks that they match the generator. A
package would also install the script and the file manager entries system-wide
(`/usr/share/kio/servicemenus`, `/usr/share/nemo/actions`).

## Where unlocked items are mounted

An unlocked item is mounted in `$XDG_RUNTIME_DIR/lockwell/mounts/<session>`, which is in
memory, outside the home folder, and goes away at logout. When `XDG_RUNTIME_DIR` isn't a
private folder of this user (after `su`, or in a misconfigured session), Lockwell uses the
login session's own `/run/user/<uid>` if that one is private. Only without either does it use
`~/.local/state/lockwell/mounts`.

That last folder is in the home folder, which costs something: a backup of the home folder
that crosses into other file systems reads the decrypted files of every item unlocked while
it runs, and a sync service that copies the home folder would upload them. So:

- the mounts folder holds a `CACHEDIR.TAG`, which borg, restic and GNU tar skip with
  `--exclude-caches` (and `--one-file-system` skips every unlocked item anyway),
- unlocking refuses (`MOUNT_FAILED`) when a sync service Lockwell recognises copies the
  mounts folder or a folder above it, on every platform.

`~/.cache` would be skipped by more backup tools, but cleaners empty it, and emptying it
while an item is unlocked would delete the item's files through the mount. `/tmp` is shared
with other accounts, which could make the folder first.

## What Linux adds to the protect checks

Before anything changes, protecting a folder refuses what Lockwell couldn't carry or clean
up on Linux ([limitations section 10](../../docs/limitations.md)):

- Any mount inside the folder: another device, and also a bind mount from the same file
  system or a btrfs subvolume, which the kernel reports through `statx` as a mount root or
  another mount. Cleanup never enters one either.
- The immutable and append-only attributes (`chattr +i`, `+a`), read with `statx`, or with
  the `FS_IOC_GETFLAGS` ioctl on kernels without it. Only root can clear them
  (`sudo chattr -i`).
- A folder another account owns that yours can't write to, such as one `sudo` or a Docker
  container left owned by root. Take ownership (`sudo chown -R`) first. POSIX ACLs can't
  deny a deletion (they only grant read, write and search), so the kernel's write and
  search check on the folder, which this uses, covers them.

The freedesktop.org descriptive attributes (`user.xdg.*`, such as the download address
Chrome notes or KDE's tags and comments) and POSIX ACLs are dropped with a warning. Other
extended attributes are refused.

## Locale

Java on Linux reads and writes file names in the locale's character set. When the
inherited locale isn't UTF-8 (`LANG` unset, as in some services and minimal sessions),
Lockwell starts the worker with `LC_ALL=C.UTF-8`, so names outside ASCII still work.

## Not done yet

- A deb package, then AppImage or Flatpak (plan section 9.3).
- A Nautilus extension with entries in the main right-click menu instead of under Scripts
  (it needs `python3-nautilus`). Thunar and Caja entries (see above).
- Session lock events.
