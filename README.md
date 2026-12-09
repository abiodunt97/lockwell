# Lockwell

**Lock your folders and files with a password, right from File Explorer.**

> [!WARNING]
> Lockwell is still being built and tested. Don't use it on files you can't afford to
> lose. Try it on copies first, and keep a backup of anything that matters.

## What is Lockwell?

Lockwell is a free app for Windows, macOS and Linux that puts a password on a folder or a
single file. The steps below show Windows. On a Mac or on Linux it works the same way, with
the differences in [Install on macOS](#install-on-macos) and
[Install on Linux](#install-on-linux).

Right-click a folder, choose **Lock folder…** and pick a password. Lockwell encrypts
everything inside and replaces the folder with a locked item. Without the password, nobody
can read your files, even if they copy them.

When you need your files, double-click the locked item and type the password. Your files
open in File Explorer on a new drive, such as `V:`. Work with them as usual. When you're
done, lock the item again and the drive goes away.

- **Your files stay on your computer.** Lockwell encrypts them on your own PC. There's no
  account, no cloud service and no tracking.
- **1 password per item.** Every locked folder or file has its own password.
- **Single files too.** Lock 1 file, such as a scan of your passport. When you unlock it,
  it opens straight in its usual app.
- **You're not tied to Lockwell.** Each locked item is a standard
  [Cryptomator](https://cryptomator.org/) vault, an open format. See
  [Get your files back without Lockwell](#get-your-files-back-without-lockwell).

## How it works

### 1. Lock a folder

In File Explorer, right-click a folder and choose **Lock folder…**. On Windows 11 it's
under **Show more options**. You can also open the Lockwell app and click **Lock folder**.

1. Type a password of at least 12 characters, twice.
2. Choose what happens to the original folder. Lockwell deletes it by default, but only
   after it has checked the encrypted copy.
3. Close any apps that use the folder, then tick the box to confirm.
4. Click **Lock folder**.

<img src="docs/images/lock-folder.png" width="420" alt="The Lock Finance window. It shows the folder's size and the space it needs, 2 password boxes with the rule of at least 12 characters, an optional password reminder, a choice to keep or delete the original folder, a confirmation box and a Lock folder button.">

Lockwell copies and encrypts every file, then checks the copy. A big folder can take a
while.

<img src="docs/images/locking-progress.png" width="420" alt="The Locking folder window, encrypting 31 of 48 files, with a progress bar and a Cancel button.">

When it's done, your folder is replaced by 2 things:

```text
Before locking                  After locking

D:\Documents\                   D:\Documents\
    Finance\                        Finance.lwfolder
        Budget.xlsx                 .lockwell-data\
        Receipts\
```

- `Finance.lwfolder` is the locked item. Double-click it to unlock your files.
- `.lockwell-data` holds your files in encrypted form. Leave it where it is.

### 2. Unlock it

Double-click the locked item and type your password.

<img src="docs/images/unlock.png" width="380" alt="The Unlock Finance window with a password box and an Unlock button.">

Your files open in File Explorer on a new drive, such as `V:`. Open, edit, add and delete
files there as you would in any folder. Everything you save is encrypted straight away.

After a wrong password, Lockwell makes you wait a little longer before the next try.

### 3. Lock it again

Close the files you had open. Then right-click the locked item and choose **Lock now**, or
click **Lock now** in the Lockwell app. The drive goes away and your files are encrypted
again.

Lockwell won't lock an item while a file in it is still open, so you don't lose unsaved
work. It asks you to close the file first.

Lockwell also locks an item by itself 5 minutes after you last opened it. If a file in it
is still open, the item stays unlocked. You can change the time in **Settings**.

### Lock a single file

It works the same way. Right-click a file and choose **Lock file…**. `Passport.pdf`
becomes `Passport.pdf.lwfile`. When you unlock it, the file opens in its usual app, for
example your PDF reader.

To keep you safe, Lockwell never starts a locked program or script this way. It shows the
file's drive instead.

### The Lockwell app

Open the Lockwell app (`lockwell-desktop.exe`) to see all your locked items in 1 place.
From here you can unlock them, lock them, change a password, see a password reminder or
remove protection. Each item says whether it's locked, unlocked, open on another device or
waiting for recovery.

<img src="docs/images/protected-items.png" width="720" alt="The Lockwell app's Protected items page. It lists Finance, which is unlocked, and Passport.pdf and Tax returns, which are locked. Each has buttons to unlock or show it, lock it now, change its password, see its password reminder and remove protection.">

**Settings** lets you choose how many minutes Lockwell waits before it locks an unused item
by itself, whether it locks items after your computer sleeps, how items in a sync folder
(OneDrive, Dropbox and others) unlock, and whether it keeps or deletes the original when you
lock something. Under **What Lockwell uses** it shows whether Lockwell found everything it
needs to run.

<img src="docs/images/settings.png" width="720" alt="The Settings page with the minutes before unused items lock, Lock items after my computer sleeps, how items in sync folders unlock, the keep-the-original option, and What Lockwell uses, showing that the encryption engine, the Java runtime and drive support (WinFsp) were found.">

The **Recovery** page lists any task that was cut off, for example by a crash, and helps
you finish it or undo it safely.

### Remove protection

To turn a locked item back into a normal folder or file, right-click it and choose
**Remove protection…**. Type the password and tick the box. Lockwell puts your files back
next to the locked item and checks them. You can keep the encrypted copy or delete it.

<img src="docs/images/remove-protection.png" width="400" alt="The Remove protection window with a password box, an optional new name, a confirmation box, and a choice to keep or delete the encrypted copy.">

## Good to know before you start

- **There's no way to reset a forgotten password.** Nobody can get your files back without
  it, not even the people who made Lockwell. Keep your password somewhere safe.
- **Keep the 2 parts together.** The `.lwfolder` (or `.lwfile`) and the `.lockwell-data`
  folder belong together. If you move only the `.lwfolder`, Lockwell can't find your files.
  To move a locked item, lock it and move the whole folder that holds both parts. Renaming
  the `.lwfolder` is fine.
- **Your files open in a new place.** Unlocked files appear on a drive such as `V:`, not in
  the old folder. Shortcuts and recent-file lists that pointed to the old folder stop
  working.
- **Deleting the original isn't the same as wiping it.** Lockwell doesn't put the original
  in the Recycle Bin, but backups, File History and OneDrive version history may still hold
  unencrypted copies. Lockwell doesn't touch those. Check them yourself.
- **You need free space.** While it locks a folder, Lockwell keeps the original and the
  encrypted copy side by side. Make sure there's room for both.
- **Close apps and pause syncing first.** Nothing else should change the folder while
  Lockwell locks it. Pause OneDrive, Dropbox and backup apps until it's done.
- **Some things can't be locked.** Lockwell refuses whole drives, Windows system folders,
  folders with OneDrive online-only files, and folders with links to other places
  (symbolic links and junctions). It tells you before it changes anything.
- **The name stays visible.** Anyone who can see the folder can see the locked item's
  name, for example `Finance.lwfolder`. Rename it if the name itself is private. For a
  locked file, the name shows the original file name.
- **Lockwell protects locked items.** While an item is unlocked, any app on your PC can
  read it, and so can malware. Turn on BitLocker or Device Encryption as well, and lock
  items when you're done.

The full list is in [Known limitations](docs/limitations.md).

## Install

Lockwell doesn't have an installer yet. For now, [build it from source](#build-from-source)
and then set it up by hand with the steps below. These steps are for Windows 11 (64-bit).
For a Mac or Linux, see [Install on macOS](#install-on-macos) or
[Install on Linux](#install-on-linux).

Run Lockwell from a standard Windows account. With User Account Control turned off, or as
the built-in Administrator account, every program has full rights, and Lockwell refuses to
start.

### 1. Install WinFsp

[WinFsp](https://winfsp.dev/rel/) is a free driver that lets Lockwell show your unlocked
files as a drive. Download the installer, run it and keep the default options. This step
needs admin rights.

### 2. Get Java

Lockwell does its encryption in a small Java program, so it needs Java 25. Go to
[Adoptium](https://adoptium.net/temurin/releases/), choose **Windows**, **x64**, **JRE**
and version **25**, and download the **.zip** file. Extract it. You get a folder with a
name like `jdk-25.0.5+11-jre`. Rename that folder to `runtime`.

### 3. Put the files in 1 folder

Make a folder for Lockwell, such as `C:\Program Files\Lockwell`. Its full path must use
only English letters (A to Z), digits, spaces and common symbols. Letters with accents or
from other alphabets stop Java from starting.

Copy the files into it so it looks like this:

```text
C:\Program Files\Lockwell\
    lockwell.exe
    lockwell-desktop.exe
    engine\
        lockwell-worker.jar
    runtime\
        bin\
            java.exe
        (the rest of the Java folder)
```

### 4. Add Lockwell to File Explorer

Open PowerShell and run:

```powershell
& "C:\Program Files\Lockwell\lockwell.exe" register-shell
```

This adds **Lock folder…** and **Lock file…** to the right-click menu, and lets you
double-click locked items to open them. It only changes settings for your own Windows
account and doesn't need admin rights.

### 5. Check that it works

```powershell
& "C:\Program Files\Lockwell\lockwell.exe" doctor
```

If everything is in place, you see the encryption engine, the Java version and WinFsp:

```text
cryptomator-v8 cryptofs 2.8.0 on Java 25.0.5.1
Mount providers: WinFsp
```

To open the Lockwell app, double-click `lockwell-desktop.exe`. Right-click it and choose
**Pin to Start** to find it more easily later.

### Uninstall

1. Lock all your items. In the Lockwell app, click **Lock all**.
2. In PowerShell, remove Lockwell from File Explorer and stop its background process:

   ```powershell
   & "C:\Program Files\Lockwell\lockwell.exe" unregister-shell
   & "C:\Program Files\Lockwell\lockwell.exe" shutdown
   ```

3. Delete the Lockwell folder.

Uninstalling never touches your locked items. They stay locked, and you need Lockwell or
Cryptomator to open them again. If you want your files back as normal folders, use
**Remove protection** on each item before you uninstall.

Lockwell keeps its list of items, its settings and its logs in `%LOCALAPPDATA%\Lockwell`.
You can delete that folder too once nothing is unlocked and the **Recovery** page is empty.

## Install on macOS

1. Build the app on your Mac. You need the tools in [Build from source](#build-from-source)
   and the Xcode command line tools (`xcode-select --install`). Then run:

   ```bash
   bash scripts/bundle-macos.sh
   ```

   It builds everything and makes `target/bundle/macos/Lockwell.app`, with its own Java
   runtime inside. It's signed for your Mac only, so don't copy it to another one.
2. Move **Lockwell.app** to your **Applications** folder. Then add Lockwell to Finder:

   ```bash
   /Applications/Lockwell.app/Contents/MacOS/lockwell register-shell
   ```

   From then on, double-clicking a locked item opens Lockwell, and right-clicking a folder
   or file shows **Lock folder…** or **Lock file…**. A locked item gets **Unlock**, **Lock
   now**, **Change password…** and **Remove protection…**. You can turn these entries off in
   **System Settings** > **General** > **Login Items & Extensions**.
3. The first time you unlock an item, Lockwell offers to install
   [macFUSE](https://macfuse.github.io/), a free add-on it needs to show your unlocked files.
   Click **Install macFUSE** and type your Mac password when macOS asks. Lockwell then opens
   **System Settings**: under **General** > **Login Items & Extensions** > **File System
   Extensions**, turn on **macFUSE**. Lockwell carries on by itself. Don't follow any prompt
   to restart and lower your Mac's security: Lockwell doesn't need that. Without macFUSE you
   can still lock items, change their passwords and remove protection, but not unlock them.

You can also lock a folder or file from the Lockwell app: click **Lock folder** or
**Lock file**.

To unlock items with Touch ID instead of typing the password, turn on **Allow unlocking with
Touch ID on this Mac** in the app's **Settings**. Then, when you unlock an item, tick **Unlock
this item with Touch ID next time**. Lockwell keeps that item's password on this Mac, sealed
so that only a fingerprint opens it. That's a convenience with a cost: anyone whose
fingerprint is on your Mac can then open the item. You can always type the password instead.

Your unlocked files appear in a folder inside `~/Library/Application Support/Lockwell`,
which Finder opens for you. Lockwell keeps its list of items and its settings in that same
folder, and its logs in `~/Library/Logs/Lockwell`.

## Install on Linux

These steps are tested on Ubuntu 24.04 with GNOME. Other distributions and desktops should
work, but haven't been tried.

1. Install the libraries Lockwell needs:

   ```bash
   sudo apt install fuse3 libwebkit2gtk-4.1-0
   ```

2. [Build Lockwell from source](#build-from-source), and download a Java 25 runtime: on
   [Adoptium](https://adoptium.net/temurin/releases/) choose **Linux**, your CPU (**x64** or
   **aarch64**), **JRE** and version **25**, and download the **.tar.gz** file. Extract it
   and rename the folder to `runtime`.
3. Put the files in 1 folder, such as `~/.local/opt/lockwell`:

   ```text
   ~/.local/opt/lockwell/
       lockwell
       lockwell-desktop
       engine/
           lockwell-worker.jar
       runtime/
           bin/
               java
           (the rest of the Java folder)
   ```

4. Add Lockwell to your desktop:

   ```bash
   ~/.local/opt/lockwell/lockwell register-shell
   ```

   This lets you double-click locked items to open them and adds Lockwell to your apps. In
   Files (Nautilus) it adds **Lock with Lockwell…**, **Unlock with Lockwell** and **Lock now
   with Lockwell** to the right-click menu, under **Scripts**. In Dolphin and Nemo it adds
   **Lock folder…** and **Lock file…** to the right-click menu, and **Unlock**, **Lock now**,
   **Change password…** and **Remove protection…** for a locked item. It only changes
   settings for your own account. `lockwell unregister-shell` removes them again and takes
   Lockwell out of your default apps.
5. Check that it works with `~/.local/opt/lockwell/lockwell doctor`. It should list
   **FUSE** as a mount provider.

Your unlocked files appear in a folder inside `$XDG_RUNTIME_DIR/lockwell`, which the Files
app opens for you. Only your own account can open it, not even root. If `$XDG_RUNTIME_DIR`
isn't private to you, Lockwell uses `/run/user/<your user ID>/lockwell` when that one is,
and otherwise `~/.local/state/lockwell/mounts`. That last one is in your home folder, so
Lockwell marks it for backup tools that skip cache folders, and refuses to unlock if a sync
service copies it. Lockwell keeps its list of items, its settings and its logs in
`~/.local/state/lockwell`.

## Build from source

You need:

- [Git](https://git-scm.com/)
- [Rust](https://rustup.rs/). On Windows, also install the Visual Studio build tools with
  **Desktop development with C++**. Rustup uses the Rust version pinned in this repo.
- [Node.js 22](https://nodejs.org/)
- [JDK 25](https://adoptium.net/temurin/releases/) (Eclipse Temurin) and
  [Maven 3.9.9](https://archive.apache.org/dist/maven/maven-3/3.9.9/binaries/), to build the
  encryption worker. Put Maven on your `PATH`. The build script looks for a JDK 25 under
  `%USERPROFILE%\.jdks` on Windows or `~/.jdks` on macOS and Linux, then checks `JAVA_HOME`.

On Windows, open PowerShell and run:

```powershell
git clone https://github.com/abiodunt97/lockwell.git
cd lockwell
.\scripts\build-worker.ps1 -SkipTests
npm --prefix apps/desktop ci
npm --prefix apps/desktop run build
cargo build --release --locked -p lockwell-desktop -p lockwell-launcher
```

If PowerShell says that running scripts is disabled, run the worker step like this instead:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-worker.ps1 -SkipTests
```

The first build can take 10 minutes or more. When it's done, you have the 3 files you need:

| File | Where to find it |
| --- | --- |
| `lockwell.exe` | `target\release\` |
| `lockwell-desktop.exe` | `target\release\` |
| `lockwell-worker.jar` | `engine\cryptomator-worker\target\` |

Copy them into your Lockwell folder as shown in
[step 3 of Install](#3-put-the-files-in-1-folder).

`-SkipTests` skips the worker's own tests to save time. To run the tests, see
[Test on your computer](#test-on-your-computer).

On macOS and Linux you need the same tools, minus the Visual Studio build tools. On Linux
you also need the build libraries from [developer setup](docs/dev-setup.md). The build
script looks for the JDK in `~/.jdks` first, then in `JAVA_HOME`. In a terminal, run:

```bash
git clone https://github.com/abiodunt97/lockwell.git
cd lockwell
bash scripts/build-worker.sh --skip-tests
npm --prefix apps/desktop ci
npm --prefix apps/desktop run build
cargo build --release --locked -p lockwell-desktop -p lockwell-launcher
```

The programs are `target/release/lockwell` and `target/release/lockwell-desktop`, and the
worker is `engine/cryptomator-worker/target/lockwell-worker.jar`. On a Mac,
`bash scripts/bundle-macos.sh` does all of this and makes the app.

## Test on your computer

Use a normal user account and disposable files on a local disk. Lockwell deletes the
original by default after it verifies the encrypted copy. Install the tools in
[Build from source](#build-from-source) and put Python 3.11 or later on your `PATH`
as `python` on Windows or `python3` on macOS and Linux. Run the commands from the root
of your Lockwell checkout.

### Run the tests and build the apps

Use **Git Bash** on Windows or a terminal on macOS and Linux. Run this with your OS's
mount driver installed.

```bash
bash scripts/test-and-build.sh --require-mount
```

This builds and tests the Java worker and the desktop frontend, runs the Rust workspace
tests with the real worker, tests the fixture generator, and builds the desktop app and
launcher in `target/debug`. `--require-mount` makes the run fail if the mount tests
can't run. Leave it off to let the script detect which mount tests your setup supports.

### Windows 11 x64

Install [WinFsp](#1-install-winfsp) to test real unlocks. You can also run the build and
tests in PowerShell. Use a regular, non-administrator window.

```powershell
$env:LOCKWELL_EXPECT_MOUNT = '1'
.\scripts\build-worker.ps1
. .\scripts\dev-env.ps1 -RequireWorker
npm.cmd --prefix apps/desktop ci
npm.cmd --prefix apps/desktop run build
npm.cmd --prefix apps/desktop test
cargo test --workspace --all-features --locked --no-fail-fast
python -B -m unittest discover -s tests/fixtures -v
cargo build --locked -p lockwell-launcher -p lockwell-desktop
```

In PowerShell, load the worker paths and run a quick end-to-end test with synthetic
folders and files. It checks wrong passwords, mounting, editing, relocking and restoring.

```powershell
. .\scripts\dev-env.ps1 -RequireWorker
.\tests\e2e\run_e2e.ps1 -Only a,c,p1,p2
```

Run `.\tests\e2e\run_e2e.ps1` for the full CLI suite, including crash recovery. Allow
about 22 minutes. The script writes a report to `tests/e2e/RESULTS.md`. See the
[end-to-end test guide](tests/e2e/README.md).

To try the desktop app, run this in the same PowerShell window.

```powershell
$testRoot = Join-Path $env:TEMP ("lockwell-test-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path "$testRoot\Sample" -Force | Out-Null
Set-Content -LiteralPath "$testRoot\Sample\sample.txt" -Value 'Lockwell test'
$env:LOCKWELL_HOME = "$testRoot\profile"
Write-Host "Sample folder: $testRoot\Sample"
.\target\debug\lockwell.exe doctor
.\target\debug\lockwell-desktop.exe
```

`doctor` should list **WinFsp**. To test File Explorer after
[registering Lockwell](#4-add-lockwell-to-file-explorer), look for **Lock folder…** and
**Lock file…** under **Show more options** and double-click the locked item to unlock it.

### macOS

Install the Xcode command line tools (`xcode-select --install`) and
[macFUSE](#install-on-macos). On macOS 26, enable macFUSE under **System Settings** >
**General** > **Login Items & Extensions** > **File System Extensions** before running
the mount tests. `doctor` should list **macFUSE**. To test Finder, use the app bundle and
registration steps in [Install on macOS](#install-on-macos).

### Linux

On Ubuntu 24.04, install the desktop build libraries and FUSE 3.

```bash
sudo apt install build-essential pkg-config libwebkit2gtk-4.1-dev libgtk-3-dev \
  librsvg2-dev libsoup-3.0-dev fuse3
```

Run as your own user with access to `/dev/fuse`. The storage tests also need permission
to mount in a user namespace. If your system blocks that, run
`LOCKWELL_EXPECT_STORAGE_MOUNT=0 bash scripts/test-and-build.sh --require-mount` to
require vault mounts and let the separate storage mount tests skip when unavailable.
See [developer setup](docs/dev-setup.md#7-mount-drivers) for container setup.
`doctor` should list **FUSE**. To try the file manager menu, follow
[Install on Linux](#install-on-linux) and look under **Scripts** in GNOME Files, or in the
right-click menu in Dolphin or Nemo.

### Try the desktop build on macOS or Linux

After running the test-and-build script, load the worker paths and launch the app from
the same terminal. The short temporary path also gives the controller room for its
socket on macOS.

```bash
. scripts/dev-env.sh
test_root=$(mktemp -d /tmp/lockwell-test.XXXXXX)
mkdir "$test_root/Sample"
printf 'Lockwell test\n' > "$test_root/Sample/sample.txt"
export LOCKWELL_HOME="$test_root/profile"
printf 'Sample folder: %s\n' "$test_root/Sample"
target/debug/lockwell doctor
target/debug/lockwell-desktop
```

On any OS, select **Lock folder** in the app and choose the sample folder. Try a wrong
password and check that no unlocked view opens. Then use the right password, edit
`sample.txt`, close it and click **Lock now**. Check that the unlocked view goes away
and that the edit survives unlocking again. Use **Remove protection** and check the
restored file. Repeat with **Lock file** on a disposable file to test `.lwfile` items.

## What works today

Lockwell is an early build. On a local disk, on Windows 11 with WinFsp, on a Mac with
macFUSE and on Linux with FUSE, you can lock, unlock, re-lock, change the password of and
remove protection from folders and single files. If Lockwell is stopped in the middle of a
task, the Recovery page helps you finish it or undo it.

The full test suite passes with real unlocks on macOS and Linux (2026-12-09). Windows was
last tested on 2026-12-05, before 4 rounds of fixes, so the current code hasn't run on
Windows yet.

Not ready yet:

- There's no installer and no signed release.
- The right-click menu entries exist, but they haven't been tested in File Explorer itself.
  On Windows 11 they only show under **Show more options**.
- Opening a locked file in its usual app hasn't been tested with real apps yet.
- Network drives (such as a NAS) and using 1 item from 2 computers haven't been tested in
  everyday use, only with a test Samba server. From a Mac, locking an item on a network
  drive or an exFAT drive isn't supported yet: Lockwell says so before it changes anything.
- Lockwell doesn't notice when you only lock the screen or switch to another user. It locks
  items after your computer sleeps, and by the timer in **Settings**.
- On a Mac the app is only signed for the Mac that built it. Finder tags and other extended
  attributes can't be set on files in an unlocked item.
- On Linux, the Files app (Nautilus) has Lockwell's entries under **Scripts**, and Dolphin and
  Nemo have them in the right-click menu. Thunar and Caja get none. None of them has been
  tried in a real desktop session yet, only in tests.
- No security review has been done.

## Get your files back without Lockwell

Every locked item is a standard Cryptomator vault (format 8). If Lockwell stops working,
the free [Cryptomator](https://cryptomator.org/) app is meant to open it with your
password. The [recovery guide](docs/recovery-runbook.md#3-recover-with-upstream-cryptomator)
explains how. This route hasn't been tested on a fresh computer yet, so don't rely on it
alone. Keep backups.

## More help

| Guide | What it covers |
| --- | --- |
| [Known limitations](docs/limitations.md) | Everything Lockwell can't do yet |
| [Recovery guide](docs/recovery-runbook.md) | Getting your files back, and cleaning up after an interruption |
| [Error codes](docs/error-codes.md) | What each error means and what to do about it |
| [Security model](docs/threat-model.md) | What Lockwell protects against, and what it doesn't |
| [Developer guide](docs/developers.md) | Project status, tests, the command-line tool and how the code is laid out |

## Licence

Lockwell is free and open source software under the GNU Affero General Public License,
version 3 or any later version (AGPL-3.0-or-later). See [LICENSE](LICENSE) and
[NOTICE.md](NOTICE.md) for the parts it's built on.

This open-source project isn't affiliated with Lockwell Inc or its products.
