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

Right-click a folder, choose **Lock folder** and pick a password. Lockwell encrypts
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

In File Explorer, right-click a folder and choose **Lock folder**. On Windows 11 it's
under **Show more options**. Each of Lockwell's entries has its padlock beside it. You can also open the Lockwell app and click **Lock folder**.

1. Type a password, twice. Its strength is up to you: Lockwell doesn't set a minimum
   length. A few unrelated words make a strong one.
2. Choose what happens to the original folder. Lockwell deletes it by default, but only
   after it has checked the encrypted copy.
3. Close any apps that use the folder, then tick the box to confirm.
4. Click **Lock folder**.

<img src="docs/images/lock-folder.webp" width="420" alt="The Lock Finance window. It shows the folder's size and the space it needs, 2 password boxes with advice on choosing a strong password, an optional password reminder, a choice to keep or delete the original folder, a confirmation box and a Lock folder button.">

Lockwell copies and encrypts every file, then checks the copy. A big folder can take a
while.

<img src="docs/images/locking-progress.webp" width="420" alt="The Locking folder window, encrypting 31 of 48 files, with a progress bar and a Cancel button.">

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

<img src="docs/images/unlock.webp" width="380" alt="The Unlock Finance window with a password box, a button to show the password reminder, and an Unlock button.">

Your files open in File Explorer on a new drive, such as `V:`. Open, edit, add and delete
files there as you would in any folder. Everything you save is encrypted straight away.

After a wrong password, Lockwell makes you wait a little longer before the next try.

### 3. Lock it again

Close the files you had open. Then right-click the item and choose **Lock**, or click
**Lock now** in the Lockwell app. The drive goes away and your files are encrypted again.

On Windows and macOS the right-click menu follows the item: a locked item offers **Unlock**
and **Remove protection**, and an unlocked one **Lock** and **Remove protection**. On Windows
an unlocked item also offers **Open**, which shows your unlocked files, and double-clicking
it does the same. To change an item's password, use **Change password** in the Lockwell app.

Lockwell won't lock an item while a file in it is still open, so you don't lose unsaved
work. It asks you to close the file first.

An unlocked item stays unlocked until you lock it, however long you leave it. Lockwell
doesn't lock it by itself when you stop using it. It does lock your items after your
computer sleeps, and you can turn that off in **Settings**.

### Lock a single file

It works the same way. Right-click a file and choose **Lock file**. `Passport.pdf`
becomes `Passport.pdf.lwfile`. When you unlock it, the file opens in its usual app, for
example your PDF reader.

To keep you safe, Lockwell never starts a locked program or script this way. It shows the
file's drive instead.

### The Lockwell app

Open the Lockwell app (`lockwell-desktop.exe`) to see all your locked items in 1 place.
From here you can unlock them, lock them, change a password, see a password reminder or
remove protection. Each item says whether it's locked, unlocked, open on another device,
left unlocked by a crash or waiting for recovery.

<img src="docs/images/protected-items.webp" width="720" alt="The Lockwell app's Protected items page. It lists Finance, which is unlocked, and Passport.pdf and Tax returns, which are locked. Each has buttons to unlock or show it, lock it now, change its password, see its password reminder and remove protection.">

**Settings** lets you choose whether Lockwell locks items after your computer sleeps, how
items in a sync folder (OneDrive, Dropbox and others) unlock, and whether it keeps or
deletes the original when you lock something. Under **What Lockwell uses** it shows whether
Lockwell found everything it needs to run.

<img src="docs/images/settings.webp" width="720" alt="The Settings page with Lock items after my computer sleeps, how items in sync folders unlock, the keep-the-original option, and What Lockwell uses, showing that the encryption engine, the Java runtime and drive support (WinFsp) were found.">

The **Recovery** page lists any task that was cut off, for example by a crash, and helps
you finish it or undo it safely.

### After a crash or a power cut

If your PC crashes or loses power while an item is unlocked, the files you saved are still
in the item, encrypted. Lockwell just couldn't lock it, so it stays marked as in use and
doesn't open.

1. Double-click the item, or click **Review** next to it in the Lockwell app. It says
   **Left unlocked on this computer**.
2. Check that no other device has the item open, tick the box and click **Clear and
   unlock**. If Lockwell stopped less than 3 minutes ago, it waits a moment and goes on by
   itself.
3. Type your password, and check the files you changed last.

If a lock, a restore or a password change was cut off instead, open **Recovery** in the app.

You can do the same from PowerShell, with the path of your own item:

```powershell
& "C:\Program Files\Lockwell\lockwell.exe" recover-claim "C:\Users\Sam\Documents\Finance.lwfolder"
```

On Linux the command is `lockwell recover-claim`, and on a Mac
`/Applications/Lockwell.app/Contents/MacOS/lockwell recover-claim`.

### Remove protection

To turn a locked item back into a normal folder or file, right-click it and choose
**Remove protection**. Type the password and tick the box. Lockwell puts your files back
next to the locked item and checks them. You can keep the encrypted copy or delete it.

<img src="docs/images/remove-protection.webp" width="400" alt="The Remove protection window with a password box, an optional new name, a confirmation box, and a choice to keep or delete the encrypted copy.">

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
- **Some details of a file don't come back.** Names, contents, modification dates and, where
  the disk supports it, creation dates are kept. Hidden and system attributes and
  permissions aren't. Lockwell lists hidden and system
  items, and items with permissions of their own, before it locks them.
- **The name stays visible.** Anyone who can see the folder can see the locked item's
  name, for example `Finance.lwfolder`. Rename it if the name itself is private. For a
  locked file, the name shows the original file name.
- **Lockwell protects locked items.** While an item is unlocked, any app on your PC can
  read it, and so can malware. Turn on BitLocker or Device Encryption as well, and lock
  items when you're done.
- **Some Java programs can lose a save on an unlocked drive.** On Windows, Lockwell's drive
  gives every file the same ID number. Programs written in Java use that number to tell
  files apart. Many of them save by writing your changes to a new file and then swapping it
  in place of the old one. On a Lockwell drive, Java thinks the 2 files are the same file,
  so it skips the swap. The old version stays, and the program doesn't tell you. Most other
  programs, such as Notepad, Word and VS Code, aren't affected.
  - In JetBrains IDEs (IntelliJ IDEA, PyCharm and others), turn off "safe write" under
    **Settings** > **Appearance & Behavior** > **System Settings**.
  - With other Java programs, close the file and open it again from the drive to check
    your changes are there before you lock.

The full list is in [Known limitations](docs/limitations.md).

## Install

Lockwell has a setup program for each system. It installs everything Lockwell needs,
its own Java included, so you don't need to install anything else first. There's no
download yet. Once a release is published, its setup programs are on the
[Releases page](https://github.com/abiodunt97/lockwell/releases). Until then,
[build the setup program](#build-the-setup-programs) on a computer that has the build
tools, then copy it to each computer you want Lockwell on.

These steps are for Windows 11 (64-bit). For a Mac or Linux, see
[Install on macOS](#install-on-macos) or [Install on Linux](#install-on-linux).

Run Lockwell from a standard Windows account. With User Account Control turned off, or as
the built-in Administrator account, every program has full rights, and Lockwell refuses to
start.

1. Double-click `Lockwell_<version>_x64-setup.exe`. It isn't signed yet, so Windows may say
   it protected your PC. Click **More info**, then **Run anyway**. When Windows asks whether
   the app can make changes to your device, click **Yes**.
2. Click through the steps. Keep the suggested folder, `C:\Program Files\Lockwell`. Lockwell
   only installs in Program Files, where other accounts can't replace its programs. If you
   choose another folder there, its path must use only English letters (A to Z), digits,
   spaces and common symbols. Java can't start from a folder with other characters.
3. If WinFsp isn't installed yet, the setup program asks to install it. Click **Yes**.
   [WinFsp](https://winfsp.dev/) is a free driver that lets Lockwell show your unlocked
   files as a drive. Without it you can lock items, but not unlock them.
4. On the last page, leave **Run Lockwell** ticked and click **Finish**.

The setup program also adds Lockwell to File Explorer for your account. Right-click a
folder or a file to find **Lock folder** or **Lock file**. On Windows 11 they're under
**Show more options** at the bottom of the menu. To see the full menu straight away, hold
**Shift** while you right-click. Double-click a locked item to unlock it. If you set up
these entries before from a copy you built yourself, the setup program replaces them.

Lockwell is installed for everyone on the PC, but the right-click entries are set up for
each account. To add them on another account, sign in to it, open PowerShell and run:

```powershell
& "C:\Program Files\Lockwell\lockwell.exe" register-shell
```

To update Lockwell, run the setup program of the new version. Your locked items, your list
of items and your settings stay as they are. If Lockwell is running, the setup program
offers to lock every item and stop Lockwell first. A lock, restore or password change that's
still running is stopped and undone. If some changes couldn't be saved, the Lockwell app says
so the next time you open it.

### Uninstall

1. Open **Settings** > **Apps** > **Installed apps**, find **Lockwell**, click **...** and
   then **Uninstall**. Finish any interrupted task on the **Recovery** page first. If
   Lockwell is running, it offers to lock every item and stop Lockwell.
2. It removes the right-click entries from your account. For another account, sign in to
   it before you uninstall and run
   `& "C:\Program Files\Lockwell\lockwell.exe" unregister-shell` in PowerShell.

Uninstalling never touches your locked items. They stay locked, and you need Lockwell or
Cryptomator to open them again. If you want your files back as normal folders, use
**Remove protection** on each item before you uninstall.

WinFsp stays installed, because other apps can use it. Remove it in **Installed apps** if
nothing else needs it. Lockwell keeps its list of items, its settings and its logs in
`%LOCALAPPDATA%\Lockwell`, and uninstalling leaves them there. The uninstaller's box to
delete the app data only clears what the app window keeps. Delete `%LOCALAPPDATA%\Lockwell`
yourself once nothing is unlocked and the **Recovery** page is empty.

### Install by hand

Without the setup program, you put Lockwell's files in 1 folder yourself. This is also a
quick way to try a build of your own.

1. Install [WinFsp](https://winfsp.dev/rel/) with its default options. This needs admin
   rights.
2. Get Java 25. On [Adoptium](https://adoptium.net/temurin/releases/), choose **Windows**,
   **x64**, **JRE** and version **25**, and download the **.zip** file. Extract it. You get
   a folder with a name like `jdk-25.0.5+11-jre`. Rename that folder to `runtime`.
3. Make a folder for Lockwell, such as `C:\Program Files\Lockwell`. Its full path must use
   only English letters (A to Z), digits, spaces and common symbols. Copy the files into it
   so it looks like this:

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

4. Add Lockwell to File Explorer. Open PowerShell and run:

   ```powershell
   & "C:\Program Files\Lockwell\lockwell.exe" register-shell
   ```

   This only changes settings for your own Windows account and doesn't need admin rights.
5. Check that it works:

   ```powershell
   & "C:\Program Files\Lockwell\lockwell.exe" doctor
   ```

   If everything is in place, you see the encryption engine, the Java version and WinFsp:

   ```text
   cryptomator-v8 cryptofs 2.12.1 on Java 25.0.5.1
   Mount providers: WinFsp
   ```

To open the Lockwell app, double-click `lockwell-desktop.exe`. Right-click it and choose
**Pin to Start** to find it more easily later.

To uninstall a copy you installed by hand, click **Lock all** in the Lockwell app, then run
`lockwell.exe unregister-shell` and `lockwell.exe shutdown` from its folder, and delete the
folder.

## Install on macOS

1. Get the installer for your Mac: `Lockwell-<version>-macos-arm64.pkg` for a Mac with
   Apple silicon (M1 or later), `Lockwell-<version>-macos-x86_64.pkg` for an Intel Mac. To
   make it, see [Build the setup programs](#build-the-setup-programs). It has Lockwell's own
   Java inside.
2. Double-click it. If it isn't signed with an Apple Developer ID and notarised (the
   release notes say), macOS may refuse to open it. Then open **System Settings** >
   **Privacy & Security**, scroll down and click **Open Anyway** next to the message about
   Lockwell. Follow the steps. The installer puts
   **Lockwell** in your **Applications** folder and adds Lockwell to Finder for you. If
   Lockwell is running, it offers to lock every item and stop Lockwell first.

   From then on, double-clicking a locked item opens Lockwell, and right-clicking a folder
   or file shows **Lock folder** or **Lock file**. A locked item gets **Unlock** and
   **Remove protection**, an unlocked one **Lock** and **Remove protection**, each with
   Lockwell's padlock beside it. You can turn these entries off in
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

The installer adds Lockwell to Finder for the account that installs it. To add it on another
account, sign in to it and run this in Terminal:

```bash
/Applications/Lockwell.app/Contents/MacOS/lockwell register-shell
```

To uninstall, click **Lock all** in the Lockwell app. Then run these 2 commands in Terminal
and move **Lockwell** from **Applications** to the Trash:

```bash
/Applications/Lockwell.app/Contents/MacOS/lockwell unregister-shell
/Applications/Lockwell.app/Contents/MacOS/lockwell shutdown
```

## Install on Linux

Lockwell is tested on Ubuntu 24.04 with GNOME. Other distributions and desktops should work,
but haven't been tried, and the installer hasn't run on Linux yet.

1. Get the installer, `lockwell-<version>-linux-<arch>.run`, made for your kind of computer
   (`x86_64` for most PCs, `aarch64` for ARM ones). To make it, see
   [Build the setup programs](#build-the-setup-programs). It has Lockwell's own Java inside.
2. Open a terminal in its folder and run it with `sudo` from your own account:

   ```bash
   sudo sh lockwell-<version>-linux-x86_64.run
   ```

   If FUSE 3 or WebKitGTK 4.1 is missing, it offers to install them with your package
   manager (apt, dnf, zypper or pacman). Press **Enter** to say yes. FUSE 3 shows your
   unlocked files as a folder, and WebKitGTK draws the Lockwell app. Then it installs
   Lockwell in `/opt/lockwell`, adds the `lockwell` and `lockwell-desktop` commands, and
   adds Lockwell to your desktop. If Lockwell is running, it offers to lock every item and
   stop Lockwell first. Run a newer installer the same way to update.

The installer lets you double-click locked items to open them and adds Lockwell to your apps.
In Files (Nautilus) it adds **Lock with Lockwell**, **Unlock with Lockwell** and **Remove
protection with Lockwell** to the right-click menu, under **Scripts**. In Dolphin and Nemo it
adds **Lock folder** and **Lock file** to the right-click menu, and **Unlock**, **Lock** and
**Remove protection** for a protected item. These file managers can't tell a locked item from
an unlocked one, so they offer both Unlock and Lock. Unlock on an unlocked item shows your
files. These are set up for your own account. Another account runs `lockwell register-shell`
once to get them too. Check that everything works with `lockwell doctor`. It should list
**FUSE** as a mount provider.

To uninstall, run `sudo /opt/lockwell/uninstall`. It offers to lock every item and stop
Lockwell first, and takes Lockwell off your desktop. Your locked items stay locked.

To install by hand instead, install `fuse3` and `libwebkit2gtk-4.1-0` (on Ubuntu), then put
the 2 programs, the worker and a Java 25 runtime in 1 folder, such as `~/.local/opt/lockwell`.
For the runtime, choose **Linux**, your CPU, **JRE** and version **25** on
[Adoptium](https://adoptium.net/temurin/releases/), extract the **.tar.gz** file and rename
the folder to `runtime`:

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

Then run `~/.local/opt/lockwell/lockwell register-shell` to add it to your desktop.
`lockwell unregister-shell` takes it off again, and out of your default apps.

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
[Install by hand](#install-by-hand). To make the setup program instead, see
[Build the setup programs](#build-the-setup-programs).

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

### Build the setup programs

Each setup program is built on the system it's for, with the tools above. It builds
everything itself, so you only need the clone. The first build takes 10 minutes or more.

On **Windows**, in PowerShell from a normal window (not as administrator):

```powershell
.\scripts\build-installer.ps1
```

It builds the app, the worker and a trimmed Java runtime, downloads the WinFsp installer
and checks it, tests the finished folder with `lockwell.exe doctor`, and packages it all.
With [Python 3](https://www.python.org/) on your `PATH`, it also makes a startup cache for
the worker, so each lock and unlock starts about half a second sooner. Without Python the
setup program works the same, only slower to start.
The first run also downloads the packaging tool (NSIS). You get
`target\installer\Lockwell_<version>_x64-setup.exe`, about 40 MB. If PowerShell says
that running scripts is disabled, run
`powershell -ExecutionPolicy Bypass -File .\scripts\build-installer.ps1` instead.

On **macOS**, you also need the Xcode command line tools (`xcode-select --install`). On
**Linux**, you also need the build libraries from [developer setup](docs/dev-setup.md). In a
terminal, run:

```bash
bash scripts/build-installer.sh
```

On a Mac you get `target/installer/Lockwell-<version>-macos-<arch>.pkg`, for Macs with the
same kind of processor. On Linux you get
`target/installer/lockwell-<version>-linux-<arch>.run`, for computers with the same kind of
CPU. It runs on the Linux version you built it on and newer ones, so build it on the oldest
one you want to support.

The macOS and Linux builds make the same startup cache when `python3` is on your `PATH`.
Every setup program carries Lockwell's licence (`LICENSE.txt`) and the third-party notices
(`NOTICE.md`). `--skip-build` (`-SkipBuild` on Windows) reuses what's already built. A build
on your own computer isn't signed, so Windows and macOS warn before they run it. To sign
and notarise the macOS package with your Developer ID, see
[packaging/macos/README.md](packaging/macos/README.md#signing-and-notarisation).

GitHub Actions builds a draft release for every OS after each merge into `main`, and raises
the version itself: [docs/releasing.md](docs/releasing.md) has the steps. If you share installers you built
yourself, give people the source they came from too, as the licence asks
([docs/licensing-gate.md](docs/licensing-gate.md) says what that takes).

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

Install [WinFsp](https://winfsp.dev/rel/) to test real unlocks. You can also run the build and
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

`doctor` should list **WinFsp**.

To test the right-click entries in File Explorer, [build the setup program](#build-the-setup-programs)
and install it. Then look for **Lock folder** and **Lock file** under **Show more options**,
and double-click the locked item to unlock it. Right-click it again: it now offers **Open**,
**Lock** and **Remove protection** instead of **Unlock**.

Don't run `register-shell` from `target\debug`. File Explorer starts Lockwell without the
Java and worker paths that `dev-env.ps1` sets in your PowerShell window, and a debug build
has no Java of its own next to it. So every lock from the right-click menu fails with "the
bundled Java runtime wasn't found next to Lockwell". If you've already registered a debug
build, install the setup program, which replaces its entries, or run
`.\target\debug\lockwell.exe unregister-shell`.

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

- There's no published release yet. The release workflow
  ([docs/releasing.md](docs/releasing.md)) hasn't run on GitHub yet, and the macOS and Linux
  setup programs haven't run on those systems yet. The Windows setup program isn't signed
  until SignPath approves Lockwell. The macOS package is signed and notarised once the
  Developer ID secrets are set.
- The right-click menu entries exist, but they haven't been tested in File Explorer itself.
  On Windows 11 they only show under **Show more options**.
- Opening a locked file in its usual app hasn't been tested with real apps yet.
- Network drives (such as a NAS) and using 1 item from 2 computers haven't been tested in
  everyday use, only with a test Samba server. From a Mac, locking an item on a network
  drive or an exFAT drive isn't supported yet: Lockwell says so before it changes anything.
- Lockwell doesn't notice when you only lock the screen or switch to another user. It only
  locks items after your computer sleeps (a setting), or when you log out or shut down.
- On a Mac, a build without a Developer ID is only signed for the Mac that built it. Finder
  tags and other extended attributes can't be set on files in an unlocked item.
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
[NOTICE.md](NOTICE.md) for the parts it's built on. Every installer carries both, the app
shows the licence under Settings > About, and every release's tag holds the complete source
it was built from.