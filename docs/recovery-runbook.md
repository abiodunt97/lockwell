# Recovery runbook

How to get your files back without Lockwell, and how to deal with items that an
interrupted Lockwell operation left behind.

Status: draft. Written from plan sections 6, 7.2, 8.1 and 10, the layout in
`crates/core/src/layout.rs` and the password change steps in
[engine-worker-protocol.md](engine-worker-protocol.md). The worker's test suite reopens a
Lockwell vault using only the upstream Cryptomator libraries
(`IndependentRecoveryIT`), which is early evidence that section 3 works. The full route
with the Cryptomator desktop app on a clean system hasn't been tested yet. That test is a
WP1 and WP5 exit criterion and a release gate. Until it passes, keep your own backups.

## 0. Before you start

- **Work on a copy.** Never run recovery tools on the live package while Lockwell might
  be using it on any device. Never run upstream tools and Lockwell on the same vault at
  the same time.
- **Don't delete anything** until you've confirmed you can read your data from somewhere
  else.
- **Plaintext warning.** Items named `*.lockwell-retired-*` and
  `*.lockwell-restoring-*` are unencrypted. Anyone who can read the share can read them.
- **You need** the item's password, or its recovery key if you exported one. Without
  either, nobody can decrypt the data. There's no backdoor.

## 1. Find the parts of the item

A protected folder named `Personal` in `Z:\Shared` looks like this:

```text
Z:\Shared\
  Personal.lwfolder                         launcher
  .lockwell-data\
    8c3e7ab9-5f94-4b76-a0a5-786cba9888bd\   package (named after the package ID)
      vault\                                the encrypted vault: this is what you need
      coordination\
```

A protected file named `Passport.pdf` has the same parts. Its launcher is
`Passport.pdf.lwfile`, and its package sits in the same `.lockwell-data` folder as any
other.

`.lockwell-data` may be hidden. In Explorer, turn on **View > Show > Hidden items**. On
macOS Finder press Cmd+Shift+. (full stop). On Linux file managers press Ctrl+H.

To find the right package:

1. Open the launcher (`Personal.lwfolder` or `Passport.pdf.lwfile`) in a text editor such
   as Notepad or TextEdit.
   It's a small JSON file and safe to open. Don't change it.
2. Read the `packageId` value, for example `8c3e7ab9-5f94-4b76-a0a5-786cba9888bd`.
3. The vault is `.lockwell-data\<packageId>\vault\` in the same folder as the launcher.

If the launcher is gone, look at the folders inside `.lockwell-data`. You may need to
try each package with your password.

| Item | What it is | Safe action |
| --- | --- | --- |
| A folder named like a UUID | 1 package | This is what you recover from |
| `.staging-<operationId>` | An encrypted copy that a protect never finished | Section 4.1 |
| `.deleting-<operationId>` | A package that `lockwell restore --delete-package` was deleting. It's a full encrypted vault until the deletion starts removing its files, and it may be the only copy. One the deletion already started on may not open any more | Section 5. Don't delete it until you've checked the restored folder |
| `.conversion` | The claim that lets only 1 protect run at a time in this parent folder | Sections 4 and 4.3 |

Next to `.lockwell-data`, in the parent folder itself, you may also find:

- `.lockwell-probe-<operationId>`: a leftover from Lockwell's storage check. It only
  holds a few tiny test files. It's safe to delete when no Lockwell operation is running.
- `<name>.lockwell-retired-<operationId>` and `<name>.lockwell-restoring-<operationId>`:
  unencrypted copies of your files. See sections 4.2 and 5.

## 2. Check that nothing is using it

Look in `.lockwell-data\<packageId>\coordination\`:

| You see | Meaning | What to do |
| --- | --- | --- |
| Nothing, or an empty folder | Not in use | Go on |
| A `claim` folder | A Lockwell device has (or had) the item open or was changing it | Close Lockwell on every device that may use the item, or make sure those devices are off. Open `claim\claim.json` in a text editor: `purpose` says whether it was an unlock (`session`) or a change (`maintenance`), `createdAtUnix` says when, in seconds since 1970, and `deviceLabel` is the name of the computer that made it (claims made before 2026-12-05 have none) |
| A `claim.released-<letters and digits>` folder | A claim that was being released when Lockwell stopped | Harmless. It can be deleted once no Lockwell device is using the item |
| A `clock-probe-<letters and digits>` file | `recover-claim` writes it for a moment to read the share's clock (section 8), and stopped before it removed it | Harmless, it holds nothing. It can be deleted |
| `txn.json` | An operation didn't finish | Open it in a text editor and note `kind` and `phase`, then read sections 4 to 6 for that kind before you go on |
| `txn.json`, and the computer it names the operation of is gone | The operation can't be finished any more | Lockwell can clear it: section 8, "An operation whose computer is gone" |

Don't delete the claim or the marker by hand. You're only copying data, so you don't need to.

## 3. Recover with upstream Cryptomator

Lockwell stores each item as a standard Cryptomator vault (format 8). The upstream
Cryptomator desktop app can open it with the same password.

1. **Copy the whole vault.** Copy the entire `vault` folder, with every file and
   subfolder in it, to a safe place with enough free space, ideally a local disk. Don't
   copy single files. The `vault.cryptomator` and `masterkey.cryptomator` files and the
   whole `d` folder are all needed.
2. **Check the copy.** Compare the number of files and total size of the copy with the
   original (in Explorer: right-click > Properties. In Finder: Get Info).
3. **Install Cryptomator** from its official website, on a computer you trust. Use a
   current release. According to upstream's vault format history, format 8 is supported
   from Cryptomator 1.6.0. To open the vault you also need the mount driver that
   Cryptomator asks for on your OS (for example WinFsp on Windows).
4. **Add the vault.** In Cryptomator choose **Add vault**, then **Existing vault**, and
   pick the `vault.cryptomator` file inside your copy.
5. **Unlock** with the Lockwell password for that item. Type it exactly as you typed
   it in Lockwell, including spaces.
6. If Cryptomator asks to **upgrade the vault format**, that's fine for your copy, but
   never upgrade the live package. An upgraded vault may no longer open in Lockwell.
7. **Copy your files out.** Cryptomator shows the unlocked vault as a drive or folder.
   Copy everything you need to a location you choose. This creates unencrypted copies.
   For a protected file (a `.lwfile` launcher) the unlocked vault holds 2 folders. Your
   file is in `content`, under its original name, next to anything a program saved there
   while it was unlocked (lock files, backups). `.lockwell` holds Lockwell's own
   metadata (`item.json`, see [package-format-v1.md](package-format-v1.md) section 5.2).
   Copy the file out of `content` and leave `.lockwell` alone.
8. **Check** that the files open, then **lock** the vault in Cryptomator.

Notes:

- The vault already contains files named `vault.cryptomator.<8 letters and digits>.bkup`.
  The encryption library Lockwell uses writes one each time it opens the vault. They're
  normal. Copy them with everything else and leave them in place. Upstream Cryptomator may
  add more `.bkup` files to your copy. Don't copy those back into the Lockwell package.
- If the password contains accented or other composed characters and is rejected, use the
  Cryptomator desktop app rather than another tool. Lockwell and the desktop app both
  normalise passwords to Unicode NFC. Other tools may not.
- **Recovery key.** If you have a recovery key exported from Lockwell, follow the
  instructions that came with it. The export feature is planned and its format will be
  documented here when it exists.
- The upstream Cryptomator command-line tool can also unlock format 8 vaults. Exact
  commands will be added here after they're verified against a pinned release.
- If the vault is damaged, keep the original untouched and work on copies. Cryptomator has
  its own vault health check. Don't let any tool repair the live package.

## 4. Leftovers from an interrupted protect

Lockwell records each operation in a journal on the computer that ran it. Other devices
can't see that journal, so run these commands on that computer:

1. Run `lockwell pending`. Each line shows an operation ID, what was interrupted and the
   phase where it stopped, for example `Protecting the folder Personal was interrupted`
   at phase `retired`, or `Protecting the file Passport.pdf was interrupted` for a
   protected file. A line that starts
   with `Unreadable journal record` names a journal file Lockwell can't read. It never
   deletes those files and can't recover them by itself. If its error is
   `UNSUPPORTED_FORMAT`, a newer Lockwell wrote it: recover it with that version.
   Otherwise keep the file, and use the manual steps below for the item it belongs to.
2. Run `lockwell recover <operation-id>`. Add `--with-password` when `pending` says the
   operation may require the vault password. Lockwell then checks the encrypted copy
   before it deletes anything.

If you renamed or moved the folder the protect ran in, `recover` says the folder isn't
there any more. Rename it back, or run `lockwell recover-claim <its new path>` (section
4.3): it finds the protect's claim there and shows it. Once you confirm, it points the
operation at the new path instead of clearing the claim, and says to run `recover` again,
which then finishes there with all its usual checks. It does that only when nothing is
left at the old path, the folder that held it is there, and both are on the same disk as
the new path. A backup copy of the folder carries the same claim, and on macOS and Linux a
share that isn't mounted looks as if its folders were moved, so in any other case it
refuses and changes nothing: reconnect the share, or move the folder back.

While a protect is unfinished, its claim in `.lockwell-data\.conversion\` stops any
Lockwell device from protecting another folder or file in the same parent. Recovery
removes the claim when it's the operation's own. Recovery doesn't need the claim: one that
was removed or damaged since doesn't stop it, and a damaged one is then cleared as section
4.3 describes.

If you can't run Lockwell on that computer, use the manual steps below.

Lockwell protects a folder or a file in this order (plan section 6.2):

1. Build a new vault in `.lockwell-data\.staging-<operationId>\` and copy the files in.
2. Verify the copy by reading every file back and comparing hashes.
3. Rename the original to `<name>.lockwell-retired-<operationId>`.
4. Move the staging folder to `.lockwell-data\<packageId>\` and publish the launcher.
5. Delete the retired original. That's the default. With the keep-original setting on,
   or with `--keep-original`, it's kept instead.

For a protected file, the retired original is the file itself, renamed.

The `<operationId>` is the same in every name that belongs to 1 operation. Use it to match
items up. If a name was long, the `<name>` part may be shortened.

### 4.1 A `.staging-<operationId>` folder

This is an encrypted copy that was never finished or never committed.

| Also present | Meaning | Safe action |
| --- | --- | --- |
| The original folder or file at its normal name, no launcher | The copy didn't finish or wasn't committed. **The original is the good copy** | Check the original is complete. Then the staging folder can be deleted. Never delete the original |
| The original at its normal name, `lockwell pending` lists nothing for it, and Lockwell said it kept the encrypted copy | The original changed while it was being protected (a program wrote to it, Finder added `.DS_Store`). The protect put it back with the change and kept the encrypted copy of it as it was before | Check the original. If anything is missing from it, recover it from the staging folder's `vault` with Cryptomator (section 3) and your password. Then the staging folder can be deleted |
| A `<name>.lockwell-retired-<operationId>` folder or file, no launcher | Interrupted between steps 3 and 4. The original is in the retired folder | Rename the retired folder back to its original name (see 4.2). Then treat the staging folder as above |

If you're unsure, leave the staging folder. It's encrypted and harmless. Only delete it
after you've confirmed your data is complete somewhere else, and only when no Lockwell
device is running an operation on that folder.

### 4.2 A `<name>.lockwell-retired-<operationId>` folder

This is your **original, unencrypted** folder (or file), renamed during conversion.

It isn't always a leftover. When the keep-original setting is on, or with
`--keep-original`, Lockwell keeps the original under this name after a successful
conversion ([ADR-010](adr/ADR-010-original-cleanup-default.md)). In that case
`lockwell pending` shows nothing for it, and the item isn't protected until you delete
this copy.

- **The launcher exists and the item opens and shows all your files:** the conversion
  finished except the cleanup. On the computer that ran it, `lockwell recover
  <operation-id> --with-password` does the rest: it reads the whole encrypted copy with
  your password, checks the retired original against it and deletes what still matches,
  which is all of it unless something changed since (with the keep-original setting it
  keeps it). By hand: check the item with Cryptomator on a
  copy of the vault (section 3), or with `lockwell open` when `lockwell pending` lists
  nothing for it (it refuses while the operation is unfinished). Check the encrypted copy
  carefully. Then delete the retired folder or file to finish protecting the item. Until
  then the data isn't protected. If `lockwell pending` still lists the operation
  afterwards, run `lockwell recover <operation-id> --with-password`: it checks the
  encrypted copy, deletes nothing, says the original was no longer there and clears the
  operation's records. It does the same if you moved the retired original somewhere else,
  where it stays unencrypted.
- **There's no launcher, or the item doesn't open:** the conversion didn't finish. The
  retired folder is the good copy. Make sure nothing else is named `<name>` in that
  folder, then rename the retired folder back to `<name>`. Don't delete any staging or
  package folder for that operation until your data is safe. If the package was already
  moved to `.lockwell-data\<packageId>\` (`pending` says phase `promoting`, `promoted` or
  `published`), run `lockwell recover <operation-id>` afterwards. When recovery can identify
  the original by its file ID and its contents (exactly what was verified), it keeps both
  copies and reports their locations. A file ID alone isn't enough: ext4 and XFS give a
  deleted folder's ID to the next new one at once. If the ID or the contents differ (you
  changed the original since, or it's something new), or the journal has no ID, use
  `--with-password`. Recovery verifies the vault, finishes the protect and leaves whatever
  is at the original name in place. If the vault is still in staging and already verified,
  rollback deletes it only when the original contents match. Otherwise it keeps it (see
  4.1).
- **The original changed after it was retired** (a program still had a file open in it,
  Finder added `.DS_Store`, a sync client added a link or an extended attribute): Lockwell
  never deletes what changed. If the package wasn't committed yet, the protect, or
  `lockwell recover` without a password, renames it back to `<name>` with the change and
  keeps the verified encrypted copy in the staging folder (4.1). If it was, the protect,
  or `lockwell recover <operation-id> --with-password`, finishes: it deletes what still
  matches the encrypted copy and keeps only what changed or is new under the retired name,
  with the folders that hold it, and names it. A file that changed is kept whole. Anything
  it couldn't read to compare (a file this account can't open, a read error on a share) is
  kept the same way, and the message says it couldn't be read rather than that it changed.
  Check what's kept, then delete it yourself. If the protect stopped after it finished
  (`pending` says phase `complete`), `lockwell recover <operation-id>` finishes without a
  password and leaves what's at the retired name alone.
- **`pending` says phase `cleaning`:** Lockwell had started deleting the retired original,
  so what's left of it is incomplete, and the encrypted copy is the complete one. Don't
  rename it back. If you did, `lockwell recover <operation-id> --with-password` still
  finishes: it checks the encrypted copy with your password, leaves whatever is at `<name>`
  alone, and reports the protected item and the remaining plaintext separately. It calls
  that plaintext what's left of the original only when its file ID and contents show it is.
  Check both copies for any changes you made after the interruption.
- **Both the retired folder and the original name exist:** don't merge or overwrite.
  Compare them by hand and keep both until you know which is complete.

**Cleanup stopped at something Lockwell isn't allowed to delete.** `protect` or
`recover` then says `PLAINTEXT_CLEANUP_INCOMPLETE`, that the encrypted copy is complete,
and names what's in the way by its path inside the retired folder (or the retired file's
name), for example `'Taxes/2024.pdf' is locked in Finder`. Lockwell checks for this before
it deletes anything, so usually nothing is deleted yet. It can happen when something was
locked after the protect checked the folder, or on an item from a Lockwell build before
2026-12-06. Fix what it names:

- macOS, locked in Finder: untick **Locked** in the file's Get Info window, or run
  `chflags nouchg <file>`. Append-only: `chflags nouappnd <file>`. A system flag needs an
  administrator (`sudo chflags noschg <file>`).
- Linux, immutable or append-only: an administrator runs `chattr -i <file>` or
  `chattr -a <file>`.
- Windows: in the file's Properties, clear **Read-only**, and on the **Security** tab
  check that your account may delete it.
- A folder that belongs to another account: take ownership of it, or get write permission
  for it.
- A network share with `follow symlinks = no` where it stops at the folder itself (`'.'`,
  directory not empty) although the folder looks empty: the server hides links made on it.
  Delete them on the server, or from Linux mounted with `-o posix`, which shows them
  ([limitations.md](limitations.md) section 11).

Then run `lockwell recover <operation-id> --with-password` again. It checks what's left
against the encrypted copy and carries on deleting where the cleanup stopped. Rolling a
conversion back never needs this: it renames the original back and deletes none of it.

Deleting a folder doesn't securely erase it. NAS snapshots, recycle bins and backups may
still hold the plaintext.

### 4.3 A `.conversion\claim` folder that nothing clears

`.lockwell-data\.conversion\claim\` exists while a protect runs in that parent folder.
The protect removes it when it finishes, and `lockwell recover` removes it when it
finishes or rolls back an interrupted protect. A protect that stopped while it was taking
the claim (a full disk, a lost network connection, a crash) can leave the folder with a
missing, empty or damaged `claim.json`. No protect can then prove the claim is its own, so
none removes it. Every protect in that folder then says `ITEM_BUSY`, that another protect
is running or one stopped while it was starting, and that `lockwell recover-claim` clears
it. The same applies to a readable claim whose protect no computer lists any more.

1. On every computer that may have protected something in this folder, run
   `lockwell pending`, and finish every protect it lists for this folder (section 4).
   That removes a claim that's readable and belongs to that protect.
2. Make sure no Lockwell device is protecting anything in this folder right now.
3. Run `lockwell recover-claim <folder>`, with the folder that holds `.lockwell-data`. It
   shows the claim (for a readable one: when it was made, the device label, the operation
   and the Lockwell version), then asks `Clear the claim? [y/N]`. Answer `y` only after
   steps 1 and 2. In a script, `--yes` answers it.

`recover-claim <folder>` refuses, and changes nothing, when:

| It says | Why | What to do |
| --- | --- | --- |
| `RECOVERY_REQUIRED` (exit code 3): a protect operation in the folder didn't finish on this computer | This computer's journal has an unfinished protect in the folder, or the one the claim names | `lockwell pending`, then section 4. Its recovery removes the claim if it's its own |
| `RECOVERY_REQUIRED` (exit code 3), after you confirmed: protect operation N was recorded in another folder, but its claim is in this one | The folder was renamed or moved on the same disk while the protect was unfinished. The claim's token proves it's that protect's. Lockwell has pointed the operation at this folder (the only change it makes) and cleared nothing | `lockwell recover <operation-id>`, as section 4 says |
| `RECOVERY_REQUIRED` (exit code 3): this may be that folder, renamed or moved, or a copy of it | The claim is a pending protect's, but something is still at the path it recorded, the folder above that path can't be reached, or it's on another disk. A backup copy, or a share that isn't mounted, looks like that | Reconnect the share, or move the folder back to where it was, then `lockwell recover <operation-id>` |
| `ITEM_BUSY`: another conversion or recovery is active | A protect, a recovery, a password change or a restore runs on this computer right now | Wait until it's done, then run it again |
| `ITEM_BUSY`: the protect claim was written N seconds ago | Something in the claim folder was written less than 3 minutes ago, by the share's clock (`recover-claim` compares it with a small `clock-probe-` file it writes and removes), or the time inside the claim says so by this computer's clock. A protect may be starting or running on another device | Let it finish. If it stopped, wait 3 minutes and run it again |
| `ITEM_BUSY`: the claim changed since it was inspected | Another device took or changed the claim meanwhile | Run `recover-claim` again and read what it shows now |
| `INVALID_SELECTION`: make sure no device is protecting anything in the folder, then run `recover-claim` again with `--yes` | There's no terminal to ask in, and `--yes` wasn't given | Do steps 1 and 2, then run it in a terminal or with `--yes` |

A folder without a protect claim has nothing to clear: `recover-claim` says so and exits
with `0`. The clear is written to the controller log. It goes through the controller
commands `inspectConversionClaim` and `clearConversionClaim`.

Without Lockwell: do steps 1 and 2, then delete the folder
`.lockwell-data\.conversion\claim`, with whatever is in it. Leave the rest of
`.lockwell-data` alone. A `claim.released-<letters and digits>` folder next to it is
harmless and can go too.

The claim only stops 2 protects from running in the same folder at once. It holds no data.
Clearing it while a protect still runs on another device loses nothing, because no step of
a protect replaces anything: that protect stops when it finds its claim gone, and `lockwell
recover` on that device then finishes or undoes it as usual.

## 5. Leftovers from an interrupted remove protection

Remove protection is the `lockwell restore` command. It works in this order:

1. Create `<name>.lockwell-restoring-<operationId>\` next to the launcher. It holds
   `txn.json` and a `content\` folder.
2. Decrypt every file into `content\` and verify it against the vault.
3. Rename `content\` to the final folder name.
4. Only with `--delete-package`: move the encrypted package to
   `.lockwell-data\.deleting-<operationId>\`, remove the launcher, then delete that
   folder.

A remove protection that fails or is cancelled before step 3 undoes itself: it removes the
decrypted copy in the restoring folder and releases the item, so it opens again on every
device and nothing is left for recovery. Only a crash, or a failure of that undo, leaves
the restoring folder behind.

Run `lockwell pending` and `lockwell recover <operation-id>` on the computer that ran
the restore. Add `--with-password` when `pending` says the operation may require the vault
password. If the restored folder was already published, `recover` without `--finish`
finishes the restore and keeps the encrypted package. A package already moved to
`.deleting-<operationId>` is put back first, and the launcher opens it again: always while
the deletion hadn't started (`pending` says phase `quarantining`), after checking that the
folder carries this restore's marker and claim. Once the deletion had started (phase
`deleting`), only with your password and when its whole vault still reads, so part of it
can't have been deleted yet: then the launcher is published again if the deletion had
removed it. Without the password `recover` asks for it and changes nothing, and with a
wrong one it says so. That also works if you moved, deleted or changed the restored folder
after it was published: `recover` then finishes, keeps the package (even with `--finish`),
and says the restored folder is no longer at its recorded place or changed. A change counts
whatever it is: different files, or a link or an extended attribute a sync client added. To
delete the package after all, use `lockwell recover <operation-id> --finish
--with-password`. It first checks that the restored folder still matches the copy verified
during the restore. If the deletion hadn't started yet, it also reads the whole package
with your password. If it had started (`pending` says phase `deleting`), part of the
package may already be gone, so only the restored folder is checked before the rest of the
package is deleted.

If the deletion had already removed part of the package (the deletion takes its
`coordination` folder first, then the vault's key files, then the encrypted files), it
can't be put back:

- **The restored folder still matches:** `recover` without `--finish` says so and changes
  nothing. Run `lockwell recover <operation-id> --finish --with-password` to delete the
  rest.
- **The restored folder changed, or isn't at its place any more:** `recover`, with or
  without `--finish`, deletes nothing more. It finishes the operation, leaves what's left
  of the `.deleting-<operationId>` folder exactly as the deletion left it, removes the
  launcher if it still names the package, and says all of that. The restored folder was
  checked against the whole package when the deletion began, so it held everything then.
  Check it for anything you deleted from it since. What's left of the `.deleting-` folder
  may not open any more, with Lockwell or with Cryptomator, when its key file is gone. Once
  you're sure the restored folder holds everything, you can delete what's left of the
  `.deleting-` folder yourself.

If the backing share disconnects, reconnect it before running recovery. Lockwell keeps the
journal when the data directory is missing. Once neither the package nor `.deleting-<operationId>` is left (`pending` says phase
`deleting` or `deleted`, or someone deleted the `.deleting-` folder), there's nothing left to
delete or to check the restored folder for. `recover`, with or without `--finish`, then
finishes the restore, removes the launcher if it still names the deleted package, and
says whether the restored folder is still where it was and unchanged.

**A `<name>.lockwell-restoring-<operationId>` folder** holds **unencrypted** files in
`content\` that may be incomplete.

- **The protected item still exists and opens:** the encrypted package is the good copy.
  Run `lockwell recover <operation-id> --with-password` to remove the restoring folder.
  It reads the whole vault with your password first, to prove the encrypted copy is
  intact. Or delete the restoring folder yourself. Then run the restore again. If you'd
  rather keep the restored files, compare them with the unlocked item first.
- **The protected item is gone or doesn't open:** don't delete the restoring folder. It
  may be your only readable copy. Copy it somewhere safe and check its contents.

**A `.deleting-<operationId>` folder** inside `.lockwell-data` is a full encrypted vault
until its deletion starts removing files.

- **The restored folder exists and holds all your files:** run
  `lockwell recover <operation-id> --finish --with-password` to finish the deletion.
- **You want to keep the package, or the restored folder changed:** run
  `lockwell recover <operation-id> --with-password`. It puts the package back and keeps it
  when it's still whole. When the deletion already took part of it, it can't, and recovery
  leaves it as it is and says so (above).
- **The restored folder is missing or incomplete, and the `.deleting-` folder still has its
  `vault\masterkey.cryptomator`:** don't delete the `.deleting-` folder. It may be your
  only copy. Recover from it with Cryptomator (section 3), using
  `.deleting-<operationId>\vault\` as the vault folder. Copy it first: files the deletion
  already removed are gone. By hand, with no Lockwell device using the item, you can also
  rename it back to `<packageId>` (the ID in the launcher) and run `lockwell recover`
  again.
- **Its `vault\masterkey.cryptomator` is gone:** nobody can decrypt what's left, with or
  without the password. The restored folder is the copy you have.

### 5.1 A protected file

A protected file is restored the same way, with 2 differences:

- In `<name>.lockwell-restoring-<operationId>\`, `content` is the file itself, not a
  folder. Other files that a program saved next to it in the vault (a lock file, a
  backup) are decrypted into an `extra\` folder beside it. Everything above about the
  restoring folder applies to both.
- The file is published first, under its original name or the name you chose. Then
  `extra\` is renamed to `<name>.lockwell-extra-files` next to it. That folder only
  appears when the vault held other files. See
  [package-format-v1.md](package-format-v1.md) section 5.2.

If the restore stopped between those 2 renames (the e2e suite stops it there with the
fault point `removeProtection:after-publish-file`), `lockwell pending` shows
`Removing protection from the file <name> was interrupted` at phase `publishing`. The file
is already in place, and the other files are still in `extra\`.

- `lockwell recover <operation-id> --with-password` publishes the other files, removes
  the restoring folder and keeps the encrypted package. Its message says where the
  `.lockwell-extra-files` folder is.
- If you ran the restore with `--delete-package`,
  `lockwell recover <operation-id> --finish --with-password` also deletes the package.
  It first checks the restored file and the other files against the copy verified during
  the restore. If they don't match, nothing is deleted.
- If a folder named `<name>.lockwell-extra-files` already exists, recovery stops with
  `RECOVERY_REQUIRED` and keeps both. Move that folder somewhere else, then run `recover`
  again.
- Without Lockwell, copy `extra\` out of the restoring folder to a safe place before you
  delete anything.

## 6. Leftovers from an interrupted password change

Run `lockwell pending` on the computer that ran the change. The line for it says
`Changing the password of the folder <name> was interrupted` (or `the file <name>`), and
the phase where it stopped.

- Phase `validated` or `claimed`: nothing changed yet. Run
  `lockwell recover <operation-id>`.
- Phase `staging` or `staged`: the live key file still uses the current password. Run
  `lockwell recover <operation-id> --with-password` and enter the current password.
- Phase `committing`, `committed` or `aborting`: the change may have reached the live key
  file. Run `lockwell recover-password-change <operation-id>` and enter both the current and
  the new password at the prompts.

Whether the change happened is read from the change's own key files (below), never from
which password opens the item. So entering the 2 passwords the other way round never makes
recovery report a change that didn't happen, or roll back one that did: the message says
which of the passwords you entered opens the item now.

When recovery finishes the change, it also puts in place the password reminder you chose
for the new password, or removes the old reminder if you chose none, as the change itself
would have. When it rolls the change back, the old reminder stays. A change started by a
Lockwell build from before 2026-12-06 didn't record its reminder, so recovery leaves the
reminder as it is: set it again from the item's Password reminder action.

A password change rewraps the same master key. Your files aren't touched. The steps are:

1. **Stage:** write the key wrapped with the new password to
   `vault\masterkey.cryptomator.lockwell-new-<operationId>`. The live
   `masterkey.cryptomator` is unchanged.
2. **Commit:** copy the live key file to
   `vault\masterkey.cryptomator.lockwell-old-<operationId>`, then atomically replace the live
   file with the `lockwell-new-` file. After that the `lockwell-new-` file is gone.
3. **Finish:** check the live file accepts the new password and rejects the old one, then
   delete the `lockwell-old-` file, and any `lockwell-old-` or `lockwell-new-` file that an
   earlier interrupted change left.

Each key file is written to `<name>.lockwell-tmp` first and then renamed, so a stop during a
write leaves only a `.lockwell-tmp` file, never a partly written key file. A `.lockwell-tmp`
file is never needed: Lockwell removes it the next time it writes that name, and you can
delete it.

All 3 files hold the same master key. Each file opens the whole vault with its own
password.

| Files in `vault\` | Where it stopped | Which password opens the live `masterkey.cryptomator` | Safe action |
| --- | --- | --- | --- |
| `lockwell-new-` only | After stage, before commit | The **old** password | `lockwell recover` rolls it back and deletes the `lockwell-new-` file. By hand: use the old password, and delete the `lockwell-new-` file after you've confirmed the old password opens the item. Then change the password again |
| `lockwell-new-` and `lockwell-old-`, the `lockwell-old-` file byte for byte the live one | During commit, before the replace | The **old** password | `lockwell recover` rolls it back and deletes both. By hand: as for `lockwell-new-` only, and the `lockwell-old-` file is a copy of the live one |
| `lockwell-new-` and `lockwell-old-`, neither the same as the live file | Not left by any step of a change | Unknown: old or new | Recovery refuses and changes nothing. Test both passwords on a **copy** of the vault (below). Keep every file until 1 password is confirmed to open the live file |
| `lockwell-old-` only | After commit, before finish | The **new** password | `lockwell recover-password-change` finishes it and deletes the file. It also works when the 2 passwords are entered the other way round. By hand: confirm the new password opens the live file, then delete the `lockwell-old-` file. Until it's gone, the old password still opens the vault through it |
| Neither | Not started, or finished | Old if not started, new if finished | Try the new password first, then the old one |
| No live `masterkey.cryptomator`, and `lockwell-old-` (with or without `lockwell-new-`) | During commit, on storage whose replacing rename isn't crash-safe (FAT, exFAT, some SMB servers): it removed the live file before the rename | The **old** password, once the backup is back | `lockwell recover --with-password` writes a copy of the `lockwell-old-` file as the live one, then rolls the change back. By hand: copy the `lockwell-old-` file to `masterkey.cryptomator`, keep the other files until the old password opens the item |
| No live `masterkey.cryptomator`, `lockwell-new-` only | The live file was lost before the commit wrote its backup | The **new** password, once the staged file is in place | `lockwell recover-password-change` writes a copy of the `lockwell-new-` file as the live one, checks it with the new password and finishes the change. By hand: copy the `lockwell-new-` file to `masterkey.cryptomator` |
| `lockwell-old-` equal to the live file, after a rollback | Lockwell before 2026-12-05 kept the backup when it rolled a change back | The password the backup has too | Safe to delete: it's a byte for byte copy of the live file. The next successful password change deletes it anyway |

Recovery never deletes the only key file that works. Only after the live key file is back
and checked are the other files of the change deleted.

If you removed key files of the change by hand while `pending` says phase `committing`, no
file is left to tell whether the change happened. Recovery then goes by the passwords as
you entered them: enter them in the right order.

**The spare key file.** `masterkey.cryptomator.lockwell-spare` is a copy of the live key file
([package-format-v1.md](package-format-v1.md), section 5.1.1). Lockwell uses it by itself when
the live file is missing or unreadable. If Lockwell says that the spare accepts your password
and the live file doesn't, first try the password you may have set in another program. If none
works, copy the whole `vault` folder to a safe place, then in the item's `vault` folder rename
`masterkey.cryptomator` to `masterkey.cryptomator.old` and copy the spare to
`masterkey.cryptomator`.

**Testing a key file with Cryptomator.** Cryptomator only reads the file named
`masterkey.cryptomator`. To test a `lockwell-old-` or `lockwell-new-` file, copy the whole vault
folder first, then in the **copy** rename that file to `masterkey.cryptomator` (replacing
the copy's key file) and unlock the copy. Never rename key files inside the live package.

**Don't delete the live `masterkey.cryptomator`.** Without a working key file the data
can't be decrypted by anyone.

## 7. Temporary files

A file named `.<name>.lockwell-tmp-<operationId>` is a small metadata file (a launcher,
marker or journal) that was being written when Lockwell stopped.

- If `<name>` exists next to it and is valid, the temporary file is a leftover and can be
  deleted.
- If `<name>` doesn't exist, the temporary file may hold the only copy. For a launcher, open
  it in a text editor. If it's complete JSON and its `packageId` matches a package in
  `.lockwell-data`, you can rename it to `<name>`.

## 8. Stale claims

A `coordination\claim` folder makes every Lockwell device treat the item as in use, so
`open` says `ITEM_BUSY`. A crash, a killed controller, a reboot or a lost network while the
item was unlocked (or being changed) leaves it behind. Lockwell never clears a claim by
itself: no timeout, heartbeat or process check ever takes one over (plan section 7.2).

A device with an item unlocked writes `claim\heartbeat.json` as it unlocks, then every 30
seconds, and at once when it wakes from sleep. It's only a hint for people and for the
refusal below. A device that finds its claim gone or replaced makes the item's drive
read-only at once, tells its user, locks the item as soon as its files are closed and leaves
the new claim alone. A device whose worker stopped removes its heartbeat and keeps its claim
for this recovery. A share that went away isn't a lost claim: when the item's folders are
gone too, or what's left of the path is on another disk (as when a share is disconnected on
macOS or Linux), the device reports the storage as unreachable, keeps the item and its claim,
and tries again.

If Lockwell's engine stopped while the item was being locked, `lock` says so with
`RECOVERY_REQUIRED`: the drive is gone, but whether every last write reached storage isn't
known, so the claim stays. Check the item's files, then clear the claim with the guided
recovery below. It waits until the claim is 3 minutes old.

On macOS and Linux, a drive that went away without Lockwell leaves its empty folder in
Lockwell's private `mounts` folder. Lockwell makes it read-only and ends the session. Anything
a program saved there by path before that is moved, unencrypted, to `<folder>.unsaved` next to
it, and the notice names it. Nothing there is deleted and it isn't in the item: unlock the
item, move the files in, then delete the `.unsaved` folder. On Linux the `mounts` folder is in
`XDG_RUNTIME_DIR`, which the system empties at logout, so do it before you log out.

If Lockwell had to stop (logout, shutdown) while an item still had files open, its drive
closes once they're closed, without a clean lock, and its claim stays. Check the item's
files, then clear the claim with the guided recovery below.

First find out what kind of leftover it is:

- `lockwell pending` lists an operation for the item: follow sections 4 to 6 for it. Its
  recovery releases the claim the operation took.
- `lockwell sessions` lists the item: this computer has it unlocked. Run
  `lockwell lock <launcher>`, which releases the claim. `lock` prints `Locked <name>`.
- Neither: use the guided recovery below. `lockwell lock <launcher>` on such an item says
  `This item isn't unlocked on this computer, so there's nothing to lock.` and points here
  when the claim is still held.

Guided recovery:

1. Make sure Lockwell is closed on every other device that might have the item open, and
   that no device still shows its unlocked drive or folder. Lockwell can't check other
   devices.
2. On this computer, close the programs that use a Lockwell drive. After a controller
   stops, its worker keeps the drive while a file on it is open. It tries to unmount every
   10 seconds and exits by itself once it could.
3. Make a backup copy of the whole package folder. It's optional, and recommended.
4. Run `lockwell recover-claim <launcher>`. It shows the claim (purpose, when it was made,
   the device label, when that device was last seen, the session or operation ID and the
   Lockwell version), then asks `Clear the claim? [y/N]`. Answer `y` only after steps 1
   and 2. In a script, `--yes` answers it. The device label is the computer's name (claims
   made before 2026-12-05 have none).

`recover-claim` refuses, and changes nothing, when:

| It says | Why | What to do |
| --- | --- | --- |
| `RECOVERY_REQUIRED` (exit code 3): an operation on the item didn't finish | This computer's journal has an unfinished operation for it | `lockwell pending`, then sections 4 to 6 |
| `ITEM_BUSY`: the item is unlocked on this computer | This controller has it unlocked, or is unlocking or locking it right now | `lockwell lock <launcher>` |
| `ITEM_BUSY`: a Lockwell drive is still mounted on this computer (`V:\`, for example) | A Lockwell drive (on macOS and Linux a session folder under Lockwell's mount folder) that no session of this controller accounts for. Its worker may still write to a vault, and which one can't be told | Close the programs that use that drive and wait until it's gone, then run `recover-claim` again |
| `ITEM_BUSY`: the claim changed since it was inspected | The claim on the share isn't the one you were shown. Another device may have just unlocked the item | Run `recover-claim` again and read what it shows now |
| `ITEM_BUSY`: the claim on the item was written N seconds ago | Something in the claim (its folder, `claim.json` or `heartbeat.json`) was written less than 3 minutes ago, whatever state the claim is in: a device may be using the item, or still unlocking it. A device writes its first heartbeat as it unlocks and then one every 30 seconds. The age is taken by the share's clock: `recover-claim` writes a small `clock-probe-` file next to the claim and compares the claim's times with that file's, then removes it. The times written inside the claim and its heartbeat count too, by that device's clock against this one's. Each time counts on its own: one far in the future (written while a clock was wrong) never hides another that's recent. A claim whose record is missing or unreadable (a newer Lockwell's, say) is no exception | Lock the item on that device. If it's off, or its clock is far ahead, wait 3 minutes and try again |
| `ITEM_BUSY`: the claim's heartbeat couldn't be read | `heartbeat.json` couldn't be read at all (a disk or network error), so Lockwell can't tell whether a device uses the item | Try again in a moment. If it keeps failing, check the share |
| `INVALID_SELECTION`: make sure no other device has the item open, then run `recover-claim` again with `--yes` | There's no terminal to ask in, and `--yes` wasn't given | Do steps 1 and 2, then run it in a terminal or with `--yes` |

**An operation whose computer is gone.** A password change, a remove protection or a protect
that was cut off leaves `coordination\txn.json` with the item, and the record to finish it only
on the computer that ran it. Finish it there when that computer still works (`lockwell pending`,
then sections 4 to 6). When it doesn't, or the item came from a backup made in the middle of the
operation, any other computer can clear it: unlock the item in the Lockwell app and follow the
page that opens, or run `lockwell recover-claim <launcher>`. It shows the operation and what it
left behind, and after your confirmation it removes the marker and the claim. It deletes nothing
else:

- **Password change:** the item opens with the new password or with the one from before. Try both.
- **Remove protection:** a package that was already moved to `.deleting-<operationId>` is put
  back. A `<name>.lockwell-restoring-<operationId>` folder holds unencrypted files that may be
  incomplete.
- **Protect:** `<name>.lockwell-retired-<operationId>` is the unencrypted original.

Open the item and check that everything is there before you delete any of these. It refuses while
the marker or the claim was written in the last 3 minutes. If the first computer comes back,
its `lockwell recover` finds that the operation was cleared, removes its own record and changes
nothing else.

A free item has nothing to clear: `recover-claim` says so and exits with `0`.

A damaged operation marker (`coordination\txn.json` that can't be read at all, after a sync
conflict or a disk error) blocks opening and every recovery, because no device can match
it to its operation. `open` then says `RECOVERY_REQUIRED` and points here. `recover-claim`
shows `Operation marker: damaged (...)`, and the same confirmed clear removes the marker
before the claim, also when no claim is held. Do steps 1 to 3 first: if an operation was
still running on another device, its own recovery there then stops with
`RECOVERY_REQUIRED` and keeps every copy.

What it does: it clears the claim only while it's still exactly the one you were shown (the
same record and token, or the same unreadable content). The claim folder is renamed to
`claim.released-<letters and digits>`, checked once more and deleted. A `claim.released-*`
folder left behind is harmless (section 2). The clear is written to the controller log
(error codes and path tags only) and to the operation history in the local catalogue. The
desktop app offers the same steps when you unlock an item that still counts as in use.

Clearing a claim that's still in use can let 2 devices write the same vault at once and
damage it. Without Lockwell: do steps 1 to 3, then delete the `claim` folder by hand.

## 9. After recovery

- Keep regular, versioned, encrypted backups somewhere other than the NAS. RAID and
  Tailscale aren't backups.
- If a password may have leaked, changing it isn't enough: older backups and snapshots
  still open with the old password. Move the data into a new protected item instead.
