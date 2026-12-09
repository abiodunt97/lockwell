# SMB test share

A disposable Samba share for testing Lockwell on network storage (plan sections 7.1
and 14.2). It stands in for a NAS during development. It doesn't replace tests on the
real UGREEN NAS, over LAN and over Tailscale, which the release gates require.

**Synthetic data only.** Never copy real files to this share, and never point these
steps at a share that holds real data.

Status: the compose file passes `docker compose config`. The image (Samba 4.23.10) ran
with this `smb.conf` from macOS 26 on 2026-12-08, mounted with `mount_smbfs`, and from
the Linux CIFS client in a container, and again on 2026-12-09 with and without `fruit`.
No full Lockwell SMB test suite exists yet (see [../README.md](../README.md)).
`LOCKWELL_SMB_DIR` runs 1 worker mount test and 2 storage tests (below).

## Files

| File | What it's for |
| --- | --- |
| `docker-compose.yml` | One Samba container (`dockurr/samba:4.23.10`), share data in a named volume. Listens on `127.0.0.1:1445` by default. |
| `smb.conf` | NAS-like settings: SMB 2.1 to 3.1.1, macOS modules (`catia fruit streams_xattr`), DOS attributes, Samba link defaults. Recycle bin lines ready to switch on. |

## Start and stop

Needs Docker with Compose v2. Run from this folder.

```sh
export LOCKWELL_SMB_PASSWORD='pick-a-throwaway-password'
docker compose up -d
docker compose logs -f samba        # Ctrl+C to stop following
docker compose down -v              # stop, then delete the share and all its data
```

PowerShell:

```powershell
$env:LOCKWELL_SMB_PASSWORD = 'pick-a-throwaway-password'
docker compose up -d
docker compose down -v
```

Settings, all optional except the password:

| Variable | Default | Meaning |
| --- | --- | --- |
| `LOCKWELL_SMB_PASSWORD` | none, required | Password for the test account. Use a throwaway value. |
| `LOCKWELL_SMB_USER` | `lockwelltest` | Test account name. |
| `LOCKWELL_SMB_BIND` | `127.0.0.1` | Host address to listen on. Keep it local unless you're on an isolated test network. |
| `LOCKWELL_SMB_PORT` | `1445` | Host port. Windows clients need `445` (see below). |

The share is `lockwelltest`. Before relying on results, pin the image digest as described
at the top of `docker-compose.yml`.

## Mount it

Each client mounts the share with its own OS tools. Lockwell never asks for SMB
credentials (plan section 7.1). In every example below the password is typed at a
prompt, so it doesn't end up in shell history or in a process list.

### Windows (`net use`)

The Windows SMB client connects on port 445, and Docker Desktop on Windows can't
publish port 445 because Windows already uses it. So run the container on a separate
Linux test host (or VM) on an isolated network:

```sh
# on the Linux test host
LOCKWELL_SMB_BIND=192.0.2.10 LOCKWELL_SMB_PORT=445 docker compose up -d
```

Then on Windows:

```bat
net use T: \\192.0.2.10\lockwelltest /user:lockwelltest * /persistent:no
```

The `*` makes `net use` prompt for the password. Test both forms the plan names: the
drive letter (`T:\`) and the UNC path (`\\192.0.2.10\lockwelltest`). Disconnect with:

```bat
net use T: /delete
```

Windows 11 24H2 and Windows Server 2025 can also connect to another port
(`net use T: \\host\lockwelltest /TCPPORT:1445 ...`). Check that your build supports it
before relying on it.

### Linux (`mount -t cifs`)

Needs `cifs-utils` and root for the mount itself.

```sh
sudo mkdir -p /mnt/lockwelltest
sudo mount -t cifs //127.0.0.1/lockwelltest /mnt/lockwelltest \
  -o port=1445,username=lockwelltest,vers=3.1.1,uid="$(id -u)",gid="$(id -g)",file_mode=0644,dir_mode=0755
# mount.cifs prompts for the password
sudo umount /mnt/lockwelltest
```

This is the kernel CIFS mount the plan sets as the Linux baseline. GVfs `smb://` paths
aren't filesystem paths and aren't supported in v1.

### macOS (`mount_smbfs`)

```sh
mkdir -p ~/mnt/lockwelltest
mount_smbfs //lockwelltest@127.0.0.1:1445/lockwelltest ~/mnt/lockwelltest
# mount_smbfs prompts for the password
umount ~/mnt/lockwelltest
```

The plan's baseline on macOS is a share under `/Volumes`. For that, use Finder, Go,
Connect to Server, `smb://lockwelltest@127.0.0.1:1445/lockwelltest`.

To run the writable mount test against a disposable share, set `LOCKWELL_SMB_DIR` to its
mounted path. The test creates and removes a uniquely named folder on the share. It checks
that the worker refuses to lock with an open file, reports a clean lock after the files
close, and reads the expected contents back from the vault.

```sh
. scripts/dev-env.sh
cd engine/cryptomator-worker
LOCKWELL_SMB_DIR="$HOME/mnt/lockwelltest" LOCKWELL_EXPECT_MOUNT=1 \
  mvn -Dit.test=MountIT#unmountRefusesWhileAFileIsOpenAndSucceedsOnceItIsClosed verify
```

The same variable runs 2 storage tests: the scan's network share warning, and folders
that a Mac gives the same made-up file ID (`A/B` and `B/A`, `2025/01` and `2024/02`) are
scanned and removed as different items. Each creates and removes a uniquely named folder
too.

```sh
LOCKWELL_SMB_DIR="$HOME/mnt/lockwelltest" cargo test -p lockwell-storage --test scan
```

## Check the share with a fixture

This works today and needs nothing from Lockwell. It checks that Unicode names (NFC
and NFD), long names, deep trees, timestamps and large files survive the share.

```sh
python scripts/make_fixtures.py --out /mnt/lockwelltest/fx-small --profile small --seed 1
python scripts/make_fixtures.py --verify /mnt/lockwelltest/fx-small/tree /mnt/lockwelltest/fx-small/manifest.json
```

On Windows use `T:\fx-small` instead. Add `--check-readonly` to check that the
read-only flag survives. Any difference it reports is a fact about this server and
client pair. Write it down here before testing Lockwell on top of it.

## Known behaviours to test against

- **Server-side links are invisible.** With `follow symlinks = yes` (Samba default, and
  this `smb.conf`) a symlink created on the server looks like a normal file or folder to
  every client. Client-side no-follow checks can't catch it, and cleanup after protecting
  deletes the link's target, outside the folder. Lockwell needs `follow symlinks = no` on
  shares that hold protected items ([limitations.md](../../docs/limitations.md) section 11).
  Hostile-input tests (AC-17) must cover this case. What was seen from macOS 26 with Samba
  4.23.10 on 2026-12-08:
  - `follow symlinks = no`: links don't show at all. Cleanup stops at the selected folder,
    which still holds them.
  - `unix extensions = yes` (in Samba 4.23 `smb1 unix extensions`): no difference for a
    Mac over SMB 3. The SMB3 POSIX extensions (`smb3 unix extensions`, on by default) show
    links as links to Linux mounted with `-o posix`, and the scan refuses them. A Mac
    doesn't use them.
  - With `fruit` loaded and `fruit:zero_file_id` at its default, a Mac makes up its own
    file IDs, so a link and its target look like 2 items. Without `fruit`, or with
    `fruit:zero_file_id = no`, it shows the server's, and the scan refuses a link to
    something else in the selected folder, or to the folder itself or a folder above it.
    The Linux CIFS client mounted with the default `serverino` shows the server's inode
    numbers (`fruit` included, tested with Samba 4.23), so the scan refuses such a link
    there too. Mounted with `noserverino` it keeps no file IDs, so nothing shows there.
  - To try it, make the links inside the container, for example
    `docker compose exec samba ln -s ../other /shared/sel/out`. Every protect on the share
    shows the network share warning.
- **Case-insensitive names.** `case sensitive = auto` makes names that differ only by
  case collide for Windows and macOS clients.
- **Normalization.** macOS clients may send NFD names and Windows clients NFC. The
  server stores whatever bytes it gets. `--verify --names nfc` shows whether a
  difference is only normalization.
- **Recycle bin.** With the recycle lines switched on, deleted plaintext stays on the
  server. AC-02 needs this documented, not hidden.
- **Disconnects.** `docker compose pause samba` and `docker compose unpause samba`
  simulate a network drop without losing server state. `docker compose restart samba`
  drops all sessions and open handles.

## Planned SMB suite

Planned, not started: a full SMB suite that reads the same `LOCKWELL_SMB_DIR` and skips
when it isn't set. They'll cover exclusive create, no-replace rename, flush, and
enumeration semantics (plan section 7.1), coordination claims from 2 clients
(section 7.2), and the fault cases in [../fault-injection/README.md](../fault-injection/README.md).
