# Fixtures

`scripts/make_fixtures.py` generates deterministic synthetic folder trees for tests,
with a manifest that lets any copy of the tree be checked byte for byte. This folder
holds its tests (`test_make_fixtures.py`, standard library only).

```sh
python -m unittest discover -s tests/fixtures -v
```

No generated tree is committed. Generate one when a test needs it.

## Generate

```sh
python scripts/make_fixtures.py --out DIR [--profile small|medium|large] [--seed N]
```

`DIR` mustn't exist. The script creates it and writes:

```text
DIR/
  tree/            the fixture tree
  manifest.json    next to the tree, never inside it
```

The same profile and seed always give the same names, bytes, mtimes and
`manifest.json`, on every OS. Different seeds change file content and sizes, not names.
The script refuses to start without enough free space, never overwrites anything
(exclusive create for every file and folder), and never creates links.

| Profile | Files | Total size | Larger files | Use |
| --- | --- | --- | --- | --- |
| `small` | 369 | about 4 MB | 1 MiB, 1 MiB + 1 byte, 512 KiB of zeros | CI, quick local checks |
| `medium` | 5,069 | about 183 MB | 64 MiB, 64 MiB + 1 byte, 32 MiB of zeros | local runs |
| `large` | 50,069 | about 2.8 GB | 1 GiB, 1 GiB + 1 byte, 512 MiB of zeros | lab and SMB throughput |

Larger files are written in 1 MiB chunks, so memory use stays flat.

## Cases in the tree

Each case has its own top-level folder. `manifest.json` lists them under `cases`.

| Folder | Case |
| --- | --- |
| `empty-dir`, `empty-nest` | An empty folder, and a chain of nested empty folders. |
| `empty-files` | Zero-byte files: with an extension, without one, hidden, non-ASCII name. |
| `sizes` | Files sized around 4 KiB and the engine's 32 KiB chunk boundary (1 byte to 96 KiB + 1). |
| `deep` | 40 nested folder levels (`deep/d01/.../d40`), with files at levels 10, 20, 30 and 40. |
| `many` | Many small files (300, 5,000 or 50,000), 100 per subfolder. Mixed text, binary and empty. |
| `large` | The larger files from the table above. |
| `unicode` | NFC names and NFD names (different words, so they never collide), several scripts including right-to-left, an NFC folder and an NFD folder. |
| `emoji` | Emoji outside the BMP, a ZWJ sequence, a flag and a variation selector. |
| `special-names` | Spaces (leading, inner), apostrophes, typographic quotes, brackets, shell characters (`$`, `` ` ``, `;`, `&`, `%`, `!`, `^`), leading dashes, a dot file, no extension, many dots, mixed case. |
| `long-names` | Names of 199 and 200 characters (ASCII and non-ASCII, at most 250 UTF-8 bytes) and a 200-character folder name. |
| `readonly` | 1 read-only file. |
| `timestamps` | mtimes in 1980, on 2000-02-29, after the 2038 32-bit limit, and at the end of 2099. |

Every name is valid on Windows, macOS, Linux and SMB, and no 2 names in one folder
differ only by case or Unicode normalization. A straight double quote isn't allowed in
Windows names, so typographic quotes stand in for it. All mtimes are whole, even
seconds. Some paths are longer than 260 characters on Windows. The script uses
extended-length paths there, so it doesn't need the LongPathsEnabled setting, but
Explorer and Windows PowerShell 5.1 may not be able to delete such a tree. Use
`rm -rf` from Git Bash, or `rd /s /q "\\?\C:\full\path"` in cmd.

## Verify

```sh
python scripts/make_fixtures.py --verify TREE MANIFEST [options]
```

It walks `TREE` without following links, junctions or other reparse points, and
reports each difference on its own line: `missing-file`, `extra-file`, `missing-dir`,
`extra-dir`, `type`, `size`, `content` (SHA-256), `mtime`, `readonly`, `normalization`,
`collision`, `unsupported` (a link or special file) or `unreadable`. Exit status: 0
when the tree matches, 1 when there are differences, 2 on usage or I/O errors.

| Option | Effect |
| --- | --- |
| `--names exact` | Default. Names must match exactly. A name that only differs by Unicode normalization is reported as `normalization`. |
| `--names nfc` | Compare names after NFC normalization. Use it for trees restored from a vault: the engine reports names in NFC. |
| `--ignore-mtime` | Don't compare modification times. |
| `--mtime-tolerance S` | Allowed mtime difference in seconds. Default 2, which covers FAT and SMB rounding. |
| `--check-readonly` | Also compare the read-only flag. Off by default, because Lockwell keeps contents and timestamps, not every attribute. |
| `--max-report N` | Print at most N differences (default 200, 0 for all). The summary line always counts all of them. |
