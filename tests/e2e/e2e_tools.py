#!/usr/bin/env python3
"""Helpers for tests/e2e/run_e2e.ps1. Synthetic test data only.

Fixture leak check (AC-02). Every byte of every file under each ROOT, and every path name
under it, is searched for the names and content of the fixture that
scripts/make_fixtures.py builds for PROFILE and SEED:

    python tests/e2e/e2e_tools.py fixture-leaks --profile small --seed 1 ROOT [ROOT ...]

File leak check (AC-02 for a protected file, AC-21). The same search for 1 file: its name,
its name without the extension, and FILE_SAMPLES windows of WINDOW bytes spread over the
bytes of CONTENT (a copy of the file kept outside the folder that's searched):

    python tests/e2e/e2e_tools.py file-leaks --name NAME --content CONTENT ROOT [ROOT ...]

Secret leak check (AC-18). Every byte under each ROOT is searched for the passwords given
on standard input, 1 per line (only the line ending is removed):

    python tests/e2e/e2e_tools.py secret-leaks ROOT [ROOT ...]

Save over a file the way many editors do (AC-22): write the bytes of SOURCE to a new
temporary file in the same folder, flush it to the disk, then rename it over PATH in 1 step
with os.replace (MoveFileExW with MOVEFILE_REPLACE_EXISTING on Windows):

    python tests/e2e/e2e_tools.py save-replace PATH SOURCE

SHA-256 of every file under ROOT, 1 line each: "<sha256> <relative path>". Used to show
that a password change leaves the encrypted files alone (AC-08):

    python tests/e2e/e2e_tools.py hashes ROOT

Delete a folder the e2e run created, also with read-only files and paths longer than 260
characters. Links and junctions inside it are removed, never followed:

    python tests/e2e/e2e_tools.py rmtree ROOT

Write the manifest a tree must match after the e2e run edited it through a mounted view
(AC-04). Applied in this order: folder renames, removed files, added folders, files set to
the bytes of a SOURCE file outside the tree. Size and SHA-256 come from SOURCE, never from
the tree, so a view that shows the wrong bytes can't pass. Only the modification time is
read from TREE/REL. scripts/make_fixtures.py --verify then compares a tree with OUT:

    python tests/e2e/e2e_tools.py derive-manifest MANIFEST OUT --tree TREE
        [--rename-dir OLD NEW]... [--remove REL]... [--add-dir REL]... [--set REL SOURCE]...

Names are searched as UTF-8 and UTF-16LE, in NFC and NFD. Names shorter than
MIN_NAME_CHARS characters are skipped, because a short string can turn up by chance in
ciphertext. Content is sampled: 2 windows of WINDOW bytes from every fixture file, plus
the text markers every text fixture holds. Windows made of 1 repeated byte are skipped.

Links, junctions and other reparse points are never followed. In a leak check they count
as a finding, because nothing under a Lockwell package should be one.

On Windows, an empty file that another process holds a byte-range lock on can't be read
(a running controller's run/control-*.lock). A leak check counts it and moves on, because
an empty file holds nothing. A locked file with bytes in it is an error that names it.

Exit status: 0 nothing found (or done), 1 something found, 2 usage or I/O error. A finding
names the needle by its fixture path or its line number, never the secret itself.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
import unicodedata

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts"))

import make_fixtures  # noqa: E402  (importable through the path above)

MIN_NAME_CHARS = 5
WINDOW = 24
FILE_SAMPLES = 8
TEXT_MARKERS = ("Lockwell synthetic test fixture", "Not real data", "README-SYNTHETIC", "synthetic")
REPARSE_POINT = 0x400
SEPARATOR = b"\x00\xff\x00\xff"


def _fs(path: str) -> str:
    return make_fixtures._fs(path)


def _encodings(text: str) -> set[bytes]:
    out = set()
    for form in ("NFC", "NFD"):
        value = unicodedata.normalize(form, text)
        out.add(value.encode("utf-8"))
        out.add(value.encode("utf-16-le"))
    return out


def fixture_needles(profile: str, seed: int) -> list[tuple[bytes, str]]:
    """(needle, label) pairs for the fixture's names and content."""
    spec = make_fixtures.build_spec(make_fixtures.PROFILES[profile], seed)
    needles: dict[bytes, str] = {}
    names = set()
    for rel in list(spec.dirs) + [f.rel for f in spec.files]:
        names.update(rel)
    for name in sorted(names):
        if len(unicodedata.normalize("NFC", name)) < MIN_NAME_CHARS:
            continue
        for needle in _encodings(name):
            needles.setdefault(needle, f"name {ascii(name)}")
    for f in spec.files:
        data = b"".join(make_fixtures._chunks_for(f, seed))
        if len(data) < WINDOW:
            continue
        for offset in (0, (len(data) - WINDOW) // 2):
            window = data[offset:offset + WINDOW]
            if window.count(window[:1]) == len(window):
                continue
            needles.setdefault(window, f"content of {ascii(f.rel_str)} at byte {offset}")
    for marker in TEXT_MARKERS:
        for needle in _encodings(marker):
            needles.setdefault(needle, f"marker {marker!r}")
    return list(needles.items())


def file_needles(name: str, content: bytes) -> list[tuple[bytes, str]]:
    """(needle, label) pairs for 1 protected file: its name, its name without the
    extension, and FILE_SAMPLES windows spread from the first to the last byte."""
    needles: dict[bytes, str] = {}
    stem = os.path.splitext(name)[0]
    for text, label in ((name, "the file name"), (stem, "the file name without its extension")):
        if len(unicodedata.normalize("NFC", text)) < MIN_NAME_CHARS:
            continue
        for needle in _encodings(text):
            needles.setdefault(needle, label)
    if len(content) >= WINDOW:
        last = len(content) - WINDOW
        for step in range(FILE_SAMPLES):
            offset = last * step // (FILE_SAMPLES - 1)
            window = content[offset:offset + WINDOW]
            if window.count(window[:1]) == len(window):
                continue
            needles.setdefault(window, f"the file's content at byte {offset}")
    return list(needles.items())


def secret_needles(lines: list[bytes]) -> list[tuple[bytes, str]]:
    needles: dict[bytes, str] = {}
    for number, line in enumerate(lines, 1):
        if line.endswith(b"\n"):
            line = line[:-1]
            if line.endswith(b"\r"):
                line = line[:-1]
        if not line:
            continue
        for needle in _encodings(line.decode("utf-8")):
            needles.setdefault(needle, f"secret on line {number}")
    return list(needles.items())


def _is_link(entry: os.DirEntry, st: os.stat_result) -> bool:
    if entry.is_symlink():
        return True
    is_junction = getattr(entry, "is_junction", None)
    if is_junction is not None and is_junction():
        return True
    return bool(getattr(st, "st_file_attributes", 0) & REPARSE_POINT)


def _check_root(top: str, shown: str) -> None:
    st = os.lstat(top)
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & REPARSE_POINT:
        raise OSError(f"{shown} isn't a real folder")


def walk(root: str) -> tuple[list[tuple[str, str | None]], list[str]]:
    """Every entry under root as (relative path, full path for files or None for folders),
    plus problems (links, special files). Never follows a link."""
    entries: list[tuple[str, str | None]] = []
    problems: list[str] = []
    top = _fs(root)
    _check_root(top, root)
    stack = [("", top)]
    while stack:
        rel, path = stack.pop()
        with os.scandir(path) as it:
            listing = sorted(it, key=lambda e: e.name)
        for entry in listing:
            r = f"{rel}/{entry.name}" if rel else entry.name
            est = entry.stat(follow_symlinks=False)
            if _is_link(entry, est):
                problems.append(f"link or reparse point at {ascii(r)}")
            elif stat.S_ISDIR(est.st_mode):
                stack.append((r, entry.path))
                entries.append((r, None))
            elif stat.S_ISREG(est.st_mode):
                entries.append((r, entry.path))
            else:
                problems.append(f"special file at {ascii(r)}")
    return entries, problems


def read_for_search(full: str) -> bytes | None:
    """Every byte of a file, or None for an empty file that can't be read.

    On Windows, a byte-range lock that another process holds makes every read of the file
    fail, even of an empty one. A running controller holds its run/control-*.lock this way,
    and a conversion holds journal/conversion.lock. Both are empty, and an empty file holds
    no secret, so it's skipped. A file with bytes that can't be read is still an error."""
    try:
        with open(full, "rb") as handle:
            return handle.read()
    except PermissionError as error:
        if os.stat(full).st_size == 0:
            return None
        # read() leaves the path out of the error, so put it back.
        raise OSError(error.errno, error.strerror, full) from error


def search(roots: list[str], needles: list[tuple[bytes, str]]) -> int:
    findings: list[str] = []
    total_files = 0
    total_bytes = 0
    locked_empty = 0
    for root in roots:
        entries, problems = walk(root)
        findings += [f"{root}: {p}" for p in problems]
        # 1 haystack per root: every file's bytes and every relative path, with a separator
        # that no needle holds, so each needle is searched once per root.
        parts: list[bytes] = []
        index: list[tuple[int, int, str, str]] = []
        offset = 0
        for rel, full in entries:
            data = b""
            if full is not None:
                read = read_for_search(full)
                if read is None:
                    locked_empty += 1
                else:
                    data = read
                total_files += 1
                total_bytes += len(data)
            for chunk, what in ((data, "content"), (rel.encode("utf-8"), "path"), (rel.encode("utf-16-le"), "path")):
                if chunk:
                    parts.append(chunk)
                    index.append((offset, offset + len(chunk), rel, what))
                    offset += len(chunk)
                    parts.append(SEPARATOR)
                    offset += len(SEPARATOR)
        haystack = b"".join(parts)
        for needle, label in needles:
            start = 0
            while (at := haystack.find(needle, start)) >= 0:
                rel, what = next(((r, w) for lo, hi, r, w in index if lo <= at < hi), ("?", "?"))
                findings.append(f"{root}: {label} found in the {what} of {ascii(rel)}")
                start = at + 1
    for line in findings:
        print(f"FOUND {line}")
    skipped = f" ({locked_empty} empty and locked by another process)" if locked_empty else ""
    print(f"read {total_files} files ({total_bytes} bytes) under {len(roots)} folder(s){skipped}, "
          f"searched for {len(needles)} needles, {len(findings)} finding(s)")
    return 1 if findings else 0


def hashes(root: str) -> int:
    entries, problems = walk(root)
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if problems:
        return 2
    for rel, full in entries:
        if full is None:
            continue
        digest = hashlib.sha256()
        with open(full, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        print(f"{digest.hexdigest()} {rel}")
    return 0


def derive_manifest(manifest: str, out: str, tree: str, renames: list[list[str]], removes: list[str],
                    add_dirs: list[str], sets: list[list[str]]) -> int:
    with open(_fs(manifest), encoding="utf-8") as handle:
        data = json.load(handle)
    files = {entry["path"]: entry for entry in data["files"]}
    dirs = set(data["dirs"])
    for old, new in renames:
        if old not in dirs:
            print(f"error: no folder {ascii(old)} in the manifest", file=sys.stderr)
            return 2

        def moved(path: str, old: str = old, new: str = new) -> str:
            return new + path[len(old):] if path == old or path.startswith(old + "/") else path

        dirs = {moved(d) for d in dirs}
        files = {moved(p): dict(entry, path=moved(p)) for p, entry in files.items()}
    for rel in removes:
        if files.pop(rel, None) is None:
            print(f"error: no file {ascii(rel)} in the manifest", file=sys.stderr)
            return 2
    dirs.update(add_dirs)
    for rel, source in sets:
        with open(_fs(source), "rb") as handle:
            content = handle.read()
        mtime = os.stat(_fs(os.path.join(tree, *rel.split("/")))).st_mtime
        files[rel] = {"path": rel, "size": len(content), "sha256": hashlib.sha256(content).hexdigest(),
                      "mtime": int(mtime), "readonly": False}
    data["files"] = sorted(files.values(), key=lambda entry: entry["path"])
    data["dirs"] = sorted(dirs)
    data["totals"] = {"files": len(files), "dirs": len(dirs), "bytes": sum(e["size"] for e in files.values())}
    with open(_fs(out), "x", encoding="ascii", newline="\n") as handle:
        handle.write(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True))
        handle.write("\n")
    print(f"{len(files)} files and {len(dirs)} folders expected")
    return 0


def save_replace(path: str, source: str) -> int:
    with open(_fs(source), "rb") as handle:
        data = handle.read()
    folder, name = os.path.split(os.path.abspath(path))
    temp = os.path.join(folder, f".~{name}.e2e-save")
    # "x": a temporary file of the same name is never overwritten.
    with open(_fs(temp), "xb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(_fs(temp), _fs(path))
    print(f"saved {len(data)} bytes over {ascii(name)} through a renamed temporary file")
    return 0


def rmtree(root: str) -> int:
    top = _fs(root)
    if not os.path.lexists(top):
        return 0

    def retry_writable(func, path, _info):
        os.chmod(path, stat.S_IWRITE)
        func(path)

    if sys.version_info >= (3, 12):
        shutil.rmtree(top, onexc=retry_writable)
    else:
        shutil.rmtree(top, onerror=retry_writable)
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(prog="e2e_tools.py", description="Helpers for tests/e2e/run_e2e.ps1.")
    sub = parser.add_subparsers(dest="mode", required=True)
    fx = sub.add_parser("fixture-leaks", help="search for fixture names and content")
    fx.add_argument("--profile", choices=sorted(make_fixtures.PROFILES), default="small")
    fx.add_argument("--seed", type=int, default=1)
    fx.add_argument("roots", nargs="+")
    fl = sub.add_parser("file-leaks", help="search for the name and content of 1 file")
    fl.add_argument("--name", required=True)
    fl.add_argument("--content", required=True)
    fl.add_argument("roots", nargs="+")
    sc = sub.add_parser("secret-leaks", help="search for the passwords given on standard input")
    sc.add_argument("roots", nargs="+")
    sr = sub.add_parser("save-replace", help="save over a file through a renamed temporary file")
    sr.add_argument("path")
    sr.add_argument("source")
    hs = sub.add_parser("hashes", help="SHA-256 of every file under a folder")
    hs.add_argument("root")
    rm = sub.add_parser("rmtree", help="delete a folder the e2e run created")
    rm.add_argument("root")
    dm = sub.add_parser("derive-manifest", help="the manifest of a tree after known edits")
    dm.add_argument("manifest")
    dm.add_argument("out")
    dm.add_argument("--tree", required=True)
    dm.add_argument("--rename-dir", nargs=2, action="append", default=[], metavar=("OLD", "NEW"))
    dm.add_argument("--remove", action="append", default=[], metavar="REL")
    dm.add_argument("--add-dir", action="append", default=[], metavar="REL")
    dm.add_argument("--set", nargs=2, action="append", default=[], metavar=("REL", "SOURCE"))
    args = parser.parse_args(argv)
    try:
        if args.mode == "fixture-leaks":
            return search(args.roots, fixture_needles(args.profile, args.seed))
        if args.mode == "file-leaks":
            with open(_fs(args.content), "rb") as handle:
                content = handle.read()
            return search(args.roots, file_needles(args.name, content))
        if args.mode == "save-replace":
            return save_replace(args.path, args.source)
        if args.mode == "secret-leaks":
            needles = secret_needles(sys.stdin.buffer.readlines())
            if not needles:
                print("error: no secrets on standard input", file=sys.stderr)
                return 2
            return search(args.roots, needles)
        if args.mode == "hashes":
            return hashes(args.root)
        if args.mode == "derive-manifest":
            return derive_manifest(args.manifest, args.out, args.tree, args.rename_dir, args.remove, args.add_dir,
                                   args.set)
        return rmtree(args.root)
    except (OSError, UnicodeDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
