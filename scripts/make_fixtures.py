#!/usr/bin/env python3
"""Deterministic synthetic fixture generator for Lockwell tests.

Generate a fixture:

    python scripts/make_fixtures.py --out DIR [--profile small|medium|large] [--seed N]

DIR mustn't exist. The script creates it and writes:

    DIR/
      tree/            the fixture tree (synthetic data only)
      manifest.json    relative path, size, SHA-256 and mtime of every file, next to
                       the tree and never inside it

Check a tree against a manifest and print every difference:

    python scripts/make_fixtures.py --verify TREE MANIFEST [--names exact|nfc]
                                    [--ignore-mtime] [--check-readonly]

Exit status: 0 when the tree matches (or generation worked), 1 when verify found
differences, 2 on usage or I/O errors.

The same profile and seed always give the same names, bytes, mtimes and manifest, on
every OS and Python version (3.10 or later). Content comes from SHAKE-256 in counter
mode, not from Python's `random` module.

The tree never contains links. Verify never follows links, junctions or other reparse
points: it reports them as unsupported entries. Generation never overwrites anything:
every directory is made with mkdir and every file is opened in exclusive-create mode.

Every name is valid on Windows (NTFS and SMB), macOS (APFS) and Linux (ext4). No two
names in one directory differ only by case or Unicode normalization, so the tree can be
copied to case-insensitive and normalization-insensitive filesystems without collisions.
Some paths are longer than 260 characters on Windows. The script uses extended-length
paths there, so it doesn't need the LongPathsEnabled setting.
"""

from __future__ import annotations

import argparse
import calendar
import hashlib
import json
import os
import shutil
import stat
import sys
import unicodedata
from dataclasses import dataclass, field
from typing import Iterator

MANIFEST_FORMAT = "lockwell-fixture-manifest"
MANIFEST_VERSION = 1
GENERATOR_VERSION = 1
TREE_DIR_NAME = "tree"
MANIFEST_NAME = "manifest.json"

KIB = 1024
MIB = 1024 * KIB
GIB = 1024 * MIB
CHUNK = 1 * MIB
FILES_PER_BUCKET = 100
DEEP_LEVELS = 40
# Cryptomator encrypts file content in 32 KiB cleartext chunks. Sizes around that
# boundary catch off-by-one errors in any chunked reader or writer.
BOUNDARY_SIZES = (1, 2, 4095, 4096, 4097, 32767, 32768, 32769, 65535, 65536, 65537, 98305)

EXIT_OK = 0
EXIT_DIFFERENCES = 1
EXIT_ERROR = 2


@dataclass(frozen=True)
class Profile:
    name: str
    many_files: int
    large_size: int


PROFILES = {
    "small": Profile("small", many_files=300, large_size=1 * MIB),
    "medium": Profile("medium", many_files=5000, large_size=64 * MIB),
    "large": Profile("large", many_files=50000, large_size=1 * GIB),
}


def _utc(year: int, month: int, day: int, hour: int = 0, minute: int = 0, second: int = 0) -> int:
    return calendar.timegm((year, month, day, hour, minute, second, 0, 0, 0))


# Default mtimes fall in the year after this point. All mtimes are whole, even seconds,
# so FAT, exFAT, SMB and every common filesystem can store them exactly.
BASE_MTIME = _utc(2021, 3, 14, 15, 9, 26)
SPECIAL_MTIMES = (
    ("mtime-1980-01-02.txt", _utc(1980, 1, 2)),  # near the FAT and ZIP minimum
    ("mtime-2000-02-29.txt", _utc(2000, 2, 29, 12)),  # leap day
    ("mtime-2038-01-20.txt", _utc(2038, 1, 20)),  # after the signed 32-bit time_t limit
    ("mtime-2099-12-31.txt", _utc(2099, 12, 31, 23, 59, 58)),  # far future
)

WINDOWS_FORBIDDEN_CHARS = set('<>:"/\\|?*')
WINDOWS_RESERVED_STEMS = {"CON", "PRN", "AUX", "NUL"} | {f"{p}{i}" for p in ("COM", "LPT") for i in range(1, 10)}
# Names Lockwell reserves for itself (crates/core/src/layout.rs) and launcher
# extensions. A fixture must never contain them, or Lockwell would refuse the tree.
LOCKWELL_RESERVED_INFIXES = (".lockwell-retired-", ".lockwell-restoring-", ".lockwell-tmp-")
LOCKWELL_RESERVED_NAMES = {".lockwell-data"}
LOCKWELL_EXTENSIONS = (".lwfolder", ".lwfile")


class FixtureError(Exception):
    """A usage or I/O problem that stops the script with exit status 2."""


# ---------------------------------------------------------------------------------------
# Deterministic values


def _det_int(seed: int, *parts: object) -> int:
    h = hashlib.sha256()
    h.update(b"lockwell-fixture-v1\x00")
    h.update(str(seed).encode("ascii"))
    for part in parts:
        h.update(b"\x00")
        h.update(str(part).encode("utf-8"))
    return int.from_bytes(h.digest()[:8], "big")


def _random_chunks(seed: int, label: str, size: int) -> Iterator[bytes]:
    """Pseudo-random bytes for one file, in chunks of at most CHUNK bytes."""
    key = hashlib.sha256(f"lockwell-fixture-content-v1\x00{seed}\x00{label}".encode("utf-8")).digest()
    index = 0
    remaining = size
    while remaining > 0:
        n = min(CHUNK, remaining)
        yield hashlib.shake_256(key + index.to_bytes(8, "big")).digest(n)
        remaining -= n
        index += 1


def _zero_chunks(size: int) -> Iterator[bytes]:
    block = bytes(min(CHUNK, size))
    remaining = size
    while remaining > 0:
        n = min(CHUNK, remaining)
        yield block if n == len(block) else bytes(n)
        remaining -= n


def _text_content(seed: int, rel: str, lines: int) -> bytes:
    out = [
        "Lockwell synthetic test fixture. Not real data.",
        f"path: {rel}",
        f"seed: {seed}",
    ]
    for i in range(lines):
        out.append(f"line {i:05d} {_det_int(seed, 'text', rel, i):016x}")
    return ("\n".join(out) + "\n").encode("utf-8")


# ---------------------------------------------------------------------------------------
# Tree specification


@dataclass(frozen=True)
class FileSpec:
    rel: tuple[str, ...]
    content: str  # "random", "zeros" or "bytes"
    size: int = 0
    data: bytes = b""
    mtime: int = BASE_MTIME
    readonly: bool = False

    @property
    def rel_str(self) -> str:
        return "/".join(self.rel)

    @property
    def length(self) -> int:
        return len(self.data) if self.content == "bytes" else self.size


@dataclass(frozen=True)
class Case:
    name: str
    path: str
    description: str


@dataclass
class TreeSpec:
    seed: int
    profile: Profile
    dirs: list[tuple[str, ...]] = field(default_factory=list)
    files: list[FileSpec] = field(default_factory=list)
    cases: list[Case] = field(default_factory=list)

    def add_dir(self, *rel: str) -> tuple[str, ...]:
        if rel not in self.dirs:
            for i in range(1, len(rel)):
                if rel[:i] not in self.dirs:
                    self.dirs.append(rel[:i])
            self.dirs.append(rel)
        return rel

    def _mtime(self, rel: tuple[str, ...]) -> int:
        offset = _det_int(self.seed, "mtime", "/".join(rel)) % (365 * 86400)
        return BASE_MTIME + (offset & ~1)

    def add_text(self, rel: tuple[str, ...], lines: int | None = None, mtime: int | None = None,
                 readonly: bool = False) -> None:
        rel_str = "/".join(rel)
        if lines is None:
            lines = _det_int(self.seed, "lines", rel_str) % 40
        self.files.append(FileSpec(rel, "bytes", data=_text_content(self.seed, rel_str, lines),
                                   mtime=self._mtime(rel) if mtime is None else mtime, readonly=readonly))

    def add_random(self, rel: tuple[str, ...], size: int) -> None:
        self.files.append(FileSpec(rel, "random", size=size, mtime=self._mtime(rel)))

    def add_zeros(self, rel: tuple[str, ...], size: int) -> None:
        self.files.append(FileSpec(rel, "zeros", size=size, mtime=self._mtime(rel)))

    def add_empty(self, rel: tuple[str, ...]) -> None:
        self.files.append(FileSpec(rel, "bytes", data=b"", mtime=self._mtime(rel)))

    def case(self, name: str, path: str, description: str) -> None:
        self.cases.append(Case(name, path, description))


def _nfc(s: str) -> str:
    return unicodedata.normalize("NFC", s)


def _nfd(s: str) -> str:
    return unicodedata.normalize("NFD", s)


def build_spec(profile: Profile, seed: int) -> TreeSpec:
    """Describe the whole tree. Pure: no I/O."""
    t = TreeSpec(seed=seed, profile=profile)

    readme = (
        "Lockwell synthetic test fixture\n"
        "\n"
        "Generated by scripts/make_fixtures.py. Every byte here is synthetic.\n"
        "Never put real data, real names or real credentials in a fixture.\n"
        f"profile: {profile.name}\n"
        f"seed: {seed}\n"
        f"generator: {GENERATOR_VERSION}\n"
    ).encode("ascii")
    t.files.append(FileSpec(("README-SYNTHETIC.txt",), "bytes", data=readme, mtime=BASE_MTIME))

    # Empty folders, one at the top and one nested.
    t.case("empty-folder", "empty-dir", "an empty folder and a nested chain of empty folders")
    t.add_dir("empty-dir")
    t.add_dir("empty-nest", "level-1", "level-2")

    # Zero-byte files with different name shapes.
    t.case("empty-files", "empty-files", "zero-byte files, with and without extensions")
    t.add_dir("empty-files")
    for name in ("empty.txt", "empty-no-extension", ".empty-hidden", _nfc("\u7a7a\u306e\u30d5\u30a1\u30a4\u30eb.txt")):
        t.add_empty(("empty-files", name))

    # Sizes around the engine's 32 KiB chunk boundary.
    t.case("chunk-boundaries", "sizes", "files sized around 4 KiB and 32 KiB boundaries")
    t.add_dir("sizes")
    for size in BOUNDARY_SIZES:
        t.add_random(("sizes", f"size-{size:07d}.bin"), size)

    # Deep tree: DEEP_LEVELS nested folders below "deep", files at a few levels.
    t.case("deep-tree", "deep", f"{DEEP_LEVELS} nested folder levels with files along the way")
    rel: tuple[str, ...] = ("deep",)
    t.add_dir(*rel)
    for level in range(1, DEEP_LEVELS + 1):
        rel = rel + (f"d{level:02d}",)
        t.add_dir(*rel)
        if level % 10 == 0:
            t.add_text(rel + (f"at-level-{level:02d}.txt",))
    t.add_random(rel + ("leaf.bin",), 3000)

    # Many small files, in buckets of FILES_PER_BUCKET.
    t.case("many-small-files", "many", f"{profile.many_files} small files in buckets of {FILES_PER_BUCKET}")
    t.add_dir("many")
    for i in range(profile.many_files):
        bucket = f"b{i // FILES_PER_BUCKET:04d}"
        if i % FILES_PER_BUCKET == 0:
            t.add_dir("many", bucket)
        if i % 3 == 0:
            t.add_text(("many", bucket, f"f{i:06d}.txt"), lines=_det_int(seed, "many-lines", i) % 64)
        elif i % 50 == 1:
            t.add_empty(("many", bucket, f"f{i:06d}.dat"))
        else:
            t.add_random(("many", bucket, f"f{i:06d}.bin"), _det_int(seed, "many-size", i) % 8193)

    # A few larger files, written in streaming chunks.
    big = profile.large_size
    t.case("large-files", "large", f"larger files of {big} bytes, {big + 1} bytes and {big // 2} zero bytes")
    t.add_dir("large")
    t.add_random(("large", "random-exact.bin"), big)
    t.add_random(("large", "random-plus-one.bin"), big + 1)
    t.add_zeros(("large", "zeros-half.bin"), big // 2)

    # Unicode names. NFC and NFD names use different words, so they never collide on
    # filesystems that ignore normalization differences (APFS, many SMB servers).
    t.case("unicode-nfc-nfd", "unicode", "names in NFC and in NFD, several scripts, NFC and NFD folders")
    t.add_dir("unicode")
    nfc_names = [
        "caf\u00e9 nfc.txt",  # cafe with e-acute
        "\ud55c\uae00 nfc.txt",  # Hangul "hangeul"
        "\u65e5\u672c\u8a9e.txt",  # Japanese
        "\u041f\u0440\u0438\u0432\u0435\u0442.txt",  # Russian
        "\u05e9\u05dc\u05d5\u05dd.txt",  # Hebrew, right to left
        "\u0395\u03bb\u03bb\u03b7\u03bd\u03b9\u03ba\u03ac.txt",  # Greek
        "\u0939\u093f\u0928\u094d\u0926\u0940.txt",  # Hindi, combining vowel signs
        "stra\u00dfe \u00e6\u00f8\u00e5.txt",  # sharp s and Nordic letters
    ]
    nfd_names = [
        "nai\u0308ve nfd.txt",  # naive with combining diaeresis
        _nfd("\ud55c\uad6d\uc5b4") + " nfd.txt",  # Hangul "hangugeo" as conjoining jamo
        "Cre\u0300me bru\u0302le\u0301e nfd.txt",  # several combining accents
    ]
    for name in nfc_names:
        t.add_text(("unicode", _nfc(name)))
    for name in nfd_names:
        t.add_text(("unicode", name))
    nfc_dir = _nfc("\u00c5ngstr\u00f6m nfc dir")
    nfd_dir = "U\u0308ber nfd dir"
    t.add_dir("unicode", nfc_dir)
    t.add_text(("unicode", nfc_dir, "inside.txt"))
    t.add_dir("unicode", nfd_dir)
    t.add_text(("unicode", nfd_dir, "inside.txt"))
    t.add_text(("unicode", nfd_dir, "e\u0301te\u0301 nfd.txt"))

    # Emoji, including a ZWJ sequence, a flag and a variation selector.
    t.case("emoji", "emoji", "emoji names: astral plane, ZWJ sequence, flag, variation selector")
    t.add_dir("emoji")
    for name in (
        "\U0001f512 locked.txt",
        "\U0001f469\u200d\U0001f4bb dev.txt",
        "\U0001f1ec\U0001f1e7 flag.txt",
        "\u2764\ufe0f heart.txt",
    ):
        t.add_text(("emoji", name))
    emoji_dir = "\U0001f4c1 folder"
    t.add_dir("emoji", emoji_dir)
    t.add_text(("emoji", emoji_dir, "\U0001f9ea test.txt"))

    # Spaces, quotes, apostrophes, brackets and shell metacharacters. A straight double
    # quote isn't allowed on Windows, so typographic quotes stand in for it.
    t.case("special-names", "special-names", "spaces, quotes, apostrophes, brackets and shell metacharacters")
    t.add_dir("special-names")
    for name in (
        "name with spaces.txt",
        "  two leading spaces.txt",
        "inner   three   spaces.txt",
        "it's an apostrophe.txt",
        "\u2018single curly\u2019 and \u201cdouble curly\u201d quotes.txt",
        "\u00ab guillemets \u00bb.txt",
        "brackets [square] (round) {curly}.txt",
        "shell $HOME `tick` ;semi & amp %PATH% !bang! ^caret.txt",
        "#hash ~tilde @at +plus =equals,comma.txt",
        "-leading-dash.txt",
        "--double-dash.txt",
        ".hidden-dotfile",
        "no-extension",
        "multi.dot.name.tar.gz",
        "MiXeD Case Name.TXT",
    ):
        t.add_text(("special-names", name))
    quote_dir = "it's a folder [1] (copy)"
    t.add_dir("special-names", quote_dir)
    t.add_text(("special-names", quote_dir, "inside $file.txt"))

    # Long names near 200 characters. Cryptomator shortens encrypted names over 220
    # characters, so these exercise that path too.
    t.case("long-names", "long-names", "file and folder names of 199 and 200 characters, ASCII and non-ASCII")
    t.add_dir("long-names")
    t.add_text(("long-names", "a" * 196 + ".txt"))  # 200 characters
    t.add_text(("long-names", "b" * 195 + ".txt"))  # 199 characters
    # 200 characters and 250 UTF-8 bytes: Linux and macOS allow at most 255 bytes per name.
    t.add_text(("long-names", "\u00e9" * 50 + "x" * 146 + ".txt"))
    long_dir = "c" * 200
    t.add_dir("long-names", long_dir)
    t.add_text(("long-names", long_dir, "inside.txt"))

    # One read-only file.
    t.case("read-only", "readonly", "a read-only file")
    t.add_dir("readonly")
    t.add_text(("readonly", "read-only.txt"), readonly=True)

    # Old and future timestamps.
    t.case("timestamps", "timestamps", "files with old (1980, 2000) and future (2038, 2099) mtimes")
    t.add_dir("timestamps")
    for name, mtime in SPECIAL_MTIMES:
        t.add_text(("timestamps", name), mtime=mtime)

    _check_names(t)
    return t


def _name_problem(name: str) -> str | None:
    """Why `name` isn't portable across Windows, macOS, Linux and SMB, or None."""
    if name in ("", ".", ".."):
        return "empty or dot name"
    if any(c in WINDOWS_FORBIDDEN_CHARS or ord(c) < 32 for c in name):
        return "character not allowed on Windows"
    if name[-1] in ". ":
        return "trailing dot or space"
    if name.split(".")[0].rstrip(" ").upper() in WINDOWS_RESERVED_STEMS:
        return "reserved Windows device name"
    if len(name.encode("utf-8")) > 255:
        return "longer than 255 UTF-8 bytes"
    if len(name.encode("utf-16-le")) // 2 > 255:
        return "longer than 255 UTF-16 units"
    lower = name.lower()
    if lower in LOCKWELL_RESERVED_NAMES or any(i in lower for i in LOCKWELL_RESERVED_INFIXES):
        return "name reserved by Lockwell"
    if lower.endswith(LOCKWELL_EXTENSIONS):
        return "Lockwell launcher extension"
    return None


def _fold(name: str) -> str:
    return _nfc(_nfc(name).casefold())


def _check_names(t: TreeSpec) -> None:
    """Refuse a spec with unportable names or case or normalization collisions."""
    children: dict[tuple[str, ...], dict[str, str]] = {}
    entries = list(t.dirs) + [f.rel for f in t.files]
    dir_set = set(t.dirs)
    seen: set[tuple[str, ...]] = set()
    for rel in entries:
        if rel in seen:
            raise FixtureError(f"duplicate entry in spec: {'/'.join(rel)!r}")
        seen.add(rel)
        name = rel[-1]
        problem = _name_problem(name)
        if problem:
            raise FixtureError(f"unportable name {name!r}: {problem}")
        siblings = children.setdefault(rel[:-1], {})
        key = _fold(name)
        if key in siblings:
            raise FixtureError(f"names {siblings[key]!r} and {name!r} collide on case or normalization")
        siblings[key] = name
    for f in t.files:
        if f.rel[:-1] and f.rel[:-1] not in dir_set:
            raise FixtureError(f"parent folder missing from spec: {f.rel_str!r}")


# ---------------------------------------------------------------------------------------
# Paths


def _fs(path: str) -> str:
    """Absolute path for filesystem calls. Extended-length form on Windows."""
    p = os.path.abspath(path)
    if os.name == "nt" and not p.startswith("\\\\?\\"):
        p = "\\\\?\\UNC\\" + p[2:] if p.startswith("\\\\") else "\\\\?\\" + p
    return p


def _display(path: str) -> str:
    if path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path[8:]
    if path.startswith("\\\\?\\"):
        return path[4:]
    return path


def _join(base: str, rel: tuple[str, ...]) -> str:
    # A simple string join keeps names exactly as given (no normalization of dots or spaces).
    return os.path.join(base, *rel) if rel else base


def _existing_ancestor(path: str) -> str:
    current = path
    while not os.path.exists(current):
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return current


# ---------------------------------------------------------------------------------------
# Generate


def _chunks_for(spec: FileSpec, seed: int) -> Iterator[bytes]:
    if spec.content == "bytes":
        if spec.data:
            yield spec.data
    elif spec.content == "zeros":
        yield from _zero_chunks(spec.size)
    elif spec.content == "random":
        yield from _random_chunks(seed, spec.rel_str, spec.size)
    else:
        raise FixtureError(f"unknown content kind {spec.content!r}")


def _write_file(path: str, spec: FileSpec, seed: int) -> tuple[int, str]:
    h = hashlib.sha256()
    total = 0
    # "xb": exclusive create. Fails instead of overwriting or following an existing link.
    with open(path, "xb") as f:
        for chunk in _chunks_for(spec, seed):
            f.write(chunk)
            h.update(chunk)
            total += len(chunk)
    if total != spec.length:
        raise FixtureError(f"wrote {total} bytes, expected {spec.length}: {spec.rel_str!r}")
    # Set the mtime before making the file read-only.
    os.utime(path, (spec.mtime, spec.mtime))
    if spec.readonly:
        os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    return total, h.hexdigest()


def generate(out: str, profile_name: str = "small", seed: int = 1, log=print) -> dict:
    """Create `out`, write the tree and manifest. Returns the manifest dict."""
    if profile_name not in PROFILES:
        raise FixtureError(f"unknown profile {profile_name!r}")
    if seed < 0:
        raise FixtureError("seed must be 0 or more")
    profile = PROFILES[profile_name]
    spec = build_spec(profile, seed)

    out_fs = _fs(out)
    if os.path.lexists(out_fs):
        raise FixtureError(f"output folder already exists: {_display(out_fs)}")

    needed = sum(f.length for f in spec.files) + 4 * KIB * (len(spec.files) + len(spec.dirs)) + 16 * MIB
    free = shutil.disk_usage(_existing_ancestor(out_fs)).free
    if free < needed + needed // 10:
        raise FixtureError(f"not enough free space: need about {needed // MIB} MiB plus 10%, have {free // MIB} MiB")

    parent = os.path.dirname(out_fs)
    os.makedirs(parent, exist_ok=True)
    os.mkdir(out_fs)  # fails if something appeared in the meantime
    tree_fs = os.path.join(out_fs, TREE_DIR_NAME)
    manifest_fs = os.path.join(out_fs, MANIFEST_NAME)

    log(f"writing {len(spec.files)} files and {len(spec.dirs)} folders ({needed // MIB} MiB) "
        f"to {_display(tree_fs)}")
    entries = []
    total_bytes = 0
    try:
        os.mkdir(tree_fs)
        for rel in spec.dirs:
            os.mkdir(_join(tree_fs, rel))
        for i, f in enumerate(spec.files, 1):
            size, digest = _write_file(_join(tree_fs, f.rel), f, seed)
            total_bytes += size
            entries.append({"path": f.rel_str, "size": size, "sha256": digest, "mtime": f.mtime,
                            "readonly": f.readonly})
            if f.length >= 64 * MIB or i % 10000 == 0:
                log(f"  {i}/{len(spec.files)} files written")
    except OSError as e:
        # Nothing is deleted automatically. The folder was created by this run only.
        raise FixtureError(f"writing failed ({e.strerror or e}). Partial output left in {_display(out_fs)}, "
                           f"delete it before trying again") from e

    manifest = {
        "format": MANIFEST_FORMAT,
        "version": MANIFEST_VERSION,
        "generator": "scripts/make_fixtures.py",
        "generatorVersion": GENERATOR_VERSION,
        "profile": profile.name,
        "seed": seed,
        "tree": TREE_DIR_NAME,
        "pathSeparator": "/",
        "cases": [{"name": c.name, "path": c.path, "description": c.description} for c in spec.cases],
        "dirs": sorted("/".join(d) for d in spec.dirs),
        "files": sorted(entries, key=lambda e: e["path"]),
        "totals": {"files": len(entries), "dirs": len(spec.dirs), "bytes": total_bytes},
    }
    with open(manifest_fs, "x", encoding="ascii", newline="\n") as m:
        m.write(json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=True))
        m.write("\n")
    log(f"manifest: {_display(manifest_fs)}")
    log(f"done: {len(entries)} files, {len(spec.dirs)} folders, {total_bytes} bytes")
    return manifest


# ---------------------------------------------------------------------------------------
# Verify


@dataclass(frozen=True)
class Difference:
    kind: str
    path: str
    detail: str = ""

    def line(self) -> str:
        return f"{self.kind:<14} {self.path}" + (f"  ({self.detail})" if self.detail else "")


@dataclass
class _Actual:
    size: int
    mtime_ns: int
    readonly: bool
    fs_path: str
    dev: int
    ino: int


def _is_link_or_reparse(entry: os.DirEntry, st: os.stat_result) -> bool:
    if entry.is_symlink():
        return True
    is_junction = getattr(entry, "is_junction", None)
    if is_junction is not None and is_junction():
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attrs & reparse)


def _is_readonly(st: os.stat_result) -> bool:
    attrs = getattr(st, "st_file_attributes", None)
    if attrs is not None:
        return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_READONLY", 0x1))
    return not (st.st_mode & 0o222)


def _scan(tree_fs: str) -> tuple[dict[str, _Actual], set[str], list[Difference]]:
    files: dict[str, _Actual] = {}
    dirs: set[str] = set()
    problems: list[Difference] = []
    stack: list[tuple[tuple[str, ...], str]] = [((), tree_fs)]
    while stack:
        rel, path = stack.pop()
        with os.scandir(path) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            r = rel + (entry.name,)
            rs = "/".join(r)
            st = entry.stat(follow_symlinks=False)
            if _is_link_or_reparse(entry, st):
                problems.append(Difference("unsupported", rs, "link, junction or reparse point, not followed"))
            elif stat.S_ISDIR(st.st_mode):
                dirs.add(rs)
                stack.append((r, entry.path))
            elif stat.S_ISREG(st.st_mode):
                files[rs] = _Actual(st.st_size, st.st_mtime_ns, _is_readonly(st), entry.path, st.st_dev, st.st_ino)
            else:
                problems.append(Difference("unsupported", rs, "special file"))
    return files, dirs, problems


def _hash_file(actual: _Actual) -> str:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(actual.fs_path, flags)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        # Same file as the one scanned? Catches a swap for a link or another file.
        if (actual.ino and st.st_ino and st.st_ino != actual.ino) or not stat.S_ISREG(st.st_mode):
            raise FixtureError("file changed while verifying")
        h = hashlib.sha256()
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _load_manifest(manifest_path: str) -> dict:
    try:
        with open(_fs(manifest_path), "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        raise FixtureError(f"can't read manifest: {e}") from e
    if not isinstance(data, dict) or data.get("format") != MANIFEST_FORMAT:
        raise FixtureError("not a Lockwell fixture manifest")
    if data.get("version") != MANIFEST_VERSION:
        raise FixtureError(f"unsupported manifest version {data.get('version')!r}")
    files = data.get("files")
    dirs = data.get("dirs")
    if not isinstance(files, list) or not isinstance(dirs, list):
        raise FixtureError("manifest has no files or dirs list")
    for e in files:
        if not (isinstance(e, dict) and isinstance(e.get("path"), str) and isinstance(e.get("size"), int)
                and isinstance(e.get("sha256"), str) and isinstance(e.get("mtime"), int)):
            raise FixtureError("manifest has a malformed file entry")
    if not all(isinstance(d, str) for d in dirs):
        raise FixtureError("manifest has a malformed dir entry")
    return data


def _keyed(paths, key) -> tuple[dict[str, str], list[Difference]]:
    out: dict[str, str] = {}
    collisions: list[Difference] = []
    for p in paths:
        k = key(p)
        if k in out:
            collisions.append(Difference("collision", p, f"same name as {out[k]!r} after normalization"))
        else:
            out[k] = p
    return out, collisions


def verify(tree: str, manifest_path: str, names: str = "exact", check_mtime: bool = True,
           mtime_tolerance: float = 2.0, check_readonly: bool = False) -> list[Difference]:
    """Compare `tree` with the manifest. Returns every difference found, sorted."""
    manifest = _load_manifest(manifest_path)
    tree_fs = _fs(tree)
    try:
        root = os.lstat(tree_fs)
    except OSError as e:
        raise FixtureError(f"can't read tree: {e}") from e
    if not stat.S_ISDIR(root.st_mode) or stat.S_ISLNK(root.st_mode) or \
            getattr(root, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
        raise FixtureError("tree root isn't a real folder (links and reparse points aren't followed)")

    actual_files, actual_dirs, diffs = _scan(tree_fs)
    expected_files = {e["path"]: e for e in manifest["files"]}
    expected_dirs = set(manifest["dirs"])

    key = _nfc if names == "nfc" else (lambda s: s)
    exp_f, c1 = _keyed(expected_files, key)
    act_f, c2 = _keyed(actual_files, key)
    exp_d, c3 = _keyed(expected_dirs, key)
    act_d, c4 = _keyed(actual_dirs, key)
    diffs += c1 + c2 + c3 + c4

    pairs = [(exp_f[k], act_f[k]) for k in exp_f.keys() & act_f.keys()]
    missing_f = {exp_f[k] for k in exp_f.keys() - act_f.keys()}
    extra_f = {act_f[k] for k in act_f.keys() - exp_f.keys()}
    missing_d = {exp_d[k] for k in exp_d.keys() - act_d.keys()}
    extra_d = {act_d[k] for k in act_d.keys() - exp_d.keys()}

    # A file where a folder should be, or the other way round.
    for p in sorted(missing_f & extra_d):
        diffs.append(Difference("type", p, "expected a file, found a folder"))
    for p in sorted(missing_d & extra_f):
        diffs.append(Difference("type", p, "expected a folder, found a file"))
    missing_f, extra_d = missing_f - extra_d, extra_d - missing_f
    missing_d, extra_f = missing_d - extra_f, extra_f - missing_d

    # In exact mode, pair names that differ only by Unicode normalization.
    if names == "exact":
        for missing, extra, is_file in ((missing_f, extra_f, True), (missing_d, extra_d, False)):
            by_nfc: dict[str, list[str]] = {}
            for e in sorted(extra):
                by_nfc.setdefault(_nfc(e), []).append(e)
            for m in sorted(missing):
                found = by_nfc.get(_nfc(m))
                if found:
                    e = found.pop(0)
                    missing.discard(m)
                    extra.discard(e)
                    diffs.append(Difference("normalization", m, f"found as {ascii(e)}, expected {ascii(m)}"))
                    if is_file:
                        pairs.append((m, e))

    diffs += [Difference("missing-file", p) for p in missing_f]
    diffs += [Difference("extra-file", p) for p in extra_f]
    diffs += [Difference("missing-dir", p) for p in missing_d]
    diffs += [Difference("extra-dir", p) for p in extra_d]

    for exp_path, act_path in pairs:
        e = expected_files[exp_path]
        a = actual_files[act_path]
        if a.size != e["size"]:
            diffs.append(Difference("size", exp_path, f"expected {e['size']} bytes, found {a.size}"))
        else:
            try:
                digest = _hash_file(a)
            except (OSError, FixtureError) as err:
                diffs.append(Difference("unreadable", exp_path, str(err)))
            else:
                if digest != e["sha256"].lower():
                    diffs.append(Difference("content", exp_path, "SHA-256 differs"))
        if check_mtime and abs(a.mtime_ns / 1e9 - e["mtime"]) > mtime_tolerance:
            diffs.append(Difference("mtime", exp_path, f"expected {e['mtime']}, found {a.mtime_ns // 10**9}"))
        if check_readonly and a.readonly != bool(e.get("readonly", False)):
            diffs.append(Difference("readonly", exp_path, f"expected readonly={bool(e.get('readonly'))}"))

    return sorted(diffs, key=lambda d: (d.path, d.kind))


# ---------------------------------------------------------------------------------------
# CLI


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="make_fixtures.py",
        description="Deterministic synthetic fixture generator and verifier for Lockwell tests.",
    )
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", metavar="DIR",
                      help="create DIR (it mustn't exist) with DIR/tree and DIR/manifest.json")
    mode.add_argument("--verify", nargs=2, metavar=("DIR", "MANIFEST"),
                      help="check the tree at DIR against MANIFEST and print every difference")
    p.add_argument("--profile", choices=sorted(PROFILES), default="small",
                   help="size profile for --out (default: small)")
    p.add_argument("--seed", type=int, default=1, help="seed for --out (default: 1)")
    p.add_argument("--names", choices=("exact", "nfc"), default="exact",
                   help="verify: compare names exactly, or after NFC normalization (default: exact)")
    p.add_argument("--ignore-mtime", action="store_true", help="verify: don't compare modification times")
    p.add_argument("--mtime-tolerance", type=float, default=2.0, metavar="SECONDS",
                   help="verify: allowed mtime difference (default: 2)")
    p.add_argument("--check-readonly", action="store_true", help="verify: also compare the read-only flag")
    p.add_argument("--max-report", type=int, default=200, metavar="N",
                   help="verify: print at most N differences (default: 200, 0 for all)")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")
    args = _parser().parse_args(argv)
    try:
        if args.out is not None:
            generate(args.out, args.profile, args.seed)
            return EXIT_OK
        tree, manifest = args.verify
        diffs = verify(tree, manifest, names=args.names, check_mtime=not args.ignore_mtime,
                       mtime_tolerance=args.mtime_tolerance, check_readonly=args.check_readonly)
    except FixtureError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR
    except OSError as e:
        print(f"error: {e.strerror or e} ({_display(e.filename or '')})", file=sys.stderr)
        return EXIT_ERROR

    if not diffs:
        print("OK: the tree matches the manifest")
        return EXIT_OK
    limit = args.max_report if args.max_report > 0 else len(diffs)
    for d in diffs[:limit]:
        print(d.line())
    if len(diffs) > limit:
        print(f"... and {len(diffs) - limit} more")
    counts: dict[str, int] = {}
    for d in diffs:
        counts[d.kind] = counts.get(d.kind, 0) + 1
    summary = ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))
    print(f"FAILED: {len(diffs)} differences ({summary})")
    return EXIT_DIFFERENCES


if __name__ == "__main__":
    sys.exit(main())
