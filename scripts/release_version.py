#!/usr/bin/env python3
"""Read, choose and set Lockwell's version.

6 files record the version: Cargo.toml, Cargo.lock, tauri.conf.json, package.json,
package-lock.json and the Java worker's pom.xml. The release workflow
(.github/workflows/release.yml) uses this script, and so can you:

    python scripts/release_version.py check         print the version, when every file agrees
    python scripts/release_version.py set 1.5.0     write a version into every file
    python scripts/release_version.py next          print the version the next release gets
    python scripts/release_version.py latest        print the newest release tag, if any

"next" and "latest" read the repository's tags from standard input, 1 on each line:

    git ls-remote --tags --refs origin | sed 's|.*refs/tags/||' | python scripts/release_version.py next

The next version is the one in the files when it's newer than every release. Otherwise it's
the newest release with its last number raised by 1. Tags that aren't exactly vX.Y.Z, such as
v1.5.0-beta.1, don't count.

Exit codes: 0 when it worked, 1 when the files don't agree or don't look as expected, 2 for
usage errors.

Needs Python 3.11 or later and the standard library only.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Iterable
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")

# Where each file names Lockwell's version, and how many times (None: once or more). Group 2
# is the version. They're bytes, so a file keeps its line endings.
PLACES: dict[str, tuple[re.Pattern[bytes], int | None]] = {
    "Cargo.toml": (re.compile(rb'(\[workspace\.package\]\r?\nversion = ")([^"]+)(")'), 1),
    "Cargo.lock": (re.compile(rb'(name = "lockwell-[a-z-]+"\r?\nversion = ")([^"]+)(")'), None),
    "apps/desktop/src-tauri/tauri.conf.json": (
        re.compile(rb'("productName": "Lockwell",\s*"version": ")([^"]+)(")'),
        1,
    ),
    "apps/desktop/package.json": (
        re.compile(rb'(\A\{\s*"name": "lockwell-desktop",\s*"version": ")([^"]+)(")'),
        1,
    ),
    # Its own version at the top, and again as the root package.
    "apps/desktop/package-lock.json": (
        re.compile(rb'("name": "lockwell-desktop",\s*"version": ")([^"]+)(")'),
        2,
    ),
    "engine/cryptomator-worker/pom.xml": (
        re.compile(rb"(<artifactId>lockwell-worker</artifactId>\s*<version>)([^<]+)(</version>)"),
        1,
    ),
}


class VersionError(Exception):
    """The files can't be read or changed safely."""


def parse(version: str) -> tuple[int, int, int]:
    match = VERSION.fullmatch(version)
    if match is None:
        raise VersionError(f"{version!r} isn't a version like 1.4.0")
    return int(match[1]), int(match[2]), int(match[3])


def _load(root: Path) -> dict[str, bytes]:
    """Every file's content, once each names the version as often as it should."""
    files = {}
    for name, (pattern, want) in PLACES.items():
        try:
            data = (root / name).read_bytes()
        except OSError as error:
            raise VersionError(f"can't read {name}: {error.strerror}") from error
        count = len(pattern.findall(data))
        if count == 0 or (want is not None and count != want):
            raise VersionError(f"{name} names the version {count} times, not {want or 'at least 1'}")
        files[name] = data
    return files


def read_version(root: Path) -> str:
    """The version in Cargo.toml, when every other file says the same."""
    found = {
        name: {match[2].decode("utf-8") for match in PLACES[name][0].finditer(data)}
        for name, data in _load(root).items()
    }
    (version,) = found["Cargo.toml"]
    parse(version)
    bad = [f"{name} says {', '.join(sorted(said))}" for name, said in found.items() if said != {version}]
    if bad:
        raise VersionError(f"{'; '.join(bad)}, but Cargo.toml says {version}")
    return version


def set_version(root: Path, version: str) -> None:
    """Write the version into every file, or into none when 1 doesn't look as expected."""
    parse(version)
    new = version.encode("ascii")
    changed = {
        name: PLACES[name][0].sub(lambda match: match[1] + new + match[3], data)
        for name, data in _load(root).items()
    }
    for name, data in changed.items():
        (root / name).write_bytes(data)


def latest_release(tags: Iterable[str]) -> str | None:
    """The newest vX.Y.Z tag, by number: v1.10.0 is newer than v1.9.0."""
    releases = [tag for tag in tags if tag.startswith("v") and VERSION.fullmatch(tag[1:])]
    return max(releases, key=lambda tag: parse(tag[1:]), default=None)


def next_version(current: str, tags: Iterable[str]) -> str:
    latest = latest_release(tags)
    if latest is None or parse(current) > parse(latest[1:]):
        return current
    major, minor, patch = parse(latest[1:])
    return f"{major}.{minor}.{patch + 1}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read, choose and set Lockwell's version.")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help=argparse.SUPPRESS)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="print the version, when every file agrees")
    commands.add_parser("set", help="write a version into every file").add_argument("version")
    commands.add_parser("next", help="print the next release's version (tags on standard input)")
    commands.add_parser("latest", help="print the newest release tag (tags on standard input)")
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            print(read_version(args.root))
        elif args.command == "set":
            set_version(args.root, args.version)
            print(f"Lockwell is now {read_version(args.root)} in {len(PLACES)} files")
        elif args.command == "next":
            print(next_version(read_version(args.root), sys.stdin.read().split()))
        else:
            print(latest_release(sys.stdin.read().split()) or "")
    except VersionError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
