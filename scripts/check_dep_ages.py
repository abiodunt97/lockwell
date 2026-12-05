#!/usr/bin/env python3
"""Fail when a locked dependency was published too recently.

Reads Cargo.lock and apps/desktop/package-lock.json, looks up when each locked version
was published and exits 1 listing every entry published after the cutoff date (today
minus --min-days, in UTC). An entry published on the cutoff date itself is old enough.
A lookup that fails also gives exit 1, so the check fails closed.

Publish dates come from the crates.io API (field version.created_at) and from the npm
registry metadata (field time.<version>). Requests send a generic User-Agent and wait
--delay seconds between them, which keeps crates.io at about 1 request per second.
Publish dates never change, so answers are cached in a file under the system temp
folder and later runs only look up entries that are new.

An entry that can't be replaced with an old enough version (for example because every
older release has a known security bug) can be listed in dep-age-exceptions.toml next to
this script, with the exact version and a reason. Excepted entries are still printed on
every run, and an exception that's no longer needed gets a note.

Exit codes: 0 when every entry is old enough or excepted, 1 when an entry is too young or
couldn't be checked, 2 for usage errors (including a broken exceptions file).

Needs Python 3.11 or later and the standard library only.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import getpass
import json
import os
import re
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path

USER_AGENT = "lockwell-dependency-age-check"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CARGO_LOCK = REPO_ROOT / "Cargo.lock"
DEFAULT_NPM_LOCK = REPO_ROOT / "apps" / "desktop" / "package-lock.json"
DEFAULT_EXCEPTIONS = Path(__file__).resolve().parent / "dep-age-exceptions.toml"
CRATES_IO_API = "https://crates.io/api/v1/crates/"
CRATES_IO_SOURCES = (
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
)
NPM_REGISTRY = "https://registry.npmjs.org/"
CACHE_FORMAT = 1
ECOSYSTEMS = ("cargo", "npm")
REQUEST_TIMEOUT_SECONDS = 60
ATTEMPTS = 3
SAVE_EVERY = 25


class LookupFailed(Exception):
    """A publish date couldn't be found."""


@dataclasses.dataclass(frozen=True)
class Dep:
    """1 locked name and version."""

    ecosystem: str
    name: str
    version: str
    # False when the entry doesn't come from crates.io or the npm registry. Those can't
    # be checked here, so they fail the run.
    supported: bool
    source: str

    @property
    def cache_key(self) -> str:
        return f"{self.name}@{self.version}"

    def label(self) -> str:
        return f"{self.ecosystem} {self.name} {self.version}"


Fetch = Callable[[Dep], str]


@dataclasses.dataclass(frozen=True)
class Allowance:
    """1 entry of the exceptions file: an exact version allowed to be young."""

    ecosystem: str
    name: str
    version: str
    reason: str

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.ecosystem, self.name, self.version)

    def label(self) -> str:
        return f"{self.ecosystem} {self.name} {self.version}"


def read_exceptions(path: Path) -> list[Allowance]:
    """The [[allow]] entries of an exceptions file. A missing file means none."""
    if not path.exists():
        return []
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    unknown = set(data) - {"allow"}
    if unknown:
        raise ValueError(f"{path}: unknown keys {sorted(unknown)}")
    entries = []
    for number, entry in enumerate(data.get("allow", []), start=1):
        fields = {name: entry.get(name) for name in ("ecosystem", "name", "version", "reason")}
        if set(entry) - set(fields):
            raise ValueError(f"{path}: allow entry {number} has unknown keys")
        if not all(isinstance(value, str) and value.strip() for value in fields.values()):
            raise ValueError(f"{path}: allow entry {number} needs ecosystem, name, version and a reason")
        if fields["ecosystem"] not in ECOSYSTEMS:
            raise ValueError(f"{path}: allow entry {number}: ecosystem must be one of {ECOSYSTEMS}")
        entries.append(Allowance(**fields))
    return entries


# Lock files ---------------------------------------------------------------------------


def read_cargo_lock(path: Path) -> list[Dep]:
    """Every registry or git package in a Cargo.lock. Path packages are skipped."""
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    found: dict[tuple[str, str, str], Dep] = {}
    for package in data.get("package", []):
        source = package.get("source")
        if source is None:
            # A workspace member or a path dependency. Nothing was downloaded.
            continue
        dep = Dep("cargo", package["name"], package["version"], source in CRATES_IO_SOURCES, source)
        found[(dep.name, dep.version, source)] = dep
    return sorted(found.values(), key=lambda d: (d.name, d.version, d.source))


def read_npm_lock(path: Path) -> list[Dep]:
    """Every installed package in an npm lock file (lockfileVersion 2 or 3)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if int(data.get("lockfileVersion", 0)) < 2 or not isinstance(data.get("packages"), dict):
        raise ValueError(f"{path}: needs lockfileVersion 2 or later with a packages map")
    found: dict[tuple[str, str, bool], Dep] = {}
    for key, entry in data["packages"].items():
        if "node_modules/" not in key or entry.get("link") or entry.get("inBundle"):
            # The root, a workspace folder, a symlink or a file shipped inside another
            # package's tarball. None of them is a separate download.
            continue
        name = entry.get("name") or key.rsplit("node_modules/", 1)[1]
        version = entry.get("version", "")
        resolved = entry.get("resolved", "")
        supported = bool(version) and resolved.startswith(NPM_REGISTRY)
        dep = Dep("npm", name, version, supported, resolved)
        found.setdefault((name, version, supported), dep)
    return sorted(found.values(), key=lambda d: (d.name, d.version, d.source))


# Dates ----------------------------------------------------------------------------------


def parse_time(text: str) -> dt.datetime:
    value = dt.datetime.fromisoformat(text)
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc)


def old_enough(published: str, today: dt.date, min_days: int) -> bool:
    return parse_time(published).date() <= today - dt.timedelta(days=min_days)


# Registry lookups -------------------------------------------------------------------------


def lookup_url(dep: Dep) -> str:
    if dep.ecosystem == "cargo":
        name = urllib.parse.quote(dep.name, safe="")
        version = urllib.parse.quote(dep.version, safe="")
        return f"{CRATES_IO_API}{name}/{version}"
    # A scoped name keeps its @ and has its / encoded: @types%2Festree.
    return NPM_REGISTRY + urllib.parse.quote(dep.name, safe="@")


class RegistryFetcher:
    """Looks up publish dates over HTTPS, with a pause between requests."""

    def __init__(self, delay: float) -> None:
        self.delay = delay
        self.requests = 0
        self._last_request = float("-inf")
        self._npm_times: dict[str, dict[str, object]] = {}

    def __call__(self, dep: Dep) -> str:
        if dep.ecosystem == "cargo":
            body = self._get_json(lookup_url(dep))
            version = body.get("version") if isinstance(body, dict) else None
            published = version.get("created_at") if isinstance(version, dict) else None
            if isinstance(version, dict) and version.get("num") != dep.version:
                raise LookupFailed(f"crates.io answered for version {version.get('num')!r}")
        else:
            times = self._npm_times.get(dep.name)
            if times is None:
                body = self._get_json(lookup_url(dep))
                times = body.get("time") if isinstance(body, dict) else None
                if not isinstance(times, dict):
                    raise LookupFailed("the npm metadata has no time map")
                self._npm_times[dep.name] = times
            published = times.get(dep.version)
        if not isinstance(published, str):
            raise LookupFailed("the registry gave no publish date for this version")
        return published

    def _get_json(self, url: str) -> object:
        last_error = "no attempt made"
        for attempt in range(ATTEMPTS):
            wait = self._last_request + self.delay - time.monotonic()
            if attempt:
                wait = max(wait, 5.0 * attempt)
            if wait > 0:
                time.sleep(wait)
            request = urllib.request.Request(
                url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}
            )
            try:
                self.requests += 1
                with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as reply:
                    return json.load(reply)
            except urllib.error.HTTPError as error:
                last_error = f"HTTP {error.code} from {url}"
                if error.code not in (408, 429) and error.code < 500:
                    break
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
                last_error = f"{type(error).__name__} from {url}: {error}"
            finally:
                self._last_request = time.monotonic()
        raise LookupFailed(last_error)


# Cache -------------------------------------------------------------------------------------


def default_cache_path() -> Path:
    try:
        user = getpass.getuser()
    except (OSError, KeyError):
        user = str(os.getuid()) if hasattr(os, "getuid") else "user"
    user = re.sub(r"[^A-Za-z0-9_.-]", "_", user) or "user"
    return Path(tempfile.gettempdir()) / f"lockwell-dep-ages-{user}" / "publish-dates.json"


def _private_enough(path: Path) -> bool:
    """On Unix, refuse a cache that another account owns or could write to.

    The system temp folder is shared there, and a planted cache could make young
    entries look old. Windows gives each account its own temp folder.
    """
    if not hasattr(os, "getuid"):
        return True
    info = path.stat()
    return info.st_uid == os.getuid() and not info.st_mode & 0o022


def load_cache(path: Path) -> dict[str, dict[str, str]]:
    empty: dict[str, dict[str, str]] = {name: {} for name in ECOSYSTEMS}
    if not path.exists():
        return empty
    try:
        if not (_private_enough(path.parent) and _private_enough(path)):
            print(f"note: ignoring {path}: another account could change it", file=sys.stderr)
            return empty
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("format") != CACHE_FORMAT:
            return empty
        cache = empty
        for ecosystem in ECOSYSTEMS:
            for key, value in data.get(ecosystem, {}).items():
                parse_time(value)
                cache[ecosystem][str(key)] = value
        return cache
    except (OSError, ValueError, TypeError, AttributeError) as error:
        print(f"note: ignoring the unreadable cache {path}: {error}", file=sys.stderr)
        return {name: {} for name in ECOSYSTEMS}


def save_cache(path: Path, cache: dict[str, dict[str, str]]) -> None:
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not _private_enough(path.parent):
            print(f"note: not saving the cache: {path.parent} isn't private", file=sys.stderr)
            return
        body = {"format": CACHE_FORMAT, **{name: dict(sorted(cache[name].items())) for name in ECOSYSTEMS}}
        fd, temp_name = tempfile.mkstemp(dir=path.parent, prefix=".publish-dates-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(body, handle, indent=0, sort_keys=True)
            os.replace(temp_name, path)
        except BaseException:
            Path(temp_name).unlink(missing_ok=True)
            raise
    except OSError as error:
        print(f"note: couldn't save the cache {path}: {error}", file=sys.stderr)


# Main ----------------------------------------------------------------------------------------


def _date(text: str) -> dt.date:
    try:
        return dt.date.fromisoformat(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"not a YYYY-MM-DD date: {text}") from error


def _non_negative_int(text: str) -> int:
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return value


def _non_negative_float(text: str) -> float:
    value = float(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return value


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="List every locked Cargo and npm dependency published less than --min-days ago."
    )
    parser.add_argument("--cargo-lock", type=Path, default=DEFAULT_CARGO_LOCK, help="default: %(default)s")
    parser.add_argument("--npm-lock", type=Path, default=DEFAULT_NPM_LOCK, help="default: %(default)s")
    parser.add_argument("--min-days", type=_non_negative_int, default=14, help="default: %(default)s")
    parser.add_argument("--today", type=_date, help="UTC date to count from, YYYY-MM-DD (default: today)")
    parser.add_argument("--cache", type=Path, help=f"cache file (default: {default_cache_path()})")
    parser.add_argument("--no-cache", action="store_true", help="don't read or write the cache")
    parser.add_argument(
        "--exceptions", type=Path, default=DEFAULT_EXCEPTIONS, help="young entries allowed on purpose (default: %(default)s)"
    )
    parser.add_argument(
        "--delay", type=_non_negative_float, default=1.0, help="seconds between requests (default: %(default)s)"
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None, fetch: Fetch | None = None) -> int:
    args = parse_args(argv)
    today = args.today or dt.datetime.now(dt.timezone.utc).date()
    cutoff = today - dt.timedelta(days=args.min_days)

    try:
        cargo = read_cargo_lock(args.cargo_lock)
        npm = read_npm_lock(args.npm_lock)
    except (OSError, ValueError, KeyError, tomllib.TOMLDecodeError) as error:
        print(f"error: couldn't read a lock file: {error}", file=sys.stderr)
        return 2
    deps = cargo + npm
    try:
        allowances = {entry.key: entry for entry in read_exceptions(args.exceptions)}
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        print(f"error: couldn't read the exceptions file: {error}", file=sys.stderr)
        return 2

    cache_path = None if args.no_cache else (args.cache or default_cache_path())
    cache = load_cache(cache_path) if cache_path else {name: {} for name in ECOSYSTEMS}
    fetcher = fetch or RegistryFetcher(args.delay)

    missing = [d for d in deps if d.supported and d.cache_key not in cache[d.ecosystem]]
    if missing and fetch is None:
        print(
            f"Looking up {len(missing)} entries that aren't cached. "
            f"This takes about {round(len(missing) * args.delay)} seconds.",
            file=sys.stderr,
        )

    too_young: list[tuple[Dep, dt.datetime]] = []
    allowed: list[tuple[Dep, dt.datetime, Allowance]] = []
    unchecked: list[tuple[Dep, str]] = []
    unsaved = 0
    try:
        for dep in deps:
            if not dep.supported:
                unchecked.append((dep, f"not from crates.io or the npm registry: {dep.source or 'no source'}"))
                continue
            published = cache[dep.ecosystem].get(dep.cache_key)
            if published is None:
                try:
                    published = fetcher(dep)
                    parse_time(published)
                except (LookupFailed, ValueError) as error:
                    unchecked.append((dep, str(error)))
                    continue
                cache[dep.ecosystem][dep.cache_key] = published
                unsaved += 1
                if cache_path and unsaved >= SAVE_EVERY:
                    save_cache(cache_path, cache)
                    unsaved = 0
            if not old_enough(published, today, args.min_days):
                allowance = allowances.get((dep.ecosystem, dep.name, dep.version))
                if allowance:
                    allowed.append((dep, parse_time(published), allowance))
                else:
                    too_young.append((dep, parse_time(published)))
    finally:
        if cache_path and unsaved:
            save_cache(cache_path, cache)

    locked = {(d.ecosystem, d.name, d.version) for d in deps}
    unchecked_keys = {(d.ecosystem, d.name, d.version) for d, _ in unchecked}
    used = {allowance.key for _, _, allowance in allowed}
    stale = []
    for key, allowance in allowances.items():
        if key in used or key in unchecked_keys:
            continue
        why = "is old enough" if key in locked else "isn't in a lock file"
        stale.append(f"no longer needed: {allowance.label()} {why}")

    print(
        f"Checked {len(cargo)} Cargo and {len(npm)} npm entries. Cutoff {cutoff.isoformat()} "
        f"(today {today.isoformat()} minus {args.min_days} days, UTC)."
    )
    if too_young:
        print("Too young:")
        for dep, published in too_young:
            age = (today - published.date()).days
            print(f"  {dep.label()}, published {published.date().isoformat()} ({age} days ago)")
    if unchecked:
        print("Couldn't check:")
        for dep, reason in unchecked:
            print(f"  {dep.label()}: {reason}")
    if allowed:
        print(f"Allowed by exception ({args.exceptions}):")
        for dep, published, allowance in allowed:
            age = (today - published.date()).days
            print(f"  {dep.label()}, published {published.date().isoformat()} ({age} days ago)")
            print(f"    {allowance.reason}")
    for note in stale:
        print(f"Note: exception {note}. Remove it from {args.exceptions}.")
    print(
        f"Result: {len(too_young)} too young, {len(unchecked)} couldn't check, "
        f"{len(allowed)} allowed by exception."
    )
    return 1 if too_young or unchecked else 0


if __name__ == "__main__":
    sys.exit(main())
