"""Offline tests for check_dep_ages.py. Nothing here touches the network.

Run from the repository root:
    python -B -m unittest discover -s scripts -p "test_*.py" -v
"""

from __future__ import annotations

import contextlib
import datetime as dt
import io
import json
import tempfile
import unittest
from pathlib import Path

import check_dep_ages as cda

CARGO_LOCK = """\
version = 4

[[package]]
name = "lockwell-core"
version = "0.1.0"

[[package]]
name = "brotli"
version = "9.1.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "00"

[[package]]
name = "cc"
version = "1.2.40"
source = "sparse+https://index.crates.io/"

[[package]]
name = "from-git"
version = "0.1.0"
source = "git+https://example.invalid/repo.git#abc"
"""

NPM_LOCK = {
    "name": "app",
    "lockfileVersion": 3,
    "packages": {
        "": {"name": "app", "version": "0.1.0"},
        "node_modules/rollup": {
            "version": "4.68.7",
            "resolved": "https://registry.npmjs.org/rollup/-/rollup-4.68.7.tgz",
        },
        "node_modules/@types/estree": {
            "version": "1.0.10",
            "resolved": "https://registry.npmjs.org/@types/estree/-/estree-1.0.10.tgz",
        },
        "node_modules/vitest/node_modules/@vitest/pretty-format": {
            "version": "3.2.6",
            "resolved": "https://registry.npmjs.org/@vitest/pretty-format/-/pretty-format-3.2.6.tgz",
        },
        "node_modules/@vitest/pretty-format": {
            "version": "3.2.6",
            "resolved": "https://registry.npmjs.org/@vitest/pretty-format/-/pretty-format-3.2.6.tgz",
        },
        "node_modules/my-alias": {
            "name": "real-name",
            "version": "2.0.0",
            "resolved": "https://registry.npmjs.org/real-name/-/real-name-2.0.0.tgz",
        },
        "node_modules/local-thing": {"resolved": "../local-thing", "link": True},
        "node_modules/elsewhere": {
            "version": "1.0.0",
            "resolved": "https://example.invalid/elsewhere-1.0.0.tgz",
        },
    },
}

TODAY = dt.date(2026, 12, 4)


class FakeFetcher:
    """Answers from a fixed table and records every lookup it was asked for."""

    def __init__(self, dates: dict[tuple[str, str, str], str]) -> None:
        self.dates = dates
        self.calls: list[tuple[str, str, str]] = []

    def __call__(self, dep: cda.Dep) -> str:
        key = (dep.ecosystem, dep.name, dep.version)
        self.calls.append(key)
        if key not in self.dates:
            raise cda.LookupFailed(f"no date for {key}")
        return self.dates[key]


class TempDirTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()


class ParseCargoLock(TempDirTest):
    def test_registry_packages_are_read_and_path_packages_skipped(self) -> None:
        lock = self.dir / "Cargo.lock"
        lock.write_text(CARGO_LOCK, encoding="utf-8")
        deps = cda.read_cargo_lock(lock)
        checked = sorted((d.name, d.version) for d in deps if d.supported)
        self.assertEqual(checked, [("brotli", "9.1.5"), ("cc", "1.2.40")])
        self.assertNotIn("lockwell-core", [d.name for d in deps])

    def test_git_source_is_reported_as_unsupported(self) -> None:
        lock = self.dir / "Cargo.lock"
        lock.write_text(CARGO_LOCK, encoding="utf-8")
        unsupported = [d for d in cda.read_cargo_lock(lock) if not d.supported]
        self.assertEqual([(d.name, d.version) for d in unsupported], [("from-git", "0.1.0")])


class ParseNpmLock(TempDirTest):
    def deps(self) -> list[cda.Dep]:
        lock = self.dir / "package-lock.json"
        lock.write_text(json.dumps(NPM_LOCK), encoding="utf-8")
        return cda.read_npm_lock(lock)

    def test_names_come_from_the_path_or_the_alias_name_field(self) -> None:
        names = sorted((d.name, d.version) for d in self.deps() if d.supported)
        self.assertEqual(
            names,
            [
                ("@types/estree", "1.0.10"),
                ("@vitest/pretty-format", "3.2.6"),
                ("real-name", "2.0.0"),
                ("rollup", "4.68.7"),
            ],
        )

    def test_root_and_links_are_skipped_and_foreign_tarballs_unsupported(self) -> None:
        deps = self.deps()
        self.assertNotIn("app", [d.name for d in deps])
        self.assertNotIn("local-thing", [d.name for d in deps])
        unsupported = [d.name for d in deps if not d.supported]
        self.assertEqual(unsupported, ["elsewhere"])


class Urls(unittest.TestCase):
    def test_crates_io_version_url(self) -> None:
        dep = cda.Dep("cargo", "brotli", "9.1.5", True, "")
        self.assertEqual(cda.lookup_url(dep), "https://crates.io/api/v1/crates/brotli/9.1.5")

    def test_scoped_npm_name_is_encoded(self) -> None:
        dep = cda.Dep("npm", "@types/estree", "1.0.10", True, "")
        self.assertEqual(cda.lookup_url(dep), "https://registry.npmjs.org/@types%2Festree")

    def test_user_agent_is_generic(self) -> None:
        self.assertEqual(cda.USER_AGENT, "lockwell-dependency-age-check")
        self.assertNotIn("@", cda.USER_AGENT)


class AgeRule(unittest.TestCase):
    def test_published_on_the_cutoff_day_is_old_enough(self) -> None:
        self.assertTrue(cda.old_enough("2026-11-20T23:59:59Z", TODAY, 14))

    def test_published_the_day_after_the_cutoff_is_too_young(self) -> None:
        self.assertFalse(cda.old_enough("2026-11-21T00:00:01Z", TODAY, 14))

    def test_offsets_are_converted_to_utc_first(self) -> None:
        # 2026-11-21 00:30 at +01:00 is 2026-11-20 23:30 UTC.
        self.assertTrue(cda.old_enough("2026-11-21T00:30:00+01:00", TODAY, 14))


class CheckingBase(TempDirTest):
    def write_locks(self) -> tuple[Path, Path]:
        cargo = self.dir / "Cargo.lock"
        cargo.write_text(
            CARGO_LOCK.replace(
                '[[package]]\nname = "from-git"\nversion = "0.1.0"\n'
                'source = "git+https://example.invalid/repo.git#abc"\n',
                "",
            ),
            encoding="utf-8",
        )
        npm = self.dir / "package-lock.json"
        lock = json.loads(json.dumps(NPM_LOCK))
        del lock["packages"]["node_modules/elsewhere"]
        npm.write_text(json.dumps(lock), encoding="utf-8")
        return cargo, npm

    def all_dates(self, young: dict[tuple[str, str, str], str] | None = None) -> dict:
        dates = {
            ("cargo", "brotli", "9.1.5"): "2026-11-01T10:00:00.123456Z",
            ("cargo", "cc", "1.2.40"): "2026-10-01T10:00:00Z",
            ("npm", "rollup", "4.68.7"): "2026-11-19T10:00:00.000Z",
            ("npm", "@types/estree", "1.0.10"): "2026-06-01T10:00:00.000Z",
            ("npm", "@vitest/pretty-format", "3.2.6"): "2026-11-20T22:00:00.000Z",
            ("npm", "real-name", "2.0.0"): "2025-01-01T10:00:00.000Z",
        }
        dates.update(young or {})
        return dates

    def run_main(self, fetcher: FakeFetcher, *extra: str) -> tuple[int, str]:
        cargo, npm = self.write_locks()
        out = io.StringIO()
        args = [
            "--cargo-lock", str(cargo),
            "--npm-lock", str(npm),
            "--cache", str(self.dir / "cache.json"),
            "--today", TODAY.isoformat(),
            "--delay", "0",
        ]
        if "--exceptions" not in extra:
            # Keep the repository's own exceptions out of these tests.
            empty = self.dir / "no-exceptions.toml"
            empty.write_text("", encoding="utf-8")
            args += ["--exceptions", str(empty)]
        args += extra
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cda.main(args, fetch=fetcher)
        return code, out.getvalue()


class Checking(CheckingBase):
    def test_old_enough_tree_passes(self) -> None:
        code, out = self.run_main(FakeFetcher(self.all_dates()))
        self.assertEqual(code, 0, out)
        self.assertIn("0 too young", out)

    def test_every_young_entry_is_listed_and_the_exit_code_is_1(self) -> None:
        young = {
            ("cargo", "brotli", "9.1.5"): "2026-12-02T10:00:00Z",
            ("npm", "rollup", "4.68.7"): "2026-12-04T08:00:00.000Z",
        }
        code, out = self.run_main(FakeFetcher(self.all_dates(young)))
        self.assertEqual(code, 1, out)
        self.assertIn("cargo brotli 9.1.5", out)
        self.assertIn("npm rollup 4.68.7", out)
        self.assertIn("2 too young", out)
        self.assertNotIn("cc 1.2.40", out)

    def test_a_failed_lookup_fails_the_check(self) -> None:
        dates = self.all_dates()
        del dates[("cargo", "cc", "1.2.40")]
        code, out = self.run_main(FakeFetcher(dates))
        self.assertEqual(code, 1, out)
        self.assertIn("couldn't check", out)
        self.assertIn("cc 1.2.40", out)

    def test_min_days_is_respected(self) -> None:
        code, out = self.run_main(FakeFetcher(self.all_dates()), "--min-days", "16")
        self.assertEqual(code, 1, out)
        self.assertIn("rollup 4.68.7", out)

    def test_each_name_and_version_is_looked_up_once(self) -> None:
        fetcher = FakeFetcher(self.all_dates())
        self.run_main(fetcher)
        self.assertEqual(len(fetcher.calls), len(set(fetcher.calls)))
        self.assertEqual(len(fetcher.calls), 6)

    def test_the_cache_answers_the_second_run(self) -> None:
        first = FakeFetcher(self.all_dates())
        self.run_main(first)
        second = FakeFetcher({})
        code, out = self.run_main(second)
        self.assertEqual(code, 0, out)
        self.assertEqual(second.calls, [])

    def test_failed_lookups_are_not_cached(self) -> None:
        dates = self.all_dates()
        del dates[("cargo", "cc", "1.2.40")]
        self.run_main(FakeFetcher(dates))
        retry = FakeFetcher(self.all_dates())
        code, _ = self.run_main(retry)
        self.assertEqual(code, 0)
        self.assertEqual(retry.calls, [("cargo", "cc", "1.2.40")])

    def test_a_corrupt_cache_is_ignored(self) -> None:
        (self.dir / "cache.json").write_text("{not json", encoding="utf-8")
        code, out = self.run_main(FakeFetcher(self.all_dates()))
        self.assertEqual(code, 0, out)

    def test_no_cache_skips_reading_and_writing(self) -> None:
        self.run_main(FakeFetcher(self.all_dates()), "--no-cache")
        self.assertFalse((self.dir / "cache.json").exists())


class Exceptions(CheckingBase):
    YOUNG = {("cargo", "brotli", "9.1.5"): "2026-12-02T10:00:00Z"}

    def write_exceptions(self, body: str) -> Path:
        path = self.dir / "exceptions.toml"
        path.write_text(body, encoding="utf-8")
        return path

    def test_an_excepted_young_entry_passes_and_is_still_listed(self) -> None:
        path = self.write_exceptions(
            '[[allow]]\necosystem = "cargo"\nname = "brotli"\nversion = "9.1.5"\n'
            'reason = "a security fix that no older release has"\n'
        )
        code, out = self.run_main(FakeFetcher(self.all_dates(self.YOUNG)), "--exceptions", str(path))
        self.assertEqual(code, 0, out)
        self.assertIn("0 too young", out)
        self.assertIn("1 allowed by exception", out)
        self.assertIn("cargo brotli 9.1.5", out)
        self.assertIn("a security fix that no older release has", out)

    def test_an_exception_covers_only_its_exact_version(self) -> None:
        path = self.write_exceptions(
            '[[allow]]\necosystem = "cargo"\nname = "brotli"\nversion = "9.1.4"\nreason = "x"\n'
        )
        code, out = self.run_main(FakeFetcher(self.all_dates(self.YOUNG)), "--exceptions", str(path))
        self.assertEqual(code, 1, out)
        self.assertIn("1 too young", out)

    def test_an_exception_that_is_no_longer_needed_gets_a_note(self) -> None:
        path = self.write_exceptions(
            '[[allow]]\necosystem = "cargo"\nname = "cc"\nversion = "1.2.40"\nreason = "x"\n\n'
            '[[allow]]\necosystem = "npm"\nname = "gone"\nversion = "1.0.0"\nreason = "y"\n'
        )
        code, out = self.run_main(FakeFetcher(self.all_dates()), "--exceptions", str(path))
        self.assertEqual(code, 0, out)
        self.assertIn("no longer needed: cargo cc 1.2.40 is old enough", out)
        self.assertIn("no longer needed: npm gone 1.0.0 isn't in a lock file", out)

    def test_an_exception_without_a_reason_is_a_usage_error(self) -> None:
        path = self.write_exceptions(
            '[[allow]]\necosystem = "cargo"\nname = "brotli"\nversion = "9.1.5"\nreason = " "\n'
        )
        code, _ = self.run_main(FakeFetcher(self.all_dates(self.YOUNG)), "--exceptions", str(path))
        self.assertEqual(code, 2)

    def test_the_repository_exceptions_file_is_valid(self) -> None:
        entries = cda.read_exceptions(cda.DEFAULT_EXCEPTIONS)
        for entry in entries:
            self.assertIn(entry.ecosystem, cda.ECOSYSTEMS)
            self.assertTrue(entry.reason.strip())


if __name__ == "__main__":
    unittest.main()
