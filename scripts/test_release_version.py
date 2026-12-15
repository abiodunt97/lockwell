"""Tests for release_version.py. They change copies in a temp folder, never the repository.

Run from the repository root:
    python -B -m unittest discover -s scripts -p "test_*.py" -v
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import tomllib
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

import release_version as rv


class NextVersion(unittest.TestCase):
    def test_first_release_uses_the_files(self) -> None:
        self.assertEqual(rv.next_version("1.4.0", []), "1.4.0")

    def test_released_already_raises_the_last_number(self) -> None:
        self.assertEqual(rv.next_version("1.4.0", ["v1.4.0"]), "1.4.1")

    def test_counts_on_from_the_newest_release_not_the_files(self) -> None:
        self.assertEqual(rv.next_version("1.4.0", ["v1.4.0", "v1.4.2", "v1.4.1"]), "1.4.3")

    def test_a_newer_version_in_the_files_wins(self) -> None:
        self.assertEqual(rv.next_version("1.5.0", ["v1.4.7"]), "1.5.0")
        self.assertEqual(rv.next_version("2.0.0", ["v1.4.7"]), "2.0.0")

    def test_compares_numbers_not_text(self) -> None:
        self.assertEqual(rv.next_version("1.4.0", ["v1.4.9", "v1.4.10"]), "1.4.11")
        self.assertEqual(rv.next_version("1.9.0", ["v1.10.0"]), "1.10.1")

    def test_other_tags_dont_count(self) -> None:
        tags = ["v1.9.0-beta.1", "1.9.0", "v1.9", "nightly", "v01.9.0", "v1.4.0"]
        self.assertEqual(rv.next_version("1.4.0", tags), "1.4.1")
        self.assertEqual(rv.latest_release(tags), "v1.4.0")
        self.assertIsNone(rv.latest_release(["nightly"]))


class Files(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in rv.PLACES:
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            (self.root / name).write_bytes((rv.REPO_ROOT / name).read_bytes())

    def test_the_repository_agrees_with_itself(self) -> None:
        rv.parse(rv.read_version(rv.REPO_ROOT))

    def test_set_changes_every_place_the_real_parsers_read(self) -> None:
        rv.set_version(self.root, "12.34.56")
        self.assertEqual(rv.read_version(self.root), "12.34.56")
        cargo = tomllib.loads((self.root / "Cargo.toml").read_text("utf-8"))
        self.assertEqual(cargo["workspace"]["package"]["version"], "12.34.56")
        for name in ("package.json", "package-lock.json", "src-tauri/tauri.conf.json"):
            data = json.loads((self.root / "apps/desktop" / name).read_text("utf-8"))
            self.assertEqual(data["version"], "12.34.56", name)
        lock = json.loads((self.root / "apps/desktop/package-lock.json").read_text("utf-8"))
        self.assertEqual(lock["packages"][""]["version"], "12.34.56")
        pom = ET.parse(self.root / "engine/cryptomator-worker/pom.xml").getroot()
        self.assertEqual(pom.findtext("{http://maven.apache.org/POM/4.0.0}version"), "12.34.56")

    def test_set_changes_only_lockwells_own_packages(self) -> None:
        def others(root: Path) -> list[tuple[str, str]]:
            packages = tomllib.loads((root / "Cargo.lock").read_text("utf-8"))["package"]
            return [(p["name"], p["version"]) for p in packages if "source" in p]

        rv.set_version(self.root, "12.34.56")
        self.assertEqual(others(self.root), others(rv.REPO_ROOT))
        packages = tomllib.loads((self.root / "Cargo.lock").read_text("utf-8"))["package"]
        ours = {p["version"] for p in packages if "source" not in p}
        self.assertEqual(ours, {"12.34.56"})

    def test_set_and_back_leaves_the_same_bytes(self) -> None:
        before = {name: (self.root / name).read_bytes() for name in rv.PLACES}
        version = rv.read_version(self.root)
        rv.set_version(self.root, "12.34.56")
        rv.set_version(self.root, version)
        self.assertEqual({name: (self.root / name).read_bytes() for name in rv.PLACES}, before)

    def test_windows_line_endings_stay(self) -> None:
        for name in rv.PLACES:
            data = (self.root / name).read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
            (self.root / name).write_bytes(data)
        rv.set_version(self.root, "12.34.56")
        self.assertEqual(rv.read_version(self.root), "12.34.56")
        for name in rv.PLACES:
            data = (self.root / name).read_bytes()
            self.assertEqual(data.count(b"\n"), data.count(b"\r\n"), name)

    def test_a_half_changed_version_is_refused(self) -> None:
        path = self.root / "apps/desktop/package.json"
        version = rv.read_version(self.root).encode()
        path.write_bytes(path.read_bytes().replace(b'"version": "' + version, b'"version": "9.9.9', 1))
        with self.assertRaisesRegex(rv.VersionError, "package.json says 9.9.9"):
            rv.read_version(self.root)

    def test_nothing_is_written_when_a_file_is_unexpected(self) -> None:
        (self.root / "engine/cryptomator-worker/pom.xml").write_text("<project/>", "utf-8")
        before = (self.root / "Cargo.toml").read_bytes()
        with self.assertRaisesRegex(rv.VersionError, "pom.xml names the version 0 times"):
            rv.set_version(self.root, "12.34.56")
        self.assertEqual((self.root / "Cargo.toml").read_bytes(), before)

    def test_bad_versions_are_refused(self) -> None:
        for bad in ("1.4", "v1.4.0", "1.4.0-beta", "01.4.0", "1.4.0\n", "", '1.4.0"'):
            with self.subTest(bad), self.assertRaises(rv.VersionError):
                rv.set_version(self.root, bad)

    def test_command_line_reports_errors(self) -> None:
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            self.assertEqual(rv.main(["--root", str(self.root), "set", "v1"]), 1)
        self.assertIn("isn't a version", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
