"""Tests for scripts/make_fixtures.py.

Run from the repository root:

    python -m unittest discover -s tests/fixtures -v

Standard library only. Every test writes to its own temporary folder and deletes it.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "make_fixtures.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("make_fixtures", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["make_fixtures"] = module
    spec.loader.exec_module(module)
    return module


mf = _load_module()
COMBINING_DIAERESIS = chr(0x308)


def _quiet(*_args, **_kwargs):
    pass


def rmtree_force(path: str) -> None:
    """Delete a fixture folder: long paths and the read-only file included."""

    def retry_writable(func, p, _exc):
        os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
        func(p)

    target = mf._fs(path)
    if not os.path.lexists(target):
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(target, onexc=retry_writable)
    else:
        shutil.rmtree(target, onerror=retry_writable)


def _remove_dir_link(link: str) -> None:
    """Remove a directory symlink or junction without touching its target."""
    if not os.path.lexists(link):
        return
    if os.name == "nt":
        os.rmdir(link)  # removes the link itself on Windows
    else:
        os.unlink(link)


def _lp(*parts: str) -> str:
    """Filesystem path for a tree entry, long-path safe on Windows."""
    return mf._join(mf._fs(parts[0]), tuple(parts[1:]))


class FixtureTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="lwfx-")
        self.addCleanup(rmtree_force, self.tmp)

    def make(self, name: str = "out", profile: str = "small", seed: int = 3) -> tuple[str, str, dict]:
        out = os.path.join(self.tmp, name)
        manifest = mf.generate(out, profile, seed, log=_quiet)
        return os.path.join(out, "tree"), os.path.join(out, "manifest.json"), manifest

    def kinds(self, diffs) -> dict[str, set[str]]:
        found: dict[str, set[str]] = {}
        for d in diffs:
            found.setdefault(d.kind, set()).add(d.path)
        return found


class GenerateTests(FixtureTestCase):
    def test_fresh_tree_verifies_clean(self):
        tree, manifest_path, _ = self.make()
        self.assertEqual(mf.verify(tree, manifest_path), [])
        self.assertEqual(mf.verify(tree, manifest_path, names="nfc", check_readonly=True), [])

    def test_manifest_is_next_to_tree_not_inside(self):
        tree, manifest_path, manifest = self.make()
        self.assertEqual(os.path.dirname(tree), os.path.dirname(manifest_path))
        self.assertTrue(os.path.isfile(manifest_path))
        self.assertNotIn("manifest.json", [e["path"] for e in manifest["files"]])
        self.assertEqual(manifest["tree"], "tree")
        self.assertEqual(sorted(os.listdir(os.path.dirname(tree))), ["manifest.json", "tree"])

    def test_same_seed_is_byte_identical(self):
        _, m1, _ = self.make("a", seed=11)
        tree2, m2, _ = self.make("b", seed=11)
        self.assertEqual(Path(m1).read_bytes(), Path(m2).read_bytes())
        # The second tree also verifies against the first manifest.
        self.assertEqual(mf.verify(tree2, m1), [])

    def test_other_seed_changes_content_not_names(self):
        _, _, a = self.make("a", seed=11)
        _, _, b = self.make("b", seed=12)
        self.assertEqual([e["path"] for e in a["files"]], [e["path"] for e in b["files"]])
        self.assertEqual(a["dirs"], b["dirs"])
        differing = [x["path"] for x, y in zip(a["files"], b["files"]) if x["sha256"] != y["sha256"]]
        self.assertGreater(len(differing), 100)

    def test_existing_out_is_refused_and_untouched(self):
        out = os.path.join(self.tmp, "exists")
        os.mkdir(out)
        with self.assertRaises(mf.FixtureError):
            mf.generate(out, "small", 1, log=_quiet)
        self.assertEqual(os.listdir(out), [])
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(mf.main(["--out", out]), mf.EXIT_ERROR)
        self.assertIn("already exists", err.getvalue())
        self.assertEqual(os.listdir(out), [])

    def test_existing_file_as_out_is_refused(self):
        out = os.path.join(self.tmp, "a-file")
        Path(out).write_bytes(b"keep me")
        with self.assertRaises(mf.FixtureError):
            mf.generate(out, "small", 1, log=_quiet)
        self.assertEqual(Path(out).read_bytes(), b"keep me")

    def test_cases_are_present(self):
        tree, _, m = self.make()
        files = {e["path"]: e for e in m["files"]}
        dirs = set(m["dirs"])
        paths = list(files) + list(dirs)

        # Empty folders exist and hold nothing.
        self.assertIn("empty-dir", dirs)
        self.assertIn("empty-nest/level-1/level-2", dirs)
        self.assertFalse(any(p.startswith("empty-dir/") for p in paths))
        self.assertEqual(os.listdir(_lp(tree, "empty-dir")), [])

        # Empty files.
        self.assertGreaterEqual(sum(1 for p, e in files.items() if p.startswith("empty-files/") and e["size"] == 0), 4)

        # Deep tree: 40 folder levels below "deep".
        deepest = max((d for d in dirs if d.startswith("deep/")), key=lambda d: d.count("/"))
        self.assertEqual(deepest.count("/"), 40)
        self.assertIn(deepest + "/leaf.bin", files)

        # Many small files.
        self.assertEqual(sum(1 for p in files if p.startswith("many/")), mf.PROFILES["small"].many_files)
        self.assertTrue(all(e["size"] <= 8192 or not p.startswith("many/") for p, e in files.items()))

        # Larger files for the small profile.
        self.assertEqual(files["large/random-exact.bin"]["size"], 1024 * 1024)
        self.assertEqual(files["large/random-plus-one.bin"]["size"], 1024 * 1024 + 1)
        self.assertEqual(files["large/zeros-half.bin"]["size"], 512 * 1024)

        # Unicode: NFD names exist, and no two names collide after NFC and case folding.
        nfd = [p for p in paths if unicodedata.normalize("NFC", p) != p]
        self.assertGreaterEqual(len(nfd), 3)
        self.assertTrue(any(COMBINING_DIAERESIS in p for p in nfd))
        folded = [unicodedata.normalize("NFC", unicodedata.normalize("NFC", p).casefold()) for p in paths]
        self.assertEqual(len(folded), len(set(folded)))
        self.assertTrue(any(p.startswith("unicode/") and p == unicodedata.normalize("NFC", p)
                            and any(ord(c) > 127 for c in p) for p in paths))

        # Names with spaces, quotes, apostrophes, brackets and emoji.
        names = [p.rsplit("/", 1)[-1] for p in paths]
        self.assertTrue(any(" " in n for n in names))
        self.assertTrue(any("'" in n for n in names))
        self.assertTrue(any("[" in n and "(" in n and "{" in n for n in names))
        self.assertTrue(any(ord(c) > 0xFFFF for n in names for c in n))  # emoji outside the BMP

        # Long names near 200 characters, all within 255 UTF-8 bytes.
        self.assertIn(200, [len(n) for n in names])
        self.assertTrue(all(len(n.encode("utf-8")) <= 255 for n in names))

        # Exactly one read-only file, and it really is read-only on disk.
        readonly = [p for p, e in files.items() if e["readonly"]]
        self.assertEqual(readonly, ["readonly/read-only.txt"])
        st = os.stat(_lp(tree, "readonly", "read-only.txt"))
        self.assertTrue(mf._is_readonly(st))

        # Old and future mtimes, stored exactly.
        mtimes = {p: e["mtime"] for p, e in files.items() if p.startswith("timestamps/")}
        self.assertTrue(any(t < mf._utc(1990, 1, 1) for t in mtimes.values()))
        self.assertTrue(any(t > 2**31 for t in mtimes.values()))  # after 2038-01-19
        for p, t in mtimes.items():
            self.assertEqual(int(os.stat(_lp(tree, *p.split("/"))).st_mtime), t, p)

        # The synthetic data marker.
        self.assertIn("README-SYNTHETIC.txt", files)
        self.assertEqual({c["path"] for c in m["cases"]} - {p.split("/")[0] for p in paths}, set())
        self.assertEqual(m["totals"], {"files": len(files), "dirs": len(dirs),
                                       "bytes": sum(e["size"] for e in files.values())})


class VerifyTests(FixtureTestCase):
    def test_detects_every_kind_of_change(self):
        tree, manifest_path, _ = self.make()

        # Same size, one byte changed.
        p = _lp(tree, "sizes", "size-0004096.bin")
        data = bytearray(Path(p).read_bytes())
        data[100] ^= 0xFF
        st = os.stat(p)
        Path(p).write_bytes(bytes(data))
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        # Size change.
        with open(_lp(tree, "sizes", "size-0000002.bin"), "ab") as f:
            f.write(b"x")
        # Missing file and extra file.
        os.remove(_lp(tree, "special-names", "name with spaces.txt"))
        Path(_lp(tree, "special-names", "new file.txt")).write_bytes(b"new")
        # Missing folder and extra folder.
        os.rmdir(_lp(tree, "empty-dir"))
        os.mkdir(_lp(tree, "surprise-dir"))
        # mtime change.
        os.utime(_lp(tree, "timestamps", "mtime-2000-02-29.txt"), (1_000_000_000, 1_000_000_000))
        # A folder where a file should be.
        os.remove(_lp(tree, "empty-files", "empty.txt"))
        os.mkdir(_lp(tree, "empty-files", "empty.txt"))

        found = self.kinds(mf.verify(tree, manifest_path))
        self.assertEqual(found.get("content"), {"sizes/size-0004096.bin"})
        self.assertEqual(found.get("size"), {"sizes/size-0000002.bin"})
        self.assertEqual(found.get("missing-file"), {"special-names/name with spaces.txt"})
        self.assertEqual(found.get("extra-file"), {"special-names/new file.txt"})
        self.assertEqual(found.get("missing-dir"), {"empty-dir"})
        self.assertEqual(found.get("extra-dir"), {"surprise-dir"})
        self.assertIn("timestamps/mtime-2000-02-29.txt", found.get("mtime", set()))
        self.assertEqual(found.get("type"), {"empty-files/empty.txt"})

        # --ignore-mtime drops only the mtime findings.
        self.assertNotIn("mtime", self.kinds(mf.verify(tree, manifest_path, check_mtime=False)))

    def test_exit_codes_and_report(self):
        tree, manifest_path, _ = self.make()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(mf.main(["--verify", tree, manifest_path]), mf.EXIT_OK)
        self.assertIn("OK", out.getvalue())

        os.remove(_lp(tree, "large", "zeros-half.bin"))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(mf.main(["--verify", tree, manifest_path]), mf.EXIT_DIFFERENCES)
        self.assertIn("missing-file   large/zeros-half.bin", out.getvalue())
        self.assertIn("FAILED: 1 differences", out.getvalue())

        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(mf.main(["--verify", os.path.join(self.tmp, "nope"), manifest_path]), mf.EXIT_ERROR)
            self.assertEqual(mf.main(["--verify", tree, os.path.join(self.tmp, "nope.json")]), mf.EXIT_ERROR)

    def test_normalization_modes(self):
        tree, manifest_path, m = self.make()
        nfd_files = [e["path"] for e in m["files"]
                     if unicodedata.normalize("NFC", e["path"]) != e["path"] and e["path"].count("/") == 1]
        self.assertTrue(nfd_files)
        nfd_path = nfd_files[0]
        parent, name = nfd_path.split("/")
        nfc_name = unicodedata.normalize("NFC", name)
        tmp_name = "renaming.tmp"
        # Two steps, so the rename also works on filesystems that ignore normalization.
        os.rename(_lp(tree, parent, name), _lp(tree, parent, tmp_name))
        os.rename(_lp(tree, parent, tmp_name), _lp(tree, parent, nfc_name))
        on_disk = os.listdir(mf._fs(os.path.join(tree, parent)))
        if name in on_disk:
            self.skipTest("this filesystem normalizes names, so the NFC rename can't be tested here")

        exact = mf.verify(tree, manifest_path, names="exact")
        self.assertEqual([(d.kind, d.path) for d in exact], [("normalization", nfd_path)])
        self.assertEqual(mf.verify(tree, manifest_path, names="nfc"), [])

    def test_links_are_reported_not_followed(self):
        tree, manifest_path, _ = self.make()
        outside = os.path.join(self.tmp, "outside")
        os.mkdir(outside)
        Path(outside, "secret.txt").write_bytes(b"mustn't be read through the link")
        link = os.path.join(tree, "link-to-outside")
        made = None
        try:
            os.symlink(outside, link, target_is_directory=True)
            made = "symlink"
        except (OSError, NotImplementedError):
            if os.name == "nt":
                try:
                    import _winapi

                    _winapi.CreateJunction(outside, link)
                    made = "junction"
                except (ImportError, AttributeError, OSError):
                    made = None
        if made is None:
            self.skipTest("can't create a symlink or junction here")
        self.addCleanup(_remove_dir_link, link)
        diffs = mf.verify(tree, manifest_path)
        self.assertEqual([(d.kind, d.path) for d in diffs], [("unsupported", "link-to-outside")], made)
        self.assertTrue(Path(outside, "secret.txt").exists())

    def test_tree_root_link_is_refused(self):
        tree, manifest_path, _ = self.make()
        link = os.path.join(self.tmp, "tree-link")
        try:
            os.symlink(tree, link, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("can't create a symlink here")
        self.addCleanup(_remove_dir_link, link)
        with self.assertRaises(mf.FixtureError):
            mf.verify(link, manifest_path)

    def test_bad_manifests_are_refused(self):
        tree, manifest_path, m = self.make()
        bad = os.path.join(self.tmp, "bad.json")
        for content in (
            "not json",
            json.dumps({"format": "something-else", "version": 1, "files": [], "dirs": []}),
            json.dumps({"format": mf.MANIFEST_FORMAT, "version": 99, "files": [], "dirs": []}),
            json.dumps({"format": mf.MANIFEST_FORMAT, "version": 1, "files": [{"path": 1}], "dirs": []}),
            json.dumps({"format": mf.MANIFEST_FORMAT, "version": 1, "files": [], "dirs": [7]}),
        ):
            Path(bad).write_text(content, encoding="utf-8")
            with self.assertRaises(mf.FixtureError, msg=content[:40]):
                mf.verify(tree, bad)


class SpecTests(unittest.TestCase):
    def test_unportable_names_are_rejected(self):
        for name in ("a:b", "a<b", 'a"b', "a|b", "a?b", "a*b", "tab\tname", "CON", "con.txt", "LPT1.log",
                     "trailing.", "trailing ", "x" * 256, chr(0xE9) * 128, ".lockwell-data",
                     "x.lockwell-retired-1", "Personal.lwfolder", "a.LWFILE", "", ".", ".."):
            self.assertIsNotNone(mf._name_problem(name), repr(name))
        for name in ("ok.txt", "  leading.txt", "it's", "[a] (b) {c}", "x" * 255, "CONSOLE.txt", ".hidden"):
            self.assertIsNone(mf._name_problem(name), repr(name))

    def test_collisions_are_rejected(self):
        for a, b in (("Abc.txt", "abc.txt"), ("caf" + chr(0xE9), "cafe" + chr(0x301))):
            t = mf.TreeSpec(seed=1, profile=mf.PROFILES["small"])
            t.add_dir("d")
            t.add_empty(("d", a))
            t.add_empty(("d", b))
            with self.assertRaises(mf.FixtureError):
                mf._check_names(t)

    def test_profiles(self):
        for name, many, big in (("small", 300, 1 << 20), ("medium", 5000, 64 << 20), ("large", 50000, 1 << 30)):
            spec = mf.build_spec(mf.PROFILES[name], seed=5)
            sizes = {f.rel_str: f.length for f in spec.files}
            self.assertEqual(sizes["large/random-exact.bin"], big, name)
            self.assertEqual(sum(1 for p in sizes if p.startswith("many/")), many, name)

    def test_streaming_chunks(self):
        size = 2 * mf.CHUNK + 123
        chunks = list(mf._random_chunks(9, "label", size))
        self.assertEqual(sum(len(c) for c in chunks), size)
        self.assertTrue(all(len(c) <= mf.CHUNK for c in chunks))
        self.assertEqual(b"".join(chunks), b"".join(mf._random_chunks(9, "label", size)))
        self.assertNotEqual(chunks[0], next(mf._random_chunks(10, "label", size)))
        self.assertEqual(sum(len(c) for c in mf._zero_chunks(size)), size)

    def test_script_runs_isolated(self):
        r = subprocess.run([sys.executable, "-I", str(SCRIPT), "--help"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--verify", r.stdout)
        r = subprocess.run([sys.executable, "-I", str(SCRIPT)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
