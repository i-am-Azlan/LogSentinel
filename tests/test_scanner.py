"""Unit tests for file and recursive directory scanning."""

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from logsentinel.scanner import is_junction_path, normalize_rel_path, scan_target


class TestScanner(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_single_file_scan(self) -> None:
        log_file = self.tmp_dir / "auth.log"
        log_file.write_text("ok\n", encoding="utf-8")

        result = scan_target(log_file)
        self.assertTrue(result.is_single_file)
        self.assertEqual(result.files, [log_file.resolve()])

    def test_recursive_directory_scan_sorted(self) -> None:
        (self.tmp_dir / "sub").mkdir()
        f1 = self.tmp_dir / "b.log"
        f2 = self.tmp_dir / "a.log"
        f3 = self.tmp_dir / "sub" / "c.log"
        for f in (f1, f2, f3):
            f.write_text("data\n", encoding="utf-8")

        result = scan_target(self.tmp_dir)
        self.assertFalse(result.is_single_file)
        rels = [normalize_rel_path(p, result.root) for p in result.files]
        self.assertEqual(rels, ["a.log", "b.log", "sub/c.log"])

    def test_symlink_skipped_by_default(self) -> None:
        real_file = self.tmp_dir / "real.log"
        real_file.write_text("real\n", encoding="utf-8")
        link_file = self.tmp_dir / "link.log"
        try:
            link_file.symlink_to(real_file)
        except OSError:
            self.skipTest("OS/user does not permit creating symlinks")

        result = scan_target(self.tmp_dir, follow_symlinks=False)
        self.assertEqual([p.name for p in result.files], ["real.log"])
        self.assertEqual([p.name for p in result.skipped_symlinks], ["link.log"])

    def test_junction_detected_without_os_path_isjunction(self) -> None:
        """Covers the Python 3.10/3.11 fallback on every platform."""
        junction = SimpleNamespace(st_reparse_tag=0xA0000003)
        with mock.patch.object(os.path, "isjunction", None, create=True):
            self.assertFalse(is_junction_path(self.tmp_dir))
            with mock.patch("logsentinel.scanner.os.lstat", return_value=junction):
                self.assertTrue(is_junction_path(self.tmp_dir))

    def test_nonexistent_target_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            scan_target(self.tmp_dir / "does-not-exist.log")


if __name__ == "__main__":
    unittest.main()
