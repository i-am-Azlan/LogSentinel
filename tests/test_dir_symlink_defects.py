"""Regression tests for directory symlink and Windows junction replacement detection."""

import io
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from logsentinel.baseline import BaselinePaths, BaselineStore
from logsentinel.cli import EXIT_DISCREPANCY, main
from logsentinel.integrity import STATUS_ERROR, STATUS_OK, check_integrity, init_baseline
from logsentinel.scanner import ScanResult


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
        code = main(args)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestDirectorySymlinkDefects(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.logs_dir = self.tmp_dir / "logs"
        self.sub_dir = self.logs_dir / "sub"
        self.nested_dir = self.sub_dir / "nested"
        self.other_dir = self.logs_dir / "other"
        self.outside_dir = self.tmp_dir / "outside"
        self.nested_dir.mkdir(parents=True)
        self.other_dir.mkdir(parents=True)
        self.outside_dir.mkdir(parents=True)

        self.state_dir = self.tmp_dir / "state"
        self.store = BaselineStore(BaselinePaths.resolve(state_dir=self.state_dir))

        (self.logs_dir / "top.log").write_text("top\n", encoding="utf-8")
        (self.sub_dir / "a.log").write_text("alpha\n", encoding="utf-8")
        (self.nested_dir / "b.log").write_text("beta\n", encoding="utf-8")
        (self.other_dir / "c.log").write_text("gamma\n", encoding="utf-8")
        (self.outside_dir / "a.log").write_text("evil alpha\n", encoding="utf-8")

        init_baseline(self.store, self.logs_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _mock_link_at(self, link_target: Path):
        # realpath expands Windows 8.3 names (RUNNER~1), which production code also does.
        def canonical(p: Path) -> str:
            return os.path.normcase(os.path.realpath(str(p)))

        resolved_link = canonical(link_target)
        return mock.patch(
            "logsentinel.integrity.is_link_or_junction",
            side_effect=lambda p: canonical(p) == resolved_link,
        )

    def test_root_check_marks_descendants_of_replaced_dir_as_error(self) -> None:
        fake_scan = ScanResult(
            target=self.logs_dir.resolve(),
            root=self.logs_dir.resolve(),
            is_single_file=False,
            files=[self.logs_dir.resolve() / "top.log", self.other_dir.resolve() / "c.log"],
            skipped_symlinks=[self.sub_dir],
        )
        with mock.patch("logsentinel.integrity.scan_target", return_value=fake_scan):
            report = check_integrity(self.store, self.logs_dir)

        by_path = {r.rel_path: r.status for r in report.results}
        self.assertEqual(by_path["top.log"], STATUS_OK)
        self.assertEqual(by_path["other/c.log"], STATUS_OK)
        self.assertEqual(by_path["sub/a.log"], STATUS_ERROR)
        self.assertEqual(by_path["sub/nested/b.log"], STATUS_ERROR)
        self.assertTrue(report.has_discrepancies)

    def test_replaced_dir_check_reports_error_for_all_descendants_without_traversal(self) -> None:
        with (
            self._mock_link_at(self.sub_dir),
            mock.patch("logsentinel.integrity.scan_target", side_effect=AssertionError("Must not scan")),
            mock.patch("logsentinel.integrity.hash_file", side_effect=AssertionError("Must not hash")),
        ):
            code, out, err = _run_cli(
                ["--state-dir", str(self.state_dir), "check", str(self.sub_dir)]
            )
            report = check_integrity(self.store, self.sub_dir)

        self.assertEqual(code, EXIT_DISCREPANCY)
        self.assertIn("[ERROR]", out)
        self.assertNotIn("SECURITY ALERT", err)
        by_path = {r.rel_path: r.status for r in report.results}
        self.assertEqual(by_path, {"sub/a.log": STATUS_ERROR, "sub/nested/b.log": STATUS_ERROR})

    def test_nested_dir_and_file_checks_under_replaced_ancestor_report_error(self) -> None:
        with (
            self._mock_link_at(self.sub_dir),
            mock.patch("logsentinel.integrity.scan_target", side_effect=AssertionError("Must not scan")),
            mock.patch("logsentinel.integrity.hash_file", side_effect=AssertionError("Must not hash")),
        ):
            r_nested = check_integrity(self.store, self.nested_dir)
            r_file = check_integrity(self.store, self.sub_dir / "a.log")

        self.assertEqual({r.rel_path: r.status for r in r_nested.results}, {"sub/nested/b.log": STATUS_ERROR})
        self.assertEqual({r.rel_path: r.status for r in r_file.results}, {"sub/a.log": STATUS_ERROR})
        self.assertIn("sub", r_file.results[0].detail)

    def test_replaced_root_dir_reports_error_for_all_entries(self) -> None:
        with (
            self._mock_link_at(self.logs_dir),
            mock.patch("logsentinel.integrity.scan_target", side_effect=AssertionError("Must not scan")),
            mock.patch("logsentinel.integrity.hash_file", side_effect=AssertionError("Must not hash")),
        ):
            report = check_integrity(self.store, self.logs_dir)

        by_path = {r.rel_path: r.status for r in report.results}
        self.assertEqual(
            by_path,
            {
                "top.log": STATUS_ERROR,
                "sub/a.log": STATUS_ERROR,
                "sub/nested/b.log": STATUS_ERROR,
                "other/c.log": STATUS_ERROR,
            },
        )

    def test_unrelated_outside_root_path_still_rejected(self) -> None:
        with self.assertRaises(ValueError):
            check_integrity(self.store, self.outside_dir / "a.log")
        with self.assertRaises(ValueError):
            check_integrity(self.store, self.outside_dir)

    def test_real_directory_symlinks_external_internal_and_broken(self) -> None:
        import shutil

        shutil.rmtree(self.sub_dir)
        try:
            self.sub_dir.symlink_to(self.outside_dir, target_is_directory=True)
        except OSError:
            self.skipTest("OS/user does not permit creating directory symlinks")

        # External, internal, and broken directory symlinks
        for target in (self.outside_dir, self.other_dir, self.tmp_dir / "nonexistent_dir"):
            if self.sub_dir.is_symlink():
                self.sub_dir.unlink()
            self.sub_dir.symlink_to(target, target_is_directory=True)
            for check_path, expected_keys in (
                (self.logs_dir, {"sub/a.log", "sub/nested/b.log"}),
                (self.sub_dir, {"sub/a.log", "sub/nested/b.log"}),
                (self.sub_dir / "a.log", {"sub/a.log"}),
            ):
                code, _, _ = _run_cli(
                    ["--state-dir", str(self.state_dir), "check", str(check_path)]
                )
                self.assertEqual(code, EXIT_DISCREPANCY)
                report = check_integrity(self.store, check_path)
                by_path = {r.rel_path: r.status for r in report.results}
                for key in expected_keys:
                    self.assertEqual(by_path[key], STATUS_ERROR)

    def test_real_root_dir_replaced_with_symlink(self) -> None:
        import shutil

        backup_root = self.tmp_dir / "logs_backup"
        shutil.move(str(self.logs_dir), str(backup_root))
        try:
            self.logs_dir.symlink_to(self.outside_dir, target_is_directory=True)
        except OSError:
            shutil.move(str(backup_root), str(self.logs_dir))
            self.skipTest("OS/user does not permit creating root directory symlinks")
        try:
            for check_path, expected_keys in (
                (self.logs_dir, {"top.log", "sub/a.log", "sub/nested/b.log", "other/c.log"}),
                (self.sub_dir, {"sub/a.log", "sub/nested/b.log"}),
                (self.sub_dir / "a.log", {"sub/a.log"}),
            ):
                with (
                    mock.patch("logsentinel.integrity.scan_target", side_effect=AssertionError("Must not scan")),
                    mock.patch("logsentinel.integrity.hash_file", side_effect=AssertionError("Must not hash")),
                ):
                    code, _, _ = _run_cli(
                        ["--state-dir", str(self.state_dir), "check", str(check_path)]
                    )
                    report = check_integrity(self.store, check_path)
                self.assertEqual(code, EXIT_DISCREPANCY)
                by_path = {r.rel_path: r.status for r in report.results}
                self.assertEqual(set(by_path.keys()), expected_keys)
                self.assertTrue(all(v == STATUS_ERROR for v in by_path.values()))
        finally:
            if self.logs_dir.is_symlink():
                self.logs_dir.unlink()
            if backup_root.exists() and not self.logs_dir.exists():
                shutil.move(str(backup_root), str(self.logs_dir))

    @unittest.skipUnless(os.name == "nt", "Windows NTFS junction test")
    def test_real_windows_junction_replacing_ancestor_dir(self) -> None:
        import shutil

        backup_sub = self.tmp_dir / "sub_backup"
        shutil.move(str(self.sub_dir), str(backup_sub))
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(self.sub_dir), str(self.outside_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            shutil.move(str(backup_sub), str(self.sub_dir))
            self.skipTest(f"Could not create NTFS junction: {proc.stderr.strip()}")
        try:
            for check_path, expected_keys in (
                (self.logs_dir, {"sub/a.log", "sub/nested/b.log"}),
                (self.sub_dir, {"sub/a.log", "sub/nested/b.log"}),
                (self.sub_dir / "a.log", {"sub/a.log"}),
            ):
                code, _, _ = _run_cli(
                    ["--state-dir", str(self.state_dir), "check", str(check_path)]
                )
                self.assertEqual(code, EXIT_DISCREPANCY)
                report = check_integrity(self.store, check_path)
                by_path = {r.rel_path: r.status for r in report.results}
                for key in expected_keys:
                    self.assertEqual(by_path[key], STATUS_ERROR)
        finally:
            subprocess.run(["cmd", "/c", "rmdir", str(self.sub_dir)], capture_output=True, check=False)
            if backup_sub.exists() and not self.sub_dir.exists():
                shutil.move(str(backup_sub), str(self.sub_dir))


if __name__ == "__main__":
    unittest.main()
