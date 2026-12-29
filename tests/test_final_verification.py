"""Final verification regression tests for deletion, symlink replacement, and CLI warnings."""

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from logsentinel.baseline import BaselinePaths, BaselineStore
from logsentinel.cli import EXIT_DISCREPANCY, EXIT_OK, main
from logsentinel.integrity import STATUS_ERROR, STATUS_MISSING, check_integrity, init_baseline


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
        code = main(args)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestFinalVerification(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.logs_dir = self.tmp_dir / "logs"
        self.logs_dir.mkdir()
        self.state_dir = self.tmp_dir / "state"
        self.store = BaselineStore(BaselinePaths.resolve(state_dir=self.state_dir))
        (self.logs_dir / "system.log").write_text("sys\n", encoding="utf-8")
        (self.logs_dir / "auth.log").write_text("auth\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_deleted_baseline_file_reports_missing_exit_1_not_tampered(self) -> None:
        init_baseline(self.store, self.logs_dir)
        deleted = self.logs_dir / "auth.log"
        deleted.unlink()

        # Single-file check
        code, out, err = _run_cli(
            ["--state-dir", str(self.state_dir), "check", str(deleted)]
        )
        self.assertEqual(code, EXIT_DISCREPANCY)
        self.assertIn("[MISSING]", out)
        self.assertNotIn("SECURITY ALERT", err)

        # Directory check
        report = check_integrity(self.store, self.logs_dir)
        by_path = {r.rel_path: r.status for r in report.results}
        self.assertEqual(by_path["auth.log"], STATUS_MISSING)
        self.assertTrue(report.has_discrepancies)

    def test_monitored_file_replaced_with_symlink_or_junction_detected(self) -> None:
        init_baseline(self.store, self.logs_dir)
        auth = self.logs_dir / "auth.log"

        with mock.patch("logsentinel.integrity.is_link_or_junction", return_value=True):
            code, out, _ = _run_cli(
                ["--state-dir", str(self.state_dir), "check", str(auth)]
            )
            report = check_integrity(self.store, auth)

        self.assertEqual(code, EXIT_DISCREPANCY)
        self.assertIn("[ERROR]", out)
        self.assertEqual(report.results[0].status, STATUS_ERROR)
        self.assertIn("symbolic link or junction", report.results[0].detail)
        self.assertTrue(report.has_discrepancies)

    def test_permission_restriction_failure_visible_on_cli_success(self) -> None:
        with mock.patch("logsentinel.security.restrict_permissions", return_value=False):
            code, out, err = _run_cli(
                ["--state-dir", str(self.state_dir), "init", str(self.logs_dir)]
            )
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Baseline initialized", out)
        self.assertIn("Warning: Failed to restrict permissions", err)


if __name__ == "__main__":
    unittest.main()
