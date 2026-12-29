"""Regression tests for lexical manifest validation and symlink/junction replacements."""

import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from logsentinel.baseline import (
    BaselinePaths,
    BaselineStore,
    BaselineTamperedError,
    compute_manifest_hmac,
)
from logsentinel.cli import EXIT_DISCREPANCY, EXIT_TAMPERED, main
from logsentinel.integrity import STATUS_ERROR, STATUS_MISSING, STATUS_OK, check_integrity, init_baseline
from logsentinel.scanner import ScanResult


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
        code = main(args)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestSymlinkDefects(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.logs_dir = self.tmp_dir / "logs"
        self.logs_dir.mkdir()
        self.outside_dir = self.tmp_dir / "outside"
        self.outside_dir.mkdir()
        self.state_dir = self.tmp_dir / "state"
        self.paths = BaselinePaths.resolve(state_dir=self.state_dir)
        self.store = BaselineStore(self.paths)

        self.a_log = self.logs_dir / "a.log"
        self.b_log = self.logs_dir / "b.log"
        self.ext_log = self.outside_dir / "secret.log"
        self.a_log.write_text("alpha content\n", encoding="utf-8")
        self.b_log.write_text("beta content\n", encoding="utf-8")
        self.ext_log.write_text("external secret\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_manifest_load_does_not_resolve_live_filesystem_entries(self) -> None:
        """Loading an authentic manifest must never call Path.resolve on entry paths."""
        init_baseline(self.store, self.logs_dir)

        real_resolve = Path.resolve
        entry_resolved: list[str] = []

        def tracking_resolve(self_path: Path, strict: bool = False):
            if self_path.name == "a.log":
                entry_resolved.append(str(self_path))
            return real_resolve(self_path, strict=strict)

        with mock.patch.object(Path, "resolve", tracking_resolve):
            loaded = self.store.load()

        self.assertIn("a.log", loaded["entries"])
        self.assertEqual(entry_resolved, [])

    def test_lexical_link_key_never_follows_final_component(self) -> None:
        """Even if a.log points outside root, _lexical_link_key returns 'a.log'."""
        from logsentinel.integrity import _lexical_link_key

        real_resolve = Path.resolve

        def poison_leaf_resolve(self_path: Path, strict: bool = False):
            # Simulate a.log resolving outside root if final component is followed
            if self_path.name == "a.log":
                return self.ext_log
            return real_resolve(self_path, strict=strict)

        with mock.patch.object(Path, "resolve", poison_leaf_resolve):
            key = _lexical_link_key(self.a_log, self.logs_dir)

        self.assertEqual(key, "a.log")

    def test_single_file_external_symlink_reports_error_exit_1_without_hashing(self) -> None:
        init_baseline(self.store, self.logs_dir)

        with (
            mock.patch("logsentinel.integrity.is_link_or_junction", return_value=True),
            mock.patch("logsentinel.integrity.hash_file", side_effect=AssertionError("Must not hash")),
        ):
            code, out, err = _run_cli(
                ["--state-dir", str(self.state_dir), "check", str(self.a_log)]
            )
            report = check_integrity(self.store, self.a_log)

        self.assertEqual(code, EXIT_DISCREPANCY)
        self.assertIn("[ERROR]", out)
        self.assertNotIn("SECURITY ALERT", err)
        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].rel_path, "a.log")
        self.assertEqual(report.results[0].status, STATUS_ERROR)

    def test_directory_check_symlink_replacement_reports_error_not_missing(self) -> None:
        init_baseline(self.store, self.logs_dir)

        # Simulate directory scan discovering a.log as a skipped symlink (external, internal, or broken)
        fake_scan = ScanResult(
            target=self.logs_dir.resolve(),
            root=self.logs_dir.resolve(),
            is_single_file=False,
            files=[self.b_log.resolve()],
            skipped_symlinks=[self.a_log],
        )

        with mock.patch("logsentinel.integrity.scan_target", return_value=fake_scan):
            code, out, err = _run_cli(
                ["--state-dir", str(self.state_dir), "check", str(self.logs_dir)]
            )
            report = check_integrity(self.store, self.logs_dir)

        self.assertEqual(code, EXIT_DISCREPANCY)
        self.assertIn("[ERROR]", out)
        self.assertNotIn("SECURITY ALERT", err)
        by_path = {r.rel_path: r.status for r in report.results}
        self.assertEqual(by_path["a.log"], STATUS_ERROR)
        self.assertEqual(by_path["b.log"], STATUS_OK)

    def test_real_symlinks_external_internal_and_broken(self) -> None:
        """Runs against real OS symlinks when the environment permits symlink creation."""
        init_baseline(self.store, self.logs_dir)
        self.a_log.unlink()
        try:
            self.a_log.symlink_to(self.ext_log)
        except OSError:
            self.skipTest("OS/user does not permit creating symlinks")

        # External symlink: single-file and directory checks both report ERROR & exit 1
        code_single, _, _ = _run_cli(
            ["--state-dir", str(self.state_dir), "check", str(self.a_log)]
        )
        self.assertEqual(code_single, EXIT_DISCREPANCY)
        r_dir = check_integrity(self.store, self.logs_dir)
        by_path = {r.rel_path: r.status for r in r_dir.results}
        self.assertEqual(by_path["a.log"], STATUS_ERROR)
        self.assertEqual(by_path["b.log"], STATUS_OK)

        # Internal symlink to b.log: single-file and directory checks both report ERROR & exit 1
        self.a_log.unlink()
        self.a_log.symlink_to(self.b_log)
        code_int, _, _ = _run_cli(
            ["--state-dir", str(self.state_dir), "check", str(self.a_log)]
        )
        self.assertEqual(code_int, EXIT_DISCREPANCY)
        r_int = check_integrity(self.store, self.logs_dir)
        self.assertEqual({r.rel_path: r.status for r in r_int.results}["a.log"], STATUS_ERROR)

        # Broken symlink: single-file and directory checks both report ERROR & exit 1
        self.a_log.unlink()
        self.a_log.symlink_to(self.logs_dir / "does_not_exist.log")
        code_brk, _, _ = _run_cli(
            ["--state-dir", str(self.state_dir), "check", str(self.a_log)]
        )
        self.assertEqual(code_brk, EXIT_DISCREPANCY)
        r_brk = check_integrity(self.store, self.logs_dir)
        self.assertEqual({r.rel_path: r.status for r in r_brk.results}["a.log"], STATUS_ERROR)

    @unittest.skipUnless(os.name == "nt", "Windows NTFS junction test")
    def test_real_windows_junction_replacing_monitored_entry(self) -> None:
        init_baseline(self.store, self.logs_dir)
        self.a_log.unlink()
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(self.a_log), str(self.outside_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            self.skipTest(f"Could not create NTFS junction: {proc.stderr.strip()}")
        try:
            code_single, _, _ = _run_cli(
                ["--state-dir", str(self.state_dir), "check", str(self.a_log)]
            )
            self.assertEqual(code_single, EXIT_DISCREPANCY)
            r_dir = check_integrity(self.store, self.logs_dir)
            self.assertEqual({r.rel_path: r.status for r in r_dir.results}["a.log"], STATUS_ERROR)
        finally:
            subprocess.run(["cmd", "/c", "rmdir", str(self.a_log)], capture_output=True, check=False)

    def test_deleted_file_still_reports_missing_exit_1(self) -> None:
        init_baseline(self.store, self.logs_dir)
        self.a_log.unlink()
        code, out, _ = _run_cli(
            ["--state-dir", str(self.state_dir), "check", str(self.logs_dir)]
        )
        self.assertEqual(code, EXIT_DISCREPANCY)
        self.assertIn("[MISSING]", out)
        r = check_integrity(self.store, self.logs_dir)
        self.assertEqual({x.rel_path: x.status for x in r.results}["a.log"], STATUS_MISSING)

    def test_malformed_manifest_path_produces_exit_2(self) -> None:
        saved, _ = init_baseline(self.store, self.logs_dir)
        key_path = self.paths.key_path_for(saved["key_id"])
        secret_bytes = bytes.fromhex(key_path.read_text(encoding="utf-8").strip())
        bad_manifest = {
            "version": 1,
            "key_id": saved["key_id"],
            "root": str(self.logs_dir.resolve()),
            "entries": {"../escape.log": {"sha256": "abc", "size": 1}},
        }
        bad_manifest["hmac"] = compute_manifest_hmac(bad_manifest, secret_bytes)
        self.paths.manifest_path.write_text(json.dumps(bad_manifest), encoding="utf-8")

        code, _, err = _run_cli(
            ["--state-dir", str(self.state_dir), "check", str(self.logs_dir)]
        )
        self.assertEqual(code, EXIT_TAMPERED)
        self.assertIn("SECURITY ALERT", err)


if __name__ == "__main__":
    unittest.main()
