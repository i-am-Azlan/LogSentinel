"""Unit tests for integrity checks, append-awareness, rotation, and updates."""

import tempfile
import unittest
from pathlib import Path

from logsentinel.baseline import BaselineExistsError, BaselinePaths, BaselineStore
from logsentinel.integrity import (
    STATUS_APPENDED,
    STATUS_MISSING,
    STATUS_MODIFIED,
    STATUS_NEW,
    STATUS_OK,
    STATUS_ROTATED,
    check_integrity,
    init_baseline,
    reinit_baseline,
    update_baseline,
)
from logsentinel.reporting import format_terminal_report


class TestIntegrity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.logs_dir = self.tmp_dir / "logs"
        self.logs_dir.mkdir()
        self.state_dir = self.tmp_dir / ".logsentinel"
        self.store = BaselineStore(BaselinePaths.resolve(state_dir=self.state_dir))

        (self.logs_dir / "system.log").write_text("sys start\n", encoding="utf-8")
        (self.logs_dir / "auth.log").write_text("login ok\n", encoding="utf-8")
        (self.logs_dir / "security.log").write_text("firewall up\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_init_prevents_double_init(self) -> None:
        init_baseline(self.store, self.logs_dir)
        with self.assertRaises(BaselineExistsError):
            init_baseline(self.store, self.logs_dir)

    def test_detects_ok_modified_missing_new(self) -> None:
        init_baseline(self.store, self.logs_dir)

        (self.logs_dir / "auth.log").write_text("login tampered\n", encoding="utf-8")
        (self.logs_dir / "security.log").unlink()
        (self.logs_dir / "application.log").write_text("new app\n", encoding="utf-8")

        report = check_integrity(self.store, self.logs_dir)
        by_path = {r.rel_path: r.status for r in report.results}

        self.assertEqual(by_path["system.log"], STATUS_OK)
        self.assertEqual(by_path["auth.log"], STATUS_MODIFIED)
        self.assertEqual(by_path["security.log"], STATUS_MISSING)
        self.assertEqual(by_path["application.log"], STATUS_NEW)
        self.assertTrue(report.has_discrepancies)
        self.assertEqual(report.files_checked, 3)

        text = format_terminal_report(report)
        self.assertIn("LogSentinel Integrity Report", text)
        self.assertIn("DISCREPANCIES FOUND", text)

    def test_single_file_check(self) -> None:
        init_baseline(self.store, self.logs_dir)
        (self.logs_dir / "auth.log").write_text("changed\n", encoding="utf-8")

        report = check_integrity(self.store, self.logs_dir / "auth.log")
        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].status, STATUS_MODIFIED)
        self.assertEqual(report.results[0].rel_path, "auth.log")

    def test_append_aware_allows_growth_only(self) -> None:
        init_baseline(self.store, self.logs_dir)
        auth = self.logs_dir / "auth.log"
        auth.write_text("login ok\nsecond login\n", encoding="utf-8")

        strict = check_integrity(self.store, auth, append_aware=False)
        self.assertEqual(strict.results[0].status, STATUS_MODIFIED)

        appended = check_integrity(self.store, auth, append_aware=True)
        self.assertEqual(appended.results[0].status, STATUS_APPENDED)
        self.assertFalse(appended.has_discrepancies)

        # In-place alteration must still fail even with append-aware mode
        auth.write_text("LOGIN OK\nsecond login\n", encoding="utf-8")
        altered = check_integrity(self.store, auth, append_aware=True)
        self.assertEqual(altered.results[0].status, STATUS_MODIFIED)
        self.assertTrue(altered.has_discrepancies)

    def test_rotation_detection(self) -> None:
        init_baseline(self.store, self.logs_dir)
        auth = self.logs_dir / "auth.log"
        rotated = self.logs_dir / "auth.log.1"
        rotated.write_text(auth.read_text(encoding="utf-8"), encoding="utf-8")
        auth.write_text("new rotation\n", encoding="utf-8")

        report = check_integrity(self.store, self.logs_dir, detect_rotation=True)
        by_path = {r.rel_path: r for r in report.results}

        self.assertEqual(by_path["auth.log"].status, STATUS_ROTATED)
        self.assertEqual(by_path["auth.log"].rotated_to, "auth.log.1")
        self.assertNotIn("auth.log.1", by_path)
        self.assertFalse(report.has_discrepancies)

    def test_update_and_reinit(self) -> None:
        init_baseline(self.store, self.logs_dir)
        auth = self.logs_dir / "auth.log"
        auth.write_text("updated auth\n", encoding="utf-8")

        _, stats, _ = update_baseline(self.store, auth)
        self.assertEqual(stats["updated"], 1)

        report = check_integrity(self.store, self.logs_dir)
        self.assertFalse(report.has_discrepancies)

        old_manifest, _ = reinit_baseline(self.store, self.logs_dir)
        old_key_id = old_manifest["key_id"]
        new_manifest, _ = reinit_baseline(self.store, self.logs_dir)
        new_key_id = new_manifest["key_id"]
        self.assertNotEqual(old_key_id, new_key_id)
        self.assertTrue(self.store.paths.key_path_for(old_key_id).is_file())
        self.assertTrue(self.store.paths.key_path_for(new_key_id).is_file())


if __name__ == "__main__":
    unittest.main()
