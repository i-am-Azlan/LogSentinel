"""Regression tests for root containment, fail-closed ops, key permissions, and junctions."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from logsentinel.baseline import (
    BaselinePaths,
    BaselineStore,
    BaselineTamperedError,
    compute_manifest_hmac,
)
from logsentinel.cli import EXIT_INCOMPLETE, main
from logsentinel.integrity import (
    IncompleteOperationError,
    check_integrity,
    init_baseline,
    reinit_baseline,
    update_baseline,
)
from logsentinel.scanner import ScanError, ScanResult, scan_target


class TestAuditFixes(unittest.TestCase):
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

        (self.logs_dir / "system.log").write_text("sys\n", encoding="utf-8")
        (self.logs_dir / "auth.log").write_text("auth\n", encoding="utf-8")
        (self.outside_dir / "secret.log").write_text("outside\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_outside_root_check_update_and_removal_rejected(self) -> None:
        init_baseline(self.store, self.logs_dir)
        outside_file = self.outside_dir / "secret.log"
        outside_missing = self.outside_dir / "gone.log"

        with self.assertRaises(ValueError):
            check_integrity(self.store, outside_file)
        with self.assertRaises(ValueError):
            check_integrity(self.store, outside_missing)
        with self.assertRaises(ValueError):
            update_baseline(self.store, outside_file)
        with self.assertRaises(ValueError):
            update_baseline(self.store, outside_missing)
        with self.assertRaises(ValueError):
            update_baseline(self.store, self.outside_dir)

    def test_manifest_entry_path_validation_rejects_traversal_and_absolute(self) -> None:
        saved, _ = init_baseline(self.store, self.logs_dir)
        key_path = self.paths.key_path_for(saved["key_id"])
        secret_bytes = bytes.fromhex(key_path.read_text(encoding="utf-8").strip())

        bad_keys = [
            "../outside.log",
            "sub/../../outside.log",
            "/etc/passwd",
            "C:/Windows/win.ini",
            "sub\\auth.log",
            ".",
            "",
        ]
        for bad_key in bad_keys:
            manifest = {
                "version": 1,
                "key_id": saved["key_id"],
                "root": str(self.logs_dir.resolve()),
                "entries": {bad_key: {"sha256": "abc", "size": 1}},
            }
            manifest["hmac"] = compute_manifest_hmac(manifest, secret_bytes)
            self.paths.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.subTest(bad_key=bad_key):
                with self.assertRaises(BaselineTamperedError):
                    self.store.load()

    def test_incomplete_enumeration_fails_closed_on_init_and_update(self) -> None:
        bad_scan = ScanResult(
            target=self.logs_dir.resolve(),
            root=self.logs_dir.resolve(),
            is_single_file=False,
            files=[self.logs_dir.resolve() / "system.log"],
            errors=[ScanError(path=self.logs_dir / "restricted", reason="Permission denied")],
        )

        # Init must NOT commit a manifest
        with mock.patch("logsentinel.integrity.scan_target", return_value=bad_scan):
            with self.assertRaises(IncompleteOperationError) as ctx:
                init_baseline(self.store, self.logs_dir)
            self.assertFalse(ctx.exception.committed)
        self.assertFalse(self.paths.manifest_path.exists())
        init_audit = self.store.read_audit(limit=5)
        self.assertEqual(init_audit[-1]["event"], "init_incomplete")
        self.assertFalse(init_audit[-1]["details"]["committed"])

        # Real init succeeds
        init_baseline(self.store, self.logs_dir)

        # Update with incomplete scan must NOT remove auth.log or commit
        with mock.patch("logsentinel.integrity.scan_target", return_value=bad_scan):
            with self.assertRaises(IncompleteOperationError):
                update_baseline(self.store, self.logs_dir)

        manifest = self.store.load()
        self.assertEqual(set(manifest["entries"].keys()), {"system.log", "auth.log"})
        upd_audit = self.store.read_audit(limit=5)
        self.assertEqual(upd_audit[-1]["event"], "update_incomplete")
        self.assertFalse(upd_audit[-1]["details"]["committed"])

    def test_individual_hashing_failure_fails_closed_on_reinit_and_cli(self) -> None:
        initial, _ = init_baseline(self.store, self.logs_dir)
        old_key_id = initial["key_id"]

        with mock.patch(
            "logsentinel.integrity.hash_file",
            side_effect=PermissionError("Access denied while hashing"),
        ):
            with self.assertRaises(IncompleteOperationError):
                reinit_baseline(self.store, self.logs_dir)

        # Key was NOT rotated and old manifest remains intact
        self.assertEqual(self.store.load()["key_id"], old_key_id)

        # CLI returns dedicated EXIT_INCOMPLETE exit code
        with mock.patch(
            "logsentinel.integrity.hash_file",
            side_effect=PermissionError("Access denied while hashing"),
        ):
            code = main(
                [
                    "--state-dir",
                    str(self.state_dir),
                    "update",
                    str(self.logs_dir / "auth.log"),
                    "--yes",
                ]
            )
        self.assertEqual(code, EXIT_INCOMPLETE)

    def test_inaccessible_lstat_does_not_treat_file_as_deleted(self) -> None:
        init_baseline(self.store, self.logs_dir)
        auth = self.logs_dir / "auth.log"

        with mock.patch("logsentinel.integrity.os.lstat", side_effect=PermissionError("Denied")):
            with self.assertRaises(IncompleteOperationError):
                update_baseline(self.store, auth)

        self.assertIn("auth.log", self.store.load()["entries"])

    def test_permission_restriction_failure_reported_visibly(self) -> None:
        with mock.patch("logsentinel.security.restrict_permissions", return_value=False):
            _, warnings = init_baseline(self.store, self.logs_dir)
        self.assertTrue(any("Failed to restrict permissions" in w for w in warnings))

    def test_external_secret_file_enumerates_only_owned_versioned_keys(self) -> None:
        ext_dir = self.tmp_dir / "ext_secrets"
        ext_dir.mkdir()
        unrelated = ext_dir / "unrelated.txt"
        unrelated.write_text("keep me\n", encoding="utf-8")

        custom_secret = ext_dir / "prod.key"
        paths = BaselinePaths.resolve(state_dir=self.state_dir, secret_file=custom_secret)
        store = BaselineStore(paths)

        m1, _ = init_baseline(store, self.logs_dir)
        m2, _ = reinit_baseline(store, self.logs_dir)

        key_files = paths.iter_key_files()
        expected = {
            paths.key_path_for(m1["key_id"]).resolve(),
            paths.key_path_for(m2["key_id"]).resolve(),
        }
        self.assertEqual({p.resolve() for p in key_files}, expected)
        self.assertNotIn(unrelated.resolve(), {p.resolve() for p in key_files})
        self.assertTrue(unrelated.is_file())

        # Verify permission_warnings inspects every enumerated versioned key
        with mock.patch(
            "logsentinel.baseline.check_permissions_warning",
            side_effect=lambda p: f"open:{Path(p).name}",
        ):
            warnings = store.permission_warnings()
        for kf in expected:
            self.assertIn(f"open:{kf.name}", warnings)
        self.assertNotIn("open:unrelated.txt", warnings)

    @unittest.skipUnless(os.name == "nt", "Windows NTFS junction test")
    def test_windows_junction_skipped_by_default(self) -> None:
        junction_path = self.logs_dir / "outside_link"
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction_path), str(self.outside_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            self.skipTest(f"Could not create NTFS junction: {proc.stderr.strip()}")

        try:
            scan = scan_target(self.logs_dir, follow_symlinks=False)
            self.assertIn(junction_path.name, [p.name for p in scan.skipped_symlinks])
            self.assertFalse(any(p.name == "secret.log" for p in scan.files))

            init_baseline(self.store, self.logs_dir, follow_symlinks=False)
            with self.assertRaises(ValueError):
                check_integrity(self.store, junction_path / "secret.log")
        finally:
            subprocess.run(
                ["cmd", "/c", "rmdir", str(junction_path)],
                capture_output=True,
                check=False,
            )

    @unittest.skipUnless(os.name == "nt", "Windows cross-drive path test")
    def test_cross_drive_path_rejected(self) -> None:
        init_baseline(self.store, self.logs_dir)
        other_drive = Path("C:/Windows/win.ini")
        if other_drive.drive.lower() == self.logs_dir.resolve().drive.lower():
            self.skipTest("No distinct drive letter available for cross-drive test")
        with self.assertRaises(ValueError):
            check_integrity(self.store, other_drive)


if __name__ == "__main__":
    unittest.main()
