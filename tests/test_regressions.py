"""Regression tests for versioned key rotation, locking, exclusions, and rotation."""

import concurrent.futures
import json
import os
import secrets
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from logsentinel.baseline import (
    BaselinePaths,
    BaselineStore,
    BaselineTamperedError,
    compute_manifest_hmac,
)
from logsentinel.cli import EXIT_ERROR, main
from logsentinel.hashing import FileChangedDuringHashError, hash_prefix
from logsentinel.integrity import (
    STATUS_APPENDED,
    STATUS_MISSING,
    STATUS_MODIFIED,
    STATUS_NEW,
    STATUS_ROTATED,
    check_integrity,
    init_baseline,
    reinit_baseline,
    update_baseline,
)


class TestRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.logs_dir = self.tmp_dir / "logs"
        self.logs_dir.mkdir()
        self.state_dir = self.tmp_dir / "state"
        self.paths = BaselinePaths.resolve(state_dir=self.state_dir)
        self.store = BaselineStore(self.paths)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_interrupted_secret_rotation_preserves_authoritative_old_manifest(self) -> None:
        log = self.logs_dir / "app.log"
        log.write_text("initial\n", encoding="utf-8")
        old_manifest, _ = init_baseline(self.store, self.logs_dir)
        old_key_id = old_manifest["key_id"]
        old_manifest_text = self.paths.manifest_path.read_text(encoding="utf-8")

        real_replace = os.replace

        def fail_on_manifest_commit(src, dst):
            if Path(dst).resolve() == self.paths.manifest_path.resolve():
                raise OSError("Simulated crash right before manifest commit")
            return real_replace(src, dst)

        with mock.patch("logsentinel.security.os.replace", side_effect=fail_on_manifest_commit):
            with self.assertRaises(OSError):
                reinit_baseline(self.store, self.logs_dir)

        # Authoritative manifest.json and its key remain completely intact and valid
        self.assertEqual(self.paths.manifest_path.read_text(encoding="utf-8"), old_manifest_text)
        self.assertTrue(self.paths.key_path_for(old_key_id).is_file())
        loaded = self.store.load()
        self.assertEqual(loaded["key_id"], old_key_id)
        report = check_integrity(self.store, self.logs_dir)
        self.assertFalse(report.has_discrepancies)

    def test_old_key_recovery_after_rotation(self) -> None:
        log = self.logs_dir / "app.log"
        log.write_text("v1\n", encoding="utf-8")
        m1, _ = init_baseline(self.store, self.logs_dir)
        m1_backup = self.paths.manifest_path.read_text(encoding="utf-8")

        log.write_text("v2\n", encoding="utf-8")
        m2, _ = reinit_baseline(self.store, self.logs_dir)
        self.assertNotEqual(m1["key_id"], m2["key_id"])

        # Previous key is preserved alongside the new key
        self.assertTrue(self.paths.key_path_for(m1["key_id"]).is_file())
        self.assertTrue(self.paths.key_path_for(m2["key_id"]).is_file())

        # Restoring the old manifest verifies cleanly with its preserved key
        self.paths.manifest_path.write_text(m1_backup, encoding="utf-8")
        restored = self.store.load()
        self.assertEqual(restored["key_id"], m1["key_id"])

    def test_legacy_manifest_without_key_id_verifies_with_secret_key(self) -> None:
        legacy_secret = secrets.token_bytes(32)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.paths.secret_path.write_text(legacy_secret.hex(), encoding="utf-8")

        legacy_manifest = {
            "version": 1,
            "created_at": "2026-12-29T00:00:00+00:00",
            "updated_at": "2026-12-29T00:00:00+00:00",
            "root": str(self.logs_dir.resolve()),
            "entries": {"sys.log": {"sha256": "abc123", "size": 3}},
        }
        legacy_manifest["hmac"] = compute_manifest_hmac(legacy_manifest, legacy_secret)
        self.paths.manifest_path.write_text(json.dumps(legacy_manifest), encoding="utf-8")

        loaded = self.store.load()
        self.assertNotIn("key_id", loaded)
        self.assertEqual(loaded["entries"]["sys.log"]["sha256"], "abc123")

    def test_invalid_key_id_path_traversal_rejected(self) -> None:
        (self.logs_dir / "a.log").write_text("ok\n", encoding="utf-8")
        init_baseline(self.store, self.logs_dir)
        data = json.loads(self.paths.manifest_path.read_text(encoding="utf-8"))
        data["key_id"] = "../../evil"
        self.paths.manifest_path.write_text(json.dumps(data), encoding="utf-8")

        with self.assertRaises(BaselineTamperedError):
            self.store.load()

    def test_concurrent_verification_during_rotation(self) -> None:
        log = self.logs_dir / "service.log"
        log.write_text("steady log line\n", encoding="utf-8")
        init_baseline(self.store, self.logs_dir)

        stop_event = threading.Event()
        errors: list[Exception] = []
        checks_completed = 0
        count_lock = threading.Lock()

        def reader() -> None:
            nonlocal checks_completed
            local_store = BaselineStore(BaselinePaths.resolve(state_dir=self.state_dir))
            while not stop_event.is_set():
                try:
                    report = check_integrity(local_store, self.logs_dir)
                    if report.has_discrepancies:
                        errors.append(AssertionError(f"Unexpected discrepancy: {report.results}"))
                    with count_lock:
                        checks_completed += 1
                except Exception as exc:
                    errors.append(exc)
                    return

        def writer() -> None:
            local_store = BaselineStore(BaselinePaths.resolve(state_dir=self.state_dir))
            try:
                for _ in range(8):
                    reinit_baseline(local_store, self.logs_dir)
            except Exception as exc:
                errors.append(exc)
            finally:
                stop_event.set()

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            f_writer = pool.submit(writer)
            f_readers = [pool.submit(reader) for _ in range(3)]
            f_writer.result()
            for f in f_readers:
                f.result()

        self.assertEqual(errors, [])
        self.assertGreater(checks_completed, 0)

    def test_concurrent_updates_do_not_lose_entries(self) -> None:
        initial = self.logs_dir / "base.log"
        initial.write_text("base\n", encoding="utf-8")
        init_baseline(self.store, self.logs_dir)

        files: list[Path] = []
        for i in range(6):
            p = self.logs_dir / f"worker_{i}.log"
            p.write_text(f"payload {i}\n", encoding="utf-8")
            files.append(p)

        def run_update(path: Path) -> None:
            local_store = BaselineStore(BaselinePaths.resolve(state_dir=self.state_dir))
            update_baseline(local_store, path)

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(run_update, p) for p in files]
            for f in futures:
                f.result()

        manifest = self.store.load()
        expected = {"base.log"} | {f"worker_{i}.log" for i in range(6)}
        self.assertEqual(set(manifest["entries"].keys()), expected)

    def test_self_storage_is_excluded_when_scanning_parent(self) -> None:
        inside_state = self.logs_dir / ".logsentinel"
        local_store = BaselineStore(BaselinePaths.resolve(state_dir=inside_state))
        (self.logs_dir / "system.log").write_text("ok\n", encoding="utf-8")

        manifest, _ = init_baseline(local_store, self.logs_dir)
        self.assertEqual(set(manifest["entries"].keys()), {"system.log"})

        report = check_integrity(local_store, self.logs_dir)
        self.assertFalse(report.has_discrepancies)
        self.assertEqual([r.rel_path for r in report.results], ["system.log"])

        with self.assertRaises(ValueError):
            check_integrity(local_store, local_store.paths.key_path_for(manifest["key_id"]))

    def test_append_aware_catches_prefix_edit_and_toctou(self) -> None:
        log = self.logs_dir / "auth.log"
        log.write_text("2026-12-29 ok user=alice\n", encoding="utf-8")
        init_baseline(self.store, self.logs_dir)

        log.write_text("2026-12-29 ok user=alice\n2026-12-29 ok user=bob\n", encoding="utf-8")
        r1 = check_integrity(self.store, log, append_aware=True)
        self.assertEqual(r1.results[0].status, STATUS_APPENDED)
        self.assertFalse(r1.has_discrepancies)

        log.write_text("2026-12-29 ok user=mallory\n2026-12-29 ok user=bob\n", encoding="utf-8")
        r2 = check_integrity(self.store, log, append_aware=True)
        self.assertEqual(r2.results[0].status, STATUS_MODIFIED)
        self.assertTrue(r2.has_discrepancies)

        log.write_text("2026-12-29\n", encoding="utf-8")
        r3 = check_integrity(self.store, log, append_aware=True)
        self.assertEqual(r3.results[0].status, STATUS_MODIFIED)
        self.assertTrue(r3.has_discrepancies)

        with self.assertRaises(FileChangedDuringHashError):
            hash_prefix(log, 5, expected_size=999999)

    def test_same_prefix_malicious_replacement_rejected_as_rotation(self) -> None:
        """A file sharing the first 4 KiB but altered later must NOT pass rotation."""
        auth = self.logs_dir / "auth.log"
        prefix = b"A" * 4096
        tail = b"ORIGINAL_SECRET_AUDIT_TAIL\n" * 100
        original = prefix + tail
        auth.write_bytes(original)
        init_baseline(self.store, self.logs_dir)

        # Same 4 KiB prefix, same total length, tampered byte past 4096
        tampered = prefix + b"TAMPERED_MALICIOUS_PAYLOAD\n" * 100
        self.assertEqual(len(tampered), len(original))
        (self.logs_dir / "auth.log.1").write_bytes(tampered)
        auth.write_bytes(b"new active log\n")

        report = check_integrity(self.store, self.logs_dir, detect_rotation=True)
        by_path = {r.rel_path: r.status for r in report.results}
        self.assertEqual(by_path["auth.log"], STATUS_MODIFIED)
        self.assertEqual(by_path["auth.log.1"], STATUS_NEW)
        self.assertTrue(report.has_discrepancies)

    def test_rotation_rejects_unrelated_filename_and_truncated_archive(self) -> None:
        auth = self.logs_dir / "auth.log"
        content = "header line\nsecond line\n" * 20
        auth.write_text(content, encoding="utf-8")
        init_baseline(self.store, self.logs_dir)

        (self.logs_dir / "evil_copy.log").write_text(content, encoding="utf-8")
        auth.unlink()
        report = check_integrity(self.store, self.logs_dir, detect_rotation=True)
        by_path = {r.rel_path: r.status for r in report.results}
        self.assertEqual(by_path["auth.log"], STATUS_MISSING)
        self.assertEqual(by_path["evil_copy.log"], STATUS_NEW)
        self.assertTrue(report.has_discrepancies)

        (self.logs_dir / "evil_copy.log").unlink()
        (self.logs_dir / "auth.log.1").write_text("header line\n", encoding="utf-8")
        report_trunc = check_integrity(self.store, self.logs_dir, detect_rotation=True)
        by_path_trunc = {r.rel_path: r.status for r in report_trunc.results}
        self.assertEqual(by_path_trunc["auth.log"], STATUS_MISSING)
        self.assertEqual(by_path_trunc["auth.log.1"], STATUS_NEW)
        self.assertTrue(report_trunc.has_discrepancies)

        # Full exact baseline content + valid rotated name -> ROTATED
        (self.logs_dir / "auth.log.1").write_text(content + "post-baseline line\n", encoding="utf-8")
        auth.write_text("new rotated log\n", encoding="utf-8")
        report_ok = check_integrity(self.store, self.logs_dir, detect_rotation=True)
        by_path_ok = {r.rel_path: r for r in report_ok.results}
        self.assertEqual(by_path_ok["auth.log"].status, STATUS_ROTATED)
        self.assertEqual(by_path_ok["auth.log"].rotated_to, "auth.log.1")
        self.assertFalse(report_ok.has_discrepancies)

    def test_rotation_matches_dated_stem_pattern(self) -> None:
        auth = self.logs_dir / "auth.log"
        content = "entry one\nentry two\n"
        auth.write_text(content, encoding="utf-8")
        init_baseline(self.store, self.logs_dir)

        (self.logs_dir / "auth.2026-12-29.log").write_text(content, encoding="utf-8")
        auth.write_text("fresh\n", encoding="utf-8")

        report = check_integrity(self.store, self.logs_dir, detect_rotation=True)
        self.assertEqual(report.results[0].status, STATUS_ROTATED)
        self.assertEqual(report.results[0].rotated_to, "auth.2026-12-29.log")
        self.assertFalse(report.has_discrepancies)

    def test_schema_validation_rejects_invalid_manifest_even_with_valid_hmac(self) -> None:
        (self.logs_dir / "a.log").write_text("ok\n", encoding="utf-8")
        saved, _ = init_baseline(self.store, self.logs_dir)
        key_path = self.paths.key_path_for(saved["key_id"])
        secret_bytes = bytes.fromhex(key_path.read_text(encoding="utf-8").strip())

        bad_manifest = {
            "version": 99,
            "key_id": saved["key_id"],
            "root": str(self.logs_dir),
            "entries": {},
        }
        bad_manifest["hmac"] = compute_manifest_hmac(bad_manifest, secret_bytes)
        self.paths.manifest_path.write_text(json.dumps(bad_manifest), encoding="utf-8")

        with self.assertRaises(BaselineTamperedError):
            self.store.load()

    def test_watch_rejects_negative_iterations(self) -> None:
        code = main(
            [
                "--state-dir",
                str(self.state_dir),
                "watch",
                str(self.logs_dir),
                "--iterations",
                "-1",
            ]
        )
        self.assertEqual(code, EXIT_ERROR)


if __name__ == "__main__":
    unittest.main()
