"""Unit tests for HMAC-authenticated baseline storage and audit trail."""

import json
import tempfile
import unittest
from pathlib import Path

from logsentinel.baseline import (
    BaselineNotFoundError,
    BaselinePaths,
    BaselineStore,
    BaselineTamperedError,
)


class TestBaseline(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.state_dir = self.tmp_dir / "state"
        self.paths = BaselinePaths.resolve(state_dir=self.state_dir)
        self.store = BaselineStore(paths=self.paths)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_save_and_load_verified(self) -> None:
        entries = {"system.log": {"sha256": "abc", "size": 10}}
        saved = self.store.create_manifest(self.tmp_dir, entries)
        self.assertIn("hmac", saved)
        loaded = self.store.load()
        self.assertEqual(loaded["entries"], entries)

    def test_load_missing_raises_not_found(self) -> None:
        with self.assertRaises(BaselineNotFoundError):
            self.store.load()

    def test_tampered_manifest_detected(self) -> None:
        self.store.create_manifest(self.tmp_dir, {"a.log": {"sha256": "111", "size": 1}})
        data = json.loads(self.paths.manifest_path.read_text(encoding="utf-8"))
        data["entries"]["a.log"]["sha256"] = "222"
        self.paths.manifest_path.write_text(json.dumps(data), encoding="utf-8")

        with self.assertRaises(BaselineTamperedError):
            self.store.load()

        audit = self.store.read_audit(limit=10)
        self.assertTrue(any(r["event"] == "tamper_detected" for r in audit))

    def test_missing_secret_detected(self) -> None:
        saved = self.store.create_manifest(self.tmp_dir, {"a.log": {"sha256": "111", "size": 1}})
        self.paths.key_path_for(saved["key_id"]).unlink()

        with self.assertRaises(BaselineTamperedError):
            self.store.load()

    def test_separate_secret_file(self) -> None:
        secret_path = self.tmp_dir / "secrets" / "my.key"
        paths = BaselinePaths.resolve(state_dir=self.state_dir, secret_file=secret_path)
        store = BaselineStore(paths=paths)
        saved = store.create_manifest(self.tmp_dir, {"a.log": {"sha256": "aaa", "size": 5}})

        versioned_key = paths.key_path_for(saved["key_id"])
        self.assertTrue(versioned_key.is_file())
        self.assertEqual(versioned_key.parent, secret_path.resolve().parent)
        self.assertFalse((self.state_dir / "secret.key").exists())
        self.assertEqual(store.load()["entries"]["a.log"]["sha256"], "aaa")

    def test_audit_append_and_limit(self) -> None:
        for i in range(5):
            self.store.append_audit("check", target=f"file{i}.log", details={"i": i})
        recent = self.store.read_audit(limit=2)
        self.assertEqual(len(recent), 2)
        self.assertEqual(recent[0]["details"]["i"], 3)
        self.assertEqual(recent[1]["details"]["i"], 4)


if __name__ == "__main__":
    unittest.main()
