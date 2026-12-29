"""Unit tests for chunked SHA-256 hashing and TOCTOU detection."""

import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from logsentinel.hashing import FileChangedDuringHashError, hash_file, hash_prefix


class TestHashing(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_hash_file_matches_stdlib_sha256(self) -> None:
        data = b"2026-12-29 INFO system started\n" * 500
        log_path = self.tmp_dir / "system.log"
        log_path.write_bytes(data)

        result = hash_file(log_path, chunk_size=128)
        self.assertEqual(result.sha256, hashlib.sha256(data).hexdigest())
        self.assertEqual(result.size, len(data))
        self.assertEqual(result.head_size, 4096)
        self.assertEqual(result.head_sha256, hashlib.sha256(data[:4096]).hexdigest())

    def test_hash_empty_file(self) -> None:
        empty = self.tmp_dir / "empty.log"
        empty.write_bytes(b"")

        result = hash_file(empty)
        self.assertEqual(result.sha256, hashlib.sha256(b"").hexdigest())
        self.assertEqual(result.size, 0)
        self.assertEqual(result.head_size, 0)

    def test_hash_prefix_matches_original_bytes(self) -> None:
        original = b"line1\nline2\n"
        appended = original + b"line3\n"
        log_path = self.tmp_dir / "app.log"
        log_path.write_bytes(appended)

        self.assertEqual(hash_prefix(log_path, len(original)), hashlib.sha256(original).hexdigest())
        self.assertIsNone(hash_prefix(log_path, len(appended) + 10))

    def test_detects_file_changing_during_hash(self) -> None:
        log_path = self.tmp_dir / "changing.log"
        log_path.write_bytes(b"hello world")

        real_fstat = os.fstat
        calls = 0

        def mutating_fstat(fd: int):
            nonlocal calls
            calls += 1
            st = real_fstat(fd)
            if calls == 2:
                return os.stat_result(
                    (
                        st.st_mode,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        st.st_uid,
                        st.st_gid,
                        st.st_size + 1,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )
            return st

        with mock.patch("logsentinel.hashing.os.fstat", side_effect=mutating_fstat):
            with self.assertRaises(FileChangedDuringHashError):
                hash_file(log_path)

    def test_invalid_chunk_size_raises(self) -> None:
        log_path = self.tmp_dir / "x.log"
        log_path.write_bytes(b"abc")
        with self.assertRaises(ValueError):
            hash_file(log_path, chunk_size=0)


if __name__ == "__main__":
    unittest.main()
