"""Chunk-based SHA-256 hashing with TOCTOU modification detection."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_CHUNK_SIZE = 65536  # 64 KiB
HEAD_HASH_BYTES = 4096  # First 4 KiB used as rotation fingerprint


class FileChangedDuringHashError(RuntimeError):
    """Raised when a file changes on disk while it is being hashed."""


@dataclass(frozen=True)
class FileHashResult:
    """Digest and file metadata captured atomically around a hash read."""

    sha256: str
    head_sha256: str
    head_size: int
    size: int
    mtime_ns: int
    ino: int
    dev: int


def _stat_signature(st: os.stat_result) -> tuple[int, int, int, int]:
    return (st.st_size, st.st_mtime_ns, st.st_ino, st.st_dev)


def hash_file(path: Path, chunk_size: int = DEFAULT_CHUNK_SIZE) -> FileHashResult:
    """Compute a chunked SHA-256 hash and detect concurrent modification.

    Raises:
        FileChangedDuringHashError: If file size, mtime_ns, inode, or device
            changed between opening/starting the read and finishing it.
        OSError: If the file cannot be opened or read.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")

    target = Path(path)
    with open(target, "rb") as handle:
        before = os.fstat(handle.fileno())
        digest = hashlib.sha256()
        head_digest = hashlib.sha256()
        head_remaining = HEAD_HASH_BYTES
        head_size = 0
        bytes_read = 0

        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
            bytes_read += len(chunk)
            if head_remaining > 0:
                piece = chunk[:head_remaining]
                head_digest.update(piece)
                head_size += len(piece)
                head_remaining -= len(piece)

        after = os.fstat(handle.fileno())

    if _stat_signature(before) != _stat_signature(after) or bytes_read != before.st_size:
        raise FileChangedDuringHashError(
            f"File changed while being hashed: {target}"
        )

    return FileHashResult(
        sha256=digest.hexdigest(),
        head_sha256=head_digest.hexdigest(),
        head_size=head_size,
        size=before.st_size,
        mtime_ns=before.st_mtime_ns,
        ino=before.st_ino,
        dev=before.st_dev,
    )


def hash_prefix(
    path: Path,
    length: int,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    expected_ino: int | None = None,
    expected_dev: int | None = None,
    expected_size: int | None = None,
) -> str | None:
    """Compute the SHA-256 digest of the first `length` bytes of `path`.

    Returns None if the file is shorter than `length` bytes.

    Raises:
        FileChangedDuringHashError: If the file changed while reading or did
            not match the expected inode/device/size from a prior `hash_file`.
    """
    if length < 0:
        raise ValueError("length must be non-negative")
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")

    target = Path(path)
    digest = hashlib.sha256()
    remaining = length

    with open(target, "rb") as handle:
        before = os.fstat(handle.fileno())
        if expected_ino is not None and before.st_ino != expected_ino:
            raise FileChangedDuringHashError(
                f"File inode changed before prefix check: {target}"
            )
        if expected_dev is not None and before.st_dev != expected_dev:
            raise FileChangedDuringHashError(
                f"File device changed before prefix check: {target}"
            )
        if expected_size is not None and before.st_size != expected_size:
            raise FileChangedDuringHashError(
                f"File size changed before prefix check: {target}"
            )

        while remaining > 0:
            to_read = min(chunk_size, remaining)
            chunk = handle.read(to_read)
            if not chunk:
                return None
            digest.update(chunk)
            remaining -= len(chunk)

        after = os.fstat(handle.fileno())

    if _stat_signature(before) != _stat_signature(after):
        raise FileChangedDuringHashError(
            f"File changed while reading prefix: {target}"
        )

    return digest.hexdigest()
