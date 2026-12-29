"""Security helpers: atomic writes, file locking, and restrictive permissions."""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

if os.name == "nt":
    import msvcrt
else:
    import fcntl


class LockTimeoutError(TimeoutError):
    """Raised when an exclusive baseline lock cannot be acquired in time."""


def restrict_permissions(path: Path, is_dir: bool = False) -> bool:
    """Apply restrictive owner-only permissions to a file or directory.

    On POSIX systems, uses chmod 0o700 for directories and 0o600 for files.
    On Windows, applies a best-effort owner-only ACL via `icacls`.

    Returns True if permissions were applied successfully, False otherwise.
    """
    target = Path(path)
    if not target.exists():
        return False

    if os.name == "nt":
        return _restrict_windows_acl(target, is_dir=is_dir)

    mode = stat.S_IRWXU if is_dir else (stat.S_IRUSR | stat.S_IWUSR)
    try:
        os.chmod(target, mode)
        return True
    except OSError:
        return False


def _restrict_windows_acl(path: Path, is_dir: bool = False) -> bool:
    """Best-effort owner-only ACL on Windows using built-in icacls."""
    username = os.environ.get("USERNAME")
    if not username:
        return False

    domain = os.environ.get("USERDOMAIN")
    principal = f"{domain}\\{username}" if domain else username
    grant = f"{principal}:(OI)(CI)F" if is_dir else f"{principal}:F"

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        result = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", grant],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
            creationflags=creationflags,
        )
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def restrict_permissions_with_warning(path: Path, is_dir: bool = False) -> str | None:
    """Apply restrictive permissions and return a warning string if it failed."""
    if restrict_permissions(path, is_dir=is_dir):
        return None
    return f"Failed to restrict permissions on {path}."


def check_permissions_warning(path: Path) -> str | None:
    """Return a warning message if `path` has overly permissive POSIX mode bits.

    On Windows, returns None because ACL inspection is not performed here.
    """
    if os.name == "nt":
        return None
    target = Path(path)
    try:
        mode = stat.S_IMODE(target.stat().st_mode)
    except OSError:
        return None
    if mode & 0o077:
        return (
            f"Permissions on {target} are too open ({oct(mode)}). "
            "Recommended: 0o600 for files, 0o700 for directories."
        )
    return None


def ensure_secure_dir(path: Path) -> Path:
    """Create a directory if it does not exist and restrict its permissions."""
    directory = Path(path)
    existed = directory.exists()
    directory.mkdir(parents=True, exist_ok=True)
    if not existed:
        restrict_permissions(directory, is_dir=True)
    return directory


def _fsync_dir(directory: Path) -> None:
    """Best-effort fsync of a directory entry on POSIX platforms."""
    if os.name == "nt":
        return
    try:
        dir_fd = os.open(str(directory), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def stage_atomic_bytes(path: Path, data: bytes) -> Path:
    """Write and fsync `data` to a restricted temp file in `path`'s directory."""
    target = Path(path)
    ensure_secure_dir(target.parent)

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=str(target.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        try:
            handle = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            raise
        with handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        restrict_permissions(tmp_path, is_dir=False)
        return tmp_path
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def commit_staged_file(tmp_path: Path, target: Path) -> None:
    """Atomically replace `target` with a previously staged temp file."""
    try:
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    restrict_permissions(target, is_dir=False)
    _fsync_dir(target.parent)


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomically write bytes to `path` using a staged temp file and os.replace."""
    target = Path(path)
    tmp_path = stage_atomic_bytes(target, data)
    commit_staged_file(tmp_path, target)


def atomic_write_text(path: Path, content: str, encoding: str = "utf-8") -> None:
    """Atomically write UTF-8 text to `path`."""
    atomic_write_bytes(path, content.encode(encoding))


@contextmanager
def file_lock(lock_path: Path, timeout: float = 30.0) -> Iterator[None]:
    """Cross-platform exclusive advisory file lock.

    Uses `fcntl.flock` on POSIX and `msvcrt.locking` on Windows.
    Prevents lost updates and interleaved writes during concurrent runs.
    """
    target = Path(lock_path)
    ensure_secure_dir(target.parent)

    fd = os.open(str(target), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        restrict_permissions(target, is_dir=False)
        # Ensure file has at least 1 byte for Windows byte-range locking
        if os.name == "nt":
            st = os.fstat(fd)
            if st.st_size == 0:
                os.write(fd, b"\0")
                os.fsync(fd)

        deadline = time.monotonic() + timeout
        acquired = False
        while True:
            try:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise LockTimeoutError(
                        f"Timed out waiting for exclusive lock: {target}"
                    )
                time.sleep(0.05)

        try:
            yield
        finally:
            if acquired:
                try:
                    if os.name == "nt":
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
    finally:
        os.close(fd)
