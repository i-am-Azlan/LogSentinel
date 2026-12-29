"""HMAC-authenticated JSON baseline manifest with versioned secret keys and audit trail."""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .scanner import validate_manifest_rel_path
from .security import (
    atomic_write_text,
    check_permissions_warning,
    ensure_secure_dir,
    file_lock,
    restrict_permissions,
    restrict_permissions_with_warning,
)

MANIFEST_VERSION = 1
DEFAULT_STATE_DIR_NAME = ".logsentinel"
MANIFEST_FILENAME = "manifest.json"
SECRET_FILENAME = "secret.key"
KEYS_DIRNAME = "keys"
AUDIT_FILENAME = "audit.jsonl"
LOCK_FILENAME = "baseline.lock"

_KEY_ID_PATTERN = re.compile(r"^[0-9a-f]{16,64}$")


class BaselineError(RuntimeError):
    """Base error for baseline storage problems."""


class BaselineNotFoundError(BaselineError):
    """Raised when no baseline manifest exists yet."""


class BaselineExistsError(BaselineError):
    """Raised when attempting to init over an existing baseline."""


class BaselineTamperedError(BaselineError):
    """Raised when manifest HMAC verification fails or schema is corrupted."""


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _current_user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USERNAME") or os.environ.get("USER") or "unknown"


def derive_key_id(secret_bytes: bytes) -> str:
    """Derive a deterministic 16-hex-char identifier from secret key material."""
    return hashlib.sha256(secret_bytes).hexdigest()[:16]


@dataclass
class BaselinePaths:
    """Filesystem locations for LogSentinel state."""

    state_dir: Path
    manifest_path: Path
    secret_path: Path
    keys_dir: Path
    audit_path: Path
    lock_path: Path
    custom_secret_file: bool = False

    @classmethod
    def resolve(
        cls,
        state_dir: Path | None = None,
        secret_file: Path | None = None,
    ) -> "BaselinePaths":
        env_dir = os.environ.get("LOGSENTINEL_STATE_DIR")
        base_dir = Path(state_dir) if state_dir else Path(env_dir or DEFAULT_STATE_DIR_NAME)
        resolved_dir = base_dir.resolve()

        env_secret = os.environ.get("LOGSENTINEL_SECRET_FILE")
        has_custom = bool(secret_file or env_secret)
        secret_path = (
            Path(secret_file).resolve()
            if secret_file
            else Path(env_secret).resolve()
            if env_secret
            else resolved_dir / SECRET_FILENAME
        )
        keys_dir = secret_path.parent if has_custom else resolved_dir / KEYS_DIRNAME

        return cls(
            state_dir=resolved_dir,
            manifest_path=resolved_dir / MANIFEST_FILENAME,
            secret_path=secret_path,
            keys_dir=keys_dir,
            audit_path=resolved_dir / AUDIT_FILENAME,
            lock_path=resolved_dir / LOCK_FILENAME,
            custom_secret_file=has_custom,
        )

    def key_path_for(self, key_id: str) -> Path:
        """Return the immutable versioned key file path for `key_id`."""
        if not _KEY_ID_PATTERN.match(key_id):
            raise BaselineTamperedError(f"Invalid manifest key_id: {key_id!r}")
        if self.custom_secret_file:
            return self.secret_path.parent / f"{self.secret_path.name}.{key_id}"
        return self.keys_dir / f"{key_id}.key"

    def iter_key_files(self) -> list[Path]:
        """Enumerate all versioned and legacy key files belonging to this configuration.

        Unrelated files in an external `--secret-file` directory are never included.
        """
        found: list[Path] = []
        seen: set[Path] = set()

        def _add(p: Path) -> None:
            resolved = p.resolve(strict=False)
            if resolved not in seen and p.exists():
                seen.add(resolved)
                found.append(p)

        try:
            if not self.custom_secret_file:
                if self.keys_dir.is_dir():
                    for entry in sorted(self.keys_dir.iterdir(), key=lambda e: e.name):
                        if entry.is_file() and entry.name.endswith(".key"):
                            stem = entry.name[:-4]
                            if _KEY_ID_PATTERN.match(stem):
                                _add(entry)
            else:
                prefix = f"{self.secret_path.name}."
                if self.secret_path.parent.is_dir():
                    for entry in sorted(self.secret_path.parent.iterdir(), key=lambda e: e.name):
                        if entry.is_file() and entry.name.startswith(prefix):
                            suffix = entry.name[len(prefix) :]
                            if _KEY_ID_PATTERN.match(suffix):
                                _add(entry)
        except OSError:
            pass

        if self.secret_path.is_file():
            _add(self.secret_path)

        return found

    def storage_paths(self) -> tuple[Path, ...]:
        """Return all internal LogSentinel storage paths to exclude from scanning."""
        paths = [
            self.state_dir,
            self.manifest_path,
            self.secret_path,
            self.audit_path,
            self.lock_path,
        ]
        if not self.custom_secret_file:
            paths.append(self.keys_dir)
        else:
            paths.extend(self.iter_key_files())
        return tuple(paths)


def _canonical_payload_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize manifest body deterministically for HMAC computation."""
    body = {k: v for k, v in payload.items() if k != "hmac"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_manifest_hmac(payload: dict[str, Any], secret_bytes: bytes) -> str:
    """Compute HMAC-SHA256 hex digest over the canonical manifest body."""
    return hmac.new(secret_bytes, _canonical_payload_bytes(payload), hashlib.sha256).hexdigest()


def _validate_manifest_schema(data: dict[str, Any]) -> None:
    if data.get("version") != MANIFEST_VERSION:
        raise BaselineTamperedError(
            f"Unsupported or invalid manifest version: {data.get('version')!r}"
        )
    root_str = data.get("root")
    if not isinstance(root_str, str) or not root_str:
        raise BaselineTamperedError("Baseline manifest is missing a valid 'root' path.")
    entries = data.get("entries")
    if not isinstance(entries, dict):
        raise BaselineTamperedError("Baseline manifest 'entries' must be a JSON object.")
    for key, val in entries.items():
        if not isinstance(key, str) or not isinstance(val, dict):
            raise BaselineTamperedError(
                f"Baseline manifest contains an invalid entry for {key!r}."
            )
        try:
            validate_manifest_rel_path(key)
        except ValueError as exc:
            raise BaselineTamperedError(
                f"Baseline manifest entry {key!r} is invalid: {exc}"
            ) from exc
        if not isinstance(val.get("sha256"), str):
            raise BaselineTamperedError(
                f"Baseline manifest entry {key!r} is missing a valid 'sha256' hash."
            )
    key_id = data.get("key_id")
    if key_id is not None and (not isinstance(key_id, str) or not _KEY_ID_PATTERN.match(key_id)):
        raise BaselineTamperedError(f"Baseline manifest contains an invalid 'key_id': {key_id!r}")


class BaselineStore:
    """Manages loading, verifying, saving, locking, and auditing the baseline manifest."""

    def __init__(self, paths: BaselinePaths | None = None) -> None:
        self.paths = paths or BaselinePaths.resolve()
        self.last_warnings: list[str] = []

    def exists(self) -> bool:
        return self.paths.manifest_path.is_file()

    @contextmanager
    def lock(self, timeout: float = 30.0) -> Iterator[None]:
        """Acquire an exclusive lock guarding baseline manifest/key reads and writes."""
        with file_lock(self.paths.lock_path, timeout=timeout):
            yield

    def permission_warnings(self) -> list[str]:
        """Return POSIX permission warnings for state files and all associated keys."""
        warnings: list[str] = []
        targets: list[Path] = [self.paths.state_dir, self.paths.manifest_path]
        if not self.paths.custom_secret_file and self.paths.keys_dir.exists():
            targets.append(self.paths.keys_dir)
        targets.extend(self.paths.iter_key_files())

        for path in targets:
            msg = check_permissions_warning(path)
            if msg:
                warnings.append(msg)
        return warnings

    def _read_key_file(self, key_path: Path, expected_key_id: str | None = None) -> bytes:
        if not key_path.is_file():
            raise BaselineTamperedError(f"HMAC secret key is missing: {key_path}")
        try:
            hex_key = key_path.read_text(encoding="utf-8").strip()
            key = bytes.fromhex(hex_key)
        except (OSError, ValueError) as exc:
            raise BaselineTamperedError(
                f"HMAC secret key is unreadable or invalid: {key_path}"
            ) from exc
        if len(key) < 16:
            raise BaselineTamperedError(f"HMAC secret key is too short: {key_path}")
        if expected_key_id is not None:
            actual_id = hashlib.sha256(key).hexdigest()[: len(expected_key_id)]
            if not hmac.compare_digest(actual_id, expected_key_id):
                raise BaselineTamperedError(
                    f"HMAC secret key fingerprint mismatch for key_id '{expected_key_id}'."
                )
        return key

    def _write_new_key(self) -> tuple[str, bytes, Path, list[str]]:
        """Generate, persist, and fsync a new immutable versioned secret key."""
        warnings: list[str] = []
        ensure_secure_dir(self.paths.keys_dir)
        secret_bytes = secrets.token_bytes(32)
        key_id = derive_key_id(secret_bytes)
        key_path = self.paths.key_path_for(key_id)
        atomic_write_text(key_path, secret_bytes.hex())
        warn = restrict_permissions_with_warning(key_path, is_dir=False)
        if warn:
            warnings.append(warn)
        return key_id, secret_bytes, key_path, warnings

    def _load_unlocked(self) -> dict[str, Any]:
        """Load, HMAC-verify, and schema-validate the baseline manifest (caller holds lock)."""
        if not self.paths.manifest_path.is_file():
            raise BaselineNotFoundError(
                f"No baseline found at {self.paths.manifest_path}. "
                "Run `logsentinel init <path>` first."
            )

        try:
            raw_text = self.paths.manifest_path.read_text(encoding="utf-8")
            data = json.loads(raw_text)
        except (OSError, json.JSONDecodeError) as exc:
            self.append_audit(
                "tamper_detected",
                target=str(self.paths.manifest_path),
                details={"reason": f"Manifest unreadable or invalid JSON: {exc}"},
            )
            raise BaselineTamperedError(
                f"Baseline manifest is corrupted or unreadable: {exc}"
            ) from exc

        if not isinstance(data, dict):
            raise BaselineTamperedError("Baseline manifest root must be a JSON object.")

        stored_mac = data.get("hmac")
        if not isinstance(stored_mac, str) or not stored_mac:
            self.append_audit(
                "tamper_detected",
                target=str(self.paths.manifest_path),
                details={"reason": "Missing HMAC signature"},
            )
            raise BaselineTamperedError("Baseline manifest is missing its HMAC signature.")

        key_id = data.get("key_id")
        if key_id is not None:
            if not isinstance(key_id, str) or not _KEY_ID_PATTERN.match(key_id):
                self.append_audit(
                    "tamper_detected",
                    target=str(self.paths.manifest_path),
                    details={"reason": f"Invalid key_id: {key_id!r}"},
                )
                raise BaselineTamperedError(
                    f"Baseline manifest contains an invalid 'key_id': {key_id!r}"
                )
            key_path = self.paths.key_path_for(key_id)
            secret_bytes = self._read_key_file(key_path, expected_key_id=key_id)
        else:
            # Legacy manifest without key_id uses the single secret.key file
            secret_bytes = self._read_key_file(self.paths.secret_path)

        expected_mac = compute_manifest_hmac(data, secret_bytes)
        if not hmac.compare_digest(stored_mac, expected_mac):
            self.append_audit(
                "tamper_detected",
                target=str(self.paths.manifest_path),
                details={"reason": "HMAC signature mismatch"},
            )
            raise BaselineTamperedError(
                "Baseline manifest HMAC verification failed! "
                "The manifest may have been tampered with."
            )

        _validate_manifest_schema(data)
        return data

    def load(self) -> dict[str, Any]:
        """Load, HMAC-verify, and schema-validate the baseline manifest under lock."""
        with self.lock():
            return self._load_unlocked()

    def save(self, manifest: dict[str, Any], rotate_secret: bool = False) -> dict[str, Any]:
        """Sign and atomically commit the baseline manifest.

        Uses versioned immutable secret keys referenced by `manifest["key_id"]`.
        During rotation (or initial creation):
        1. The new key file is written, permission-restricted, and fsynced first.
        2. The new manifest referencing `key_id` is signed and staged.
        3. `os.replace()` on `manifest.json` is the single authoritative commit point.
        4. The previous key file is preserved on disk to allow old-key recovery
           if an earlier manifest backup is restored.
        """
        ensure_secure_dir(self.paths.state_dir)
        self.last_warnings = []

        existing_key_id = manifest.get("key_id")
        need_new_key = rotate_secret or existing_key_id is None

        if need_new_key:
            key_id, secret_bytes, _, key_warnings = self._write_new_key()
            self.last_warnings.extend(key_warnings)
        else:
            key_path = self.paths.key_path_for(str(existing_key_id))
            secret_bytes = self._read_key_file(key_path, expected_key_id=str(existing_key_id))
            key_id = str(existing_key_id)

        signed = {k: v for k, v in manifest.items() if k != "hmac"}
        signed["version"] = MANIFEST_VERSION
        signed["key_id"] = key_id
        signed["hmac"] = compute_manifest_hmac(signed, secret_bytes)

        serialized = json.dumps(signed, indent=2, sort_keys=True) + "\n"
        # Single authoritative commit point: atomic replace of manifest.json
        atomic_write_text(self.paths.manifest_path, serialized)
        for target_path, is_dir in (
            (self.paths.manifest_path, False),
            (self.paths.state_dir, True),
        ):
            warn = restrict_permissions_with_warning(target_path, is_dir=is_dir)
            if warn:
                self.last_warnings.append(warn)
        return signed

    def create_manifest(
        self,
        root: Path,
        entries: dict[str, dict[str, Any]],
        rotate_secret: bool = False,
    ) -> dict[str, Any]:
        """Create and persist a fresh baseline manifest with a versioned key."""
        now = utc_now_iso()
        manifest: dict[str, Any] = {
            "version": MANIFEST_VERSION,
            "created_at": now,
            "updated_at": now,
            "root": str(root.resolve()),
            "entries": entries,
        }
        return self.save(manifest, rotate_secret=rotate_secret)

    def append_audit(
        self,
        event: str,
        target: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        """Append an event record to the JSONL audit trail."""
        try:
            ensure_secure_dir(self.paths.audit_path.parent)
            record = {
                "timestamp": utc_now_iso(),
                "event": event,
                "user": _current_user(),
                "target": target,
                "details": details or {},
            }
            line = json.dumps(record, sort_keys=True) + "\n"
            with open(self.paths.audit_path, "a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
            restrict_permissions(self.paths.audit_path, is_dir=False)
        except OSError:
            # Never mask primary operation failures if audit write fails
            pass

    def read_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        """Read the most recent `limit` audit trail entries."""
        if not self.paths.audit_path.is_file():
            return []
        try:
            lines = self.paths.audit_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []

        records: list[dict[str, Any]] = []
        for line in lines:
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue

        if limit == 0:
            return records
        if limit < 0:
            return []
        return records[-limit:]
