"""Core integrity monitoring: init, check, update, reinit, append-aware & rotation."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from .baseline import (
    BaselineExistsError,
    BaselineStore,
    utc_now_iso,
)
from .hashing import (
    DEFAULT_CHUNK_SIZE,
    FileChangedDuringHashError,
    FileHashResult,
    hash_file,
    hash_prefix,
)
from .scanner import is_link_or_junction, resolve_within_root, scan_target, validate_manifest_rel_path


class IncompleteOperationError(RuntimeError):
    """Raised when init, reinit, or update fails closed due to scan/hash errors."""

    def __init__(self, message: str, warnings: list[str] | None = None) -> None:
        super().__init__(message)
        self.warnings = list(warnings or [])
        self.committed = False

STATUS_OK = "OK"
STATUS_APPENDED = "APPENDED"
STATUS_ROTATED = "ROTATED"
STATUS_MODIFIED = "MODIFIED"
STATUS_MISSING = "MISSING"
STATUS_NEW = "NEW"
STATUS_ERROR = "ERROR"

DISCREPANCY_STATUSES = {STATUS_MODIFIED, STATUS_MISSING, STATUS_NEW, STATUS_ERROR}


@dataclass
class FileCheckResult:
    """Integrity verification outcome for a single file."""

    rel_path: str
    status: str
    detail: str = ""
    baseline_sha256: str | None = None
    current_sha256: str | None = None
    baseline_size: int | None = None
    current_size: int | None = None
    rotated_to: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "path": self.rel_path,
            "status": self.status,
        }
        if self.detail:
            payload["detail"] = self.detail
        if self.baseline_sha256 is not None:
            payload["baseline_sha256"] = self.baseline_sha256
        if self.current_sha256 is not None:
            payload["current_sha256"] = self.current_sha256
        if self.baseline_size is not None:
            payload["baseline_size"] = self.baseline_size
        if self.current_size is not None:
            payload["current_size"] = self.current_size
        if self.rotated_to is not None:
            payload["rotated_to"] = self.rotated_to
        return payload


@dataclass
class IntegrityReport:
    """Aggregated integrity verification report."""

    checked_at: str
    target: str
    root: str
    results: list[FileCheckResult] = field(default_factory=list)
    skipped_symlinks: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        c = {
            STATUS_OK: 0,
            STATUS_APPENDED: 0,
            STATUS_ROTATED: 0,
            STATUS_MODIFIED: 0,
            STATUS_MISSING: 0,
            STATUS_NEW: 0,
            STATUS_ERROR: 0,
        }
        for r in self.results:
            if r.status in c:
                c[r.status] += 1
        return c

    @property
    def files_checked(self) -> int:
        c = self.counts
        return (
            c[STATUS_OK]
            + c[STATUS_APPENDED]
            + c[STATUS_ROTATED]
            + c[STATUS_MODIFIED]
            + c[STATUS_MISSING]
            + c[STATUS_ERROR]
        )

    @property
    def has_discrepancies(self) -> bool:
        return any(r.status in DISCREPANCY_STATUSES for r in self.results)

    def to_dict(self) -> dict[str, Any]:
        c = self.counts
        return {
            "checked_at": self.checked_at,
            "target": self.target,
            "root": self.root,
            "files_checked": self.files_checked,
            "summary": {
                "unchanged": c[STATUS_OK],
                "appended": c[STATUS_APPENDED],
                "rotated": c[STATUS_ROTATED],
                "modified": c[STATUS_MODIFIED],
                "missing": c[STATUS_MISSING],
                "new": c[STATUS_NEW],
                "errors": c[STATUS_ERROR],
            },
            "status": "DISCREPANCIES FOUND" if self.has_discrepancies else "VERIFIED",
            "results": [r.to_dict() for r in self.results],
            "skipped_symlinks": self.skipped_symlinks,
            "warnings": self.warnings,
        }


def _entry_from_hash(result: FileHashResult) -> dict[str, Any]:
    return {
        "sha256": result.sha256,
        "head_sha256": result.head_sha256,
        "head_size": result.head_size,
        "size": result.size,
        "mtime_ns": result.mtime_ns,
        "ino": result.ino,
    }


def _build_entries(
    files: list[Path],
    root: Path,
    chunk_size: int,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    entries: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    for file_path in files:
        rel = resolve_within_root(file_path, root)
        try:
            hashed = hash_file(file_path, chunk_size=chunk_size)
            entries[rel] = _entry_from_hash(hashed)
        except FileChangedDuringHashError as exc:
            errors.append(str(exc))
        except OSError as exc:
            errors.append(f"Could not hash {rel}: {exc}")
    return entries, errors


def _expand_windows_short_path(path: Path) -> Path:
    """Expand Windows 8.3 short path segments (e.g., RUNNER~1) without following links."""
    if os.name != "nt":
        return path
    try:
        import ctypes

        get_long = ctypes.windll.kernel32.GetLongPathNameW
        get_long.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
        get_long.restype = ctypes.c_uint32
    except (AttributeError, OSError):
        return path

    tail_parts: list[str] = []
    cur = path
    while True:
        raw = str(cur)
        size = get_long(raw, None, 0)
        if size > 0:
            buf = ctypes.create_unicode_buffer(size)
            written = get_long(raw, buf, size)
            if written > 0:
                base = Path(buf.value)
                return base.joinpath(*reversed(tail_parts)) if tail_parts else base
        parent = cur.parent
        if parent == cur:
            return path
        tail_parts.append(cur.name)
        cur = parent


def _abs_lexical(path: Path) -> Path:
    """Return an absolute lexical path with Windows 8.3 segments expanded."""
    return _expand_windows_short_path(Path(os.path.abspath(str(path))))


def _lexical_rel_parts(target: Path, root: Path) -> tuple[Path, tuple[str, ...]] | None:
    """Return `(resolved_root, rel_parts)` if `target` is lexically within `root`.

    Never follows symlinks/junctions at or below `root`.
    """
    resolved_root = Path(root).resolve(strict=False)
    abs_target = _abs_lexical(target)

    # Match against resolved_root first, then raw abspath(root) in case root had aliases
    candidates = [resolved_root]
    abs_root = _abs_lexical(root)
    if abs_root != resolved_root:
        candidates.append(abs_root)

    for base in candidates:
        try:
            rel = abs_target.relative_to(base)
            return resolved_root, rel.parts
        except ValueError:
            if os.name == "nt":
                norm_base = Path(os.path.normcase(str(base)))
                norm_target = Path(os.path.normcase(str(abs_target)))
                try:
                    norm_rel = norm_target.relative_to(norm_base)
                except ValueError:
                    continue
                depth = len(norm_rel.parts)
                parts = abs_target.parts[-depth:] if depth else ()
                return resolved_root, parts
    return None


def _lexical_link_key(link_path: Path, root: Path) -> str | None:
    """Return the manifest key for a symlink/junction without following its final component."""
    resolved_root = Path(root).resolve(strict=False)
    resolved_parent = link_path.parent.resolve(strict=False)
    lexical_location = resolved_parent / link_path.name

    try:
        rel_path = lexical_location.relative_to(resolved_root)
    except ValueError:
        if os.name != "nt":
            return None
        norm_root = Path(os.path.normcase(str(resolved_root)))
        norm_loc = Path(os.path.normcase(str(lexical_location)))
        try:
            norm_rel = norm_loc.relative_to(norm_root)
        except ValueError:
            return None
        depth = len(norm_rel.parts)
        rel_path = Path(*lexical_location.parts[-depth:]) if depth else Path(".")

    rel_str = rel_path.as_posix()
    try:
        validate_manifest_rel_path(rel_str)
    except ValueError:
        return None
    return rel_str


def _find_link_ancestor(
    target: Path,
    root: Path,
) -> tuple[str, str, Path] | None:
    """Find the first symlink/junction at or beneath `root` along lexical `target`.

    Returns `(lexical_target_rel, link_rel, link_path)` or None if no component
    from `root` down to `target` is a symlink/junction (or if `target` is
    lexically outside `root`).
    """
    abs_root = _abs_lexical(root)
    if is_link_or_junction(abs_root):
        abs_target = _abs_lexical(target)
        rel: Path | None = None
        try:
            rel = abs_target.relative_to(abs_root)
        except ValueError:
            if os.name == "nt":
                norm_base = Path(os.path.normcase(str(abs_root)))
                norm_target = Path(os.path.normcase(str(abs_target)))
                try:
                    norm_rel = norm_target.relative_to(norm_base)
                except ValueError:
                    norm_rel = None
                if norm_rel is not None:
                    depth = len(norm_rel.parts)
                    rel = Path(*abs_target.parts[-depth:]) if depth else Path(".")
        if rel is None:
            return None
        target_rel = "." if not rel.parts else "/".join(rel.parts)
        if target_rel != ".":
            try:
                validate_manifest_rel_path(target_rel)
            except ValueError:
                return None
        return target_rel, ".", abs_root

    parsed = _lexical_rel_parts(target, root)
    if parsed is None:
        return None
    resolved_root, parts = parsed

    if not parts:
        abs_target = Path(os.path.abspath(str(target)))
        if is_link_or_junction(abs_target):
            return ".", ".", abs_target
        return None

    target_rel = "/".join(parts)
    try:
        validate_manifest_rel_path(target_rel)
    except ValueError:
        return None

    cur = resolved_root
    for idx, part in enumerate(parts):
        cur = cur / part
        if is_link_or_junction(cur):
            link_rel = "/".join(parts[: idx + 1])
            return target_rel, link_rel, cur
    return None


def _affected_entries_for_prefix(entries: dict[str, dict[str, Any]], prefix: str) -> list[str]:
    """Return sorted manifest keys matching `prefix` or located beneath `prefix/`."""
    if prefix == ".":
        return sorted(entries.keys())
    sub_prefix = prefix + "/"
    return sorted(k for k in entries if k == prefix or k.startswith(sub_prefix))


def _matching_skipped_link(rel: str, skipped_link_keys: set[str]) -> str | None:
    """Return the skipped symlink/junction key matching `rel` or an ancestor directory."""
    for link_key in skipped_link_keys:
        if rel == link_key or rel.startswith(link_key + "/"):
            return link_key
    return None


def _rel_key_for_manifest(file_path: Path, root: Path, allow_root: bool = False) -> str:
    return resolve_within_root(file_path, root, allow_root=allow_root)


def init_baseline(
    store: BaselineStore,
    target: Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    follow_symlinks: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    """Initialize a new baseline manifest for `target` under an exclusive lock.

    Fails closed without writing a manifest if any directory cannot be
    enumerated or any discovered file cannot be hashed.
    """
    with store.lock():
        if store.exists():
            raise BaselineExistsError(
                f"Baseline already exists at {store.paths.manifest_path}. "
                "Use `logsentinel reinit <path>` to replace it."
            )

        scan = scan_target(
            target,
            follow_symlinks=follow_symlinks,
            exclude_paths=store.paths.storage_paths(),
        )
        entries, hash_errors = _build_entries(scan.files, scan.root, chunk_size=chunk_size)
        incomplete_errors = [
            f"Inaccessible path: {err.path} ({err.reason})" for err in scan.errors
        ] + hash_errors
        warnings = [f"Symbolic link skipped: {link}" for link in scan.skipped_symlinks]

        if incomplete_errors:
            store.append_audit(
                "init_incomplete",
                target=str(scan.target),
                details={
                    "file_count": len(entries),
                    "error_count": len(incomplete_errors),
                    "committed": False,
                    "errors": incomplete_errors[:20],
                },
            )
            raise IncompleteOperationError(
                f"Baseline initialization incomplete ({len(incomplete_errors)} error(s)); "
                "no manifest was written.",
                warnings=incomplete_errors + warnings,
            )

        manifest = store.create_manifest(scan.root, entries)
        warnings.extend(store.last_warnings)
        store.append_audit(
            "init",
            target=str(scan.target),
            details={"file_count": len(entries), "warnings": len(warnings), "committed": True},
        )
        return manifest, warnings


def reinit_baseline(
    store: BaselineStore,
    target: Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    follow_symlinks: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    """Replace an existing baseline manifest and rotate its HMAC secret atomically.

    Fails closed without rotating keys or replacing the manifest if any
    directory cannot be enumerated or any discovered file cannot be hashed.
    """
    with store.lock():
        scan = scan_target(
            target,
            follow_symlinks=follow_symlinks,
            exclude_paths=store.paths.storage_paths(),
        )
        entries, hash_errors = _build_entries(scan.files, scan.root, chunk_size=chunk_size)
        incomplete_errors = [
            f"Inaccessible path: {err.path} ({err.reason})" for err in scan.errors
        ] + hash_errors
        warnings = [f"Symbolic link skipped: {link}" for link in scan.skipped_symlinks]

        if incomplete_errors:
            store.append_audit(
                "reinit_incomplete",
                target=str(scan.target),
                details={
                    "file_count": len(entries),
                    "error_count": len(incomplete_errors),
                    "committed": False,
                    "errors": incomplete_errors[:20],
                },
            )
            raise IncompleteOperationError(
                f"Baseline reinitialization incomplete ({len(incomplete_errors)} error(s)); "
                "existing baseline and keys were preserved.",
                warnings=incomplete_errors + warnings,
            )

        manifest = store.create_manifest(scan.root, entries, rotate_secret=True)
        warnings.extend(store.last_warnings)
        store.append_audit(
            "reinit",
            target=str(scan.target),
            details={"file_count": len(entries), "warnings": len(warnings), "committed": True},
        )
        return manifest, warnings


def update_baseline(
    store: BaselineStore,
    target: Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    follow_symlinks: bool = False,
) -> tuple[dict[str, Any], dict[str, int], list[str]]:
    """Update baseline entries for a single file or directory under an exclusive lock.

    Enforces strict baseline root containment and fails closed without
    committing or removing existing entries when enumeration or hashing fails.
    """
    with store.lock():
        manifest = store._load_unlocked()
        root = Path(manifest["root"]).resolve(strict=False)
        entries: dict[str, dict[str, Any]] = dict(manifest.get("entries", {}))
        warnings: list[str] = []
        incomplete_errors: list[str] = []
        stats = {"added": 0, "updated": 0, "removed": 0}

        raw_target = Path(target)
        # Validate containment before performing existence/removal checks
        _rel_key_for_manifest(raw_target, root, allow_root=True)

        confirmed_missing = False
        try:
            os.lstat(raw_target)
        except FileNotFoundError:
            confirmed_missing = True
        except OSError as exc:
            incomplete_errors.append(f"Inaccessible target path: {raw_target} ({exc})")

        if incomplete_errors:
            store.append_audit(
                "update_incomplete",
                target=str(raw_target),
                details={
                    "error_count": len(incomplete_errors),
                    "committed": False,
                    "errors": incomplete_errors[:20],
                },
            )
            raise IncompleteOperationError(
                f"Baseline update incomplete ({len(incomplete_errors)} error(s)); "
                "existing baseline was preserved.",
                warnings=incomplete_errors,
            )

        if confirmed_missing:
            rel = _rel_key_for_manifest(raw_target, root)
            if rel in entries:
                del entries[rel]
                stats["removed"] += 1
            else:
                raise FileNotFoundError(f"Target path does not exist: {raw_target}")
        else:
            scan = scan_target(
                raw_target,
                follow_symlinks=follow_symlinks,
                exclude_paths=store.paths.storage_paths(),
            )
            for err in scan.errors:
                incomplete_errors.append(f"Inaccessible path: {err.path} ({err.reason})")
            for link in scan.skipped_symlinks:
                warnings.append(f"Symbolic link skipped: {link}")

            seen_keys: set[str] = set()
            for file_path in scan.files:
                rel = _rel_key_for_manifest(file_path, root)
                seen_keys.add(rel)
                try:
                    hashed = hash_file(file_path, chunk_size=chunk_size)
                except FileChangedDuringHashError as exc:
                    incomplete_errors.append(str(exc))
                    continue
                except OSError as exc:
                    incomplete_errors.append(f"Could not hash {rel}: {exc}")
                    continue

                new_entry = _entry_from_hash(hashed)
                if rel not in entries:
                    stats["added"] += 1
                    entries[rel] = new_entry
                elif entries[rel].get("sha256") != new_entry["sha256"]:
                    stats["updated"] += 1
                    entries[rel] = new_entry
                else:
                    entries[rel] = new_entry

            if incomplete_errors:
                store.append_audit(
                    "update_incomplete",
                    target=str(raw_target.resolve(strict=False)),
                    details={
                        "error_count": len(incomplete_errors),
                        "committed": False,
                        "errors": incomplete_errors[:20],
                    },
                )
                raise IncompleteOperationError(
                    f"Baseline update incomplete ({len(incomplete_errors)} error(s)); "
                    "existing baseline was preserved without removing entries.",
                    warnings=incomplete_errors + warnings,
                )

            if not scan.is_single_file:
                target_prefix = _rel_key_for_manifest(scan.target, root, allow_root=True)
                for existing_key in list(entries.keys()):
                    in_scope = (
                        target_prefix == "."
                        or existing_key == target_prefix
                        or existing_key.startswith(target_prefix + "/")
                    )
                    if in_scope and existing_key not in seen_keys:
                        del entries[existing_key]
                        stats["removed"] += 1

        manifest["entries"] = entries
        manifest["updated_at"] = utc_now_iso()
        saved = store.save(manifest)
        warnings.extend(store.last_warnings)
        store.append_audit(
            "update",
            target=str(raw_target.resolve(strict=False)),
            details={**stats, "warnings": len(warnings), "committed": True},
        )
        return saved, stats, warnings


def check_integrity(
    store: BaselineStore,
    target: Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    follow_symlinks: bool = False,
    append_aware: bool = False,
    detect_rotation: bool = False,
) -> IntegrityReport:
    """Verify a single file or directory against the trusted baseline manifest."""
    manifest = store.load()
    lexical_root = Path(os.path.abspath(manifest["root"]))
    entries: dict[str, dict[str, Any]] = manifest.get("entries", {})
    raw_target = Path(target)

    report = IntegrityReport(
        checked_at=utc_now_iso(),
        target=str(raw_target),
        root=str(lexical_root),
    )

    # Detect monitored file, ancestor directory, or root replaced with a symlink/junction
    if not follow_symlinks:
        link_hit = _find_link_ancestor(raw_target, lexical_root)
        if link_hit is not None:
            target_rel, link_rel, link_path = link_hit
            affected = _affected_entries_for_prefix(entries, target_rel)
            if affected:
                report.skipped_symlinks.append(str(link_path))
                detail = (
                    f"Monitored path blocked by symbolic link or junction at '{link_rel}'"
                    if link_rel != target_rel
                    else "Monitored path was replaced with a symbolic link or junction"
                )
                for key in affected:
                    report.results.append(
                        FileCheckResult(
                            rel_path=key,
                            status=STATUS_ERROR,
                            detail=detail,
                            baseline_sha256=entries[key].get("sha256"),
                            baseline_size=entries[key].get("size"),
                        )
                    )
                store.append_audit(
                    "check",
                    target=str(raw_target),
                    details={"counts": report.counts, "discrepancies": report.has_discrepancies},
                )
                return report

    root = lexical_root.resolve()
    report.root = str(root)

    # Enforce baseline root containment for every check target
    _rel_key_for_manifest(raw_target, root, allow_root=True)

    # Single missing file explicitly requested
    if not raw_target.exists() and not is_link_or_junction(raw_target):
        rel = _rel_key_for_manifest(raw_target, root)
        if rel in entries:
            report.results.append(
                FileCheckResult(
                    rel_path=rel,
                    status=STATUS_MISSING,
                    detail="File not found on disk",
                    baseline_sha256=entries[rel].get("sha256"),
                    baseline_size=entries[rel].get("size"),
                )
            )
            store.append_audit(
                "check",
                target=str(raw_target),
                details={"counts": report.counts, "discrepancies": report.has_discrepancies},
            )
            return report
        raise FileNotFoundError(f"Target path does not exist: {raw_target}")

    scan = scan_target(
        raw_target,
        follow_symlinks=follow_symlinks,
        exclude_paths=store.paths.storage_paths(),
    )
    report.skipped_symlinks = [str(p) for p in scan.skipped_symlinks]
    skipped_link_keys: set[str] = set()
    for link_path in scan.skipped_symlinks:
        link_key = _lexical_link_key(link_path, root)
        if link_key is not None:
            skipped_link_keys.add(link_key)
    for err in scan.errors:
        rel_err = _rel_key_for_manifest(err.path, root, allow_root=True)
        report.results.append(
            FileCheckResult(rel_path=rel_err, status=STATUS_ERROR, detail=err.reason)
        )

    # Determine which baseline entries fall under the requested target
    if scan.is_single_file:
        if scan.skipped_symlinks and not scan.files:
            scoped_keys = set()
        else:
            single_rel = _rel_key_for_manifest(scan.target, root)
            scoped_keys = {single_rel} if single_rel in entries else set()
    else:
        target_prefix = _rel_key_for_manifest(scan.target, root, allow_root=True)
        scoped_keys = {
            k
            for k in entries
            if target_prefix == "."
            or k == target_prefix
            or k.startswith(target_prefix + "/")
        }

    # Hash all discovered files and retain resolved path mapping
    current_hashes: dict[str, FileHashResult] = {}
    current_paths: dict[str, Path] = {}
    hash_errors: dict[str, str] = {}
    for file_path in scan.files:
        rel = _rel_key_for_manifest(file_path, root)
        current_paths[rel] = file_path
        try:
            current_hashes[rel] = hash_file(file_path, chunk_size=chunk_size)
        except FileChangedDuringHashError as exc:
            hash_errors[rel] = f"Changed during hashing: {exc}"
        except OSError as exc:
            hash_errors[rel] = str(exc)

    new_keys = sorted(set(current_hashes.keys()) - set(entries.keys()))
    consumed_rotated_keys: set[str] = set()

    # Check baseline entries in scope
    for rel in sorted(scoped_keys):
        entry = entries[rel]
        base_sha = entry.get("sha256")
        base_size = entry.get("size")
        base_head_sha = entry.get("head_sha256")
        base_head_size = entry.get("head_size", 0)

        if rel in hash_errors:
            report.results.append(
                FileCheckResult(
                    rel_path=rel,
                    status=STATUS_ERROR,
                    detail=hash_errors[rel],
                    baseline_sha256=base_sha,
                    baseline_size=base_size,
                )
            )
            continue

        matched_link = _matching_skipped_link(rel, skipped_link_keys)
        if matched_link is not None:
            detail = (
                f"Monitored path blocked by symbolic link or junction at '{matched_link}'"
                if matched_link != rel
                else "Monitored file was replaced with a symbolic link or junction"
            )
            report.results.append(
                FileCheckResult(
                    rel_path=rel,
                    status=STATUS_ERROR,
                    detail=detail,
                    baseline_sha256=base_sha,
                    baseline_size=base_size,
                )
            )
            continue

        if rel not in current_hashes:
            rotated_match = (
                _find_rotated_match(
                    rel,
                    new_keys,
                    current_hashes,
                    current_paths,
                    consumed_rotated_keys,
                    base_sha=base_sha,
                    base_size=base_size,
                    chunk_size=chunk_size,
                )
                if detect_rotation
                else None
            )
            if rotated_match is not None:
                consumed_rotated_keys.add(rotated_match)
                report.results.append(
                    FileCheckResult(
                        rel_path=rel,
                        status=STATUS_ROTATED,
                        detail=f"Rotated to {rotated_match}",
                        baseline_sha256=base_sha,
                        baseline_size=base_size,
                        rotated_to=rotated_match,
                    )
                )
            else:
                report.results.append(
                    FileCheckResult(
                        rel_path=rel,
                        status=STATUS_MISSING,
                        baseline_sha256=base_sha,
                        baseline_size=base_size,
                    )
                )
            continue

        curr = current_hashes[rel]
        if curr.sha256 == base_sha:
            report.results.append(
                FileCheckResult(
                    rel_path=rel,
                    status=STATUS_OK,
                    baseline_sha256=base_sha,
                    current_sha256=curr.sha256,
                    baseline_size=base_size,
                    current_size=curr.size,
                )
            )
            continue

        # Append-aware verification with TOCTOU guard against concurrent swap/edit
        if append_aware and isinstance(base_size, int) and curr.size > base_size:
            file_path = current_paths[rel]
            try:
                prefix_digest = hash_prefix(
                    file_path,
                    base_size,
                    chunk_size=chunk_size,
                    expected_ino=curr.ino,
                    expected_dev=curr.dev,
                    expected_size=curr.size,
                )
            except FileChangedDuringHashError as exc:
                report.results.append(
                    FileCheckResult(
                        rel_path=rel,
                        status=STATUS_ERROR,
                        detail=f"Changed during append verification: {exc}",
                        baseline_sha256=base_sha,
                        baseline_size=base_size,
                    )
                )
                continue
            except OSError:
                prefix_digest = None

            if prefix_digest == base_sha:
                delta = curr.size - base_size
                report.results.append(
                    FileCheckResult(
                        rel_path=rel,
                        status=STATUS_APPENDED,
                        detail=f"+{delta} bytes appended",
                        baseline_sha256=base_sha,
                        current_sha256=curr.sha256,
                        baseline_size=base_size,
                        current_size=curr.size,
                    )
                )
                continue

        # Log rotation detection when file was replaced/truncated
        if detect_rotation and isinstance(base_size, int) and curr.size != base_size:
            rotated_match = _find_rotated_match(
                rel,
                new_keys,
                current_hashes,
                current_paths,
                consumed_rotated_keys,
                base_sha=base_sha,
                base_size=base_size,
                chunk_size=chunk_size,
            )
            if rotated_match is not None:
                consumed_rotated_keys.add(rotated_match)
                report.results.append(
                    FileCheckResult(
                        rel_path=rel,
                        status=STATUS_ROTATED,
                        detail=f"Rotated to {rotated_match}",
                        baseline_sha256=base_sha,
                        current_sha256=curr.sha256,
                        baseline_size=base_size,
                        current_size=curr.size,
                        rotated_to=rotated_match,
                    )
                )
                continue

        report.results.append(
            FileCheckResult(
                rel_path=rel,
                status=STATUS_MODIFIED,
                baseline_sha256=base_sha,
                current_sha256=curr.sha256,
                baseline_size=base_size,
                current_size=curr.size,
            )
        )

    # Check newly discovered files not in baseline (and not matched as rotated archive)
    for rel in sorted(new_keys):
        if rel in consumed_rotated_keys:
            continue
        curr = current_hashes[rel]
        report.results.append(
            FileCheckResult(
                rel_path=rel,
                status=STATUS_NEW,
                current_sha256=curr.sha256,
                current_size=curr.size,
            )
        )

    # Any hash errors on untracked files
    for rel in sorted(set(hash_errors.keys()) - scoped_keys):
        report.results.append(
            FileCheckResult(
                rel_path=rel,
                status=STATUS_ERROR,
                detail=hash_errors[rel],
            )
        )

    store.append_audit(
        "check",
        target=str(raw_target),
        details={"counts": report.counts, "discrepancies": report.has_discrepancies},
    )
    return report


def _looks_like_rotated_name(original_rel: str, candidate_rel: str) -> bool:
    """Return True if `candidate_rel` matches common log rotation naming for `original_rel`.

    Requires both files to live in the same directory and match patterns such as:
    - `auth.log.1`, `auth.log-20261229`, `auth.log_old`
    - `auth.2026-12-29.log`, `auth-20261229.log`
    """
    orig = PurePosixPath(original_rel)
    cand = PurePosixPath(candidate_rel)
    if orig.parent != cand.parent or orig.name == cand.name:
        return False

    orig_name = orig.name
    cand_name = cand.name
    for sep in (".", "-", "_"):
        if cand_name.startswith(orig_name + sep):
            return True

    if orig.suffix:
        stem = orig.stem
        for sep in (".", "-", "_"):
            if cand_name.startswith(stem + sep) and cand_name.endswith(orig.suffix):
                return True

    return False


def _find_rotated_match(
    original_rel: str,
    new_keys: list[str],
    current_hashes: dict[str, FileHashResult],
    current_paths: dict[str, Path],
    consumed: set[str],
    base_sha: str | None,
    base_size: int | None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> str | None:
    if not base_sha or not isinstance(base_size, int) or base_size <= 0:
        return None
    for candidate in new_keys:
        if candidate in consumed:
            continue
        if not _looks_like_rotated_name(original_rel, candidate):
            continue
        cand_hash = current_hashes[candidate]
        if cand_hash.size < base_size:
            continue
        cand_path = current_paths[candidate]
        try:
            prefix_digest = hash_prefix(
                cand_path,
                base_size,
                chunk_size=chunk_size,
                expected_ino=cand_hash.ino,
                expected_dev=cand_hash.dev,
                expected_size=cand_hash.size,
            )
        except (FileChangedDuringHashError, OSError):
            continue
        if prefix_digest == base_sha:
            return candidate
    return None
