"""Single-file and recursive directory scanner with strict containment and symlink safety."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Iterable


@dataclass
class ScanError:
    """Represents a file or directory that could not be accessed."""

    path: Path
    reason: str


@dataclass
class ScanResult:
    """Files discovered during a scan along with skipped symlinks and errors."""

    target: Path
    root: Path
    is_single_file: bool
    files: list[Path] = field(default_factory=list)
    skipped_symlinks: list[Path] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)


def normalize_rel_path(path: Path, root: Path) -> str:
    """Return a validated, normalized POSIX-style relative path contained within `root`."""
    return resolve_within_root(path, root)


def _norm_abs(path: Path) -> str:
    """Normalize a path for cross-platform (including Windows case-insensitive) comparison."""
    return os.path.normcase(os.path.abspath(str(path)))


def is_junction_path(path: Path) -> bool:
    """Return True if `path` is a Windows NTFS junction (reparse point)."""
    fn = getattr(os.path, "isjunction", None)
    try:
        if fn is not None:
            return bool(fn(path))
        # Python < 3.12 has no os.path.isjunction: read the reparse tag directly.
        st = os.lstat(path)
    except (OSError, ValueError):
        return False
    mount_point = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
    return getattr(st, "st_reparse_tag", 0) == mount_point


def is_link_or_junction(path: Path) -> bool:
    """Return True if `path` is a symbolic link or Windows junction."""
    try:
        return path.is_symlink() or is_junction_path(path)
    except OSError:
        return False


def _entry_is_link_or_junction(entry: os.DirEntry[str], entry_path: Path) -> bool:
    if entry.is_symlink():
        return True
    entry_junction = getattr(entry, "is_junction", None)
    if entry_junction is not None:
        try:
            return bool(entry_junction())
        except OSError:
            return False
    return is_junction_path(entry_path)


def validate_manifest_rel_path(rel: str) -> None:
    """Validate that a manifest entry key is a safe, relative POSIX path.

    Rejects empty strings, NUL bytes, backslashes, absolute paths (POSIX or
    Windows drive/UNC), `.`, and any `..` traversal component.
    """
    if not isinstance(rel, str) or not rel:
        raise ValueError(f"Manifest entry path must be a non-empty string: {rel!r}")
    if "\x00" in rel:
        raise ValueError(f"Manifest entry path contains NUL byte: {rel!r}")
    if "\\" in rel:
        raise ValueError(f"Manifest entry path must use POSIX '/' separators: {rel!r}")
    if rel.startswith("/"):
        raise ValueError(f"Manifest entry path must not be absolute: {rel!r}")

    win_path = PureWindowsPath(rel)
    if win_path.drive or win_path.is_absolute():
        raise ValueError(f"Manifest entry path must not include a drive or root: {rel!r}")

    parts = rel.split("/")
    if any(p == ".." for p in parts):
        raise ValueError(f"Manifest entry path must not contain '..' traversal: {rel!r}")
    if rel == "." or all(p in ("", ".") for p in parts):
        raise ValueError(f"Manifest entry path must reference a file, not root: {rel!r}")


def resolve_within_root(path: Path, root: Path, allow_root: bool = False) -> str:
    """Validate that `path` resolves inside `root` and return its POSIX relative path.

    Handles Windows case-insensitive paths, cross-drive paths, symlinks, and
    junctions by resolving both paths before calling `Path.relative_to()`.
    """
    resolved_root = Path(root).resolve(strict=False)
    resolved_path = Path(path).resolve(strict=False)

    try:
        rel_path = resolved_path.relative_to(resolved_root)
    except ValueError:
        if os.name == "nt":
            norm_root = Path(os.path.normcase(str(resolved_root)))
            norm_path = Path(os.path.normcase(str(resolved_path)))
            try:
                norm_rel = norm_path.relative_to(norm_root)
            except ValueError as exc:
                raise ValueError(
                    f"Path is outside baseline root {resolved_root}: {path}"
                ) from exc
            # Preserve original component casing from resolved_path
            depth = len(norm_rel.parts)
            if depth == 0:
                rel_path = Path(".")
            else:
                rel_path = Path(*resolved_path.parts[-depth:])
        else:
            raise ValueError(
                f"Path is outside baseline root {resolved_root}: {path}"
            )

    rel_str = rel_path.as_posix()
    if rel_str == ".":
        if allow_root:
            return "."
        raise ValueError(f"Path resolves to baseline root itself, not a file: {path}")

    validate_manifest_rel_path(rel_str)
    return rel_str


def is_path_excluded(path: Path, excluded_prefixes: set[str]) -> bool:
    """Return True if `path` matches or lies inside any excluded prefix."""
    if not excluded_prefixes:
        return False
    candidate = _norm_abs(path)
    sep = os.sep
    for prefix in excluded_prefixes:
        if candidate == prefix or candidate.startswith(prefix.rstrip(sep) + sep):
            return True
    return False


def scan_target(
    target: Path,
    follow_symlinks: bool = False,
    exclude_paths: Iterable[Path] | None = None,
) -> ScanResult:
    """Scan a single file or recursively scan a directory.

    Symbolic links and Windows junctions are skipped by default to avoid
    traversal outside the target tree and infinite directory loops. When
    `follow_symlinks=True`, visited `(st_dev, st_ino)` pairs are tracked to
    prevent cycles and broken links are recorded as errors.

    Paths listed in `exclude_paths` (and any files underneath them) are skipped
    so LogSentinel never baselines or checks its own state/secret/audit files.
    """
    raw = Path(target)
    if not raw.exists() and not is_link_or_junction(raw):
        raise FileNotFoundError(f"Target path does not exist: {raw}")

    excluded_prefixes = {_norm_abs(p.resolve(strict=False)) for p in (exclude_paths or ())}

    if is_link_or_junction(raw) and not follow_symlinks:
        return ScanResult(
            target=raw,
            root=raw.parent.resolve(strict=False),
            is_single_file=True,
            skipped_symlinks=[raw],
        )

    resolved = raw.resolve(strict=False)
    if is_path_excluded(resolved, excluded_prefixes):
        raise ValueError(
            f"Refusing to scan LogSentinel internal storage path: {resolved}"
        )

    if resolved.is_file():
        return ScanResult(
            target=resolved,
            root=resolved.parent,
            is_single_file=True,
            files=[resolved],
        )

    result = ScanResult(
        target=resolved,
        root=resolved,
        is_single_file=False,
    )
    visited_dirs: set[tuple[int, int]] = set()
    _walk_dir(
        resolved,
        result,
        follow_symlinks=follow_symlinks,
        visited_dirs=visited_dirs,
        excluded_prefixes=excluded_prefixes,
    )
    result.files.sort(key=lambda p: resolve_within_root(p, resolved))
    return result


def _walk_dir(
    directory: Path,
    result: ScanResult,
    follow_symlinks: bool,
    visited_dirs: set[tuple[int, int]],
    excluded_prefixes: set[str],
) -> None:
    if is_path_excluded(directory, excluded_prefixes):
        return

    try:
        dir_stat = os.stat(directory)
    except OSError as exc:
        result.errors.append(ScanError(path=directory, reason=str(exc)))
        return

    dir_id = (dir_stat.st_dev, dir_stat.st_ino)
    if dir_id in visited_dirs:
        return
    visited_dirs.add(dir_id)

    try:
        with os.scandir(directory) as entries:
            sorted_entries = sorted(entries, key=lambda e: e.name)
    except OSError as exc:
        result.errors.append(ScanError(path=directory, reason=str(exc)))
        return

    for entry in sorted_entries:
        entry_path = Path(entry.path)
        try:
            is_link = _entry_is_link_or_junction(entry, entry_path)
        except OSError as exc:
            result.errors.append(ScanError(path=entry_path, reason=str(exc)))
            continue

        if is_link and not follow_symlinks:
            result.skipped_symlinks.append(entry_path)
            continue

        if is_path_excluded(entry_path, excluded_prefixes):
            continue

        try:
            is_dir = entry.is_dir(follow_symlinks=follow_symlinks)
            is_file = entry.is_file(follow_symlinks=follow_symlinks)
        except OSError as exc:
            result.errors.append(ScanError(path=entry_path, reason=str(exc)))
            continue

        if is_dir:
            _walk_dir(
                entry_path,
                result,
                follow_symlinks=follow_symlinks,
                visited_dirs=visited_dirs,
                excluded_prefixes=excluded_prefixes,
            )
        elif is_file:
            result.files.append(entry_path)
        elif is_link and follow_symlinks:
            result.errors.append(ScanError(path=entry_path, reason="Broken symbolic link"))
