"""Command-line interface for LogSentinel."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .baseline import (
    BaselineExistsError,
    BaselineNotFoundError,
    BaselinePaths,
    BaselineStore,
    BaselineTamperedError,
)
from .hashing import DEFAULT_CHUNK_SIZE
from .integrity import (
    IncompleteOperationError,
    check_integrity,
    init_baseline,
    reinit_baseline,
    update_baseline,
)
from .monitor import watch_target
from .reporting import (
    format_json_report,
    format_status_terminal,
    format_terminal_report,
)
from .security import LockTimeoutError

EXIT_OK = 0
EXIT_DISCREPANCY = 1
EXIT_TAMPERED = 2
EXIT_ERROR = 3
EXIT_INCOMPLETE = 4


def _confirm_action(prompt: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        print(
            "Refusing to overwrite trusted baseline hashes without confirmation. "
            "Re-run with --yes (-y) to confirm.",
            file=sys.stderr,
        )
        return False
    try:
        answer = input(f"{prompt} [y/N]: ").strip().lower()
    except EOFError:
        return False
    return answer in {"y", "yes"}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logsentinel",
        description="LogSentinel — Secure, zero-dependency log file integrity monitoring.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"logsentinel {__version__}",
    )
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=None,
        help="Directory for manifest, secret key, and audit log (default: .logsentinel).",
    )
    parser.add_argument(
        "--secret-file",
        type=Path,
        default=None,
        help="Path to separately stored HMAC secret key file.",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=DEFAULT_CHUNK_SIZE,
        help=f"Chunk size in bytes for SHA-256 hashing (default: {DEFAULT_CHUNK_SIZE}).",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # init
    p_init = subparsers.add_parser("init", help="Initialize a new trusted baseline.")
    p_init.add_argument("target", type=Path, help="Log file or directory to baseline.")
    p_init.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symbolic links during scanning (disabled by default).",
    )

    # check
    p_check = subparsers.add_parser("check", help="Verify files against the trusted baseline.")
    p_check.add_argument("target", type=Path, help="Log file or directory to verify.")
    p_check.add_argument(
        "--append-aware",
        action="store_true",
        help="Allow append-only growth where original bytes match the baseline hash.",
    )
    p_check.add_argument(
        "--detect-rotation",
        action="store_true",
        help="Verify rotated files using the full baseline-prefix SHA-256 hash.",
    )
    p_check.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symbolic links during scanning (disabled by default).",
    )
    p_check.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit the report as structured JSON.",
    )

    # update
    p_update = subparsers.add_parser("update", help="Update trusted baseline hashes for a path.")
    p_update.add_argument("target", type=Path, help="Log file or directory to update.")
    p_update.add_argument(
        "-y", "--yes",
        action="store_true",
        help="Confirm overwriting trusted hashes without interactive prompt.",
    )
    p_update.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symbolic links during scanning (disabled by default).",
    )

    # reinit
    p_reinit = subparsers.add_parser(
        "reinit",
        help="Replace the entire baseline and rotate the HMAC secret key.",
    )
    p_reinit.add_argument("target", type=Path, help="Log file or directory to re-baseline.")
    p_reinit.add_argument(
        "-y", "--yes",
        action="store_true",
        help="Confirm replacing the trusted baseline without interactive prompt.",
    )
    p_reinit.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symbolic links during scanning (disabled by default).",
    )

    # status
    p_status = subparsers.add_parser("status", help="Show baseline status and verify HMAC.")
    p_status.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit status information as JSON.",
    )

    # watch
    p_watch = subparsers.add_parser(
        "watch",
        help="Continuously monitor a log file or directory.",
    )
    p_watch.add_argument("target", type=Path, help="Log file or directory to monitor.")
    p_watch.add_argument(
        "--interval",
        type=float,
        default=5.0,
        help="Seconds between integrity checks (default: 5.0).",
    )
    p_watch.add_argument(
        "--iterations",
        type=int,
        default=0,
        help="Number of checks to execute before exiting (0 = run until Ctrl+C).",
    )
    p_watch.add_argument(
        "--append-aware",
        action="store_true",
        help="Allow append-only growth where original bytes match the baseline hash.",
    )
    p_watch.add_argument(
        "--detect-rotation",
        action="store_true",
        help="Verify rotated files using the full baseline-prefix SHA-256 hash.",
    )
    p_watch.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symbolic links during scanning (disabled by default).",
    )
    p_watch.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit each report as JSON.",
    )

    # audit
    p_audit = subparsers.add_parser("audit", help="Display recent baseline audit trail events.")
    p_audit.add_argument(
        "--limit",
        type=int,
        default=25,
        help="Maximum number of recent audit events to show (default: 25).",
    )
    p_audit.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit audit records as JSON.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.chunk_size <= 0:
        print("Error: --chunk-size must be a positive integer.", file=sys.stderr)
        return EXIT_ERROR

    paths = BaselinePaths.resolve(state_dir=args.state_dir, secret_file=args.secret_file)
    store = BaselineStore(paths=paths)

    try:
        if args.command == "init":
            manifest, warnings = init_baseline(
                store=store,
                target=args.target,
                chunk_size=args.chunk_size,
                follow_symlinks=args.follow_symlinks,
            )
            count = len(manifest.get("entries", {}))
            key_id = manifest.get("key_id")
            key_display = paths.key_path_for(key_id) if key_id else paths.secret_path
            print(f"Baseline initialized with {count} file(s).")
            print(f"Manifest:   {paths.manifest_path}")
            print(f"Secret key: {key_display}")
            if key_id:
                print(f"Key ID:     {key_id}")
            for w in warnings:
                print(f"Warning: {w}", file=sys.stderr)
            return EXIT_OK

        if args.command == "check":
            report = check_integrity(
                store=store,
                target=args.target,
                chunk_size=args.chunk_size,
                follow_symlinks=args.follow_symlinks,
                append_aware=args.append_aware,
                detect_rotation=args.detect_rotation,
            )
            if args.json_output:
                print(format_json_report(report))
            else:
                print(format_terminal_report(report))
            return EXIT_DISCREPANCY if report.has_discrepancies else EXIT_OK

        if args.command == "update":
            if not _confirm_action(
                f"Update trusted baseline hashes for '{args.target}'?",
                assume_yes=args.yes,
            ):
                print("Update cancelled.", file=sys.stderr)
                return EXIT_ERROR
            _, stats, warnings = update_baseline(
                store=store,
                target=args.target,
                chunk_size=args.chunk_size,
                follow_symlinks=args.follow_symlinks,
            )
            print(
                f"Baseline updated (added: {stats['added']}, "
                f"updated: {stats['updated']}, removed: {stats['removed']})."
            )
            for w in warnings:
                print(f"Warning: {w}", file=sys.stderr)
            return EXIT_OK

        if args.command == "reinit":
            if not _confirm_action(
                f"Replace the entire baseline with '{args.target}' and rotate secret key?",
                assume_yes=args.yes,
            ):
                print("Reinitialization cancelled.", file=sys.stderr)
                return EXIT_ERROR
            manifest, warnings = reinit_baseline(
                store=store,
                target=args.target,
                chunk_size=args.chunk_size,
                follow_symlinks=args.follow_symlinks,
            )
            count = len(manifest.get("entries", {}))
            print(f"Baseline reinitialized with {count} file(s). Secret key rotated.")
            for w in warnings:
                print(f"Warning: {w}", file=sys.stderr)
            return EXIT_OK

        if args.command == "status":
            with store.lock():
                manifest = store._load_unlocked()
                perm_warnings = store.permission_warnings()
            key_id = manifest.get("key_id")
            key_display = paths.key_path_for(key_id) if key_id else paths.secret_path
            info = {
                "manifest_path": str(paths.manifest_path),
                "secret_path": str(key_display),
                "key_id": key_id,
                "audit_path": str(paths.audit_path),
                "hmac_valid": True,
                "root": manifest.get("root", ""),
                "tracked_files": len(manifest.get("entries", {})),
                "created_at": manifest.get("created_at", ""),
                "updated_at": manifest.get("updated_at", ""),
                "permission_warnings": perm_warnings,
            }
            if args.json_output:
                print(json.dumps(info, indent=2))
            else:
                print(format_status_terminal(info))
                for w in perm_warnings:
                    print(f"Warning: {w}", file=sys.stderr)
            return EXIT_OK

        if args.command == "watch":
            if args.iterations < 0:
                print("Error: --iterations must be non-negative.", file=sys.stderr)
                return EXIT_ERROR
            return watch_target(
                store=store,
                target=args.target,
                interval=args.interval,
                iterations=args.iterations,
                chunk_size=args.chunk_size,
                follow_symlinks=args.follow_symlinks,
                append_aware=args.append_aware,
                detect_rotation=args.detect_rotation,
                json_output=args.json_output,
            )

        if args.command == "audit":
            records = store.read_audit(limit=args.limit)
            if args.json_output:
                print(json.dumps(records, indent=2))
            else:
                if not records:
                    print("No audit trail entries found.")
                else:
                    print("LogSentinel Audit Trail\n")
                    for rec in records:
                        ts = rec.get("timestamp", "")
                        ev = rec.get("event", "")
                        user = rec.get("user", "")
                        tgt = rec.get("target", "")
                        print(f"[{ts}] {ev:<15} user={user} target={tgt}")
            return EXIT_OK

    except BaselineTamperedError as exc:
        print(f"SECURITY ALERT: {exc}", file=sys.stderr)
        return EXIT_TAMPERED
    except IncompleteOperationError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        for w in exc.warnings:
            print(f"  - {w}", file=sys.stderr)
        return EXIT_INCOMPLETE
    except LockTimeoutError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except (BaselineNotFoundError, BaselineExistsError, FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except OSError as exc:
        print(f"I/O Error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    return EXIT_ERROR
