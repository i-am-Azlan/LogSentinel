"""Continuous monitoring loop for LogSentinel."""

from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Callable

from .baseline import BaselineStore
from .hashing import DEFAULT_CHUNK_SIZE
from .integrity import IntegrityReport, check_integrity
from .reporting import format_json_report, format_terminal_report


def watch_target(
    store: BaselineStore,
    target: Path,
    interval: float = 5.0,
    iterations: int = 0,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    follow_symlinks: bool = False,
    append_aware: bool = False,
    detect_rotation: bool = False,
    json_output: bool = False,
    on_report: Callable[[IntegrityReport], None] | None = None,
) -> int:
    """Repeatedly check `target` at a fixed interval.

    Args:
        iterations: Number of checks to run (0 means run until interrupted).

    Returns:
        0 if no discrepancies were detected across runs, 1 if any were detected.
    """
    if interval <= 0:
        raise ValueError("interval must be a positive number of seconds")

    saw_discrepancy = False
    run_count = 0

    try:
        while True:
            report = check_integrity(
                store=store,
                target=target,
                chunk_size=chunk_size,
                follow_symlinks=follow_symlinks,
                append_aware=append_aware,
                detect_rotation=detect_rotation,
            )
            if report.has_discrepancies:
                saw_discrepancy = True

            if on_report is not None:
                on_report(report)
            elif json_output:
                print(format_json_report(report), flush=True)
            else:
                if run_count > 0:
                    print("\n" + ("-" * 40) + "\n", flush=True)
                print(format_terminal_report(report), flush=True)

            run_count += 1
            if iterations > 0 and run_count >= iterations:
                break
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nMonitoring stopped.", file=sys.stderr)

    return 1 if saw_discrepancy else 0
