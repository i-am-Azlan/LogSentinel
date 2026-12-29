"""Terminal and JSON report formatters for LogSentinel."""

from __future__ import annotations

import json
from typing import Any

from .integrity import (
    STATUS_APPENDED,
    STATUS_ERROR,
    STATUS_MISSING,
    STATUS_MODIFIED,
    STATUS_NEW,
    STATUS_OK,
    STATUS_ROTATED,
    IntegrityReport,
)

STATUS_LABELS = {
    STATUS_OK: "[OK]",
    STATUS_APPENDED: "[APPENDED]",
    STATUS_ROTATED: "[ROTATED]",
    STATUS_MODIFIED: "[MODIFIED]",
    STATUS_MISSING: "[MISSING]",
    STATUS_NEW: "[NEW]",
    STATUS_ERROR: "[ERROR]",
}


def format_terminal_report(report: IntegrityReport) -> str:
    """Format an IntegrityReport into a crisp, readable terminal report."""
    lines: list[str] = ["LogSentinel Integrity Report", ""]

    if not report.results:
        lines.append("(no files found)")
    else:
        max_tag_len = max(
            (len(STATUS_LABELS.get(r.status, f"[{r.status}]")) for r in report.results),
            default=10,
        )
        for item in report.results:
            tag = STATUS_LABELS.get(item.status, f"[{item.status}]")
            suffix = f" ({item.detail})" if item.detail else ""
            lines.append(f"{tag:<{max_tag_len}} {item.rel_path}{suffix}")

    c = report.counts
    lines.append("")
    lines.append(f"Files checked: {report.files_checked}")
    lines.append(f"Unchanged:     {c[STATUS_OK]}")
    if c[STATUS_APPENDED]:
        lines.append(f"Appended:      {c[STATUS_APPENDED]}")
    if c[STATUS_ROTATED]:
        lines.append(f"Rotated:       {c[STATUS_ROTATED]}")
    lines.append(f"Modified:      {c[STATUS_MODIFIED]}")
    lines.append(f"Missing:       {c[STATUS_MISSING]}")
    lines.append(f"New:           {c[STATUS_NEW]}")
    if c[STATUS_ERROR]:
        lines.append(f"Errors:        {c[STATUS_ERROR]}")

    if report.skipped_symlinks:
        lines.append("")
        lines.append(f"Symlinks skipped: {len(report.skipped_symlinks)}")

    lines.append("")
    verdict = "DISCREPANCIES FOUND" if report.has_discrepancies else "VERIFIED"
    lines.append(f"Integrity check: {verdict}")
    return "\n".join(lines)


def format_json_report(report: IntegrityReport) -> str:
    """Serialize an IntegrityReport as pretty-printed JSON."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=False)


def format_status_terminal(status_info: dict[str, Any]) -> str:
    """Format baseline status metadata for the terminal."""
    lines = [
        "LogSentinel Status",
        "",
        f"Manifest:    {status_info['manifest_path']}",
        f"Secret key:  {status_info['secret_path']}",
        f"Audit log:   {status_info['audit_path']}",
        f"HMAC valid:  {'YES' if status_info['hmac_valid'] else 'NO'}",
        f"Root path:   {status_info['root']}",
        f"Tracked:     {status_info['tracked_files']} file(s)",
        f"Created:     {status_info['created_at']}",
        f"Updated:     {status_info['updated_at']}",
    ]
    return "\n".join(lines)
