"""Plain-text summary formatter for deterministic AuditReport dictionaries."""

from __future__ import annotations

from typing import Any


def generate_summary(report: dict[str, Any]) -> str:
    """Format an AssessmentSummary and per-rule FindingStatus list into text."""
    lines = [f"Audit Report: {report.get('site', 'unknown')}"]
    summary = report.get("summary") or {}
    counts = summary.get("counts") or {}
    if counts:
        lines.append(
            "Counts: "
            f"PASS={counts.get('PASS', 0)}, "
            f"FAIL={counts.get('FAIL', 0)}, "
            f"NEEDS_REVIEW={counts.get('NEEDS_REVIEW', 0)}, "
            f"NOT_ASSESSED={counts.get('NOT_ASSESSED', 0)}, "
            f"SCAN_ERROR={counts.get('SCAN_ERROR', 0)}"
        )
    if summary.get("incomplete_reason"):
        lines.append(f"Incomplete Scan Notice: {summary['incomplete_reason']}")

    for f in report.get("findings") or report.get("rules", []):
        lines.append(f"[{f.get('status', 'UNKNOWN')}] {f.get('id')} ({f.get('section', '')}): {f.get('explanation', '')}")
        if f.get("recommendation"):
            lines.append(f"  Recommendation: {f['recommendation']}")

    if summary.get("disclaimer"):
        lines.append(f"Disclaimer: {summary['disclaimer']}")
    return "\n".join(lines)
