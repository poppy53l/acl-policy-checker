"""Human-readable and machine-readable report rendering."""

from __future__ import annotations

from typing import Any

from .engine import Finding, Outcome, Summary, summarise


def render_text(
    name: str,
    description: str,
    findings: list[Finding],
    *,
    show_all: bool = False,
) -> str:
    """Render one configuration result as plain text."""
    summary = summarise(findings)
    lines = [f"=== {name} ==="]
    if description:
        lines.append(description)
    lines.append(
        f"{summary.checks} checks | {summary.violations} violations | {summary.outages} outages"
    )
    lines.append("")

    shown = [finding for finding in findings if show_all or finding.outcome is not Outcome.OK]
    for finding in shown:
        wanted = "permit" if finding.intended else "deny"
        actual = "allowed" if finding.actual else "blocked"
        lines.append(
            f"  {finding.outcome.value:<9} {finding.flow.label}: "
            f"policy says {wanted}, network {actual}"
        )
        lines.append(f"            reason: {finding.reason}")

    if not shown:
        lines.append("  No mismatches.")
    lines.append("")
    lines.append(
        "Result: PASS"
        if summary.mismatches == 0
        else f"Result: FAIL ({summary.mismatches} mismatches)"
    )
    return "\n".join(lines)


def render_json(
    name: str,
    description: str,
    findings: list[Finding],
    *,
    show_all: bool = False,
) -> dict[str, Any]:
    """Build a JSON-serialisable result object for one configuration."""
    summary = summarise(findings)
    shown = findings if show_all else [f for f in findings if f.outcome is not Outcome.OK]
    return {
        "config": name,
        "description": description,
        "result": "pass" if summary.mismatches == 0 else "fail",
        "summary": summary.to_dict(),
        "findings": [finding.to_dict() for finding in shown],
    }


def summary_line(summary: Summary) -> str:
    """One-line summary used by suite output."""
    return f"{summary.checks} checks, {summary.violations} violations, {summary.outages} outages"
