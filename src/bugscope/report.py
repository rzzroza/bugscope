"""Reporters: JSON (for tooling/SIEM) + Markdown (for humans).

Finding layout follows a structured pen-test report template:
severity, scope, CWE/OWASP, reproduction-ready evidence, remediation,
retest notes. Evidence is redacted/truncated before it reaches disk.
"""

from __future__ import annotations

import json

from bugscope.models import Finding, Severity

SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]

_REDACT_KEYS = ("cookie", "token", "authorization", "secret", "password")


def redact_evidence(evidence: dict) -> dict:
    clean = {}
    for key, value in evidence.items():
        text = str(value)
        if any(k in key.lower() for k in _REDACT_KEYS):
            text = text[:8] + "…<redacted>" if len(text) > 8 else "<redacted>"
        elif len(text) > 300:
            text = text[:300] + "…<truncated>"
        clean[key] = text
    return clean


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (f.severity.rank, f.module, f.title))


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s.value: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity.value] += 1
    return counts


def build_report_dict(meta: dict, findings: list[Finding]) -> dict:
    ordered = sort_findings(findings)
    return {
        **meta,
        "summary": severity_counts(ordered),
        "findings": [
            {**f.to_dict(), "evidence": redact_evidence(f.evidence)} for f in ordered
        ],
    }


def write_json(path: str, meta: dict, findings: list[Finding]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(build_report_dict(meta, findings), fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def render_markdown(meta: dict, findings: list[Finding]) -> str:
    ordered = sort_findings(findings)
    counts = severity_counts(ordered)
    lines = [
        f"# Web Bug-Hunting Report — {meta.get('target', '')}",
        "",
        f"- Tool: bugscope {meta.get('tool_version', '')}",
        f"- Scan started (UTC): {meta.get('started_at', '')}",
        f"- Modules run: {', '.join(meta.get('modules_run', []))}",
        "",
        "> Authorized testing only. Every check in this report ran against a "
        "target the operator confirmed they own or have written permission to test.",
        "",
        "## Risk Summary",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for sev in SEVERITY_ORDER:
        lines.append(f"| {sev.value.capitalize()} | {counts[sev.value]} |")
    lines += ["", "## Findings", ""]

    if not ordered:
        lines.append("_No findings._")
        lines.append("")
        return "\n".join(lines)

    for i, f in enumerate(ordered, start=1):
        ev = redact_evidence(f.evidence)
        lines += [
            f"## #{i} — {f.title}",
            "",
            f"**Severity:** {f.severity.value.capitalize()}  ",
            f"**Module:** `{f.module}`  ",
            f"**Affected URL:** {f.url}  ",
        ]
        if f.cwe:
            lines.append(f"**CWE:** {f.cwe}  ")
        if f.owasp:
            lines.append(f"**OWASP:** {f.owasp}  ")
        lines += [
            "",
            "### Summary",
            "",
            f.description,
            "",
            "### Evidence",
            "",
        ]
        if ev:
            lines += [f"- `{k}`: {v}" for k, v in ev.items()]
        else:
            lines.append("- (none captured)")
        lines += [
            "",
            "### Remediation",
            "",
            f.remediation,
            "",
            "### Notes for Retest",
            "",
            f.retest or "Re-run the same module against the same URL and confirm the finding is gone.",
            "",
        ]
    return "\n".join(lines)


def write_markdown(path: str, meta: dict, findings: list[Finding]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_markdown(meta, findings))
