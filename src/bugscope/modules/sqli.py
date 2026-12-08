"""SQL injection detection — Phase 2, detection only.

Two non-destructive techniques, no data extraction:
  1. Error-based: a single-quote probe; a *new* SQL error signature vs the
     baseline response strongly indicates injectability.
  2. Boolean-based differential: TRUE (' AND '1'='1) vs FALSE (' AND '1'='2')
     probes; TRUE tracking the baseline while FALSE diverges flags a candidate.
Time-based probes are deliberately not sent by default (slow, noisy);
use a dedicated DAST scanner against your own staging for depth checks.
"""

from __future__ import annotations

import difflib
import re

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._fuzz import baseline, param_targets, probe_value
from bugscope.modules.base import BaseModule

SQL_ERROR_PATTERNS = [
    r"you have an error in your sql syntax",
    r"sqlstate(\[[0-9a-z]+\])?",
    r"ora-\d{5}",
    r"microsoft ole db provider for sql server",
    r"postgresql.*error",
    r"pg_query\(\)",
    r"sqlite3\.operationalerror|unrecognized token",
    r"mysql_fetch|mysqli?_",
    r"syntax error.*sql",
]
_COMPILED = [re.compile(p, re.IGNORECASE) for p in SQL_ERROR_PATTERNS]


def sql_error_signature(text: str) -> str:
    """Pure helper (unit-testable): first matching signature label, or ''."""
    for pattern, compiled in zip(SQL_ERROR_PATTERNS, _COMPILED):
        if compiled.search(text):
            return pattern
    return ""


def _similarity(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, a[:20000], b[:20000]).ratio()


def is_boolean_differential(baseline_text: str, true_text: str, false_text: str) -> bool:
    """Pure helper (unit-testable)."""
    true_sim = _similarity(baseline_text, true_text)
    false_sim = _similarity(baseline_text, false_text)
    return true_sim >= 0.90 and false_sim <= 0.85 and (true_sim - false_sim) >= 0.10


class SqliModule(BaseModule):
    name = "sqli"
    title = "SQL Injection (detection)"
    check_id = "WB-SQLI"
    phase = 2
    implemented = True
    description = "Error-based and boolean-differential SQLi detection per parameter. No extraction."

    @staticmethod
    def _wrap(orig: str, clause: str) -> str:
        if orig.isdigit():
            return f"{orig} {clause}" if clause.startswith("AND") else f"{orig}'"
        return f"{orig}' {clause}" if clause.startswith("AND") else f"{orig}'"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        cache: dict = {}
        for target in param_targets(ctx, limit=20):
            base = baseline(ctx, target, cache)
            if base is None:
                continue
            # 1) error-based
            err = probe_value(ctx, target, self._wrap(target.base_value(), "'"))
            signature = ""
            if err is not None:
                signature = sql_error_signature(err.text)
                if signature and not sql_error_signature(base.text):
                    findings.append(Finding(
                        module=self.name, title="SQL error reflected (likely SQL injection)",
                        severity=Severity.HIGH, url=target.url,
                        description=(
                            f"Parameter '{target.param}' produced a database error signature that the "
                            "baseline response lacks. Treat as injectable until proven otherwise and "
                            "verify manually (parameterized queries audit)."
                        ),
                        remediation="Use parameterized queries/prepared statements everywhere; "
                                    "never concatenate input into SQL; suppress DB errors from clients.",
                        evidence={"param": target.param, "method": target.method,
                                  "error_signature": signature, "status": str(err.status)},
                        cwe="CWE-89", owasp="A03:2021 Injection",
                        retest=f"Re-probe '{target.param}' = ' : expect no SQL error output."))
                    continue
            # 2) boolean differential
            true_r = probe_value(ctx, target, self._wrap(target.base_value(), "AND '1'='1" if not target.base_value().isdigit() else "AND 1=1"))
            false_r = probe_value(ctx, target, self._wrap(target.base_value(), "AND '1'='2" if not target.base_value().isdigit() else "AND 1=2"))
            if true_r is None or false_r is None:
                continue
            if is_boolean_differential(base.text, true_r.text, false_r.text):
                findings.append(Finding(
                    module=self.name, title="Boolean-based SQL injection candidate",
                    severity=Severity.MEDIUM, url=target.url,
                    description=(
                        f"Parameter '{target.param}': the TRUE condition tracked the baseline response "
                        "while the FALSE condition diverged, the classic boolean-blind SQLi pattern. "
                        "Confirm manually — WAF/interceptor artifacts can mimic this."
                    ),
                    remediation="Use parameterized queries/prepared statements; add query-structure "
                                "tests for every input that reaches SQL.",
                    evidence={"param": target.param, "method": target.method,
                              "baseline_status": str(base.status),
                              "true_status": str(true_r.status), "false_status": str(false_r.status)},
                    cwe="CWE-89", owasp="A03:2021 Injection",
                    retest=f"Re-run both boolean probes on '{target.param}': responses should no longer differ."))
        return findings
