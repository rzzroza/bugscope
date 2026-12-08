"""SSTI detection — Phase 2, arithmetic canary only.

Sends harmless arithmetic probes in the common template syntaxes
({{31337*3}}, ${31337*3}, <%=31337*3%>, #{31337*3}). If the evaluated
result (94011) appears instead of the literal probe, input reaches a
server-side template engine. No config/env/object traversal, no RCE chains.
"""

from __future__ import annotations

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._fuzz import baseline, param_targets, probe_value
from bugscope.modules.base import BaseModule

RESULT = "94011"  # 31337 * 3 — distinctive enough that pages rarely contain it naturally
PAYLOADS = ("{{31337*3}}", "${31337*3}", "<%=31337*3%>", "#{31337*3}")


def ssti_evaluated(text: str, payload: str) -> bool:
    """Pure helper (unit-testable)."""
    return RESULT in text and payload not in text


class SstiModule(BaseModule):
    name = "ssti"
    title = "Server-Side Template Injection (detector)"
    check_id = "WB-SSTI"
    phase = 2
    implemented = True
    description = "Harmless arithmetic canaries per template syntax; evaluated result = SSTI candidate."

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        cache: dict = {}
        for target in param_targets(ctx, limit=12):
            base = baseline(ctx, target, cache)
            if base is None or RESULT in base.text:
                continue
            for payload in PAYLOADS:
                probe = probe_value(ctx, target, payload)
                if probe is None:
                    continue
                if ssti_evaluated(probe.text, payload):
                    findings.append(Finding(
                        module=self.name, title="Server-side template evaluation detected",
                        severity=Severity.HIGH, url=target.url,
                        description=(
                            f"Parameter '{target.param}' evaluated the arithmetic probe {payload} "
                            f"to {RESULT} server-side. User input reaches a template engine — "
                            "SSTI, commonly a path to RCE. Identify the engine manually; this "
                            "module stops at detection."
                        ),
                        remediation="Never render user input as a template; pass it as data variables. "
                                    "Sandbox the engine (e.g. Jinja2 SandboxedEnvironment) as "
                                    "defense-in-depth.",
                        evidence={"param": target.param, "method": target.method, "payload": payload,
                                  "evaluated_result": RESULT},
                        cwe="CWE-1336", owasp="A03:2021 Injection",
                        retest=f"Re-probe '{target.param}' with {payload}: expect the literal text back, not {RESULT}."))
                    break
        return findings
