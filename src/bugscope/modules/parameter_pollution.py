"""HTTP Parameter Pollution — Phase 2.

Sends each discovered parameter twice with two distinct markers. If both
values surface in the response, the stack keeps/uses duplicates — a
precedence-confusion surface (first-wins vs last-wins between WAF,
gateway and app) worth reviewing, especially on logic-sensitive names
(id, role, price, redirect, token...). Detection only: markers are inert.
"""

from __future__ import annotations

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._fuzz import execute_pairs, param_targets
from bugscope.modules.base import BaseModule

MARKER_A = "wbbpollaaa"
MARKER_B = "wbbpollbbb"

SENSITIVE_HINTS = (
    "id", "user", "role", "admin", "price", "amount", "redirect", "url",
    "token", "auth", "permission", "account", "owner", "tenant",
)


def both_reflected(text: str) -> bool:
    """Pure helper (unit-testable)."""
    return MARKER_A in text and MARKER_B in text


def is_sensitive(param: str) -> bool:
    lowered = param.lower()
    return any(hint in lowered for hint in SENSITIVE_HINTS)


class ParameterPollutionModule(BaseModule):
    name = "parameter_pollution"
    title = "HTTP Parameter Pollution"
    check_id = "WB-PARAMETER-POLLUTION"
    phase = 2
    implemented = True
    description = "Duplicate-parameter probes; both-values-reflected or sensitive-param duplicates are flagged."

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        # Duplicate-key pollution is a form/query concept; JSON bodies use
        # objects (duplicate keys don't survive parsing), so skip JSON targets.
        for target in param_targets(ctx, limit=20):
            if getattr(target, "kind", "param") != "param":
                continue
            pairs = tuple(
                [(k, v) for k, v in target.base_params if k != target.param]
                + [(target.param, MARKER_A), (target.param, MARKER_B)]
            )
            resp = execute_pairs(ctx, target, pairs)
            if resp is None:
                continue
            sensitive = is_sensitive(target.param)
            if both_reflected(resp.text):
                findings.append(Finding(
                    module=self.name, title="Duplicate parameter values both reflected (possible HPP)",
                    severity=Severity.LOW if sensitive else Severity.INFO, url=target.url,
                    description=(
                        f"Parameter '{target.param}' sent twice was reflected with both values, so at "
                        "least one layer preserves duplicates. If another layer (WAF/gateway/backend) "
                        "picks first-vs-last differently, validation can be bypassed"
                        + (" — this parameter looks security/logic-sensitive, review it first." if sensitive else ".")
                    ),
                    remediation="Reject duplicate parameters for non-array fields at the edge/app; "
                                "document one canonical parsing rule across WAF, gateway and backend.",
                    evidence={"param": target.param, "method": target.method,
                              "status": str(resp.status), "sensitive_name": str(sensitive)},
                    cwe="CWE-235",
                    retest=f"Re-send '{target.param}' twice: expect a 400 or single canonical value."))
        return findings
