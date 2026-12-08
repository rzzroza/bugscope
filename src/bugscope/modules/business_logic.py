"""Business-logic surface inventory — Phase 3, passive only.

Logic flaws (price/quantity tampering, workflow step-skipping, coupon
reuse, negative values, currency confusion) need workflow understanding
that a scanner cannot infer. This module therefore inventories the
logic-sensitive surface — state-changing forms and client-controllable
parameters whose names imply money, quantity, state, or privilege —
so a human can test each workflow deliberately with test accounts.
No values are tampered with by this module.
"""

from __future__ import annotations

from urllib.parse import urlparse

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._fuzz import ensure_surface
from bugscope.modules.base import BaseModule

LOGIC_HINTS = (
    "price", "quantity", "qty", "amount", "discount", "coupon", "total",
    "balance", "credit", "role", "status", "state", "step", "payment",
    "currency", "stock", "inventory", "limit",
)


def is_logic_sensitive(name: str) -> bool:
    """Pure helper (unit-testable)."""
    lowered = (name or "").lower()
    return any(hint in lowered for hint in LOGIC_HINTS)


class BusinessLogicModule(BaseModule):
    name = "business_logic"
    title = "Business Logic Surface"
    check_id = "WB-BUSINESS-LOGIC"
    phase = 3
    implemented = True
    description = "Passive inventory of logic-sensitive forms/parameters for manual workflow testing."

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        ensure_surface(ctx)
        seen: set[tuple] = set()

        for form in ctx.forms:
            if form["method"] != "POST":
                continue
            sensitive = [n for n in form["inputs"] if is_logic_sensitive(n)]
            key = ("form", form["action"])
            if sensitive and key not in seen:
                seen.add(key)
                findings.append(Finding(
                    module=self.name, title="Logic-sensitive state-changing form",
                    severity=Severity.LOW, url=form["action"],
                    description=(
                        "Fields (" + ", ".join(sensitive) + ") suggest money/quantity/state "
                        "handling. Test manually with test accounts: server-side recomputation "
                        "of prices/totals, negative/zero quantities, step-skipping in "
                        "multi-step flows, coupon/shares applied twice, currency mismatches."
                    ),
                    remediation="Recompute every money/state decision server-side; validate "
                                "workflow state transitions on the server for each step.",
                    evidence={"inputs": ", ".join(form["inputs"])},
                    cwe="CWE-841"))
                if len(findings) >= 12:
                    return findings

        for entry in ctx.discovered_params:
            name = entry["param"]
            parsed = urlparse(entry["url"])
            key = ("param", f"{parsed.scheme}://{parsed.netloc}{parsed.path}", name)
            if not is_logic_sensitive(name) or key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                module=self.name, title="Client-controllable logic parameter",
                severity=Severity.INFO, url=entry["url"],
                description=(
                    f"Parameter '{name}' looks like it influences pricing, quantity, state, "
                    "or privilege. Verify the server validates/recomputes it instead of "
                    "trusting the client's value (manual workflow test)."
                ),
                remediation="Treat all client-supplied logic values as untrusted hints; "
                            "recompute and re-validate server-side.",
                evidence={"param": name,
                          "path": urlparse(entry["url"]).path},
                cwe="CWE-807"))
            if len(findings) >= 12:
                break
        return findings
