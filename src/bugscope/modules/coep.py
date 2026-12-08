"""Header check — Cross-Origin-Opener-Policy.

Passive: one GET of the homepage. Reports if the COOP header is absent
or set to a value that does not enforce cross-origin isolation.

(Cross-Origin-Opener-Policy is not checked by the existing `config`
module, so this fills a small gap in passive coverage.)
"""

from __future__ import annotations

from urllib.parse import urlparse

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules.base import BaseModule


class CoepModule(BaseModule):
    name = "coep"
    title = "Cross-Origin-Opener-Policy"
    check_id = "WB-COEP"
    phase = 1
    implemented = True
    description = "Checks for Cross-Origin-Opener-Policy header presence."

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        home = ctx.ensure_homepage()
        if home is None:
            return findings

        coop = home.headers.get("Cross-Origin-Opener-Policy")
        if not coop:
            findings.append(Finding(
                module=self.name,
                title="Missing Cross-Origin-Opener-Policy header",
                severity=Severity.INFO,
                url=home.url,
                description="The Cross-Origin-Opener-Policy header is "
                            "absent. Setting COOP: same-origin enables "
                            "cross-origin isolation (COEP/CSO).",
                remediation="Send `Cross-Origin-Opener-Policy: same-origin` "
                            "to enable cross-origin isolation features.",
                evidence={"header": "Cross-Origin-Opener-Policy", "present": "no"},
            ))
        elif coop.strip().lower() != "same-origin":
            findings.append(Finding(
                module=self.name,
                title="Cross-Origin-Opener-Policy set to non‑standard value",
                severity=Severity.LOW,
                url=home.url,
                description=f"The COOP header is present set to "
                            f"'{coop}', but 'same-origin' is recommended "
                            f"for cross-origin isolation.",
                remediation="Set `Cross-Origin-Opener-Policy: same-origin`.",
                evidence={"header": "Cross-Origin-Opener-Policy", "value": coop},
            ))
        return findings