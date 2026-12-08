"""WAF / CDN fingerprinting.

Detection only in phase 1: identify the edge product from headers/cookies
so later active modules can adapt payloads. No bypass attempts yet.
"""

from __future__ import annotations

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules.base import BaseModule

SIGNATURES = [
    ("Cf-Ray", "Cloudflare"), ("Cf-Cache-Status", "Cloudflare"),
    ("X-Sucuri-Id", "Sucuri"), ("X-Amzn-Trace-Id", "AWS (WAF/ALB)"),
    ("X-Akamai-Transformed", "Akamai"), ("X-Iinfo", "Imperva/Incapsula"),
    ("X-Cdn", "generic CDN"), ("Via", "proxy/CDN (Via header)"),
]


class WafModule(BaseModule):
    name = "waf"
    title = "WAF / CDN Fingerprint"
    check_id = "WB-WAF"
    phase = 1
    implemented = True
    description = "Passive edge/WAF identification from response headers."

    def run(self, ctx: ScanContext) -> list[Finding]:
        home = ctx.ensure_homepage()
        if home is None:
            return []
        hits = {label: home.header(h) for h, label in SIGNATURES if home.header(h)}
        server = home.header("Server")
        cookie_names = [c.split("=", 1)[0] for c in home.set_cookies]
        if any(n.startswith("__cf") or n == "cf_clearance" for n in cookie_names):
            hits.setdefault("Cloudflare", "cf cookie present")
        if not hits and not server:
            return []
        return [Finding(
            module=self.name, title="Edge/WAF fingerprint", severity=Severity.INFO,
            url=home.url,
            description="Edge stack indicators seen in headers/cookies. Informational for "
                        "phase 1; active modules in later phases adapt to the WAF.",
            remediation="Informational — make sure WAF rules cover your own API/auth endpoints, "
                        "not just the homepage.",
            evidence={"indicators": ", ".join(f"{k}={v}" for k, v in hits.items()) or "(none)",
                      "server": server})]
