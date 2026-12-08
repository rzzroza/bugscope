"""Request-smuggling architecture indicators — Phase 3, passive only.

Desync probes (CL.TE/TE.CL style) can poison shared connection queues
for other users, so this module deliberately sends none. Instead it
fingerprints whether a front/back split plausibly exists (proxy/CDN/
cache/HTTP-version headers on the homepage response) and reports that
architecture as the surface where manual, staging-only desync testing
is warranted.
"""

from __future__ import annotations

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules.base import BaseModule

PROXY_HEADERS = ("Via", "X-Cache", "Cf-Ray", "Age", "Alt-Svc", "X-Amzn-Trace-Id")


def proxy_indicators(headers: dict, set_cookies: list[str]) -> list[str]:
    """Pure helper (unit-testable): names of proxy/split indicators present."""
    found = [h for h in PROXY_HEADERS if headers.get(h.title()) or headers.get(h)]
    cookie_names = [c.split("=", 1)[0].strip().lower() for c in set_cookies]
    if any(n.startswith("__cf") or n == "cf_clearance" for n in cookie_names):
        found.append("CDN cookie")
    server = headers.get("Server", "")
    if server and any(k in server.lower() for k in ("nginx", "haproxy", "cloudflare", "varnish", "envoy")):
        found.append("edge Server header")
    return found


class RequestSmugglingModule(BaseModule):
    name = "request_smuggling"
    title = "HTTP Request Smuggling (architecture)"
    check_id = "WB-REQUEST-SMUGGLING"
    phase = 3
    implemented = True
    description = "Passive proxy/CDN architecture fingerprint; active desync probes are manual/staging-only by design."

    def run(self, ctx: ScanContext) -> list[Finding]:
        home = ctx.ensure_homepage()
        if home is None:
            return []
        indicators = proxy_indicators(home.headers, home.set_cookies)
        if not indicators:
            return []
        return [Finding(
            module=self.name, title="Front/back split architecture indicators present",
            severity=Severity.INFO, url=home.url,
            description="Response headers indicate intermediaries (proxy/CDN/cache/edge) in "
                        "front of the origin. Request-smuggling risk lives in parser "
                        "disagreement between tiers; this module intentionally sends no "
                        "desync probes against production. Run manual desync tests only "
                        "against a staging mirror of this architecture.",
            remediation="Normalize framing at the edge (single body-length signal, strip "
                        "duplicate/obfuscated framing headers), keep front/back HTTP parsers "
                        "version-consistent, and retest after upgrades.",
            evidence={"indicators": ", ".join(indicators)},
            cwe="CWE-444",
            retest="In staging, confirm both tiers reject ambiguous framing identically.")]
