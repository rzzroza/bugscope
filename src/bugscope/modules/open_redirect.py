"""Open redirect — Phase 2, detection only.

Probes redirect-like parameters with a canary off-site URL
(https://bugscope-canary.invalid/...) and checks whether the app answers
with a 3xx Location pointing at the canary host. Redirects are not
followed (the canary host intentionally does not resolve).
"""

from __future__ import annotations

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._fuzz import execute_pairs, param_targets
from bugscope.modules.base import BaseModule

CANARY_HOST = "bugscope-canary.invalid"
CANARY_URL = f"https://{CANARY_HOST}/redirect-probe"

REDIRECT_PARAM_HINTS = (
    "redirect", "return", "next", "url", "uri", "goto", "go", "dest",
    "destination", "continue", "target", "link", "forward", "path",
)


def _name_parts(param: str) -> set[str]:
    import re
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", param or "")
    return {p for p in re.split(r"[^a-z0-9]+", spaced.lower()) if p}


def is_redirect_param(param: str) -> bool:
    """Whole-token match, so e.g. 'category' does not match the 'go' hint."""
    return bool(_name_parts(param) & set(REDIRECT_PARAM_HINTS))


def is_open_redirect(resp_status: int, location: str) -> bool:
    """Pure helper (unit-testable)."""
    return resp_status in (301, 302, 303, 307, 308) and CANARY_HOST in location


class OpenRedirectModule(BaseModule):
    name = "open_redirect"
    title = "Open Redirect"
    check_id = "WB-OPEN-REDIRECT"
    phase = 2
    implemented = True
    description = "Redirect-like parameters probed with a canary off-site URL (no redirect following)."

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for target in param_targets(ctx, limit=20):
            looks_like_redirect = is_redirect_param(target.param) or target.base_value().startswith(
                ("http://", "https://", "//", "/")
            )
            if not looks_like_redirect:
                continue
            resp = execute_pairs(ctx, target, target.with_value(CANARY_URL), follow_redirects=False)
            if resp is None:
                continue
            location = resp.header("Location")
            if is_open_redirect(resp.status, location):
                findings.append(Finding(
                    module=self.name, title="Open redirect via parameter",
                    severity=Severity.MEDIUM, url=target.url,
                    description=(
                        f"Parameter '{target.param}' accepted the canary off-site URL and answered "
                        "with a redirect to it. An attacker can abuse a trusted-domain link for phishing. "
                        "Verify manually whether the allowlist can be bypassed further (scheme-relative, "
                        "encoding, subdomain tricks) — this module only proves the basic case."
                    ),
                    remediation="Allowlist redirect destinations server-side (relative paths or an "
                                "explicit host list) instead of trusting the raw parameter.",
                    evidence={"param": target.param, "method": target.method,
                              "status": str(resp.status), "location": location[:200]},
                    cwe="CWE-601", owasp="A01 / A03 (depending on flow)",
                    retest=f"Re-probe '{target.param}' with {CANARY_URL}: expect no 3xx to the canary host."))
        return findings
