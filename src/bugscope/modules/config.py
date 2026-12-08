"""Configuration checks.

Security headers, cookie flags, CORS reflection. All passive: one GET of
the homepage plus one CORS probe with a throwaway Origin.
"""

from __future__ import annotations

from urllib.parse import urlparse

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules.base import BaseModule

# header, severity when missing on HTTPS, remediation
SECURITY_HEADERS = [
    ("Strict-Transport-Security", Severity.LOW,
     "Serve HSTS (max-age>=31536000; includeSubDomains) over HTTPS."),
    ("Content-Security-Policy", Severity.MEDIUM,
     "Define a strict CSP (default-src 'self' as a baseline) to blunt XSS impact."),
    ("X-Content-Type-Options", Severity.LOW,
     "Send 'X-Content-Type-Options: nosniff'."),
    ("Referrer-Policy", Severity.INFO,
     "Send a Referrer-Policy such as strict-origin-when-cross-origin."),
    ("Permissions-Policy", Severity.INFO,
     "Send a Permissions-Policy disabling unused browser features."),
]


def check_security_headers(headers: dict, url: str, is_https: bool) -> list[Finding]:
    """Pure helper (unit-testable)."""
    findings = []
    has_csp_frame = "frame-ancestors" in headers.get("Content-Security-Policy", "")
    has_xfo = "X-Frame-Options" in headers
    for name, severity, fix in SECURITY_HEADERS:
        if name == "Strict-Transport-Security" and not is_https:
            continue  # HSTS over plain HTTP is meaningless; flagged by TLS/redirect checks later
        if name not in headers:
            findings.append(Finding(
                module="config", title=f"Missing security header: {name}",
                severity=severity, url=url,
                description=f"Response has no {name} header.",
                remediation=fix, evidence={"header": name, "present": "no"}))
    if not has_xfo and not has_csp_frame:
        findings.append(Finding(
            module="config", title="Missing clickjacking protection",
            severity=Severity.LOW, url=url,
            description="Neither X-Frame-Options nor CSP frame-ancestors is set; "
                        "the page can be framed by other sites.",
            remediation="Send X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self'.",
            evidence={"x-frame-options": headers.get("X-Frame-Options", "(absent)"),
                      "csp_frame_ancestors": "absent"}))
    return findings


def check_cookies(set_cookies: list[str], url: str, is_https: bool) -> list[Finding]:
    """Pure helper (unit-testable)."""
    findings = []
    for raw in set_cookies:
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0] if parts else "?"
        attrs = {p.split("=", 1)[0].lower() for p in parts[1:]}
        problems = []
        if is_https and "secure" not in attrs:
            problems.append("Secure")
        if "httponly" not in attrs:
            problems.append("HttpOnly")
        if "samesite" not in attrs:
            problems.append("SameSite")
        for flag in problems:
            findings.append(Finding(
                module="config", title=f"Cookie '{name}' missing {flag}",
                severity=Severity.MEDIUM if flag == "Secure" else Severity.LOW, url=url,
                description=f"Set-Cookie for '{name}' lacks the {flag} attribute.",
                remediation=f"Add {flag} to the '{name}' cookie (Secure+HttpOnly+SameSite=Lax "
                            "is the safe baseline for session cookies).",
                evidence={"cookie_name": name, "missing_attribute": flag}))
    return findings


class ConfigModule(BaseModule):
    name = "config"
    title = "Security Configuration"
    check_id = "WB-CONFIG"
    phase = 1
    implemented = True
    description = "Security headers, cookie flags, CORS origin reflection."

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        home = ctx.ensure_homepage()
        if home is None:
            return findings
        is_https = urlparse(ctx.base_url).scheme == "https"
        findings += check_security_headers(home.headers, home.url, is_https)
        findings += check_cookies(home.set_cookies, home.url, is_https)

        # CORS probe: a reflected arbitrary Origin + credentials is the bug.
        probe_origin = "https://bugscope-probe.invalid"
        try:
            cors = ctx.client.get(ctx.base_url, headers={"Origin": probe_origin})
            acao = cors.header("Access-Control-Allow-Origin")
            acac = cors.header("Access-Control-Allow-Credentials").lower()
            if acao == probe_origin and acac == "true":
                findings.append(Finding(
                    module=self.name, title="CORS reflects arbitrary Origin with credentials",
                    severity=Severity.HIGH, url=ctx.base_url,
                    description="Any site can read credentialed responses cross-origin.",
                    remediation="Allowlist trusted origins explicitly; never reflect Origin "
                                "with Access-Control-Allow-Credentials: true.",
                    evidence={"access_control_allow_origin": acao,
                              "access_control_allow_credentials": acac},
                    cwe="CWE-942", owasp="API8 / A05 misconfiguration"))
            elif acao == "*":
                findings.append(Finding(
                    module=self.name, title="CORS wildcard origin (Access-Control-Allow-Origin: *)",
                    severity=Severity.LOW, url=ctx.base_url,
                    description="Wildcard CORS lets any origin read (unauthenticated) responses.",
                    remediation="Restrict origins to the ones your app actually needs.",
                    evidence={"access_control_allow_origin": acao}))
        except Exception:
            pass
        return findings
