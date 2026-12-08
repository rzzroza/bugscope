"""OAuth/OIDC checks — Phase 2.

  1. Discovery: fetch /.well-known/openid-configuration from the target
     origin. Public by design, so presence alone is Info; insecure
     endpoint schemes or missing PKCE advertisement are the findings.
  2. redirect_uri probe (only with --oauth-client-id for YOUR client):
     request the authorization endpoint with a canary off-domain
     redirect_uri and no redirect following. A 3xx to the canary host
     proves redirect_uri is not exact-match allowlisted (High).
No login is performed and no codes are requested from a real user flow.
"""

from __future__ import annotations

import json
from urllib.parse import urlencode, urlparse

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules.base import BaseModule

CANARY_HOST = "bugscope-canary.invalid"
CANARY_REDIRECT = f"https://{CANARY_HOST}/oauth-callback"
DISCOVERY_PATHS = ("/.well-known/openid-configuration", "/oauth/.well-known/openid-configuration")


def is_canary_redirect(status: int, location: str) -> bool:
    """Pure helper (unit-testable)."""
    return status in (301, 302, 303, 307, 308) and CANARY_HOST in location


class OauthModule(BaseModule):
    name = "oauth"
    title = "OAuth / OIDC"
    check_id = "WB-OAUTH"
    phase = 2
    implemented = True
    description = "OIDC discovery audit + canary redirect_uri probe (requires --oauth-client-id)."

    def _discover(self, ctx: ScanContext) -> dict | None:
        origin = ctx.base_url.rstrip("/")
        for path in DISCOVERY_PATHS:
            try:
                resp = ctx.client.get(origin + path)
                if resp.status == 200:
                    data = json.loads(resp.text)
                    if isinstance(data, dict) and "issuer" in data:
                        return data
            except Exception:
                continue
        return None

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        origin = ctx.base_url.rstrip("/")
        config = self._discover(ctx)
        authorize_url = ctx.oauth_authorize_url

        if config is not None:
            endpoints = {k: str(config.get(k, "")) for k in
                         ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri") if config.get(k)}
            findings.append(Finding(
                module=self.name, title="OIDC discovery document published",
                severity=Severity.INFO, url=origin + DISCOVERY_PATHS[0],
                description="The authorization server publishes its discovery document. That is "
                            "by design for OIDC; the endpoint inventory below is the audit surface.",
                remediation="Informational — ensure the listed endpoints enforce exact "
                            "redirect_uri matching and PKCE.",
                evidence=endpoints))
            if not authorize_url:
                authorize_url = str(config.get("authorization_endpoint") or "") or None
            if str(config.get("issuer", "")).startswith("http://") and urlparse(origin).scheme == "https":
                findings.append(Finding(
                    module=self.name, title="OIDC issuer advertises plain-HTTP issuer over HTTPS",
                    severity=Severity.MEDIUM, url=origin,
                    description="Issuer/endpoint metadata uses http:// while the site is HTTPS, "
                                "inviting downgrade/mixed-content token interception.",
                    remediation="Serve issuer and endpoints over HTTPS only.",
                    evidence={"issuer": str(config.get("issuer", ""))[:120]}))
            if "code_challenge_methods_supported" not in config and config.get("authorization_endpoint"):
                findings.append(Finding(
                    module=self.name, title="PKCE not advertised in discovery metadata",
                    severity=Severity.LOW, url=origin,
                    description="code_challenge_methods_supported is absent, suggesting PKCE may "
                                "not be supported/required — authorization-code interception risk "
                                "for public clients.",
                    remediation="Require PKCE (S256) for all clients per OAuth 2.1.",
                    evidence={"authorization_endpoint": str(config.get("authorization_endpoint", ""))[:160]}))

        if ctx.oauth_client_id and authorize_url:
            params = {
                "client_id": ctx.oauth_client_id,
                "redirect_uri": CANARY_REDIRECT,
                "response_type": "code",
                "scope": "openid",
                "state": "bugscope-canary-state",
            }
            sep = "&" if "?" in authorize_url else "?"
            try:
                resp = ctx.client.get(f"{authorize_url}{sep}{urlencode(params)}",
                                      follow_redirects=False)
            except Exception:
                resp = None
            if resp is not None and is_canary_redirect(resp.status, resp.header("Location")):
                findings.append(Finding(
                    module=self.name, title="OAuth redirect_uri not allowlisted (canary accepted)",
                    severity=Severity.HIGH, url=authorize_url,
                    description="The authorization endpoint redirected toward the canary off-domain "
                                "redirect_uri instead of rejecting it. Authorization codes delivered "
                                "to an attacker-controlled URI can be exchanged for tokens "
                                "(account takeover chain).",
                    remediation="Enforce exact-match redirect_uri allowlisting per client; no "
                                "wildcards, sub-path or prefix matching.",
                    evidence={"status": str(resp.status),
                              "location": resp.header("Location")[:160]},
                    cwe="CWE-601",
                    retest="Repeat the authorization request with the canary redirect_uri: expect an error, no redirect."))
        return findings
