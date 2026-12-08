"""JWT decode audit — Phase 2, passive only.

Tokens come from --jwt-token values, the operator's own --header
values, and JWT-shaped session cookies seen on the homepage. They are
decoded locally (base64url + JSON) and never sent anywhere, never
stored in reports, and never brute-forced or tampered with here —
algorithm-confusion / kid / weak-secret active tests belong to a
separately-scoped manual step with a dedicated JWT scanner against staging.
"""

from __future__ import annotations

import base64
import json
import re
import time

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._fuzz import ensure_surface
from bugscope.modules.base import BaseModule

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
SENSITIVE_CLAIMS = (
    "password", "passwd", "secret", "ssn", "social_security",
    "credit_card", "card_number", "cvv", "pin", "dob", "date_of_birth",
)
KEY_HEADER_PARAMS = ("kid", "jku", "jwk", "x5u", "x5c")


def _b64url_decode(segment: str) -> dict:
    segment += "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(segment.encode()))


def decode_jwt(token: str) -> tuple[dict, dict]:
    """Pure helper (unit-testable). Raises ValueError on malformed tokens."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("JWT must have three segments")
    return _b64url_decode(parts[0]), _b64url_decode(parts[1])


def find_jwts(text: str) -> list[str]:
    """Pure helper (unit-testable)."""
    return JWT_RE.findall(text or "")


def find_sensitive_claims(obj, prefix: str = "") -> list[str]:
    """Pure helper (unit-testable): sensitive-looking claim names, recursively."""
    found: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if any(s in str(key).lower() for s in SENSITIVE_CLAIMS):
                found.append(path)
            found.extend(find_sensitive_claims(value, path))
    elif isinstance(obj, list):
        for i, item in enumerate(obj[:20]):
            found.extend(find_sensitive_claims(item, f"{prefix}[{i}]"))
    return found


class JwtModule(BaseModule):
    name = "jwt"
    title = "JWT Audit (decode only)"
    check_id = "WB-JWT"
    phase = 2
    implemented = True
    description = "Local decode audit of operator-supplied/observed JWTs: alg=none, key headers, expiry, sensitive claims."

    def _collect(self, ctx: ScanContext) -> list[str]:
        tokens: list[str] = list(ctx.jwt_tokens or [])
        extra = getattr(ctx.client, "extra_headers", {}) or {}
        for value in extra.values():
            tokens.extend(find_jwts(value))
        home = ctx.ensure_homepage()
        if home is not None:
            for cookie in home.set_cookies:
                tokens.extend(find_jwts(cookie))
        # de-duplicate, keep order
        seen: set[str] = set()
        return [t for t in tokens if not (t in seen or seen.add(t))]

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        ensure_surface(ctx)
        for token in self._collect(ctx):
            try:
                header, payload = decode_jwt(token)
            except Exception:
                continue
            alg = str(header.get("alg", ""))
            base_evidence = {"alg": alg or "(missing)"}

            if alg.lower() == "none":
                findings.append(Finding(
                    module=self.name, title="Unsigned JWT (alg=none)",
                    severity=Severity.HIGH, url=ctx.base_url,
                    description="This token declares alg=none, i.e. it is not signed at all. If the "
                                "server accepts it as-is, authentication can be forged freely.",
                    remediation="Reject alg=none server-side; pin the expected algorithm per "
                                "issuer/client and require a valid signature.",
                    evidence=base_evidence, cwe="CWE-327",
                    retest="Present the token to a protected endpoint: expect 401."))
            for param in KEY_HEADER_PARAMS:
                if param in header:
                    findings.append(Finding(
                        module=self.name, title=f"JWT key-selection header present: {param}",
                        severity=Severity.LOW, url=ctx.base_url,
                        description=f"The header carries '{param}', a classic key-selection attack "
                                    "surface (kid path/SQL injection, jku/jwk/x5u key substitution). "
                                    "Passive audit only — verify server-side handling manually.",
                        remediation=f"Validate '{param}' strictly (allowlisted kid lookup; never "
                                    "fetch keys from token-supplied URLs).",
                        evidence={**base_evidence, param: str(header[param])[:80]}))
            exp = payload.get("exp")
            if exp is None:
                findings.append(Finding(
                    module=self.name, title="JWT without expiry (exp claim missing)",
                    severity=Severity.LOW, url=ctx.base_url,
                    description="The token never expires; a leaked token is valid forever unless "
                                "revoked server-side.",
                    remediation="Issue short-lived access tokens with exp, and rotate refresh tokens.",
                    evidence=base_evidence))
            elif isinstance(exp, (int, float)) and not isinstance(exp, bool) and exp < time.time():
                findings.append(Finding(
                    module=self.name, title="Expired JWT still in use",
                    severity=Severity.LOW, url=ctx.base_url,
                    description="This token's exp is in the past. Whether the server still accepts "
                                "it needs an active check; its mere circulation suggests weak "
                                "token lifecycle handling.",
                    remediation="Enforce exp server-side with small clock-skew tolerance; reject "
                                "expired tokens at the resource server.",
                    evidence={**base_evidence, "exp": str(int(exp))}))
            sensitive = find_sensitive_claims(payload)
            if sensitive:
                findings.append(Finding(
                    module=self.name, title="Sensitive claims inside JWT payload (base64 != encryption)",
                    severity=Severity.MEDIUM, url=ctx.base_url,
                    description="Claims named " + ", ".join(sensitive) + " are readable by anyone "
                                "holding the token — JWT payloads are only base64url-encoded.",
                    remediation="Keep only an opaque subject/id in the payload; fetch sensitive "
                                "data server-side under authorization.",
                    evidence={**base_evidence, "sensitive_claims": ", ".join(sensitive)},
                    cwe="CWE-200"))
        return findings
