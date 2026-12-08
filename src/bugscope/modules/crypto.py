"""Cryptographic weakness indicators — Phase 3, passive only.

Inspects cookies and discovered URL parameters (values never leave the
process; findings record only source/name/shape) for:
  - parameter/cookie names advertising weak algorithms (md5/sha1/des/rc4/ecb)
  - hex tokens whose length matches MD5 (32) or SHA-1 (40) output in
    security-looking fields (token/hash/session/key), where a fast hash
    or short digest would be a design smell worth a manual review.
TLS configuration itself is covered by the dedicated tls check.
"""

from __future__ import annotations

import re

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._fuzz import surface_values
from bugscope.modules.base import BaseModule

WEAK_ALGO_TOKENS = {"md5", "sha1", "des", "rc4", "ecb"}
SECURITY_NAME_HINTS = ("token", "hash", "session", "key", "secret", "auth", "code")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def classify_hex_token(value: str) -> str:
    """Pure helper (unit-testable): 'MD5-length' / 'SHA1-length' / ''."""
    text = (value or "").strip()
    if not _HEX_RE.match(text):
        return ""
    if len(text) == 32:
        return "MD5-length"
    if len(text) == 40:
        return "SHA1-length"
    return ""


def weak_algorithm_named(name: str) -> bool:
    """Pure helper (unit-testable): whole-token match, so 'description'/'destination' don't match 'des'."""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name or "")
    parts = {p for p in re.split(r"[^a-z0-9]+", spaced.lower()) if p}
    return bool(parts & WEAK_ALGO_TOKENS)


def is_security_named(name: str) -> bool:
    lowered = (name or "").lower()
    return any(hint in lowered for hint in SECURITY_NAME_HINTS)


class CryptoModule(BaseModule):
    name = "crypto"
    title = "Cryptographic Weakness Indicators"
    check_id = "WB-CRYPTO"
    phase = 3
    implemented = True
    description = "Passive weak-algorithm/digest-shape indicators in cookies and parameters."

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple] = set()
        for kind, name, value in surface_values(ctx):
            labels: list[str] = []
            if weak_algorithm_named(name):
                labels.append(f"weak algorithm named in {kind} '{name}'")
            shape = classify_hex_token(value)
            if shape and is_security_named(name):
                labels.append(f"{shape} hex value in security-named {kind} '{name}'")
            for label in labels:
                key = (kind, name, label)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(Finding(
                    module=self.name, title="Cryptographic weakness indicator",
                    severity=Severity.INFO, url=ctx.base_url,
                    description=(
                        label[:1].upper() + label[1:] + ". Verify this is not a fast/unsalted "
                        "hash or a short digest protecting secrets/tokens; prefer modern "
                        "password hashing (argon2/bcrypt/scrypt) for passwords and "
                        ">=128-bit random tokens for sessions/resets."
                    ),
                    remediation="Review the producing code path; replace MD5/SHA1/DES/RC4/ECB "
                                "uses with current primitives and adequate output lengths.",
                    evidence={"source": kind, "name": name,
                              "value_length": str(len(value))},
                    cwe="CWE-327"))
                if len(findings) >= 12:
                    return findings
        return findings
