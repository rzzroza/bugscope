"""Serialized-object format fingerprint — Phase 3, passive only.

Cookies and discovered URL parameter values are inspected for known
serialized-object shapes (magic prefixes before/after base64 or URL
decoding). A match means opaque object data round-trips through the
client, which is exactly where unsafe deserialization sinks live. No
serialized payloads are sent and no gadget chains are attempted —
confirmation is a source-code/config review task.
"""

from __future__ import annotations

import base64
import re
from urllib.parse import unquote

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._fuzz import surface_values
from bugscope.modules.base import BaseModule

FORMATS = [
    ("Java serialized object", r"^rO0AB", Severity.LOW),
    ("PHP serialized object", r"(?:^|%7B)(?:O:\d+:|a:\d+:\{)", Severity.LOW),
    ("binary-formatter serialized object", r"^AAEAAA", Severity.LOW),
    ("Python pickle (base64)", r"^gA[A-Za-z0-9+/]{16,}={0,2}$", Severity.LOW),
    ("Ruby Marshal (base64)", r"^BAg[A-Za-z0-9+/]{16,}={0,2}$", Severity.INFO),
    ("serialized function marker", r"_\$\$ND_FUNC\$\$_", Severity.MEDIUM),
    ("unsafe YAML object tag", r"!!(python|ruby)/object", Severity.MEDIUM),
    ("JSON polymorphic type marker", r'"\$type"\s*:', Severity.LOW),
]


def _candidates(value: str) -> list[str]:
    out = [value]
    try:
        out.append(unquote(value))
    except Exception:
        pass
    stripped = value.strip()
    if len(stripped) >= 20:
        try:
            decoded = base64.b64decode(stripped + "=" * (-len(stripped) % 4), validate=False)
            out.append(decoded.decode("utf-8", errors="replace"))
        except Exception:
            pass
    return out


def detect_formats(value: str) -> list[tuple[str, Severity]]:
    """Pure helper (unit-testable)."""
    hits: list[tuple[str, Severity]] = []
    for candidate in _candidates(value):
        for label, pattern, severity in FORMATS:
            if re.search(pattern, candidate) and (label, severity) not in hits:
                hits.append((label, severity))
    return hits


class DeserializationModule(BaseModule):
    name = "deserialization"
    title = "Insecure Deserialization (fingerprint)"
    check_id = "WB-DESERIALIZATION"
    phase = 3
    implemented = True
    description = "Passive fingerprint of serialized-object formats in cookies/parameters (no payloads sent)."

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple] = set()
        for kind, name, value in surface_values(ctx):
            for label, severity in detect_formats(value):
                key = (kind, name, label)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(Finding(
                    module=self.name, title=f"Serialized object format observed: {label}",
                    severity=severity, url=ctx.base_url,
                    description=(
                        f"A {label.lower()} shape was found in {kind} '{name}'. Client-carried "
                        "serialized objects must be integrity-protected (signed/allowlisted) or "
                        "replaced with a data-only format (JSON with a schema); confirm the "
                        "server-side deserializer configuration manually."
                    ),
                    remediation="Prefer JSON/data-only formats with strict schemas; if native "
                                "serialization is required, sign the blob (HMAC) and allowlist "
                                "deserializable classes/types.",
                    evidence={"source": kind, "name": name, "value_length": str(len(value))},
                    cwe="CWE-502", owasp="A08:2021 Software and Data Integrity Failures"))
        return findings
