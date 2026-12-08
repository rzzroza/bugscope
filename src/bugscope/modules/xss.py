"""Reflected XSS detection — Phase 2, canary only.

Sends a benign reflection canary containing angle brackets and quotes.
If the exact canary comes back unencoded (and was absent from the
baseline), markup injection is possible in that context — reported as a
*potential* reflected XSS for manual context confirmation. No <script>
payloads are executed and nothing is stored deliberately: the canary is
an inert custom tag, so even a successful probe cannot run script.
"""

from __future__ import annotations

import json

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._fuzz import baseline, param_targets, probe_value
from bugscope.modules.base import BaseModule

CANARY = "wbzz9f27</b><wbzz9f27>\"'wbzz9f27"


def _decoded_strings(text: str) -> list[str]:
    """All string values inside a JSON response (unescaped), or [] if not JSON."""
    out: list[str] = []

    def walk(obj):
        if isinstance(obj, str):
            out.append(obj)
        elif isinstance(obj, dict):
            for value in obj.values():
                walk(value)
        elif isinstance(obj, list):
            for item in obj:
                walk(item)

    try:
        walk(json.loads(text))
    except Exception:
        return []
    return out


def is_unencoded_reflection(baseline_text: str, probe_text: str, canary: str = CANARY) -> bool:
    """Pure helper (unit-testable).

    Checks the raw body and, for JSON responses, the decoded string
    values — JSON escaping (\\" for a quote) must not hide a reflection
    inside an API response.
    """
    def present(text: str) -> bool:
        return canary in text or any(canary in s for s in _decoded_strings(text))

    return present(probe_text) and not present(baseline_text)


def reflection_context(probe_text: str, canary: str = CANARY) -> str:
    idx = probe_text.find(canary)
    if idx >= 0:
        return probe_text[max(0, idx - 60): idx + len(canary) + 60].replace("\n", " ")
    for decoded in _decoded_strings(probe_text):
        didx = decoded.find(canary)
        if didx >= 0:
            return decoded[max(0, didx - 60): didx + len(canary) + 60].replace("\n", " ")
    return ""


class XssModule(BaseModule):
    name = "xss"
    title = "Cross-Site Scripting (reflected canary)"
    check_id = "WB-XSS"
    phase = 2
    implemented = True
    description = "Inert canary reflection check per parameter; unencoded reflection = potential reflected XSS."

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        cache: dict = {}
        for target in param_targets(ctx, limit=20):
            base = baseline(ctx, target, cache)
            probe = probe_value(ctx, target, CANARY)
            if base is None or probe is None:
                continue
            if is_unencoded_reflection(base.text, probe.text):
                findings.append(Finding(
                    module=self.name, title="Reflected unencoded input (potential XSS)",
                    severity=Severity.MEDIUM, url=target.url,
                    description=(
                        f"Parameter '{target.param}' reflected the canary verbatim, including "
                        "angle brackets and quotes. Depending on the output context (HTML, "
                        "attribute, JS, URL) this can be exploitable reflected XSS — confirm the "
                        "context manually in a browser before treating it as confirmed."
                    ),
                    remediation="Encode output contextually (HTML/attribute/JS/URL), avoid "
                                "inserting user input into HTML strings, and deploy a strict CSP "
                                "as defense-in-depth.",
                    evidence={"param": target.param, "method": target.method,
                              "status": str(probe.status),
                              "reflection_context": reflection_context(probe.text)},
                    cwe="CWE-79", owasp="A03:2021 Injection",
                    retest=f"Re-probe '{target.param}' with the same canary: expect it encoded "
                           "(e.g. &lt;) or absent."))
        return findings
