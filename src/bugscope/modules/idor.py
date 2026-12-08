"""IDOR / BOLA cross-account check — Phase 2.

Methodology (requires both disposable test accounts):
  1. Fetch each candidate object URL as account A (owner baseline).
  2. Replay the exact URL as account B.
  3. B gets a 2xx with a body similar to A's = broken object-level
     authorization candidate (High). B gets a 2xx with different body =
     the object may simply be public (Low, verify privacy expectation).
     B gets 401/403/404 = correctly blocked, no finding.
Candidates are operator-supplied --idor-url values (objects A owns) or,
failing that, ID-bearing URLs discovered by recon. Without both
accounts this module only inventories ID-bearing URLs (Info).
Enumeration of guessed IDs is deliberately NOT done.
"""

from __future__ import annotations

import difflib
import re
from urllib.parse import parse_qsl, urlparse

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._auth import get_as
from bugscope.modules._fuzz import ensure_surface
from bugscope.modules.base import BaseModule

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
ID_PARAM_HINTS = ("id", "user", "account", "object", "doc", "file", "order", "record", "item", "profile")


def _looks_like_id(value: str) -> bool:
    return value.isdigit() or bool(UUID_RE.match(value or ""))


def has_object_id(url: str) -> bool:
    """Pure helper (unit-testable)."""
    parsed = urlparse(url)
    if any(_looks_like_id(seg) for seg in parsed.path.split("/") if seg):
        return True
    for name, value in parse_qsl(parsed.query, keep_blank_values=True):
        if any(h in name.lower() for h in ID_PARAM_HINTS) and _looks_like_id(value):
            return True
    return False


def classify_cross_account(status_a: int, text_a: str, status_b: int, text_b: str) -> str:
    """Pure helper (unit-testable): 'similar' | 'readable' | 'blocked'."""
    if status_b not in range(200, 300):
        return "blocked"
    if status_a in range(200, 300):
        sim = difflib.SequenceMatcher(None, text_a[:20000], text_b[:20000]).ratio()
        if sim >= 0.85:
            return "similar"
    return "readable"


class IdorModule(BaseModule):
    name = "idor"
    title = "IDOR / Broken Access Control (BOLA)"
    check_id = "WB-IDOR"
    phase = 2
    implemented = True
    description = "Replay account A's object URLs as account B; similar 2xx bodies = BOLA candidate."

    def _candidates(self, ctx: ScanContext) -> list[str]:
        if ctx.idor_urls:
            return list(ctx.idor_urls)[:15]
        ensure_surface(ctx)
        found: list[str] = []
        for u in list(ctx.api_urls or []) + list(ctx.discovered_urls):
            if has_object_id(u) and u not in found:
                found.append(u)
        return found[:15]

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        candidates = self._candidates(ctx)
        if not candidates:
            return findings
        has_a = bool(ctx.test_headers_a or {})
        has_b = bool(ctx.test_headers_b or {})

        if not (has_a and has_b):
            findings.append(Finding(
                module=self.name, title="ID-bearing URLs found (cross-account test not run)",
                severity=Severity.INFO, url=ctx.base_url,
                description="Object-identifying URLs were discovered, but both test accounts are "
                            "required for the BOLA replay (--test-header-a and --test-header-b "
                            "with disposable accounts). Supplying --idor-url values owned by "
                            "account A makes the test precise.",
                remediation="Informational — run with two disposable test accounts and "
                            "authorize every object access server-side by owner.",
                evidence={"candidate_count": str(len(candidates)),
                          "sample_urls": ", ".join(candidates[:5])},
                retest="Re-run with both test accounts: expect B to receive 401/403/404."))
            return findings

        any_a_success = False
        for url in candidates:
            resp_a = get_as(ctx, "a", url)
            resp_b = get_as(ctx, "b", url)
            if resp_a is None or resp_b is None:
                continue
            if resp_a.status in range(200, 300):
                any_a_success = True
            verdict = classify_cross_account(resp_a.status, resp_a.text, resp_b.status, resp_b.text)
            if verdict == "blocked":
                continue
            similar = verdict == "similar"
            findings.append(Finding(
                module=self.name,
                title="Cross-account object access (possible BOLA/IDOR)" if similar
                else "Other test account can also read this object URL",
                severity=Severity.HIGH if similar else Severity.LOW,
                url=url,
                description=(
                    "Account B read an object URL fetched as account A"
                    + (" and received essentially the same body — object-level authorization "
                       "appears missing. Confirm the object is meant to be private to A."
                       if similar else
                       ". The body differs from A's, so the object may be public/shared; "
                       "verify the privacy expectation manually.")
                ),
                remediation="Check object ownership/tenant on every request server-side "
                            "(deny by default); do not rely on unguessable IDs.",
                evidence={"status_a": str(resp_a.status), "status_b": str(resp_b.status),
                          "bodies_similar": str(similar)},
                cwe="CWE-639", owasp="API1:2023 Broken Object Level Authorization",
                retest="Replay the URL as account B: expect 403/404."))
        if candidates and not any_a_success:
            findings.append(Finding(
                module=self.name, title="Baseline requests as account A never succeeded",
                severity=Severity.LOW, url=ctx.base_url,
                description="No candidate URL returned 2xx as account A, so the cross-account "
                            "comparison has no trustworthy baseline — the A test headers are "
                            "probably wrong/expired. Results above (if any) should be "
                            "re-verified after fixing account A's session.",
                remediation="Capture fresh disposable-account A headers (--test-header-a) and re-run.",
                evidence={"candidates": str(len(candidates))}))
        return findings
