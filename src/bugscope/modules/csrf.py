"""CSRF checks.

Two layers:
  1. Passive (always): every discovered POST form is checked for an
     anti-CSRF token field. Missing token = Low candidate, because
     SameSite cookies or framework middleware may still protect the
     action — the finding says so explicitly.
  2. Replay (only when the operator supplied a test-session header via
     --header and the form carries a token): the token is removed and
     the form resubmitted. If the response is essentially the baseline
     response (not a CSRF rejection), the token is not enforced.

Dummy field values ("bugscopetest") are used; nothing meaningful is submitted.
"""

from __future__ import annotations

import difflib
from urllib.parse import urlencode

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._auth import preferred_mode, request_as
from bugscope.modules._fuzz import ensure_surface
from bugscope.modules.base import BaseModule

CSRF_TOKEN_HINTS = ("csrf", "_token", "xsrf", "authenticity", "verificationtoken")


def has_csrf_token(inputs: list[str]) -> bool:
    """Pure helper (unit-testable)."""
    return any(hint in name.lower() for name in inputs for hint in CSRF_TOKEN_HINTS)


def _similar(a: str, b: str) -> bool:
    return difflib.SequenceMatcher(None, a[:20000], b[:20000]).ratio() >= 0.90


class CsrfModule(BaseModule):
    name = "csrf"
    title = "CSRF / Session"
    check_id = "WB-CSRF"
    phase = 2
    implemented = True
    description = "POST-form anti-CSRF token audit; token-removal replay when a test session is supplied."

    def _post(self, ctx: ScanContext, action: str, pairs: list[tuple]):
        return request_as(
            ctx, preferred_mode(ctx), "POST", action,
            data=urlencode(pairs).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "Origin": "https://bugscope-probe.invalid"})

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        ensure_surface(ctx)
        extra = getattr(ctx.client, "extra_headers", {}) or {}
        test_a = getattr(ctx, "test_headers_a", {}) or {}
        has_session = any(k.lower() in ("cookie", "authorization")
                          for k in {**extra, **test_a})
        replays_done = 0

        for form in ctx.forms:
            if form["method"] != "POST":
                continue
            inputs = form["inputs"]
            token_present = has_csrf_token(inputs)
            if not token_present:
                findings.append(Finding(
                    module=self.name, title="State-changing form without anti-CSRF token field",
                    severity=Severity.LOW, url=form["action"],
                    description="This POST form has no CSRF token input. It may still be protected "
                                "by SameSite cookies or server middleware — verify with an "
                                "authenticated browser session (foreign-Origin POST) before "
                                "treating it as exploitable.",
                    remediation="Add a synchronizer token (validated server-side, tied to the "
                                "session) to every state-changing form; keep SameSite=Lax/Strict "
                                "on session cookies as defense-in-depth.",
                    evidence={"method": "POST", "inputs": ", ".join(inputs)},
                    cwe="CWE-352", owasp="A01:2021 Broken Access Control",
                    retest="Submit the form cross-site with a test session: expect rejection."))
                continue
            if not has_session or replays_done >= 5:
                continue
            replays_done += 1
            # Token-removal replay against our own test session. Baseline keeps
            # the page's real hidden-field values; only the token is stripped.
            token_names = [n for n in inputs if any(h in n.lower() for h in CSRF_TOKEN_HINTS)]
            form_values = form.get("values") or {}
            baseline_pairs = [(n, form_values.get(n, "bugscopetest")) for n in inputs]
            stripped_pairs = [(n, v) for n, v in baseline_pairs if n not in token_names]
            base_resp = self._post(ctx, form["action"], baseline_pairs)
            strip_resp = self._post(ctx, form["action"], stripped_pairs)
            if base_resp is None or strip_resp is None:
                continue
            csrf_rejected = strip_resp.status == 403 and "csrf" in strip_resp.text.lower()
            if not csrf_rejected and strip_resp.status == base_resp.status and _similar(base_resp.text, strip_resp.text):
                findings.append(Finding(
                    module=self.name, title="CSRF token not enforced (token-removal accepted)",
                    severity=Severity.MEDIUM, url=form["action"],
                    description="Resubmitting the form with your test session and the anti-CSRF "
                                "token removed produced essentially the baseline response, "
                                "suggesting the token is not validated server-side.",
                    remediation="Validate the token server-side on every POST (reject missing/"
                                "mismatched tokens); rotate tokens per session.",
                    evidence={"removed_token_field": ", ".join(token_names),
                              "baseline_status": str(base_resp.status),
                              "stripped_status": str(strip_resp.status)},
                    cwe="CWE-352",
                    retest="Repeat the token-removal submission: expect 403/CSRF rejection."))
        return findings
