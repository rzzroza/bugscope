"""SSRF detection — Phase 2, operator-callback only.

Safety design (deliberate):
  - URL-accepting parameters are inventoried from the recon surface.
  - Confirmation probes point the parameter ONLY at a callback listener
    the operator controls: the built-in loopback listener, or
    --ssrf-callback-url. Internal addresses and cloud-metadata endpoints
    are never probed by this module — verify those manually in staging
    if you must; a scanner must not become the SSRF that leaks credentials.
  - Confirmed = listener received the unique per-parameter token path,
    or the probe response contains the canary body the listener serves.
"""

from __future__ import annotations

import uuid

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._canary import CANARY_BODY, CanaryListener
from bugscope.modules._fuzz import execute_pairs, param_targets
from bugscope.modules.base import BaseModule

URL_PARAM_HINTS = (
    "url", "uri", "webhook", "callback", "import", "fetch", "proxy",
    "image", "img", "avatar", "source", "endpoint", "feed", "remote",
    "load", "target", "dest", "redirect", "next", "return",
)


def _name_parts(param: str) -> set[str]:
    import re
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", param or "")
    return {p for p in re.split(r"[^a-z0-9]+", spaced.lower()) if p}


def is_url_param(param: str, value: str = "") -> bool:
    """Pure helper (unit-testable): whole-token name match or a URL-shaped value."""
    if _name_parts(param) & set(URL_PARAM_HINTS):
        return True
    return value.startswith(("http://", "https://", "//"))


class SsrfModule(BaseModule):
    name = "ssrf"
    title = "Server-Side Request Forgery"
    check_id = "WB-SSRF"
    phase = 2
    implemented = True
    description = "URL-accepting parameter inventory + operator-callback confirmation (no internal/metadata probes)."

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        targets = [
            t for t in param_targets(ctx, limit=25)
            if is_url_param(t.param, t.base_value())
        ][:15]
        if not targets:
            return findings

        run_token = uuid.uuid4().hex[:8]
        tokens: dict[str, str] = {}  # token -> param label
        confirmed_keys: set[tuple] = set()

        def key_of(t) -> tuple:
            return (t.method, t.url, t.param)

        with CanaryListener() as listener:
            external = bool(ctx.ssrf_callback_url)
            for i, target in enumerate(targets):
                token = f"bugscope-ssrf-{run_token}-{i}"
                tokens[token] = target.param
                if external:
                    callback = ctx.ssrf_callback_url.rstrip("/") + f"/{token}"
                else:
                    callback = listener.url_for(token)
                # follow_redirects=False: the scanner itself must never fetch
                # the callback — only the target server may trigger the hit.
                resp = execute_pairs(ctx, target, target.with_value(callback),
                                     follow_redirects=False)
                if resp is not None and CANARY_BODY in resp.text:
                    confirmed_keys.add(key_of(target))
                    findings.append(self._confirmed(target, "canary body reflected in response"))
            if not external:
                listener.wait_for_hits(2.0)
            hit_paths = list(listener.hits) if not external else []
            hit_tokens = {tok for path in hit_paths for tok in tokens if tok in path}
            for target in targets:
                if key_of(target) in confirmed_keys:
                    continue
                matched = [tok for tok, p in tokens.items() if p == target.param]
                if any(tok in hit_tokens for tok in matched):
                    confirmed_keys.add(key_of(target))
                    findings.append(self._confirmed(target, "listener received callback"))
            # External mode: we cannot observe that listener's log from here;
            # the reflected-body check above is the only confirmation available,
            # and checking the operator's listener log is the manual step.

        confirmed_params = {f.evidence.get("param") for f in findings}
        for target in targets:
            if target.param in confirmed_params:
                continue
            findings.append(Finding(
                module=self.name, title="URL-accepting parameter (SSRF surface)",
                severity=Severity.INFO, url=target.url,
                description=(
                    f"Parameter '{target.param}' looks like it accepts a URL/host and was probed with "
                    "an operator-controlled callback. No fetch was confirmed from here — a remote "
                    "target may be unable to reach a loopback listener, so check your callback "
                    "listener logs (or re-run with --ssrf-callback-url pointing at a reachable "
                    "listener you control) before ruling SSRF out. This module never probes "
                    "internal addresses or cloud metadata endpoints."
                ),
                remediation="Allowlist fetchable hosts/schemes, block private/loopback/link-local "
                            "ranges after DNS resolution, and disable redirects to private space.",
                evidence={"param": target.param, "method": target.method,
                          "callback_mode": "operator-url" if ctx.ssrf_callback_url else "loopback-listener"},
                cwe="CWE-918",
                retest="Check the callback listener for the per-parameter token path after re-running."))
        return findings

    def _confirmed(self, target, how: str) -> Finding:
        return Finding(
            module=self.name, title="SSRF confirmed via operator callback",
            severity=Severity.HIGH, url=target.url,
            description=(
                f"Parameter '{target.param}' made the server fetch an attacker/operator-controlled "
                f"callback URL ({how}). The server-side fetcher trusts user-supplied URLs — "
                "internal-service and metadata reachability must be assumed until proven blocked."
            ),
            remediation="Allowlist hosts/schemes for server-side fetches, resolve-then-validate "
                        "IPs (block loopback/private/link-local), re-validate after redirects, "
                        "and enforce IMDSv2 on cloud instances as defense-in-depth.",
            evidence={"param": target.param, "method": target.method, "confirmation": how},
            cwe="CWE-918", owasp="A01/A10 SSRF",
            retest=f"Re-probe '{target.param}' with a fresh callback token: expect no outbound fetch.")
