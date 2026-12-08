"""API abuse check — Phase 3, capped pagination probe only.

For operator-chosen --api-url endpoints that accept a page-size
parameter, compare a page of 1 against an oversized page request
(100000). Returning a huge result set uncapped is a Low finding
(resource-consumption / bulk-enumeration surface). No bursts, no
oversized request bodies, and no unauthenticated guessing of
endpoints: only explicitly supplied URLs are probed.
"""

from __future__ import annotations

import json
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._auth import get_as, preferred_mode
from bugscope.modules.base import BaseModule

PAGE_PARAMS = ("per_page", "page_size", "limit", "size")
OVERSIZED = 100000
BULK_THRESHOLD = 100


def count_items(data) -> int:
    """Pure helper (unit-testable): number of records in a JSON payload."""
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        list_values = [len(v) for v in data.values() if isinstance(v, list)]
        return max(list_values) if list_values else 1
    return 0


def with_page_size(url: str, param: str, size: int) -> str:
    """Pure helper (unit-testable)."""
    parsed = urlparse(url)
    pairs = [(k, str(size) if k == param else v)
             for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
    if param not in dict(pairs):
        pairs.append((param, str(size)))
    return urlunparse(parsed._replace(query=urlencode(pairs)))


class ApiAbuseModule(BaseModule):
    name = "api_abuse"
    title = "API Abuse (pagination)"
    check_id = "WB-API-ABUSE"
    phase = 3
    implemented = True
    description = "Capped oversized-page probe on operator-chosen API URLs; no bursts or big bodies."

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        if not ctx.api_urls:
            return findings
        mode = preferred_mode(ctx)
        for url in list(ctx.api_urls)[:10]:
            existing = {k for k, _ in parse_qsl(urlparse(url).query)}
            param = next((p for p in PAGE_PARAMS if p in existing), "per_page")
            base = get_as(ctx, mode, with_page_size(url, param, 1))
            probe = get_as(ctx, mode, with_page_size(url, param, OVERSIZED))
            if base is None or probe is None:
                continue
            if base.status not in range(200, 300) or probe.status not in range(200, 300):
                continue
            try:
                base_count = count_items(json.loads(base.text))
                probe_count = count_items(json.loads(probe.text))
            except Exception:
                continue
            if probe_count > BULK_THRESHOLD and probe_count > base_count:
                findings.append(Finding(
                    module=self.name, title="Unrestricted pagination size accepted",
                    severity=Severity.LOW, url=url,
                    description=(
                        f"Requesting {param}={OVERSIZED} returned {probe_count} records versus "
                        f"{base_count} for {param}=1, with no cap observed. Oversized pages "
                        "enable bulk enumeration and resource exhaustion."
                    ),
                    remediation="Cap page sizes server-side (e.g. <=100), prefer cursor "
                                "pagination for large sets, and authorize list endpoints "
                                "per-object as usual.",
                    evidence={"page_param": param, "baseline_count": str(base_count),
                              "oversized_count": str(probe_count)},
                    cwe="CWE-400", owasp="API4:2023 Unrestricted Resource Consumption",
                    retest=f"Re-request with {param}={OVERSIZED}: expect a capped result or 400."))
        return findings
