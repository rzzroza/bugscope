"""GraphQL security — Phase 2, configuration audit.

Tiny, read-only probes only:
  1. {__typename}          — is this a live GraphQL endpoint?
  2. {__schema{...}}       — is introspection enabled in (presumably) production?
  3. two-operation batch   — is array batching accepted (rate-limit bypass surface)?
No schema dump, no mutations, no depth/alias stress tests.
"""

from __future__ import annotations

import json
from urllib.parse import urlparse

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._fuzz import ensure_surface
from bugscope.modules.base import BaseModule

COMMON_PATHS = ("/graphql", "/api/graphql", "/v1/graphql", "/query")


def typename_found(payload) -> bool:
    """Pure helper (unit-testable)."""
    try:
        return payload.get("data", {}).get("__typename") == "Query"
    except Exception:
        return False


def introspection_found(payload) -> bool:
    """Pure helper (unit-testable)."""
    try:
        return "__schema" in payload.get("data", {})
    except Exception:
        return False


def batching_found(payload) -> bool:
    """Pure helper (unit-testable)."""
    return isinstance(payload, list) and len(payload) == 2 and all(typename_found(p) for p in payload)


class GraphqlModule(BaseModule):
    name = "graphql"
    title = "GraphQL Security"
    check_id = "WB-GRAPHQL"
    phase = 2
    implemented = True
    description = "Endpoint discovery, introspection and batching configuration (read-only probes)."

    def _post_query(self, ctx: ScanContext, url: str, body):
        try:
            resp = ctx.client.request(
                "POST", url,
                data=json.dumps(body).encode(),
                headers={"Content-Type": "application/json"},
            )
            return resp, json.loads(resp.text)
        except Exception:
            return None, None

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        ensure_surface(ctx)

        candidates: list[str] = []
        origin = ctx.base_url.rstrip("/")
        for discovered in ctx.discovered_urls:
            path = urlparse(discovered).path.lower()
            if "graphql" in path:
                clean = discovered.split("?")[0].split("#")[0]
                if clean not in candidates:
                    candidates.append(clean)
        for path in COMMON_PATHS:
            url = origin + path
            if url not in candidates:
                candidates.append(url)

        for url in candidates[:8]:
            resp, payload = self._post_query(ctx, url, {"query": "{__typename}"})
            if resp is None or not typename_found(payload):
                continue
            findings.append(Finding(
                module=self.name, title="GraphQL endpoint accepts queries",
                severity=Severity.INFO, url=url,
                description="A {__typename} probe returned a Query type, confirming a live "
                            "GraphQL endpoint. Authorization, injection and cost-limit checks "
                            "for individual resolvers are manual/next-phase work.",
                remediation="Informational — ensure auth, query-cost limits and persisted-queries "
                            "are enforced per resolver.",
                evidence={"probe": "{__typename}", "status": str(resp.status)}))

            _, intro = self._post_query(ctx, url, {"query": "{__schema{queryType{name}}}"})
            if introspection_found(intro):
                findings.append(Finding(
                    module=self.name, title="GraphQL introspection enabled",
                    severity=Severity.LOW, url=url,
                    description="The server answers __schema introspection, handing any client a "
                                "full schema map (types, fields, mutations) for further attacks.",
                    remediation="Disable introspection outside development (e.g. Apollo/Yoga "
                                "introspection: false) and strip field suggestions in production.",
                    evidence={"probe": "{__schema{queryType{name}}}"},
                    cwe="CWE-200",
                    retest="Re-send the introspection probe: expect an error, not __schema data."))

            _, batch = self._post_query(
                ctx, url, [{"query": "{__typename}"}, {"query": "{__typename}"}])
            if batching_found(batch):
                findings.append(Finding(
                    module=self.name, title="GraphQL array batching accepted",
                    severity=Severity.LOW, url=url,
                    description="A single HTTP request carrying two operations was executed as a "
                                "batch. Per-request rate limits can be bypassed this way "
                                "(credential/OTP brute force).",
                    remediation="Cap batch size (small, e.g. <=5) and count operations — not "
                                "HTTP requests — against rate limits.",
                    evidence={"probe": "2 x {__typename} in one POST array"},
                    retest="Re-send the batched probe: expect rejection or a cost-limit error."))
        return findings
