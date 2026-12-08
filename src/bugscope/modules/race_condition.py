"""Race-condition check — Phase 3, explicit operator-chosen endpoint only.

Fires --race-count (capped at 10) identical JSON POSTs in parallel at a
single-use/idempotent endpoint the operator supplies (--race-url +
--race-json) with a disposable test account. More than one 2xx success
on an operation that should only succeed once is a Medium candidate.
This module never guesses endpoints: without an explicit race target
it reports itself as not configured.
"""

from __future__ import annotations

import json
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._auth import preferred_mode, request_as
from bugscope.modules.base import BaseModule

MAX_RACE_COUNT = 10


def count_successes(statuses: list[int]) -> int:
    """Pure helper (unit-testable)."""
    return sum(1 for s in statuses if s in range(200, 300))


class RaceConditionModule(BaseModule):
    name = "race_condition"
    title = "Race Conditions (TOCTOU)"
    check_id = "WB-RACE-CONDITION"
    phase = 3
    implemented = True
    description = "Parallel duplicate requests to an operator-chosen single-use endpoint (max 10)."

    def run(self, ctx: ScanContext) -> list[Finding]:
        if not ctx.race_url or ctx.race_json is None:
            return [Finding(
                module=self.name, title="Race-condition check not configured",
                severity=Severity.INFO, url=ctx.base_url,
                description="No explicit race target was supplied. Provide --race-url and "
                            "--race-json for a disposable, single-use/idempotent test "
                            "operation (coupon redeem, claim, vote) to run this check; "
                            "the module does not guess state-changing endpoints.",
                remediation="Informational — test concurrency semantics (idempotency keys, "
                            "atomic compare-and-set, unique constraints) per endpoint.",
                evidence={"configured": "no"})]
        try:
            payload = json.loads(ctx.race_json)
        except Exception:
            return [Finding(
                module=self.name, title="Race check body is not valid JSON",
                severity=Severity.INFO, url=ctx.race_url,
                description="--race-json could not be parsed as JSON, so no requests were sent.",
                remediation="Pass a valid JSON object as --race-json.",
                evidence={"configured": "invalid-json"})]

        count = max(2, min(int(ctx.race_count or 5), MAX_RACE_COUNT))
        mode = preferred_mode(ctx)
        body = json.dumps(payload).encode()
        barrier = threading.Barrier(count)

        def fire_once() -> int:
            try:
                barrier.wait(timeout=10)
            except Exception:
                pass
            resp = request_as(ctx, mode, "POST", ctx.race_url, data=body,
                              headers={"Content-Type": "application/json"},
                              follow_redirects=False)
            return resp.status if resp is not None else 0

        with ThreadPoolExecutor(max_workers=count) as pool:
            statuses = list(pool.map(lambda _: fire_once(), range(count)))
        successes = count_successes(statuses)
        if successes < 2:
            return []
        return [Finding(
            module=self.name, title="Concurrent duplicate requests all succeeded (possible race)",
            severity=Severity.MEDIUM, url=ctx.race_url,
            description=(
                f"{successes} of {count} parallel identical requests returned 2xx. If this "
                "operation is single-use or idempotent (coupon, claim, redeem, vote), the "
                "check-then-act sequence is not atomic. Verify the endpoint's intended "
                "semantics — legitimately repeatable creates also succeed in parallel."
            ),
            remediation="Enforce atomicity server-side: unique constraints, atomic "
                        "compare-and-set updates, idempotency keys, or row locks around "
                        "check-then-act sequences.",
            evidence={"requests": str(count), "successes": str(successes),
                      "statuses": ", ".join(f"{k}x{v}" for k, v in sorted(Counter(statuses).items()))},
            cwe="CWE-366",
            retest="Repeat with a fresh single-use test token: expect exactly one success.")]
