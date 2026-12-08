"""Command-injection timing detector — Phase 3, sleep-canary only.

For each discovered parameter, a baseline request is timed, then values
with shell sleep separators (``;``, ``&&``, ``|``, backticks, ``$(...)``)
are sent with a 2-second sleep. A probe that reproducibly takes ~2s
longer than baseline (confirmed by an immediate repeat) indicates the
input reaches a shell command. No command output is ever requested and
no state-changing command is sent — the only "command" is sleep.
Shell-family variants only; Windows-specific syntax is manual work.
"""

from __future__ import annotations

import time

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._fuzz import execute_pairs, param_targets
from bugscope.modules.base import BaseModule

SLEEP_SECONDS = 2
PAYLOAD_TEMPLATES = (
    "{v}; sleep 2",
    "{v} && sleep 2",
    "{v} | sleep 2",
    "{v} `sleep 2`",
    "{v} $(sleep 2)",
)


def timing_candidate(baseline_seconds: float, probe_seconds: float) -> bool:
    """Pure helper (unit-testable)."""
    return probe_seconds >= (SLEEP_SECONDS - 0.1) and probe_seconds >= baseline_seconds + 1.7


def _timed(ctx: ScanContext, target, value: str):
    start = time.perf_counter()
    resp = execute_pairs(ctx, target, target.with_value(value))
    return resp, time.perf_counter() - start


class RceModule(BaseModule):
    name = "rce"
    title = "Remote Code Execution (command injection timing)"
    check_id = "WB-RCE"
    phase = 3
    implemented = True
    description = "Sleep-canary timing differential per parameter, confirmed by repeat probe."

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for target in param_targets(ctx, limit=8):
            orig = target.base_value() or "bugscopetest"
            # Warm-up: the first request pays DNS/TLS/connection costs that
            # would skew the differential. Baseline = min of two timings;
            # very slow endpoints are skipped (timing signal unreliable).
            _, first_elapsed = _timed(ctx, target, orig)
            _, second_elapsed = _timed(ctx, target, orig)
            baseline_elapsed = min(first_elapsed, second_elapsed)
            if baseline_elapsed > 5.0:
                continue
            for template in PAYLOAD_TEMPLATES:
                payload = template.format(v=orig)
                _, elapsed = _timed(ctx, target, payload)
                if not timing_candidate(baseline_elapsed, elapsed):
                    continue
                _, confirm_elapsed = _timed(ctx, target, payload)
                if not timing_candidate(baseline_elapsed, confirm_elapsed):
                    continue
                findings.append(Finding(
                    module=self.name, title="Command injection timing signal confirmed",
                    severity=Severity.HIGH, url=target.url,
                    description=(
                        f"Parameter '{target.param}' reproducibly delayed by ~{SLEEP_SECONDS}s when "
                        f"the value contained a shell sleep separator ({template}), while the "
                        "baseline answered quickly. Input appears to reach a shell command. "
                        "This module ran no output-producing command — verify and remediate "
                        "the sink in source immediately."
                    ),
                    remediation="Never build shell commands from input strings; use argv-array "
                                "execution without a shell (shell=False equivalent) and allowlist "
                                "arguments. Search the codebase for shell-out sinks fed by this parameter.",
                    evidence={"param": target.param, "method": target.method,
                              "payload": payload[:120],
                              "baseline_seconds": f"{baseline_elapsed:.2f}",
                              "probe_seconds": f"{elapsed:.2f}",
                              "confirm_seconds": f"{confirm_elapsed:.2f}"},
                    cwe="CWE-78", owasp="A03:2021 Injection",
                    retest="Re-run the same payload: response time must return to baseline."))
                break
        return findings
