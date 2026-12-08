"""Base class every check module follows.

A module = one check category. `phase` tracks the phased rollout:
  1 = implemented now (safe/passive checks)
  2 = active checks (injection, authz, ...) — next step
  3 = advanced checks (smuggling, race, deserialization, ...)
"""

from __future__ import annotations

from bugscope.models import Finding, ScanContext


class BaseModule:
    name: str = "base"
    title: str = "Base"
    check_id: str = ""          # internal reference code of this check
    phase: int = 1
    implemented: bool = False  # True once run() does real checks (phase alone is just the plan)
    description: str = ""

    def run(self, ctx: ScanContext) -> list[Finding]:
        return []

    def meta(self) -> dict:
        return {
            "name": self.name,
            "title": self.title,
            "check_id": self.check_id,
            "phase": self.phase,
            "implemented": self.implemented,
            "description": self.description,
        }
