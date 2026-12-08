"""API security — Phase 2.

Checks, all against operator-chosen endpoints with disposable accounts:
  1. Unauthenticated access: GET as A vs truly sessionless GET on
     --api-url endpoints (explicitly chosen) and discovered /api/ URLs.
  2. Excessive data exposure: sensitive-looking keys in JSON responses.
  3. Verb tampering (only on explicitly supplied --api-url): if the
     unauthenticated GET is blocked but DELETE/PUT is accepted, the
     method-based authorization is broken.
  4. Mass assignment (only with --api-me-url, your own test account):
     PUT {role:admin, is_admin:true}; confirmed if a follow-up GET as A
     shows the privileged fields stuck.
Rate-limit bursts and pagination abuse are intentionally NOT sent by
default (noise/DoS risk on production) — see the api-abuse check notes.
"""

from __future__ import annotations

import difflib
import json

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._auth import get_as, preferred_mode, request_as
from bugscope.modules._fuzz import ensure_surface
from bugscope.modules.base import BaseModule

SENSITIVE_KEY_HINTS = (
    "password", "passwd", "secret", "api_key", "apikey", "access_token",
    "refresh_token", "private_key", "client_secret",
)


def find_sensitive_keys(obj, prefix: str = "") -> list[str]:
    """Pure helper (unit-testable): dotted paths of sensitive-looking keys."""
    found: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if any(h in str(key).lower() for h in SENSITIVE_KEY_HINTS):
                found.append(path)
            found.extend(find_sensitive_keys(value, path))
    elif isinstance(obj, list):
        for i, item in enumerate(obj[:20]):
            found.extend(find_sensitive_keys(item, f"{prefix}[{i}]"))
    return found


def unauth_exposed(status_auth: int, text_auth: str, status_unauth: int, text_unauth: str) -> bool:
    """Pure helper (unit-testable)."""
    if status_unauth not in range(200, 300):
        return False
    if status_auth not in range(200, 300):
        return True  # something served data without any session at all
    sim = difflib.SequenceMatcher(None, text_auth[:20000], text_unauth[:20000]).ratio()
    return sim >= 0.85


def mass_assignment_stuck(obj, probe_role: str = "admin") -> bool:
    """Pure helper (unit-testable)."""
    if not isinstance(obj, dict):
        return False
    return obj.get("role") == probe_role or obj.get("is_admin") is True


class ApiSecurityModule(BaseModule):
    name = "api_security"
    title = "API Security (OWASP API Top 10)"
    check_id = "WB-API-SECURITY"
    phase = 2
    implemented = True
    description = "Unauthenticated access, excessive-data, verb-tamper (chosen endpoints) and mass-assignment checks."

    def _endpoints(self, ctx: ScanContext) -> tuple[list[str], list[str]]:
        ensure_surface(ctx)
        discovered = [u.split("?")[0] for u in ctx.discovered_urls if "/api/" in u]
        chosen = list(ctx.api_urls or [])
        all_urls = list(dict.fromkeys(chosen + discovered))[:15]
        return all_urls, chosen

    @staticmethod
    def _json(resp):
        try:
            return json.loads(resp.text)
        except Exception:
            return None

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        urls, chosen = self._endpoints(ctx)
        mode = preferred_mode(ctx)
        chosen_set = set(chosen)

        for url in urls:
            auth = get_as(ctx, mode, url)
            unauth = get_as(ctx, "unauth", url)
            if auth is not None and auth.status in range(200, 300):
                data = self._json(auth)
                keys = find_sensitive_keys(data) if data is not None else []
                if keys:
                    findings.append(Finding(
                        module=self.name, title="Excessive data exposure: sensitive keys in API response",
                        severity=Severity.MEDIUM, url=url,
                        description="The JSON response contains keys that look like credentials/secrets "
                                    f"({', '.join(keys[:5])}). Values are never recorded here; inspect "
                                    "the response manually and strip anything the client does not need.",
                        remediation="Return allowlisted fields only; never serialize password hashes, "
                                    "tokens or internal secrets into API responses.",
                        evidence={"sensitive_keys": ", ".join(keys[:5])},
                        cwe="CWE-200", owasp="API3:2023 Broken Object Property Level Authorization"))
            if auth is not None and unauth is not None and unauth_exposed(
                    auth.status, auth.text, unauth.status, unauth.text):
                findings.append(Finding(
                    module=self.name, title="API endpoint serves data without authentication",
                    severity=Severity.MEDIUM, url=url,
                    description="A sessionless request received essentially the authenticated "
                                "response. Confirm this endpoint is meant to be public; "
                                "otherwise authentication/authorization is missing.",
                    remediation="Require authentication and per-object authorization on private "
                                "endpoints; keep public endpoints data-minimal.",
                    evidence={"auth_status": str(auth.status), "unauth_status": str(unauth.status)},
                    cwe="CWE-862", owasp="API2:2023 Broken Authentication / API5 Broken Function Level Authorization"))
            # Verb tampering: operator-chosen endpoints only (state-changing methods).
            if url in chosen_set and unauth is not None and unauth.status >= 400:
                for method in ("DELETE", "PUT"):
                    resp = request_as(ctx, "unauth", method, url)
                    if resp is not None and resp.status in range(200, 300):
                        findings.append(Finding(
                            module=self.name, title="Alternate HTTP method accepted without authentication",
                            severity=Severity.HIGH, url=url,
                            description=f"Unauthenticated GET was blocked ({unauth.status}) but "
                                        f"unauthenticated {method} returned {resp.status}. "
                                        "Authorization enforced per-method is missing.",
                            remediation="Enforce authentication/authorization for every method on "
                                        "the endpoint, not just GET.",
                            evidence={"method": method, "status": str(resp.status),
                                      "unauth_get_status": str(unauth.status)},
                            cwe="CWE-862"))
                        break

        if ctx.api_me_url:
            findings.extend(self._mass_assignment(ctx, mode))
        return findings

    def _mass_assignment(self, ctx: ScanContext, mode: str) -> list[Finding]:
        url = ctx.api_me_url
        # Baseline first: an account that is already privileged cannot prove
        # mass assignment (and must never be "restored"/demoted by this probe).
        before = get_as(ctx, mode, url)
        baseline_obj = self._json(before) if before is not None else None
        if mass_assignment_stuck(baseline_obj):
            return []
        probe = {"role": "admin", "is_admin": True, "bugscope_probe": "mass-assignment-check"}
        method_used = "PUT"
        resp = request_as(ctx, mode, "PUT", url,
                          data=json.dumps(probe).encode(),
                          headers={"Content-Type": "application/json"})
        if resp is not None and resp.status in (404, 405):
            method_used = "PATCH"
            resp = request_as(ctx, mode, "PATCH", url,
                              data=json.dumps(probe).encode(),
                              headers={"Content-Type": "application/json"})
        if resp is None or resp.status not in range(200, 300):
            return []
        reflected = self._json(resp)
        after = get_as(ctx, mode, url)
        persisted_obj = self._json(after) if after is not None else None
        if mass_assignment_stuck(persisted_obj):
            # Best-effort restore of the disposable test account, so a
            # successful probe does not leave it privileged behind.
            restore = request_as(ctx, mode, method_used, url,
                                 data=json.dumps({"role": "user", "is_admin": False}).encode(),
                                 headers={"Content-Type": "application/json"})
            cleanup = "attempted" if (restore is not None and restore.status in range(200, 300)) else "failed"
            return [Finding(
                module=self.name, title="Mass assignment: privileged fields accepted and persisted",
                severity=Severity.HIGH, url=url,
                description="PUTting role/is_admin as your low-privilege test account stuck: a "
                            "follow-up GET shows the privileged values. Any user can self-promote.",
                remediation="Bind request bodies to an allowlist of client-writable fields; "
                            "never mass-assign role/permission attributes from request JSON.",
                evidence={"probe_fields": "role, is_admin", "persisted": "yes",
                          "cleanup": cleanup},
                cwe="CWE-915", owasp="API3:2023 Broken Object Property Level Authorization",
                retest="Repeat the PUT as a low-privilege account, then GET: role must be unchanged.")]
        if mass_assignment_stuck(reflected):
            return [Finding(
                module=self.name, title="Mass assignment suspected: privileged fields reflected",
                severity=Severity.MEDIUM, url=url,
                description="The PUT response echoed role=admin/is_admin=true, but a follow-up GET "
                            "did not show them persisted. Verify manually whether the update "
                            "actually applied (some apps echo the request).",
                remediation="Allowlist writable fields on profile updates; ignore role/permission "
                            "input from clients.",
                evidence={"probe_fields": "role, is_admin", "persisted": "not confirmed"},
                cwe="CWE-915")]
        return []
