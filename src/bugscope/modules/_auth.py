"""Test-account request helper for the authz/API/upload modules.

Modes:
  "a"       — only --test-header-a headers (default CLI headers dropped,
              so account A's session cannot leak into B's requests)
  "b"       — only --test-header-b headers
  "unauth"  — no operator headers at all (truly sessionless)
  "default" — the operator's regular --header set (single-account modules)

Header values are credentials: callers must never copy them into
findings or evidence (the report redactor truncates cookie/token keys,
but these helpers simply never return them).
"""

from __future__ import annotations

from bugscope.models import HttpResponse, ScanContext


def request_as(
    ctx: ScanContext,
    mode: str,
    method: str,
    url: str,
    data: bytes | None = None,
    headers: dict | None = None,
    follow_redirects: bool = True,
) -> HttpResponse | None:
    hdrs: dict = {}
    include_extra = True
    if mode == "a":
        hdrs.update(ctx.test_headers_a or {})
        include_extra = False
    elif mode == "b":
        hdrs.update(ctx.test_headers_b or {})
        include_extra = False
    elif mode == "unauth":
        include_extra = False
    elif mode != "default":
        raise ValueError(f"unknown auth mode: {mode}")
    hdrs.update(headers or {})
    try:
        return ctx.client.request(
            method, url, data=data, headers=hdrs,
            follow_redirects=follow_redirects, include_extra=include_extra,
        )
    except Exception:
        return None


def get_as(ctx: ScanContext, mode: str, url: str, **kw) -> HttpResponse | None:
    return request_as(ctx, mode, "GET", url, **kw)


def preferred_mode(ctx: ScanContext) -> str:
    """Single-account modules: prefer account A, else the default --header set."""
    return "a" if (ctx.test_headers_a or {}) else "default"
