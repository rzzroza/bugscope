"""Thin stdlib-only HTTP client.

Stdlib on purpose: the tool must run anywhere (including constrained
environments) with zero installs. Swap this module for httpx later if
concurrency/HTTP2 becomes a requirement.
"""

from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request

from bugscope.models import HttpResponse


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Stop redirect following so 3xx + Location become observable data."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpClient:
    def __init__(
        self,
        timeout: float = 10.0,
        user_agent: str = "bugscope/0.1 (+authorized-testing)",
        extra_headers: dict | None = None,
        insecure: bool = False,
        delay: float = 0.0,
    ) -> None:
        self.timeout = timeout
        self.user_agent = user_agent
        self.extra_headers = extra_headers or {}
        self.delay = max(0.0, float(delay or 0.0))
        self.ssl_context = (
            ssl._create_unverified_context() if insecure else ssl.create_default_context()
        )

    def request(
        self,
        method: str,
        url: str,
        headers: dict | None = None,
        data: bytes | None = None,
        follow_redirects: bool = True,
        include_extra: bool = True,
    ) -> HttpResponse:
        # include_extra=False drops the operator's default --header set, which
        # is how unauthenticated / other-account probes stay truly sessionless.
        if self.delay > 0:
            time.sleep(self.delay)
        base = self.extra_headers if include_extra else {}
        hdrs = {"User-Agent": self.user_agent, **base, **(headers or {})}
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            if follow_redirects:
                with urllib.request.urlopen(
                    req, timeout=self.timeout, context=self.ssl_context
                ) as resp:
                    return self._to_response(resp.geturl(), resp.status, resp.headers, resp.read())
            opener = urllib.request.build_opener(
                _NoRedirectHandler(), urllib.request.HTTPSHandler(context=self.ssl_context)
            )
            with opener.open(req, timeout=self.timeout) as resp:
                return self._to_response(resp.geturl(), resp.status, resp.headers, resp.read())
        except urllib.error.HTTPError as e:
            # 4xx/5xx (and 3xx when redirects are not followed) are data, not exceptions.
            try:
                body = e.read() if e.fp else b""
            except Exception:
                body = b""
            finally:
                try:
                    e.close()
                except Exception:
                    pass
            return self._to_response(e.geturl() or url, e.code, e.headers, body)

    def get(
        self, url: str, headers: dict | None = None, follow_redirects: bool = True,
        include_extra: bool = True,
    ) -> HttpResponse:
        return self.request("GET", url, headers=headers,
                            follow_redirects=follow_redirects, include_extra=include_extra)

    @staticmethod
    def _to_response(final_url, status, headers, body: bytes) -> HttpResponse:
        header_dict = {}
        set_cookies = []
        if headers is not None:
            for key, value in headers.items():
                if key.lower() == "set-cookie":
                    set_cookies.append(value)
                else:
                    header_dict[key.title()] = value
        return HttpResponse(
            url=final_url,
            status=int(status),
            headers=header_dict,
            body=body,
            set_cookies=set_cookies,
        )
