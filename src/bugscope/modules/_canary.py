"""Loopback callback listener shared by the SSRF and XXE modules.

Binds 127.0.0.1 on an ephemeral port for the duration of one module run
and records every incoming path. The listener response body contains a
known marker (`CANARY_BODY`) so a target that fetches the callback and
reflects the body is also detectable from the probe response alone.

Reachability caveat (documented in findings): a remote production
server usually cannot reach 127.0.0.1 on the operator's machine. For
internet targets pass --ssrf-callback-url pointing at a listener the
operator controls; the loopback listener is for local/staging targets
and same-host deployments.
"""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CANARY_BODY = "bugscope-canary-ok-9f27"


class CanaryListener:
    def __init__(self) -> None:
        self.hits: list[str] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> "CanaryListener":
        listener = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                listener.hits.append(self.path)
                body = CANARY_BODY.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                self.do_GET()

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def url_for(self, token: str) -> str:
        return f"{self.base_url}/{token}"

    def wait_for_hits(self, seconds: float = 2.0) -> list[str]:
        time.sleep(seconds)
        return list(self.hits)

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
