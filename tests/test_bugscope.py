"""Tests: pure helpers + integration against a local sandbox server.

The integration server binds 127.0.0.1 only and exists solely inside
this test run — it is a deliberately vulnerable toy app (reflected
input, open redirect, fake SQL error, fake SSTI evaluation, GraphQL
introspection+batching) so Phase-2 detectors can be proven end-to-end
without touching any real target.

Run:  PYTHONPATH=src python3 -m unittest discover -s tests -v
"""

import base64
import json
import re
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from bugscope.cli import main as cli_main
from bugscope.http_client import HttpClient
from bugscope.models import Finding, HttpResponse, ScanContext, Severity
from bugscope.modules import MODULES, implemented_modules, passive_modules
from bugscope.modules._fuzz import JsonTarget, ensure_surface, param_targets
from bugscope.modules.api_abuse import count_items, with_page_size
from bugscope.modules.api_security import find_sensitive_keys, mass_assignment_stuck, unauth_exposed
from bugscope.modules.business_logic import is_logic_sensitive
from bugscope.modules.config import check_cookies, check_security_headers
from bugscope.modules.crypto import classify_hex_token, weak_algorithm_named
from bugscope.modules.csrf import has_csrf_token
from bugscope.modules.deserialization import detect_formats
from bugscope.modules.file_upload import build_multipart, extension_of, has_traversal, stored_name_from_response, stored_names_from_response
from bugscope.modules.graphql import batching_found, introspection_found, typename_found
from bugscope.modules.idor import classify_cross_account, has_object_id
from bugscope.modules.jwt import decode_jwt, find_sensitive_claims
from bugscope.modules.oauth import is_canary_redirect
from bugscope.modules.open_redirect import is_open_redirect, is_redirect_param
from bugscope.modules.parameter_pollution import both_reflected
from bugscope.modules.race_condition import count_successes
from bugscope.modules.rce import timing_candidate
from bugscope.modules.recon import extract_routes_from_js, parse_surface, sensitive_content_confirmed
from bugscope.modules.request_smuggling import proxy_indicators
from bugscope.modules.sqli import is_boolean_differential, sql_error_signature
from bugscope.modules.ssrf import is_url_param
from bugscope.modules.ssti import PAYLOADS as SSTI_PAYLOADS
from bugscope.modules.ssti import ssti_evaluated
from bugscope.modules.tls import check_cert
from bugscope.modules.xss import CANARY as XSS_CANARY
from bugscope.modules.xss import is_unencoded_reflection
from bugscope.modules.xxe import entity_expanded
from bugscope.report import render_markdown

PHASE2_ACTIVE = {
    "open_redirect", "graphql", "xss", "sqli", "ssti", "parameter_pollution",
    "ssrf", "xxe", "csrf", "jwt", "oauth", "idor", "api_security", "file_upload",
}


class TestRegistry(unittest.TestCase):
    def test_all_web_categories_present(self):
        expected = {
            "recon", "config", "tls", "waf", "sqli", "xss", "ssrf", "ssti",
            "xxe", "idor", "file_upload", "rce", "deserialization",
            "race_condition", "request_smuggling", "open_redirect",
            "parameter_pollution", "graphql", "business_logic",
            "api_security", "api_abuse", "jwt", "oauth", "csrf", "crypto",
        }
        self.assertTrue(expected.issubset(set(MODULES)))

    def test_implemented_sets(self):
        self.assertEqual(set(passive_modules()), {"recon", "config", "tls", "waf", "coep"})
        self.assertTrue(PHASE2_ACTIVE.issubset(set(implemented_modules())))
        phase3 = {"rce", "deserialization", "race_condition", "request_smuggling",
                  "business_logic", "api_abuse", "crypto"}
        self.assertTrue(phase3.issubset(set(implemented_modules())))
        # Every module carries an internal WB- reference code (own naming).
        self.assertTrue(all(m.check_id.startswith("WB-") for m in MODULES.values()))


class TestConfigHelpers(unittest.TestCase):
    def test_missing_headers_flagged(self):
        findings = check_security_headers({}, "https://example.com", is_https=True)
        titles = " ".join(f.title for f in findings)
        self.assertIn("Content-Security-Policy", titles)
        self.assertIn("clickjacking", titles)

    def test_present_headers_pass(self):
        headers = {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        }
        self.assertEqual(check_security_headers(headers, "https://x.test", True), [])

    def test_cookie_flags(self):
        findings = check_cookies(["session=abc; Path=/"], "https://x.test", True)
        flagged = {f.evidence["missing_attribute"] for f in findings}
        self.assertEqual(flagged, {"Secure", "HttpOnly", "SameSite"})


class TestTlsHelper(unittest.TestCase):
    def test_self_signed_and_old_protocol(self):
        cert = {
            "subject": (("commonName", "example.test"),),
            "issuer": (("commonName", "example.test"),),
            "notAfter": "Dec 31 23:59:59 2099 GMT",
        }
        findings = check_cert(cert, "https://example.test", "TLSv1.1")
        titles = " ".join(f.title for f in findings)
        self.assertIn("Self-signed", titles)
        self.assertIn("TLSv1.1", titles)


class TestReconParser(unittest.TestCase):
    def test_surface_extraction(self):
        html = ('<a href="/items?id=5">x</a><a href="https://evil.test/">e</a>'
                '<form action="/login" method="post"><input name="user">'
                '<input name="pass"></form>')
        urls, forms, params = parse_surface(html, "https://example.com/")
        self.assertEqual(urls, ["https://example.com/items?id=5"])
        self.assertEqual(forms[0]["method"], "POST")
        self.assertEqual(sorted({p["param"] for p in params}), ["id", "pass", "user"])


class TestPhase2Helpers(unittest.TestCase):
    def test_open_redirect_helper(self):
        self.assertTrue(is_open_redirect(302, "https://bugscope-canary.invalid/x"))
        self.assertFalse(is_open_redirect(302, "https://example.com/home"))
        self.assertFalse(is_open_redirect(200, "https://bugscope-canary.invalid/x"))

    def test_xss_canary_helper(self):
        self.assertTrue(is_unencoded_reflection("plain", f"<p>{XSS_CANARY}</p>"))
        self.assertFalse(is_unencoded_reflection("plain", "nothing reflected"))
        self.assertFalse(is_unencoded_reflection(XSS_CANARY, XSS_CANARY))
        # JSON escaping (\") must not hide the reflection.
        json_probe = json.dumps({"echo": XSS_CANARY})
        self.assertNotIn(XSS_CANARY, json_probe)  # raw body really is escaped
        self.assertTrue(is_unencoded_reflection('{"ok": true}', json_probe))

    def test_sqli_helpers(self):
        self.assertTrue(sql_error_signature("You have an error in your SQL syntax near ''"))
        self.assertEqual(sql_error_signature("all good"), "")
        base = "product listing page with several items and prices 12345"
        self.assertTrue(is_boolean_differential(base, base, "no results found"))
        self.assertFalse(is_boolean_differential(base, base, base))

    def test_ssti_helper(self):
        self.assertTrue(ssti_evaluated("result is 94011 ok", "{{31337*3}}"))
        self.assertFalse(ssti_evaluated("you sent {{31337*3}}", "{{31337*3}}"))

    def test_graphql_helpers(self):
        self.assertTrue(typename_found({"data": {"__typename": "Query"}}))
        self.assertTrue(introspection_found({"data": {"__schema": {"queryType": {"name": "Q"}}}}))
        batch = [{"data": {"__typename": "Query"}}, {"data": {"__typename": "Query"}}]
        self.assertTrue(batching_found(batch))
        self.assertFalse(batching_found({"data": {"__typename": "Query"}}))

    def test_hpp_helper(self):
        self.assertTrue(both_reflected("got wbbpollaaa then wbbpollbbb"))
        self.assertFalse(both_reflected("got wbbpollaaa only"))

    def test_ssrf_url_param_helper(self):
        self.assertTrue(is_url_param("image_url", ""))
        self.assertTrue(is_url_param("q", "https://example.com/x.jpg"))
        self.assertFalse(is_url_param("q", "hello"))

    def test_xxe_helper(self):
        self.assertTrue(entity_expanded("parsed bugscopexxe9f27 done"))
        self.assertFalse(entity_expanded("nothing here"))

    def test_csrf_token_helper(self):
        self.assertTrue(has_csrf_token(["user", "csrf_token"]))
        self.assertFalse(has_csrf_token(["user", "pass"]))

    def test_jwt_decode_helper(self):
        def b64(obj):
            raw = json.dumps(obj, separators=(",", ":")).encode()
            return base64.urlsafe_b64encode(raw).decode().rstrip("=")
        token = b64({"alg": "none", "typ": "JWT"}) + "." + b64({"sub": "1"}) + "."
        header, payload = decode_jwt(token)
        self.assertEqual(header["alg"], "none")
        self.assertEqual(payload["sub"], "1")

    def test_oauth_helper(self):
        self.assertTrue(is_canary_redirect(302, "https://bugscope-canary.invalid/cb?code=x"))
        self.assertFalse(is_canary_redirect(200, "https://bugscope-canary.invalid/cb"))

    def test_idor_helpers(self):
        self.assertTrue(has_object_id("https://x.test/users/123"))
        self.assertTrue(has_object_id("https://x.test/api/doc?id=550e8400-e29b-41d4-a716-446655440000"))
        self.assertFalse(has_object_id("https://x.test/about/team"))
        self.assertEqual(classify_cross_account(200, "same body", 200, "same body"), "similar")
        self.assertEqual(classify_cross_account(200, "owner data", 200, "public page"), "readable")
        self.assertEqual(classify_cross_account(200, "owner data", 403, "blocked"), "blocked")

    def test_api_helpers(self):
        data = {"user": {"id": 1, "password_hash": "x"}, "items": [{"api_key": "y"}]}
        keys = find_sensitive_keys(data)
        self.assertIn("user.password_hash", keys)
        self.assertIn("items[0].api_key", keys)
        self.assertTrue(unauth_exposed(200, "data", 200, "data"))
        self.assertFalse(unauth_exposed(200, "data", 401, "login required"))
        self.assertTrue(mass_assignment_stuck({"role": "admin"}))
        self.assertTrue(mass_assignment_stuck({"is_admin": True}))
        self.assertFalse(mass_assignment_stuck({"role": "user", "is_admin": False}))

    def test_phase3_helpers(self):
        self.assertTrue(timing_candidate(0.2, 2.2))
        self.assertFalse(timing_candidate(0.2, 0.4))
        self.assertFalse(timing_candidate(3.0, 2.2))
        java = detect_formats("rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAEAAA")
        self.assertTrue(any("Java" in label for label, _ in java))
        php_b64 = base64.b64encode(b'O:8:"stdClass":0:{}').decode()
        self.assertTrue(any("PHP" in label for label, _ in detect_formats(php_b64)))
        self.assertEqual(count_successes([200, 201, 403, 0]), 2)
        self.assertIn("Via", proxy_indicators({"Via": "1.1 proxy"}, []))
        self.assertTrue(is_logic_sensitive("unit_price"))
        self.assertFalse(is_logic_sensitive("q"))
        self.assertEqual(count_items({"items": [1, 2, 3]}), 3)
        self.assertEqual(count_items([1, 2]), 2)
        self.assertIn("per_page=100000", with_page_size("https://x.test/api?per_page=1", "per_page", 100000))
        self.assertEqual(classify_hex_token("a" * 32), "MD5-length")
        self.assertEqual(classify_hex_token("a" * 40), "SHA1-length")
        self.assertEqual(classify_hex_token("zz"), "")
        self.assertTrue(weak_algorithm_named("token_md5"))
        self.assertFalse(weak_algorithm_named("destination"))
        self.assertFalse(weak_algorithm_named("description"))

    def test_upload_helpers(self):
        body = build_multipart("BOUNDARY", [("note", "hi")], "file",
                               "bugscope-upload.txt.php", "text/plain", b"canary")
        self.assertIn(b'filename="bugscope-upload.txt.php"', body)
        self.assertIn(b"canary", body)
        self.assertEqual(stored_name_from_response('{"stored_as": "a/b.php"}'), "a/b.php")
        self.assertEqual(extension_of("../bugscope-upload.txt.php"), "php")
        self.assertTrue(has_traversal("../bugscope-upload.txt"))
        self.assertFalse(has_traversal("bugscope-upload.txt"))


class TestReport(unittest.TestCase):
    def test_markdown_renders_finding(self):
        meta = {"target": "https://example.com", "tool_version": "0.1.0",
                "started_at": "2026-01-01T00:00:00Z", "modules_run": ["config"]}
        finding = Finding(module="config", title="Missing security header: CSP",
                          severity=Severity.MEDIUM, url="https://example.com",
                          description="No CSP.", remediation="Add one.",
                          evidence={"cookie": "session=supersecretvalue"})
        md = render_markdown(meta, [finding])
        self.assertIn("Missing security header: CSP", md)
        self.assertIn("<redacted>", md)
        self.assertNotIn("supersecretvalue", md)


class TestHardeningFixes(unittest.TestCase):
    def test_parser_types_values_script_and_unclosed_form(self):
        html = ('<script src="/app.js"></script>'
                '<form action="/go" method="post">'
                '<input type="hidden" name="tok" value="abc">'
                '<input type="password" name="pw">'
                '<input type="file" name="up">'
                '<input name="q">')  # note: no closing </form>
        urls, forms, _params = parse_surface(html, "https://example.com/")
        self.assertIn("https://example.com/app.js", urls)
        self.assertEqual(forms[0]["file_inputs"], ["up"])
        self.assertEqual(forms[0]["input_types"]["pw"], "password")
        self.assertEqual(forms[0]["values"]["tok"], "abc")

    def test_ensure_surface_after_homepage_cached(self):
        # Regression: a module that fetches the homepage (e.g. config) sets
        # ctx.homepage without mapping the surface; fuzz modules must still map.
        ctx = ScanContext(
            base_url="https://example.com", client=HttpClient(timeout=1),
            homepage=HttpResponse(url="https://example.com/", status=200, headers={},
                                  body=b'<a href="/x?a=1">x</a>'),
        )
        ensure_surface(ctx)
        self.assertTrue(ctx.surface_mapped)
        self.assertEqual([p["param"] for p in ctx.discovered_params], ["a"])

    def test_param_targets_skip_password_hidden_file_token(self):
        ctx = ScanContext(
            base_url="https://x.test", client=HttpClient(timeout=1), surface_mapped=True,
            forms=[{"action": "https://x.test/login", "method": "POST",
                    "inputs": ["user", "pw", "tok", "up", "csrf_token", "q"],
                    "input_types": {"user": "text", "pw": "password", "tok": "hidden",
                                    "up": "file", "csrf_token": "hidden", "q": "text"},
                    "values": {"tok": "abc", "csrf_token": "xyz"}, "file_inputs": ["up"]}],
        )
        names = {t.param for t in param_targets(ctx)}
        self.assertEqual(names, {"user", "q"})

    def test_sensitive_content_verification(self):
        login = HttpResponse(url="https://x.test/.env", status=200, headers={},
                             body=b"<html><body>please log in</body></html>")
        env = HttpResponse(url="https://x.test/.env", status=200, headers={},
                           body=b"DB_HOST=localhost\nDB_PASS=x\n")
        self.assertFalse(sensitive_content_confirmed("/.env", login))
        self.assertTrue(sensitive_content_confirmed("/.env", env))

    def test_tls_san_mismatch(self):
        cert = {
            "subject": (("commonName", "other.test"),),
            "issuer": (("organizationName", "Some CA"),),
            "notAfter": "Dec 31 23:59:59 2099 GMT",
            "subjectAltName": (("DNS", "other.test"),),
        }
        titles = " ".join(f.title for f in check_cert(cert, "https://example.test", "TLSv1.3"))
        self.assertIn("does not cover this hostname", titles)

    def test_redirect_param_token_matching(self):
        self.assertTrue(is_redirect_param("redirect_uri"))
        self.assertTrue(is_redirect_param("returnTo"))
        self.assertFalse(is_redirect_param("category"))
        self.assertFalse(is_redirect_param("gopher"))

    def test_xxe_echo_is_not_expansion(self):
        self.assertTrue(entity_expanded("expanded bugscopexxe9f27 here"))
        self.assertFalse(entity_expanded('<!ENTITY xxe "bugscopexxe9f27"> bugscopexxe9f27'))

    def test_jwt_recursive_sensitive_claims(self):
        claims = find_sensitive_claims({"a": {"password_hash": "x"}, "ok": 1})
        self.assertIn("a.password_hash", claims)

    def test_extract_routes_from_js(self):
        routes = extract_routes_from_js(
            'fetch("/api/items?id=1"); const u="/api/users/${id}";'
            ' fetch("https://evil.example/api/x"); const s="/static/logo.png";',
            "https://example.com/app/")
        self.assertIn("https://example.com/api/items?id=1", routes)
        self.assertIn("https://example.com/api/users/1", routes)
        self.assertFalse(any("evil.example" in r for r in routes))
        self.assertFalse(any("logo" in r for r in routes))

    def test_json_target_nested(self):
        target = JsonTarget(url="https://x.test/api", param="user.name",
                            json_path=("user", "name"), base_body={"user": {"name": "bob"}})
        self.assertEqual(target.base_value(), "bob")
        kind, body = target.with_value("eve")[0]
        self.assertEqual(kind, "__json__")
        self.assertEqual(body["user"]["name"], "eve")
        self.assertEqual(target.base_body["user"]["name"], "bob")  # unchanged

    def test_stored_names_from_html(self):
        names = stored_names_from_response('<a href="/files/upload.php">x</a>')
        self.assertTrue(any(n.endswith("upload.php") for n in names))


class _VulnerableHandler(BaseHTTPRequestHandler):
    """Toy vulnerable app used only by these tests (127.0.0.1)."""

    _profile = {"id": 1, "username": "test-a", "role": "user",
                "is_admin": False, "password_hash": "synthetic-hash-for-test"}

    def _send(self, code, body=b"", ctype="text/html", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body if isinstance(body, bytes) else body.encode())

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        first = lambda k: qs.get(k, [""])[0]
        if parsed.path == "/":
            self._send(200, """<html><body>
                <a href="/reflect?x=hi">r</a><a href="/go?next=/home">g</a>
                <a href="/tpl?q=hi">t</a><a href="/sq?id=1">s</a>
                <a href="/poll?p=hi">p</a>
                <a href="/fetch?image_url=https://example.com/pic.jpg">f</a>
                <form action="/xml" method="post"><input name="data"></form>
                <form action="/upload" method="post" enctype="multipart/form-data">
                <input type="file" name="file"></form>
                <a href="/ping?host=127.0.0.1">ping</a>
                <a href="/redir?data=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAEAAA">d</a>
                <a href="/legacy?token=0123456789abcdef0123456789abcdef">l</a>
                <a href="/checkout?price=99&quantity=2">c</a>
                <form action="/checkout" method="post">
                <input name="price"><input name="quantity"></form>
                <a href="/page2">page2</a>
                <a href="/members">members</a>
                <script src="/app.js"></script>
                </body></html>""", extra={"Via": "1.1 test-proxy", "X-Cache": "HIT"})
        elif parsed.path == "/reflect":
            self._send(200, f"<p>results for {first('x')}</p>")
        elif parsed.path == "/go":
            target = first("next") or "/"
            self._send(302, b"", extra={"Location": target})
        elif parsed.path == "/tpl":
            q = first("q")
            if any(p in q for p in SSTI_PAYLOADS):
                self._send(200, "evaluated: 94011")
            else:
                self._send(200, f"you said {q}")
        elif parsed.path == "/sq":
            if "'" in first("id"):
                self._send(200, "You have an error in your SQL syntax; check the manual")
            else:
                self._send(200, f"product {first('id')}")
        elif parsed.path == "/poll":
            self._send(200, "values: " + " ".join(qs.get("p", [])))
        elif parsed.path == "/fetch":
            # Simulated vulnerable fetcher: only loopback URLs are "fetched"
            # (keeps the test hermetic — no external network is touched).
            target = first("image_url")
            host = urlparse(target).hostname
            if host in ("127.0.0.1", "localhost"):
                try:
                    body = urllib.request.urlopen(target, timeout=3).read()
                    self._send(200, body)
                except Exception:
                    self._send(502, "fetch failed")
            else:
                self._send(502, "fetch failed")
        elif parsed.path == "/.well-known/openid-configuration":
            port = self.server.server_address[1]
            issuer = f"http://127.0.0.1:{port}"
            self._send(200, json.dumps({
                "issuer": issuer,
                "authorization_endpoint": issuer + "/oauth/authorize",
                "token_endpoint": issuer + "/oauth/token",
                "jwks_uri": issuer + "/.well-known/jwks.json",
                "code_challenge_methods_supported": ["S256"],
            }), "application/json")
        elif parsed.path == "/app.js":
            self._send(200, 'fetch("/api/items?id=1"); const u = "/api/users/42";'
                            ' fetch("https://evil.example/api/x"); const s = "/static/logo.png";',
                       "application/javascript")
        elif parsed.path == "/members":
            if "session=" in self.headers.get("Cookie", ""):
                self._send(200, '<html><body><a href="/deep-auth?authdata=hello">a</a></body></html>')
            else:
                self._send(200, '<html><body><a href="/login?next=/members">login</a></body></html>')
        elif parsed.path == "/page2":
            self._send(200, '<html><body><a href="/deep?data=hello">deep</a></body></html>')
        elif parsed.path == "/ping":
            if "sleep 2" in first("host"):
                time.sleep(2)
                self._send(200, "slept")
            else:
                self._send(200, "pong")
        elif parsed.path == "/api/list":
            try:
                size = int(first("per_page") or first("limit") or "1")
            except Exception:
                size = 1
            count = 250 if size >= 100000 else 1
            self._send(200, json.dumps(
                {"items": [{"id": i} for i in range(count)]}), "application/json")
        elif parsed.path.startswith("/objects"):
            cookie = self.headers.get("Cookie", "")
            if parsed.path.startswith("/objects-safe") and "session=b" in cookie:
                self._send(403, json.dumps({"error": "forbidden"}), "application/json")
            else:
                self._send(200, json.dumps(
                    {"object_id": 123, "owner": "account-a", "email": "a@example.test"}),
                    "application/json")
        elif parsed.path == "/api/me":
            self._send(200, json.dumps(type(self)._profile), "application/json")
        elif parsed.path == "/api/data":
            self._send(200, json.dumps({"items": [1, 2, 3]}), "application/json")
        elif parsed.path == "/api/item":
            cookie = self.headers.get("Cookie", "")
            auth = self.headers.get("Authorization", "")
            if "session=" in cookie or auth.startswith("Bearer "):
                self._send(200, json.dumps({"id": 1, "name": "item"}), "application/json")
            else:
                self._send(403, json.dumps({"error": "unauthorized"}), "application/json")
        elif parsed.path == "/oauth/authorize":
            redirect_uri = first("redirect_uri")
            if "bugscope-canary.invalid" in redirect_uri:
                self._send(302, b"", extra={"Location": redirect_uri + "?code=fake-code"})
            else:
                self._send(200, "login page")
        else:
            self._send(404, "nope")

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        if parsed.path == "/xml":
            # Simulated vulnerable XML parser: expands the internal canary
            # entity and "resolves" external entities to loopback URLs.
            body = self.rfile.read(length) if length else b""
            match = re.search(rb'SYSTEM\s+"([^"]+)"', body)
            if match:
                target = match.group(1).decode()
                if urlparse(target).hostname in ("127.0.0.1", "localhost"):
                    try:
                        urllib.request.urlopen(target, timeout=3).read()
                    except Exception:
                        pass
                self._send(200, "parsed external entity")
            elif b"bugscopexxe9f27" in body:
                self._send(200, "expanded bugscopexxe9f27")
            else:
                self._send(415, "not xml")
            return
        if parsed.path == "/upload":
            body = self.rfile.read(length) if length else b""
            match = re.search(rb'filename="([^"]+)"', body)
            if not match:
                self._send(400, json.dumps({"error": "no file"}), "application/json")
            else:
                filename = match.group(1).decode()
                self._send(200, json.dumps(
                    {"stored_as": filename, "url": "/files/" + filename}), "application/json")
            return
        if parsed.path == "/api/search-json":
            raw = self.rfile.read(length) if length else b"{}"
            try:
                q = str(json.loads(raw).get("q", ""))
            except Exception:
                q = ""
            if "wbzz9f27" in q:
                self._send(200, json.dumps({"echo": q}), "application/json")
            elif "'" in q:
                self._send(200, "You have an error in your SQL syntax near ''")
            else:
                self._send(200, json.dumps({"ok": True}), "application/json")
            return
        if parsed.path == "/claim-once":
            # Simulated non-atomic single-use claim: every parallel call succeeds.
            if length:
                self.rfile.read(length)
            self._send(200, json.dumps({"claimed": True}), "application/json")
            return
        if parsed.path != "/graphql":
            self._send(404, "nope")
            return
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            body = {}
        typename = {"data": {"__typename": "Query"}}
        if isinstance(body, list):
            payload = [typename for _ in body]
        elif "__schema" in str(body.get("query", "")):
            payload = {"data": {"__schema": {"queryType": {"name": "Query"}}}}
        elif "__typename" in str(body.get("query", "")):
            payload = typename
        else:
            payload = {"errors": [{"message": "bad query"}]}
        self._send(200, json.dumps(payload), "application/json")

    def _api_write(self, method):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body_bytes = self.rfile.read(length) if length else b""
        try:
            body = json.loads(body_bytes or b"{}")
        except Exception:
            body = {}
        if parsed.path == "/api/me" and method in ("PUT", "PATCH"):
            profile = dict(type(self)._profile)
            if isinstance(body, dict):
                if "role" in body:
                    profile["role"] = body["role"]
                if "is_admin" in body:
                    profile["is_admin"] = body["is_admin"]
            type(self)._profile = profile
            self._send(200, json.dumps(profile), "application/json")
        elif parsed.path == "/api/item" and method == "DELETE":
            # Simulated broken method authorization: DELETE ignores auth.
            self._send(200, json.dumps({"deleted": True}), "application/json")
        else:
            self._send(404, "nope")

    def do_PUT(self):
        self._api_write("PUT")

    def do_PATCH(self):
        self._api_write("PATCH")

    def do_DELETE(self):
        self._api_write("DELETE")

    def log_message(self, *args):
        pass


class TestPhase2Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _VulnerableHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, module_name):
        ctx = ScanContext(
            base_url=f"http://127.0.0.1:{self.port}",
            client=HttpClient(timeout=5),
            timeout=5,
        )
        findings = MODULES[module_name].run(ctx)
        return findings, ctx

    def test_param_targets_from_surface(self):
        _, ctx = self._run("xss")
        names = {(t.url.rsplit("/", 1)[-1], t.param) for t in param_targets(ctx)}
        self.assertIn(("reflect", "x"), names)
        self.assertIn(("sq", "id"), names)

    def test_open_redirect_detected(self):
        findings, _ = self._run("open_redirect")
        self.assertTrue(any(f.evidence.get("param") == "next" for f in findings))

    def test_xss_canary_detected(self):
        findings, _ = self._run("xss")
        self.assertTrue(any(f.evidence.get("param") == "x" for f in findings))

    def test_sqli_error_detected(self):
        findings, _ = self._run("sqli")
        self.assertTrue(any(f.evidence.get("param") == "id" for f in findings))

    def test_ssti_detected(self):
        findings, _ = self._run("ssti")
        self.assertTrue(any(f.evidence.get("param") == "q" for f in findings))

    def test_hpp_detected(self):
        findings, _ = self._run("parameter_pollution")
        self.assertTrue(any(f.evidence.get("param") == "p" for f in findings))

    def test_graphql_introspection_and_batching(self):
        findings, _ = self._run("graphql")
        titles = " ".join(f.title for f in findings)
        self.assertIn("introspection", titles)
        self.assertIn("batching", titles)

    def test_ssrf_callback_confirmed(self):
        findings, _ = self._run("ssrf")
        confirmed = [f for f in findings if f.severity == Severity.HIGH]
        self.assertTrue(any(f.evidence.get("param") == "image_url" for f in confirmed))

    def test_xxe_external_confirmed(self):
        findings, _ = self._run("xxe")
        titles = " ".join(f.title for f in findings)
        self.assertIn("external entity", titles)
        self.assertIn("internal entities", titles)

    def test_csrf_form_without_token(self):
        findings, _ = self._run("csrf")
        self.assertTrue(any("/xml" in f.url or "form" in f.title.lower() for f in findings))

    def test_jwt_none_and_sensitive_claims(self):
        def b64(obj):
            raw = json.dumps(obj, separators=(",", ":")).encode()
            return base64.urlsafe_b64encode(raw).decode().rstrip("=")
        token = (b64({"alg": "none", "typ": "JWT"}) + "."
                 + b64({"sub": "1", "password": "synthetic-test-value"}) + ".")
        ctx = ScanContext(
            base_url=f"http://127.0.0.1:{self.port}",
            client=HttpClient(timeout=5), timeout=5, jwt_tokens=[token],
        )
        findings = MODULES["jwt"].run(ctx)
        titles = " ".join(f.title for f in findings)
        self.assertIn("alg=none", titles)
        self.assertIn("Sensitive claims", titles)
        # The token itself must never appear in any finding evidence.
        self.assertNotIn(token, json.dumps([f.to_dict() for f in findings]))

    def test_idor_cross_account(self):
        base = f"http://127.0.0.1:{self.port}"
        ctx = ScanContext(
            base_url=base, client=HttpClient(timeout=5), timeout=5,
            test_headers_a={"Cookie": "session=a"},
            test_headers_b={"Cookie": "session=b"},
            idor_urls=[base + "/objects/123", base + "/objects-safe/123"],
        )
        findings = MODULES["idor"].run(ctx)
        self.assertTrue(any(f.url.endswith("/objects/123") for f in findings))
        self.assertFalse(any(f.url.endswith("/objects-safe/123") for f in findings))

    def test_api_security_findings(self):
        base = f"http://127.0.0.1:{self.port}"
        ctx = ScanContext(
            base_url=base, client=HttpClient(timeout=5), timeout=5,
            test_headers_a={"Cookie": "session=a"},
            api_urls=[base + "/api/data", base + "/api/item", base + "/api/me"],
            api_me_url=base + "/api/me",
        )
        findings = MODULES["api_security"].run(ctx)
        titles = " ".join(f.title for f in findings)
        self.assertIn("without authentication", titles)
        self.assertIn("Excessive data exposure", titles)
        self.assertIn("Alternate HTTP method", titles)
        self.assertIn("Mass assignment", titles)

    def test_file_upload_canaries(self):
        _, ctx = self._run("file_upload")
        findings = MODULES["file_upload"].run(ctx)
        titles = " ".join(f.title for f in findings)
        self.assertIn("benign canary", titles)
        self.assertIn("Dangerous file extension", titles)
        self.assertIn("traversal", titles)

    def test_cli_without_confirm_authorized_flag(self):
        base = f"http://127.0.0.1:{self.port}"
        self.assertEqual(cli_main([base, "--modules", "config"]), 0)
        # Legacy flag still accepted (no-op) for older command lines.
        self.assertEqual(cli_main([base, "--confirm-authorized", "--modules", "config"]), 0)

    def test_recon_crawl_discovers_deep_param(self):
        ctx = ScanContext(base_url=f"http://127.0.0.1:{self.port}",
                          client=HttpClient(timeout=5), timeout=5, max_pages=20)
        MODULES["recon"].run(ctx)
        self.assertTrue(any(p["param"] == "data" and "/deep" in p["url"]
                            for p in ctx.discovered_params))

    def test_recon_crawl_js_routes(self):
        ctx = ScanContext(base_url=f"http://127.0.0.1:{self.port}",
                          client=HttpClient(timeout=5), timeout=5, max_pages=25)
        MODULES["recon"].run(ctx)
        self.assertTrue(any("/api/items" in u for u in ctx.discovered_urls))
        self.assertTrue(any(p["param"] == "id" and "/api/items" in p["url"]
                            for p in ctx.discovered_params))

    def test_recon_crawl_authenticated(self):
        ctx = ScanContext(base_url=f"http://127.0.0.1:{self.port}",
                          client=HttpClient(timeout=5, extra_headers={"Cookie": "session=a"}),
                          timeout=5, max_pages=25)
        MODULES["recon"].run(ctx)
        self.assertTrue(any(p["param"] == "authdata" for p in ctx.discovered_params))

    def test_cli_default_headers_from_test_a(self):
        base = f"http://127.0.0.1:{self.port}"
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as fh:
            out_path = fh.name
        rc = cli_main([base, "--modules", "config", "--test-header-a", "Cookie: session=a",
                       "--output-json", out_path])
        self.assertEqual(rc, 0)
        with open(out_path, encoding="utf-8") as fh:
            meta = json.load(fh)
        self.assertTrue(meta["default_headers_from_test_a"])

    def test_json_body_fuzz_xss_and_sqli(self):
        base = f"http://127.0.0.1:{self.port}"
        url = base + "/api/search-json"
        for module in ("xss", "sqli"):
            ctx = ScanContext(base_url=base, client=HttpClient(timeout=5), timeout=5,
                              json_targets=[(url, {"q": "hello"})])
            findings = MODULES[module].run(ctx)
            self.assertTrue(any(f.url == url for f in findings),
                            f"{module} should flag the JSON field")

    def test_rce_timing_detected(self):
        findings, _ = self._run("rce")
        self.assertTrue(any(f.evidence.get("param") == "host" for f in findings))

    def test_deserialization_fingerprint(self):
        findings, _ = self._run("deserialization")
        titles = " ".join(f.title for f in findings)
        self.assertIn("Java serialized", titles)

    def test_race_condition_detected(self):
        base = f"http://127.0.0.1:{self.port}"
        ctx = ScanContext(
            base_url=base, client=HttpClient(timeout=5), timeout=5,
            race_url=base + "/claim-once",
            race_json='{"coupon": "TEST1"}', race_count=4,
        )
        findings = MODULES["race_condition"].run(ctx)
        self.assertTrue(any("Concurrent duplicate" in f.title for f in findings))

    def test_smuggling_architecture_indicator(self):
        findings, _ = self._run("request_smuggling")
        self.assertTrue(any("Via" in f.evidence.get("indicators", "") for f in findings))

    def test_business_logic_inventory(self):
        findings, _ = self._run("business_logic")
        titles = " ".join(f.title for f in findings)
        self.assertIn("Logic-sensitive", titles)

    def test_api_abuse_pagination(self):
        base = f"http://127.0.0.1:{self.port}"
        ctx = ScanContext(
            base_url=base, client=HttpClient(timeout=5), timeout=5,
            api_urls=[base + "/api/list"],
        )
        findings = MODULES["api_abuse"].run(ctx)
        self.assertTrue(any("pagination" in f.title.lower() for f in findings))

    def test_crypto_indicator(self):
        findings, _ = self._run("crypto")
        self.assertTrue(any(f.evidence.get("name") == "token" for f in findings))

    def test_oauth_redirect_uri_canary(self):
        ctx = ScanContext(
            base_url=f"http://127.0.0.1:{self.port}",
            client=HttpClient(timeout=5), timeout=5, oauth_client_id="test-client",
        )
        findings = MODULES["oauth"].run(ctx)
        self.assertTrue(any(f.severity == Severity.HIGH and "redirect_uri" in f.title
                            for f in findings))


if __name__ == "__main__":
    unittest.main()
