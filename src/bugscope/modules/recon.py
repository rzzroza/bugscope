"""Recon / information gathering.

Passive mapping only: fingerprint the homepage, extract links/forms/
parameters for later modules, and probe a small list of well-known
sensitive paths. Bodies of sensitive files are never stored in evidence.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlparse

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._auth import get_as
from bugscope.modules.base import BaseModule

SENSITIVE_PATHS = [
    # path, severity, label
    ("/.env", Severity.HIGH, "Exposed environment file (.env)"),
    ("/.git/HEAD", Severity.HIGH, "Exposed Git repository (.git/HEAD)"),
    ("/.git/config", Severity.HIGH, "Exposed Git config (.git/config)"),
    ("/.DS_Store", Severity.LOW, "Exposed .DS_Store"),
    ("/backup.zip", Severity.MEDIUM, "Exposed backup archive (backup.zip)"),
    ("/actuator/env", Severity.HIGH, "Exposed Spring actuators/env"),
    ("/actuator/health", Severity.MEDIUM, "Exposed Spring actuator/health"),
    ("/swagger.json", Severity.MEDIUM, "Exposed OpenAPI/Swagger spec (swagger.json)"),
    ("/openapi.json", Severity.MEDIUM, "Exposed OpenAPI spec (openapi.json)"),
    ("/api-docs", Severity.MEDIUM, "Exposed API docs (/api-docs)"),
    ("/swagger-ui/", Severity.LOW, "Exposed Swagger UI"),
    ("/graphql", Severity.LOW, "GraphQL endpoint present (/graphql)"),
    ("/graphiql", Severity.LOW, "GraphiQL IDE exposed (/graphiql)"),
    ("/debug", Severity.LOW, "Debug endpoint present (/debug)"),
    ("/robots.txt", Severity.INFO, "robots.txt present"),
    ("/sitemap.xml", Severity.INFO, "sitemap.xml present"),
    ("/.well-known/security.txt", Severity.INFO, "security.txt present"),
]


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.forms: list[dict] = []
        self.scripts: list[str] = []
        self._form: dict | None = None
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag == "a" and attr.get("href"):
            self.links.append(attr["href"])
        elif tag == "script":
            if attr.get("src"):
                self.links.append(attr["src"])
            self._in_script = True
        elif tag == "form":
            self._form = {
                "action": attr.get("action", ""),
                "method": (attr.get("method") or "GET").upper(),
                "inputs": [],
                "file_inputs": [],
                "input_types": {},
                "values": {},
            }
        elif tag in ("input", "textarea", "select") and self._form is not None:
            name = attr.get("name")
            if name:
                self._form["inputs"].append(name)
                itype = (attr.get("type") or tag).lower() if tag == "input" else tag
                self._form["input_types"][name] = itype
                self._form["values"][name] = attr.get("value", "") or ""
                if itype == "file":
                    self._form["file_inputs"].append(name)

    def handle_data(self, data):
        if self._in_script:
            self.scripts.append(data)

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


_JS_STRING_RE = re.compile(r"""["'`]([^"'`\s]{1,300})["'`]""")


def extract_routes_from_js(text: str, base_url: str) -> list[str]:
    """Pure helper (unit-testable): same-origin API/GraphQL route strings from JS.

    Looks for quoted path literals containing /api/ or graphql (fetch calls,
    axios bases, router definitions). Template placeholders ${...} are
    replaced with "1" so parameterized routes still surface as targets.
    """
    base_host = urlparse(base_url).netloc
    routes: list[str] = []
    for raw in _JS_STRING_RE.findall(text or ""):
        candidate = re.sub(r"\$\{[^}]+\}", "1", raw.strip())
        if not candidate.startswith("/") or candidate.startswith("//"):
            continue
        lowered = candidate.lower()
        if "/api/" not in lowered and "graphql" not in lowered:
            continue
        absolute = urljoin(base_url, candidate)
        parsed = urlparse(absolute)
        if parsed.netloc != base_host or parsed.scheme not in ("http", "https"):
            continue
        absolute = absolute.split("#")[0]
        if absolute not in routes:
            routes.append(absolute)
    return routes


def parse_surface(html: str, base_url: str) -> tuple[list[str], list[dict], list[dict]]:
    """Pure helper (unit-testable): extract same-origin links/forms/params."""
    parser = _LinkParser()
    try:
        parser.feed(html)
    except Exception:
        return [], [], []
    if parser._form is not None:  # unclosed <form> at EOF still counts
        parser.forms.append(parser._form)
        parser._form = None
    base_host = urlparse(base_url).netloc
    urls: list[str] = []
    params: list[dict] = []
    for href in parser.links:
        absolute = urljoin(base_url, href)
        parsed = urlparse(absolute)
        if parsed.netloc != base_host or parsed.scheme not in ("http", "https"):
            continue
        if absolute not in urls:
            urls.append(absolute)
        for pair in parsed.query.split("&"):
            if "=" in pair:
                params.append({"url": absolute, "param": pair.split("=", 1)[0]})
    # Inline <script> route literals (SPA fetch calls etc.).
    for script_text in parser.scripts:
        for route in extract_routes_from_js(script_text, base_url):
            if route not in urls:
                urls.append(route)
            for name, _value in parse_qsl(urlparse(route).query, keep_blank_values=True):
                entry = {"url": route, "param": name}
                if entry not in params:
                    params.append(entry)
    forms = []
    for form in parser.forms:
        action = urljoin(base_url, form["action"] or base_url)
        forms.append({"action": action, "method": form["method"], "inputs": form["inputs"],
                      "file_inputs": form.get("file_inputs", []),
                      "input_types": form.get("input_types", {}),
                      "values": form.get("values", {})})
        for name in form["inputs"]:
            params.append({"url": action, "param": name})
    return urls, forms, params


def sensitive_content_confirmed(path: str, resp) -> bool:
    """True when a 200 body actually looks like the named sensitive file.

    Prevents the classic false positive where /.env redirects to a login
    page (HTTP 200 HTML) and gets reported as a leaked environment file.
    """
    body = resp.body[:8192]
    text = body.decode("utf-8", errors="replace")
    lowered = text.lower()
    if path == "/.env":
        return "=" in text and "<!doctype html" not in lowered and "<html" not in lowered
    if path.startswith("/.git/"):
        return text.startswith("ref:") or "[core]" in text
    if path == "/backup.zip":
        return body[:2] == b"PK" or "zip" in resp.header("Content-Type").lower()
    if path == "/.DS_Store":
        return body[:4] == b"\x00\x00\x00\x01"
    if any(t in path for t in ("swagger", "openapi", "api-docs", "actuator")):
        return any(t in lowered for t in ("swagger", "openapi", "actuator", '"paths"'))
    return True


def _fetch_page(ctx, url):
    """Authenticated crawl fetch: account A's session when supplied, else default."""
    if getattr(ctx, "test_headers_a", None):
        return get_as(ctx, "a", url)
    try:
        return ctx.client.get(url)
    except Exception:
        return None


def _crawl(ctx, urls, forms, params, home) -> int:
    """Breadth-first same-origin crawl merged into the surface lists (in place).

    GET-only, skips state-changing-looking paths (logout/delete/...),
    caps total fetched pages at ctx.max_pages. Returns pages visited.
    """
    max_pages = max(1, min(int(getattr(ctx, "max_pages", 10) or 10), 50))
    base_netloc = urlparse(ctx.base_url).netloc
    visited = {home.url.split("#")[0]}
    queue = [u.split("#")[0] for u in urls]
    form_keys = {(f["action"], f["method"], tuple(f["inputs"])) for f in forms}
    param_keys = {(p["url"], p["param"]) for p in params}
    danger_words = ("logout", "log-out", "signout", "sign-out", "delete", "destroy", "remove")
    while queue and len(visited) < max_pages:
        nxt = queue.pop(0)
        if nxt in visited or any(w in urlparse(nxt).path.lower() for w in danger_words):
            continue
        visited.add(nxt)
        resp = _fetch_page(ctx, nxt)
        if resp is None or resp.status not in range(200, 300):
            continue
        if urlparse(resp.url).netloc != base_netloc:
            continue
        ctype = resp.header("Content-Type").lower()
        is_js = "javascript" in ctype or urlparse(resp.url).path.lower().endswith((".js", ".mjs"))
        if ctype and "html" not in ctype and "xml" not in ctype and not is_js:
            continue
        if is_js:
            u2 = extract_routes_from_js(resp.text, resp.url)
            f2 = []
            p2 = [{"url": r, "param": name}
                  for r in u2 for name, _v in parse_qsl(urlparse(r).query, keep_blank_values=True)]
        else:
            u2, f2, p2 = parse_surface(resp.text, resp.url)
        for u in u2:
            clean = u.split("#")[0]
            if clean not in urls:
                urls.append(clean)
            if clean not in visited and clean not in queue:
                queue.append(clean)
        for f in f2:
            key = (f["action"], f["method"], tuple(f["inputs"]))
            if key not in form_keys:
                form_keys.add(key)
                forms.append(f)
        for p in p2:
            key = (p["url"], p["param"])
            if key not in param_keys:
                param_keys.add(key)
                params.append(p)
    return len(visited)


class ReconModule(BaseModule):
    name = "recon"
    title = "Recon / Information Gathering"
    check_id = "WB-RECON"
    phase = 1
    implemented = True
    description = "Fingerprint, surface mapping (links/forms/params), sensitive-path exposure."

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        if getattr(ctx, "test_headers_a", None) and not getattr(ctx, "surface_mapped", False):
            # Map the logged-in surface: replace any anonymous cached homepage.
            fetched = _fetch_page(ctx, ctx.base_url)
            home = fetched if fetched is not None else ctx.ensure_homepage()
            if home is not None:
                ctx.homepage = home
        else:
            home = ctx.ensure_homepage()
        if home is None:
            return [Finding(
                module=self.name, title="Target unreachable", severity=Severity.HIGH,
                url=ctx.base_url, description="No HTTP response from the target homepage.",
                remediation="Check the URL/scheme and that the host is up, then re-run.",
                evidence={})]

        tech = {}
        for header in ("Server", "X-Powered-By"):
            if home.header(header):
                tech[header] = home.header(header)
        if tech:
            findings.append(Finding(
                module=self.name, title="Technology/version disclosure in headers",
                severity=Severity.INFO, url=home.url,
                description="Server headers disclose stack details that help fingerprinting.",
                remediation="Remove or genericise Server/X-Powered-By headers at the edge.",
                evidence=tech))

        urls, forms, params = parse_surface(home.text, home.url)
        pages_crawled = _crawl(ctx, urls, forms, params, home)
        ctx.discovered_urls, ctx.forms, ctx.discovered_params = urls, forms, params
        ctx.surface_mapped = True
        findings.append(Finding(
            module=self.name, title="Attack surface mapped (limited crawl)",
            severity=Severity.INFO, url=home.url,
            description="Same-origin links, forms and parameters mapped from the homepage "
                        "plus a bounded same-origin crawl. Later (active) modules fuzz "
                        "exactly these entry points.",
            remediation="Informational only — review that every discovered form/parameter "
                        "requires the intended authentication and validates input server-side.",
            evidence={
                "pages_crawled": str(pages_crawled),
                "links_found": str(len(urls)), "forms_found": str(len(forms)),
                "params_found": str(len(sorted({p['param'] for p in params}))),
                "sample_urls": ", ".join(urls[:5]),
            },
            retest="Re-run recon after deployment to confirm no new exposed forms/params appeared."))

        for path, severity, label in SENSITIVE_PATHS:
            url = ctx.base_url.rstrip("/") + path
            # Exposure checks are unauthenticated by definition: a path that
            # only works with a session is not publicly exposed.
            resp = get_as(ctx, "unauth", url)
            if resp is None:
                continue
            if resp.status == 200:
                confirmed = sensitive_content_confirmed(path, resp)
                findings.append(Finding(
                    module=self.name,
                    title=label if confirmed else f"{label} — HTTP 200 but content unverified",
                    severity=severity if confirmed else Severity.INFO, url=url,
                    description=(
                        f"{path} returned HTTP 200 and its content matches the named file. "
                        "Body withheld from the report; verify exposure manually with your "
                        "own credentials." if confirmed else
                        f"{path} returned HTTP 200 but the content does not look like the "
                        "named file (commonly a login/redirect page). Verify manually "
                        "before treating it as exposure."
                    ),
                    remediation="Block public access to this path (deny at web server/WAF) "
                                "or remove it from the deployed artifact.",
                    evidence={"status": str(resp.status),
                              "content_verified": str(confirmed),
                              "content_type": resp.header("Content-Type"),
                              "content_length": str(resp.content_length())},
                    retest=f"GET {path} should return 403/404 after the fix."))
        return findings
