"""Shared scaffolding for Phase-2 active (parameter-fuzzing) modules.

All Phase-2 checks here are detection-only and non-destructive:
  - they probe parameters/forms discovered by `recon` (running it first
    if the operator selected only an active module),
  - each sends a benign canary/differential probe and compares against a
    cached baseline response,
  - nothing extracts data, executes commands, or changes target state
    beyond the canary request itself.

Caps (`limit`) keep request volume bounded on production systems.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlparse

from bugscope.models import HttpResponse, ScanContext


@dataclass
class ParamTarget:
    url: str                 # endpoint without query string
    param: str
    method: str = "GET"
    base_params: tuple = ()  # tuple[(name, value), ...] baseline pairs
    kind: str = "param"

    def base_value(self) -> str:
        for k, v in self.base_params:
            if k == self.param:
                return v
        return ""

    def with_value(self, value: str) -> tuple:
        pairs = [(k, value if k == self.param else v) for k, v in self.base_params]
        if self.param not in dict(self.base_params):
            pairs.append((self.param, value))
        return tuple(pairs)


def _set_nested(body: dict, path: tuple, value) -> None:
    cur = body
    for seg in path[:-1]:
        cur = cur[seg]
    cur[path[-1]] = value


def _flatten_json(obj, prefix: tuple = ()):
    """Yield (path, scalar value) for scalar leaves of a JSON object."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield from _flatten_json(value, prefix + (str(key),))
    elif isinstance(obj, (str, int, float)) and not isinstance(obj, bool):
        yield prefix, obj


@dataclass
class JsonTarget:
    """One scalar field inside an operator-supplied JSON body template."""

    url: str
    param: str               # dotted field path label
    json_path: tuple
    base_body: dict
    method: str = "POST"
    kind: str = "json"

    def base_value(self) -> str:
        cur = self.base_body
        for seg in self.json_path:
            cur = cur.get(seg) if isinstance(cur, dict) else None
        return "" if cur is None else str(cur)

    @property
    def base_params(self) -> tuple:
        return (("__json__", copy.deepcopy(self.base_body)),)

    def with_value(self, value: str) -> tuple:
        body = copy.deepcopy(self.base_body)
        _set_nested(body, self.json_path, value)
        return (("__json__", body),)


TOKEN_FIELD_HINTS = ("csrf", "_token", "xsrf", "authenticity", "verificationtoken")


def is_token_field(name: str) -> bool:
    lowered = (name or "").lower()
    return any(h in lowered for h in TOKEN_FIELD_HINTS)


def ensure_surface(ctx: ScanContext) -> None:
    """Populate ctx.discovered_* from the homepage if not mapped yet.

    Keyed on ctx.surface_mapped (not merely on homepage being cached):
    modules like config fetch the homepage without mapping the surface,
    and later fuzz modules must still be able to map it afterwards.
    Relative links resolve against the *final* (post-redirect) URL.
    """
    if getattr(ctx, "surface_mapped", False):
        return
    home = ctx.ensure_homepage()
    if home is None:
        return
    from bugscope.modules.recon import parse_surface  # local import: recon imports base only

    urls, forms, params = parse_surface(home.text, home.url)
    ctx.discovered_urls, ctx.forms, ctx.discovered_params = urls, forms, params
    ctx.surface_mapped = True


def param_targets(ctx: ScanContext, limit: int = 25) -> list[ParamTarget]:
    """Deduplicated GET/POST parameter targets from the discovered surface."""
    ensure_surface(ctx)
    targets: list[ParamTarget] = []
    seen: set[tuple] = set()

    def add(url: str, param: str, method: str, pairs: tuple) -> None:
        key = (method.upper(), url, param)
        if key in seen or not param:
            return
        seen.add(key)
        targets.append(ParamTarget(url=url, param=param, method=method.upper(), base_params=pairs))

    # Parameters carried in discovered URLs (GET). Token-like fields are
    # skipped: fuzzing them only breaks the baseline (403) without signal.
    for entry in ctx.discovered_params:
        if is_token_field(entry["param"]):
            continue
        parsed = urlparse(entry["url"])
        pairs = tuple(parse_qsl(parsed.query, keep_blank_values=True))
        if entry["param"] not in dict(pairs):
            continue  # form field without a URL value — handled via forms below
        clean = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        add(clean, entry["param"], "GET", pairs)

    # Form fields (GET forms ride the query string, POST forms the body).
    # Hidden fields keep their real value (tokens/site keys stay valid);
    # password/hidden/file/token fields are never fuzz targets.
    for form in ctx.forms:
        parsed = urlparse(form["action"])
        clean = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        values = form.get("values") or {}
        types = form.get("input_types") or {}
        pairs = tuple((name, values.get(name, "bugscopetest")) for name in form["inputs"])
        for name in form["inputs"]:
            itype = (types.get(name) or "").lower()
            if itype in ("password", "hidden", "file") or is_token_field(name):
                continue
            add(clean, name, form["method"], pairs)

    # Operator-supplied JSON body templates (--json-body URL|{...}).
    json_seen: set[tuple] = set()
    for url, body in getattr(ctx, "json_targets", []) or []:
        if not isinstance(body, dict):
            continue
        for path, _value in _flatten_json(body):
            label = ".".join(path)
            if not label or is_token_field(label.split(".")[-1]):
                continue
            key = ("json", url, label)
            if key in json_seen or len(targets) >= limit:
                continue
            json_seen.add(key)
            targets.append(JsonTarget(url=url, param=label, json_path=path, base_body=body))

    return targets[:limit]


def execute_pairs(
    ctx: ScanContext,
    target: ParamTarget,
    pairs: tuple,
    follow_redirects: bool = True,
) -> HttpResponse | None:
    if isinstance(target, JsonTarget):
        if pairs and pairs[0][0] == "__json__":
            body = pairs[0][1]
        else:  # fallback: rebuild a flat object from name/value pairs
            body = dict(pairs)
        try:
            return ctx.client.request(
                "POST", target.url, data=json.dumps(body).encode(),
                headers={"Content-Type": "application/json"},
                follow_redirects=follow_redirects)
        except Exception:
            return None
    encoded = urlencode(list(pairs))
    try:
        if target.method == "GET":
            url = f"{target.url}?{encoded}" if encoded else target.url
            return ctx.client.get(url, follow_redirects=follow_redirects)
        return ctx.client.request(
            "POST",
            target.url,
            data=encoded.encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            follow_redirects=follow_redirects,
        )
    except Exception:
        return None


def baseline(ctx: ScanContext, target, cache: dict) -> HttpResponse | None:
    # repr() because JsonTarget.base_params contains an (unhashable) dict.
    key = (target.method, target.url, repr(target.base_params))
    if key not in cache:
        cache[key] = execute_pairs(ctx, target, target.base_params)
    return cache[key]


def probe_value(ctx: ScanContext, target: ParamTarget, value: str) -> HttpResponse | None:
    return execute_pairs(ctx, target, target.with_value(value))


def surface_values(ctx: ScanContext) -> list[tuple[str, str, str]]:
    """(kind, name, value) triples harvested from cookies + discovered URL params.

    Used by the passive Phase-3 fingerprint modules (serialized formats,
    weak-hash indicators). Values stay in-process; findings record only
    source/name/length, never the raw value.
    """
    ensure_surface(ctx)
    values: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def add(kind: str, name: str, value: str) -> None:
        item = (kind, name, value)
        if value and item not in seen:
            seen.add(item)
            values.append(item)

    home = ctx.ensure_homepage()
    if home is not None:
        for raw in home.set_cookies:
            first = raw.split(";", 1)[0]
            if "=" in first:
                name, value = first.split("=", 1)
                add("cookie", name.strip(), value.strip())
    for url in ctx.discovered_urls:
        for name, value in parse_qsl(urlparse(url).query, keep_blank_values=True):
            add("param", name, value)
    return values
