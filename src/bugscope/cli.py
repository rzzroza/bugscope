"""bugscope CLI — authorized web bug-hunting.

Usage:
  bugscope --list-modules
  bugscope https://your-own-site.example
  bugscope https://your-own-site.example \
      --modules recon,config,tls --output-json report.json --output-md report.md
  bugscope https://your-own-site.example --active \
      --modules recon,config,xss,sqli --output-json report.json

Only ever run this against systems you own or have written permission
to test. Phase-2+ active modules additionally require --active, and
the authz/API modules require disposable test accounts.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

from bugscope import __version__
from bugscope.http_client import HttpClient
from bugscope.models import ScanContext
from bugscope.modules import MODULES, implemented_modules, passive_modules
from bugscope.report import severity_counts, sort_findings, write_json, write_markdown


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bugscope",
        description="Authorized web bug-hunting CLI (modular, check categories).",
    )
    p.add_argument("target", nargs="?", help="Target URL, e.g. https://example.com")
    p.add_argument("--list-modules", action="store_true",
                   help="List all check modules (implemented + planned) and exit")
    p.add_argument("--modules", default="",
                   help="Comma-separated module names to run "
                        "(default: phase-1 passive, or all implemented with --active)")
    p.add_argument("--active", action="store_true",
                   help="Also run implemented Phase-2 active modules (canary probes). "
                        "Required when selecting a Phase-2 module explicitly.")
    p.add_argument("--confirm-authorized", action="store_true",
                   help="Deprecated no-op, kept so older command lines keep working")
    p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout seconds (must be > 0)")
    p.add_argument("--max-pages", type=int, default=10,
                   help="Max same-origin pages recon crawls including homepage (1-50, default 10)")
    p.add_argument("--delay", type=float, default=0.0,
                   help="Seconds to wait before each request (rate limiting, default 0)")
    p.add_argument("--json-body", action="append", default=[], metavar="URL|JSON",
                   help="JSON fuzz target: URL and body template separated by |, repeatable. "
                        "Example: --json-body 'https://x.test/api/search|{\"q\":\"test\"}'")
    p.add_argument("--insecure", action="store_true",
                   help="Skip TLS verification (for sites with self-signed certs)")
    p.add_argument("--user-agent", default="bugscope/0.1 (+authorized-testing)")
    p.add_argument("--header", action="append", default=[],
                   metavar="Name:Value", help="Extra header (repeatable), e.g. a test account cookie")
    p.add_argument("--ssrf-callback-url",
                   help="Operator-controlled callback listener base URL for SSRF checks; it must serve "
                        "the marker body 'bugscope-canary-ok-9f27' for reflected confirmation. "
                        "Default: built-in loopback listener (only reachable if the target can reach this host)")
    p.add_argument("--jwt-token", action="append", default=[],
                   help="Test-account JWT to audit (repeatable; decoded locally, never sent or stored in reports)")
    p.add_argument("--oauth-client-id", help="OAuth client_id of your own test app (enables redirect_uri probe)")
    p.add_argument("--oauth-authorize-url", help="Override the OAuth authorization endpoint URL")
    p.add_argument("--test-header-a", action="append", default=[], metavar="Name:Value",
                   help="Header for disposable test account A (repeatable), e.g. Cookie: session=<A>")
    p.add_argument("--test-header-b", action="append", default=[], metavar="Name:Value",
                   help="Header for disposable test account B (repeatable), e.g. Cookie: session=<B>")
    p.add_argument("--idor-url", action="append", default=[], metavar="URL",
                   help="Object URL owned by account A to replay as B (repeatable)")
    p.add_argument("--api-url", action="append", default=[], metavar="URL",
                   help="Operator-chosen API endpoint to audit (repeatable)")
    p.add_argument("--api-me-url", help="Test account A's own profile endpoint (mass-assignment probe)")
    p.add_argument("--upload-url", help="Operator-chosen file-upload endpoint (canary probes)")
    p.add_argument("--upload-field", default="file",
                   help="Multipart field name for --upload-url (default: file)")
    p.add_argument("--race-url", help="Single-use/idempotent test endpoint for the race-condition check")
    p.add_argument("--race-json", help='JSON body for the race check, e.g. \'{"coupon":"TEST1"}\'')
    p.add_argument("--race-count", type=int, default=5, help="Parallel requests for the race check (max 10)")
    p.add_argument("--output-json", help="Write findings as JSON to this path")
    p.add_argument("--output-md", help="Write findings as Markdown to this path")
    p.add_argument("--profile", default="",
                   help="Run a predefined scan profile (recon, config-tls, audit-min, "
                        "full-audit, api-authz). Overrides --modules if not "
                        "explicitly provided. Example: --profile full-audit")
    return p


def parse_modules(spec: str, active: bool = False) -> list[str]:
    if not spec:
        pool = implemented_modules() if active else passive_modules()
        return list(pool.keys())
    names = [s.strip() for s in spec.split(",") if s.strip()]
    unknown = [n for n in names if n not in MODULES]
    if unknown:
        raise ValueError(f"Unknown module(s): {', '.join(unknown)}. "
                         "Run --list-modules to see valid names.")
    if not active:
        needs_active = [n for n in names
                        if MODULES[n].implemented and MODULES[n].phase >= 2]
        if needs_active:
            raise ValueError(f"Module(s) {', '.join(needs_active)} are active (Phase 2) checks; "
                             "re-run with --active to enable canary probing.")
    return names


def parse_header_list(items: list[str]) -> dict:
    """Parse repeatable Name:Value flags into a header dict (ValueError on bad input)."""
    headers = {}
    for item in items or []:
        if ":" not in item:
            raise ValueError(f"header flag expects Name:Value, got: {item}")
        k, v = item.split(":", 1)
        headers[k.strip()] = v.strip()
    return headers


# ---- Scan profiles: predefined module sets for common scenarios ----
PROFILES = {
    "recon": {
        "description": "Phase-1 only: fingerprint & surface mapping",
        "modules": ["recon", "config", "tls", "waf", "coep"],
        "active": False,
    },
    "config-tls": {
        "description": "Phase-1 only: headers, certs, TLS, WAF, COEP",
        "modules": ["config", "tls", "waf", "coep"],
        "active": False,
    },
    "audit-min": {
        "description": "Phase-1 + minimal active: safe basic audit",
        "modules": ["recon", "config", "tls", "waf", "coep", "xss", "sqli"],
        "active": True,
    },
    "full-audit": {
        "description": "All implemented modules (Phase 1 + 2 + 3)",
        "modules": None,  # None means "all implemented"; resolved at runtime
        "active": True,
    },
    "api-authz": {
        "description": "API authz & business logic with test accounts",
        "modules": ["api_security", "api_abuse", "jwt", "oauth", "idor", "file_upload"],
        "active": True,
    },
}


def apply_profile(profile_name: str, args: argparse.Namespace) -> argparse.Namespace:
    """Apply a profile, overriding --modules and --active as needed."""
    if profile_name not in PROFILES:
        return args
    profile = PROFILES[profile_name]
    user_modules = args.modules and args.modules.strip()
    if user_modules:
        # User explicitly gave --modules; profile is informational only.
        # Ensure --active is set for any Phase 2+ modules the user chose.
        needs_active = [n for n in user_modules.split(",")
                        if n in PROFILES and PROFILES[n]["active"]]
        # We can't easily check MODULES here at import time; just set active
        # if the user's modules likely need it (conservative approach):
        if needs_active and not args.active:
            args.active = True
    else:
        # Apply profile's module list
        if profile["modules"] is None:
            # "all implemented" — the main() logic below will use all implemented
            pass
        else:
            args.modules = ",".join(profile["modules"])
        # Ensure --active if profile requires it
        if profile["active"] and not args.active:
            args.active = True
    # Record which profile was applied for meta info
    if not getattr(args, "profile_applied", None):
        args.profile_applied = profile_name
    return args


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    # Apply scan profile if requested (--profile NAME)
    if args.profile:
        args = apply_profile(args.profile, args)

    if args.list_modules:
        for mod in MODULES.values():
            status = "implemented" if mod.name in implemented_modules() else "planned"
            print(f"{mod.name:<20} phase={mod.phase} [{status:<11}] "
                  f"{mod.title}  ({mod.check_id})")
            print(f"{'':<20} {mod.description}")
        return 0

    if not args.target:
        build_parser().print_help(sys.stderr)
        return 2
    if args.timeout <= 0:
        print("--timeout must be > 0", file=sys.stderr)
        return 2
    if args.delay < 0 or args.delay > 60:
        print("--delay must be between 0 and 60 seconds", file=sys.stderr)
        return 2
    json_targets = []
    for item in args.json_body or []:
        if "|" not in item:
            print(f"--json-body expects URL|JSON, got: {item}", file=sys.stderr)
            return 2
        jurl, jbody = item.split("|", 1)
        parsed_j = urlparse(jurl.strip())
        if parsed_j.scheme not in ("http", "https") or not parsed_j.hostname:
            print(f"--json-body has invalid URL: {jurl}", file=sys.stderr)
            return 2
        try:
            parsed_body = json.loads(jbody)
        except Exception:
            print(f"--json-body body is not valid JSON: {jbody[:80]}", file=sys.stderr)
            return 2
        if not isinstance(parsed_body, dict):
            print("--json-body body must be a JSON object", file=sys.stderr)
            return 2
        json_targets.append((jurl.strip(), parsed_body))
    if args.ssrf_callback_url:
        cb = urlparse(args.ssrf_callback_url)
        if cb.scheme not in ("http", "https") or not cb.netloc:
            print(f"Invalid --ssrf-callback-url: {args.ssrf_callback_url}", file=sys.stderr)
            return 2

    parsed = urlparse(args.target)
    try:
        port = parsed.port
    except ValueError:
        print(f"Invalid target URL (bad port): {args.target}", file=sys.stderr)
        return 2
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        print(f"Invalid target URL: {args.target}", file=sys.stderr)
        return 2
    if parsed.username or parsed.password:
        # Credentials embedded in a URL must never end up in reports/logs.
        print("[!] userinfo in target URL is ignored (use --header for auth)", file=sys.stderr)
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    netloc = f"{host}:{port}" if port else host
    path = parsed.path.rstrip("/")
    base_url = f"{parsed.scheme}://{netloc}{path}"

    try:
        extra_headers = parse_header_list(args.header)
        test_headers_a = parse_header_list(args.test_header_a)
        test_headers_b = parse_header_list(args.test_header_b)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    # Authenticated-by-default crawl: with a test-A session but no separate
    # --header set, A's headers become the default session for recon and
    # the other default-mode modules (A/B/unauth probes stay isolated).
    default_from_a = bool(test_headers_a and not extra_headers)
    effective_extra = dict(test_headers_a) if default_from_a else extra_headers
    client = HttpClient(timeout=args.timeout, user_agent=args.user_agent,
                        extra_headers=effective_extra, insecure=args.insecure,
                        delay=args.delay)
    ctx = ScanContext(
        base_url=base_url, client=client, timeout=args.timeout,
        ssrf_callback_url=args.ssrf_callback_url or None,
        jwt_tokens=list(args.jwt_token),
        oauth_client_id=args.oauth_client_id or None,
        oauth_authorize_url=args.oauth_authorize_url or None,
        test_headers_a=test_headers_a,
        test_headers_b=test_headers_b,
        idor_urls=list(args.idor_url),
        api_urls=list(args.api_url),
        api_me_url=args.api_me_url or None,
        upload_url=args.upload_url or None,
        upload_field=args.upload_field or "file",
        max_pages=args.max_pages,
        race_url=args.race_url or None,
        race_json=args.race_json or None,
        race_count=args.race_count,
        json_targets=json_targets,
    )

    started_at = datetime.now(timezone.utc).isoformat()
    try:
        requested = parse_modules(args.modules, active=args.active)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    implemented = implemented_modules()
    run_names = [n for n in requested if n in implemented]
    skipped = [n for n in requested if n not in implemented]

    findings = []
    for name in run_names:
        print(f"[*] {name} …", flush=True)
        try:
            findings.extend(MODULES[name].run(ctx))
        except Exception as exc:  # one broken module must not kill the scan
            print(f"    ! {name} failed: {exc}", file=sys.stderr)

    meta = {
        "tool": "bugscope",
        "tool_version": __version__,
        "target": base_url,
        "started_at": started_at,
        "authorization_flag_supplied": bool(args.confirm_authorized),
        "active_mode": args.active,
        "test_accounts": {"a": bool(test_headers_a), "b": bool(test_headers_b)},
        "default_headers_from_test_a": default_from_a,
        "delay_seconds": args.delay,
        "modules_run": run_names,
        "modules_skipped_not_implemented": skipped,
        "profile_applied": getattr(args, "profile_applied", None),
        "surface": {
            "links_found": len(ctx.discovered_urls),
            "forms_found": len(ctx.forms),
            "params_found": len(sorted({p['param'] for p in ctx.discovered_params})),
        },
    }

    counts = severity_counts(findings)
    counts_text = ", ".join(f"{k}={v}" for k, v in counts.items() if v)
    print(f"\n[+] Scan complete: {len(findings)} finding(s) — {counts_text or 'clean'}")
    for f in sort_findings(findings):
        print(f"  [{f.severity.value:<8}] {f.module:<8} {f.title} — {f.url}")
    if skipped:
        print(f"[!] Skipped (planned, not implemented yet): {', '.join(skipped)}")

    if args.output_json:
        write_json(args.output_json, meta, findings)
        print(f"[+] JSON report: {args.output_json}")
    if args.output_md:
        write_markdown(args.output_md, meta, findings)
        print(f"[+] Markdown report: {args.output_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
