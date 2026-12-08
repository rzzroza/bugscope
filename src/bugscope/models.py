"""Core data models: findings, HTTP responses, scan context."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        return order[self]


@dataclass
class Finding:
    module: str
    title: str
    severity: Severity
    url: str
    description: str
    remediation: str
    retest: str = ""
    evidence: dict = field(default_factory=dict)
    cwe: str = ""
    owasp: str = ""

    def to_dict(self) -> dict:
        return {
            "module": self.module,
            "title": self.title,
            "severity": self.severity.value,
            "url": self.url,
            "description": self.description,
            "evidence": self.evidence,
            "cwe": self.cwe,
            "owasp": self.owasp,
            "remediation": self.remediation,
            "retest": self.retest,
        }


@dataclass
class HttpResponse:
    url: str
    status: int
    headers: dict  # title-cased keys -> str (set-cookie kept separately)
    body: bytes = b""
    set_cookies: list = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def content_length(self) -> int:
        return len(self.body)

    def header(self, name: str) -> str:
        return self.headers.get(name.title(), "")


@dataclass
class ScanContext:
    base_url: str
    client: object  # bugscope.http_client.HttpClient
    timeout: float = 10.0
    # Surface discovered by recon, shared with later modules.
    discovered_urls: list = field(default_factory=list)
    discovered_params: list = field(default_factory=list)  # [{url, param}]
    forms: list = field(default_factory=list)  # [{action, method, inputs, ...}]
    homepage: HttpResponse | None = None
    surface_mapped: bool = False  # True once recon/ensure_surface parsed a page into discovered_*
    max_pages: int = 10           # recon crawl budget (same-origin pages, incl. homepage)
    # Phase-2 batch-2 operator inputs (never written to reports).
    ssrf_callback_url: str | None = None   # operator-controlled listener base URL
    jwt_tokens: list = field(default_factory=list)  # test-account tokens to audit
    oauth_client_id: str | None = None
    oauth_authorize_url: str | None = None
    # Phase-2 final batch: two disposable test accounts + operator-chosen targets.
    # Header VALUES are secrets: modules must never put them in findings/reports.
    test_headers_a: dict = field(default_factory=dict)
    test_headers_b: dict = field(default_factory=dict)
    idor_urls: list = field(default_factory=list)    # object URLs owned by account A
    api_urls: list = field(default_factory=list)     # operator-chosen API endpoints
    api_me_url: str | None = None                    # test account's own profile endpoint
    upload_url: str | None = None                    # operator-chosen upload endpoint
    upload_field: str = "file"                       # multipart field name for --upload-url
    # Phase 3: explicit concurrency test target (single-use/idempotent semantics expected).
    race_url: str | None = None
    race_json: str | None = None
    race_count: int = 5
    json_targets: list = field(default_factory=list)  # [(url, dict)] JSON-body fuzz targets

    def ensure_homepage(self) -> HttpResponse | None:
        if self.homepage is None:
            try:
                self.homepage = self.client.get(self.base_url)
            except Exception:
                self.homepage = None
        return self.homepage
