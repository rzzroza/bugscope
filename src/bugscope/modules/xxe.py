"""XXE detection — Phase 2, canary entities only.

For candidate XML endpoints (form actions + API/XML-looking discovered
URLs) this module:
  1. POSTs XML with an *internal* entity whose value is a known canary.
     Expansion in the response proves DTD processing (Low — external
     resolution still needs proof).
  2. POSTs XML with an *external* entity pointing at the operator
     callback listener. A listener hit proves the parser resolves
     external entities server-side (High).
No file paths are read, no DTD is hosted, and no entity-expansion DoS
payloads (billion laughs) are ever sent.
"""

from __future__ import annotations

import uuid
from urllib.parse import urlparse

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._canary import CanaryListener
from bugscope.modules._fuzz import ensure_surface
from bugscope.modules.base import BaseModule

INTERNAL_CANARY = "bugscopexxe9f27"
XML_HINTS = ("xml", "soap", "wsdl", "api", "upload", "import", "parse", "rss", "feed")


def entity_expanded(text: str, canary: str = INTERNAL_CANARY) -> bool:
    """Pure helper (unit-testable).

    Requires the canary value WITHOUT the entity declaration: a response
    that merely echoes the request body back contains both and must not
    count as expansion.
    """
    return canary in text and "<!ENTITY" not in text


def _xml_body(entity_decl: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f"<!DOCTYPE bugscope [ {entity_decl} ]>"
        "<bugscope>&xxe;</bugscope>"
    ).encode()


class XxeModule(BaseModule):
    name = "xxe"
    title = "XML External Entity (XXE)"
    check_id = "WB-XXE"
    phase = 2
    implemented = True
    description = "XML candidates probed with internal-entity expansion and external-entity callback canaries."

    def _candidates(self, ctx: ScanContext) -> list[str]:
        ensure_surface(ctx)
        urls: list[str] = []
        data_hints = ("xml", "data", "body", "payload", "content", "document", "file")
        for form in ctx.forms:
            action_path = urlparse(form["action"]).path.lower()
            input_names = " ".join(form["inputs"]).lower()
            looks_xml = any(h in action_path for h in XML_HINTS) or any(
                h in input_names for h in data_hints)
            if looks_xml and form["action"] not in urls:
                urls.append(form["action"])
        for discovered in ctx.discovered_urls:
            clean = discovered.split("?")[0].split("#")[0]
            if any(h in urlparse(clean).path.lower() for h in XML_HINTS) and clean not in urls:
                urls.append(clean)
        return urls[:10]

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        candidates = self._candidates(ctx)
        if not candidates:
            return findings
        run_token = uuid.uuid4().hex[:8]

        def post_xml(url: str, body: bytes):
            try:
                return ctx.client.request(
                    "POST", url, data=body,
                    headers={"Content-Type": "application/xml"},
                    follow_redirects=False)
            except Exception:
                return None

        token_by_index: dict[int, tuple[str, str]] = {}
        with CanaryListener() as listener:
            for i, url in enumerate(candidates):
                resp = post_xml(url, _xml_body(f'<!ENTITY xxe "{INTERNAL_CANARY}">'))
                if resp is not None and entity_expanded(resp.text):
                    findings.append(Finding(
                        module=self.name, title="XML parser expands internal entities (DTD enabled)",
                        severity=Severity.LOW, url=url,
                        description="The endpoint expanded a canary internal entity, proving DTD "
                                    "processing is on. This alone is not XXE, but it means the "
                                    "external-entity probe below is meaningful.",
                        remediation="Disable DTD processing entirely if the app does not need it; "
                                    "otherwise disable external entity resolution in the parser.",
                        evidence={"status": str(resp.status), "canary": INTERNAL_CANARY},
                        cwe="CWE-611"))
                token = f"bugscope-xxe-{run_token}-{i}"
                token_by_index[i] = (token, url)
                post_xml(url, _xml_body(f'<!ENTITY xxe SYSTEM "{listener.url_for(token)}">'))
            listener.wait_for_hits(2.0)
            hit_paths = list(listener.hits)
            for token, url in token_by_index.values():
                if token and any(token in p for p in hit_paths):
                    findings.append(Finding(
                        module=self.name, title="XXE confirmed: parser fetched external entity",
                        severity=Severity.HIGH, url=url,
                        description="The XML parser resolved an external entity to the operator "
                                    "callback listener, proving server-side external entity "
                                    "resolution. Local-file and internal-service access follow "
                                    "from the same primitive.",
                        remediation="Disallow DOCTYPE/DTD or disable external general/parameter "
                                    "entities and XInclude in the parser; block egress from "
                                    "XML-parsing services as defense-in-depth.",
                        evidence={"callback_token": token},
                        cwe="CWE-611", owasp="A03:2021 Injection",
                        retest="Re-send the external-entity probe: expect no callback hit."))
        return findings
