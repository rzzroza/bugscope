"""File-upload checks — Phase 2, canaries only.

Uploads three inert canary files to the operator's upload endpoint
(discovered file forms, or --upload-url) with your test-account session:
  1. benign .txt                     — baseline behaviour (Info when accepted)
  2. double extension .txt.php       — accepted AND stored with a dangerous
                                        extension = Medium (verify the stored
                                        file is outside webroot/non-executable;
                                        this module never fetches/executes it)
  3. traversal filename ../canary.txt — stored name still containing ../
                                        = Medium (path handling)
No web shells are generated or executed, no archives, no SVG/XXE uploads.
"""

from __future__ import annotations

import json
import re
import uuid
from urllib.parse import unquote

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules._auth import preferred_mode, request_as
from bugscope.modules._fuzz import ensure_surface
from bugscope.modules.base import BaseModule

DANGEROUS_EXTENSIONS = {
    "php", "php3", "php4", "php5", "phtml", "phar", "asp", "aspx", "ashx",
    "jsp", "jspx", "cfm", "pl", "py", "rb", "cgi", "sh", "exe", "html", "htm", "svg",
}

PROBES = (
    # filename, part content-type, content, label
    ("bugscope-upload.txt", "text/plain", b"bugscope upload canary\n", "benign"),
    ("bugscope-upload.txt.php", "text/plain",
     b"<?php echo 'bugscope-upload-canary'; ?>\n", "dangerous-extension"),
    ("../bugscope-upload.txt", "text/plain", b"bugscope upload canary\n", "traversal"),
)


def build_multipart(boundary: str, fields: list, file_field: str,
                    filename: str, content_type: str, data: bytes) -> bytes:
    """Pure helper (unit-testable)."""
    chunks: list[bytes] = []
    for name, value in fields:
        chunks.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n".encode())
    chunks.append(
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"{file_field}\"; "
        f"filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n".encode())
    chunks.append(data + b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode())
    return b"".join(chunks)


def stored_names_from_response(text: str) -> list[str]:
    """Pure helper (unit-testable): candidate stored names/paths from a response.

    Collects JSON string values, filename attributes and href/src targets,
    because upload endpoints variously answer with JSON, HTML links, or
    plain text — checking only the first JSON match misses real storage.
    """
    found: list[str] = []

    def _add(value) -> None:
        cleaned = str(value).strip()
        if cleaned and cleaned not in found:
            found.append(cleaned)

    def _walk(obj) -> None:
        if isinstance(obj, dict):
            for key in ("stored_as", "stored_filename", "filename", "url", "path", "location"):
                if obj.get(key):
                    _add(obj[key])
            for value in obj.values():
                _walk(value)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)
        elif isinstance(obj, str) and ("/" in obj or "." in obj):
            _add(obj)

    try:
        _walk(json.loads(text))
    except Exception:
        pass
    for match in re.findall(r'filename="([^"]+)"', text):
        _add(match)
    for match in re.findall(r'(?:href|src)="([^"]+)"', text):
        _add(match)
    return found


def stored_name_from_response(text: str) -> str:
    """Pure helper (unit-testable)."""
    names = stored_names_from_response(text)
    return names[0] if names else ""


def extension_of(name: str) -> str:
    base = name.replace("\\", "/").rstrip("/").split("/")[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


def has_traversal(name: str) -> bool:
    """Pure helper (unit-testable)."""
    parts = name.replace("\\", "/").split("/")
    return ".." in parts


class FileUploadModule(BaseModule):
    name = "file_upload"
    title = "File Upload"
    check_id = "WB-FILE-UPLOAD"
    phase = 2
    implemented = True
    description = "Benign/double-extension/traversal filename canaries to your upload endpoint (test account)."

    def _endpoints(self, ctx: ScanContext) -> list[tuple[str, str, list]]:
        """(url, file_field, [(field, value), ...]) tuples.

        Text fields keep the page's real hidden values (CSRF tokens etc.);
        only ordinary fields get the dummy placeholder value.
        """
        if ctx.upload_url:
            return [(ctx.upload_url, getattr(ctx, "upload_field", "file") or "file", [])]
        ensure_surface(ctx)
        found = []
        for form in ctx.forms:
            file_inputs = form.get("file_inputs") or []
            if file_inputs:
                values = form.get("values") or {}
                text_fields = [(n, values.get(n, "bugscopetest"))
                               for n in form["inputs"] if n not in file_inputs]
                found.append((form["action"], file_inputs[0], text_fields))
        return found[:3]

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        mode = preferred_mode(ctx)
        for url, file_field, fields in self._endpoints(ctx):
            for filename, ctype, content, label in PROBES:
                boundary = "----bugscope" + uuid.uuid4().hex[:16]
                body = build_multipart(boundary, fields, file_field, filename, ctype, content)
                resp = request_as(
                    ctx, mode, "POST", url, data=body,
                    headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
                if resp is None or resp.status not in range(200, 300):
                    continue
                stored_names = stored_names_from_response(resp.text)
                stored = stored_names[0] if stored_names else ""
                if label == "benign":
                    findings.append(Finding(
                        module=self.name, title="Upload endpoint accepted benign canary file",
                        severity=Severity.INFO, url=url,
                        description="Baseline: a plain .txt canary was accepted with your test "
                                    "session. The dangerous-extension and traversal probes below "
                                    "show whether validation goes beyond this baseline.",
                        remediation="Informational — confirm uploads are stored outside the "
                                    "webroot (or on a separate origin) with random names.",
                        evidence={"status": str(resp.status), "stored_as": stored[:160]}))
                elif label == "dangerous-extension":
                    dangerous = next((s for s in stored_names
                                        if extension_of(unquote(s)) in DANGEROUS_EXTENSIONS), "")
                    if dangerous:
                        stored = dangerous
                        findings.append(Finding(
                            module=self.name, title="Dangerous file extension accepted and stored",
                            severity=Severity.MEDIUM, url=url,
                            description="A .txt.php canary was accepted AND stored keeping the .php "
                                        "extension. If the storage directory is executable/web-accessible "
                                        "this is RCE territory. This module did not fetch or execute "
                                        "the stored file — verify storage location/execution manually.",
                            remediation="Allowlist extensions by content inspection, rename uploads "
                                        "server-side with random names, store outside webroot or on "
                                        "a non-executing origin.",
                            evidence={"probe_filename": filename, "stored_as": stored[:160],
                                      "status": str(resp.status)},
                            cwe="CWE-434", owasp="A03:2021 Injection",
                            retest="Re-upload the double-extension canary: expect rejection or a neutral stored name."))
                elif label == "traversal" and any(
                        has_traversal(unquote(s)) for s in stored_names):
                    findings.append(Finding(
                        module=self.name, title="Upload filename path traversal preserved in stored name",
                        severity=Severity.MEDIUM, url=url,
                        description="The stored name still contains ../ segments from the submitted "
                                    "filename, indicating the server trusts the client filename "
                                    "when building the storage path.",
                        remediation="Strip path separators from filenames (basename only), generate "
                                    "server-side random names, and confine storage to one directory.",
                        evidence={"probe_filename": filename, "stored_as": stored[:160]},
                        cwe="CWE-22"))
        return findings
