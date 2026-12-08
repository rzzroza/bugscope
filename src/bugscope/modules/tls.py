"""TLS configuration.

One handshake: certificate validity/expiry, issuer vs subject, protocol
version. Falls back to an unverified context so a bad cert is still
inspectable (and reported) instead of crashing the scan.
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

from bugscope.models import Finding, ScanContext, Severity
from bugscope.modules.base import BaseModule


def check_cert(cert: dict, url: str, protocol: str) -> list[Finding]:
    """Pure helper (unit-testable)."""
    findings = []
    subject = dict((tuple(x)[0], tuple(x)[1]) for x in cert.get("subject", ()))
    issuer = dict((tuple(x)[0], tuple(x)[1]) for x in cert.get("issuer", ()))
    not_after = cert.get("notAfter", "")
    days_left = None
    try:
        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_left = (expiry - datetime.now(timezone.utc)).days
    except Exception:
        pass
    if days_left is not None and days_left < 0:
        findings.append(Finding(
            module="tls", title="Expired TLS certificate", severity=Severity.HIGH, url=url,
            description=f"Certificate expired {abs(days_left)} day(s) ago (notAfter={not_after}).",
            remediation="Renew the certificate and automate renewal (e.g. ACME).",
            evidence={"not_after": not_after, "days_left": str(days_left)}))
    elif days_left is not None and days_left < 30:
        findings.append(Finding(
            module="tls", title="TLS certificate expires soon", severity=Severity.MEDIUM, url=url,
            description=f"Certificate expires in {days_left} day(s).",
            remediation="Renew now / fix automation before it lapses.",
            evidence={"not_after": not_after, "days_left": str(days_left)}))
    # Hostname/SAN match (the unverified fallback path can succeed the
    # handshake with a cert issued for a completely different name).
    host = (urlparse(url).hostname or "").lower()
    sans = [str(v).lower() for kind, v in cert.get("subjectAltName", ()) if kind == "DNS"]
    if host:
        def _matches(pattern: str) -> bool:
            if pattern.startswith("*."):
                suffix = pattern[1:]  # ".example.com"
                return host.endswith(suffix) and host.count(".") == suffix.count(".")
            return host == pattern
        if sans:
            if not any(_matches(p) for p in sans):
                findings.append(Finding(
                    module="tls", title="Certificate does not cover this hostname",
                    severity=Severity.MEDIUM, url=url,
                    description=f"Certificate SANs {sans[:3]} do not include {host}.",
                    remediation="Install a certificate whose SAN covers this hostname.",
                    evidence={"hostname": host, "sans": ", ".join(sans[:3])}))
        elif subject.get("commonName", "").lower() not in ("", host):
            findings.append(Finding(
                module="tls", title="Certificate CN does not match hostname (no SANs)",
                severity=Severity.MEDIUM, url=url,
                description=f"Certificate has no SANs and CN={subject.get('commonName')} != {host}.",
                remediation="Install a certificate with a SAN covering this hostname.",
                evidence={"hostname": host, "cn": str(subject.get("commonName", ""))}))
    if subject and subject == issuer:
        findings.append(Finding(
            module="tls", title="Self-signed TLS certificate", severity=Severity.LOW, url=url,
            description="Issuer equals subject — a self-signed cert browsers will not trust.",
            remediation="Use a certificate from a public CA (or an internal PKI your clients trust).",
            evidence={"subject": str(subject.get("commonName", ""))}))
    if protocol and "TLSv1.2" not in protocol and "TLSv1.3" not in protocol:
        findings.append(Finding(
            module="tls", title=f"Weak negotiated TLS protocol: {protocol}",
            severity=Severity.MEDIUM, url=url,
            description="Negotiated below TLS 1.2.",
            remediation="Disable TLS < 1.2 at the server/load balancer.",
            evidence={"protocol": protocol}))
    return findings


class TlsModule(BaseModule):
    name = "tls"
    title = "TLS / Certificate"
    check_id = "WB-TLS"
    phase = 1
    implemented = True
    description = "Certificate validity/expiry/self-signed, negotiated protocol version."

    def run(self, ctx: ScanContext) -> list[Finding]:
        parsed = urlparse(ctx.base_url)
        if parsed.scheme != "https":
            return [Finding(
                module=self.name, title="Target does not use HTTPS", severity=Severity.MEDIUM,
                url=ctx.base_url,
                description="Scheme is plain HTTP; credentials/cookies travel in cleartext.",
                remediation="Serve over HTTPS and redirect HTTP->HTTPS with HSTS.",
                evidence={"scheme": parsed.scheme})]
        host = parsed.hostname or ""
        port = parsed.port or 443
        for context in (ssl.create_default_context(), ssl._create_unverified_context()):
            try:
                cipher_name = ""
                with socket.create_connection((host, port), timeout=ctx.timeout) as sock:
                    with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                        protocol = tls_sock.version() or ""
                        cert = tls_sock.getpeercert() or {}
                        cipher = tls_sock.cipher()
                        cipher_name = cipher[0] if cipher else ""
                if not cert:  # unverified context may return an empty dict on some builds
                    continue
                findings = check_cert(cert, ctx.base_url, protocol)
                findings.append(Finding(
                    module=self.name, title="TLS handshake summary", severity=Severity.INFO,
                    url=ctx.base_url,
                    description="Negotiated TLS parameters for the record.",
                    remediation="Informational — ensure the summary shows TLS 1.2+ with a valid cert.",
                    evidence={"protocol": protocol, "cipher": cipher_name}))
                return findings
            except ssl.SSLCertVerificationError:
                continue  # retry unverified so cert problems become findings, not crashes
            except Exception:
                return []
        return []
