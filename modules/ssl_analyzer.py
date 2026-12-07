"""SSL/TLS Certificate and Protocol Analyzer module."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List

from config import Config, DEFAULT_CONFIG
from core.logger import get_logger
from core.validator import extract_host

logger = get_logger("shadowrecon.ssl_analyzer")


def _parse_x509_name(name_tuple: Any) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for rdn in name_tuple or ():
        for key, value in rdn:
            result[key] = value
    return result


def analyze_ssl(
    target: str,
    port: int = 443,
    config: Config = DEFAULT_CONFIG,
) -> Dict[str, Any]:
    """Inspect SSL/TLS certificate issuer, expiry, SANs, TLS version, and validity."""
    host = extract_host(target)
    findings: List[Dict[str, str]] = []
    errors: List[str] = []

    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=config.request_timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
                cipher = ssock.cipher()
    except ssl.SSLCertVerificationError as exc:
        findings.append(
            {
                "severity": "high",
                "title": "SSL/TLS certificate verification failed",
                "detail": str(exc),
            }
        )
        return {
            "module": "ssl_analyzer",
            "target": host,
            "status": "ok",
            "data": {"valid": False, "verification_error": str(exc)},
            "findings": findings,
            "errors": [str(exc)],
        }
    except (OSError, ssl.SSLError) as exc:
        logger.warning("SSL connection failed for %s:%s - %s", host, port, exc)
        return {
            "module": "ssl_analyzer",
            "target": host,
            "status": "error",
            "data": {},
            "findings": [],
            "errors": [f"Koneksi SSL/TLS gagal: {exc}"],
        }

    issuer = _parse_x509_name(cert.get("issuer"))
    subject = _parse_x509_name(cert.get("subject"))
    not_before = cert.get("notBefore")
    not_after = cert.get("notAfter")
    sans = [val for typ, val in cert.get("subjectAltName", ()) if typ == "DNS"]

    days_remaining: int | None = None
    is_expired = False
    if not_after:
        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        )
        days_remaining = (exp_dt - datetime.now(timezone.utc)).days
        if days_remaining < 0:
            is_expired = True
            findings.append(
                {
                    "severity": "high",
                    "title": "SSL certificate expired",
                    "detail": f"Sertifikat kedaluwarsa {abs(days_remaining)} hari lalu.",
                }
            )
        elif days_remaining < 30:
            findings.append(
                {
                    "severity": "medium",
                    "title": "SSL certificate expiring soon",
                    "detail": f"Sertifikat kedaluwarsa dalam {days_remaining} hari.",
                }
            )

    if tls_version in {"TLSv1", "TLSv1.1"}:
        findings.append(
            {
                "severity": "high",
                "title": f"Deprecated TLS version negotiated: {tls_version}",
                "detail": "Gunakan minimal TLSv1.2 atau TLSv1.3.",
            }
        )

    return {
        "module": "ssl_analyzer",
        "target": host,
        "status": "ok",
        "data": {
            "valid": not is_expired,
            "tls_version": tls_version,
            "cipher": cipher[0] if cipher else None,
            "issuer": issuer,
            "subject": subject,
            "not_before": not_before,
            "not_after": not_after,
            "days_remaining": days_remaining,
            "subject_alt_names": sans,
        },
        "findings": findings,
        "errors": errors,
    }
