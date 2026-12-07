"""DNS Lookup module using dnspython."""

from __future__ import annotations

import socket
from typing import Any, Dict, List

import dns.exception
import dns.resolver
import dns.reversename

from config import Config, DEFAULT_CONFIG
from core.logger import get_logger
from core.validator import extract_host, is_valid_ip

logger = get_logger("shadowrecon.dns_lookup")


def lookup_dns(
    target: str,
    record_types: List[str] | None = None,
    config: Config = DEFAULT_CONFIG,
) -> Dict[str, Any]:
    """Query DNS records (A, AAAA, MX, NS, TXT, CNAME, SOA) or PTR for IP."""
    host = extract_host(target)
    types = record_types or config.dns_record_types
    resolver = dns.resolver.Resolver()
    resolver.timeout = config.dns_timeout
    resolver.lifetime = config.dns_timeout

    records: Dict[str, List[str]] = {}
    errors: List[str] = []
    findings: List[Dict[str, str]] = []

    if is_valid_ip(host):
        try:
            rev_name = dns.reversename.from_address(host)
            answers = resolver.resolve(rev_name, "PTR")
            records["PTR"] = [str(rdata).rstrip(".") for rdata in answers]
        except dns.exception.DNSException as exc:
            records["PTR"] = []
            errors.append(f"PTR lookup gagal: {exc}")
        return {
            "module": "dns_lookup",
            "target": host,
            "status": "ok",
            "data": {"records": records},
            "findings": findings,
            "errors": errors,
        }

    for rtype in types:
        try:
            answers = resolver.resolve(host, rtype)
            records[rtype] = [str(rdata).rstrip(".") for rdata in answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            records[rtype] = []
        except dns.exception.DNSException as exc:
            records[rtype] = []
            errors.append(f"Query {rtype} gagal: {exc}")

    # Fallback A lookup via socket if dnspython returned empty
    if not records.get("A"):
        try:
            ip_addr = socket.gethostbyname(host)
            records["A"] = [ip_addr]
        except OSError:
            pass

    if not records.get("A") and not records.get("AAAA"):
        findings.append(
            {
                "severity": "info",
                "title": "No A/AAAA DNS records resolved",
                "detail": f"Domain {host} tidak mengembalikan record A atau AAAA.",
            }
        )

    return {
        "module": "dns_lookup",
        "target": host,
        "status": "ok",
        "data": {"records": records},
        "findings": findings,
        "errors": errors,
    }
