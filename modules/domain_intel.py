"""Domain Intelligence module: WHOIS, registrar, dates, nameservers, DNS & RDNS."""

from __future__ import annotations

import socket
from datetime import datetime
from typing import Any, Dict, List

import whois

from config import Config, DEFAULT_CONFIG
from core.logger import get_logger
from core.validator import extract_host, is_valid_domain
from modules.dns_lookup import lookup_dns
from modules.ip_intel import reverse_dns_lookup

logger = get_logger("shadowrecon.domain_intel")


def _format_date(value: Any) -> str | None:
    """Normalize WHOIS date fields (single datetime, list, or string)."""
    if isinstance(value, list) and value:
        value = value[0]
    if isinstance(value, datetime):
        return value.isoformat()
    if value is not None:
        return str(value)
    return None


def _normalize_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        return sorted({str(item).lower().rstrip(".") for item in value if item})
    return [str(value)]


def analyze_domain(target: str, config: Config = DEFAULT_CONFIG) -> Dict[str, Any]:
    """Gather WHOIS, DNS records, and Reverse DNS for a domain."""
    domain = extract_host(target)
    errors: List[str] = []
    findings: List[Dict[str, str]] = []

    if not is_valid_domain(domain):
        return {
            "module": "domain_intel",
            "target": target,
            "status": "error",
            "data": {},
            "findings": [],
            "errors": [f"Domain tidak valid: {target}"],
        }

    whois_info: Dict[str, Any] = {}
    try:
        w = whois.whois(domain)
        exp_date = w.expiration_date
        if isinstance(exp_date, list) and exp_date:
            exp_date = exp_date[0]
        if isinstance(exp_date, datetime):
            days_left = (exp_date.replace(tzinfo=None) - datetime.utcnow()).days
            if days_left < 30:
                findings.append(
                    {
                        "severity": "medium",
                        "title": "Domain expiration soon",
                        "detail": f"Domain {domain} kedaluwarsa dalam {days_left} hari.",
                    }
                )

        whois_info = {
            "domain_name": _normalize_list(w.domain_name),
            "registrar": w.registrar,
            "creation_date": _format_date(w.creation_date),
            "expiration_date": _format_date(w.expiration_date),
            "updated_date": _format_date(w.updated_date),
            "name_servers": _normalize_list(w.name_servers),
            "status": _normalize_list(w.status),
        }
    except Exception as exc:
        logger.warning("WHOIS lookup failed for %s: %s", domain, exc)
        errors.append(f"WHOIS lookup gagal: {exc}")

    dns_result = lookup_dns(domain, config=config)
    errors.extend(dns_result.get("errors", []))

    resolved_ips = dns_result.get("data", {}).get("records", {}).get("A", [])
    rdns_map: Dict[str, str | None] = {}
    for ip_addr in resolved_ips[:5]:
        rdns_map[ip_addr] = reverse_dns_lookup(ip_addr)

    if not resolved_ips:
        try:
            primary_ip = socket.gethostbyname(domain)
            rdns_map[primary_ip] = reverse_dns_lookup(primary_ip)
        except OSError:
            pass

    return {
        "module": "domain_intel",
        "target": domain,
        "status": "ok",
        "data": {
            "domain": domain,
            "whois": whois_info,
            "dns_records": dns_result.get("data", {}).get("records", {}),
            "reverse_dns": rdns_map,
        },
        "findings": findings,
        "errors": errors,
    }
