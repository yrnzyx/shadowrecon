"""Email Domain Intelligence module: format validation, MX, SPF, DKIM, DMARC checks."""

from __future__ import annotations

from typing import Any, Dict, List

import dns.exception
import dns.resolver

from config import Config, DEFAULT_CONFIG
from core.logger import get_logger
from core.validator import extract_host, is_valid_domain, is_valid_email

logger = get_logger("shadowrecon.email_intel")

COMMON_DKIM_SELECTORS = ["default", "selector1", "selector2", "google", "k1", "mail"]


def _query_txt(name: str, resolver: dns.resolver.Resolver) -> List[str]:
    try:
        answers = resolver.resolve(name, "TXT")
        return ["".join(s.decode("utf-8", errors="ignore") for s in r.strings) for r in answers]
    except dns.exception.DNSException:
        return []


def analyze_email_domain(target: str, config: Config = DEFAULT_CONFIG) -> Dict[str, Any]:
    """Validate email/domain and inspect public MX, SPF, DKIM, and DMARC records."""
    cleaned = target.strip()
    email_valid: bool | None = None

    if "@" in cleaned:
        email_valid = is_valid_email(cleaned)
        if not email_valid:
            return {
                "module": "email_intel",
                "target": target,
                "status": "error",
                "data": {"email_valid": False},
                "findings": [],
                "errors": [f"Format email tidak valid: {target}"],
            }
        domain = cleaned.rsplit("@", 1)[1].lower()
    else:
        domain = extract_host(cleaned)
        if not is_valid_domain(domain):
            return {
                "module": "email_intel",
                "target": target,
                "status": "error",
                "data": {},
                "findings": [],
                "errors": [f"Domain email tidak valid: {target}"],
            }

    resolver = dns.resolver.Resolver()
    resolver.timeout = config.dns_timeout
    resolver.lifetime = config.dns_timeout

    findings: List[Dict[str, str]] = []
    errors: List[str] = []

    # MX records
    mx_records: List[Dict[str, Any]] = []
    try:
        for rdata in resolver.resolve(domain, "MX"):
            mx_records.append(
                {
                    "preference": rdata.preference,
                    "exchange": str(rdata.exchange).rstrip("."),
                }
            )
    except dns.exception.DNSException as exc:
        errors.append(f"MX lookup tidak tersedia: {exc}")

    # SPF record
    txt_records = _query_txt(domain, resolver)
    spf_records = [t for t in txt_records if t.lower().startswith("v=spf1")]
    if not spf_records:
        findings.append(
            {
                "severity": "medium",
                "title": "SPF record missing",
                "detail": f"Domain {domain} tidak memiliki TXT record v=spf1.",
            }
        )

    # DMARC record
    dmarc_records = _query_txt(f"_dmarc.{domain}", resolver)
    dmarc_records = [t for t in dmarc_records if t.lower().startswith("v=dmarc1")]
    if not dmarc_records:
        findings.append(
            {
                "severity": "medium",
                "title": "DMARC record missing",
                "detail": f"Domain {domain} tidak memiliki record _dmarc.{domain}.",
            }
        )

    # DKIM check on common public selectors
    dkim_found: Dict[str, List[str]] = {}
    for selector in COMMON_DKIM_SELECTORS:
        recs = _query_txt(f"{selector}._domainkey.{domain}", resolver)
        if recs:
            dkim_found[selector] = recs

    return {
        "module": "email_intel",
        "target": target,
        "status": "ok",
        "data": {
            "domain": domain,
            "email_format_valid": email_valid,
            "mx_records": sorted(mx_records, key=lambda x: x["preference"]),
            "spf_records": spf_records,
            "dmarc_records": dmarc_records,
            "dkim_selectors_found": dkim_found,
        },
        "findings": findings,
        "errors": errors,
    }
