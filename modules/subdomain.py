"""Passive Subdomain Enumeration via Certificate Transparency (crt.sh) & DNS check."""

from __future__ import annotations

import socket
import time
from pathlib import Path
from typing import Any, Dict, List, Set

import requests

from config import Config, DEFAULT_CONFIG, REPORTS_DIR
from core.logger import get_logger
from core.validator import extract_host, is_valid_domain

logger = get_logger("shadowrecon.subdomain")


def _query_crtsh(domain: str, config: Config) -> Set[str]:
    """Query crt.sh Certificate Transparency logs for passive subdomain discovery."""
    found: Set[str] = set()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    resp = requests.get(
        url,
        headers={"User-Agent": config.user_agent},
        timeout=config.request_timeout,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"crt.sh HTTP {resp.status_code}")

    entries = resp.json()
    for entry in entries:
        name_value = entry.get("name_value", "")
        for raw_name in name_value.splitlines():
            candidate = raw_name.strip().lower().lstrip("*.")
            if candidate.endswith(f".{domain}") or candidate == domain:
                if is_valid_domain(candidate):
                    found.add(candidate)
    return found


def enumerate_subdomains(
    target: str,
    save_to_file: bool = True,
    config: Config = DEFAULT_CONFIG,
) -> Dict[str, Any]:
    """Enumerate subdomains passively from CT logs and verify DNS resolution."""
    domain = extract_host(target)
    if not is_valid_domain(domain):
        return {
            "module": "subdomain",
            "target": target,
            "status": "error",
            "data": {},
            "findings": [],
            "errors": [f"Domain tidak valid: {target}"],
        }

    errors: List[str] = []
    findings: List[Dict[str, str]] = []
    subdomains: Set[str] = set()

    try:
        subdomains = _query_crtsh(domain, config)
    except Exception as exc:
        logger.warning("crt.sh query failed for %s: %s", domain, exc)
        errors.append(f"Certificate Transparency lookup gagal: {exc}")

    sorted_subs = sorted(subdomains)[: config.max_subdomains]
    resolved: List[Dict[str, str]] = []
    unresolved: List[str] = []

    for sub in sorted_subs:
        try:
            ip_addr = socket.gethostbyname(sub)
            resolved.append({"subdomain": sub, "ip": ip_addr})
        except OSError:
            unresolved.append(sub)
        time.sleep(min(config.rate_limit_delay, 0.05))

    output_file: str | None = None
    if save_to_file and sorted_subs:
        out_path: Path = REPORTS_DIR / f"subdomains_{domain}.txt"
        out_path.write_text("\n".join(sorted_subs) + "\n", encoding="utf-8")
        output_file = str(out_path)

    if len(resolved) > 20:
        findings.append(
            {
                "severity": "info",
                "title": "Large public subdomain footprint",
                "detail": f"Ditemukan {len(resolved)} subdomain aktif yang teresolusi DNS.",
            }
        )

    return {
        "module": "subdomain",
        "target": domain,
        "status": "ok",
        "data": {
            "total_discovered": len(sorted_subs),
            "resolved_count": len(resolved),
            "resolved": resolved,
            "unresolved_count": len(unresolved),
            "saved_file": output_file,
        },
        "findings": findings,
        "errors": errors,
    }
