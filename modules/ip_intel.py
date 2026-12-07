"""IP Intelligence module: validation, geolocation, ASN, ISP, RDNS, and reputation."""

from __future__ import annotations

import ipaddress
import socket
from typing import Any, Dict, List

import requests

from config import Config, DEFAULT_CONFIG
from core.logger import get_logger
from core.validator import get_ip_version, is_valid_ip

logger = get_logger("shadowrecon.ip_intel")


def reverse_dns_lookup(ip_addr: str) -> str | None:
    """Perform reverse DNS (PTR) lookup for an IP address."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip_addr)
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return None


def _fetch_ip_api(ip_addr: str, config: Config) -> Dict[str, Any]:
    """Query public ip-api.com or ipapi.co for geolocation, ASN, and ISP."""
    headers = {"User-Agent": config.user_agent}
    # Use ipapi.co over HTTPS first
    try:
        resp = requests.get(
            f"https://ipapi.co/{ip_addr}/json/",
            headers=headers,
            timeout=config.request_timeout,
        )
        if resp.status_code == 200:
            data = resp.json()
            if not data.get("error"):
                return {
                    "source": "ipapi.co",
                    "country": data.get("country_name"),
                    "country_code": data.get("country_code"),
                    "region": data.get("region"),
                    "city": data.get("city"),
                    "isp": data.get("org"),
                    "asn": data.get("asn"),
                    "timezone": data.get("timezone"),
                    "latitude": data.get("latitude"),
                    "longitude": data.get("longitude"),
                }
    except (requests.RequestException, ValueError, OSError) as exc:
        logger.warning("ipapi.co lookup failed for %s: %s", ip_addr, exc)

    # Fallback to ipwho.is over HTTPS
    try:
        resp = requests.get(
            f"https://ipwho.is/{ip_addr}",
            headers=headers,
            timeout=config.request_timeout,
        )
        if resp.status_code == 200:
            data = resp.json()
            if data.get("success", True):
                conn = data.get("connection") or {}
                return {
                    "source": "ipwho.is",
                    "country": data.get("country"),
                    "country_code": data.get("country_code"),
                    "region": data.get("region"),
                    "city": data.get("city"),
                    "isp": conn.get("isp") or conn.get("org"),
                    "asn": f"AS{conn['asn']}" if conn.get("asn") else None,
                    "timezone": (data.get("timezone") or {}).get("id"),
                    "latitude": data.get("latitude"),
                    "longitude": data.get("longitude"),
                }
    except (requests.RequestException, ValueError, OSError) as exc:
        logger.warning("ipwho.is lookup failed for %s: %s", ip_addr, exc)

    return {"source": "unavailable"}


def _check_abuseipdb(ip_addr: str, config: Config) -> Dict[str, Any]:
    """Check IP reputation via AbuseIPDB official API if API key is configured."""
    if not config.abuseipdb_api_key:
        return {"status": "skipped", "reason": "ABUSEIPDB_API_KEY not configured"}

    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={
                "Key": config.abuseipdb_api_key,
                "Accept": "application/json",
                "User-Agent": config.user_agent,
            },
            params={"ipAddress": ip_addr, "maxAgeInDays": "90"},
            timeout=config.request_timeout,
        )
        if resp.status_code == 200:
            payload = resp.json().get("data", {})
            return {
                "status": "checked",
                "abuse_confidence_score": payload.get("abuseConfidenceScore"),
                "total_reports": payload.get("totalReports"),
                "usage_type": payload.get("usageType"),
                "is_whitelisted": payload.get("isWhitelisted"),
            }
        return {"status": "error", "http_status": resp.status_code}
    except requests.RequestException as exc:
        logger.warning("AbuseIPDB check failed for %s: %s", ip_addr, exc)
        return {"status": "error", "reason": str(exc)}


def analyze_ip(target: str, config: Config = DEFAULT_CONFIG) -> Dict[str, Any]:
    """Run IP Intelligence against an IPv4/IPv6 address or resolve a hostname first."""
    cleaned = target.strip()
    resolved_ip = cleaned
    errors: List[str] = []
    findings: List[Dict[str, str]] = []

    if not is_valid_ip(cleaned):
        try:
            resolved_ip = socket.gethostbyname(cleaned)
        except OSError as exc:
            return {
                "module": "ip_intel",
                "target": target,
                "status": "error",
                "data": {},
                "findings": [],
                "errors": [f"IP atau hostname tidak valid: {exc}"],
            }

    ip_obj = ipaddress.ip_address(resolved_ip)
    version = get_ip_version(resolved_ip)
    rdns = reverse_dns_lookup(resolved_ip)

    geo: Dict[str, Any] = {}
    reputation: Dict[str, Any] = {}

    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
        findings.append(
            {
                "severity": "info",
                "title": "Non-public IP address",
                "detail": f"{resolved_ip} adalah alamat IP privat/loopback/reserved.",
            }
        )
    else:
        geo = _fetch_ip_api(resolved_ip, config)
        if geo.get("source") == "unavailable":
            errors.append("Public geolocation API tidak tersedia saat ini.")
        reputation = _check_abuseipdb(resolved_ip, config)
        score = reputation.get("abuse_confidence_score")
        if isinstance(score, int) and score >= 50:
            findings.append(
                {
                    "severity": "high",
                    "title": "High AbuseIPDB confidence score",
                    "detail": f"Skor reputasi {score}% pada AbuseIPDB.",
                }
            )

    return {
        "module": "ip_intel",
        "target": target,
        "status": "ok",
        "data": {
            "ip": resolved_ip,
            "ip_version": f"IPv{version}",
            "is_private": ip_obj.is_private,
            "is_global": ip_obj.is_global,
            "reverse_dns": rdns,
            "geolocation": geo,
            "reputation": reputation,
        },
        "findings": findings,
        "errors": errors,
    }
