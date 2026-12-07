"""URL Analyzer module: validation, redirect chain, domain extraction, query params, phishing indicators."""

from __future__ import annotations

import re
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

import requests

from config import Config, DEFAULT_CONFIG
from core.logger import get_logger
from core.validator import is_valid_ip, is_valid_url, normalize_url

logger = get_logger("shadowrecon.url_analyzer")

SUSPICIOUS_KEYWORDS = {
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "signin",
    "banking",
    "confirm",
    "password",
    "wallet",
}
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy"}


def analyze_url(
    target: str,
    follow_redirects: bool = True,
    config: Config = DEFAULT_CONFIG,
) -> Dict[str, Any]:
    """Validate URL, analyze query parameters, check suspicious/phishing indicators, and trace redirects."""
    normalized = normalize_url(target)
    if not is_valid_url(normalized):
        return {
            "module": "url_analyzer",
            "target": target,
            "status": "error",
            "data": {"valid": False},
            "findings": [],
            "errors": [f"URL tidak valid: {target}"],
        }

    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    query_params = parse_qs(parsed.query, keep_blank_values=True)
    findings: List[Dict[str, str]] = []
    errors: List[str] = []

    # Heuristic phishing / suspicious indicators
    indicators: List[str] = []
    if parsed.scheme != "https":
        indicators.append("Menggunakan HTTP tidak terenkripsi (non-HTTPS).")
    if is_valid_ip(host):
        indicators.append("Host berupa IP address langsung, bukan nama domain.")
    if "@" in parsed.netloc:
        indicators.append("Mengandung karakter '@' pada authority URL.")
    if host.startswith("xn--") or ".xn--" in host:
        indicators.append("Menggunakan Punycode/IDN homograph domain.")
    if host in URL_SHORTENERS:
        indicators.append("Menggunakan layanan URL shortener.")
    if host.count(".") >= 4:
        indicators.append("Jumlah subdomain sangat banyak (>=4 titik).")
    if len(normalized) > 120:
        indicators.append("Panjang URL tidak lazim (>120 karakter).")

    path_and_query = f"{parsed.path} {parsed.query}".lower()
    matched_kw = sorted({kw for kw in SUSPICIOUS_KEYWORDS if re.search(rf"\b{kw}\b", path_and_query)})
    if matched_kw:
        indicators.append(f"Mengandung kata kunci sensitif: {', '.join(matched_kw)}")

    for ind in indicators:
        findings.append(
            {
                "severity": "medium" if "IP address" in ind or "Punycode" in ind else "low",
                "title": "Suspicious URL indicator",
                "detail": ind,
            }
        )

    redirect_chain: List[Dict[str, Any]] = []
    final_url = normalized
    final_status: int | None = None

    if follow_redirects:
        try:
            resp = requests.get(
                normalized,
                headers={"User-Agent": config.user_agent},
                timeout=config.request_timeout,
                allow_redirects=True,
            )
            final_url = resp.url
            final_status = resp.status_code
            redirect_chain = [
                {
                    "status_code": r.status_code,
                    "url": r.url,
                    "location": r.headers.get("Location"),
                }
                for r in resp.history
            ]
        except requests.RequestException as exc:
            logger.warning("URL redirect check failed for %s: %s", normalized, exc)
            errors.append(f"Gagal menelusuri redirect: {exc}")

    return {
        "module": "url_analyzer",
        "target": normalized,
        "status": "ok",
        "data": {
            "valid": True,
            "scheme": parsed.scheme,
            "domain": host,
            "port": parsed.port,
            "path": parsed.path or "/",
            "query_params": query_params,
            "indicators": indicators,
            "final_url": final_url,
            "final_status_code": final_status,
            "redirect_chain": redirect_chain,
        },
        "findings": findings,
        "errors": errors,
    }
