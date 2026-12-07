"""HTTP Analyzer module: status, headers, methods, redirects, security headers, cookies, robots.txt, sitemap.xml."""

from __future__ import annotations

from typing import Any, Dict, List
from urllib.parse import urljoin

import requests

from config import Config, DEFAULT_CONFIG
from core.logger import get_logger
from core.validator import normalize_url

logger = get_logger("shadowrecon.http_analyzer")


def _analyze_cookies(response: requests.Response) -> List[Dict[str, Any]]:
    """Inspect cookie security attributes (Secure, HttpOnly, SameSite)."""
    cookies_info: List[Dict[str, Any]] = []
    for cookie in response.cookies:
        rest = {k.lower(): v for k, v in cookie._rest.items()}
        cookies_info.append(
            {
                "name": cookie.name,
                "secure": bool(cookie.secure),
                "httponly": "httponly" in rest,
                "samesite": rest.get("samesite"),
                "domain": cookie.domain,
                "path": cookie.path,
            }
        )
    return cookies_info


def _fetch_text_resource(base_url: str, path: str, config: Config) -> Dict[str, Any]:
    """Fetch robots.txt or sitemap.xml safely."""
    target_url = urljoin(base_url, path)
    try:
        resp = requests.get(
            target_url,
            headers={"User-Agent": config.user_agent},
            timeout=config.request_timeout,
            allow_redirects=True,
        )
        return {
            "url": target_url,
            "present": resp.status_code == 200,
            "status_code": resp.status_code,
            "preview": resp.text[:500] if resp.status_code == 200 else "",
        }
    except requests.RequestException as exc:
        return {"url": target_url, "present": False, "error": str(exc)}


def analyze_http(target: str, config: Config = DEFAULT_CONFIG) -> Dict[str, Any]:
    """Analyze HTTP response, security headers, methods, redirects, cookies, and standard files."""
    url = normalize_url(target)
    errors: List[str] = []
    findings: List[Dict[str, str]] = []
    headers = {"User-Agent": config.user_agent}

    try:
        resp = requests.get(
            url,
            headers=headers,
            timeout=config.request_timeout,
            allow_redirects=True,
        )
    except requests.RequestException as exc:
        logger.warning("HTTP request failed for %s: %s", url, exc)
        return {
            "module": "http_analyzer",
            "target": url,
            "status": "error",
            "data": {},
            "findings": [],
            "errors": [f"HTTP request gagal: {exc}"],
        }

    # Check allowed methods via OPTIONS
    allowed_methods: List[str] = []
    try:
        opt_resp = requests.options(
            resp.url,
            headers=headers,
            timeout=config.request_timeout,
        )
        allow_hdr = opt_resp.headers.get("Allow", "")
        allowed_methods = [m.strip().upper() for m in allow_hdr.split(",") if m.strip()]
    except requests.RequestException:
        pass

    redirects = [
        {"status_code": r.status_code, "url": r.url, "location": r.headers.get("Location")}
        for r in resp.history
    ]

    resp_headers = dict(resp.headers)
    lower_headers = {k.lower(): v for k, v in resp_headers.items()}

    sec_headers_status: Dict[str, Any] = {}
    missing_sec_headers: List[str] = []
    for hdr in config.security_headers:
        val = lower_headers.get(hdr.lower())
        sec_headers_status[hdr] = {"present": val is not None, "value": val}
        if val is None:
            missing_sec_headers.append(hdr)

    if missing_sec_headers:
        findings.append(
            {
                "severity": "medium" if len(missing_sec_headers) >= 3 else "low",
                "title": "Missing HTTP security headers",
                "detail": f"Header tidak ditemukan: {', '.join(missing_sec_headers)}",
            }
        )

    cookies = _analyze_cookies(resp)
    for c in cookies:
        if resp.url.startswith("https://") and (not c["secure"] or not c["httponly"]):
            findings.append(
                {
                    "severity": "low",
                    "title": f"Cookie '{c['name']}' lacks strict security flags",
                    "detail": f"Secure={c['secure']}, HttpOnly={c['httponly']}",
                }
            )

    robots = _fetch_text_resource(resp.url, "/robots.txt", config)
    sitemap = _fetch_text_resource(resp.url, "/sitemap.xml", config)

    return {
        "module": "http_analyzer",
        "target": url,
        "status": "ok",
        "data": {
            "final_url": resp.url,
            "status_code": resp.status_code,
            "server": resp.headers.get("Server"),
            "powered_by": resp.headers.get("X-Powered-By"),
            "headers": resp_headers,
            "allowed_methods": allowed_methods,
            "redirects": redirects,
            "security_headers": sec_headers_status,
            "cookies": cookies,
            "robots_txt": robots,
            "sitemap_xml": sitemap,
        },
        "findings": findings,
        "errors": errors,
    }
