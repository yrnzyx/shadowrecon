"""Passive Technology Detection module using HTTP headers and HTML/JS signatures."""

from __future__ import annotations

from typing import Any, Dict, List, Set

import requests
from bs4 import BeautifulSoup

from config import Config, DEFAULT_CONFIG
from core.logger import get_logger
from core.validator import normalize_url

logger = get_logger("shadowrecon.tech_detector")


def detect_technologies(target: str, config: Config = DEFAULT_CONFIG) -> Dict[str, Any]:
    """Identify web server, CMS, frameworks, languages, JS libraries, and CDN passively."""
    url = normalize_url(target)
    errors: List[str] = []
    findings: List[Dict[str, str]] = []

    try:
        resp = requests.get(
            url,
            headers={"User-Agent": config.user_agent},
            timeout=config.request_timeout,
            allow_redirects=True,
        )
    except requests.RequestException as exc:
        logger.warning("Tech detection HTTP error for %s: %s", url, exc)
        return {
            "module": "tech_detector",
            "target": url,
            "status": "error",
            "data": {},
            "findings": [],
            "errors": [f"Gagal mengakses URL: {exc}"],
        }

    headers = {k.lower(): v for k, v in resp.headers.items()}
    html = resp.text or ""
    html_lower = html.lower()
    soup = BeautifulSoup(html, "html.parser")

    web_servers: Set[str] = set()
    cms: Set[str] = set()
    frameworks: Set[str] = set()
    languages: Set[str] = set()
    js_libraries: Set[str] = set()
    cdns: Set[str] = set()

    # Web server & language from headers
    server = headers.get("server", "")
    if server:
        web_servers.add(server)
    powered_by = headers.get("x-powered-by", "")
    if powered_by:
        frameworks.add(powered_by)
        if "php" in powered_by.lower():
            languages.add("PHP")
        if "asp.net" in powered_by.lower():
            languages.add("ASP.NET / C#")
        if "express" in powered_by.lower():
            languages.add("Node.js")

    if "phpsessid" in headers.get("set-cookie", "").lower():
        languages.add("PHP")
    if "jsessionid" in headers.get("set-cookie", "").lower():
        languages.add("Java")
    if "csrftoken" in headers.get("set-cookie", "").lower():
        frameworks.add("Django")
        languages.add("Python")

    # CDN detection
    if "cf-ray" in headers or "cloudflare" in server.lower():
        cdns.add("Cloudflare")
    if "x-amz-cf-id" in headers or "cloudfront" in headers.get("via", "").lower():
        cdns.add("Amazon CloudFront")
    if "x-fastly-request-id" in headers or "fastly" in headers.get("via", "").lower():
        cdns.add("Fastly")
    if "x-akamai-transformed" in headers or "akamai" in server.lower():
        cdns.add("Akamai")

    # Meta generator & CMS
    meta_gen = soup.find("meta", attrs={"name": lambda v: v and v.lower() == "generator"})
    if meta_gen and meta_gen.get("content"):
        gen_val = str(meta_gen["content"])
        cms.add(gen_val)

    if "wp-content" in html_lower or "wp-includes" in html_lower:
        cms.add("WordPress")
        languages.add("PHP")
    if "drupal" in html_lower:
        cms.add("Drupal")
        languages.add("PHP")
    if "joomla" in html_lower:
        cms.add("Joomla")
        languages.add("PHP")
    if "cdn.shopify.com" in html_lower:
        cms.add("Shopify")

    # Frameworks & JS libraries from script tags / HTML
    scripts = " ".join(str(tag.get("src", "")).lower() for tag in soup.find_all("script"))
    if "jquery" in scripts or "jquery" in html_lower:
        js_libraries.add("jQuery")
    if "react" in scripts or "__next_data__" in html_lower:
        frameworks.add("React / Next.js")
        js_libraries.add("React")
    if "vue" in scripts or "data-v-" in html_lower:
        frameworks.add("Vue.js")
        js_libraries.add("Vue.js")
    if "angular" in scripts or "ng-version" in html_lower:
        frameworks.add("Angular")
    if "bootstrap" in scripts or "bootstrap" in html_lower:
        js_libraries.add("Bootstrap")
    if "tailwindcss" in html_lower or "tailwind" in scripts:
        js_libraries.add("Tailwind CSS")

    if server or powered_by:
        findings.append(
            {
                "severity": "info",
                "title": "Server/Framework technology headers exposed",
                "detail": f"Server={server or '-'}, X-Powered-By={powered_by or '-'}",
            }
        )

    return {
        "module": "tech_detector",
        "target": resp.url,
        "status": "ok",
        "data": {
            "web_servers": sorted(web_servers),
            "cms": sorted(cms),
            "frameworks": sorted(frameworks),
            "languages": sorted(languages),
            "js_libraries": sorted(js_libraries),
            "cdns": sorted(cdns),
        },
        "findings": findings,
        "errors": errors,
    }
