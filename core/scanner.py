"""Full Reconnaissance orchestrator for ShadowRecon OSINT."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

from config import Config, DEFAULT_CONFIG
from core.logger import get_logger
from core.reporter import generate_reports
from core.validator import TargetInfo, classify_target
from modules.dns_lookup import lookup_dns
from modules.domain_intel import analyze_domain
from modules.http_analyzer import analyze_http
from modules.ip_intel import analyze_ip
from modules.ssl_analyzer import analyze_ssl
from modules.subdomain import enumerate_subdomains
from modules.tech_detector import detect_technologies

logger = get_logger("shadowrecon.scanner")

StepCallback = Callable[[str, str], None]


def run_full_recon(
    target: str,
    config: Config = DEFAULT_CONFIG,
    on_step: StepCallback | None = None,
) -> Dict[str, Any]:
    """
    Execute the 10-step Full Reconnaissance pipeline sequentially.
    If one module fails, remaining modules continue gracefully.
    """
    results: Dict[str, Any] = {}
    errors: List[str] = []

    def notify(step: str, status: str) -> None:
        if on_step:
            on_step(step, status)

    # 1. Validasi target
    notify("1. Validasi Target", "running")
    try:
        info: TargetInfo = classify_target(target)
        results["target_validation"] = {
            "status": "ok",
            "data": {
                "raw": info.raw,
                "type": info.target_type,
                "normalized": info.normalized,
                "host": info.host,
            },
            "findings": [],
            "errors": [],
        }
        notify("1. Validasi Target", "done")
    except ValueError as exc:
        notify("1. Validasi Target", "failed")
        return {
            "status": "error",
            "target": target,
            "modules": results,
            "reports": {},
            "errors": [str(exc)],
        }

    host = info.host
    is_ip = info.target_type == "ip"

    steps: List[Tuple[str, str, Callable[[], Dict[str, Any]]]] = [
        ("2. IP Intelligence", "ip_intel", lambda: analyze_ip(host, config=config)),
        (
            "3. Domain Intelligence",
            "domain_intel",
            (
                (lambda: {"module": "domain_intel", "status": "skipped", "data": {}, "findings": [], "errors": ["Target adalah IP."]})
                if is_ip
                else (lambda: analyze_domain(host, config=config))
            ),
        ),
        ("4. DNS Enumeration", "dns_lookup", lambda: lookup_dns(host, config=config)),
        (
            "5. Subdomain Enumeration",
            "subdomain",
            (
                (lambda: {"module": "subdomain", "status": "skipped", "data": {}, "findings": [], "errors": ["Target adalah IP."]})
                if is_ip
                else (lambda: enumerate_subdomains(host, save_to_file=True, config=config))
            ),
        ),
        ("6. HTTP Analysis", "http_analyzer", lambda: analyze_http(info.normalized if info.target_type == "url" else host, config=config)),
        ("7. Technology Detection", "tech_detector", lambda: detect_technologies(info.normalized if info.target_type == "url" else host, config=config)),
        ("8. SSL Analysis", "ssl_analyzer", lambda: analyze_ssl(host, config=config)),
    ]

    for label, key, fn in steps:
        notify(label, "running")
        try:
            res = fn()
            results[key] = res
            notify(label, res.get("status", "done"))
        except Exception as exc:
            logger.exception("Step %s failed: %s", label, exc)
            results[key] = {
                "module": key,
                "target": host,
                "status": "error",
                "data": {},
                "findings": [],
                "errors": [str(exc)],
            }
            errors.append(f"{label}: {exc}")
            notify(label, "failed")

    # 9. Security Header Analysis (extracted from HTTP Analyzer)
    notify("9. Security Header Analysis", "running")
    http_data = results.get("http_analyzer", {}).get("data", {})
    sec_headers = http_data.get("security_headers", {})
    results["security_headers"] = {
        "module": "security_headers",
        "target": host,
        "status": "ok" if sec_headers else "skipped",
        "data": {"security_headers": sec_headers},
        "findings": [],
        "errors": [] if sec_headers else ["Data HTTP tidak tersedia untuk analisis header."],
    }
    notify("9. Security Header Analysis", "done")

    # 10. Generate Report
    notify("10. Generate Report", "running")
    try:
        reports = generate_reports(host, results, formats=["json", "txt", "html"])
        notify("10. Generate Report", "done")
    except Exception as exc:
        logger.exception("Report generation failed: %s", exc)
        reports = {}
        errors.append(f"Report generation failed: {exc}")
        notify("10. Generate Report", "failed")

    return {
        "status": "ok",
        "target": host,
        "modules": results,
        "reports": reports,
        "errors": errors,
    }
