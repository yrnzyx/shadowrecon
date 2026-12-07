"""Authorized TCP Connect Port Scanner with rate limiting and common service mapping."""

from __future__ import annotations

import socket
import time
from typing import Any, Dict, List

from config import Config, DEFAULT_CONFIG
from core.logger import get_logger
from core.validator import extract_host, is_valid_ip

logger = get_logger("shadowrecon.port_scanner")


def scan_ports(
    target: str,
    ports: List[int] | None = None,
    authorized: bool = True,
    config: Config = DEFAULT_CONFIG,
) -> Dict[str, Any]:
    """Perform rate-limited TCP connect checks on common ports for authorized targets."""
    if not authorized:
        return {
            "module": "port_scanner",
            "target": target,
            "status": "skipped",
            "data": {},
            "findings": [],
            "errors": ["Pemindaian port dibatalkan: konfirmasi izin diperlukan."],
        }

    host = extract_host(target)
    try:
        target_ip = host if is_valid_ip(host) else socket.gethostbyname(host)
    except OSError as exc:
        return {
            "module": "port_scanner",
            "target": target,
            "status": "error",
            "data": {},
            "findings": [],
            "errors": [f"Gagal meresolusi target {host}: {exc}"],
        }

    port_map = config.common_ports
    scan_list = ports if ports is not None else sorted(port_map.keys())
    open_ports: List[Dict[str, Any]] = []
    findings: List[Dict[str, str]] = []
    errors: List[str] = []

    family = socket.AF_INET6 if ":" in target_ip else socket.AF_INET

    for port in scan_list:
        if not (1 <= port <= 65535):
            errors.append(f"Port tidak valid dilewati: {port}")
            continue
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(config.port_timeout)
        try:
            result = sock.connect_ex((target_ip, port))
            if result == 0:
                service = port_map.get(port, "unknown")
                open_ports.append({"port": port, "service": service, "state": "open"})
                if port in {21, 23, 3389, 6379}:
                    findings.append(
                        {
                            "severity": "medium",
                            "title": f"Sensitive service port open: {port}/{service}",
                            "detail": f"Port {port} ({service}) terbuka pada {target_ip}; pastikan akses dibatasi.",
                        }
                    )
        except OSError as exc:
            logger.debug("Socket error on %s:%s - %s", target_ip, port, exc)
        finally:
            sock.close()
        time.sleep(config.rate_limit_delay)

    return {
        "module": "port_scanner",
        "target": target_ip,
        "status": "ok",
        "data": {
            "host": host,
            "ip": target_ip,
            "scanned_count": len(scan_list),
            "open_ports": open_ports,
        },
        "findings": findings,
        "errors": errors,
    }
