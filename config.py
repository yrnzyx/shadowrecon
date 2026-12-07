"""Configuration settings for ShadowRecon OSINT."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List


BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"

REPORTS_DIR.mkdir(parents=True, exist_ok=True)
LOGS_DIR.mkdir(parents=True, exist_ok=True)


@dataclass(frozen=True)
class Config:
    """Centralized runtime configuration."""

    app_name: str = "ShadowRecon OSINT"
    version: str = "1.0.0"
    request_timeout: float = 10.0
    dns_timeout: float = 5.0
    port_timeout: float = 1.5
    rate_limit_delay: float = 0.25
    max_subdomains: int = 200
    max_redirects: int = 10
    user_agent: str = (
        "ShadowRecon-OSINT/1.0 (+https://github.com/authorized-security-audit)"
    )

    # Optional API keys read from environment variables (never hardcoded)
    abuseipdb_api_key: str | None = field(
        default_factory=lambda: os.getenv("ABUSEIPDB_API_KEY")
    )
    virustotal_api_key: str | None = field(
        default_factory=lambda: os.getenv("VIRUSTOTAL_API_KEY")
    )

    # Common service ports for authorized basic posture checks
    common_ports: Dict[int, str] = field(
        default_factory=lambda: {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            443: "HTTPS",
            465: "SMTPS",
            587: "Submission",
            993: "IMAPS",
            995: "POP3S",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            6379: "Redis",
            8080: "HTTP-Alt",
            8443: "HTTPS-Alt",
        }
    )

    # DNS record types to inspect
    dns_record_types: List[str] = field(
        default_factory=lambda: ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    )

    # Recommended HTTP security headers
    security_headers: List[str] = field(
        default_factory=lambda: [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy",
            "Permissions-Policy",
        ]
    )


DEFAULT_CONFIG = Config()
