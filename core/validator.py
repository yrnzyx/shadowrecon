"""Input validation and target normalization utilities."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse


DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
EMAIL_REGEX = re.compile(
    r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$"
)


@dataclass(frozen=True)
class TargetInfo:
    """Normalized target representation."""

    raw: str
    target_type: str  # "ip", "domain", "url", "email"
    normalized: str
    host: str


def is_valid_ip(value: str) -> bool:
    """Return True if value is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def get_ip_version(value: str) -> int | None:
    """Return 4 or 6 for valid IP addresses, otherwise None."""
    try:
        return ipaddress.ip_address(value.strip()).version
    except ValueError:
        return None


def is_valid_domain(value: str) -> bool:
    """Return True if value is a valid domain name."""
    cleaned = value.strip().rstrip(".").lower()
    if is_valid_ip(cleaned):
        return False
    return bool(DOMAIN_REGEX.match(cleaned))


def is_valid_url(value: str) -> bool:
    """Return True if value is a valid HTTP/HTTPS URL."""
    try:
        parsed = urlparse(value.strip())
        if parsed.scheme.lower() not in {"http", "https"}:
            return False
        hostname = parsed.hostname or ""
        return is_valid_domain(hostname) or is_valid_ip(hostname)
    except Exception:
        return False


def is_valid_email(value: str) -> bool:
    """Return True if value has a valid email format."""
    cleaned = value.strip()
    if not EMAIL_REGEX.match(cleaned):
        return False
    _, domain = cleaned.rsplit("@", 1)
    return is_valid_domain(domain)


def normalize_url(value: str) -> str:
    """Ensure URL has an http/https scheme."""
    cleaned = value.strip()
    if not cleaned.startswith(("http://", "https://")):
        return f"https://{cleaned}"
    return cleaned


def extract_host(value: str) -> str:
    """Extract hostname or IP from URL, domain, IP, or email."""
    cleaned = value.strip()
    if is_valid_ip(cleaned):
        return cleaned
    if "@" in cleaned and is_valid_email(cleaned):
        return cleaned.rsplit("@", 1)[1].lower()
    if cleaned.startswith(("http://", "https://")):
        parsed = urlparse(cleaned)
        return (parsed.hostname or "").lower()
    return cleaned.rstrip(".").lower()


def classify_target(value: str) -> TargetInfo:
    """Validate and classify a target string into ip, url, email, or domain."""
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Target tidak boleh kosong.")

    if is_valid_ip(cleaned):
        return TargetInfo(
            raw=value,
            target_type="ip",
            normalized=cleaned,
            host=cleaned,
        )

    if is_valid_email(cleaned):
        domain = cleaned.rsplit("@", 1)[1].lower()
        return TargetInfo(
            raw=value,
            target_type="email",
            normalized=cleaned.lower(),
            host=domain,
        )

    if is_valid_url(cleaned):
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        return TargetInfo(
            raw=value,
            target_type="url",
            normalized=cleaned,
            host=host,
        )

    if is_valid_domain(cleaned):
        domain = cleaned.rstrip(".").lower()
        return TargetInfo(
            raw=value,
            target_type="domain",
            normalized=domain,
            host=domain,
        )

    raise ValueError(f"Format target tidak valid: {value}")
