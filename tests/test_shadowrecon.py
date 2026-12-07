"""Comprehensive unit tests for all ShadowRecon OSINT core & modules."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

# Ensure shadowrecon root is importable
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from config import Config  # noqa: E402
from core.reporter import calculate_overall_risk, generate_reports  # noqa: E402
from core.scanner import run_full_recon  # noqa: E402
from core.validator import (  # noqa: E402
    classify_target,
    get_ip_version,
    is_valid_domain,
    is_valid_email,
    is_valid_ip,
    is_valid_url,
)
from modules.dns_lookup import lookup_dns  # noqa: E402
from modules.domain_intel import analyze_domain  # noqa: E402
from modules.email_intel import analyze_email_domain  # noqa: E402
from modules.http_analyzer import analyze_http  # noqa: E402
from modules.ip_intel import analyze_ip  # noqa: E402
from modules.port_scanner import scan_ports  # noqa: E402
from modules.ssl_analyzer import analyze_ssl  # noqa: E402
from modules.subdomain import enumerate_subdomains  # noqa: E402
from modules.tech_detector import detect_technologies  # noqa: E402
from modules.url_analyzer import analyze_url  # noqa: E402


# --- Validator Tests ---


def test_validator_ip() -> None:
    assert is_valid_ip("8.8.8.8") is True
    assert get_ip_version("8.8.8.8") == 4
    assert is_valid_ip("2001:4860:4860::8888") is True
    assert get_ip_version("2001:4860:4860::8888") == 6
    assert is_valid_ip("999.999.999.999") is False


def test_validator_domain_url_email() -> None:
    assert is_valid_domain("example.com") is True
    assert is_valid_domain("192.168.1.1") is False
    assert is_valid_url("https://example.com/path?a=1") is True
    assert is_valid_url("ftp://example.com") is False
    assert is_valid_email("user@example.com") is True
    assert is_valid_email("invalid-email") is False


def test_classify_target() -> None:
    assert classify_target("1.1.1.1").target_type == "ip"
    assert classify_target("example.com").target_type == "domain"
    assert classify_target("https://example.com/login").target_type == "url"
    assert classify_target("admin@example.com").target_type == "email"
    with pytest.raises(ValueError):
        classify_target("not valid!!")


# --- IP Intelligence Tests ---


def test_ip_intel_private_ip() -> None:
    res = analyze_ip("127.0.0.1")
    assert res["status"] == "ok"
    assert res["data"]["is_private"] is True
    assert res["data"]["ip_version"] == "IPv4"


def test_ip_intel_api_unavailable_graceful() -> None:
    with patch("modules.ip_intel.requests.get", side_effect=OSError("network down")):
        res = analyze_ip("8.8.8.8")
        assert res["status"] == "ok"
        assert res["data"]["geolocation"]["source"] == "unavailable"
        assert len(res["errors"]) >= 1


# --- DNS & Domain Intelligence Tests ---


def test_dns_lookup_mocked() -> None:
    fake_answer = [MagicMock(__str__=lambda self: "93.184.216.34")]
    with patch("modules.dns_lookup.dns.resolver.Resolver.resolve", return_value=fake_answer):
        res = lookup_dns("example.com", record_types=["A"])
        assert res["status"] == "ok"
        assert "93.184.216.34" in res["data"]["records"]["A"]


def test_domain_intel_invalid() -> None:
    res = analyze_domain("192.168.1.1")
    assert res["status"] == "error"


def test_domain_intel_mocked() -> None:
    fake_whois = SimpleNamespace(
        domain_name="EXAMPLE.COM",
        registrar="Example Registrar",
        creation_date="2000-01-01",
        expiration_date="2030-01-01",
        updated_date="2024-01-01",
        name_servers=["ns1.example.com"],
        status="ok",
    )
    with patch("modules.domain_intel.whois.whois", return_value=fake_whois), patch(
        "modules.domain_intel.lookup_dns",
        return_value={"data": {"records": {"A": ["93.184.216.34"]}}, "errors": []},
    ), patch("modules.domain_intel.reverse_dns_lookup", return_value="example.com"):
        res = analyze_domain("example.com")
        assert res["status"] == "ok"
        assert res["data"]["whois"]["registrar"] == "Example Registrar"


# --- Subdomain Enumeration Tests ---


def test_subdomain_enumeration_mocked(tmp_path: Path) -> None:
    fake_resp = MagicMock()
    fake_resp.status_code = 200
    fake_resp.json.return_value = [
        {"name_value": "*.api.example.com\nwww.example.com"},
        {"name_value": "www.example.com"},
    ]
    with patch("modules.subdomain.requests.get", return_value=fake_resp), patch(
        "modules.subdomain.socket.gethostbyname", return_value="93.184.216.34"
    ), patch("modules.subdomain.REPORTS_DIR", tmp_path):
        res = enumerate_subdomains("example.com", save_to_file=True)
        assert res["status"] == "ok"
        assert res["data"]["total_discovered"] == 2
        assert Path(res["data"]["saved_file"]).exists()


# --- Port Scanner Tests ---


def test_port_scanner_unauthorized_skips() -> None:
    res = scan_ports("127.0.0.1", authorized=False)
    assert res["status"] == "skipped"


def test_port_scanner_fast_mocked() -> None:
    cfg = Config(port_timeout=0.05, rate_limit_delay=0.0)
    mock_sock = MagicMock()
    mock_sock.connect_ex.side_effect = [0, 1]
    with patch("modules.port_scanner.socket.socket", return_value=mock_sock):
        res = scan_ports("127.0.0.1", ports=[80, 81], authorized=True, config=cfg)
        assert res["status"] == "ok"
        assert len(res["data"]["open_ports"]) == 1
        assert res["data"]["open_ports"][0]["port"] == 80


# --- HTTP Analyzer & Tech Detector Tests ---


def test_http_analyzer_mocked() -> None:
    fake_resp = MagicMock()
    fake_resp.url = "https://example.com/"
    fake_resp.status_code = 200
    fake_resp.headers = {"Server": "nginx", "X-Content-Type-Options": "nosniff"}
    fake_resp.history = []
    fake_resp.cookies = []
    fake_resp.text = "User-agent: *"

    with patch("modules.http_analyzer.requests.get", return_value=fake_resp), patch(
        "modules.http_analyzer.requests.options", return_value=fake_resp
    ):
        res = analyze_http("example.com")
        assert res["status"] == "ok"
        assert res["data"]["status_code"] == 200
        assert res["data"]["security_headers"]["X-Content-Type-Options"]["present"] is True
        assert any("Missing HTTP security headers" in f["title"] for f in res["findings"])


def test_tech_detector_mocked() -> None:
    fake_resp = MagicMock()
    fake_resp.url = "https://example.com/"
    fake_resp.headers = {"Server": "cloudflare", "X-Powered-By": "PHP/8.2", "CF-Ray": "123"}
    fake_resp.text = (
        '<html><head><meta name="generator" content="WordPress 6.5"></head>'
        '<body><script src="/wp-includes/js/jquery/jquery.min.js"></script></body></html>'
    )
    with patch("modules.tech_detector.requests.get", return_value=fake_resp):
        res = detect_technologies("example.com")
        assert res["status"] == "ok"
        assert "Cloudflare" in res["data"]["cdns"]
        assert "WordPress" in res["data"]["cms"]
        assert "jQuery" in res["data"]["js_libraries"]
        assert "PHP" in res["data"]["languages"]


# --- SSL Analyzer Tests ---


def test_ssl_analyzer_error_graceful() -> None:
    with patch("modules.ssl_analyzer.socket.create_connection", side_effect=OSError("refused")):
        res = analyze_ssl("example.com")
        assert res["status"] == "error"
        assert len(res["errors"]) == 1


# --- Email & URL Analyzer Tests ---


def test_email_intel_invalid_email() -> None:
    res = analyze_email_domain("not-an-email@invalid")
    assert res["status"] == "error"


def test_url_analyzer_phishing_indicators() -> None:
    res = analyze_url(
        "http://192.168.1.50/login/verify?token=123",
        follow_redirects=False,
    )
    assert res["status"] == "ok"
    assert res["data"]["domain"] == "192.168.1.50"
    assert len(res["data"]["indicators"]) >= 3
    assert "token" in res["data"]["query_params"]


# --- Reporter & Full Recon Tests ---


def test_report_generation(tmp_path: Path) -> None:
    sample_modules = {
        "http_analyzer": {
            "status": "ok",
            "data": {"status_code": 200},
            "findings": [
                {
                    "severity": "medium",
                    "title": "Missing HTTP security headers",
                    "detail": "CSP missing",
                }
            ],
        }
    }
    assert calculate_overall_risk(sample_modules["http_analyzer"]["findings"]) == "MEDIUM"
    paths = generate_reports("example.com", sample_modules, formats=["json", "txt", "html"], output_dir=tmp_path)
    assert Path(paths["json"]).exists()
    assert Path(paths["txt"]).exists()
    assert Path(paths["html"]).exists()
    parsed = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert parsed["overall_risk"] == "MEDIUM"


def test_full_recon_fault_tolerant(tmp_path: Path) -> None:
    with patch("core.scanner.analyze_ip", side_effect=RuntimeError("boom")), patch(
        "core.scanner.analyze_domain",
        return_value={"status": "ok", "data": {}, "findings": [], "errors": []},
    ), patch(
        "core.scanner.lookup_dns",
        return_value={"status": "ok", "data": {"records": {}}, "findings": [], "errors": []},
    ), patch(
        "core.scanner.enumerate_subdomains",
        return_value={"status": "ok", "data": {}, "findings": [], "errors": []},
    ), patch(
        "core.scanner.analyze_http",
        return_value={"status": "ok", "data": {"security_headers": {}}, "findings": [], "errors": []},
    ), patch(
        "core.scanner.detect_technologies",
        return_value={"status": "ok", "data": {}, "findings": [], "errors": []},
    ), patch(
        "core.scanner.analyze_ssl",
        return_value={"status": "ok", "data": {}, "findings": [], "errors": []},
    ), patch(
        "core.reporter.REPORTS_DIR", tmp_path
    ):
        out = run_full_recon("example.com")
        assert out["status"] == "ok"
        assert out["modules"]["ip_intel"]["status"] == "error"
        assert out["modules"]["domain_intel"]["status"] == "ok"
