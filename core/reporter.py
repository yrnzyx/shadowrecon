"""Report Generator (JSON, TXT, HTML with Jinja2) for ShadowRecon OSINT."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from jinja2 import Template

from config import REPORTS_DIR

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ShadowRecon OSINT Report - {{ target }}</title>
  <style>
    body { font-family: Segoe UI, Roboto, Arial, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }
    .container { max-width: 1100px; margin: 0 auto; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 20px; margin-bottom: 20px; }
    h1, h2, h3 { color: #38bdf8; margin-top: 0; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 4px; font-weight: bold; font-size: 0.85rem; }
    .risk-high { background: #dc2626; color: #fff; }
    .risk-medium { background: #d97706; color: #fff; }
    .risk-low { background: #0284c7; color: #fff; }
    .risk-info { background: #475569; color: #fff; }
    pre { background: #020617; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 0.85rem; color: #cbd5e1; }
    ul { padding-left: 20px; }
    li { margin-bottom: 6px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="card">
      <h1>ShadowRecon OSINT - Security &amp; Recon Report</h1>
      <p><strong>Target:</strong> {{ target }}</p>
      <p><strong>Generated (UTC):</strong> {{ timestamp }}</p>
      <p><strong>Overall Risk Level:</strong>
        <span class="badge risk-{{ overall_risk | lower }}">{{ overall_risk }}</span>
      </p>
    </div>

    <div class="card">
      <h2>Findings ({{ findings | length }})</h2>
      {% if findings %}
      <ul>
        {% for f in findings %}
        <li>
          <span class="badge risk-{{ f.severity | lower }}">{{ f.severity | upper }}</span>
          <strong>{{ f.title }}</strong> &mdash; {{ f.detail }}
        </li>
        {% endfor %}
      </ul>
      {% else %}
      <p>Tidak ada temuan signifikan yang terdeteksi.</p>
      {% endif %}
    </div>

    <div class="card">
      <h2>Security Recommendations</h2>
      <ul>
        {% for rec in recommendations %}
        <li>{{ rec }}</li>
        {% endfor %}
      </ul>
    </div>

    <div class="card">
      <h2>Module Results</h2>
      {% for mod_name, mod_data in modules.items() %}
      <h3>{{ mod_name }}</h3>
      <pre>{{ mod_data | tojson(indent=2) }}</pre>
      {% endfor %}
    </div>
  </div>
</body>
</html>
"""


def calculate_overall_risk(findings: List[Dict[str, str]]) -> str:
    """Determine overall risk rating from aggregated findings."""
    severities = {f.get("severity", "info").lower() for f in findings}
    if "critical" in severities or "high" in severities:
        return "HIGH"
    if "medium" in severities:
        return "MEDIUM"
    if "low" in severities:
        return "LOW"
    return "INFO"


def build_recommendations(findings: List[Dict[str, str]]) -> List[str]:
    """Generate actionable defensive recommendations based on findings."""
    recs: List[str] = []
    titles = " ".join(f.get("title", "").lower() for f in findings)

    if "security headers" in titles:
        recs.append(
            "Terapkan HTTP security headers standar: HSTS, Content-Security-Policy, X-Frame-Options, dan X-Content-Type-Options."
        )
    if "cookie" in titles:
        recs.append("Aktifkan flag Secure, HttpOnly, dan SameSite pada seluruh session cookies.")
    if "ssl" in titles or "tls" in titles:
        recs.append("Perbarui sertifikat SSL/TLS dan nonaktifkan protokol TLSv1.0/TLSv1.1.")
    if "spf" in titles or "dmarc" in titles:
        recs.append("Konfigurasikan DNS SPF, DKIM, dan DMARC untuk mencegah email spoofing.")
    if "port open" in titles:
        recs.append("Batasi akses port layanan sensitif menggunakan firewall atau VPN.")
    if "suspicious url" in titles:
        recs.append("Verifikasi keaslian URL dan hindari memasukkan kredensial pada domain mencurigakan.")

    if not recs:
        recs.append("Pertahankan pemantauan berkala dan patch keamanan secara rutin.")
    return recs


def build_report_payload(
    target: str,
    module_results: Dict[str, Any],
) -> Dict[str, Any]:
    """Assemble normalized report dictionary."""
    all_findings: List[Dict[str, str]] = []
    for mod_res in module_results.values():
        if isinstance(mod_res, dict):
            all_findings.extend(mod_res.get("findings", []))

    overall_risk = calculate_overall_risk(all_findings)
    recommendations = build_recommendations(all_findings)

    return {
        "tool": "ShadowRecon OSINT",
        "target": target,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "overall_risk": overall_risk,
        "findings": all_findings,
        "recommendations": recommendations,
        "modules": module_results,
    }


def generate_reports(
    target: str,
    module_results: Dict[str, Any],
    formats: List[str] | None = None,
    output_dir: Path = REPORTS_DIR,
) -> Dict[str, str]:
    """Write JSON, TXT, and/or HTML reports to disk and return file paths."""
    output_dir.mkdir(parents=True, exist_ok=True)
    selected = [fmt.lower() for fmt in (formats or ["json", "txt", "html"])]
    payload = build_report_payload(target, module_results)

    safe_target = "".join(c if c.isalnum() or c in ".-_" else "_" for c in target)
    ts_slug = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    base_name = f"shadowrecon_{safe_target}_{ts_slug}"

    generated: Dict[str, str] = {}

    if "json" in selected:
        json_path = output_dir / f"{base_name}.json"
        json_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        generated["json"] = str(json_path)

    if "txt" in selected:
        txt_path = output_dir / f"{base_name}.txt"
        lines = [
            "============================================================",
            "SHADOWRECON OSINT - RECONNAISSANCE & SECURITY REPORT",
            "============================================================",
            f"Target       : {payload['target']}",
            f"Timestamp    : {payload['timestamp']}",
            f"Overall Risk : {payload['overall_risk']}",
            "",
            f"--- FINDINGS ({len(payload['findings'])}) ---",
        ]
        if payload["findings"]:
            for idx, f in enumerate(payload["findings"], 1):
                lines.append(
                    f"{idx}. [{f.get('severity', 'info').upper()}] {f.get('title')} - {f.get('detail')}"
                )
        else:
            lines.append("Tidak ada temuan signifikan.")

        lines.append("")
        lines.append("--- RECOMMENDATIONS ---")
        for idx, rec in enumerate(payload["recommendations"], 1):
            lines.append(f"{idx}. {rec}")

        lines.append("")
        lines.append("--- MODULE SUMMARIES ---")
        for mod_name, mod_res in payload["modules"].items():
            lines.append(f"\n[{mod_name}] status={mod_res.get('status', 'unknown')}")
            lines.append(json.dumps(mod_res.get("data", {}), indent=2, default=str))

        txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        generated["txt"] = str(txt_path)

    if "html" in selected:
        html_path = output_dir / f"{base_name}.html"
        template = Template(HTML_TEMPLATE)
        rendered = template.render(**payload)
        html_path.write_text(rendered, encoding="utf-8")
        generated["html"] = str(html_path)

    return generated
