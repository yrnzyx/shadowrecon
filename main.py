"""ShadowRecon OSINT Toolkit - Main CLI & Interactive Terminal Interface."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List

from colorama import init as colorama_init
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.prompt import Confirm, Prompt
from rich.table import Table

from config import DEFAULT_CONFIG
from core.reporter import generate_reports
from core.scanner import run_full_recon
from modules.dns_lookup import lookup_dns
from modules.domain_intel import analyze_domain
from modules.email_intel import analyze_email_domain
from modules.http_analyzer import analyze_http
from modules.ip_intel import analyze_ip
from modules.port_scanner import scan_ports
from modules.ssl_analyzer import analyze_ssl
from modules.subdomain import enumerate_subdomains
from modules.tech_detector import detect_technologies
from modules.url_analyzer import analyze_url

colorama_init(autoreset=True)
console = Console()

BANNER = """[bold cyan]
╔══════════════════════════════════════════╗
║          SHADOWRECON OSINT               ║
║       ADVANCED RECON TOOLKIT             ║
╚══════════════════════════════════════════╝
[/bold cyan][dim]Authorized OSINT & Defensive Security Analysis Only[/dim]"""


def show_menu() -> None:
    """Render main interactive menu using Rich."""
    console.print(BANNER)
    table = Table(box=box.ROUNDED, show_header=False, border_style="cyan")
    table.add_column("Option", style="bold yellow", width=6)
    table.add_column("Module", style="white")

    options = [
        ("[1]", "IP Intelligence"),
        ("[2]", "Domain Intelligence"),
        ("[3]", "DNS Lookup"),
        ("[4]", "Subdomain Enumeration"),
        ("[5]", "Port Scanner"),
        ("[6]", "HTTP Analyzer"),
        ("[7]", "Technology Detection"),
        ("[8]", "SSL/TLS Analyzer"),
        ("[9]", "Email Domain Intelligence"),
        ("[10]", "URL Analyzer"),
        ("[11]", "Full Reconnaissance"),
        ("[12]", "Generate Report"),
        ("[0]", "Exit"),
    ]
    for opt, label in options:
        table.add_row(opt, label)
    console.print(table)


def display_result(result: Dict[str, Any]) -> None:
    """Pretty-print module output, findings, and errors."""
    module_name = result.get("module", "result").upper()
    status = result.get("status", "unknown")
    color = "green" if status == "ok" else ("yellow" if status == "skipped" else "red")

    console.print(
        Panel(
            f"[bold]Target:[/bold] {result.get('target', '-')}\n"
            f"[bold]Status:[/bold] [{color}]{status}[/{color}]",
            title=f"[bold cyan]{module_name}[/bold cyan]",
            border_style="cyan",
        )
    )

    data = result.get("data", {})
    if data:
        console.print_json(json.dumps(data, default=str))

    findings = result.get("findings", [])
    if findings:
        f_table = Table(title="Findings", box=box.SIMPLE, border_style="yellow")
        f_table.add_column("Severity", style="bold")
        f_table.add_column("Title")
        f_table.add_column("Detail")
        for f in findings:
            sev = f.get("severity", "info").upper()
            f_table.add_row(sev, f.get("title", ""), f.get("detail", ""))
        console.print(f_table)

    for err in result.get("errors", []):
        console.print(f"[bold red][!][/bold red] {err}")


def run_interactive_full_recon(session_results: Dict[str, Any]) -> str | None:
    """Run 10-step Full Reconnaissance with Rich progress bar."""
    target = Prompt.ask("[bold cyan]Masukkan target (domain/IP/URL)[/bold cyan]").strip()
    if not target:
        console.print("[red]Target tidak boleh kosong.[/red]")
        return None

    step_status: List[str] = []
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        console=console,
    ) as progress:
        task = progress.add_task("Menjalankan Full Reconnaissance...", total=10)

        def on_step(step_name: str, status: str) -> None:
            progress.update(task, description=f"{step_name} [{status}]")
            if status in {"ok", "done", "skipped", "error", "failed"}:
                step_status.append(f"{step_name}: {status}")
                progress.advance(task, 1)

        recon_out = run_full_recon(target, config=DEFAULT_CONFIG, on_step=on_step)

    if recon_out.get("status") == "error":
        for err in recon_out.get("errors", []):
            console.print(f"[red][!] {err}[/red]")
        return None

    session_results.update(recon_out.get("modules", {}))
    console.print("[bold green]Full Reconnaissance selesai.[/bold green]")
    for line in step_status:
        console.print(f"  - {line}")

    reports = recon_out.get("reports", {})
    if reports:
        console.print("\n[bold cyan]Laporan otomatis dibuat:[/bold cyan]")
        for fmt, path in reports.items():
            console.print(f"  [{fmt.upper()}] {path}")
    return recon_out.get("target")


def interactive_loop() -> None:
    """Run main interactive CLI loop."""
    session_results: Dict[str, Any] = {}
    last_target: str = "session_target"

    while True:
        show_menu()
        choice = Prompt.ask("[bold yellow]Pilih menu[/bold yellow]", default="0").strip()

        if choice == "0":
            console.print("[cyan]Keluar dari ShadowRecon OSINT.[/cyan]")
            break

        if choice == "1":
            target = Prompt.ask("Masukkan IP atau hostname").strip()
            res = analyze_ip(target)
            session_results["ip_intel"] = res
            last_target = target
            display_result(res)

        elif choice == "2":
            target = Prompt.ask("Masukkan domain").strip()
            res = analyze_domain(target)
            session_results["domain_intel"] = res
            last_target = target
            display_result(res)

        elif choice == "3":
            target = Prompt.ask("Masukkan domain atau IP").strip()
            res = lookup_dns(target)
            session_results["dns_lookup"] = res
            last_target = target
            display_result(res)

        elif choice == "4":
            target = Prompt.ask("Masukkan domain").strip()
            res = enumerate_subdomains(target)
            session_results["subdomain"] = res
            last_target = target
            display_result(res)

        elif choice == "5":
            target = Prompt.ask("Masukkan IP atau domain yang diizinkan").strip()
            authorized = Confirm.ask(
                "Konfirmasi Anda memiliki izin resmi untuk memindai target ini?",
                default=False,
            )
            ports_raw = Prompt.ask(
                "Port spesifik (pisahkan koma, kosongkan untuk port umum)",
                default="",
            ).strip()
            custom_ports = None
            if ports_raw:
                try:
                    custom_ports = [int(p.strip()) for p in ports_raw.split(",") if p.strip()]
                except ValueError:
                    console.print("[red]Format port tidak valid.[/red]")
                    continue
            res = scan_ports(target, ports=custom_ports, authorized=authorized)
            session_results["port_scanner"] = res
            last_target = target
            display_result(res)

        elif choice == "6":
            target = Prompt.ask("Masukkan URL atau domain").strip()
            res = analyze_http(target)
            session_results["http_analyzer"] = res
            last_target = target
            display_result(res)

        elif choice == "7":
            target = Prompt.ask("Masukkan URL atau domain").strip()
            res = detect_technologies(target)
            session_results["tech_detector"] = res
            last_target = target
            display_result(res)

        elif choice == "8":
            target = Prompt.ask("Masukkan domain atau host").strip()
            res = analyze_ssl(target)
            session_results["ssl_analyzer"] = res
            last_target = target
            display_result(res)

        elif choice == "9":
            target = Prompt.ask("Masukkan alamat email atau domain").strip()
            res = analyze_email_domain(target)
            session_results["email_intel"] = res
            last_target = target
            display_result(res)

        elif choice == "10":
            target = Prompt.ask("Masukkan URL").strip()
            res = analyze_url(target)
            session_results["url_analyzer"] = res
            last_target = target
            display_result(res)

        elif choice == "11":
            t = run_interactive_full_recon(session_results)
            if t:
                last_target = t

        elif choice == "12":
            if not session_results:
                console.print("[yellow]Belum ada hasil modul di sesi ini.[/yellow]")
                continue
            fmt = Prompt.ask(
                "Format laporan (json/txt/html/all)",
                default="all",
            ).strip().lower()
            formats = ["json", "txt", "html"] if fmt == "all" else [fmt]
            paths = generate_reports(last_target, session_results, formats=formats)
            console.print("[bold green]Laporan berhasil dibuat:[/bold green]")
            for k, p in paths.items():
                console.print(f"  [{k.upper()}] {p}")
        else:
            console.print("[red]Pilihan tidak valid.[/red]")

        console.print()


def parse_args(argv: List[str] | None = None) -> argparse.Namespace:
    """Parse optional CLI arguments for non-interactive execution."""
    parser = argparse.ArgumentParser(
        prog="shadowrecon",
        description="ShadowRecon OSINT Toolkit (Authorized Recon & Security Analysis)",
    )
    parser.add_argument("-t", "--target", help="Target domain, IP, URL, or email")
    parser.add_argument(
        "--full-recon",
        action="store_true",
        help="Run 10-step Full Reconnaissance on target",
    )
    parser.add_argument(
        "--module",
        choices=[
            "ip",
            "domain",
            "dns",
            "subdomain",
            "http",
            "tech",
            "ssl",
            "email",
            "url",
        ],
        help="Run a single OSINT module",
    )
    return parser.parse_args(argv)


def main(argv: List[str] | None = None) -> int:
    """Entry point."""
    args = parse_args(argv)

    if args.target and args.full_recon:
        out = run_full_recon(args.target)
        console.print_json(json.dumps(out, default=str))
        return 0 if out.get("status") == "ok" else 1

    if args.target and args.module:
        dispatch = {
            "ip": analyze_ip,
            "domain": analyze_domain,
            "dns": lookup_dns,
            "subdomain": enumerate_subdomains,
            "http": analyze_http,
            "tech": detect_technologies,
            "ssl": analyze_ssl,
            "email": analyze_email_domain,
            "url": analyze_url,
        }
        res = dispatch[args.module](args.target)
        display_result(res)
        return 0 if res.get("status") == "ok" else 1

    interactive_loop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
