"""
DAST-Agent — Production Multi-Agent DAST Security Scanner
Rich CLI Entry Point
"""
import argparse
import sys
import os
import time
import json
from pathlib import Path

# Ensure project root is in path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from core.models import ScanRequest, ScanTarget, ScanConfig, AuthConfig, Constraints, OutputConfig
from core.llm_provider import LLMProvider
from core.agents.coordinator import DASTCoordinator
from core.report_generator import ReportGenerator
from core.constants import REPORTS_DIR


BANNER = """[bold bright_cyan]
  ╔═════════════════════════════════════════════════════════════╗
  ║          ⚡ DAST-Agent v1.0 — Multi-Agent DAST ⚡          ║
  ║       Production-Grade Dynamic Security Testing System      ║
  ║          Autonomous • Intelligent • Adaptive                ║
  ╚═════════════════════════════════════════════════════════════╝
[/bold bright_cyan]"""

BANNER_PLAIN = """
  ╔═════════════════════════════════════════════════════════════╗
  ║          ⚡ DAST-Agent v1.0 — Multi-Agent DAST ⚡          ║
  ║       Production-Grade Dynamic Security Testing System      ║
  ╚═════════════════════════════════════════════════════════════╝
"""


def get_console():
    try:
        from rich.console import Console
        return Console()
    except ImportError:
        return None


def print_scan_config(console, scan_request: ScanRequest, llm_display: str):
    """Print scan configuration panel."""
    from rich.panel import Panel
    from rich.table import Table

    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Key", style="bold cyan")
    table.add_column("Value", style="white")

    table.add_row("🎯 Target", scan_request.target.base_url)
    table.add_row("📡 Scan Type", scan_request.scan_config.scan_type.upper())
    table.add_row("🔍 Crawl Depth", str(scan_request.scan_config.depth))
    table.add_row("⚡ Max RPS", str(scan_request.scan_config.max_requests_per_second))
    table.add_row("🔐 Auth Type", scan_request.auth.type)
    table.add_row("🛡️ Safe Mode", "✅ ON" if scan_request.constraints.safe_mode else "❌ OFF")
    table.add_row("🤖 LLM", llm_display)

    if scan_request.target.repo_url:
        table.add_row("📦 Repo", scan_request.target.repo_url)

    modules = scan_request.attack_modules or ["auto-detect"]
    table.add_row("⚔️ Modules", ", ".join(modules))
    table.add_row("📄 Report", ", ".join(scan_request.output.report_format))

    console.print(Panel(table, title="[bold]Scan Configuration[/bold]", border_style="cyan"))


def print_results_summary(console, scan_result, report_paths: dict):
    """Print scan results summary."""
    from rich.panel import Panel
    from rich.table import Table
    from rich import box

    confirmed = scan_result.get_confirmed()

    # Severity table
    sev_table = Table(title="Finding Severity Breakdown", box=box.ROUNDED, show_lines=True)
    sev_table.add_column("Severity", style="bold")
    sev_table.add_column("Count", justify="center")

    severity_styles = {
        "CRITICAL": "bright_red", "HIGH": "red",
        "MEDIUM": "yellow", "LOW": "blue", "INFO": "dim",
    }
    for sev, count in scan_result.severity_counts.items():
        style = severity_styles.get(sev, "white")
        sev_table.add_row(f"[{style}]{sev}[/{style}]", str(count))

    console.print(sev_table)
    console.print()

    # Risk score
    risk = scan_result.risk_score
    if risk >= 9:
        risk_color = "bright_red"
    elif risk >= 7:
        risk_color = "red"
    elif risk >= 4:
        risk_color = "yellow"
    else:
        risk_color = "green"

    console.print(f"  📊 Risk Score: [{risk_color}][bold]{risk:.1f}/10[/bold][/{risk_color}]")
    console.print(f"  ⏱️ Duration: [bold]{scan_result.duration:.1f}s[/bold]")
    console.print(f"  🔍 Total Requests: [bold]{scan_result.total_requests}[/bold]")
    console.print(f"  📡 Endpoints Found: [bold]{len(scan_result.endpoints_discovered)}[/bold]")
    console.print(f"  🛡️ Confirmed Findings: [bold]{len(confirmed)}[/bold]")
    console.print()

    # Top findings
    if confirmed:
        console.print("[bold]Top Findings:[/bold]")
        for f in confirmed[:10]:
            console.print(f"  {f.severity_badge()} {f.title}")
            console.print(f"    [dim]→ {f.url}[/dim]")
        if len(confirmed) > 10:
            console.print(f"  [dim]... and {len(confirmed) - 10} more[/dim]")
        console.print()

    # Report paths
    if report_paths:
        console.print("[bold]Reports Generated:[/bold]")
        for fmt, path in report_paths.items():
            console.print(f"  📄 {fmt.upper()}: [link=file://{path}]{path}[/link]")
        console.print()


def main():
    parser = argparse.ArgumentParser(
        description="DAST-Agent — Production Multi-Agent DAST Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --url https://example.com
  python main.py --url https://api.example.com --scan-type full --modules xss sqli
  python main.py --url https://app.example.com --repo https://github.com/org/repo
  python main.py --url https://app.example.com --auth-type bearer --token "eyJ..."
  python main.py --config scan_config.json
  python main.py --api  (start API server)
        """,
    )

    # Target
    parser.add_argument("--url", "-u", help="Target URL to scan")
    parser.add_argument("--repo", "-r", help="Git repository URL for code context")
    parser.add_argument("--config", "-c", help="JSON config file with full ScanRequest")

    # Scan options
    parser.add_argument("--scan-type", "-s", choices=["light", "standard", "full"],
                        default="standard", help="Scan intensity (default: standard)")
    parser.add_argument("--depth", "-d", type=int, default=3, help="Crawl depth (default: 3)")
    parser.add_argument("--max-rps", type=int, default=10, help="Max requests/second (default: 10)")
    parser.add_argument("--timeout", "-t", type=int, default=300, help="Per-request timeout (default: 300)")

    # Attack modules
    parser.add_argument("--modules", "-m", nargs="+", default=[],
                        choices=["xss", "sqli", "ssrf", "idor", "csrf", "auth_bypass"],
                        help="Attack modules (default: auto-detect)")

    # Auth
    parser.add_argument("--auth-type", choices=["none", "cookie", "bearer", "api_key", "basic"],
                        default="none", help="Authentication type")
    parser.add_argument("--token", help="Session/bearer token")
    parser.add_argument("--username", help="Login username")
    parser.add_argument("--password", help="Login password")

    # LLM
    parser.add_argument("--llm", choices=["ollama", "openai", "gemini"], help="LLM provider")
    parser.add_argument("--model", help="LLM model name")
    parser.add_argument("--gemini-key", help="Gemini API key")
    parser.add_argument("--openai-key", help="OpenAI API key")

    # Safety
    parser.add_argument("--no-safe-mode", action="store_true", help="Disable safe mode (DANGEROUS)")
    parser.add_argument("--max-duration", type=int, default=1800, help="Max scan duration (default: 1800s)")

    # Output
    parser.add_argument("--report", nargs="+", default=["json"],
                        choices=["json", "pdf", "sarif", "html"],
                        help="Report format (default: json). SARIF for CI/CD, HTML for viewing")
    parser.add_argument("--severity", choices=["critical", "high", "medium", "low", "info"],
                        default="medium", help="Min severity threshold (default: medium)")
    parser.add_argument("--json-output", action="store_true", help="Output results as JSON to stdout")

    # API mode
    parser.add_argument("--api", action="store_true", help="Start API server")
    parser.add_argument("--port", type=int, default=8000, help="API server port")

    args = parser.parse_args()

    console = get_console()

    # API mode
    if args.api:
        if console:
            console.print(BANNER)
            console.print(f"[bold green]Starting DAST-Agent API server on port {args.port}...[/bold green]")
        import uvicorn
        uvicorn.run("api.server:app", host="0.0.0.0", port=args.port, reload=False)
        return

    # Validate target
    if not args.url and not args.config:
        if console:
            console.print(BANNER)
            console.print("[red]Error: --url or --config is required[/red]")
        else:
            print(BANNER_PLAIN)
            print("Error: --url or --config is required")
        parser.print_help()
        sys.exit(1)

    # Build scan request
    if args.config:
        with open(args.config) as f:
            config_data = json.load(f)
        scan_request = ScanRequest(**config_data)
    else:
        scan_request = ScanRequest(
            target=ScanTarget(
                base_url=args.url,
                repo_url=args.repo,
            ),
            scan_config=ScanConfig(
                scan_type=args.scan_type,
                depth=args.depth,
                max_requests_per_second=args.max_rps,
                timeout=args.timeout,
            ),
            auth=AuthConfig(
                type=args.auth_type,
                session_token=args.token or "",
                credentials={"username": args.username, "password": args.password}
                if args.username else {},
            ),
            attack_modules=args.modules,
            constraints=Constraints(
                safe_mode=not args.no_safe_mode,
                max_scan_duration=args.max_duration,
            ),
            output=OutputConfig(
                report_format=args.report,
                severity_threshold=args.severity,
            ),
        )

    # Create LLM provider
    from dotenv import load_dotenv
    load_dotenv()

    llm = LLMProvider(
        model=args.model,
        gemini_key=args.gemini_key or os.getenv("GEMINI_API_KEY"),
        openai_key=args.openai_key or os.getenv("OPENAI_API_KEY"),
        openai_base_url=os.getenv("OPENAI_BASE_URL"),
        llm_provider=args.llm or os.getenv("LLM_PROVIDER"),
    )

    # Print banner and config
    if console and not args.json_output:
        console.print(BANNER)
        print_scan_config(console, scan_request, llm.llm_provider_display)
        console.print()

    # Run scan
    coordinator = DASTCoordinator(llm=llm, scan_request=scan_request)

    try:
        if args.scan_type == "light":
            result = coordinator.execute_quick_scan(console=console if not args.json_output else None)
        else:
            result = coordinator.execute_full_scan(console=console if not args.json_output else None)
    except KeyboardInterrupt:
        if console:
            console.print("\n[yellow]⚠️ Scan interrupted by user[/yellow]")
        coordinator.scan_result.status = "cancelled"
        result = coordinator.scan_result
    except Exception as e:
        if console:
            console.print(f"\n[red]❌ Scan failed: {e}[/red]")
        coordinator.scan_result.status = "failed"
        coordinator.scan_result.errors.append(str(e))
        result = coordinator.scan_result

    # Generate reports
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    reporter = ReportGenerator(result)
    report_paths = reporter.generate(formats=scan_request.output.report_format)

    # Output
    if args.json_output:
        print(result.to_json())
    elif console:
        console.rule("[bold bright_white]Scan Results[/bold bright_white]")
        print_results_summary(console, result, report_paths)

        # Token stats
        stats = llm.get_token_stats()
        console.print(f"  🤖 LLM: {stats['backend']}/{stats['model']} — "
                      f"{stats['total_tokens']:,} tokens, {stats['total_calls']} calls")
        console.print()
    else:
        print(result.to_json())


if __name__ == "__main__":
    main()
