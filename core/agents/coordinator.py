"""
DAST Coordinator Agent — orchestrates the entire multi-agent scan pipeline.
Agentic Pipeline: Browser Crawl → Interactive Login → Observe-Decide-Act Loop → Report
"""
import logging
import time
import asyncio
from typing import Optional
from urllib.parse import urlparse

from .base_agent import BaseAgent, SharedMemory
from .recon_agent import ReconAgent
from .planner_agent import PlannerAgent
from .scanner_agent import ScannerAgent
from .exploit_agent import ExploitAgent
from .analyzer_agent import AnalyzerAgent
from ..llm_provider import LLMProvider
from ..models import ScanResult, ScanRequest
from ..constants import SKILLS_DIR
from ..scope_enforcer import ScopeEnforcer


class DASTCoordinator(BaseAgent):
    name = "coordinator"
    role = "DAST Scan Coordinator"
    description = (
        "You orchestrate the entire DAST security scan. "
        "You delegate work to specialized agents, manage the pipeline, and compile final results."
    )

    def __init__(self, llm: LLMProvider, scan_request: ScanRequest, skills_dir=None):
        self.shared_memory = SharedMemory()
        super().__init__(llm, self.shared_memory, skills_dir or SKILLS_DIR)

        self.scan_request = scan_request
        self.scan_result = ScanResult(
            target_url=scan_request.target.base_url,
            scan_request=scan_request.model_dump(),
        )

        # Create scope enforcer from target domain
        parsed = urlparse(scan_request.target.base_url)
        allowed = [parsed.hostname] if parsed.hostname else []
        max_rps = scan_request.scan_config.max_requests_per_second if hasattr(scan_request.scan_config, 'max_requests_per_second') else 10
        self.scope_enforcer = ScopeEnforcer(
            allowed_domains=allowed,
            max_rps=float(max_rps),
            include_subdomains=True,
        )

        # Initialize all agents with shared memory + scope enforcer where needed
        self.recon = ReconAgent(llm, self.shared_memory, self.skills_dir)
        self.planner = PlannerAgent(llm, self.shared_memory, self.skills_dir)
        self.scanner = ScannerAgent(llm, self.shared_memory, self.skills_dir, scope_enforcer=self.scope_enforcer)
        self.exploiter = ExploitAgent(llm, self.shared_memory, self.skills_dir, scope_enforcer=self.scope_enforcer)
        self.analyzer = AnalyzerAgent(llm, self.shared_memory, self.skills_dir)

        # Browser crawl results
        self._browser_result = None
        self._auth_cookies = {}
        self._auth_headers = {}

    def execute_full_scan(self, console=None) -> ScanResult:
        """
        Execute the agentic DAST pipeline:
        Phase 1: Reconnaissance (crawl + repo + schema)
        Phase 1.5: Browser Crawl (Playwright JS rendering)
        Phase 1.6: Interactive Login (if login forms found)
        Phase 2: Attack Strategy Planning
        Phase 3: Active Scanning (attack module execution)
        Phase 4: Exploit Verification (confirm findings)
        Phase 5: Analysis (dedup + FP filter + correlation)
        Phase 6: Report Compilation
        """
        self.think("Initializing agentic DAST pipeline...")
        self.scan_result.status = "running"

        # ═══════════════════════════════════════════
        # PHASE 1: RECONNAISSANCE (httpx-based)
        # ═══════════════════════════════════════════
        if console:
            console.rule("[bold bright_cyan]Phase 1: Reconnaissance & Intelligence Gathering[/bold bright_cyan]")

        recon_results = self.recon.execute(
            self.scan_result,
            scan_request=self.scan_request,
            console=console,
        )

        if console:
            console.print(f"\n  [green]✓[/green] Endpoints Discovered: "
                          f"[bold]{recon_results['endpoints_found']}[/bold]")
            console.print(f"  [green]✓[/green] Forms Found: "
                          f"[bold]{recon_results['forms_found']}[/bold]")
            console.print(f"  [green]✓[/green] Tech Stack: "
                          f"[bold]{', '.join(recon_results['tech_stack']) or 'Unknown'}[/bold]")
            console.print(f"  [green]✓[/green] Auth Type: "
                          f"[bold]{recon_results['auth_type']}[/bold]\n")

        # ── Fix 3: Surface repo secrets as HIGH findings ──
        if self.recon.repo_profile and self.recon.repo_profile.secrets_found:
            from ..models import Finding, Severity, FindingSource
            for secret in self.recon.repo_profile.secrets_found:
                finding = Finding(
                    title=f"Hardcoded Secret — {secret['type']}",
                    description=(
                        f"A hardcoded {secret['type']} was found in the repository "
                        f"at {secret['file']}:{secret['line']}. Hardcoded credentials "
                        f"and API keys can be extracted by attackers with repo access."
                    ),
                    severity=Severity.HIGH,
                    source=FindingSource.TOOL_CUSTOM,
                    url=self.scan_request.target.base_url,
                    endpoint=secret['file'],
                    evidence=f"Found in {secret['file']} line {secret['line']}",
                    cwe_id="CWE-798",
                    owasp_category="A07:2021 Auth Failures",
                    confidence=0.9,
                )
                self.scan_result.add_finding(finding)
            if console:
                console.print(f"  [yellow]⚠[/yellow] Repo secrets found: "
                              f"[bold]{len(self.recon.repo_profile.secrets_found)}[/bold] "
                              f"(added as HIGH findings)\n")

        # ═══════════════════════════════════════════
        # PHASE 1.5: BROWSER CRAWL (Playwright)
        # ═══════════════════════════════════════════
        browser_success = self._run_browser_crawl(console)

        # ═══════════════════════════════════════════
        # PHASE 1.7: AUTO REPO ANALYSIS
        # ═══════════════════════════════════════════
        # If user didn't provide --repo, try to auto-detect from the site
        if not self.scan_request.target.repo_url and browser_success:
            self._auto_detect_and_analyze_repo(console)
        elif self.scan_request.target.repo_url and not self.recon.repo_profile:
            # User provided repo but recon didn't analyze it — run now
            self._analyze_repo(self.scan_request.target.repo_url, console)

        # ═══════════════════════════════════════════
        # PHASE 1.8: PER-ENDPOINT AUTH CHECK
        # ═══════════════════════════════════════════
        self._check_endpoint_auth(console)

        # ═══════════════════════════════════════════
        # PHASE 1.6: INTERACTIVE LOGIN
        # ═══════════════════════════════════════════
        if browser_success and self._browser_result and self._browser_result.login_forms:
            self._run_interactive_login(console)

        # ═══════════════════════════════════════════
        # PHASE 2: ATTACK PLANNING
        # ═══════════════════════════════════════════
        if console:
            console.rule("[bold bright_yellow]Phase 2: Attack Strategy Planning[/bold bright_yellow]")

        plan_results = self.planner.execute(
            self.scan_result,
            scan_request=self.scan_request,
            unified_schema=self.recon.unified_schema,
            console=console,
        )

        if console:
            console.print(f"\n  [green]✓[/green] Modules Selected: "
                          f"[bold]{', '.join(plan_results['modules_selected'])}[/bold]")
            console.print(f"  [green]✓[/green] Endpoints Targeted: "
                          f"[bold]{plan_results['endpoints_targeted']}[/bold]")
            console.print(f"  [green]✓[/green] Total Attacks Planned: "
                          f"[bold]{plan_results['total_attacks']}[/bold]\n")

        # ═══════════════════════════════════════════
        # PHASE 3: ACTIVE SCANNING
        # ═══════════════════════════════════════════
        if console:
            console.rule("[bold bright_red]Phase 3: Active Scanning & Attack Execution[/bold bright_red]")

        # Inject auth session from browser login into scanner
        auth_session = self.recon.auth_session
        if self._auth_cookies or self._auth_headers:
            # Merge browser-acquired auth with existing session
            if not self.scan_request.headers:
                self.scan_request.headers = {}
            if self._auth_cookies:
                cookie_str = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
                self.scan_request.headers["Cookie"] = cookie_str
            self.scan_request.headers.update(self._auth_headers)

        scan_results = self.scanner.execute(
            self.scan_result,
            attack_plan=self.planner.attack_plan,
            scan_request=self.scan_request,
            auth_session=auth_session,
            console=console,
        )

        if console:
            console.print(f"\n  [green]✓[/green] Attacks Executed: "
                          f"[bold]{scan_results['attacks_executed']}[/bold]")
            console.print(f"  [green]✓[/green] Raw Findings: "
                          f"[bold]{scan_results['findings_raw']}[/bold]")

        # Log scope budget after scanning
        stats = self.scope_enforcer.get_stats()
        budget_msg = (f"Scope budget: {stats['requests_sent']} sent, "
                      f"{stats['requests_blocked_scope']} blocked (scope), "
                      f"{stats['requests_blocked_rate']} blocked (rate)")
        logging.info(budget_msg)
        if console:
            console.print(f"  [dim]→ {budget_msg}[/dim]\n")

        # ═══════════════════════════════════════════
        # PHASE 3.5: LLM-DRIVEN FOLLOW-UP TESTING
        # ═══════════════════════════════════════════
        if self.llm and self.scan_result.findings:
            self._run_llm_followup(console)

        # ═══════════════════════════════════════════
        # PHASE 4: EXPLOIT VERIFICATION
        # ═══════════════════════════════════════════
        if console:
            console.rule("[bold bright_magenta]Phase 4: Exploit Verification[/bold bright_magenta]")

        exploit_results = self.exploiter.execute(
            self.scan_result,
            console=console,
        )

        if console:
            console.print(f"\n  [green]✓[/green] Verified: "
                          f"[bold]{exploit_results['verified']}[/bold]")
            console.print(f"  [green]✓[/green] Upgraded: "
                          f"[bold]{exploit_results['upgraded']}[/bold]\n")

        # ═══════════════════════════════════════════
        # PHASE 5: ANALYSIS & VALIDATION
        # ═══════════════════════════════════════════
        if console:
            console.rule("[bold bright_green]Phase 5: Analysis & False Positive Filtering[/bold bright_green]")

        analysis_results = self.analyzer.execute(
            self.scan_result,
            console=console,
        )

        if console:
            console.print(f"\n  [green]✓[/green] Duplicates Removed: "
                          f"[bold]{analysis_results['duplicates_removed']}[/bold]")
            console.print(f"  [green]✓[/green] False Positives: "
                          f"[bold]{analysis_results['false_positives']}[/bold]")
            console.print(f"  [green]✓[/green] Final Findings: "
                          f"[bold]{analysis_results['final_count']}[/bold]\n")

        # ═══════════════════════════════════════════
        # PHASE 6: FINALIZE
        # ═══════════════════════════════════════════
        self.scan_result.scan_end = time.time()
        self.scan_result.status = "completed"

        # Store agent reasoning
        self.scan_result.agent_reasoning = {
            "recon": self.recon.get_reasoning_log(),
            "planner": self.planner.get_reasoning_log(),
            "scanner": self.scanner.get_reasoning_log(),
            "exploiter": self.exploiter.get_reasoning_log(),
            "analyzer": self.analyzer.get_reasoning_log(),
            "coordinator": self.get_reasoning_log(),
        }

        self.scan_result.recon_context = {
            "shared_memory": str(self.shared_memory.read_all()),
        }

        # Attach scope enforcer stats to final result
        final_stats = self.scope_enforcer.get_stats()
        self.scan_result.scope_stats = {
            "requests_sent": final_stats["requests_sent"],
            "blocked_scope": final_stats["requests_blocked_scope"],
            "blocked_rate": final_stats["requests_blocked_rate"],
            "blocked_ip": final_stats["requests_blocked_ip"],
        }

        # Cleanup scope enforcer
        self.scope_enforcer.close()

        return self.scan_result

    # ═══════════════════════════════════════════════════
    # BROWSER CRAWL — Playwright JS rendering
    # ═══════════════════════════════════════════════════

    def _run_browser_crawl(self, console=None) -> bool:
        """Run Playwright browser crawl to discover JS-rendered forms and endpoints."""
        if console:
            console.rule("[bold bright_blue]Phase 1.5: Browser Crawl (JavaScript Rendering)[/bold bright_blue]")
            console.print("  [dim]→ Launching headless browser for JS-rendered content...[/dim]")

        try:
            from ..intelligence.browser_crawler import BrowserCrawler

            base_url = self.scan_request.target.base_url
            crawler = BrowserCrawler(
                base_url=base_url,
                max_pages=50,
                timeout=15000,
                headers=self.scan_request.headers or {},
            )

            self._browser_result = crawler.crawl_sync()
            br = self._browser_result

            # Merge browser-discovered endpoints with existing ones
            existing_urls = {ep.url for ep in self.scan_result.endpoints_discovered}
            new_eps = 0
            for ep in br.endpoints:
                if ep.url not in existing_urls:
                    self.scan_result.endpoints_discovered.append(ep)
                    existing_urls.add(ep.url)
                    new_eps += 1

            # Also merge form endpoints
            for ep in crawler._form_endpoints:
                if ep.url not in existing_urls:
                    self.scan_result.endpoints_discovered.append(ep)
                    existing_urls.add(ep.url)
                    new_eps += 1

            # Update unified schema if available
            if self.recon.unified_schema:
                for ep in br.endpoints + crawler._form_endpoints:
                    if ep.url not in {e.url for e in self.recon.unified_schema.endpoints}:
                        self.recon.unified_schema.endpoints.append(ep)

            # Add API calls as endpoints
            api_new = 0
            for api in br.api_calls:
                if api["url"] not in existing_urls:
                    from ..models import EndpointInfo
                    api_ep = EndpointInfo(
                        url=api["url"],
                        path=api["path"],
                        method=api["method"],
                        parameters=api.get("parameters", []),
                        source="browser_network",
                    )
                    self.scan_result.endpoints_discovered.append(api_ep)
                    existing_urls.add(api["url"])
                    if self.recon.unified_schema:
                        self.recon.unified_schema.endpoints.append(api_ep)
                    api_new += 1

            if console:
                console.print(f"\n  [green]✓[/green] Pages Rendered: "
                              f"[bold]{len(br.endpoints)}[/bold]")
                console.print(f"  [green]✓[/green] Forms Discovered: "
                              f"[bold]{len(br.forms)}[/bold]")
                console.print(f"  [green]✓[/green] Login Forms: "
                              f"[bold]{len(br.login_forms)}[/bold]")
                console.print(f"  [green]✓[/green] API Calls Captured: "
                              f"[bold]{len(br.api_calls)}[/bold]")
                console.print(f"  [green]✓[/green] New Endpoints Added: "
                              f"[bold]{new_eps + api_new}[/bold]")

                if br.login_forms:
                    console.print(f"\n  [bold yellow]🔐 Login form detected![/bold yellow]")
                    for lf in br.login_forms:
                        field_names = [f["name"] for f in lf.fields if f["name"]]
                        console.print(f"    → Fields: [cyan]{', '.join(field_names)}[/cyan]")

                if br.errors:
                    for err in br.errors[:3]:
                        console.print(f"  [dim red]⚠ {err}[/dim red]")

                console.print()

            return True

        except ImportError:
            if console:
                console.print("  [yellow]⚠ Playwright not installed — skipping browser crawl[/yellow]")
                console.print("    [dim]Install: pip install playwright && playwright install chromium[/dim]\n")
            return False

        except Exception as e:
            if console:
                console.print(f"  [red]✗ Browser crawl failed: {e}[/red]\n")
            logging.warning(f"Browser crawl error: {e}")
            return False

    # ═══════════════════════════════════════════════════
    # INTERACTIVE LOGIN — prompt user for credentials
    # ═══════════════════════════════════════════════════

    def _run_interactive_login(self, console=None):
        """If login forms are detected, ask the user for credentials and login via browser."""
        if not console:
            return
        if not self._browser_result or not self._browser_result.login_forms:
            return

        login_form = self._browser_result.login_forms[0]

        console.rule("[bold bright_yellow]Phase 1.6: Interactive Authentication[/bold bright_yellow]")
        console.print("\n  [bold]🔐 Login form detected. Enter credentials to scan authenticated pages.[/bold]")
        console.print("  [dim]Press Enter with empty values to skip authentication.[/dim]\n")

        # Show discovered fields
        for f in login_form.fields:
            if f["name"]:
                field_desc = f["name"]
                if f.get("placeholder"):
                    field_desc += f" ({f['placeholder']})"
                console.print(f"    📝 Field: [cyan]{field_desc}[/cyan] (type: {f['type']})")

        console.print()

        # Prompt for username
        try:
            from rich.prompt import Prompt
            username = Prompt.ask("  [bold cyan]Enter username/email[/bold cyan]", default="")
            if not username:
                console.print("  [dim]→ Skipping authentication (no username provided)[/dim]\n")
                return

            password = Prompt.ask("  [bold cyan]Enter password[/bold cyan]", password=True, default="")
            if not password:
                console.print("  [dim]→ Skipping authentication (no password provided)[/dim]\n")
                return

        except (EOFError, KeyboardInterrupt):
            console.print("\n  [dim]→ Skipping authentication[/dim]\n")
            return

        # Perform browser login
        console.print("\n  [dim]→ Logging in via headless browser...[/dim]")

        try:
            from ..intelligence.browser_crawler import browser_login_sync

            login_result = browser_login_sync(
                base_url=self.scan_request.target.base_url,
                form=login_form,
                username=username,
                password=password,
                headers=self.scan_request.headers or {},
            )

            if login_result["success"]:
                console.print("  [green bold]✓ Login successful![/green bold]")

                self._auth_cookies = login_result["cookies"]
                self._auth_headers = login_result["headers"]

                if login_result["cookies"]:
                    console.print(f"  [green]✓[/green] Session cookies captured: "
                                  f"[bold]{len(login_result['cookies'])}[/bold]")
                if login_result["headers"]:
                    console.print(f"  [green]✓[/green] Auth headers captured: "
                                  f"[bold]{list(login_result['headers'].keys())}[/bold]")

                # Re-crawl with authenticated session
                console.print("  [dim]→ Re-crawling with authenticated session...[/dim]")
                self._run_authenticated_recrawl(console)

            else:
                console.print("  [yellow]⚠ Login may have failed — no session tokens captured[/yellow]")
                console.print("  [dim]→ Continuing scan without authentication[/dim]")

        except Exception as e:
            console.print(f"  [red]✗ Login failed: {e}[/red]")
            logging.warning(f"Interactive login error: {e}")

        console.print()

    def _run_authenticated_recrawl(self, console=None):
        """Re-crawl the application with authenticated cookies to discover protected pages."""
        try:
            from ..intelligence.browser_crawler import BrowserCrawler

            # Build auth headers with cookies
            auth_headers = dict(self.scan_request.headers or {})
            if self._auth_cookies:
                cookie_str = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
                auth_headers["Cookie"] = cookie_str
            auth_headers.update(self._auth_headers)

            crawler = BrowserCrawler(
                base_url=self.scan_request.target.base_url,
                max_pages=50,
                timeout=15000,
                headers=auth_headers,
            )

            auth_result = crawler.crawl_sync()

            # Merge new endpoints
            existing_urls = {ep.url for ep in self.scan_result.endpoints_discovered}
            new_eps = 0
            for ep in auth_result.endpoints + crawler._form_endpoints:
                if ep.url not in existing_urls:
                    self.scan_result.endpoints_discovered.append(ep)
                    existing_urls.add(ep.url)
                    new_eps += 1
                    if self.recon.unified_schema:
                        self.recon.unified_schema.endpoints.append(ep)

            # Merge new forms
            for f in auth_result.forms:
                if not any(existing.action == f.action for existing in self._browser_result.forms):
                    self._browser_result.forms.append(f)

            if console:
                console.print(f"  [green]✓[/green] Authenticated pages found: "
                              f"[bold]{len(auth_result.endpoints)}[/bold]")
                console.print(f"  [green]✓[/green] New endpoints behind auth: "
                              f"[bold]{new_eps}[/bold]")
                console.print(f"  [green]✓[/green] New forms behind auth: "
                              f"[bold]{len(auth_result.forms)}[/bold]")

        except Exception as e:
            if console:
                console.print(f"  [red]✗ Authenticated re-crawl failed: {e}[/red]")
            logging.warning(f"Auth recrawl error: {e}")

    # ═══════════════════════════════════════════════════
    # AUTO REPO DETECTION + ANALYSIS
    # ═══════════════════════════════════════════════════

    def _auto_detect_and_analyze_repo(self, console=None):
        """Try to detect repo URL from page source/meta tags and analyze it."""
        if console:
            console.rule("[bold bright_cyan]Phase 1.7: Auto Repo Detection & Source Analysis[/bold bright_cyan]")
            console.print("  [dim]→ Scanning for linked repositories...[/dim]")

        repo_url = None
        try:
            import re
            # Check browser crawl results for GitHub/GitLab links
            if self._browser_result:
                for ep in self._browser_result.endpoints:
                    # Look in discovered links
                    pass

                # Check API calls for GitHub references
                for api in self._browser_result.api_calls:
                    url = api.get("url", "")
                    if "github.com" in url or "gitlab.com" in url:
                        repo_url = url
                        break

            # Also try to fetch the page and look for repo links
            if not repo_url:
                import httpx
                try:
                    resp = httpx.get(
                        self.scan_request.target.base_url,
                        headers={"User-Agent": "DAST-Agent/1.0"},
                        timeout=10, verify=False, follow_redirects=True,
                    )
                    # Look for GitHub/GitLab links in page source
                    gh_pattern = r'https?://github\.com/[\w\-]+/[\w\-]+'
                    gl_pattern = r'https?://gitlab\.com/[\w\-]+/[\w\-]+'
                    matches = re.findall(gh_pattern, resp.text) + re.findall(gl_pattern, resp.text)
                    if matches:
                        repo_url = matches[0]
                except Exception:
                    pass

            if repo_url:
                if console:
                    console.print(f"  [green]✓[/green] Detected repo: [bold]{repo_url}[/bold]")
                self._analyze_repo(repo_url, console)
            else:
                if console:
                    console.print("  [dim]→ No repository detected — skipping source analysis[/dim]\n")

        except Exception as e:
            if console:
                console.print(f"  [yellow]⚠ Repo detection failed: {e}[/yellow]\n")
            logging.warning(f"Repo detection error: {e}")

    def _analyze_repo(self, repo_url: str, console=None):
        """Clone and analyze a repository for routes, secrets, and API endpoints."""
        try:
            from ..intelligence.repo_analyzer import RepoAnalyzer, clone_repo

            if console:
                console.print(f"  [dim]→ Cloning repository...[/dim]")

            repo_path = clone_repo(repo_url)

            if console:
                console.print(f"  [dim]→ Analyzing source code for routes, secrets, API calls...[/dim]")

            analyzer = RepoAnalyzer(repo_path, base_url=self.scan_request.target.base_url)
            self.recon.repo_profile = analyzer.analyze()
            rp = self.recon.repo_profile

            if console:
                console.print(f"\n  [green]✓[/green] Routes Found: [bold]{len(rp.routes)}[/bold]")
                console.print(f"  [green]✓[/green] DB Queries: [bold]{len(rp.db_queries)}[/bold]")
                console.print(f"  [green]✓[/green] Secrets Found: [bold]{len(rp.secrets_found)}[/bold]")
                console.print(f"  [green]✓[/green] Auth Mechanisms: [bold]{len(rp.auth_mechanisms)}[/bold]")
                console.print(f"  [green]✓[/green] File Uploads: [bold]{len(rp.file_uploads)}[/bold]")
                console.print(f"  [green]✓[/green] Framework: [bold]{rp.framework or 'unknown'}[/bold]")

            # Merge repo endpoints into scan pipeline
            existing_urls = {ep.url for ep in self.scan_result.endpoints_discovered}
            new_eps = 0
            for ep in rp.endpoints:
                if ep.url not in existing_urls:
                    self.scan_result.endpoints_discovered.append(ep)
                    existing_urls.add(ep.url)
                    if self.recon.unified_schema:
                        self.recon.unified_schema.endpoints.append(ep)
                    new_eps += 1

            if console:
                console.print(f"  [green]✓[/green] New endpoints from repo: [bold]{new_eps}[/bold]")

            # Surface secrets as findings
            if rp.secrets_found:
                from ..models import Finding, Severity, FindingSource
                for secret in rp.secrets_found:
                    finding = Finding(
                        title=f"Hardcoded Secret — {secret['type']}",
                        description=(
                            f"A hardcoded {secret['type']} was found in the repository "
                            f"at {secret['file']}:{secret['line']}. Hardcoded credentials "
                            f"and API keys can be extracted by attackers with repo access."
                        ),
                        severity=Severity.HIGH,
                        source=FindingSource.TOOL_CUSTOM,
                        url=self.scan_request.target.base_url,
                        endpoint=secret['file'],
                        evidence=f"Found in {secret['file']} line {secret['line']}",
                        cwe_id="CWE-798",
                        owasp_category="A07:2021 Auth Failures",
                        confidence=0.9,
                    )
                    self.scan_result.add_finding(finding)

                if console:
                    console.print(f"  [yellow]⚠[/yellow] {len(rp.secrets_found)} secrets added as HIGH findings")

            if console:
                console.print()

        except Exception as e:
            if console:
                console.print(f"  [red]✗ Repo analysis failed: {e}[/red]\n")
            logging.warning(f"Repo analysis error: {e}")

    # ═══════════════════════════════════════════════════
    # PER-ENDPOINT AUTH CHECK
    # ═══════════════════════════════════════════════════

    def _check_endpoint_auth(self, console=None):
        """Test every discovered endpoint for missing authentication."""
        endpoints = list(self.scan_result.endpoints_discovered)
        if not endpoints:
            return

        if console:
            console.rule("[bold bright_yellow]Phase 1.8: Per-Endpoint Authentication Check[/bold bright_yellow]")
            console.print(f"  [dim]→ Testing {len(endpoints)} endpoints for missing auth...[/dim]")

        import httpx
        from ..models import Finding, Severity, FindingSource

        missing_auth = 0
        checked = 0

        # Get homepage hash for SPA catch-all detection
        homepage_hash = ""
        try:
            resp = httpx.get(
                self.scan_request.target.base_url,
                headers={"User-Agent": "DAST-Agent/1.0"},
                timeout=10, verify=False, follow_redirects=True,
            )
            import hashlib
            homepage_hash = hashlib.sha256(resp.text.strip().encode()).hexdigest()
        except Exception:
            pass

        # Static extensions to skip
        static_ext = (".css", ".js", ".png", ".jpg", ".gif", ".svg", ".ico", ".woff", ".ttf", ".map")

        for ep in endpoints:
            # Skip static assets
            if any(ep.path.endswith(ext) for ext in static_ext):
                continue

            # Skip endpoints that are just the base URL
            if ep.url.rstrip("/") == self.scan_request.target.base_url.rstrip("/"):
                continue

            checked += 1
            try:
                # Hit endpoint WITHOUT any auth headers
                resp = httpx.request(
                    method=ep.method or "GET",
                    url=ep.url,
                    headers={"User-Agent": "DAST-Agent/1.0"},
                    timeout=10, verify=False, follow_redirects=False,
                )

                # Check: did it return real content without auth?
                if resp.status_code == 200 and len(resp.text) > 100:
                    # SPA catch-all check
                    import hashlib
                    body_hash = hashlib.sha256(resp.text.strip().encode()).hexdigest()
                    if homepage_hash and body_hash == homepage_hash:
                        continue

                    # Check it's not a login/error page
                    body_lower = resp.text.lower()
                    is_error = any(w in body_lower for w in [
                        "not found", "404", "error", "forbidden",
                        "login", "sign in", "authenticate", "unauthorized",
                    ])

                    if not is_error:
                        # Check if this looks like an API endpoint
                        content_type = resp.headers.get("content-type", "")
                        is_api = "json" in content_type or ep.source in ("browser_network", "repo")

                        if is_api:
                            missing_auth += 1
                            finding = Finding(
                                title=f"API Endpoint Without Authentication — {ep.path}",
                                description=(
                                    f"The API endpoint {ep.url} ({ep.method}) returns data "
                                    f"without requiring authentication. This could expose "
                                    f"sensitive information or functionality to unauthenticated users."
                                ),
                                severity=Severity.HIGH,
                                source=FindingSource.ATTACK_AUTH,
                                url=ep.url,
                                endpoint=ep.url,
                                method=ep.method,
                                evidence=f"HTTP {resp.status_code}, Content-Type: {content_type}, Body: {resp.text[:200]}",
                                cwe_id="CWE-306",
                                owasp_category="A07:2021 Auth Failures",
                                confidence=0.7,
                                response_code=resp.status_code,
                                response_snippet=resp.text[:500],
                            )
                            self.scan_result.add_finding(finding)

                            if console:
                                console.print(f"    [red]🔓[/red] {ep.method} {ep.path} — "
                                              f"[bold red]NO AUTH REQUIRED[/bold red] "
                                              f"(HTTP {resp.status_code})")

            except Exception:
                continue

        if console:
            console.print(f"\n  [green]✓[/green] Endpoints checked: [bold]{checked}[/bold]")
            console.print(f"  [green]✓[/green] Missing auth: [bold red]{missing_auth}[/bold red]\n")

    # ═══════════════════════════════════════════════════
    # LLM-DRIVEN FOLLOW-UP — adaptive testing loop
    # ═══════════════════════════════════════════════════

    def _run_llm_followup(self, console=None):
        """Use LLM to analyze initial findings and suggest follow-up tests."""
        if console:
            console.rule("[bold bright_white]Phase 3.5: LLM-Driven Follow-Up Testing[/bold bright_white]")
            console.print("  [dim]→ Analyzing responses and planning adaptive tests...[/dim]")

        from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout

        try:

            # Build context for LLM
            endpoints_summary = []
            for ep in (self.recon.unified_schema.endpoints if self.recon.unified_schema else [])[:20]:
                ep_source = getattr(ep, 'source', None) or ', '.join(getattr(ep, 'sources', []) or [])
                endpoints_summary.append({
                    "url": ep.url, "method": ep.method,
                    "params": [p.get("name", "") for p in ep.parameters] if ep.parameters else [],
                    "source": ep_source,
                })

            findings_summary = []
            for f in self.scan_result.findings[:15]:
                findings_summary.append({
                    "title": f.title, "severity": f.severity.value if hasattr(f.severity, 'value') else str(f.severity),
                    "url": f.url, "parameter": f.parameter or "",
                    "evidence": (f.evidence or "")[:100],
                })

            prompt = f"""You are a DAST security expert analyzing scan results to suggest follow-up tests.

Target: {self.scan_request.target.base_url}
Tech Stack: {', '.join(self.recon.unified_schema.tech_stack) if self.recon.unified_schema else 'unknown'}

## Endpoints Discovered:
{endpoints_summary}

## Initial Findings:
{findings_summary}

Based on these results, suggest up to 5 SPECIFIC follow-up tests that could reveal deeper vulnerabilities.
For each test, provide:
- endpoint URL to test
- HTTP method (GET/POST)
- parameter name to inject into
- attack type (xss/sqli/ssrf/idor)
- brief reason why this test is important

Respond in JSON format:
{{"tests": [{{"url": "...", "method": "GET", "param": "...", "attack": "xss", "reason": "..."}}]}}
"""

            with ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(
                    self.llm.generate, prompt,
                    system="You are a DAST security testing expert. Respond only in valid JSON.",
                    temperature=0.3, json_mode=True,
                )
                llm_response = future.result(timeout=15)

            # Parse LLM suggestions
            import json
            try:
                suggestions = json.loads(llm_response)
                tests = suggestions.get("tests", [])[:5]
            except (json.JSONDecodeError, TypeError):
                tests = []

            if not tests:
                if console:
                    console.print("  [dim]→ No follow-up tests suggested by LLM[/dim]\n")
                return

            if console:
                console.print(f"\n  [green]✓[/green] LLM suggested [bold]{len(tests)}[/bold] follow-up tests")

            # Execute follow-up tests
            followup_findings = 0
            for test in tests:
                test_url = test.get("url", "")
                test_method = test.get("method", "GET")
                test_param = test.get("param", "")
                test_attack = test.get("attack", "xss")
                test_reason = test.get("reason", "")

                if not test_url or not test_param:
                    continue

                # Validate URL is in scope
                if not test_url.startswith(self.scan_request.target.base_url):
                    test_url = f"{self.scan_request.target.base_url.rstrip('/')}/{test_url.lstrip('/')}"

                if console:
                    console.print(f"    [dim]→ Testing {test_attack.upper()} on {test_param}@{test_url[:60]}...[/dim]")

                # Get the attack module
                module_name = test_attack.lower()
                if module_name not in self.scanner._attack_instances:
                    self.scanner._load_modules([module_name])

                if module_name in self.scanner._attack_instances:
                    attack_mod = self.scanner._attack_instances[module_name]
                    try:
                        session_headers = {}
                        if self._auth_cookies:
                            cookie_str = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
                            session_headers["Cookie"] = cookie_str
                        session_headers.update(self._auth_headers)
                        if self.scan_request.headers:
                            session_headers.update(self.scan_request.headers)

                        findings = attack_mod.execute(
                            url=test_url,
                            method=test_method,
                            parameters=[{"name": test_param, "type": "query"}],
                            headers=session_headers,
                            safe_mode=True,
                            mutation_level="medium",
                        )
                        for f in findings:
                            f.evidence = f"{f.evidence or ''} [LLM-suggested: {test_reason}]"
                            self.scan_result.add_finding(f)
                            followup_findings += 1
                            if console:
                                console.print(f"    {f.severity_badge()} {f.title} → {f.url}")
                    except Exception as e:
                        logging.warning(f"LLM follow-up test failed: {e}")

            if console:
                console.print(f"\n  [green]✓[/green] Follow-up findings: [bold]{followup_findings}[/bold]\n")

        except FuturesTimeout:
            if console:
                console.print("  [yellow]⚠ LLM analysis timed out[/yellow]\n")
        except Exception as e:
            if console:
                console.print(f"  [yellow]⚠ LLM follow-up failed: {e}[/yellow]\n")
            logging.warning(f"LLM follow-up error: {e}")

    def execute_quick_scan(self, console=None) -> ScanResult:
        """Execute a quick scan — recon + scan only, skip exploit verification."""
        self.think("Quick scan mode — skipping exploit verification")

        # Recon
        if console:
            console.rule("[bold bright_cyan]Quick Scan: Reconnaissance[/bold bright_cyan]")
        self.recon.execute(self.scan_result, scan_request=self.scan_request, console=console)

        # Plan
        if console:
            console.rule("[bold bright_yellow]Quick Scan: Planning[/bold bright_yellow]")
        self.planner.execute(
            self.scan_result,
            scan_request=self.scan_request,
            unified_schema=self.recon.unified_schema,
            console=console,
        )

        # Scan
        if console:
            console.rule("[bold bright_red]Quick Scan: Scanning[/bold bright_red]")
        self.scanner.execute(
            self.scan_result,
            attack_plan=self.planner.attack_plan,
            scan_request=self.scan_request,
            auth_session=self.recon.auth_session,
            console=console,
        )

        # Analyze (skip exploit)
        if console:
            console.rule("[bold bright_green]Quick Scan: Analysis[/bold bright_green]")
        self.analyzer.execute(self.scan_result, console=console)

        self.scan_result.scan_end = time.time()
        self.scan_result.status = "completed"
        return self.scan_result
