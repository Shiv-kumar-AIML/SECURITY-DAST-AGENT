"""
Scanner Agent — executes attack modules against target endpoints.
Manages rate limiting, safe mode, and collects raw findings.
"""
import time
import asyncio
import importlib
from typing import Optional

from .base_agent import BaseAgent, SharedMemory
from ..llm_provider import LLMProvider
from ..models import ScanResult, ScanRequest, AttackPlan, Finding
from ..constants import ATTACK_MODULES
from ..intelligence.auth_detector import AuthSession


class ScannerAgent(BaseAgent):
    name = "scanner_agent"
    role = "DAST Scanner Agent"
    description = (
        "You execute attack modules against discovered endpoints. "
        "You manage rate limiting, enforce safe mode, and collect raw findings."
    )

    def __init__(self, llm: LLMProvider, memory: SharedMemory, skills_dir=None, scope_enforcer=None):
        super().__init__(llm, memory, skills_dir)
        self._attack_instances = {}
        self.scope_enforcer = scope_enforcer

    def execute(self, scan_result: ScanResult, attack_plan: AttackPlan = None,
                scan_request: ScanRequest = None, auth_session: AuthSession = None,
                console=None, **kwargs) -> dict:
        """Execute all attacks in the attack plan."""
        self.think("Starting attack execution...")

        results = {
            "attacks_executed": 0,
            "findings_raw": 0,
            "errors": [],
        }

        if not attack_plan or not attack_plan.attack_sequence:
            self.warn("No attack plan — skipping scan")
            return results

        # Load attack module instances
        self._load_modules(attack_plan.priority_order)

        # Get constraints
        max_rps = scan_request.scan_config.max_requests_per_second if scan_request else 10
        safe_mode = scan_request.constraints.safe_mode if scan_request else True
        max_duration = scan_request.constraints.max_scan_duration if scan_request else 1800
        max_findings = scan_request.constraints.max_findings if scan_request else 500
        mutation_level = scan_request.payload_config.mutation_level if scan_request else "medium"

        # Prepare session headers
        session_headers = {}
        if auth_session:
            session_headers = auth_session.get_headers()
        if scan_request and scan_request.headers:
            session_headers.update(scan_request.headers)

        start_time = time.time()
        delay = 1.0 / max_rps if max_rps > 0 else 0.1
        finding_count = 0
        use_enforcer = self.scope_enforcer is not None

        if console:
            from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
            total = len(attack_plan.attack_sequence)
            console.print(f"  [dim]→ Executing {total} attacks across "
                          f"{len(attack_plan.priority_order)} modules...[/dim]")

        for idx, attack_entry in enumerate(attack_plan.attack_sequence):
            # Check constraints
            elapsed = time.time() - start_time
            if elapsed > max_duration:
                self.warn(f"Max scan duration reached ({max_duration}s)")
                break
            if finding_count >= max_findings:
                self.warn(f"Max findings reached ({max_findings})")
                break

            module_name = attack_entry["module"]
            target = attack_entry["target"]

            if module_name not in self._attack_instances:
                continue

            attack_module = self._attack_instances[module_name]

            try:
                # Rate limit — use scope enforcer's token bucket when available
                if use_enforcer:
                    from urllib.parse import urlparse
                    host = urlparse(target["url"]).hostname or ""
                    bucket = self.scope_enforcer._get_bucket(host)
                    bucket.acquire(timeout=10)
                else:
                    time.sleep(delay)

                # Execute attack
                findings = attack_module.execute(
                    url=target["url"],
                    method=target["method"],
                    parameters=target.get("parameters", []),
                    headers=session_headers,
                    safe_mode=safe_mode,
                    mutation_level=mutation_level,
                )

                for finding in findings:
                    scan_result.add_finding(finding)
                    finding_count += 1

                results["attacks_executed"] += 1

                if console and findings:
                    for f in findings:
                        console.print(f"    {f.severity_badge()} {f.title} → {f.url}")

            except Exception as e:
                results["errors"].append(f"{module_name} on {target['url']}: {str(e)[:100]}")

            # Progress update
            if console and (idx + 1) % 10 == 0:
                console.print(f"  [dim]→ Progress: {idx + 1}/{len(attack_plan.attack_sequence)} "
                              f"attacks, {finding_count} findings[/dim]")

        results["findings_raw"] = finding_count
        scan_result.total_requests = results["attacks_executed"]

        self.share_knowledge("scan_results", {
            "attacks_executed": results["attacks_executed"],
            "findings_raw": finding_count,
            "errors": len(results["errors"]),
        })

        self.conclude(f"Scan complete: {results['attacks_executed']} attacks, "
                      f"{finding_count} raw findings")

        return results

    def _load_modules(self, module_names: list[str]):
        """Dynamically load attack module instances."""
        for name in module_names:
            if name in self._attack_instances:
                continue

            module_config = ATTACK_MODULES.get(name)
            if not module_config:
                self.warn(f"Unknown module: {name}")
                continue

            try:
                module_path = module_config["class"]
                parts = module_path.rsplit(".", 1)
                mod = importlib.import_module(parts[0])
                cls = getattr(mod, parts[1])
                self._attack_instances[name] = cls(llm=self.llm, scope_enforcer=self.scope_enforcer)
                self.think(f"Loaded attack module: {name}")
            except Exception as e:
                self.warn(f"Failed to load module {name}: {e}")
