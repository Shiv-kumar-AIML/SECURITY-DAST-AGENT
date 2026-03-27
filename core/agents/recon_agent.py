"""
Recon Agent — drives the Context Intelligence Layer.
Crawls live app, analyzes repo (if provided), merges into unified schema.
"""
import time
from typing import Optional

from .base_agent import BaseAgent, SharedMemory
from ..llm_provider import LLMProvider
from ..models import ScanResult, ScanRequest
from ..intelligence.app_analyzer import AppAnalyzer, AppProfile
from ..intelligence.repo_analyzer import RepoAnalyzer, RepoProfile, clone_repo
from ..intelligence.schema_inferrer import SchemaInferrer, UnifiedSchema
from ..intelligence.auth_detector import AuthDetector, AuthSession


class ReconAgent(BaseAgent):
    name = "recon_agent"
    role = "DAST Reconnaissance Agent"
    description = (
        "You perform comprehensive reconnaissance on the target application. "
        "You crawl the app, analyze source code, discover endpoints, detect auth, "
        "and build a unified API schema for attack planning."
    )

    def __init__(self, llm: LLMProvider, memory: SharedMemory, skills_dir=None):
        super().__init__(llm, memory, skills_dir)
        self.app_profile: Optional[AppProfile] = None
        self.repo_profile: Optional[RepoProfile] = None
        self.unified_schema: Optional[UnifiedSchema] = None
        self.auth_session: Optional[AuthSession] = None

    def execute(self, scan_result: ScanResult, scan_request: ScanRequest = None,
                console=None, **kwargs) -> dict:
        """Execute full reconnaissance pipeline."""
        self.think("Starting DAST reconnaissance...")
        start = time.time()

        results = {
            "endpoints_found": 0,
            "forms_found": 0,
            "tech_stack": [],
            "auth_type": "unknown",
            "schema_built": False,
        }

        target_url = scan_request.target.base_url if scan_request else scan_result.target_url
        auth_config = scan_request.auth if scan_request else None
        custom_headers = scan_request.headers if scan_request else {}

        # ── Phase 1: Establish Auth Session ──
        if console:
            console.print("  [dim]→ Establishing auth session...[/dim]")

        if auth_config:
            detector = AuthDetector(target_url, auth_config, custom_headers)
            self.auth_session = detector.establish_session_sync()
            if self.auth_session.is_authenticated:
                self.think(f"Authenticated as {auth_config.type}")
                self.share_knowledge("auth_session", {
                    "type": self.auth_session.auth_type,
                    "authenticated": True,
                    "headers": self.auth_session.get_headers(),
                })
            else:
                self.warn("Authentication failed — scanning as unauthenticated user")
        else:
            self.auth_session = AuthSession()

        auth_headers = self.auth_session.get_headers() if self.auth_session else {}
        all_headers = {**custom_headers, **auth_headers}

        # ── Phase 2: Crawl Live Application ──
        if console:
            console.print("  [dim]→ Crawling live application...[/dim]")

        depth = scan_request.scan_config.depth if scan_request else 3
        max_rps = scan_request.scan_config.max_requests_per_second if scan_request else 10

        crawler = AppAnalyzer(
            base_url=target_url,
            max_depth=depth,
            max_rps=max_rps,
            headers=custom_headers,
            auth_headers=auth_headers,
            timeout=scan_request.scan_config.timeout if scan_request else 30,
        )
        self.app_profile = crawler.analyze_sync()

        results["endpoints_found"] += len(self.app_profile.endpoints)
        results["forms_found"] = len(self.app_profile.forms)
        results["tech_stack"] = self.app_profile.tech_stack

        self.think(f"Crawl complete: {len(self.app_profile.endpoints)} endpoints, "
                   f"{len(self.app_profile.forms)} forms, {len(self.app_profile.js_files)} JS files")

        # Share crawl data with other agents
        self.share_knowledge("app_profile", {
            "endpoints": len(self.app_profile.endpoints),
            "forms": len(self.app_profile.forms),
            "tech_stack": self.app_profile.tech_stack,
            "security_headers": self.app_profile.security_headers,
            "api_endpoints": len(self.app_profile.api_endpoints),
        })

        # ── Phase 3: Repo Analysis (if provided) ──
        repo_url = scan_request.target.repo_url if scan_request else None
        if repo_url:
            if console:
                console.print("  [dim]→ Analyzing repository...[/dim]")

            try:
                repo_path = clone_repo(repo_url)
                analyzer = RepoAnalyzer(repo_path, base_url=target_url)
                self.repo_profile = analyzer.analyze()

                results["endpoints_found"] += len(self.repo_profile.endpoints)
                results["tech_stack"] = list(set(results["tech_stack"] + [
                    self.repo_profile.framework, self.repo_profile.language
                ]))

                self.think(f"Repo analysis: {len(self.repo_profile.routes)} routes, "
                           f"{len(self.repo_profile.db_queries)} DB queries, "
                           f"framework={self.repo_profile.framework}")

                self.share_knowledge("repo_profile", {
                    "framework": self.repo_profile.framework,
                    "routes": len(self.repo_profile.routes),
                    "db_queries": len(self.repo_profile.db_queries),
                    "auth_mechanisms": [m["type"] for m in self.repo_profile.auth_mechanisms],
                    "secrets_found": len(self.repo_profile.secrets_found),
                })

            except Exception as e:
                self.warn(f"Repo analysis failed: {e}")

        # ── Phase 4: Schema Inference ──
        if console:
            console.print("  [dim]→ Building unified schema...[/dim]")

        inferrer = SchemaInferrer(
            base_url=target_url,
            app_profile=self.app_profile,
            repo_profile=self.repo_profile,
        )
        self.unified_schema = inferrer.infer()
        results["schema_built"] = True
        results["auth_type"] = self.unified_schema.auth_type

        self.share_knowledge("unified_schema", {
            "total_endpoints": len(self.unified_schema.endpoints),
            "high_value_targets": self.unified_schema.high_value_targets[:10],
            "auth_type": self.unified_schema.auth_type,
            "tech_stack": self.unified_schema.tech_stack,
        })

        # Update scan result
        scan_result.tech_stack = list(set(results["tech_stack"]))
        scan_result.endpoints_discovered = [
            ep for ep in self.app_profile.endpoints
        ]

        elapsed = time.time() - start
        self.conclude(f"Recon complete in {elapsed:.1f}s — "
                      f"{results['endpoints_found']} endpoints, schema built")

        return results
