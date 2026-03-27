"""
Risk Profiler — uses context intelligence to prioritize attack surface.
Decides what to attack, in what order, and with what intensity.
"""
import json
import logging
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from typing import Optional

from ..llm_provider import LLMProvider
from ..models import AttackPlan, EndpointInfo
from ..constants import ATTACK_MODULES
from .schema_inferrer import UnifiedSchema


class RiskProfiler:
    """
    Analyzes discovered endpoints and context to build a prioritized attack plan.
    Uses LLM reasoning for intelligent prioritization when available.
    """

    def __init__(self, llm: Optional[LLMProvider] = None):
        self.llm = llm

    def profile(self, schema: UnifiedSchema, requested_modules: list[str] = None,
                safe_mode: bool = True) -> AttackPlan:
        """
        Build an attack plan from the unified schema.
        
        Args:
            schema: Unified API schema from SchemaInferrer
            requested_modules: User-specified attack modules (empty = auto-detect)
            safe_mode: If True, exclude destructive operations
        """
        plan = AttackPlan(target_url=schema.base_url)

        # Determine which attack modules to use
        active_modules = self._select_modules(schema, requested_modules)

        # Filter and prioritize endpoints
        prioritized = self._prioritize_endpoints(schema.endpoints, safe_mode)
        plan.endpoints = prioritized

        # Build attack sequence
        plan.attack_sequence = self._build_sequence(prioritized, active_modules, schema)
        plan.priority_order = [m for m in active_modules]

        # Estimate duration
        plan.estimated_duration = len(prioritized) * len(active_modules) * 5  # ~5s per test

        # Risk assessment
        if self.llm:
            plan.risk_assessment = self._llm_risk_assessment(schema, plan)
        else:
            plan.risk_assessment = self._rule_based_assessment(schema)

        return plan

    def _select_modules(self, schema: UnifiedSchema, requested: list[str] = None) -> list[str]:
        """Select attack modules based on context or user request."""
        if requested:
            return [m for m in requested if m in ATTACK_MODULES]

        # Auto-detect based on discovered intelligence
        modules = []

        # Always test for XSS if there are forms or parameters
        has_params = any(e.parameters for e in schema.endpoints)
        if has_params:
            modules.extend(["xss", "sqli"])

        # SSRF if there are URL parameters
        has_url_params = any(
            any(p.get("name", "").lower() in ("url", "uri", "link", "redirect", "next", "callback", "target", "dest")
                for p in e.parameters)
            for e in schema.endpoints
        )
        if has_url_params:
            modules.append("ssrf")

        # IDOR if there are ID parameters
        has_id_params = any(
            any(p.get("name", "").lower() in ("id", "user_id", "userid", "uid", "order_id", "account")
                for p in e.parameters)
            for e in schema.endpoints
        )
        if has_id_params:
            modules.append("idor")

        # CSRF if forms exist without tokens
        has_unprotected_forms = any(
            "missing_csrf_token" in str(getattr(e, "risk_indicators", []))
            or (
                e.source in ("form", "browser_form") and
                not any(p.get("name", "").lower() in (
                    "csrf", "csrftoken", "_csrf", "csrf_token", "xsrf", "_token"
                ) for p in e.parameters)
            )
            for e in schema.endpoints if e.parameters
        )
        if has_unprotected_forms:
            modules.append("csrf")

        # Always include auth_bypass and security_headers as base modules
        # — auth_bypass tests forced browsing (no params needed)
        # — security_headers checks missing HTTP security headers
        modules.append("auth_bypass")
        modules.append("security_headers")

        # Default: at least test XSS and SQLi
        if not modules:
            modules = ["xss", "sqli"]

        return list(dict.fromkeys(modules))  # Deduplicate preserving order

    def _prioritize_endpoints(self, endpoints: list, safe_mode: bool) -> list[EndpointInfo]:
        """Filter and sort endpoints by risk priority."""
        result = []
        for entry in endpoints:
            ep = EndpointInfo(
                url=entry.url,
                path=entry.path,
                method=entry.method,
                parameters=entry.parameters,
                content_type=entry.content_type,
                risk_score=entry.risk_score,
                source=",".join(entry.sources) if hasattr(entry, "sources") else "unknown",
            )

            # Skip dangerous operations in safe mode
            if safe_mode and ep.method == "DELETE":
                continue

            # Skip static assets
            static_ext = (".css", ".js", ".png", ".jpg", ".gif", ".svg", ".ico", ".woff", ".ttf")
            if any(ep.path.endswith(ext) for ext in static_ext):
                continue

            result.append(ep)

        return sorted(result, key=lambda e: e.risk_score, reverse=True)

    def _build_sequence(self, endpoints: list[EndpointInfo], modules: list[str],
                        schema: UnifiedSchema) -> list[dict]:
        """Build ordered attack sequence."""
        sequence = []

        # Modules that only need to run once against the base URL
        _ONCE_MODULES = {"auth_bypass", "security_headers"}

        # Schedule per-URL-only modules first (once)
        for module in modules:
            if module in _ONCE_MODULES:
                sequence.append({
                    "module": module,
                    "target": {
                        "url": schema.base_url,
                        "path": "/",
                        "method": "GET",
                        "parameters": [],
                    },
                    "priority": 10.0,
                    "strategy": self._get_strategy(module, EndpointInfo(url=schema.base_url, path="/")),
                })

        # Schedule per-endpoint modules
        per_ep_modules = [m for m in modules if m not in _ONCE_MODULES]
        for endpoint in endpoints[:50]:  # Cap at 50 endpoints
            for module in per_ep_modules:
                attack = {
                    "module": module,
                    "target": {
                        "url": endpoint.url,
                        "path": endpoint.path,
                        "method": endpoint.method,
                        "parameters": endpoint.parameters,
                    },
                    "priority": endpoint.risk_score,
                    "strategy": self._get_strategy(module, endpoint),
                }
                sequence.append(attack)

        # Sort by priority (highest first)
        return sorted(sequence, key=lambda a: a["priority"], reverse=True)

    def _get_strategy(self, module: str, endpoint: EndpointInfo) -> str:
        """Determine attack strategy for a specific module + endpoint combo."""
        strategies = {
            "xss": "reflected" if endpoint.method == "GET" else "stored",
            "sqli": "error_based" if endpoint.method == "GET" else "time_based",
            "ssrf": "out_of_band",
            "idor": "parameter_manipulation",
            "csrf": "token_absence",
            "auth_bypass": "forced_browsing",
        }
        return strategies.get(module, "generic")

    def _llm_risk_assessment(self, schema: UnifiedSchema, plan: AttackPlan) -> str:
        """Use LLM for intelligent risk assessment (10s timeout)."""
        prompt = f"""Analyze this target application and provide a brief security risk assessment.

Target: {schema.base_url}
Tech Stack: {', '.join(schema.tech_stack)}
Auth Type: {schema.auth_type}
Total Endpoints: {len(schema.endpoints)}
High-Value Targets: {schema.high_value_targets[:10]}
Security Headers Present: {list(schema.security_posture.keys())}
Attack Modules Selected: {plan.priority_order}

Provide a 2-3 sentence risk assessment focusing on:
1. Overall attack surface exposure
2. Most critical areas to test
3. Key risks based on the tech stack"""

        try:
            with ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(self.llm.generate, prompt, temperature=0.3)
                return future.result(timeout=10)
        except TimeoutError:
            logging.warning("LLM risk assessment timed out (10s) — using rule-based fallback")
            return self._rule_based_assessment(schema)
        except Exception:
            logging.warning("LLM risk assessment failed — using rule-based fallback")
            return self._rule_based_assessment(schema)

    def _rule_based_assessment(self, schema: UnifiedSchema) -> str:
        """Simple rule-based risk assessment without LLM."""
        risks = []
        if not schema.security_posture.get("content-security-policy"):
            risks.append("Missing CSP header (XSS risk)")
        if not schema.security_posture.get("strict-transport-security"):
            risks.append("Missing HSTS (MITM risk)")
        if len(schema.endpoints) > 20:
            risks.append(f"Large attack surface ({len(schema.endpoints)} endpoints)")
        if schema.high_value_targets:
            risks.append(f"High-value targets found: {schema.high_value_targets[:5]}")
        return "; ".join(risks) if risks else "Standard risk profile"
