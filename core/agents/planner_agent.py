"""
Planner Agent — uses LLM + rules to build intelligent attack strategy.
Reads recon data from shared memory and generates an AttackPlan.
"""
import json
import logging
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from typing import Optional

from .base_agent import BaseAgent, SharedMemory
from ..llm_provider import LLMProvider
from ..models import ScanResult, ScanRequest, AttackPlan
from ..intelligence.risk_profiler import RiskProfiler
from ..intelligence.schema_inferrer import UnifiedSchema


class PlannerAgent(BaseAgent):
    name = "planner_agent"
    role = "DAST Attack Planner"
    description = (
        "You analyze reconnaissance data and build an intelligent attack strategy. "
        "You decide which attack modules to activate, in what order, and with what intensity."
    )

    def __init__(self, llm: LLMProvider, memory: SharedMemory, skills_dir=None):
        super().__init__(llm, memory, skills_dir)
        self.attack_plan: Optional[AttackPlan] = None

    def execute(self, scan_result: ScanResult, scan_request: ScanRequest = None,
                unified_schema: UnifiedSchema = None, console=None, **kwargs) -> dict:
        """Build attack plan from recon data."""
        self.think("Building attack strategy from recon intelligence...")

        results = {
            "attack_plan_built": False,
            "modules_selected": [],
            "endpoints_targeted": 0,
            "total_attacks": 0,
        }

        if not unified_schema:
            self.warn("No unified schema available — using minimal plan")
            return results

        # Get user-requested modules (or auto-detect)
        requested_modules = scan_request.attack_modules if scan_request else []
        safe_mode = scan_request.constraints.safe_mode if scan_request else True

        # Build plan using risk profiler
        profiler = RiskProfiler(llm=self.llm)
        self.attack_plan = profiler.profile(
            schema=unified_schema,
            requested_modules=requested_modules,
            safe_mode=safe_mode,
        )

        results["attack_plan_built"] = True
        results["modules_selected"] = self.attack_plan.priority_order
        results["endpoints_targeted"] = len(self.attack_plan.endpoints)
        results["total_attacks"] = len(self.attack_plan.attack_sequence)

        # Share plan with other agents
        self.share_knowledge("attack_plan", {
            "modules": self.attack_plan.priority_order,
            "total_attacks": len(self.attack_plan.attack_sequence),
            "estimated_duration": self.attack_plan.estimated_duration,
            "risk_assessment": self.attack_plan.risk_assessment[:500],
        })

        # LLM-enhanced strategy refinement
        if self.llm:
            self._refine_with_llm(unified_schema)

        scan_result.attack_plan = self.attack_plan

        self.conclude(f"Attack plan: {len(self.attack_plan.priority_order)} modules, "
                      f"{results['total_attacks']} attacks planned")

        return results

    def _refine_with_llm(self, schema: UnifiedSchema):
        """Use LLM to refine attack strategy based on context."""
        peer_context = self.get_peer_context()

        prompt = f"""Based on the reconnaissance data, refine the attack strategy.

Target: {schema.base_url}
Tech Stack: {', '.join(schema.tech_stack)}
Auth Type: {schema.auth_type}
Endpoints: {len(schema.endpoints)}
High-Value Targets: {schema.high_value_targets[:10]}

Previous Intelligence:
{peer_context}

Current Plan:
- Modules: {self.attack_plan.priority_order}
- Total Attacks: {len(self.attack_plan.attack_sequence)}

Provide BRIEF strategic recommendations:
1. Are the selected modules appropriate?
2. Any endpoints that should be prioritized higher?
3. Any specific payload strategies recommended?

Keep response under 300 words."""

        try:
            with ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(self.llm.generate, prompt, temperature=0.3)
                strategy = future.result(timeout=10)
            self.share_knowledge("strategy_refinement", strategy)
            self.think("LLM strategy refinement complete")
        except TimeoutError:
            logging.warning("LLM strategy refinement timed out (10s) — skipping")
            self.warn("LLM refinement timed out — plan still valid from risk profiler")
        except Exception as e:
            logging.warning(f"LLM refinement failed: {e}")
            self.warn(f"LLM refinement failed: {e}")
