"""
Planner Prompts - Attack planning prompt templates.
"""

from typing import List, Dict, Any


class PlannerPrompts:
    """Prompt templates for the attack planning agent."""

    @staticmethod
    def strategy_refinement(
        endpoints: List[Dict],
        tech_stack: List[str],
        attack_plan: Dict,
        recon_context: Dict,
    ) -> str:
        """
        Generate prompt for LLM strategy refinement.

        Args:
            endpoints: Discovered endpoints
            tech_stack: Detected technologies
            attack_plan: Initial attack plan
            recon_context: Reconnaissance context

        Returns:
            Formatted prompt string
        """
        endpoints_summary = "\n".join([
            f"- {e.get('method', 'GET')} {e.get('path', '/')} "
            f"(params: {len(e.get('parameters', []))}, auth: {e.get('requires_auth', False)})"
            for e in endpoints[:20]
        ])

        return f"""You are a security expert analyzing a web application attack surface.

## Target Information
- Tech Stack: {', '.join(tech_stack) if tech_stack else 'Unknown'}
- Endpoints Discovered: {len(endpoints)}
- Authentication: {recon_context.get('auth_type', 'Unknown')}

## Discovered Endpoints (top 20)
{endpoints_summary}

## Initial Attack Plan
{_format_attack_plan(attack_plan)}

## Your Task
Refine the attack strategy by:
1. Identifying high-value targets (admin panels, APIs, file uploads)
2. Suggesting attack prioritization based on potential impact
3. Recommending specific payloads for the tech stack
4. Identifying potential attack chains

Respond in JSON:
{{
    "priority_targets": ["list of high-value endpoint paths"],
    "attack_order": ["ordered list of attack modules"],
    "tech_specific_payloads": {{"module": ["payloads"]}},
    "attack_chains": ["potential multi-step attack descriptions"],
    "risk_assessment": "brief risk summary"
}}"""

    @staticmethod
    def module_selection(
        endpoint: Dict,
        tech_stack: List[str],
        available_modules: List[str],
    ) -> str:
        """
        Generate prompt for selecting appropriate attack modules for an endpoint.

        Args:
            endpoint: Endpoint information
            tech_stack: Detected technologies
            available_modules: Available attack modules

        Returns:
            Formatted prompt string
        """
        params = endpoint.get('parameters', [])
        params_desc = ", ".join([
            f"{p.get('name')} ({p.get('location', 'query')})"
            for p in params[:10]
        ]) or "None"

        return f"""Select appropriate attack modules for this endpoint.

## Endpoint Details
- URL: {endpoint.get('url', 'Unknown')}
- Method: {endpoint.get('method', 'GET')}
- Parameters: {params_desc}
- Content-Type: {endpoint.get('content_type', 'Unknown')}
- Requires Auth: {endpoint.get('requires_auth', False)}

## Tech Stack
{', '.join(tech_stack) if tech_stack else 'Unknown'}

## Available Modules
{', '.join(available_modules)}

## Selection Criteria
- XSS: For endpoints with user-controlled output reflection
- SQLi: For endpoints with database interactions
- SSRF: For endpoints accepting URLs or making outbound requests
- IDOR: For endpoints with ID parameters
- CSRF: For state-changing endpoints
- Auth Bypass: For protected resources
- Security Headers: For all endpoints (run once)

Respond in JSON:
{{
    "selected_modules": ["list of module names"],
    "reasoning": "brief explanation",
    "priority": "high/medium/low"
}}"""

    @staticmethod
    def attack_sequence(
        endpoints: List[Dict],
        findings: List[Dict],
    ) -> str:
        """
        Generate prompt for determining attack sequence after initial findings.

        Args:
            endpoints: Remaining endpoints to test
            findings: Initial findings

        Returns:
            Formatted prompt string
        """
        findings_summary = "\n".join([
            f"- {f.get('severity', 'INFO')}: {f.get('title', 'Unknown')} at {f.get('url', '')}"
            for f in findings[:10]
        ])

        return f"""Based on initial findings, determine the optimal attack sequence.

## Initial Findings ({len(findings)} total)
{findings_summary if findings_summary else "No findings yet"}

## Remaining Endpoints ({len(endpoints)} total)
{len(endpoints)} endpoints remaining to test.

## Your Task
1. Identify patterns in the findings
2. Suggest which remaining endpoints are likely vulnerable
3. Recommend attack sequence to maximize finding similar issues

Respond in JSON:
{{
    "patterns_detected": ["vulnerability patterns observed"],
    "high_priority_endpoints": ["endpoint paths likely to have similar issues"],
    "recommended_sequence": ["ordered list of attack approaches"],
    "skip_recommendations": ["endpoint patterns to deprioritize"]
}}"""


def _format_attack_plan(plan: Dict) -> str:
    """Format attack plan for prompt."""
    if not plan:
        return "No initial plan available"

    sequence = plan.get('attack_sequence', [])
    if not sequence:
        return "Empty attack sequence"

    lines = []
    for i, item in enumerate(sequence[:10], 1):
        module = item.get('module', 'unknown')
        endpoint = item.get('endpoint', {}).get('path', '/')
        priority = item.get('priority', 0)
        lines.append(f"{i}. {module} -> {endpoint} (priority: {priority})")

    return "\n".join(lines)
