"""
Adaptive Prompts - Follow-up test suggestion prompts.
"""

from typing import List, Dict


class AdaptivePrompts:
    """Prompt templates for adaptive/follow-up testing."""

    @staticmethod
    def suggest_followup_tests(
        finding: Dict,
        endpoint: Dict,
        tech_stack: List[str],
    ) -> str:
        """
        Generate prompt for suggesting follow-up tests after a finding.

        Args:
            finding: Initial finding
            endpoint: Endpoint information
            tech_stack: Detected technologies

        Returns:
            Formatted prompt string
        """
        return f"""Based on this finding, suggest follow-up tests to explore further.

## Initial Finding
- Title: {finding.get('title', 'Unknown')}
- Severity: {finding.get('severity', 'INFO')}
- CWE: {finding.get('cwe_id', 'Unknown')}
- Payload: {finding.get('payload_used', 'N/A')[:200]}

## Endpoint
- URL: {endpoint.get('url', '')}
- Method: {endpoint.get('method', 'GET')}
- Parameters: {[p.get('name') for p in endpoint.get('parameters', [])]}

## Tech Stack
{', '.join(tech_stack) if tech_stack else 'Unknown'}

## Follow-up Objectives
1. Confirm the vulnerability
2. Escalate impact (e.g., XSS -> account takeover)
3. Find related vulnerabilities
4. Test bypass techniques for any WAF/filtering

Respond in JSON:
{{
    "confirmation_tests": [
        {{"payload": "test payload", "expected_result": "what to look for"}}
    ],
    "escalation_tests": [
        {{"description": "what to try", "impact_if_successful": "potential impact"}}
    ],
    "related_endpoints": ["other endpoints likely vulnerable"],
    "bypass_techniques": ["WAF bypass suggestions if applicable"]
}}"""

    @staticmethod
    def generate_bypass_payloads(
        finding: Dict,
        blocked_payloads: List[str],
        tech_stack: List[str],
    ) -> str:
        """
        Generate prompt for bypass payloads when initial ones are blocked.

        Args:
            finding: Finding with blocked payload
            blocked_payloads: List of payloads that were blocked
            tech_stack: Detected technologies

        Returns:
            Formatted prompt string
        """
        blocked_list = "\n".join([f"- {p[:100]}" for p in blocked_payloads[:5]])

        return f"""Generate bypass payloads for a WAF/filter that blocked these payloads.

## Vulnerability Type
{finding.get('title', 'Unknown')} (CWE: {finding.get('cwe_id', 'Unknown')})

## Blocked Payloads
{blocked_list}

## Tech Stack
{', '.join(tech_stack) if tech_stack else 'Unknown'}

## Bypass Techniques to Consider
1. Encoding variations (URL, HTML, Unicode, double encoding)
2. Case variations
3. Comment insertion
4. Alternative syntax
5. Null byte injection
6. Whitespace manipulation
7. Protocol-specific bypasses

Respond in JSON:
{{
    "bypass_payloads": [
        {{"payload": "bypass payload", "technique": "technique used", "explanation": "why this might work"}}
    ],
    "recommended_order": ["try these techniques first"],
    "waf_detection": "suspected WAF/filter based on blocking behavior"
}}"""

    @staticmethod
    def suggest_exploitation_path(
        findings: List[Dict],
        endpoints: List[Dict],
    ) -> str:
        """
        Generate prompt for suggesting exploitation paths from findings.

        Args:
            findings: Current findings
            endpoints: Discovered endpoints

        Returns:
            Formatted prompt string
        """
        findings_summary = "\n".join([
            f"- {f.get('severity', 'INFO')}: {f.get('title', 'Unknown')} "
            f"at {f.get('endpoint', f.get('url', 'Unknown'))}"
            for f in findings[:10]
        ])

        admin_endpoints = [
            e.get('path') for e in endpoints
            if any(x in e.get('path', '').lower() for x in ['admin', 'manage', 'dashboard', 'config'])
        ]

        return f"""Suggest exploitation paths to demonstrate business impact.

## Current Findings
{findings_summary if findings_summary else "No findings yet"}

## High-Value Endpoints
{', '.join(admin_endpoints[:10]) if admin_endpoints else 'None identified'}

## Exploitation Goals
1. Account takeover
2. Privilege escalation
3. Data exfiltration
4. Remote code execution
5. Business logic abuse

## Constraints
- Must stay within authorized scope
- No destructive actions
- Document all steps for reproducibility

Respond in JSON:
{{
    "exploitation_paths": [
        {{
            "goal": "what we're trying to achieve",
            "steps": ["step 1", "step 2"],
            "required_findings": ["finding titles needed"],
            "success_criteria": "how to know it worked",
            "risk_level": "low/medium/high"
        }}
    ],
    "recommended_path": "which path to try first and why",
    "additional_reconnaissance": ["what else to look for"]
}}"""

    @staticmethod
    def analyze_response_patterns(
        successful_payloads: List[Dict],
        failed_payloads: List[Dict],
    ) -> str:
        """
        Generate prompt for analyzing response patterns to improve testing.

        Args:
            successful_payloads: Payloads that found vulnerabilities
            failed_payloads: Payloads that didn't work

        Returns:
            Formatted prompt string
        """
        success_summary = "\n".join([
            f"- {p.get('payload', 'Unknown')[:50]} -> {p.get('response_indicator', 'Unknown')}"
            for p in successful_payloads[:5]
        ])

        fail_summary = "\n".join([
            f"- {p.get('payload', 'Unknown')[:50]} -> {p.get('response', 'No response')[:50]}"
            for p in failed_payloads[:5]
        ])

        return f"""Analyze these payload response patterns to improve testing strategy.

## Successful Payloads
{success_summary if success_summary else "None yet"}

## Failed Payloads
{fail_summary if fail_summary else "None recorded"}

## Analysis Required
1. What patterns make payloads succeed?
2. What causes payloads to fail?
3. How can we optimize future payloads?

Respond in JSON:
{{
    "success_patterns": ["patterns that worked"],
    "failure_patterns": ["patterns that were blocked"],
    "optimization_suggestions": ["how to improve payloads"],
    "character_restrictions": ["characters that seem blocked"],
    "length_restrictions": "observed length limits if any",
    "recommended_payload_style": "description of optimal payload format"
}}"""

    @staticmethod
    def prioritize_remaining_tests(
        remaining_endpoints: List[Dict],
        time_budget: int,
        findings_so_far: int,
    ) -> str:
        """
        Generate prompt for prioritizing remaining tests with limited budget.

        Args:
            remaining_endpoints: Endpoints not yet tested
            time_budget: Remaining time in seconds
            findings_so_far: Number of findings discovered

        Returns:
            Formatted prompt string
        """
        endpoints_summary = "\n".join([
            f"- {e.get('method', 'GET')} {e.get('path', '/')} "
            f"(risk: {e.get('risk_score', 0):.1f}, params: {len(e.get('parameters', []))})"
            for e in remaining_endpoints[:20]
        ])

        return f"""Prioritize remaining tests given limited time budget.

## Budget
- Time Remaining: {time_budget} seconds (~{time_budget // 60} minutes)
- Findings So Far: {findings_so_far}
- Endpoints Remaining: {len(remaining_endpoints)}

## Remaining Endpoints (top 20)
{endpoints_summary}

## Prioritization Criteria
1. Likelihood of finding vulnerabilities
2. Potential impact of findings
3. Time required to test
4. Coverage diversity

Respond in JSON:
{{
    "priority_endpoints": ["endpoint paths in priority order"],
    "skip_endpoints": ["endpoints to skip due to low value"],
    "recommended_modules": ["which attack modules to focus on"],
    "time_allocation": {{
        "high_priority": "% of time",
        "medium_priority": "% of time"
    }},
    "rationale": "explanation of prioritization"
}}"""
