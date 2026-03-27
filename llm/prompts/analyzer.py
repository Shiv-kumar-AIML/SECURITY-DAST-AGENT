"""
Analyzer Prompts - False positive classification and analysis prompts.
"""

from typing import List, Dict


class AnalyzerPrompts:
    """Prompt templates for the analyzer agent."""

    @staticmethod
    def false_positive_classification(finding: Dict) -> str:
        """
        Generate prompt for false positive classification.

        Args:
            finding: Finding to analyze

        Returns:
            Formatted prompt string
        """
        return f"""Analyze this security finding and determine if it's a false positive.

## Finding Details
- Title: {finding.get('title', 'Unknown')}
- Severity: {finding.get('severity', 'UNKNOWN')}
- URL: {finding.get('url', '')}
- Method: {finding.get('method', 'GET')}
- Parameter: {finding.get('parameter', 'N/A')}
- CWE: {finding.get('cwe_id', 'Unknown')}

## Payload Used
{finding.get('payload_used', 'N/A')}

## Evidence
{finding.get('evidence', 'No evidence provided')[:500]}

## Response Details
- Status Code: {finding.get('response_code', 'Unknown')}
- Response Snippet:
{finding.get('response_snippet', 'N/A')[:500]}

## Analysis Criteria
A finding is likely a FALSE POSITIVE if:
1. The payload is not reflected or executed
2. The response indicates proper sanitization
3. The status code suggests rejection (403, 400)
4. Error messages show input validation
5. The evidence doesn't demonstrate actual vulnerability

A finding is likely TRUE POSITIVE if:
1. Payload is reflected without encoding
2. SQL errors reveal database details
3. Timing indicates blind injection success
4. Sensitive data is disclosed
5. Authorization bypassed

Respond in JSON:
{{
    "is_false_positive": true/false,
    "confidence": 0.0-1.0,
    "reasoning": "detailed explanation",
    "suggested_severity": "CRITICAL/HIGH/MEDIUM/LOW/INFO or null",
    "verification_steps": ["steps to verify if uncertain"]
}}"""

    @staticmethod
    def severity_assessment(finding: Dict) -> str:
        """
        Generate prompt for severity assessment.

        Args:
            finding: Finding to assess

        Returns:
            Formatted prompt string
        """
        return f"""Assess the severity of this security finding.

## Finding Details
- Title: {finding.get('title', 'Unknown')}
- Current Severity: {finding.get('severity', 'UNKNOWN')}
- CWE: {finding.get('cwe_id', 'Unknown')}
- Is Confirmed: {finding.get('is_confirmed', False)}

## URL and Parameter
- URL: {finding.get('url', '')}
- Parameter: {finding.get('parameter', 'N/A')}

## Evidence
{finding.get('evidence', 'No evidence')[:500]}

## Exploit Proof (if available)
{finding.get('exploit_proof', 'Not attempted')[:300]}

## Severity Criteria
- CRITICAL: RCE, full DB access, auth bypass to admin, sensitive data exposure
- HIGH: SQLi with data extraction, stored XSS, SSRF to internal services
- MEDIUM: Reflected XSS, CSRF on sensitive actions, IDOR
- LOW: Missing headers, information disclosure, self-XSS
- INFO: Best practice issues, informational findings

Respond in JSON:
{{
    "recommended_severity": "CRITICAL/HIGH/MEDIUM/LOW/INFO",
    "cvss_score": 0.0-10.0,
    "reasoning": "explanation",
    "impact": "potential impact description",
    "exploitability": "how easy to exploit"
}}"""

    @staticmethod
    def finding_correlation(findings: List[Dict]) -> str:
        """
        Generate prompt for correlating related findings.

        Args:
            findings: List of findings to correlate

        Returns:
            Formatted prompt string
        """
        findings_list = "\n".join([
            f"{i+1}. [{f.get('severity', 'INFO')}] {f.get('title', 'Unknown')} "
            f"at {f.get('url', '')} ({f.get('cwe_id', 'N/A')})"
            for i, f in enumerate(findings[:20])
        ])

        return f"""Analyze these findings for correlations and attack chains.

## Findings ({len(findings)} total)
{findings_list}

## Analysis Tasks
1. Identify findings that are duplicates or variations
2. Find findings that could be chained together
3. Identify root cause patterns

Respond in JSON:
{{
    "duplicate_groups": [
        {{"finding_indices": [1, 3], "reason": "same endpoint, different payloads"}}
    ],
    "attack_chains": [
        {{"steps": [2, 5, 7], "description": "IDOR leads to admin access, then RCE"}}
    ],
    "root_causes": [
        {{"findings": [1, 2, 3], "cause": "missing input validation"}}
    ],
    "consolidation_suggestions": ["merge findings X and Y", "separate finding Z"]
}}"""

    @staticmethod
    def remediation_generation(finding: Dict) -> str:
        """
        Generate prompt for remediation guidance.

        Args:
            finding: Finding to generate remediation for

        Returns:
            Formatted prompt string
        """
        return f"""Generate remediation guidance for this security finding.

## Finding Details
- Title: {finding.get('title', 'Unknown')}
- Severity: {finding.get('severity', 'UNKNOWN')}
- CWE: {finding.get('cwe_id', 'Unknown')}
- OWASP Category: {finding.get('owasp_category', 'Unknown')}

## Vulnerability Context
- URL: {finding.get('url', '')}
- Parameter: {finding.get('parameter', 'N/A')}
- Payload: {finding.get('payload_used', 'N/A')[:200]}

## Evidence
{finding.get('evidence', 'No evidence')[:300]}

## Remediation Requirements
Provide:
1. Immediate fix (code-level)
2. Long-term solution (architectural)
3. Prevention measures
4. Testing recommendations

Respond in JSON:
{{
    "immediate_fix": "specific code fix",
    "code_example": "example secure code",
    "long_term_solution": "architectural recommendation",
    "prevention": ["prevention measures"],
    "testing": ["how to test the fix"],
    "references": ["relevant documentation URLs"]
}}"""

    @staticmethod
    def impact_analysis(findings: List[Dict]) -> str:
        """
        Generate prompt for overall impact analysis.

        Args:
            findings: All findings for impact analysis

        Returns:
            Formatted prompt string
        """
        severity_counts = {}
        for f in findings:
            sev = f.get('severity', 'INFO')
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        cwe_list = list(set(f.get('cwe_id') for f in findings if f.get('cwe_id')))

        return f"""Analyze the overall security impact of these findings.

## Summary
- Total Findings: {len(findings)}
- Critical: {severity_counts.get('CRITICAL', 0)}
- High: {severity_counts.get('HIGH', 0)}
- Medium: {severity_counts.get('MEDIUM', 0)}
- Low: {severity_counts.get('LOW', 0)}

## CWE Categories
{', '.join(cwe_list[:15])}

## OWASP Categories
{', '.join(set(f.get('owasp_category', 'Unknown') for f in findings))}

## Analysis Required
1. Overall risk assessment
2. Most critical attack paths
3. Recommended remediation priority
4. Compliance implications (OWASP, PCI-DSS if applicable)

Respond in JSON:
{{
    "risk_rating": "critical/high/medium/low",
    "risk_score": 0.0-10.0,
    "executive_summary": "2-3 sentence summary for executives",
    "critical_paths": ["most dangerous attack scenarios"],
    "remediation_priority": ["ordered list of what to fix first"],
    "compliance_notes": ["relevant compliance implications"]
}}"""
