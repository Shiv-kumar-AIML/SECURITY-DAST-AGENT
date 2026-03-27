"""
HTML Reporter - Generate HTML security reports.
"""

import os
import time
from typing import Any, List
from datetime import datetime

# HTML template (Jinja2-like, but pure Python for simplicity)
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DAST Security Report - {target_url}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f5f5; color: #333; line-height: 1.6; }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
        header {{ background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); color: white; padding: 40px 20px; margin-bottom: 30px; border-radius: 8px; }}
        h1 {{ font-size: 2.5rem; margin-bottom: 10px; }}
        .subtitle {{ opacity: 0.8; font-size: 1.1rem; }}
        .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }}
        .card {{ background: white; border-radius: 8px; padding: 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        .card-title {{ font-size: 0.9rem; color: #666; margin-bottom: 5px; text-transform: uppercase; }}
        .card-value {{ font-size: 2rem; font-weight: bold; }}
        .risk-critical {{ color: #dc2626; }}
        .risk-high {{ color: #ea580c; }}
        .risk-medium {{ color: #d97706; }}
        .risk-low {{ color: #2563eb; }}
        .risk-info {{ color: #6b7280; }}
        .findings {{ margin-top: 30px; }}
        .finding {{ background: white; border-radius: 8px; margin-bottom: 15px; overflow: hidden; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        .finding-header {{ padding: 15px 20px; display: flex; justify-content: space-between; align-items: center; cursor: pointer; }}
        .finding-header:hover {{ background: #f9f9f9; }}
        .severity-badge {{ padding: 4px 12px; border-radius: 20px; font-size: 0.8rem; font-weight: 600; text-transform: uppercase; }}
        .severity-CRITICAL {{ background: #fee2e2; color: #dc2626; }}
        .severity-HIGH {{ background: #ffedd5; color: #ea580c; }}
        .severity-MEDIUM {{ background: #fef3c7; color: #d97706; }}
        .severity-LOW {{ background: #dbeafe; color: #2563eb; }}
        .severity-INFO {{ background: #f3f4f6; color: #6b7280; }}
        .finding-details {{ padding: 20px; border-top: 1px solid #eee; display: none; }}
        .finding.open .finding-details {{ display: block; }}
        .detail-group {{ margin-bottom: 15px; }}
        .detail-label {{ font-weight: 600; color: #666; font-size: 0.9rem; margin-bottom: 5px; }}
        .detail-value {{ background: #f9f9f9; padding: 10px; border-radius: 4px; font-family: monospace; word-break: break-all; }}
        .evidence {{ background: #1a1a2e; color: #10b981; padding: 15px; border-radius: 4px; overflow-x: auto; }}
        footer {{ text-align: center; padding: 30px; color: #666; font-size: 0.9rem; }}
        .tech-stack {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }}
        .tech-tag {{ background: #e0e7ff; color: #4338ca; padding: 4px 10px; border-radius: 4px; font-size: 0.85rem; }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>Security Assessment Report</h1>
            <p class="subtitle">{target_url}</p>
            <p class="subtitle">Generated: {generated_at}</p>
        </header>

        <div class="summary">
            <div class="card">
                <div class="card-title">Risk Score</div>
                <div class="card-value {risk_class}">{risk_score}/10</div>
            </div>
            <div class="card">
                <div class="card-title">Total Findings</div>
                <div class="card-value">{total_findings}</div>
            </div>
            <div class="card">
                <div class="card-title">Critical</div>
                <div class="card-value risk-critical">{critical_count}</div>
            </div>
            <div class="card">
                <div class="card-title">High</div>
                <div class="card-value risk-high">{high_count}</div>
            </div>
            <div class="card">
                <div class="card-title">Medium</div>
                <div class="card-value risk-medium">{medium_count}</div>
            </div>
            <div class="card">
                <div class="card-title">Scan Duration</div>
                <div class="card-value">{duration}s</div>
            </div>
        </div>

        <div class="card">
            <div class="card-title">Technology Stack</div>
            <div class="tech-stack">
                {tech_stack_html}
            </div>
        </div>

        <div class="findings">
            <h2 style="margin-bottom: 20px;">Findings ({total_findings})</h2>
            {findings_html}
        </div>

        <footer>
            <p>Generated by DAST-Agent | {generated_at}</p>
        </footer>
    </div>

    <script>
        document.querySelectorAll('.finding-header').forEach(header => {{
            header.addEventListener('click', () => {{
                header.closest('.finding').classList.toggle('open');
            }});
        }});
    </script>
</body>
</html>
"""

FINDING_TEMPLATE = """
<div class="finding">
    <div class="finding-header">
        <div>
            <strong>{title}</strong>
            <div style="color: #666; font-size: 0.9rem; margin-top: 5px;">{url}</div>
        </div>
        <span class="severity-badge severity-{severity}">{severity}</span>
    </div>
    <div class="finding-details">
        <div class="detail-group">
            <div class="detail-label">Description</div>
            <div class="detail-value">{description}</div>
        </div>
        <div class="detail-group">
            <div class="detail-label">CWE ID</div>
            <div class="detail-value">{cwe_id}</div>
        </div>
        <div class="detail-group">
            <div class="detail-label">Method / Parameter</div>
            <div class="detail-value">{method} - {parameter}</div>
        </div>
        {payload_section}
        {evidence_section}
        {remediation_section}
    </div>
</div>
"""


class HTMLReporter:
    """
    Generates HTML security reports from scan results.
    """

    def __init__(self, scan_result: Any = None):
        self.scan_result = scan_result

    def generate(self, scan_result: Any = None) -> str:
        """
        Generate HTML report.

        Args:
            scan_result: ScanResult object

        Returns:
            HTML string
        """
        result = scan_result or self.scan_result
        if not result:
            return self._empty_report()

        findings = result.get_confirmed() if hasattr(result, "get_confirmed") else result.findings
        severity_counts = getattr(result, "severity_counts", {}) or self._count_severities(findings)

        # Generate findings HTML
        findings_html = ""
        for finding in findings:
            findings_html += self._render_finding(finding)

        # Generate tech stack HTML
        tech_stack = getattr(result, "tech_stack", []) or []
        tech_stack_html = "".join([
            f'<span class="tech-tag">{tech}</span>' for tech in tech_stack
        ]) or '<span class="tech-tag">Unknown</span>'

        # Determine risk class
        risk_score = getattr(result, "risk_score", 0) or 0
        if risk_score >= 8:
            risk_class = "risk-critical"
        elif risk_score >= 6:
            risk_class = "risk-high"
        elif risk_score >= 4:
            risk_class = "risk-medium"
        else:
            risk_class = "risk-low"

        return HTML_TEMPLATE.format(
            target_url=getattr(result, "target_url", "Unknown"),
            generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC"),
            risk_score=round(risk_score, 1),
            risk_class=risk_class,
            total_findings=len(findings),
            critical_count=severity_counts.get("CRITICAL", 0),
            high_count=severity_counts.get("HIGH", 0),
            medium_count=severity_counts.get("MEDIUM", 0),
            duration=round(getattr(result, "duration", 0), 1),
            tech_stack_html=tech_stack_html,
            findings_html=findings_html or "<p>No findings.</p>",
        )

    def _render_finding(self, finding: Any) -> str:
        """Render a single finding."""
        if hasattr(finding, "to_dict"):
            f = finding.to_dict()
        elif isinstance(finding, dict):
            f = finding
        else:
            return ""

        # Build optional sections
        payload_section = ""
        if f.get("payload_used"):
            payload_section = f'''
            <div class="detail-group">
                <div class="detail-label">Payload Used</div>
                <div class="evidence">{self._escape(f.get("payload_used", ""))}</div>
            </div>
            '''

        evidence_section = ""
        if f.get("evidence"):
            evidence_section = f'''
            <div class="detail-group">
                <div class="detail-label">Evidence</div>
                <div class="evidence">{self._escape(f.get("evidence", "")[:500])}</div>
            </div>
            '''

        remediation_section = ""
        if f.get("remediation"):
            remediation_section = f'''
            <div class="detail-group">
                <div class="detail-label">Remediation</div>
                <div class="detail-value">{self._escape(f.get("remediation", ""))}</div>
            </div>
            '''

        return FINDING_TEMPLATE.format(
            title=self._escape(f.get("title", "Unknown")),
            url=self._escape(f.get("url", "")),
            severity=f.get("severity", "INFO"),
            description=self._escape(f.get("description", "")),
            cwe_id=f.get("cwe_id", "N/A"),
            method=f.get("method", "GET"),
            parameter=f.get("parameter", "N/A"),
            payload_section=payload_section,
            evidence_section=evidence_section,
            remediation_section=remediation_section,
        )

    def _escape(self, text: str) -> str:
        """Escape HTML special characters."""
        if not text:
            return ""
        return (
            str(text)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;")
        )

    def _count_severities(self, findings: List[Any]) -> dict:
        """Count findings by severity."""
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in findings:
            sev = f.get("severity") if isinstance(f, dict) else getattr(f, "severity", "INFO")
            if hasattr(sev, "value"):
                sev = sev.value
            if sev in counts:
                counts[sev] += 1
        return counts

    def _empty_report(self) -> str:
        """Generate empty report."""
        return HTML_TEMPLATE.format(
            target_url="No scan data",
            generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC"),
            risk_score=0,
            risk_class="risk-low",
            total_findings=0,
            critical_count=0,
            high_count=0,
            medium_count=0,
            duration=0,
            tech_stack_html='<span class="tech-tag">N/A</span>',
            findings_html="<p>No scan data available.</p>",
        )

    def save(self, path: str, scan_result: Any = None):
        """Save HTML report to file."""
        with open(path, "w") as f:
            f.write(self.generate(scan_result))
