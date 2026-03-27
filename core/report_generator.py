"""
DAST-Agent Report Generator — JSON + PDF report generation.
"""
import json
import time
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

from .models import ScanResult, Severity
from .constants import REPORTS_DIR


class ReportGenerator:
    """Generates professional security reports from scan results."""

    def __init__(self, scan_result: ScanResult):
        self.result = scan_result
        self.reports_dir = REPORTS_DIR
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def generate(self, formats: list[str] = None) -> dict[str, str]:
        """Generate reports in requested formats. Returns {format: filepath}."""
        formats = formats or ["json"]
        paths = {}

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_name = f"dast_scan_{timestamp}"

        if "json" in formats:
            paths["json"] = self._generate_json(base_name)

        if "pdf" in formats:
            paths["pdf"] = self._generate_pdf(base_name)

        if "sarif" in formats:
            paths["sarif"] = self._generate_sarif(base_name)

        if "html" in formats:
            paths["html"] = self._generate_html(base_name)

        return paths

    def _generate_json(self, base_name: str) -> str:
        """Generate JSON report."""
        filepath = self.reports_dir / f"{base_name}.json"

        report = {
            "report_metadata": {
                "generated_at": datetime.now().isoformat(),
                "scanner": "DAST-Agent v1.0",
                "report_type": "DAST Security Scan",
            },
            "scan_summary": {
                "target_url": self.result.target_url,
                "scan_id": self.result.scan_id,
                "status": self.result.status,
                "duration_seconds": round(self.result.duration, 2),
                "tech_stack": self.result.tech_stack,
                "total_requests": self.result.total_requests,
                "endpoints_discovered": len(self.result.endpoints_discovered),
            },
            "risk_assessment": {
                "risk_score": round(self.result.risk_score, 2),
                "risk_level": self._risk_level(self.result.risk_score),
                "severity_breakdown": self.result.severity_counts,
                "total_findings": len(self.result.get_confirmed()),
            },
            "findings": [f.to_dict() for f in self.result.get_confirmed()],
            "false_positives": [f.to_dict() for f in self.result.findings if f.is_false_positive],
            "errors": self.result.errors,
        }

        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, default=str)

        return str(filepath)

    def _generate_pdf(self, base_name: str) -> str:
        """Generate PDF report."""
        filepath = self.reports_dir / f"{base_name}.pdf"

        try:
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import inch
            from reportlab.lib.colors import HexColor
            from reportlab.platypus import (
                SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
            )
            from reportlab.lib import colors

            doc = SimpleDocTemplate(str(filepath), pagesize=A4,
                                    leftMargin=0.75 * inch, rightMargin=0.75 * inch)
            styles = getSampleStyleSheet()
            elements = []

            # Title
            title_style = ParagraphStyle(
                "CustomTitle", parent=styles["Title"],
                fontSize=24, textColor=HexColor("#1a1a2e"),
                spaceAfter=20,
            )
            elements.append(Paragraph("🛡️ DAST Security Scan Report", title_style))
            elements.append(Spacer(1, 12))

            # Summary
            elements.append(Paragraph(f"<b>Target:</b> {self.result.target_url}", styles["Normal"]))
            elements.append(Paragraph(f"<b>Scan ID:</b> {self.result.scan_id}", styles["Normal"]))
            elements.append(Paragraph(f"<b>Duration:</b> {self.result.duration:.1f}s", styles["Normal"]))
            elements.append(Paragraph(
                f"<b>Risk Score:</b> {self.result.risk_score:.1f}/10 "
                f"({self._risk_level(self.result.risk_score)})", styles["Normal"]))
            elements.append(Spacer(1, 20))

            # Severity summary table
            severity_data = [["Severity", "Count"]]
            for sev in Severity:
                count = self.result.severity_counts.get(sev.value, 0)
                if count > 0:
                    severity_data.append([sev.value, str(count)])

            if len(severity_data) > 1:
                severity_table = Table(severity_data, colWidths=[200, 100])
                severity_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), HexColor("#1a1a2e")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.white]),
                ]))
                elements.append(severity_table)
                elements.append(Spacer(1, 20))

            # Findings
            elements.append(Paragraph("<b>Findings</b>", styles["Heading2"]))
            for finding in self.result.get_confirmed():
                elements.append(Spacer(1, 8))
                elements.append(Paragraph(
                    f"<b>{finding.severity_badge()} {finding.title}</b>",
                    styles["Heading3"]
                ))
                elements.append(Paragraph(f"<b>URL:</b> {finding.url}", styles["Normal"]))
                elements.append(Paragraph(f"<b>CWE:</b> {finding.cwe_id}", styles["Normal"]))
                elements.append(Paragraph(finding.description[:500], styles["Normal"]))
                if finding.remediation:
                    elements.append(Paragraph(
                        f"<b>Remediation:</b> {finding.remediation[:300]}", styles["Normal"]))
                elements.append(Spacer(1, 4))

            doc.build(elements)

        except ImportError:
            # Fallback: write a simple text file
            filepath = self.reports_dir / f"{base_name}.txt"
            with open(filepath, "w") as f:
                f.write(f"DAST Security Scan Report\n")
                f.write(f"Target: {self.result.target_url}\n")
                f.write(f"Risk Score: {self.result.risk_score:.1f}/10\n\n")
                for finding in self.result.get_confirmed():
                    f.write(f"[{finding.severity.value}] {finding.title}\n")
                    f.write(f"  URL: {finding.url}\n")
                    f.write(f"  {finding.description[:200]}\n\n")

        return str(filepath)

    def _risk_level(self, score: float) -> str:
        if score >= 9:
            return "CRITICAL"
        elif score >= 7:
            return "HIGH"
        elif score >= 4:
            return "MEDIUM"
        elif score >= 1:
            return "LOW"
        return "CLEAN"

    def _generate_sarif(self, base_name: str) -> str:
        """Generate SARIF 2.1.0 report for CI/CD integration."""
        filepath = self.reports_dir / f"{base_name}.sarif"

        try:
            from output.sarif_writer import SARIFWriter
            writer = SARIFWriter(self.result)
            sarif_data = writer.generate()

            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(sarif_data, f, indent=2)

        except ImportError:
            # Fallback: basic SARIF structure
            sarif_data = {
                "version": "2.1.0",
                "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
                "runs": [{
                    "tool": {
                        "driver": {
                            "name": "DAST-Agent",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/yourusername/DAST-Agent"
                        }
                    },
                    "results": []
                }]
            }

            for finding in self.result.get_confirmed():
                sarif_data["runs"][0]["results"].append({
                    "ruleId": finding.cwe_id or "UNKNOWN",
                    "level": finding.severity.value.lower(),
                    "message": {"text": finding.title},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.url}
                        }
                    }]
                })

            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(sarif_data, f, indent=2)

        return str(filepath)

    def _generate_html(self, base_name: str) -> str:
        """Generate HTML report."""
        filepath = self.reports_dir / f"{base_name}.html"

        try:
            from output.html_reporter import HTMLReporter
            reporter = HTMLReporter(self.result)
            html_content = reporter.generate()

            with open(filepath, "w", encoding="utf-8") as f:
                f.write(html_content)

        except ImportError:
            # Fallback: basic HTML
            html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>DAST Scan Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
        .header {{ background: #1a1a2e; color: white; padding: 20px; border-radius: 8px; }}
        .summary {{ background: white; padding: 20px; margin: 20px 0; border-radius: 8px; }}
        .finding {{ background: white; padding: 15px; margin: 10px 0; border-left: 4px solid #e74c3c; border-radius: 4px; }}
        .critical {{ border-left-color: #8b0000; }}
        .high {{ border-left-color: #e74c3c; }}
        .medium {{ border-left-color: #f39c12; }}
        .low {{ border-left-color: #3498db; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🛡️ DAST Security Scan Report</h1>
        <p>Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
    </div>

    <div class="summary">
        <h2>Summary</h2>
        <p><strong>Target:</strong> {self.result.target_url}</p>
        <p><strong>Scan ID:</strong> {self.result.scan_id}</p>
        <p><strong>Risk Score:</strong> {self.result.risk_score:.1f}/10 ({self._risk_level(self.result.risk_score)})</p>
        <p><strong>Duration:</strong> {self.result.duration:.1f} seconds</p>
        <p><strong>Findings:</strong> {len(self.result.get_confirmed())}</p>
    </div>

    <h2>Findings</h2>
"""
            for finding in self.result.get_confirmed():
                severity_class = finding.severity.value.lower()
                html_content += f"""
    <div class="finding {severity_class}">
        <h3>[{finding.severity.value}] {finding.title}</h3>
        <p><strong>URL:</strong> {finding.url}</p>
        <p><strong>CWE:</strong> {finding.cwe_id}</p>
        <p>{finding.description}</p>
    </div>
"""
            html_content += """
</body>
</html>
"""
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(html_content)

        return str(filepath)
