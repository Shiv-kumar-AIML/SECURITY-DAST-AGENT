"""
SARIF Writer - Static Analysis Results Interchange Format output.
Produces SARIF 2.1.0 compliant reports for CI/CD integration.
"""

import json
import time
from typing import List, Dict, Any, Optional
from datetime import datetime


class SARIFWriter:
    """
    Generates SARIF 2.1.0 compliant reports.

    SARIF is supported by GitHub Code Scanning, Azure DevOps,
    and many other security tools.
    """

    SARIF_VERSION = "2.1.0"
    SCHEMA_URI = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

    # CWE to SARIF rule mappings
    RULE_DEFINITIONS = {
        "CWE-79": {
            "id": "DAST-XSS",
            "name": "CrossSiteScripting",
            "shortDescription": "Cross-site scripting (XSS) vulnerability",
            "fullDescription": "User-supplied input is echoed back in the response without proper encoding, allowing script injection.",
            "helpUri": "https://cwe.mitre.org/data/definitions/79.html",
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "xss", "injection"]},
        },
        "CWE-89": {
            "id": "DAST-SQLI",
            "name": "SQLInjection",
            "shortDescription": "SQL injection vulnerability",
            "fullDescription": "User-supplied input is included in SQL queries without proper sanitization.",
            "helpUri": "https://cwe.mitre.org/data/definitions/89.html",
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "sqli", "injection"]},
        },
        "CWE-918": {
            "id": "DAST-SSRF",
            "name": "ServerSideRequestForgery",
            "shortDescription": "Server-Side Request Forgery (SSRF) vulnerability",
            "fullDescription": "The application makes requests to attacker-controlled URLs.",
            "helpUri": "https://cwe.mitre.org/data/definitions/918.html",
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "ssrf"]},
        },
        "CWE-639": {
            "id": "DAST-IDOR",
            "name": "InsecureDirectObjectReference",
            "shortDescription": "Insecure Direct Object Reference (IDOR)",
            "fullDescription": "The application exposes internal object references without proper authorization.",
            "helpUri": "https://cwe.mitre.org/data/definitions/639.html",
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "authorization"]},
        },
        "CWE-352": {
            "id": "DAST-CSRF",
            "name": "CrossSiteRequestForgery",
            "shortDescription": "Cross-Site Request Forgery (CSRF)",
            "fullDescription": "State-changing requests lack CSRF protection.",
            "helpUri": "https://cwe.mitre.org/data/definitions/352.html",
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "csrf"]},
        },
        "CWE-287": {
            "id": "DAST-AUTH-BYPASS",
            "name": "AuthenticationBypass",
            "shortDescription": "Authentication Bypass vulnerability",
            "fullDescription": "Protected resources can be accessed without proper authentication.",
            "helpUri": "https://cwe.mitre.org/data/definitions/287.html",
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "authentication"]},
        },
        "CWE-693": {
            "id": "DAST-HEADERS",
            "name": "MissingSecurityHeaders",
            "shortDescription": "Missing security headers",
            "fullDescription": "Important security headers are missing from the response.",
            "helpUri": "https://cwe.mitre.org/data/definitions/693.html",
            "defaultConfiguration": {"level": "note"},
            "properties": {"tags": ["security", "configuration"]},
        },
        "CWE-1336": {
            "id": "DAST-SSTI",
            "name": "ServerSideTemplateInjection",
            "shortDescription": "Server-Side Template Injection (SSTI)",
            "fullDescription": "User input is processed by a template engine without sanitization.",
            "helpUri": "https://cwe.mitre.org/data/definitions/1336.html",
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "injection", "rce"]},
        },
        "CWE-601": {
            "id": "DAST-REDIRECT",
            "name": "OpenRedirect",
            "shortDescription": "Open Redirect vulnerability",
            "fullDescription": "The application redirects users to attacker-controlled URLs.",
            "helpUri": "https://cwe.mitre.org/data/definitions/601.html",
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "redirect"]},
        },
    }

    def __init__(self, scan_result: Any = None):
        self.scan_result = scan_result
        self.rules_used = set()

    def generate(self, scan_result: Any = None) -> dict:
        """
        Generate SARIF report from scan results.

        Args:
            scan_result: ScanResult object

        Returns:
            SARIF-compliant dictionary
        """
        result = scan_result or self.scan_result
        if not result:
            return self._empty_report()

        # Collect used rules
        findings = result.get_confirmed() if hasattr(result, "get_confirmed") else result.findings
        for finding in findings:
            cwe = getattr(finding, "cwe_id", None) or finding.get("cwe_id", "")
            if cwe in self.RULE_DEFINITIONS:
                self.rules_used.add(cwe)

        return {
            "$schema": self.SCHEMA_URI,
            "version": self.SARIF_VERSION,
            "runs": [
                {
                    "tool": self._tool_component(),
                    "results": self._results(findings),
                    "invocations": [self._invocation(result)],
                }
            ],
        }

    def _empty_report(self) -> dict:
        """Generate empty SARIF report."""
        return {
            "$schema": self.SCHEMA_URI,
            "version": self.SARIF_VERSION,
            "runs": [
                {
                    "tool": self._tool_component(),
                    "results": [],
                }
            ],
        }

    def _tool_component(self) -> dict:
        """Generate tool component."""
        rules = [
            self._rule_definition(cwe)
            for cwe in sorted(self.rules_used)
        ]

        return {
            "driver": {
                "name": "DAST-Agent",
                "version": "1.0.0",
                "informationUri": "https://github.com/dast-agent",
                "rules": rules,
            }
        }

    def _rule_definition(self, cwe_id: str) -> dict:
        """Generate rule definition from CWE."""
        rule = self.RULE_DEFINITIONS.get(cwe_id, {})
        return {
            "id": rule.get("id", f"DAST-{cwe_id}"),
            "name": rule.get("name", cwe_id),
            "shortDescription": {"text": rule.get("shortDescription", "Security issue")},
            "fullDescription": {"text": rule.get("fullDescription", "A security vulnerability was detected.")},
            "helpUri": rule.get("helpUri", f"https://cwe.mitre.org/data/definitions/{cwe_id.replace('CWE-', '')}.html"),
            "defaultConfiguration": rule.get("defaultConfiguration", {"level": "warning"}),
            "properties": rule.get("properties", {}),
        }

    def _results(self, findings: List[Any]) -> List[dict]:
        """Convert findings to SARIF results."""
        results = []
        for finding in findings:
            # Handle both dataclass and dict findings
            if hasattr(finding, "to_dict"):
                f = finding.to_dict()
            elif isinstance(finding, dict):
                f = finding
            else:
                continue

            cwe_id = f.get("cwe_id", "")
            rule = self.RULE_DEFINITIONS.get(cwe_id, {})

            result = {
                "ruleId": rule.get("id", f"DAST-{cwe_id}" if cwe_id else "DAST-UNKNOWN"),
                "level": self._severity_to_level(f.get("severity", "INFO")),
                "message": {
                    "text": f.get("description", f.get("title", "Security issue detected")),
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f.get("url", ""),
                                "uriBaseId": "WEBROOT",
                            },
                        },
                        "logicalLocations": [
                            {
                                "name": f.get("endpoint", f.get("url", "")),
                                "kind": "endpoint",
                            }
                        ],
                    }
                ],
                "fingerprints": {
                    "primaryLocationLineHash": self._fingerprint(f),
                },
            }

            # Add evidence if available
            if f.get("evidence"):
                result["attachments"] = [
                    {
                        "description": {"text": "Evidence"},
                        "contents": {"text": f.get("evidence", "")[:1000]},
                    }
                ]

            # Add payload used
            if f.get("payload_used"):
                result["properties"] = {
                    "payload": f.get("payload_used"),
                    "parameter": f.get("parameter", ""),
                    "method": f.get("method", "GET"),
                }

            results.append(result)

        return results

    def _invocation(self, result: Any) -> dict:
        """Generate invocation object."""
        return {
            "executionSuccessful": True,
            "startTimeUtc": datetime.utcfromtimestamp(
                getattr(result, "scan_start", time.time())
            ).isoformat() + "Z",
            "endTimeUtc": datetime.utcnow().isoformat() + "Z",
        }

    def _severity_to_level(self, severity: str) -> str:
        """Map severity to SARIF level."""
        mapping = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
            "INFO": "none",
        }
        return mapping.get(severity.upper(), "warning")

    def _fingerprint(self, finding: dict) -> str:
        """Generate stable fingerprint for deduplication."""
        import hashlib
        content = f"{finding.get('url', '')}:{finding.get('cwe_id', '')}:{finding.get('parameter', '')}"
        return hashlib.sha256(content.encode()).hexdigest()[:16]

    def to_json(self, scan_result: Any = None, indent: int = 2) -> str:
        """Generate SARIF JSON string."""
        return json.dumps(self.generate(scan_result), indent=indent)

    def save(self, path: str, scan_result: Any = None):
        """Save SARIF report to file."""
        with open(path, "w") as f:
            f.write(self.to_json(scan_result))
