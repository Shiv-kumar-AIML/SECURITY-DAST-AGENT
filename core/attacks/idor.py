"""
IDOR Attack Module — Insecure Direct Object Reference detection.
Tests for authorization bypass through parameter manipulation.
"""
import json
from .base_attack import BaseAttack, AttackResult
from ..models import Severity, FindingSource


class IDORAttack(BaseAttack):
    name = "idor"
    display_name = "Insecure Direct Object Reference (IDOR)"
    cwe_id = "CWE-639"
    owasp_category = "A01:2021 Broken Access Control"
    finding_source = FindingSource.ATTACK_IDOR

    PAYLOADS = {
        "low": ["1", "2", "0", "999999"],
        "medium": [
            "1", "2", "0", "999999", "-1",
            "admin", "root", "test",
            "../1", "1%00",
            "00000000-0000-0000-0000-000000000001",
        ],
        "high": [
            "1", "2", "0", "999999", "-1", "2147483647",
            "admin", "root", "test", "system",
            "../1", "1%00", "1/**/",
            "00000000-0000-0000-0000-000000000001",
            "00000000-0000-0000-0000-000000000000",
            "${1+1}", "{{1+1}}",
            "null", "undefined", "true", "false",
            "[]", "{}", "''",
        ],
    }

    # Parameters likely vulnerable to IDOR
    IDOR_PARAMS = {
        "id", "user_id", "userid", "uid", "account_id", "accountid",
        "order_id", "orderid", "profile_id", "profileid",
        "document_id", "doc_id", "file_id", "record_id",
        "customer_id", "member_id", "project_id",
    }

    def get_payloads(self, mutation_level: str = "medium") -> list[str]:
        return self.PAYLOADS.get(mutation_level, self.PAYLOADS["medium"])

    def execute(self, url: str, method: str = "GET", parameters: list = None,
                headers: dict = None, safe_mode: bool = True,
                mutation_level: str = "medium") -> list:
        """Override to focus on ID-like parameters."""
        findings = []
        parameters = parameters or []
        headers = headers or {}

        payloads = self.get_payloads(mutation_level)

        for param in parameters:
            param_name = param.get("name", "").lower()

            # Only test parameters that look like object references
            is_idor_param = (
                param_name in self.IDOR_PARAMS
                or "id" in param_name
                or "num" in param_name
                or "key" in param_name
            )
            if not is_idor_param:
                continue

            # Get a baseline response first
            baseline = self._send_request(
                url=url, method=method,
                param_name=param.get("name", ""),
                payload=param.get("value", "1"),
                headers=headers,
            )

            for payload in payloads:
                if safe_mode and method.upper() in ("DELETE", "PUT"):
                    continue

                try:
                    result = self._send_request(
                        url=url, method=method,
                        param_name=param.get("name", ""),
                        payload=payload,
                        headers=headers,
                    )

                    if self._detect_idor(result, baseline, payload, param.get("name", "")):
                        finding = self._create_finding(
                            url=url, method=method,
                            parameter=param.get("name", ""),
                            payload=payload, result=result,
                        )
                        findings.append(finding)
                        break

                except Exception:
                    continue

        return findings

    def detect_vulnerability(self, result: AttackResult, payload: str) -> bool:
        """Basic detection (used by base class path testing)."""
        return False  # IDOR needs baseline comparison

    def _detect_idor(self, result: AttackResult, baseline: AttackResult,
                     payload: str, param_name: str) -> bool:
        """Detect IDOR by comparing responses with different object references."""

        # If manipulated ID returns 200 with different data → IDOR
        if result.response_code == 200 and baseline.response_code == 200:
            if result.response_body != baseline.response_body:
                # Check if the response contains meaningful data
                try:
                    data = json.loads(result.response_body)
                    if isinstance(data, dict) and data:
                        result.evidence = (
                            f"Different data returned for {param_name}={payload} "
                            f"vs original — potential IDOR"
                        )
                        return True
                except (json.JSONDecodeError, TypeError):
                    # HTML response — check for content differences
                    if len(result.response_body) > 100 and abs(len(result.response_body) - len(baseline.response_body)) > 50:
                        result.evidence = (
                            f"Response content differs significantly for {param_name}={payload}"
                        )
                        return True

        # Negative ID or zero returns data → broken access
        if payload in ("0", "-1", "999999") and result.response_code == 200:
            if len(result.response_body) > 100:
                result.evidence = f"Edge-case ID ({payload}) returned data — potential IDOR"
                return True

        return False

    def _assess_severity(self, result: AttackResult) -> Severity:
        return Severity.HIGH  # IDOR is always at least HIGH
