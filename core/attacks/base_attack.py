"""
Base Attack Module — abstract base class for all DAST attack modules.
Each attack module provides payloads, detection logic, and response analysis.
"""
import time
import asyncio
from abc import ABC, abstractmethod
from typing import Optional
from dataclasses import dataclass, field

import httpx

from ..models import Finding, Severity, FindingSource
from ..constants import SCANNER_USER_AGENT
from ..llm_provider import LLMProvider


@dataclass
class AttackResult:
    """Result from a single attack attempt."""
    success: bool = False
    payload: str = ""
    response_code: int = 0
    response_body: str = ""
    response_headers: dict = field(default_factory=dict)
    response_time: float = 0.0
    evidence: str = ""


class BaseAttack(ABC):
    """Abstract base class for all attack modules."""

    name: str = "base"
    display_name: str = "Base Attack"
    cwe_id: str = ""
    owasp_category: str = ""
    finding_source: FindingSource = FindingSource.TOOL_CUSTOM

    # Common query params to auto-probe on parameterless endpoints
    _COMMON_PARAMS = [
        "id", "q", "search", "query", "page", "user", "name",
        "email", "token", "callback", "redirect", "url",
        "file", "path",
    ]

    def __init__(self, llm: Optional[LLMProvider] = None, scope_enforcer=None):
        self.llm = llm
        self._client = None
        self.scope_enforcer = scope_enforcer

    def execute(self, url: str, method: str = "GET", parameters: list = None,
                headers: dict = None, safe_mode: bool = True,
                mutation_level: str = "medium") -> list[Finding]:
        """Execute attack against an endpoint."""
        findings = []
        parameters = parameters or []
        headers = headers or {}
        headers.setdefault("User-Agent", SCANNER_USER_AGENT)

        payloads = self.get_payloads(mutation_level)

        # ── Test known parameters ──
        for param in parameters:
            param_name = param.get("name", "")
            if not param_name:
                continue

            param_type = param.get("type", "query")

            for payload in payloads:
                if safe_mode and self._is_destructive(payload):
                    continue

                try:
                    result = self._send_request(
                        url=url,
                        method=method,
                        param_name=param_name,
                        payload=payload,
                        headers=headers,
                        param_type=param_type,
                    )

                    if self.detect_vulnerability(result, payload):
                        finding = self._create_finding(
                            url=url,
                            method=method,
                            parameter=param_name,
                            payload=payload,
                            result=result,
                        )
                        findings.append(finding)
                        break  # One finding per param is enough

                except Exception:
                    continue

        # ── Auto-probe common params on parameterless endpoints ──
        if not parameters:
            # Method 1: Try common query params with limited payloads
            for param_name in self._COMMON_PARAMS:
                for payload in payloads[:2]:  # Only top 2 payloads per param
                    try:
                        result = self._send_request(
                            url=url, method="GET",
                            param_name=param_name,
                            payload=payload,
                            headers=headers,
                            param_type="query",
                        )
                        if self.detect_vulnerability(result, payload):
                            finding = self._create_finding(
                                url=url, method="GET",
                                parameter=param_name,
                                payload=payload, result=result,
                            )
                            findings.append(finding)
                            break
                    except Exception:
                        continue

            # Method 2: Path injection (existing, but limited to 3)
            for payload in payloads[:3]:
                try:
                    result = self._send_request(
                        url=f"{url}/{payload}" if not url.endswith("/") else f"{url}{payload}",
                        method="GET",
                        param_name="path",
                        payload=payload,
                        headers=headers,
                    )
                    if self.detect_vulnerability(result, payload):
                        finding = self._create_finding(
                            url=url, method="GET",
                            parameter="path", payload=payload, result=result,
                        )
                        findings.append(finding)
                        break
                except Exception:
                    continue

            # Method 3: JSON body injection for API endpoints
            if method in ("POST", "PUT", "PATCH"):
                for payload in payloads[:2]:
                    try:
                        result = self._send_json_request(
                            url=url, method=method,
                            payload=payload,
                            headers=headers,
                        )
                        if self.detect_vulnerability(result, payload):
                            finding = self._create_finding(
                                url=url, method=method,
                                parameter="json_body", payload=payload, result=result,
                            )
                            findings.append(finding)
                            break
                    except Exception:
                        continue

        return findings

    def _send_request(self, url: str, method: str, param_name: str,
                      payload: str, headers: dict,
                      param_type: str = "query") -> AttackResult:
        """Send a single attack request — through ScopeEnforcer if available."""
        result = AttackResult(payload=payload)

        try:
            start = time.time()

            if self.scope_enforcer:
                # Route through ScopeEnforcer (rate limiting + domain check)
                if method.upper() == "GET" or param_type == "query":
                    resp = self.scope_enforcer.request(
                        method=method.upper(), url=url,
                        params={param_name: payload},
                        headers=headers,
                        follow_redirects=True,
                    )
                elif param_type == "json":
                    resp = self.scope_enforcer.request(
                        method=method.upper(), url=url,
                        json_body={param_name: payload},
                        headers={**headers, "Content-Type": "application/json"},
                        follow_redirects=True,
                    )
                else:
                    resp = self.scope_enforcer.request(
                        method=method.upper(), url=url,
                        data={param_name: payload},
                        headers=headers,
                        follow_redirects=True,
                    )
            else:
                # Fallback: direct httpx
                if method.upper() == "GET" or param_type == "query":
                    resp = httpx.get(
                        url, params={param_name: payload},
                        headers=headers, timeout=15, verify=False, follow_redirects=True,
                    )
                elif param_type == "json":
                    resp = httpx.request(
                        method=method.upper(), url=url,
                        json={param_name: payload},
                        headers={**headers, "Content-Type": "application/json"},
                        timeout=15, verify=False, follow_redirects=True,
                    )
                else:
                    resp = httpx.request(
                        method=method.upper(), url=url,
                        data={param_name: payload},
                        headers=headers, timeout=15, verify=False, follow_redirects=True,
                    )

            result.response_code = resp.status_code
            result.response_body = resp.text[:10000]  # Cap response
            result.response_headers = dict(resp.headers)
            result.response_time = time.time() - start

        except httpx.TimeoutException:
            result.response_time = 15.0
            result.evidence = "Request timed out"
        except Exception as e:
            result.evidence = f"Error: {str(e)[:200]}"

        return result

    def _send_json_request(self, url: str, method: str,
                           payload: str, headers: dict) -> AttackResult:
        """Send a JSON body payload — wraps payload in common key names."""
        result = AttackResult(payload=payload)
        json_body = {"input": payload, "data": payload, "value": payload}

        try:
            start = time.time()
            if self.scope_enforcer:
                resp = self.scope_enforcer.request(
                    method=method.upper(), url=url,
                    json_body=json_body,
                    headers={**headers, "Content-Type": "application/json"},
                    follow_redirects=True,
                )
            else:
                resp = httpx.request(
                    method=method.upper(), url=url,
                    json=json_body,
                    headers={**headers, "Content-Type": "application/json"},
                    timeout=15, verify=False, follow_redirects=True,
                )

            result.response_code = resp.status_code
            result.response_body = resp.text[:10000]
            result.response_headers = dict(resp.headers)
            result.response_time = time.time() - start

        except httpx.TimeoutException:
            result.response_time = 15.0
            result.evidence = "Request timed out"
        except Exception as e:
            result.evidence = f"Error: {str(e)[:200]}"

        return result

    def _create_finding(self, url: str, method: str, parameter: str,
                        payload: str, result: AttackResult) -> Finding:
        """Create a Finding from an attack result."""
        return Finding(
            title=f"{self.display_name} — {parameter}",
            description=self._build_description(url, parameter, payload, result),
            severity=self._assess_severity(result),
            source=self.finding_source,
            url=url,
            endpoint=url,
            method=method,
            parameter=parameter,
            payload_used=payload,
            evidence=result.evidence,
            response_code=result.response_code,
            response_snippet=result.response_body[:500],
            cwe_id=self.cwe_id,
            owasp_category=self.owasp_category,
            confidence=self._calc_confidence(result),
            response_headers=result.response_headers,
        )

    @abstractmethod
    def get_payloads(self, mutation_level: str = "medium") -> list[str]:
        """Return payloads for this attack type."""
        ...

    @abstractmethod
    def detect_vulnerability(self, result: AttackResult, payload: str) -> bool:
        """Analyze response to determine if vulnerability was triggered."""
        ...

    def _assess_severity(self, result: AttackResult) -> Severity:
        """Default severity assessment. Override in subclasses."""
        return Severity.MEDIUM

    def _calc_confidence(self, result: AttackResult) -> float:
        """Calculate confidence score for the finding."""
        if result.evidence:
            return 0.8
        return 0.5

    def _build_description(self, url: str, param: str, payload: str,
                           result: AttackResult) -> str:
        """Build a human-readable description."""
        return (
            f"Potential {self.display_name} vulnerability detected in parameter '{param}' "
            f"at {url}. Payload '{payload[:50]}' triggered a suspicious response "
            f"(HTTP {result.response_code}). {result.evidence}"
        )

    def _is_destructive(self, payload: str) -> bool:
        """Check if a payload could be destructive."""
        destructive_keywords = [
            "DROP TABLE", "DELETE FROM", "TRUNCATE", "rm -rf",
            "shutdown", "FORMAT C:", "dd if=",
        ]
        return any(kw.lower() in payload.lower() for kw in destructive_keywords)
