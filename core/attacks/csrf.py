"""
CSRF Attack Module — Cross-Site Request Forgery detection.
Tests for missing CSRF tokens and SameSite cookie attributes.
"""
import httpx
from .base_attack import BaseAttack, AttackResult
from ..models import Finding, Severity, FindingSource
from ..constants import SCANNER_USER_AGENT


class CSRFAttack(BaseAttack):
    name = "csrf"
    display_name = "Cross-Site Request Forgery (CSRF)"
    cwe_id = "CWE-352"
    owasp_category = "A01:2021 Broken Access Control"
    finding_source = FindingSource.ATTACK_CSRF

    CSRF_TOKEN_NAMES = {
        "csrf", "csrftoken", "_csrf", "csrf_token", "xsrf",
        "_token", "authenticity_token", "__requestverificationtoken",
        "csrfmiddlewaretoken", "anti-forgery-token",
    }

    def get_payloads(self, mutation_level: str = "medium") -> list[str]:
        # CSRF doesn't use traditional payloads — it's about absence of protections
        return [""]

    def execute(self, url: str, method: str = "GET", parameters: list = None,
                headers: dict = None, safe_mode: bool = True,
                mutation_level: str = "medium") -> list[Finding]:
        """Check for CSRF vulnerabilities on state-changing endpoints."""
        findings = []
        headers = headers or {}
        headers.setdefault("User-Agent", SCANNER_USER_AGENT)

        # CSRF only matters for state-changing methods
        if method.upper() == "GET":
            return findings

        try:
            # Test 1: Can we submit without CSRF token?
            finding = self._test_no_token(url, method, parameters, headers)
            if finding:
                findings.append(finding)

            # Test 2: Check cookie SameSite attributes
            finding = self._test_cookie_samesite(url, headers)
            if finding:
                findings.append(finding)

        except Exception:
            pass

        return findings

    def _test_no_token(self, url: str, method: str, parameters: list,
                       headers: dict) -> Finding | None:
        """Test if the endpoint accepts requests without CSRF token."""
        # Build form data without any CSRF token
        data = {}
        for param in (parameters or []):
            name = param.get("name", "")
            if name.lower() not in self.CSRF_TOKEN_NAMES:
                data[name] = param.get("value", "test")

        try:
            resp = httpx.request(
                method=method.upper(), url=url,
                data=data, headers=headers,
                timeout=15, verify=False, follow_redirects=True,
            )

            # If request succeeds without CSRF token → vulnerable
            if resp.status_code in (200, 201, 301, 302, 303):
                # Check if any form on this page has CSRF token
                has_csrf_in_form = any(
                    token_name in resp.text.lower()
                    for token_name in self.CSRF_TOKEN_NAMES
                )

                if not has_csrf_in_form:
                    return Finding(
                        title=f"Missing CSRF Protection — {method} {url}",
                        description=(
                            f"The endpoint {url} accepts {method} requests without "
                            f"a CSRF token. This allows attackers to forge requests "
                            f"on behalf of authenticated users."
                        ),
                        severity=Severity.MEDIUM,
                        source=self.finding_source,
                        url=url,
                        endpoint=url,
                        method=method,
                        evidence=f"Request accepted without CSRF token (HTTP {resp.status_code})",
                        response_code=resp.status_code,
                        cwe_id=self.cwe_id,
                        owasp_category=self.owasp_category,
                        confidence=0.7,
                        remediation=(
                            "Implement CSRF tokens using a framework-provided mechanism "
                            "(e.g., Django CSRF middleware, Express csurf). "
                            "Also set SameSite=Strict on session cookies."
                        ),
                    )
        except Exception:
            pass

        return None

    def _test_cookie_samesite(self, url: str, headers: dict) -> Finding | None:
        """Check if session cookies have proper SameSite attribute."""
        try:
            resp = httpx.get(url, headers=headers, timeout=15, verify=False)

            for cookie_header in resp.headers.get_list("set-cookie"):
                cookie_lower = cookie_header.lower()

                # Check session-like cookies
                is_session = any(
                    name in cookie_lower
                    for name in ["session", "sid", "token", "auth", "jwt"]
                )

                if is_session:
                    has_samesite = "samesite" in cookie_lower
                    has_strict = "samesite=strict" in cookie_lower
                    has_lax = "samesite=lax" in cookie_lower

                    if not has_samesite:
                        cookie_name = cookie_header.split("=")[0].strip()
                        return Finding(
                            title=f"Session Cookie Missing SameSite — {cookie_name}",
                            description=(
                                f"The session cookie '{cookie_name}' does not have the SameSite "
                                f"attribute set. This makes it vulnerable to CSRF attacks."
                            ),
                            severity=Severity.LOW,
                            source=self.finding_source,
                            url=url,
                            evidence=f"Cookie header: {cookie_header[:200]}",
                            cwe_id="CWE-1275",
                            owasp_category=self.owasp_category,
                            confidence=0.9,
                            remediation="Set SameSite=Strict or SameSite=Lax on session cookies.",
                        )
        except Exception:
            pass

        return None

    def detect_vulnerability(self, result: AttackResult, payload: str) -> bool:
        return False  # CSRF uses custom execute()
