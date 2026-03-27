"""
Open Redirect Attack Module - Detects URL redirect vulnerabilities.
"""

from typing import List
from urllib.parse import urlparse, urlencode
from core.attacks.base_attack import BaseAttack, AttackResult
from core.models import Finding, Severity, FindingSource


class OpenRedirectAttack(BaseAttack):
    """
    Open Redirect attack module.
    Detects vulnerabilities where user-controlled URLs can redirect to external sites.
    """

    name = "open_redirect"
    display_name = "Open Redirect"
    cwe_id = "CWE-601"
    owasp_category = "A01:2021 Broken Access Control"
    finding_source = FindingSource.ATTACK_AUTH  # Reuse or add ATTACK_REDIRECT

    # Canary domain for detection
    CANARY_DOMAIN = "evil.com"

    # Redirect parameter names to test
    REDIRECT_PARAMS = [
        "url", "redirect", "redirect_url", "next", "nextUrl",
        "return", "returnUrl", "return_url", "goto", "target",
        "dest", "destination", "redir", "redirect_uri", "continue",
        "forward", "path", "link", "out", "view",
    ]

    PAYLOADS = {
        "low": [
            f"https://{CANARY_DOMAIN}",
            f"//{CANARY_DOMAIN}",
            f"https://{CANARY_DOMAIN}/",
        ],
        "medium": [
            # Standard redirects
            f"https://{CANARY_DOMAIN}",
            f"http://{CANARY_DOMAIN}",
            f"//{CANARY_DOMAIN}",
            f"//{CANARY_DOMAIN}/",

            # URL encoding
            f"https%3A%2F%2F{CANARY_DOMAIN}",
            f"%2F%2F{CANARY_DOMAIN}",

            # Backslash variants
            f"\\\\{CANARY_DOMAIN}",
            f"\\/\\/{CANARY_DOMAIN}",

            # Tab/newline injection
            f"//\t{CANARY_DOMAIN}",
            f"//\n{CANARY_DOMAIN}",

            # Null byte
            f"//{CANARY_DOMAIN}%00",

            # @ symbol confusion
            f"https://target.com@{CANARY_DOMAIN}",
            f"//{CANARY_DOMAIN}\\@target.com",
        ],
        "high": [
            # All medium payloads
            f"https://{CANARY_DOMAIN}",
            f"http://{CANARY_DOMAIN}",
            f"//{CANARY_DOMAIN}",
            f"//{CANARY_DOMAIN}/",

            # Double encoding
            f"https%253A%252F%252F{CANARY_DOMAIN}",

            # Unicode normalization
            f"https://evil。com",  # Full-width dot
            f"https://{CANARY_DOMAIN}%E3%80%82",

            # Domain confusion
            f"https://{CANARY_DOMAIN}%23@target.com",
            f"https://{CANARY_DOMAIN}%3F@target.com",

            # Whitespace variants
            f"// {CANARY_DOMAIN}",
            f"//    {CANARY_DOMAIN}",

            # Protocol handlers
            f"javascript:alert(1)",
            f"data:text/html,<script>alert(1)</script>",
            f"vbscript:msgbox(1)",

            # CRLF injection
            f"//{CANARY_DOMAIN}%0d%0a",

            # Subdomain confusion
            f"https://target.com.{CANARY_DOMAIN}",
            f"https://{CANARY_DOMAIN}.target.com",

            # Case variants
            f"HTTPS://{CANARY_DOMAIN.upper()}",
            f"HtTpS://{CANARY_DOMAIN}",

            # IPv6
            f"https://[::1]/",

            # File protocol
            f"file:///etc/passwd",
        ],
    }

    def get_payloads(self, mutation_level: str = "medium") -> List[str]:
        """Get open redirect payloads."""
        return self.PAYLOADS.get(mutation_level, self.PAYLOADS["medium"])

    def detect_vulnerability(self, result: AttackResult, payload: str) -> bool:
        """
        Detect open redirect vulnerability.

        Checks:
        1. HTTP redirect status (301, 302, 303, 307, 308)
        2. Location header contains canary domain
        3. Meta refresh tag
        4. JavaScript redirect

        Returns:
            True if vulnerability detected
        """
        # Check redirect status codes
        if result.status_code in (301, 302, 303, 307, 308):
            location = result.response_headers.get("location", "")
            location_lower = location.lower()

            # Check if redirects to our canary
            if self.CANARY_DOMAIN in location_lower:
                return True

            # Check for protocol handlers
            if location_lower.startswith(("javascript:", "data:", "vbscript:")):
                return True

        # Check response body for client-side redirects
        if result.response_body:
            body_lower = result.response_body.lower()

            # Meta refresh
            if "meta" in body_lower and "refresh" in body_lower:
                if self.CANARY_DOMAIN in body_lower:
                    return True

            # JavaScript redirects
            redirect_patterns = [
                f"window.location=",
                f"window.location.href=",
                f"location.replace(",
                f"location.assign(",
                f"document.location=",
            ]
            for pattern in redirect_patterns:
                if pattern in body_lower and self.CANARY_DOMAIN in body_lower:
                    return True

        return False

    def _assess_severity(self, result: AttackResult, payload: str) -> Severity:
        """Assess severity based on redirect type."""
        location = result.response_headers.get("location", "").lower()

        # JavaScript/data protocol = HIGH (potential XSS)
        if location.startswith(("javascript:", "data:")):
            return Severity.HIGH

        # HTTP redirect to external domain = MEDIUM
        if self.CANARY_DOMAIN in location:
            return Severity.MEDIUM

        # Client-side redirect = MEDIUM
        if result.response_body and self.CANARY_DOMAIN in result.response_body.lower():
            return Severity.MEDIUM

        return Severity.LOW

    def _get_remediation(self) -> str:
        return """
1. Use a whitelist of allowed redirect destinations
2. Validate redirect URLs against the same origin
3. Never redirect to user-supplied URLs directly
4. If external redirects needed, use an interstitial warning page
5. Remove or encode dangerous characters from redirect parameters
6. Implement proper URL parsing to detect bypass attempts
"""

    async def execute(self, endpoint: dict, config: dict = None) -> List[Finding]:
        """
        Execute open redirect testing.

        Focuses on parameters that look like redirect targets.
        """
        findings = []
        config = config or {}
        mutation_level = config.get("mutation_level", "medium")
        payloads = self.get_payloads(mutation_level)

        # Get existing parameters
        params = endpoint.get("parameters", [])

        # Test existing parameters that look like redirects
        redirect_params = []
        for param in params:
            param_name = param.get("name", "").lower()
            if any(rp in param_name for rp in self.REDIRECT_PARAMS):
                redirect_params.append(param)

        # Also probe common redirect parameters if not present
        existing_names = {p.get("name", "").lower() for p in params}
        for rp in self.REDIRECT_PARAMS[:5]:  # Test top 5 common params
            if rp not in existing_names:
                redirect_params.append({"name": rp, "location": "query"})

        # Test each redirect parameter
        for param in redirect_params:
            for payload in payloads:
                if self._is_destructive(payload):
                    continue

                result = await self._send_request(
                    method=endpoint.get("method", "GET"),
                    url=endpoint.get("url", ""),
                    params={param.get("name"): payload},
                    follow_redirects=False,  # Don't follow redirects
                )

                if self.detect_vulnerability(result, payload):
                    finding = self._create_finding(
                        endpoint=endpoint,
                        payload=payload,
                        result=result,
                        parameter=param.get("name", ""),
                    )
                    findings.append(finding)
                    break  # One finding per parameter

        return findings
