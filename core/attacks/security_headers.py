"""
Security Headers Attack Module — checks for missing HTTP security headers.
"""
import httpx
from .base_attack import BaseAttack, AttackResult
from ..models import Finding, Severity, FindingSource
from ..constants import SCANNER_USER_AGENT


class SecurityHeadersAttack(BaseAttack):
    name = "security_headers"
    display_name = "Security Headers"
    cwe_id = "CWE-693"
    owasp_category = "A05:2021 Security Misconfiguration"
    finding_source = FindingSource.ATTACK_CONFIG  # closest match

    # Headers to check with (header_name, severity, description, remediation)
    REQUIRED_HEADERS = [
        (
            "content-security-policy",
            Severity.MEDIUM,
            "Missing Content-Security-Policy (CSP) header. Without CSP, the application "
            "is vulnerable to cross-site scripting (XSS) and data injection attacks.",
            "Add a Content-Security-Policy header (e.g. default-src 'self').",
            "CWE-693",
        ),
        (
            "strict-transport-security",
            Severity.MEDIUM,
            "Missing Strict-Transport-Security (HSTS) header. Without HSTS, the site "
            "is vulnerable to protocol downgrade attacks and cookie hijacking.",
            "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
            "CWE-319",
        ),
        (
            "x-frame-options",
            Severity.LOW,
            "Missing X-Frame-Options header. The application can be embedded in "
            "iframes, making it vulnerable to clickjacking attacks.",
            "Add X-Frame-Options: DENY or SAMEORIGIN, or use CSP frame-ancestors.",
            "CWE-1021",
        ),
        (
            "x-content-type-options",
            Severity.LOW,
            "Missing X-Content-Type-Options header. Browsers may MIME-sniff responses, "
            "potentially executing content as a different type than intended.",
            "Add X-Content-Type-Options: nosniff.",
            "CWE-693",
        ),
        (
            "referrer-policy",
            Severity.INFO,
            "Missing Referrer-Policy header. Sensitive URLs and query parameters may "
            "leak to third-party sites via the Referer header.",
            "Add Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
            "CWE-200",
        ),
    ]

    def get_payloads(self, mutation_level: str = "medium") -> list[str]:
        return [""]

    def execute(self, url: str, method: str = "GET", parameters: list = None,
                headers: dict = None, safe_mode: bool = True,
                mutation_level: str = "medium") -> list[Finding]:
        """Check for missing security headers on the target URL."""
        findings = []
        check_headers = {"User-Agent": SCANNER_USER_AGENT, **(headers or {})}

        try:
            resp = httpx.get(
                url, headers=check_headers,
                timeout=10, verify=False, follow_redirects=True,
            )
        except Exception:
            return findings

        response_headers = {k.lower(): v for k, v in resp.headers.items()}

        for header_name, severity, description, remediation, cwe in self.REQUIRED_HEADERS:
            if header_name not in response_headers:
                findings.append(Finding(
                    title=f"Missing Security Header — {header_name}",
                    description=description,
                    severity=severity,
                    source=self.finding_source,
                    url=url,
                    endpoint=url,
                    method="GET",
                    evidence=f"Response headers do not include '{header_name}'",
                    response_code=resp.status_code,
                    cwe_id=cwe,
                    owasp_category=self.owasp_category,
                    confidence=0.95,
                    remediation=remediation,
                ))

        # Check insecure cookie flags
        for set_cookie in resp.headers.get_list("set-cookie"):
            cookie_lower = set_cookie.lower()
            cookie_name = set_cookie.split("=")[0].strip()

            if "secure" not in cookie_lower:
                findings.append(Finding(
                    title=f"Cookie Missing Secure Flag — {cookie_name}",
                    description=f"Cookie '{cookie_name}' is set without the Secure flag, "
                                "meaning it can be transmitted over unencrypted HTTP.",
                    severity=Severity.MEDIUM,
                    source=self.finding_source,
                    url=url,
                    method="GET",
                    evidence=f"Set-Cookie: {set_cookie[:120]}",
                    response_code=resp.status_code,
                    cwe_id="CWE-614",
                    owasp_category=self.owasp_category,
                    confidence=0.9,
                    remediation=f"Add the Secure flag to the '{cookie_name}' cookie.",
                ))

            if "httponly" not in cookie_lower:
                findings.append(Finding(
                    title=f"Cookie Missing HttpOnly Flag — {cookie_name}",
                    description=f"Cookie '{cookie_name}' is set without the HttpOnly flag, "
                                "making it accessible to JavaScript and vulnerable to XSS theft.",
                    severity=Severity.LOW,
                    source=self.finding_source,
                    url=url,
                    method="GET",
                    evidence=f"Set-Cookie: {set_cookie[:120]}",
                    response_code=resp.status_code,
                    cwe_id="CWE-1004",
                    owasp_category=self.owasp_category,
                    confidence=0.9,
                    remediation=f"Add the HttpOnly flag to the '{cookie_name}' cookie.",
                ))

        return findings

    def detect_vulnerability(self, result: AttackResult, payload: str) -> bool:
        return False  # Uses custom execute()
