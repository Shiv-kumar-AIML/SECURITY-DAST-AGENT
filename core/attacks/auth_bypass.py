"""
Auth Bypass Attack Module — forced browsing, privilege escalation, JWT manipulation.
"""
import hashlib
import httpx
from .base_attack import BaseAttack, AttackResult
from ..models import Finding, Severity, FindingSource
from ..constants import SCANNER_USER_AGENT


class AuthBypassAttack(BaseAttack):
    name = "auth_bypass"
    display_name = "Authentication Bypass"
    cwe_id = "CWE-287"
    owasp_category = "A07:2021 Auth Failures"
    finding_source = FindingSource.ATTACK_AUTH

    # Paths that should require authentication
    PROTECTED_PATHS = [
        "/admin", "/admin/", "/administrator",
        "/dashboard", "/panel", "/console",
        "/api/admin", "/api/users", "/api/config",
        "/settings", "/config", "/manage",
        "/internal", "/debug", "/actuator",
        "/graphql", "/api/graphql",
        "/.env", "/wp-admin", "/phpmyadmin",
        "/server-status", "/server-info",
        "/api/v1/admin", "/api/v2/admin",
    ]

    # Headers that might bypass auth
    BYPASS_HEADERS = {
        "X-Forwarded-For": "127.0.0.1",
        "X-Original-URL": "/admin",
        "X-Rewrite-URL": "/admin",
        "X-Custom-IP-Authorization": "127.0.0.1",
        "X-Forwarded-Host": "localhost",
        "X-Host": "localhost",
        "X-Remote-IP": "127.0.0.1",
        "X-Remote-Addr": "127.0.0.1",
        "X-Client-IP": "127.0.0.1",
        "X-Real-IP": "127.0.0.1",
    }

    def get_payloads(self, mutation_level: str = "medium") -> list[str]:
        return [""]

    def execute(self, url: str, method: str = "GET", parameters: list = None,
                headers: dict = None, safe_mode: bool = True,
                mutation_level: str = "medium") -> list[Finding]:
        """Test for authentication bypass vulnerabilities."""
        findings = []
        base_headers = {"User-Agent": SCANNER_USER_AGENT, **(headers or {})}

        # Extract origin (scheme://host) — forced browsing tests admin paths
        # from the root, not from the specific endpoint path.
        from urllib.parse import urlparse
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        # Test 1: Forced browsing on protected paths (from root)
        findings.extend(self._test_forced_browsing(origin, base_headers))

        # Test 2: Header-based bypass
        findings.extend(self._test_header_bypass(origin, base_headers))

        # Test 3: Method tampering
        findings.extend(self._test_method_tampering(origin, base_headers))

        return findings

    @staticmethod
    def _body_hash(text: str) -> str:
        """Hash a response body for comparison (strips whitespace for stability)."""
        return hashlib.sha256(text.strip().encode("utf-8", errors="replace")).hexdigest()

    def _fetch_homepage_hash(self, base_url: str, headers: dict) -> str:
        """Fetch the homepage and return its body hash for SPA catch-all detection."""
        try:
            resp = httpx.get(
                base_url.rstrip('/') + '/',
                headers=headers, timeout=10, verify=False, follow_redirects=False,
            )
            if resp.status_code == 200:
                return self._body_hash(resp.text)
        except Exception:
            pass
        return ""

    def _test_forced_browsing(self, base_url: str, headers: dict) -> list[Finding]:
        """Test if protected endpoints are accessible without auth."""
        findings = []
        # Strip existing auth headers
        unauthenticated = {k: v for k, v in headers.items()
                          if k.lower() not in ("authorization", "cookie", "x-api-key")}

        # Fetch homepage body hash for SPA catch-all detection
        homepage_hash = self._fetch_homepage_hash(base_url, unauthenticated)

        for path in self.PROTECTED_PATHS:
            url = f"{base_url.rstrip('/')}{path}"
            try:
                resp = httpx.get(
                    url, headers=unauthenticated,
                    timeout=10, verify=False, follow_redirects=False,
                )

                # Accessible without auth
                if resp.status_code == 200 and len(resp.text) > 100:
                    # SPA catch-all check: if response body is identical to
                    # homepage, this is a client-side routed app returning
                    # the same shell for every path — not a real admin panel.
                    if homepage_hash and self._body_hash(resp.text) == homepage_hash:
                        continue

                    # Verify it's not just an error page or redirect to login
                    body_lower = resp.text.lower()
                    is_error = any(w in body_lower for w in [
                        "not found", "404", "error", "forbidden",
                        "login", "sign in", "authenticate",
                    ])

                    if not is_error:
                        findings.append(Finding(
                            title=f"Unprotected Admin Path — {path}",
                            description=(
                                f"The protected path {path} is accessible without authentication. "
                                f"This allows unauthorized access to sensitive functionality."
                            ),
                            severity=Severity.HIGH,
                            source=self.finding_source,
                            url=url,
                            endpoint=url,
                            method="GET",
                            evidence=f"HTTP {resp.status_code} with {len(resp.text)} bytes response",
                            response_code=resp.status_code,
                            cwe_id=self.cwe_id,
                            owasp_category=self.owasp_category,
                            confidence=0.7,
                            remediation="Enforce authentication on all admin/protected endpoints.",
                        ))

            except Exception:
                continue

        return findings[:5]  # Cap findings

    def _test_header_bypass(self, base_url: str, headers: dict) -> list[Finding]:
        """Test if auth can be bypassed with special headers."""
        findings = []
        admin_url = f"{base_url.rstrip('/')}/admin"

        # First check if admin is normally blocked
        try:
            normal_resp = httpx.get(
                admin_url, headers=headers,
                timeout=10, verify=False, follow_redirects=False,
            )

            if normal_resp.status_code not in (401, 403):
                return findings  # Not blocked, no bypass to test

        except Exception:
            return findings

        # Try bypass headers
        for header_name, header_value in self.BYPASS_HEADERS.items():
            try:
                bypass_headers = {**headers, header_name: header_value}
                resp = httpx.get(
                    admin_url, headers=bypass_headers,
                    timeout=10, verify=False, follow_redirects=False,
                )

                if resp.status_code == 200 and len(resp.text) > 100:
                    findings.append(Finding(
                        title=f"Auth Bypass via {header_name} Header",
                        description=(
                            f"Authentication can be bypassed by setting the {header_name} header. "
                            f"The server trusts client-provided headers for access control."
                        ),
                        severity=Severity.CRITICAL,
                        source=self.finding_source,
                        url=admin_url,
                        method="GET",
                        evidence=f"Header '{header_name}: {header_value}' bypassed 401→200",
                        response_code=resp.status_code,
                        cwe_id=self.cwe_id,
                        owasp_category=self.owasp_category,
                        confidence=0.85,
                        is_confirmed=True,
                        remediation=(
                            f"Do not trust the {header_name} header for authentication. "
                            "Implement proper server-side auth checks."
                        ),
                    ))
                    break  # One bypass is enough

            except Exception:
                continue

        return findings

    def _test_method_tampering(self, base_url: str, headers: dict) -> list[Finding]:
        """Test if HTTP method tampering bypasses auth."""
        findings = []
        test_url = f"{base_url.rstrip('/')}/admin"

        # First confirm /admin is actually blocked with GET
        try:
            get_resp = httpx.get(
                test_url, headers=headers,
                timeout=10, verify=False, follow_redirects=False,
            )
            if get_resp.status_code not in (401, 403):
                return findings  # Not auth-protected, nothing to tamper
        except Exception:
            return findings

        methods_to_try = ["HEAD", "OPTIONS", "TRACE", "PATCH"]

        for method in methods_to_try:
            try:
                resp = httpx.request(
                    method=method, url=test_url,
                    headers=headers, timeout=10,
                    verify=False, follow_redirects=False,
                )

                if resp.status_code == 200:
                    findings.append(Finding(
                        title=f"HTTP Method Tampering — {method} bypasses auth",
                        description=(
                            f"The {method} HTTP method bypasses authentication on {test_url}. "
                            f"The server only checks auth for GET/POST but not {method}."
                        ),
                        severity=Severity.MEDIUM,
                        source=self.finding_source,
                        url=test_url,
                        method=method,
                        evidence=f"{method} returned 200 on protected endpoint",
                        response_code=resp.status_code,
                        cwe_id="CWE-288",
                        owasp_category=self.owasp_category,
                        confidence=0.6,
                        remediation="Apply auth checks to all HTTP methods, not just GET/POST.",
                    ))

            except Exception:
                continue

        return findings[:2]

    def detect_vulnerability(self, result: AttackResult, payload: str) -> bool:
        return False  # Uses custom execute()
