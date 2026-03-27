"""
Auth Detection Agent — detects authentication mechanisms, manages sessions,
and provides authenticated scanning capability.
"""
import asyncio
import re
from typing import Optional
from urllib.parse import urljoin

import httpx

from ..constants import SCANNER_USER_AGENT
from ..models import AuthConfig


class AuthSession:
    """Manages an authenticated session for DAST scanning."""

    def __init__(self):
        self.session_token: str = ""
        self.cookies: dict[str, str] = {}
        self.auth_headers: dict[str, str] = {}
        self.is_authenticated: bool = False
        self.auth_type: str = "none"
        self.login_url: str = ""

    def get_headers(self) -> dict[str, str]:
        """Get all auth-related headers for requests."""
        headers = dict(self.auth_headers)
        if self.session_token:
            if self.auth_type == "bearer":
                headers["Authorization"] = f"Bearer {self.session_token}"
            elif self.auth_type == "api_key":
                headers["X-API-Key"] = self.session_token
        return headers

    def get_cookies(self) -> dict[str, str]:
        """Get session cookies."""
        return dict(self.cookies)


class AuthDetector:
    """
    Detects authentication mechanisms and establishes authenticated sessions.
    Supports: Cookie-based, Bearer/JWT, API Key, Basic Auth, OAuth.
    """

    def __init__(self, base_url: str, auth_config: AuthConfig, custom_headers: dict = None):
        self.base_url = base_url
        self.auth_config = auth_config
        self.headers = {
            "User-Agent": SCANNER_USER_AGENT,
            **(custom_headers or {}),
        }

    async def establish_session(self) -> AuthSession:
        """Establish an authenticated session based on auth config."""
        session = AuthSession()

        if self.auth_config.type == "none":
            return session

        # Pre-configured token
        if self.auth_config.session_token:
            session.session_token = self.auth_config.session_token
            session.auth_type = self.auth_config.type
            session.is_authenticated = True
            session.auth_headers = dict(self.auth_config.headers)
            return session

        # Pre-configured auth headers
        if self.auth_config.headers:
            session.auth_headers = dict(self.auth_config.headers)
            session.is_authenticated = True
            session.auth_type = self.auth_config.type
            return session

        # Attempt login
        if self.auth_config.credentials:
            session = await self._attempt_login(session)

        return session

    def establish_session_sync(self) -> AuthSession:
        """Synchronous wrapper."""
        return asyncio.run(self.establish_session())

    async def _attempt_login(self, session: AuthSession) -> AuthSession:
        """Attempt to login using provided credentials."""
        login_url = self.auth_config.login_url
        if not login_url:
            login_url = await self._find_login_endpoint()

        if not login_url:
            return session

        session.login_url = login_url

        async with httpx.AsyncClient(
            headers=self.headers,
            follow_redirects=True,
            verify=False,
            timeout=30,
        ) as client:
            try:
                if self.auth_config.type == "basic":
                    session = await self._login_basic(client, login_url, session)
                elif self.auth_config.type in ("bearer", "api_key"):
                    session = await self._login_json(client, login_url, session)
                else:
                    session = await self._login_form(client, login_url, session)
            except Exception as e:
                session.is_authenticated = False

        return session

    async def _find_login_endpoint(self) -> str:
        """Auto-discover the login endpoint."""
        common_login_paths = [
            "/login", "/api/login", "/auth/login", "/api/auth/login",
            "/signin", "/api/signin", "/api/v1/auth/login",
            "/users/login", "/api/users/login", "/account/login",
            "/api/token", "/oauth/token",
        ]

        async with httpx.AsyncClient(
            headers=self.headers,
            follow_redirects=False,
            verify=False,
            timeout=10,
        ) as client:
            for path in common_login_paths:
                url = urljoin(self.base_url, path)
                try:
                    resp = await client.options(url)
                    if resp.status_code < 404:
                        return url
                    # Also try GET
                    resp = await client.get(url)
                    if resp.status_code < 404:
                        return url
                except Exception:
                    continue
        return ""

    async def _login_form(self, client: httpx.AsyncClient, url: str, session: AuthSession) -> AuthSession:
        """Login using form POST (cookie-based auth)."""
        creds = self.auth_config.credentials
        data = {
            creds.get("username_field", "username"): creds.get("username", ""),
            creds.get("password_field", "password"): creds.get("password", ""),
        }

        resp = await client.post(url, data=data)

        if resp.status_code in (200, 301, 302, 303):
            # Extract cookies
            for cookie_header in resp.headers.get_list("set-cookie"):
                parts = cookie_header.split(";")[0]
                if "=" in parts:
                    name, value = parts.split("=", 1)
                    session.cookies[name.strip()] = value.strip()

            if session.cookies:
                session.is_authenticated = True
                session.auth_type = "cookie"
                # Build Cookie header
                cookie_str = "; ".join(f"{k}={v}" for k, v in session.cookies.items())
                session.auth_headers["Cookie"] = cookie_str

        return session

    async def _login_json(self, client: httpx.AsyncClient, url: str, session: AuthSession) -> AuthSession:
        """Login using JSON POST (JWT/Bearer auth)."""
        creds = self.auth_config.credentials
        payload = {
            creds.get("username_field", "username"): creds.get("username", ""),
            creds.get("password_field", "password"): creds.get("password", ""),
        }

        resp = await client.post(url, json=payload)

        if resp.status_code == 200:
            try:
                body = resp.json()
                token_field = self.auth_config.token_field or "token"
                # Try common token field names
                for field_name in [token_field, "access_token", "token", "jwt", "auth_token", "id_token"]:
                    token = body.get(field_name)
                    if not token and isinstance(body.get("data"), dict):
                        token = body["data"].get(field_name)
                    if token:
                        session.session_token = token
                        session.auth_type = "bearer"
                        session.is_authenticated = True
                        session.auth_headers["Authorization"] = f"Bearer {token}"
                        break
            except Exception:
                pass

        return session

    async def _login_basic(self, client: httpx.AsyncClient, url: str, session: AuthSession) -> AuthSession:
        """Login using HTTP Basic auth."""
        import base64
        creds = self.auth_config.credentials
        username = creds.get("username", "")
        password = creds.get("password", "")
        encoded = base64.b64encode(f"{username}:{password}".encode()).decode()
        session.auth_headers["Authorization"] = f"Basic {encoded}"
        session.auth_type = "basic"

        # Verify it works
        resp = await client.get(self.base_url, headers=session.auth_headers)
        session.is_authenticated = resp.status_code != 401

        return session

    async def detect_auth_type(self) -> dict:
        """Auto-detect the authentication type of the target application."""
        result = {
            "type": "unknown",
            "login_url": "",
            "indicators": [],
        }

        async with httpx.AsyncClient(
            headers=self.headers,
            follow_redirects=False,
            verify=False,
            timeout=15,
        ) as client:
            try:
                resp = await client.get(self.base_url)

                # Check for WWW-Authenticate header
                www_auth = resp.headers.get("www-authenticate", "")
                if "Bearer" in www_auth:
                    result["type"] = "bearer"
                    result["indicators"].append("WWW-Authenticate: Bearer header")
                elif "Basic" in www_auth:
                    result["type"] = "basic"
                    result["indicators"].append("WWW-Authenticate: Basic header")

                # Check for login redirect
                if resp.status_code in (301, 302, 303) and "login" in resp.headers.get("location", "").lower():
                    result["type"] = "session"
                    result["login_url"] = urljoin(self.base_url, resp.headers["location"])
                    result["indicators"].append(f"Redirects to login: {result['login_url']}")

                # Check response body for auth clues
                if resp.status_code == 401:
                    result["indicators"].append("Returns 401 Unauthorized")
                    body = resp.text
                    if "jwt" in body.lower() or "token" in body.lower():
                        result["type"] = "bearer"

            except Exception:
                pass

        return result
