"""
HTTP Client - Unified async HTTP client with scope enforcement.
"""

import os
import time
import asyncio
from dataclasses import dataclass
from typing import Optional, Dict, Any
import httpx


@dataclass
class RequestResult:
    """Result of an HTTP request."""
    status_code: int
    body: str
    headers: Dict[str, str]
    elapsed_ms: float
    url: str
    method: str
    error: str = ""
    blocked: bool = False
    block_reason: str = ""


class HTTPClient:
    """
    Unified HTTP client with automatic scope enforcement and request signing.
    Wraps httpx with rate limiting and audit logging.
    """

    def __init__(
        self,
        scope_enforcer: Any = None,
        request_signer: Any = None,
        timeout: float = 30.0,
        max_redirects: int = 5,
        verify_ssl: bool = True,
    ):
        self.scope_enforcer = scope_enforcer
        self.request_signer = request_signer
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.verify_ssl = verify_ssl

        self._client: Optional[httpx.AsyncClient] = None
        self._sync_client: Optional[httpx.Client] = None

        # Stats
        self.requests_sent = 0
        self.requests_blocked = 0
        self.total_elapsed_ms = 0.0

    async def _get_async_client(self) -> httpx.AsyncClient:
        """Get or create async client."""
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self.timeout,
                follow_redirects=True,
                max_redirects=self.max_redirects,
                verify=self.verify_ssl,
            )
        return self._client

    def _get_sync_client(self) -> httpx.Client:
        """Get or create sync client."""
        if self._sync_client is None:
            self._sync_client = httpx.Client(
                timeout=self.timeout,
                follow_redirects=True,
                max_redirects=self.max_redirects,
                verify=self.verify_ssl,
            )
        return self._sync_client

    async def request(
        self,
        method: str,
        url: str,
        headers: Dict[str, str] = None,
        params: Dict[str, str] = None,
        data: Any = None,
        json: Any = None,
        cookies: Dict[str, str] = None,
        follow_redirects: bool = True,
    ) -> RequestResult:
        """
        Make an async HTTP request with scope enforcement.

        Args:
            method: HTTP method
            url: Request URL
            headers: Request headers
            params: Query parameters
            data: Form data
            json: JSON body
            cookies: Cookies to send
            follow_redirects: Whether to follow redirects

        Returns:
            RequestResult with response data
        """
        # Check scope
        if self.scope_enforcer:
            try:
                self.scope_enforcer._check_scope(url)
            except Exception as e:
                self.requests_blocked += 1
                return RequestResult(
                    status_code=0,
                    body="",
                    headers={},
                    elapsed_ms=0,
                    url=url,
                    method=method,
                    blocked=True,
                    block_reason=str(e),
                )

        # Apply rate limiting
        if self.scope_enforcer:
            await self.scope_enforcer._consume_token()

        # Sign request if signer available
        headers = headers or {}
        if self.request_signer:
            headers = self.request_signer.sign_headers(
                method=method,
                url=url,
                headers=headers,
                body=json or data,
            )

        # Make request
        start = time.time()
        try:
            client = await self._get_async_client()
            response = await client.request(
                method=method,
                url=url,
                headers=headers,
                params=params,
                data=data,
                json=json,
                cookies=cookies,
                follow_redirects=follow_redirects,
            )

            elapsed_ms = (time.time() - start) * 1000
            self.requests_sent += 1
            self.total_elapsed_ms += elapsed_ms

            return RequestResult(
                status_code=response.status_code,
                body=response.text,
                headers=dict(response.headers),
                elapsed_ms=elapsed_ms,
                url=str(response.url),
                method=method,
            )

        except Exception as e:
            elapsed_ms = (time.time() - start) * 1000
            return RequestResult(
                status_code=0,
                body="",
                headers={},
                elapsed_ms=elapsed_ms,
                url=url,
                method=method,
                error=str(e),
            )

    def request_sync(
        self,
        method: str,
        url: str,
        **kwargs,
    ) -> RequestResult:
        """Synchronous version of request."""
        # Check scope
        if self.scope_enforcer:
            try:
                self.scope_enforcer._check_scope(url)
            except Exception as e:
                self.requests_blocked += 1
                return RequestResult(
                    status_code=0,
                    body="",
                    headers={},
                    elapsed_ms=0,
                    url=url,
                    method=method,
                    blocked=True,
                    block_reason=str(e),
                )

        headers = kwargs.pop("headers", {}) or {}
        if self.request_signer:
            headers = self.request_signer.sign_headers(
                method=method,
                url=url,
                headers=headers,
                body=kwargs.get("json") or kwargs.get("data"),
            )

        start = time.time()
        try:
            client = self._get_sync_client()
            response = client.request(
                method=method,
                url=url,
                headers=headers,
                **kwargs,
            )

            elapsed_ms = (time.time() - start) * 1000
            self.requests_sent += 1
            self.total_elapsed_ms += elapsed_ms

            return RequestResult(
                status_code=response.status_code,
                body=response.text,
                headers=dict(response.headers),
                elapsed_ms=elapsed_ms,
                url=str(response.url),
                method=method,
            )

        except Exception as e:
            elapsed_ms = (time.time() - start) * 1000
            return RequestResult(
                status_code=0,
                body="",
                headers={},
                elapsed_ms=elapsed_ms,
                url=url,
                method=method,
                error=str(e),
            )

    async def get(self, url: str, **kwargs) -> RequestResult:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs) -> RequestResult:
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str, **kwargs) -> RequestResult:
        return await self.request("PUT", url, **kwargs)

    async def delete(self, url: str, **kwargs) -> RequestResult:
        return await self.request("DELETE", url, **kwargs)

    def get_stats(self) -> dict:
        """Get client statistics."""
        avg_ms = self.total_elapsed_ms / self.requests_sent if self.requests_sent > 0 else 0
        return {
            "requests_sent": self.requests_sent,
            "requests_blocked": self.requests_blocked,
            "total_elapsed_ms": round(self.total_elapsed_ms, 2),
            "avg_elapsed_ms": round(avg_ms, 2),
        }

    async def close(self):
        """Close the async client."""
        if self._client:
            await self._client.aclose()
            self._client = None

    def close_sync(self):
        """Close the sync client."""
        if self._sync_client:
            self._sync_client.close()
            self._sync_client = None


# Global HTTP client
_http_client: Optional[HTTPClient] = None


def get_http_client() -> HTTPClient:
    """Get the global HTTP client."""
    global _http_client
    if _http_client is None:
        _http_client = HTTPClient()
    return _http_client


def set_http_client(client: HTTPClient):
    """Set the global HTTP client."""
    global _http_client
    _http_client = client
