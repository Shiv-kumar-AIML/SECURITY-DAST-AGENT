"""
Request Signer - HMAC signing for request authentication and audit trails.
"""

import os
import hmac
import time
import hashlib
import base64
from typing import Dict, Any, Optional


class RequestSigner:
    """
    Signs HTTP requests with HMAC for audit trails and authentication.
    """

    def __init__(
        self,
        secret_key: str = None,
        algorithm: str = "sha256",
        header_name: str = "X-DAST-Signature",
        include_timestamp: bool = True,
        timestamp_header: str = "X-DAST-Timestamp",
    ):
        self.secret_key = secret_key or os.getenv("DAST_SIGNING_KEY", "")
        self.algorithm = algorithm
        self.header_name = header_name
        self.include_timestamp = include_timestamp
        self.timestamp_header = timestamp_header

    def sign(
        self,
        method: str,
        url: str,
        body: Any = None,
        timestamp: int = None,
    ) -> str:
        """
        Generate HMAC signature for a request.

        Args:
            method: HTTP method
            url: Request URL
            body: Request body (will be stringified)
            timestamp: Unix timestamp (uses current if not provided)

        Returns:
            Base64-encoded signature
        """
        if not self.secret_key:
            return ""

        timestamp = timestamp or int(time.time())

        # Build canonical string
        body_str = ""
        if body:
            if isinstance(body, (dict, list)):
                import json
                body_str = json.dumps(body, sort_keys=True, separators=(",", ":"))
            else:
                body_str = str(body)

        canonical = f"{method.upper()}\n{url}\n{timestamp}\n{body_str}"

        # Generate HMAC
        if self.algorithm == "sha256":
            mac = hmac.new(
                self.secret_key.encode(),
                canonical.encode(),
                hashlib.sha256,
            )
        elif self.algorithm == "sha512":
            mac = hmac.new(
                self.secret_key.encode(),
                canonical.encode(),
                hashlib.sha512,
            )
        else:
            raise ValueError(f"Unsupported algorithm: {self.algorithm}")

        return base64.b64encode(mac.digest()).decode()

    def sign_headers(
        self,
        method: str,
        url: str,
        headers: Dict[str, str] = None,
        body: Any = None,
    ) -> Dict[str, str]:
        """
        Add signature headers to request headers.

        Args:
            method: HTTP method
            url: Request URL
            headers: Existing headers
            body: Request body

        Returns:
            Headers dict with signature added
        """
        headers = dict(headers) if headers else {}

        if not self.secret_key:
            return headers

        timestamp = int(time.time())
        signature = self.sign(method, url, body, timestamp)

        headers[self.header_name] = signature
        if self.include_timestamp:
            headers[self.timestamp_header] = str(timestamp)

        return headers

    def verify(
        self,
        method: str,
        url: str,
        signature: str,
        timestamp: int,
        body: Any = None,
        max_age: int = 300,
    ) -> bool:
        """
        Verify a request signature.

        Args:
            method: HTTP method
            url: Request URL
            signature: Provided signature
            timestamp: Request timestamp
            body: Request body
            max_age: Maximum age of request in seconds

        Returns:
            True if signature is valid
        """
        if not self.secret_key:
            return True  # No verification without key

        # Check timestamp freshness
        now = int(time.time())
        if abs(now - timestamp) > max_age:
            return False

        # Generate expected signature
        expected = self.sign(method, url, body, timestamp)

        # Constant-time comparison
        return hmac.compare_digest(signature, expected)

    def generate_audit_hash(
        self,
        request_id: str,
        method: str,
        url: str,
        body: Any = None,
        headers: Dict[str, str] = None,
    ) -> str:
        """
        Generate a hash for audit logging.

        Args:
            request_id: Unique request identifier
            method: HTTP method
            url: Request URL
            body: Request body
            headers: Request headers

        Returns:
            SHA-256 hash of request data
        """
        import json

        data = {
            "request_id": request_id,
            "method": method,
            "url": url,
            "body_hash": hashlib.sha256(
                str(body).encode() if body else b""
            ).hexdigest()[:16],
            "timestamp": int(time.time()),
        }

        content = json.dumps(data, sort_keys=True)
        return hashlib.sha256(content.encode()).hexdigest()


# Global request signer
_request_signer: Optional[RequestSigner] = None


def get_request_signer() -> RequestSigner:
    """Get the global request signer."""
    global _request_signer
    if _request_signer is None:
        _request_signer = RequestSigner()
    return _request_signer


def set_request_signer(signer: RequestSigner):
    """Set the global request signer."""
    global _request_signer
    _request_signer = signer
