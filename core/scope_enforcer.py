"""
Scope Enforcer + Rate Governor — central enforcement layer for all outbound requests.
Every attack/exploit HTTP request must pass through this module.

Provides:
- Domain lock: only target domain(s) allowed
- Private IP blocking: prevents SSRF-triggered internal traffic
- Token bucket rate limiting: per-host RPS enforcement
- Concurrency semaphore: max parallel probes
- Request budget: hard-stop at limit
"""
import time
import threading
import ipaddress
import socket
from urllib.parse import urlparse
from typing import Optional
from dataclasses import dataclass, field

import httpx


@dataclass
class ScopeStats:
    """Real-time scope enforcer statistics."""
    requests_sent: int = 0
    requests_blocked_scope: int = 0
    requests_blocked_rate: int = 0
    requests_blocked_ip: int = 0
    requests_budget_total: int = 0
    domains_seen: set = field(default_factory=set)


class TokenBucket:
    """Token bucket rate limiter — per-host RPS enforcement."""

    def __init__(self, rate: float, capacity: int):
        self.rate = rate          # tokens per second
        self.capacity = capacity  # max burst
        self.tokens = float(capacity)
        self.last_refill = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, timeout: float = 30.0) -> bool:
        """Block until a token is available or timeout."""
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                self._refill()
                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return True

            if time.monotonic() >= deadline:
                return False

            # Sleep for the minimum time until next token
            with self._lock:
                wait_time = (1.0 - self.tokens) / self.rate if self.rate > 0 else 0.1
            time.sleep(min(wait_time, 0.1))

    def _refill(self):
        now = time.monotonic()
        elapsed = now - self.last_refill
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        self.last_refill = now


# Private/reserved IP ranges that MUST be blocked from exploit traffic
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),      # Loopback
    ipaddress.ip_network("10.0.0.0/8"),        # Class A private
    ipaddress.ip_network("172.16.0.0/12"),     # Class B private
    ipaddress.ip_network("192.168.0.0/16"),    # Class C private
    ipaddress.ip_network("169.254.0.0/16"),    # Link-local (AWS metadata)
    ipaddress.ip_network("0.0.0.0/8"),         # "This" network
    ipaddress.ip_network("::1/128"),           # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),          # IPv6 ULA
    ipaddress.ip_network("fe80::/10"),         # IPv6 link-local
]


def _is_private_ip(hostname: str) -> bool:
    """Check if a hostname resolves to a private/reserved IP."""
    try:
        # Check if it's already an IP
        addr = ipaddress.ip_address(hostname)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        pass

    # Resolve hostname
    try:
        results = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC)
        for family, _, _, _, sockaddr in results:
            ip_str = sockaddr[0]
            try:
                addr = ipaddress.ip_address(ip_str)
                if any(addr in net for net in _PRIVATE_NETWORKS):
                    return True
            except ValueError:
                continue
    except socket.gaierror:
        pass

    return False


class ScopeEnforcer:
    """
    Central scope + rate enforcement for all DAST outbound requests.
    
    Usage:
        enforcer = ScopeEnforcer(
            allowed_domains=["example.com"],
            max_rps=10,
            max_concurrent=10,
            request_budget=5000,
        )
        
        # All attack traffic goes through this:
        response = enforcer.request("GET", "https://example.com/api/users")
    """

    def __init__(
        self,
        allowed_domains: list[str],
        max_rps: float = 10.0,
        max_concurrent: int = 10,
        request_budget: int = 5000,
        include_subdomains: bool = False,
        block_private_ips: bool = True,
        default_headers: dict = None,
        timeout: float = 15.0,
    ):
        self.allowed_domains = set(d.lower().strip() for d in allowed_domains)
        self.include_subdomains = include_subdomains
        self.block_private_ips = block_private_ips
        self.request_budget = request_budget
        self.timeout = timeout
        self.default_headers = default_headers or {}

        # Rate limiting: one bucket per host
        self._buckets: dict[str, TokenBucket] = {}
        self._bucket_rate = max_rps
        self._bucket_capacity = max(int(max_rps * 2), 5)
        self._bucket_lock = threading.Lock()

        # Concurrency limiter
        self._semaphore = threading.Semaphore(max_concurrent)

        # Stats
        self.stats = ScopeStats(requests_budget_total=request_budget)
        self._stats_lock = threading.Lock()

        # Shared client (connection pooling)
        self._client = httpx.Client(
            verify=False,
            follow_redirects=False,  # NEVER follow redirects — exploit scope boundary
            timeout=timeout,
        )

    def request(
        self,
        method: str,
        url: str,
        headers: dict = None,
        params: dict = None,
        data: dict = None,
        json_body: dict = None,
        follow_redirects: bool = False,
    ) -> Optional[httpx.Response]:
        """
        Send a scoped, rate-limited request.
        Returns None if blocked by scope/rate/budget.
        Raises ScopeViolation for hard violations.
        """
        parsed = urlparse(url)
        hostname = parsed.hostname or ""

        # ── Check 1: Domain scope ──
        if not self._is_in_scope(hostname):
            with self._stats_lock:
                self.stats.requests_blocked_scope += 1
            raise ScopeViolation(
                f"Domain '{hostname}' is out of scope. "
                f"Allowed: {self.allowed_domains}"
            )

        # ── Check 2: Private IP block ──
        if self.block_private_ips and _is_private_ip(hostname):
            with self._stats_lock:
                self.stats.requests_blocked_ip += 1
            raise ScopeViolation(
                f"Request to private/reserved IP blocked: {hostname}. "
                f"This prevents SSRF from reaching internal infrastructure."
            )

        # ── Check 3: Request budget ──
        with self._stats_lock:
            if self.stats.requests_sent >= self.request_budget:
                raise BudgetExhausted(
                    f"Request budget exhausted ({self.request_budget} requests). "
                    f"Scan must stop."
                )

        # ── Check 4: Rate limit (token bucket) ──
        bucket = self._get_bucket(hostname)
        if not bucket.acquire(timeout=10.0):
            with self._stats_lock:
                self.stats.requests_blocked_rate += 1
            return None  # Rate limited — skip this request

        # ── Check 5: Concurrency ──
        acquired = self._semaphore.acquire(timeout=30.0)
        if not acquired:
            return None  # Too many concurrent — skip

        try:
            # Merge headers
            merged_headers = {**self.default_headers, **(headers or {})}

            response = self._client.request(
                method=method.upper(),
                url=url,
                headers=merged_headers,
                params=params,
                data=data,
                json=json_body,
                follow_redirects=follow_redirects,
            )

            with self._stats_lock:
                self.stats.requests_sent += 1
                self.stats.domains_seen.add(hostname)

            return response

        finally:
            self._semaphore.release()

    def _is_in_scope(self, hostname: str) -> bool:
        """Check if hostname is within allowed scope."""
        hostname = hostname.lower()

        if hostname in self.allowed_domains:
            return True

        if self.include_subdomains:
            for domain in self.allowed_domains:
                if hostname.endswith(f".{domain}"):
                    return True

        return False

    def _get_bucket(self, hostname: str) -> TokenBucket:
        """Get or create a token bucket for a host."""
        with self._bucket_lock:
            if hostname not in self._buckets:
                self._buckets[hostname] = TokenBucket(
                    rate=self._bucket_rate,
                    capacity=self._bucket_capacity,
                )
            return self._buckets[hostname]

    def get_stats(self) -> dict:
        """Get current enforcement statistics."""
        with self._stats_lock:
            return {
                "requests_sent": self.stats.requests_sent,
                "requests_budget_remaining": self.request_budget - self.stats.requests_sent,
                "requests_blocked_scope": self.stats.requests_blocked_scope,
                "requests_blocked_rate": self.stats.requests_blocked_rate,
                "requests_blocked_ip": self.stats.requests_blocked_ip,
                "domains_seen": list(self.stats.domains_seen),
            }

    def close(self):
        """Cleanup."""
        self._client.close()


class ScopeViolation(Exception):
    """Raised when a request violates scope boundaries."""
    pass


class BudgetExhausted(Exception):
    """Raised when the request budget is exhausted."""
    pass
