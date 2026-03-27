"""
Budget Controller - Resource limit management for the enterprise DAST system.
Tracks and enforces LLM token budgets, request limits, and time constraints.
"""

import os
import time
import threading
from dataclasses import dataclass, field
from typing import Optional, Dict


@dataclass
class Budget:
    """Resource budget for a scan."""
    scan_id: str

    # LLM token budget
    max_llm_tokens: int = 50000
    used_llm_tokens: int = 0

    # Request budget
    max_requests: int = 10000
    used_requests: int = 0

    # Time budget (seconds)
    max_duration: int = 3600  # 1 hour
    start_time: float = field(default_factory=time.time)

    # Findings limit
    max_findings: int = 500
    current_findings: int = 0

    # Phase limits
    max_phase_duration: int = 600  # 10 minutes per phase
    current_phase_start: float = field(default_factory=time.time)

    # Warnings
    warnings: list = field(default_factory=list)

    @property
    def llm_tokens_remaining(self) -> int:
        return max(0, self.max_llm_tokens - self.used_llm_tokens)

    @property
    def requests_remaining(self) -> int:
        return max(0, self.max_requests - self.used_requests)

    @property
    def time_remaining(self) -> float:
        elapsed = time.time() - self.start_time
        return max(0, self.max_duration - elapsed)

    @property
    def phase_time_remaining(self) -> float:
        elapsed = time.time() - self.current_phase_start
        return max(0, self.max_phase_duration - elapsed)

    @property
    def llm_token_usage_percent(self) -> float:
        if self.max_llm_tokens == 0:
            return 100.0
        return (self.used_llm_tokens / self.max_llm_tokens) * 100

    @property
    def request_usage_percent(self) -> float:
        if self.max_requests == 0:
            return 100.0
        return (self.used_requests / self.max_requests) * 100

    @property
    def is_llm_budget_exhausted(self) -> bool:
        return self.used_llm_tokens >= self.max_llm_tokens

    @property
    def is_request_budget_exhausted(self) -> bool:
        return self.used_requests >= self.max_requests

    @property
    def is_time_exhausted(self) -> bool:
        return self.time_remaining <= 0

    @property
    def is_findings_limit_reached(self) -> bool:
        return self.current_findings >= self.max_findings

    @property
    def is_any_budget_exhausted(self) -> bool:
        return (
            self.is_llm_budget_exhausted
            or self.is_request_budget_exhausted
            or self.is_time_exhausted
            or self.is_findings_limit_reached
        )

    def to_dict(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "llm_tokens": {
                "max": self.max_llm_tokens,
                "used": self.used_llm_tokens,
                "remaining": self.llm_tokens_remaining,
                "percent": round(self.llm_token_usage_percent, 1),
            },
            "requests": {
                "max": self.max_requests,
                "used": self.used_requests,
                "remaining": self.requests_remaining,
                "percent": round(self.request_usage_percent, 1),
            },
            "time": {
                "max_duration": self.max_duration,
                "elapsed": round(time.time() - self.start_time, 1),
                "remaining": round(self.time_remaining, 1),
            },
            "findings": {
                "max": self.max_findings,
                "current": self.current_findings,
            },
            "exhausted": self.is_any_budget_exhausted,
            "warnings": self.warnings,
        }


class BudgetExhaustedError(Exception):
    """Raised when a budget limit is reached."""

    def __init__(self, budget_type: str, message: str):
        self.budget_type = budget_type
        super().__init__(message)


class BudgetController:
    """
    Controls and enforces resource budgets across scans.
    Thread-safe budget tracking and enforcement.
    """

    def __init__(self, redis_url: Optional[str] = None):
        self.redis_url = redis_url or os.getenv("REDIS_URL", "redis://localhost:6379/2")
        self._budgets: Dict[str, Budget] = {}
        self._lock = threading.Lock()

        self._redis = None
        self._use_redis = False
        self._init_redis()

    def _init_redis(self):
        """Initialize Redis connection for distributed budget tracking."""
        try:
            import redis
            self._redis = redis.from_url(
                self.redis_url,
                decode_responses=True,
                socket_timeout=5,
            )
            self._redis.ping()
            self._use_redis = True
        except Exception:
            self._use_redis = False
            self._redis = None

    def create_budget(
        self,
        scan_id: str,
        max_llm_tokens: int = 50000,
        max_requests: int = 10000,
        max_duration: int = 3600,
        max_findings: int = 500,
    ) -> Budget:
        """
        Create a new budget for a scan.

        Args:
            scan_id: Scan identifier
            max_llm_tokens: Maximum LLM tokens allowed
            max_requests: Maximum HTTP requests allowed
            max_duration: Maximum scan duration in seconds
            max_findings: Maximum findings before stopping

        Returns:
            Created Budget
        """
        budget = Budget(
            scan_id=scan_id,
            max_llm_tokens=max_llm_tokens,
            max_requests=max_requests,
            max_duration=max_duration,
            max_findings=max_findings,
        )

        with self._lock:
            self._budgets[scan_id] = budget

        self._sync_to_redis(budget)
        return budget

    def get_budget(self, scan_id: str) -> Optional[Budget]:
        """Get budget for a scan."""
        with self._lock:
            return self._budgets.get(scan_id)

    def consume_llm_tokens(self, scan_id: str, tokens: int) -> bool:
        """
        Consume LLM tokens from budget.

        Args:
            scan_id: Scan identifier
            tokens: Number of tokens to consume

        Returns:
            True if tokens consumed successfully

        Raises:
            BudgetExhaustedError if budget exceeded
        """
        budget = self.get_budget(scan_id)
        if not budget:
            return True  # No budget = no limit

        with self._lock:
            if budget.used_llm_tokens + tokens > budget.max_llm_tokens:
                budget.warnings.append(f"LLM token budget exhausted at {tokens} tokens")
                raise BudgetExhaustedError(
                    "llm_tokens",
                    f"LLM token budget exhausted: {budget.used_llm_tokens}/{budget.max_llm_tokens}"
                )

            budget.used_llm_tokens += tokens

            # Warn at 80% usage
            if budget.llm_token_usage_percent >= 80 and not any("80%" in w for w in budget.warnings):
                budget.warnings.append("LLM token usage at 80%")

        self._sync_to_redis(budget)
        return True

    def consume_request(self, scan_id: str, count: int = 1) -> bool:
        """
        Consume HTTP requests from budget.

        Args:
            scan_id: Scan identifier
            count: Number of requests to consume

        Returns:
            True if requests consumed successfully

        Raises:
            BudgetExhaustedError if budget exceeded
        """
        budget = self.get_budget(scan_id)
        if not budget:
            return True

        with self._lock:
            if budget.used_requests + count > budget.max_requests:
                raise BudgetExhaustedError(
                    "requests",
                    f"Request budget exhausted: {budget.used_requests}/{budget.max_requests}"
                )

            budget.used_requests += count

            if budget.request_usage_percent >= 80 and not any("requests 80%" in w for w in budget.warnings):
                budget.warnings.append("HTTP requests usage at 80%")

        self._sync_to_redis(budget)
        return True

    def add_finding(self, scan_id: str) -> bool:
        """
        Record a finding and check limit.

        Args:
            scan_id: Scan identifier

        Returns:
            True if finding recorded

        Raises:
            BudgetExhaustedError if limit reached
        """
        budget = self.get_budget(scan_id)
        if not budget:
            return True

        with self._lock:
            budget.current_findings += 1

            if budget.current_findings >= budget.max_findings:
                raise BudgetExhaustedError(
                    "findings",
                    f"Findings limit reached: {budget.current_findings}/{budget.max_findings}"
                )

        self._sync_to_redis(budget)
        return True

    def check_time(self, scan_id: str) -> bool:
        """
        Check if scan time budget is exhausted.

        Args:
            scan_id: Scan identifier

        Returns:
            True if time remaining

        Raises:
            BudgetExhaustedError if time exhausted
        """
        budget = self.get_budget(scan_id)
        if not budget:
            return True

        if budget.is_time_exhausted:
            raise BudgetExhaustedError(
                "time",
                f"Scan time budget exhausted after {budget.max_duration}s"
            )

        return True

    def check_phase_time(self, scan_id: str) -> bool:
        """Check if phase time budget is exhausted."""
        budget = self.get_budget(scan_id)
        if not budget:
            return True

        if budget.phase_time_remaining <= 0:
            raise BudgetExhaustedError(
                "phase_time",
                f"Phase time budget exhausted after {budget.max_phase_duration}s"
            )

        return True

    def start_phase(self, scan_id: str):
        """Reset phase timer."""
        budget = self.get_budget(scan_id)
        if budget:
            with self._lock:
                budget.current_phase_start = time.time()

    def check_all(self, scan_id: str) -> bool:
        """
        Check all budgets at once.

        Returns:
            True if all budgets OK

        Raises:
            BudgetExhaustedError if any budget exhausted
        """
        budget = self.get_budget(scan_id)
        if not budget:
            return True

        if budget.is_time_exhausted:
            raise BudgetExhaustedError("time", "Scan time budget exhausted")
        if budget.is_llm_budget_exhausted:
            raise BudgetExhaustedError("llm_tokens", "LLM token budget exhausted")
        if budget.is_request_budget_exhausted:
            raise BudgetExhaustedError("requests", "Request budget exhausted")
        if budget.is_findings_limit_reached:
            raise BudgetExhaustedError("findings", "Findings limit reached")

        return True

    def get_status(self, scan_id: str) -> dict:
        """Get budget status summary."""
        budget = self.get_budget(scan_id)
        if not budget:
            return {"error": "No budget found"}
        return budget.to_dict()

    def delete_budget(self, scan_id: str):
        """Delete budget for a scan."""
        with self._lock:
            self._budgets.pop(scan_id, None)

        if self._use_redis and self._redis:
            try:
                self._redis.delete(f"dast:budget:{scan_id}")
            except Exception:
                pass

    def _sync_to_redis(self, budget: Budget):
        """Sync budget to Redis for distributed access."""
        if not self._use_redis or not self._redis:
            return

        try:
            import json
            key = f"dast:budget:{budget.scan_id}"
            self._redis.set(key, json.dumps(budget.to_dict()), ex=86400)
        except Exception:
            pass

    def estimate_remaining_capacity(self, scan_id: str) -> dict:
        """
        Estimate remaining scan capacity based on current usage rates.

        Returns:
            Estimated remaining endpoints/attacks that can be processed
        """
        budget = self.get_budget(scan_id)
        if not budget:
            return {}

        elapsed = time.time() - budget.start_time
        if elapsed < 10:
            return {"message": "Insufficient data for estimation"}

        # Calculate rates
        requests_per_second = budget.used_requests / elapsed
        tokens_per_second = budget.used_llm_tokens / elapsed
        findings_per_request = budget.current_findings / max(1, budget.used_requests)

        # Estimate remaining
        remaining_time = budget.time_remaining
        remaining_requests = budget.requests_remaining
        remaining_tokens = budget.llm_tokens_remaining

        estimated_requests_by_time = requests_per_second * remaining_time if requests_per_second > 0 else float("inf")
        estimated_requests_by_tokens = remaining_tokens / (tokens_per_second * elapsed / budget.used_requests) if tokens_per_second > 0 and budget.used_requests > 0 else float("inf")

        estimated_requests = min(
            remaining_requests,
            estimated_requests_by_time,
            estimated_requests_by_tokens,
        )

        return {
            "rates": {
                "requests_per_second": round(requests_per_second, 2),
                "tokens_per_minute": round(tokens_per_second * 60, 0),
                "findings_per_request": round(findings_per_request, 4),
            },
            "estimated_remaining_requests": int(estimated_requests),
            "limiting_factor": self._get_limiting_factor(budget),
        }

    def _get_limiting_factor(self, budget: Budget) -> str:
        """Determine which budget is most likely to be exhausted first."""
        time_percent = (time.time() - budget.start_time) / budget.max_duration * 100
        token_percent = budget.llm_token_usage_percent
        request_percent = budget.request_usage_percent

        factors = {
            "time": time_percent,
            "llm_tokens": token_percent,
            "requests": request_percent,
        }

        return max(factors, key=factors.get)


# Global budget controller instance
_budget_controller: Optional[BudgetController] = None


def get_budget_controller() -> BudgetController:
    """Get the global budget controller instance."""
    global _budget_controller
    if _budget_controller is None:
        _budget_controller = BudgetController()
    return _budget_controller


def set_budget_controller(controller: BudgetController):
    """Set the global budget controller instance."""
    global _budget_controller
    _budget_controller = controller
