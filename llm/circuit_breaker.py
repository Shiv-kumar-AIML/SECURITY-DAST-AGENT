"""
Circuit Breaker - Failure handling for LLM calls in the enterprise DAST system.
Implements the circuit breaker pattern to prevent cascading failures.
"""

import time
import asyncio
import threading
from enum import Enum
from dataclasses import dataclass
from typing import Optional, Callable, Any, TypeVar, Generic
from functools import wraps


class CircuitState(Enum):
    """Circuit breaker states."""
    CLOSED = "closed"  # Normal operation, calls allowed
    OPEN = "open"  # Circuit tripped, calls blocked
    HALF_OPEN = "half_open"  # Testing if service recovered


@dataclass
class CircuitStats:
    """Statistics for circuit breaker monitoring."""
    total_calls: int = 0
    successful_calls: int = 0
    failed_calls: int = 0
    rejected_calls: int = 0
    last_failure_time: float = 0.0
    last_success_time: float = 0.0
    consecutive_failures: int = 0
    consecutive_successes: int = 0

    @property
    def failure_rate(self) -> float:
        if self.total_calls == 0:
            return 0.0
        return self.failed_calls / self.total_calls

    def to_dict(self) -> dict:
        return {
            "total_calls": self.total_calls,
            "successful_calls": self.successful_calls,
            "failed_calls": self.failed_calls,
            "rejected_calls": self.rejected_calls,
            "failure_rate": round(self.failure_rate * 100, 2),
            "consecutive_failures": self.consecutive_failures,
        }


T = TypeVar("T")


class CircuitBreaker(Generic[T]):
    """
    Circuit breaker for LLM calls.

    Prevents cascading failures by temporarily blocking calls
    when the failure rate exceeds a threshold.
    """

    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout: float = 60.0,
        half_open_max_calls: int = 3,
        success_threshold: int = 2,
        name: str = "llm",
    ):
        """
        Initialize circuit breaker.

        Args:
            failure_threshold: Consecutive failures before opening circuit
            recovery_timeout: Seconds to wait before testing recovery
            half_open_max_calls: Max calls allowed in half-open state
            success_threshold: Consecutive successes needed to close circuit
            name: Name for logging/monitoring
        """
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.half_open_max_calls = half_open_max_calls
        self.success_threshold = success_threshold
        self.name = name

        self._state = CircuitState.CLOSED
        self._stats = CircuitStats()
        self._opened_at: float = 0.0
        self._half_open_calls: int = 0
        self._lock = threading.Lock()

    @property
    def state(self) -> CircuitState:
        """Get current circuit state, transitioning if needed."""
        with self._lock:
            if self._state == CircuitState.OPEN:
                if time.time() - self._opened_at >= self.recovery_timeout:
                    self._state = CircuitState.HALF_OPEN
                    self._half_open_calls = 0
            return self._state

    @property
    def is_available(self) -> bool:
        """Check if calls are currently allowed."""
        state = self.state
        if state == CircuitState.CLOSED:
            return True
        if state == CircuitState.HALF_OPEN:
            with self._lock:
                return self._half_open_calls < self.half_open_max_calls
        return False

    def _record_success(self):
        """Record a successful call."""
        with self._lock:
            self._stats.total_calls += 1
            self._stats.successful_calls += 1
            self._stats.consecutive_successes += 1
            self._stats.consecutive_failures = 0
            self._stats.last_success_time = time.time()

            if self._state == CircuitState.HALF_OPEN:
                if self._stats.consecutive_successes >= self.success_threshold:
                    self._state = CircuitState.CLOSED
                    self._stats.consecutive_successes = 0

    def _record_failure(self):
        """Record a failed call."""
        with self._lock:
            self._stats.total_calls += 1
            self._stats.failed_calls += 1
            self._stats.consecutive_failures += 1
            self._stats.consecutive_successes = 0
            self._stats.last_failure_time = time.time()

            if self._state == CircuitState.HALF_OPEN:
                # Any failure in half-open reopens circuit
                self._state = CircuitState.OPEN
                self._opened_at = time.time()
            elif self._stats.consecutive_failures >= self.failure_threshold:
                self._state = CircuitState.OPEN
                self._opened_at = time.time()

    def _record_rejection(self):
        """Record a rejected call (circuit open)."""
        with self._lock:
            self._stats.rejected_calls += 1

    def call(
        self,
        func: Callable[..., T],
        fallback: Optional[Callable[..., T]] = None,
        *args,
        **kwargs,
    ) -> T:
        """
        Execute a function through the circuit breaker.

        Args:
            func: Function to call
            fallback: Fallback function if circuit is open
            *args: Arguments for func
            **kwargs: Keyword arguments for func

        Returns:
            Result from func or fallback

        Raises:
            CircuitOpenError if circuit is open and no fallback
        """
        if not self.is_available:
            self._record_rejection()
            if fallback:
                return fallback(*args, **kwargs)
            raise CircuitOpenError(
                f"Circuit breaker '{self.name}' is open"
            )

        if self.state == CircuitState.HALF_OPEN:
            with self._lock:
                self._half_open_calls += 1

        try:
            result = func(*args, **kwargs)
            self._record_success()
            return result
        except Exception as e:
            self._record_failure()
            if fallback:
                return fallback(*args, **kwargs)
            raise

    async def call_async(
        self,
        func: Callable[..., Any],
        fallback: Optional[Callable[..., Any]] = None,
        *args,
        **kwargs,
    ) -> Any:
        """
        Execute an async function through the circuit breaker.

        Args:
            func: Async function to call
            fallback: Fallback async function if circuit is open
            *args: Arguments for func
            **kwargs: Keyword arguments for func

        Returns:
            Result from func or fallback
        """
        if not self.is_available:
            self._record_rejection()
            if fallback:
                if asyncio.iscoroutinefunction(fallback):
                    return await fallback(*args, **kwargs)
                return fallback(*args, **kwargs)
            raise CircuitOpenError(
                f"Circuit breaker '{self.name}' is open"
            )

        if self.state == CircuitState.HALF_OPEN:
            with self._lock:
                self._half_open_calls += 1

        try:
            if asyncio.iscoroutinefunction(func):
                result = await func(*args, **kwargs)
            else:
                result = func(*args, **kwargs)
            self._record_success()
            return result
        except Exception as e:
            self._record_failure()
            if fallback:
                if asyncio.iscoroutinefunction(fallback):
                    return await fallback(*args, **kwargs)
                return fallback(*args, **kwargs)
            raise

    def reset(self):
        """Reset circuit breaker to closed state."""
        with self._lock:
            self._state = CircuitState.CLOSED
            self._stats = CircuitStats()
            self._opened_at = 0.0
            self._half_open_calls = 0

    def force_open(self):
        """Force circuit to open state."""
        with self._lock:
            self._state = CircuitState.OPEN
            self._opened_at = time.time()

    def get_stats(self) -> dict:
        """Get circuit breaker statistics."""
        return {
            "name": self.name,
            "state": self.state.value,
            "stats": self._stats.to_dict(),
            "config": {
                "failure_threshold": self.failure_threshold,
                "recovery_timeout": self.recovery_timeout,
                "success_threshold": self.success_threshold,
            },
        }


class CircuitOpenError(Exception):
    """Raised when circuit breaker is open."""
    pass


def circuit_breaker(
    breaker: CircuitBreaker,
    fallback: Optional[Callable] = None,
):
    """
    Decorator to apply circuit breaker to a function.

    Args:
        breaker: CircuitBreaker instance
        fallback: Optional fallback function

    Usage:
        @circuit_breaker(my_breaker, fallback=my_fallback)
        def call_llm(prompt):
            return llm.generate(prompt)
    """
    def decorator(func):
        if asyncio.iscoroutinefunction(func):
            @wraps(func)
            async def async_wrapper(*args, **kwargs):
                return await breaker.call_async(func, fallback, *args, **kwargs)
            return async_wrapper
        else:
            @wraps(func)
            def sync_wrapper(*args, **kwargs):
                return breaker.call(func, fallback, *args, **kwargs)
            return sync_wrapper
    return decorator


# Default circuit breakers for different LLM backends
_circuit_breakers: dict[str, CircuitBreaker] = {}


def get_circuit_breaker(name: str = "default") -> CircuitBreaker:
    """Get or create a circuit breaker by name."""
    if name not in _circuit_breakers:
        _circuit_breakers[name] = CircuitBreaker(name=name)
    return _circuit_breakers[name]


def reset_all_breakers():
    """Reset all circuit breakers."""
    for breaker in _circuit_breakers.values():
        breaker.reset()
