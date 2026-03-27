"""
State Manager - Distributed state management for the enterprise DAST system.
Uses Redis for fast state access across distributed workers.
"""

import os
import json
import time
from dataclasses import dataclass, field, asdict
from typing import Optional, Any, Dict


@dataclass
class ScanState:
    """Represents the current state of a scan."""
    scan_id: str
    status: str = "pending"  # pending, running, paused, completed, failed, cancelled
    phase: str = "init"
    phase_index: int = 0
    phase_start_time: float = 0.0
    phase_complete: bool = False
    last_completed_phase: str = ""

    # Configuration
    config: dict = field(default_factory=dict)

    # Progress
    endpoints_discovered: int = 0
    findings_count: int = 0
    requests_sent: int = 0
    current_endpoint: str = ""
    current_module: str = ""

    # Results summary
    result_summary: dict = field(default_factory=dict)

    # Error tracking
    error: str = ""
    errors: list = field(default_factory=list)

    # Task info
    task_id: str = ""
    worker_id: str = ""

    # Timestamps
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    started_at: float = 0.0
    completed_at: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, data: dict) -> "ScanState":
        return cls(**data)

    @classmethod
    def from_json(cls, data: str) -> "ScanState":
        return cls.from_dict(json.loads(data))

    def update(self, **kwargs):
        """Update state fields."""
        for key, value in kwargs.items():
            if hasattr(self, key):
                setattr(self, key, value)
        self.updated_at = time.time()


class StateManager:
    """
    Manages distributed scan state using Redis.
    Falls back to in-memory storage if Redis unavailable.
    """

    def __init__(
        self,
        redis_url: Optional[str] = None,
        prefix: str = "dast:state:",
        ttl: int = 86400,  # 24 hours
    ):
        self.redis_url = redis_url or os.getenv("REDIS_URL", "redis://localhost:6379/2")
        self.prefix = prefix
        self.ttl = ttl

        self._redis = None
        self._memory_store: Dict[str, ScanState] = {}
        self._use_redis = False

        self._init_redis()

    def _init_redis(self):
        """Initialize Redis connection."""
        try:
            import redis
            self._redis = redis.from_url(
                self.redis_url,
                decode_responses=True,
                socket_timeout=5,
            )
            # Test connection
            self._redis.ping()
            self._use_redis = True
        except Exception:
            self._use_redis = False
            self._redis = None

    def _key(self, scan_id: str) -> str:
        """Generate Redis key for scan ID."""
        return f"{self.prefix}{scan_id}"

    def set_state(self, state: ScanState) -> bool:
        """
        Set scan state.

        Args:
            state: ScanState to store

        Returns:
            True if successful
        """
        state.updated_at = time.time()

        if self._use_redis and self._redis:
            try:
                key = self._key(state.scan_id)
                self._redis.setex(key, self.ttl, state.to_json())
                return True
            except Exception:
                pass

        # Fallback to memory
        self._memory_store[state.scan_id] = state
        return True

    def get_state(self, scan_id: str) -> Optional[ScanState]:
        """
        Get scan state.

        Args:
            scan_id: Scan identifier

        Returns:
            ScanState or None
        """
        if self._use_redis and self._redis:
            try:
                key = self._key(scan_id)
                data = self._redis.get(key)
                if data:
                    return ScanState.from_json(data)
            except Exception:
                pass

        # Fallback to memory
        return self._memory_store.get(scan_id)

    def update_state(self, scan_id: str, **kwargs) -> bool:
        """
        Update specific fields of scan state.

        Args:
            scan_id: Scan identifier
            **kwargs: Fields to update

        Returns:
            True if successful
        """
        state = self.get_state(scan_id)
        if not state:
            return False

        state.update(**kwargs)
        return self.set_state(state)

    def delete_state(self, scan_id: str) -> bool:
        """
        Delete scan state.

        Args:
            scan_id: Scan identifier

        Returns:
            True if successful
        """
        if self._use_redis and self._redis:
            try:
                key = self._key(scan_id)
                self._redis.delete(key)
            except Exception:
                pass

        # Also remove from memory
        self._memory_store.pop(scan_id, None)
        return True

    def get_active_scans(self) -> list[ScanState]:
        """Get all active (running/pending) scans."""
        active_states = []

        if self._use_redis and self._redis:
            try:
                pattern = f"{self.prefix}*"
                keys = self._redis.keys(pattern)
                for key in keys:
                    data = self._redis.get(key)
                    if data:
                        state = ScanState.from_json(data)
                        if state.status in ("pending", "running", "paused"):
                            active_states.append(state)
            except Exception:
                pass

        # Include memory store
        for state in self._memory_store.values():
            if state.status in ("pending", "running", "paused"):
                if state not in active_states:
                    active_states.append(state)

        return active_states

    def set_phase(self, scan_id: str, phase: str, phase_index: int = None) -> bool:
        """Update current phase."""
        updates = {
            "phase": phase,
            "phase_start_time": time.time(),
            "phase_complete": False,
        }
        if phase_index is not None:
            updates["phase_index"] = phase_index
        return self.update_state(scan_id, **updates)

    def complete_phase(self, scan_id: str) -> bool:
        """Mark current phase as complete."""
        state = self.get_state(scan_id)
        if not state:
            return False
        return self.update_state(
            scan_id,
            phase_complete=True,
            last_completed_phase=state.phase,
        )

    def update_progress(
        self,
        scan_id: str,
        endpoints: int = None,
        findings: int = None,
        requests: int = None,
        current_endpoint: str = None,
        current_module: str = None,
    ) -> bool:
        """Update scan progress counters."""
        updates = {}
        if endpoints is not None:
            updates["endpoints_discovered"] = endpoints
        if findings is not None:
            updates["findings_count"] = findings
        if requests is not None:
            updates["requests_sent"] = requests
        if current_endpoint is not None:
            updates["current_endpoint"] = current_endpoint
        if current_module is not None:
            updates["current_module"] = current_module

        if updates:
            return self.update_state(scan_id, **updates)
        return True

    def set_error(self, scan_id: str, error: str) -> bool:
        """Set error on scan state."""
        state = self.get_state(scan_id)
        if not state:
            return False

        state.error = error
        if not state.errors:
            state.errors = []
        state.errors.append({
            "timestamp": time.time(),
            "error": error,
        })
        return self.set_state(state)

    def lock(self, scan_id: str, timeout: int = 60) -> bool:
        """
        Acquire a distributed lock for a scan.

        Args:
            scan_id: Scan identifier
            timeout: Lock timeout in seconds

        Returns:
            True if lock acquired
        """
        if not self._use_redis or not self._redis:
            return True  # No locking without Redis

        lock_key = f"{self.prefix}lock:{scan_id}"
        try:
            # Use SETNX with expiry
            acquired = self._redis.set(
                lock_key,
                "locked",
                nx=True,
                ex=timeout,
            )
            return bool(acquired)
        except Exception:
            return False

    def unlock(self, scan_id: str) -> bool:
        """Release distributed lock."""
        if not self._use_redis or not self._redis:
            return True

        lock_key = f"{self.prefix}lock:{scan_id}"
        try:
            self._redis.delete(lock_key)
            return True
        except Exception:
            return False

    def publish_event(self, scan_id: str, event_type: str, data: dict = None):
        """
        Publish scan event for real-time updates.

        Args:
            scan_id: Scan identifier
            event_type: Event type (progress, finding, complete, error)
            data: Event data
        """
        if not self._use_redis or not self._redis:
            return

        try:
            channel = f"dast:events:{scan_id}"
            message = json.dumps({
                "type": event_type,
                "scan_id": scan_id,
                "timestamp": time.time(),
                "data": data or {},
            })
            self._redis.publish(channel, message)
        except Exception:
            pass


# Global state manager instance
_state_manager: Optional[StateManager] = None


def get_state_manager() -> StateManager:
    """Get the global state manager instance."""
    global _state_manager
    if _state_manager is None:
        _state_manager = StateManager()
    return _state_manager


def set_state_manager(manager: StateManager):
    """Set the global state manager instance."""
    global _state_manager
    _state_manager = manager
