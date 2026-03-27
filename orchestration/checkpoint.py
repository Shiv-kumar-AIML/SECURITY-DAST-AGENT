"""
Checkpoint Manager - Scan pause/resume functionality for the enterprise DAST system.
Enables saving and restoring scan state for long-running scans.
"""

import os
import json
import time
from dataclasses import dataclass, field, asdict
from typing import Optional, Any, Dict, List
from pathlib import Path


@dataclass
class Checkpoint:
    """Represents a scan checkpoint for pause/resume."""
    scan_id: str
    phase: str
    phase_index: int = 0

    # Serialized agent state
    shared_memory: dict = field(default_factory=dict)

    # Discovered data
    endpoints: list = field(default_factory=list)
    findings: list = field(default_factory=list)

    # Attack plan state
    attack_plan: dict = field(default_factory=dict)
    completed_attacks: list = field(default_factory=list)
    pending_attacks: list = field(default_factory=list)

    # Scan configuration
    config: dict = field(default_factory=dict)

    # Metadata
    created_at: float = field(default_factory=time.time)
    version: int = 1

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_dict(cls, data: dict) -> "Checkpoint":
        return cls(**data)

    @classmethod
    def from_json(cls, data: str) -> "Checkpoint":
        return cls.from_dict(json.loads(data))


class CheckpointManager:
    """
    Manages scan checkpoints for pause/resume functionality.
    Uses both file storage and Redis for reliability.
    """

    def __init__(
        self,
        checkpoint_dir: Optional[Path] = None,
        redis_url: Optional[str] = None,
        prefix: str = "dast:checkpoint:",
    ):
        self.checkpoint_dir = checkpoint_dir or Path(
            os.getenv("CHECKPOINT_DIR", "./checkpoints")
        )
        self.redis_url = redis_url or os.getenv("REDIS_URL", "redis://localhost:6379/2")
        self.prefix = prefix

        self._redis = None
        self._use_redis = False

        # Ensure checkpoint directory exists
        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)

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
            self._redis.ping()
            self._use_redis = True
        except Exception:
            self._use_redis = False
            self._redis = None

    def _key(self, scan_id: str) -> str:
        """Generate Redis key for scan checkpoint."""
        return f"{self.prefix}{scan_id}"

    def _file_path(self, scan_id: str) -> Path:
        """Generate file path for checkpoint."""
        return self.checkpoint_dir / f"{scan_id}.checkpoint.json"

    def save(self, checkpoint: Checkpoint) -> bool:
        """
        Save a checkpoint.

        Args:
            checkpoint: Checkpoint to save

        Returns:
            True if successful
        """
        checkpoint.created_at = time.time()

        # Save to file
        try:
            file_path = self._file_path(checkpoint.scan_id)
            with open(file_path, "w") as f:
                f.write(checkpoint.to_json())
        except Exception as e:
            return False

        # Also save to Redis for fast access
        if self._use_redis and self._redis:
            try:
                key = self._key(checkpoint.scan_id)
                self._redis.set(key, checkpoint.to_json())
            except Exception:
                pass  # File save is primary

        return True

    def load(self, scan_id: str) -> Optional[Checkpoint]:
        """
        Load a checkpoint.

        Args:
            scan_id: Scan identifier

        Returns:
            Checkpoint or None
        """
        # Try Redis first (faster)
        if self._use_redis and self._redis:
            try:
                key = self._key(scan_id)
                data = self._redis.get(key)
                if data:
                    return Checkpoint.from_json(data)
            except Exception:
                pass

        # Fall back to file
        try:
            file_path = self._file_path(scan_id)
            if file_path.exists():
                with open(file_path, "r") as f:
                    return Checkpoint.from_json(f.read())
        except Exception:
            pass

        return None

    def delete(self, scan_id: str) -> bool:
        """
        Delete a checkpoint.

        Args:
            scan_id: Scan identifier

        Returns:
            True if successful
        """
        # Delete from Redis
        if self._use_redis and self._redis:
            try:
                key = self._key(scan_id)
                self._redis.delete(key)
            except Exception:
                pass

        # Delete file
        try:
            file_path = self._file_path(scan_id)
            if file_path.exists():
                file_path.unlink()
        except Exception:
            pass

        return True

    def exists(self, scan_id: str) -> bool:
        """Check if checkpoint exists."""
        if self._use_redis and self._redis:
            try:
                key = self._key(scan_id)
                if self._redis.exists(key):
                    return True
            except Exception:
                pass

        file_path = self._file_path(scan_id)
        return file_path.exists()

    def list_checkpoints(self) -> List[str]:
        """List all available checkpoints."""
        scan_ids = set()

        # From files
        for path in self.checkpoint_dir.glob("*.checkpoint.json"):
            scan_id = path.stem.replace(".checkpoint", "")
            scan_ids.add(scan_id)

        # From Redis
        if self._use_redis and self._redis:
            try:
                pattern = f"{self.prefix}*"
                keys = self._redis.keys(pattern)
                for key in keys:
                    scan_id = key.replace(self.prefix, "")
                    scan_ids.add(scan_id)
            except Exception:
                pass

        return list(scan_ids)

    def create_from_coordinator(
        self,
        scan_id: str,
        coordinator: Any,
        phase: str,
        phase_index: int = 0,
    ) -> Checkpoint:
        """
        Create checkpoint from coordinator state.

        Args:
            scan_id: Scan identifier
            coordinator: DASTCoordinator instance
            phase: Current phase name
            phase_index: Current phase index

        Returns:
            Created Checkpoint
        """
        # Extract state from coordinator
        shared_memory = {}
        if hasattr(coordinator, "shared_memory") and coordinator.shared_memory:
            shared_memory = coordinator.shared_memory.to_dict()

        endpoints = []
        if hasattr(coordinator, "scan_result") and coordinator.scan_result:
            endpoints = [
                e.to_dict() for e in coordinator.scan_result.endpoints_discovered
            ]

        findings = []
        if hasattr(coordinator, "scan_result") and coordinator.scan_result:
            findings = [
                f.to_dict() for f in coordinator.scan_result.findings
            ]

        attack_plan = {}
        completed_attacks = []
        pending_attacks = []
        if hasattr(coordinator, "attack_plan") and coordinator.attack_plan:
            attack_plan = coordinator.attack_plan.to_dict()
            if hasattr(coordinator, "completed_attacks"):
                completed_attacks = list(coordinator.completed_attacks)
            if hasattr(coordinator, "pending_attacks"):
                pending_attacks = list(coordinator.pending_attacks)

        config = {}
        if hasattr(coordinator, "request"):
            config = coordinator.request.model_dump()

        checkpoint = Checkpoint(
            scan_id=scan_id,
            phase=phase,
            phase_index=phase_index,
            shared_memory=shared_memory,
            endpoints=endpoints,
            findings=findings,
            attack_plan=attack_plan,
            completed_attacks=completed_attacks,
            pending_attacks=pending_attacks,
            config=config,
        )

        return checkpoint

    def restore_to_coordinator(
        self,
        checkpoint: Checkpoint,
        coordinator: Any,
    ) -> bool:
        """
        Restore checkpoint state to coordinator.

        Args:
            checkpoint: Checkpoint to restore
            coordinator: DASTCoordinator instance

        Returns:
            True if successful
        """
        try:
            # Restore shared memory
            if checkpoint.shared_memory and hasattr(coordinator, "shared_memory"):
                coordinator.shared_memory.restore(checkpoint.shared_memory)

            # Restore endpoints
            if checkpoint.endpoints and hasattr(coordinator, "scan_result"):
                from core.models import EndpointInfo
                coordinator.scan_result.endpoints_discovered = [
                    EndpointInfo(**e) for e in checkpoint.endpoints
                ]

            # Restore findings
            if checkpoint.findings and hasattr(coordinator, "scan_result"):
                from core.models import Finding
                coordinator.scan_result.findings = [
                    Finding.from_dict(f) for f in checkpoint.findings
                ]

            # Restore attack plan state
            if checkpoint.attack_plan and hasattr(coordinator, "attack_plan"):
                from core.models import AttackPlan
                coordinator.attack_plan = AttackPlan(**checkpoint.attack_plan)

            if hasattr(coordinator, "completed_attacks"):
                coordinator.completed_attacks = set(checkpoint.completed_attacks)

            if hasattr(coordinator, "pending_attacks"):
                coordinator.pending_attacks = list(checkpoint.pending_attacks)

            return True

        except Exception:
            return False

    def save_from_db(self, scan_id: str) -> bool:
        """
        Create checkpoint from database state.

        Args:
            scan_id: Scan identifier

        Returns:
            True if successful
        """
        try:
            from db.session import get_database
            from db.models import ScanModel

            db = get_database()
            with db.session() as session:
                scan = session.get(ScanModel, scan_id)
                if not scan:
                    return False

                checkpoint = Checkpoint(
                    scan_id=scan_id,
                    phase=scan.checkpoint_phase or "unknown",
                    shared_memory=scan.checkpoint_data or {},
                    attack_plan=scan.attack_plan or {},
                    config=scan.scan_config or {},
                )

                return self.save(checkpoint)

        except Exception:
            return False

    def cleanup_old_checkpoints(self, max_age_hours: int = 72) -> int:
        """
        Remove checkpoints older than max_age_hours.

        Returns:
            Number of checkpoints removed
        """
        removed = 0
        max_age_seconds = max_age_hours * 3600
        cutoff = time.time() - max_age_seconds

        for path in self.checkpoint_dir.glob("*.checkpoint.json"):
            try:
                with open(path, "r") as f:
                    data = json.load(f)
                    created_at = data.get("created_at", 0)
                    if created_at < cutoff:
                        path.unlink()
                        removed += 1
            except Exception:
                pass

        return removed


# Global checkpoint manager instance
_checkpoint_manager: Optional[CheckpointManager] = None


def get_checkpoint_manager() -> CheckpointManager:
    """Get the global checkpoint manager instance."""
    global _checkpoint_manager
    if _checkpoint_manager is None:
        _checkpoint_manager = CheckpointManager()
    return _checkpoint_manager


def set_checkpoint_manager(manager: CheckpointManager):
    """Set the global checkpoint manager instance."""
    global _checkpoint_manager
    _checkpoint_manager = manager
