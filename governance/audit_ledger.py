"""
Audit Ledger - Append-only audit logging for compliance and forensics.
Records all security-relevant actions with immutable chain of events.
"""

import json
import time
import uuid
import hashlib
import threading
from pathlib import Path
from enum import Enum
from dataclasses import dataclass, field, asdict
from typing import Optional, Any
from datetime import datetime


class AuditAction(Enum):
    """Categories of auditable actions."""
    # Scan lifecycle
    SCAN_REQUESTED = "scan.requested"
    SCAN_STARTED = "scan.started"
    SCAN_COMPLETED = "scan.completed"
    SCAN_FAILED = "scan.failed"
    SCAN_CANCELLED = "scan.cancelled"
    SCAN_PAUSED = "scan.paused"
    SCAN_RESUMED = "scan.resumed"

    # Exploitation (HITL-gated)
    EXPLOIT_REQUESTED = "exploit.requested"
    EXPLOIT_APPROVED = "exploit.approved"
    EXPLOIT_DENIED = "exploit.denied"
    EXPLOIT_EXECUTED = "exploit.executed"

    # Authentication
    AUTH_SUCCESS = "auth.success"
    AUTH_FAILURE = "auth.failure"
    AUTH_TOKEN_ISSUED = "auth.token_issued"
    AUTH_TOKEN_REVOKED = "auth.token_revoked"

    # Authorization
    AUTHZ_ALLOWED = "authz.allowed"
    AUTHZ_DENIED = "authz.denied"
    SCOPE_VIOLATION = "scope.violation"

    # Data access
    REPORT_GENERATED = "report.generated"
    REPORT_EXPORTED = "report.exported"
    FINDINGS_ACCESSED = "findings.accessed"

    # System
    CONFIG_CHANGED = "config.changed"
    ERROR = "error"

    # HTTP activity
    REQUEST_SENT = "http.request_sent"
    REQUEST_BLOCKED = "http.request_blocked"


class AuditOutcome(Enum):
    """Outcome of the audited action."""
    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"
    ERROR = "error"
    PENDING = "pending"


@dataclass
class AuditEntry:
    """Immutable audit log entry with chain integrity."""
    entry_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: float = field(default_factory=time.time)
    actor_id: str = ""
    actor_type: str = "user"  # user, service, system, agent
    action: AuditAction = AuditAction.ERROR
    outcome: AuditOutcome = AuditOutcome.SUCCESS
    resource_type: str = ""  # scan, finding, report, endpoint
    resource_id: str = ""
    details: dict = field(default_factory=dict)
    ip_address: str = ""
    user_agent: str = ""
    session_id: str = ""
    scan_id: str = ""
    previous_hash: str = ""  # Hash of previous entry for chain integrity
    entry_hash: str = ""  # Hash of this entry

    def __post_init__(self):
        if not self.entry_hash:
            self.entry_hash = self._compute_hash()

    def _compute_hash(self) -> str:
        """Compute SHA-256 hash for chain integrity."""
        data = {
            "entry_id": self.entry_id,
            "timestamp": self.timestamp,
            "actor_id": self.actor_id,
            "action": self.action.value if isinstance(self.action, AuditAction) else self.action,
            "outcome": self.outcome.value if isinstance(self.outcome, AuditOutcome) else self.outcome,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "previous_hash": self.previous_hash,
        }
        content = json.dumps(data, sort_keys=True)
        return hashlib.sha256(content.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["action"] = self.action.value if isinstance(self.action, AuditAction) else self.action
        d["outcome"] = self.outcome.value if isinstance(self.outcome, AuditOutcome) else self.outcome
        d["timestamp_iso"] = datetime.fromtimestamp(self.timestamp).isoformat()
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, data: dict) -> "AuditEntry":
        data = data.copy()
        if "action" in data:
            data["action"] = AuditAction(data["action"])
        if "outcome" in data:
            data["outcome"] = AuditOutcome(data["outcome"])
        data.pop("timestamp_iso", None)
        return cls(**data)


class AuditLedger:
    """
    Append-only audit ledger with chain integrity.
    Writes to JSON Lines file and optionally to database.
    """

    def __init__(
        self,
        log_path: Optional[Path] = None,
        enable_chain: bool = True,
        db_session: Any = None,
    ):
        self.log_path = log_path or Path("audit_log.jsonl")
        self.enable_chain = enable_chain
        self.db_session = db_session
        self._lock = threading.Lock()
        self._last_hash = ""
        self._entry_count = 0

        # Ensure log directory exists
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

        # Load last hash from existing log
        if self.enable_chain and self.log_path.exists():
            self._load_last_hash()

    def _load_last_hash(self):
        """Load the hash of the last entry for chain integrity."""
        try:
            with open(self.log_path, "r") as f:
                last_line = ""
                for line in f:
                    if line.strip():
                        last_line = line
                        self._entry_count += 1
                if last_line:
                    entry = json.loads(last_line)
                    self._last_hash = entry.get("entry_hash", "")
        except Exception:
            pass

    def log(
        self,
        action: AuditAction,
        actor_id: str = "system",
        actor_type: str = "system",
        outcome: AuditOutcome = AuditOutcome.SUCCESS,
        resource_type: str = "",
        resource_id: str = "",
        details: Optional[dict] = None,
        ip_address: str = "",
        user_agent: str = "",
        session_id: str = "",
        scan_id: str = "",
    ) -> AuditEntry:
        """
        Log an audit entry. Thread-safe and append-only.

        Args:
            action: The type of action being audited
            actor_id: ID of the actor performing the action
            actor_type: Type of actor (user, service, system, agent)
            outcome: Result of the action
            resource_type: Type of resource affected
            resource_id: ID of the resource affected
            details: Additional context
            ip_address: Source IP address
            user_agent: User agent string
            session_id: Session identifier
            scan_id: Associated scan ID

        Returns:
            The created AuditEntry
        """
        with self._lock:
            entry = AuditEntry(
                actor_id=actor_id,
                actor_type=actor_type,
                action=action,
                outcome=outcome,
                resource_type=resource_type,
                resource_id=resource_id,
                details=details or {},
                ip_address=ip_address,
                user_agent=user_agent,
                session_id=session_id,
                scan_id=scan_id,
                previous_hash=self._last_hash if self.enable_chain else "",
            )

            # Recompute hash with previous_hash
            entry.entry_hash = entry._compute_hash()

            # Write to file
            self._write_entry(entry)

            # Update chain state
            self._last_hash = entry.entry_hash
            self._entry_count += 1

            # Write to database if available
            if self.db_session:
                self._write_to_db(entry)

            return entry

    def _write_entry(self, entry: AuditEntry):
        """Append entry to log file."""
        with open(self.log_path, "a") as f:
            f.write(entry.to_json() + "\n")

    def _write_to_db(self, entry: AuditEntry):
        """Write entry to database (when db layer is available)."""
        # Will be implemented in Phase 2 with database layer
        pass

    def query(
        self,
        actor_id: Optional[str] = None,
        action: Optional[AuditAction] = None,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        scan_id: Optional[str] = None,
        start_time: Optional[float] = None,
        end_time: Optional[float] = None,
        limit: int = 100,
    ) -> list[AuditEntry]:
        """
        Query audit entries with filters.

        Args:
            actor_id: Filter by actor
            action: Filter by action type
            resource_type: Filter by resource type
            resource_id: Filter by resource ID
            scan_id: Filter by scan ID
            start_time: Filter entries after this timestamp
            end_time: Filter entries before this timestamp
            limit: Maximum entries to return

        Returns:
            List of matching AuditEntry objects
        """
        results = []

        if not self.log_path.exists():
            return results

        with open(self.log_path, "r") as f:
            for line in f:
                if not line.strip():
                    continue

                try:
                    data = json.loads(line)

                    # Apply filters
                    if actor_id and data.get("actor_id") != actor_id:
                        continue
                    if action and data.get("action") != action.value:
                        continue
                    if resource_type and data.get("resource_type") != resource_type:
                        continue
                    if resource_id and data.get("resource_id") != resource_id:
                        continue
                    if scan_id and data.get("scan_id") != scan_id:
                        continue
                    if start_time and data.get("timestamp", 0) < start_time:
                        continue
                    if end_time and data.get("timestamp", 0) > end_time:
                        continue

                    results.append(AuditEntry.from_dict(data))

                    if len(results) >= limit:
                        break

                except json.JSONDecodeError:
                    continue

        return results

    def get_scan_history(self, scan_id: str) -> list[AuditEntry]:
        """Get all audit entries for a specific scan."""
        return self.query(scan_id=scan_id, limit=1000)

    def verify_chain_integrity(self) -> tuple[bool, Optional[str]]:
        """
        Verify the integrity of the audit chain.

        Returns:
            Tuple of (is_valid, error_message)
        """
        if not self.enable_chain or not self.log_path.exists():
            return True, None

        previous_hash = ""
        line_num = 0

        with open(self.log_path, "r") as f:
            for line in f:
                line_num += 1
                if not line.strip():
                    continue

                try:
                    data = json.loads(line)
                    entry = AuditEntry.from_dict(data)

                    # Verify previous hash links
                    if entry.previous_hash != previous_hash:
                        return False, f"Chain broken at line {line_num}: expected previous_hash={previous_hash}, got {entry.previous_hash}"

                    # Verify entry hash
                    computed = entry._compute_hash()
                    # Note: hash includes previous_hash, so we need to re-set it
                    entry.previous_hash = previous_hash
                    entry.entry_hash = ""
                    recomputed = entry._compute_hash()

                    if data.get("entry_hash") != recomputed:
                        return False, f"Hash mismatch at line {line_num}"

                    previous_hash = data.get("entry_hash", "")

                except Exception as e:
                    return False, f"Parse error at line {line_num}: {e}"

        return True, None

    def log_scan_started(
        self,
        scan_id: str,
        actor_id: str,
        target_url: str,
        scan_config: dict,
    ) -> AuditEntry:
        """Convenience method to log scan start."""
        return self.log(
            action=AuditAction.SCAN_STARTED,
            actor_id=actor_id,
            outcome=AuditOutcome.SUCCESS,
            resource_type="scan",
            resource_id=scan_id,
            scan_id=scan_id,
            details={
                "target_url": target_url,
                "scan_config": scan_config,
            },
        )

    def log_scan_completed(
        self,
        scan_id: str,
        actor_id: str,
        findings_count: int,
        duration_seconds: float,
    ) -> AuditEntry:
        """Convenience method to log scan completion."""
        return self.log(
            action=AuditAction.SCAN_COMPLETED,
            actor_id=actor_id,
            outcome=AuditOutcome.SUCCESS,
            resource_type="scan",
            resource_id=scan_id,
            scan_id=scan_id,
            details={
                "findings_count": findings_count,
                "duration_seconds": round(duration_seconds, 2),
            },
        )

    def log_scope_violation(
        self,
        scan_id: str,
        actor_id: str,
        url: str,
        reason: str,
    ) -> AuditEntry:
        """Log a scope violation attempt."""
        return self.log(
            action=AuditAction.SCOPE_VIOLATION,
            actor_id=actor_id,
            outcome=AuditOutcome.DENIED,
            resource_type="url",
            resource_id=url,
            scan_id=scan_id,
            details={"reason": reason},
        )

    def log_exploit_request(
        self,
        scan_id: str,
        actor_id: str,
        finding_id: str,
        exploit_type: str,
    ) -> AuditEntry:
        """Log an exploitation request (HITL gate)."""
        return self.log(
            action=AuditAction.EXPLOIT_REQUESTED,
            actor_id=actor_id,
            outcome=AuditOutcome.PENDING,
            resource_type="finding",
            resource_id=finding_id,
            scan_id=scan_id,
            details={"exploit_type": exploit_type},
        )

    @property
    def entry_count(self) -> int:
        """Total number of entries in the ledger."""
        return self._entry_count


# Global audit ledger instance (can be replaced with configured instance)
_default_ledger: Optional[AuditLedger] = None


def get_audit_ledger() -> AuditLedger:
    """Get the default audit ledger instance."""
    global _default_ledger
    if _default_ledger is None:
        log_dir = Path(__file__).parent.parent / "audit_logs"
        _default_ledger = AuditLedger(log_path=log_dir / "audit.jsonl")
    return _default_ledger


def set_audit_ledger(ledger: AuditLedger):
    """Set the default audit ledger instance."""
    global _default_ledger
    _default_ledger = ledger
