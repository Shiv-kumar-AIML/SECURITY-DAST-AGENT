"""
HITL Gate - Approval workflow for high-risk security actions.
"""

import time
import uuid
import threading
import asyncio
from enum import Enum
from dataclasses import dataclass, field
from typing import Optional, Callable, Any, Dict


class ApprovalStatus(Enum):
    """Status of an approval request."""
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


@dataclass
class ApprovalRequest:
    """A request for human approval."""
    request_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    scan_id: str = ""
    finding_id: str = ""
    action_type: str = ""  # exploit, destructive_test, etc.
    description: str = ""
    risk_level: str = "high"  # low, medium, high, critical
    context: dict = field(default_factory=dict)
    requestor_id: str = ""
    status: ApprovalStatus = ApprovalStatus.PENDING
    created_at: float = field(default_factory=time.time)
    expires_at: float = 0.0
    decided_at: float = 0.0
    decided_by: str = ""
    decision_reason: str = ""

    def to_dict(self) -> dict:
        return {
            "request_id": self.request_id,
            "scan_id": self.scan_id,
            "finding_id": self.finding_id,
            "action_type": self.action_type,
            "description": self.description,
            "risk_level": self.risk_level,
            "context": self.context,
            "requestor_id": self.requestor_id,
            "status": self.status.value,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "decided_at": self.decided_at,
            "decided_by": self.decided_by,
        }


@dataclass
class ApprovalResult:
    """Result of an approval request."""
    approved: bool
    request: ApprovalRequest
    reason: str = ""
    timeout: bool = False


class HITLGate:
    """
    Human-in-the-Loop gate for high-risk actions.
    Blocks execution until human approval is received.
    """

    def __init__(
        self,
        default_timeout: int = 300,  # 5 minutes
        notifier: Any = None,
        auto_approve_low_risk: bool = False,
    ):
        self.default_timeout = default_timeout
        self.notifier = notifier
        self.auto_approve_low_risk = auto_approve_low_risk

        self._pending_requests: Dict[str, ApprovalRequest] = {}
        self._approval_events: Dict[str, threading.Event] = {}
        self._lock = threading.Lock()

        # Callbacks
        self._on_request_callback: Optional[Callable] = None
        self._on_decision_callback: Optional[Callable] = None

    def request_approval(
        self,
        scan_id: str,
        action_type: str,
        description: str,
        finding_id: str = "",
        context: dict = None,
        requestor_id: str = "system",
        risk_level: str = "high",
        timeout: int = None,
        blocking: bool = True,
    ) -> ApprovalResult:
        """
        Request human approval for an action.

        Args:
            scan_id: Associated scan ID
            action_type: Type of action (exploit, destructive_test)
            description: Human-readable description
            finding_id: Associated finding ID
            context: Additional context
            requestor_id: ID of requestor
            risk_level: Risk level (low, medium, high, critical)
            timeout: Timeout in seconds
            blocking: Whether to block until decision

        Returns:
            ApprovalResult with decision
        """
        # Auto-approve low risk if configured
        if self.auto_approve_low_risk and risk_level == "low":
            request = ApprovalRequest(
                scan_id=scan_id,
                finding_id=finding_id,
                action_type=action_type,
                description=description,
                risk_level=risk_level,
                context=context or {},
                requestor_id=requestor_id,
                status=ApprovalStatus.APPROVED,
                decided_by="auto",
                decision_reason="Auto-approved: low risk",
            )
            return ApprovalResult(
                approved=True,
                request=request,
                reason="Auto-approved: low risk",
            )

        timeout = timeout or self.default_timeout

        request = ApprovalRequest(
            scan_id=scan_id,
            finding_id=finding_id,
            action_type=action_type,
            description=description,
            risk_level=risk_level,
            context=context or {},
            requestor_id=requestor_id,
            expires_at=time.time() + timeout,
        )

        with self._lock:
            self._pending_requests[request.request_id] = request
            self._approval_events[request.request_id] = threading.Event()

        # Notify
        self._send_notification(request)

        # Trigger callback
        if self._on_request_callback:
            try:
                self._on_request_callback(request)
            except Exception:
                pass

        if not blocking:
            return ApprovalResult(
                approved=False,
                request=request,
                reason="Non-blocking request pending",
            )

        # Wait for decision
        event = self._approval_events.get(request.request_id)
        if event:
            decided = event.wait(timeout=timeout)

            with self._lock:
                request = self._pending_requests.get(request.request_id, request)

            if not decided:
                request.status = ApprovalStatus.EXPIRED
                return ApprovalResult(
                    approved=False,
                    request=request,
                    reason="Request expired",
                    timeout=True,
                )

        return ApprovalResult(
            approved=request.status == ApprovalStatus.APPROVED,
            request=request,
            reason=request.decision_reason,
        )

    async def request_approval_async(
        self,
        scan_id: str,
        action_type: str,
        description: str,
        **kwargs,
    ) -> ApprovalResult:
        """Async version of request_approval."""
        # Run in thread pool to avoid blocking event loop
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            None,
            lambda: self.request_approval(
                scan_id=scan_id,
                action_type=action_type,
                description=description,
                **kwargs,
            ),
        )

    def approve(
        self,
        request_id: str,
        approver_id: str,
        reason: str = "",
    ) -> bool:
        """
        Approve a pending request.

        Args:
            request_id: Request ID to approve
            approver_id: ID of approver
            reason: Approval reason

        Returns:
            True if approved successfully
        """
        return self._decide(
            request_id=request_id,
            approved=True,
            decider_id=approver_id,
            reason=reason,
        )

    def deny(
        self,
        request_id: str,
        denier_id: str,
        reason: str = "",
    ) -> bool:
        """
        Deny a pending request.

        Args:
            request_id: Request ID to deny
            denier_id: ID of denier
            reason: Denial reason

        Returns:
            True if denied successfully
        """
        return self._decide(
            request_id=request_id,
            approved=False,
            decider_id=denier_id,
            reason=reason,
        )

    def _decide(
        self,
        request_id: str,
        approved: bool,
        decider_id: str,
        reason: str,
    ) -> bool:
        """Process a decision on a request."""
        with self._lock:
            request = self._pending_requests.get(request_id)
            if not request:
                return False

            if request.status != ApprovalStatus.PENDING:
                return False

            request.status = ApprovalStatus.APPROVED if approved else ApprovalStatus.DENIED
            request.decided_at = time.time()
            request.decided_by = decider_id
            request.decision_reason = reason

            event = self._approval_events.get(request_id)
            if event:
                event.set()

        # Trigger callback
        if self._on_decision_callback:
            try:
                self._on_decision_callback(request)
            except Exception:
                pass

        return True

    def cancel(self, request_id: str) -> bool:
        """Cancel a pending request."""
        with self._lock:
            request = self._pending_requests.get(request_id)
            if not request or request.status != ApprovalStatus.PENDING:
                return False

            request.status = ApprovalStatus.CANCELLED

            event = self._approval_events.get(request_id)
            if event:
                event.set()

        return True

    def get_pending(self, scan_id: str = None) -> list[ApprovalRequest]:
        """Get pending approval requests."""
        with self._lock:
            pending = [
                r for r in self._pending_requests.values()
                if r.status == ApprovalStatus.PENDING
            ]
            if scan_id:
                pending = [r for r in pending if r.scan_id == scan_id]
            return pending

    def get_request(self, request_id: str) -> Optional[ApprovalRequest]:
        """Get a specific request."""
        with self._lock:
            return self._pending_requests.get(request_id)

    def _send_notification(self, request: ApprovalRequest):
        """Send notification about pending request."""
        if self.notifier:
            try:
                self.notifier.send_approval_request(request)
            except Exception:
                pass

    def on_request(self, callback: Callable[[ApprovalRequest], None]):
        """Register callback for new requests."""
        self._on_request_callback = callback

    def on_decision(self, callback: Callable[[ApprovalRequest], None]):
        """Register callback for decisions."""
        self._on_decision_callback = callback

    def cleanup_expired(self):
        """Clean up expired requests."""
        now = time.time()
        with self._lock:
            expired = [
                rid for rid, req in self._pending_requests.items()
                if req.expires_at > 0 and req.expires_at < now and req.status == ApprovalStatus.PENDING
            ]
            for rid in expired:
                self._pending_requests[rid].status = ApprovalStatus.EXPIRED
                event = self._approval_events.get(rid)
                if event:
                    event.set()


# Global HITL gate instance
_hitl_gate: Optional[HITLGate] = None


def get_hitl_gate() -> HITLGate:
    """Get the global HITL gate instance."""
    global _hitl_gate
    if _hitl_gate is None:
        _hitl_gate = HITLGate()
    return _hitl_gate


def set_hitl_gate(gate: HITLGate):
    """Set the global HITL gate instance."""
    global _hitl_gate
    _hitl_gate = gate
