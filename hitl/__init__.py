"""
Human-in-the-Loop (HITL) - Approval workflows for high-risk actions.
Provides gates for exploitation approval and notification dispatch.
"""

from .gate import HITLGate, ApprovalRequest, ApprovalResult, get_hitl_gate
from .notifier import Notifier, NotificationChannel, get_notifier

__all__ = [
    "HITLGate",
    "ApprovalRequest",
    "ApprovalResult",
    "get_hitl_gate",
    "Notifier",
    "NotificationChannel",
    "get_notifier",
]
