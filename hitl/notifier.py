"""
HITL Notifier - Notification dispatch for approval requests.
"""

import os
import json
import httpx
from enum import Enum
from dataclasses import dataclass
from typing import Optional, List, Any


class NotificationChannel(Enum):
    """Available notification channels."""
    SLACK = "slack"
    EMAIL = "email"
    WEBHOOK = "webhook"
    CONSOLE = "console"


@dataclass
class NotificationConfig:
    """Configuration for a notification channel."""
    channel: NotificationChannel
    enabled: bool = True
    webhook_url: str = ""
    api_key: str = ""
    email_to: List[str] = None
    extra: dict = None


class Notifier:
    """
    Sends notifications for HITL approval requests.
    Supports Slack, email, and webhook channels.
    """

    def __init__(self, configs: List[NotificationConfig] = None):
        self.configs = configs or []

        # Load from environment if not provided
        if not self.configs:
            self._load_from_env()

    def _load_from_env(self):
        """Load notification configs from environment variables."""
        # Slack
        slack_webhook = os.getenv("SLACK_WEBHOOK_URL")
        if slack_webhook:
            self.configs.append(NotificationConfig(
                channel=NotificationChannel.SLACK,
                webhook_url=slack_webhook,
            ))

        # Generic webhook
        hitl_webhook = os.getenv("HITL_WEBHOOK_URL")
        if hitl_webhook:
            self.configs.append(NotificationConfig(
                channel=NotificationChannel.WEBHOOK,
                webhook_url=hitl_webhook,
            ))

        # Console fallback
        if not self.configs:
            self.configs.append(NotificationConfig(
                channel=NotificationChannel.CONSOLE,
            ))

    def send_approval_request(self, request: Any) -> bool:
        """
        Send notification about a pending approval request.

        Args:
            request: ApprovalRequest object

        Returns:
            True if at least one notification succeeded
        """
        success = False
        errors = []

        for config in self.configs:
            if not config.enabled:
                continue

            try:
                if config.channel == NotificationChannel.SLACK:
                    self._send_slack(config, request)
                    success = True
                elif config.channel == NotificationChannel.WEBHOOK:
                    self._send_webhook(config, request)
                    success = True
                elif config.channel == NotificationChannel.EMAIL:
                    self._send_email(config, request)
                    success = True
                elif config.channel == NotificationChannel.CONSOLE:
                    self._send_console(request)
                    success = True
            except Exception as e:
                errors.append(f"{config.channel.value}: {str(e)}")

        return success

    def _send_slack(self, config: NotificationConfig, request: Any):
        """Send Slack notification."""
        if not config.webhook_url:
            return

        risk_emoji = {
            "critical": ":rotating_light:",
            "high": ":warning:",
            "medium": ":large_yellow_circle:",
            "low": ":large_blue_circle:",
        }.get(request.risk_level, ":question:")

        payload = {
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": f"{risk_emoji} HITL Approval Required",
                    },
                },
                {
                    "type": "section",
                    "fields": [
                        {
                            "type": "mrkdwn",
                            "text": f"*Action:*\n{request.action_type}",
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Risk Level:*\n{request.risk_level.upper()}",
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Scan ID:*\n`{request.scan_id[:8] if request.scan_id else 'N/A'}`",
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Request ID:*\n`{request.request_id[:8]}`",
                        },
                    ],
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"*Description:*\n{request.description[:500]}",
                    },
                },
                {
                    "type": "actions",
                    "elements": [
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "Approve"},
                            "style": "primary",
                            "action_id": "approve",
                            "value": request.request_id,
                        },
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "Deny"},
                            "style": "danger",
                            "action_id": "deny",
                            "value": request.request_id,
                        },
                    ],
                },
            ],
        }

        with httpx.Client(timeout=10) as client:
            response = client.post(
                config.webhook_url,
                json=payload,
            )
            response.raise_for_status()

    def _send_webhook(self, config: NotificationConfig, request: Any):
        """Send generic webhook notification."""
        if not config.webhook_url:
            return

        payload = {
            "event": "hitl_approval_required",
            "request_id": request.request_id,
            "scan_id": request.scan_id,
            "finding_id": request.finding_id,
            "action_type": request.action_type,
            "description": request.description,
            "risk_level": request.risk_level,
            "context": request.context,
            "expires_at": request.expires_at,
        }

        headers = {}
        if config.api_key:
            headers["Authorization"] = f"Bearer {config.api_key}"

        with httpx.Client(timeout=10) as client:
            response = client.post(
                config.webhook_url,
                json=payload,
                headers=headers,
            )
            response.raise_for_status()

    def _send_email(self, config: NotificationConfig, request: Any):
        """Send email notification (placeholder - needs SMTP config)."""
        # This would integrate with an email service
        # For now, just log to console
        if config.email_to:
            print(f"[EMAIL] Would send to {config.email_to}: HITL approval required for {request.action_type}")

    def _send_console(self, request: Any):
        """Print notification to console."""
        border = "=" * 60
        print(f"\n{border}")
        print(f"HITL APPROVAL REQUIRED")
        print(f"{border}")
        print(f"Request ID:  {request.request_id}")
        print(f"Scan ID:     {request.scan_id[:8] if request.scan_id else 'N/A'}")
        print(f"Action:      {request.action_type}")
        print(f"Risk Level:  {request.risk_level.upper()}")
        print(f"Description: {request.description[:200]}")
        print(f"{border}\n")

    def send_decision(self, request: Any) -> bool:
        """
        Send notification about a decision on an approval request.

        Args:
            request: ApprovalRequest with decision

        Returns:
            True if notification sent
        """
        decision = "APPROVED" if request.status.value == "approved" else "DENIED"

        for config in self.configs:
            if not config.enabled:
                continue

            try:
                if config.channel == NotificationChannel.SLACK:
                    self._send_slack_decision(config, request, decision)
                elif config.channel == NotificationChannel.WEBHOOK:
                    self._send_webhook_decision(config, request, decision)
                elif config.channel == NotificationChannel.CONSOLE:
                    print(f"[HITL] Request {request.request_id[:8]} {decision} by {request.decided_by}")
            except Exception:
                pass

        return True

    def _send_slack_decision(self, config: NotificationConfig, request: Any, decision: str):
        """Send Slack decision notification."""
        if not config.webhook_url:
            return

        emoji = ":white_check_mark:" if decision == "APPROVED" else ":x:"

        payload = {
            "text": f"{emoji} HITL request `{request.request_id[:8]}` *{decision}* by {request.decided_by}",
        }

        with httpx.Client(timeout=10) as client:
            client.post(config.webhook_url, json=payload)

    def _send_webhook_decision(self, config: NotificationConfig, request: Any, decision: str):
        """Send webhook decision notification."""
        if not config.webhook_url:
            return

        payload = {
            "event": "hitl_decision",
            "request_id": request.request_id,
            "decision": decision.lower(),
            "decided_by": request.decided_by,
            "reason": request.decision_reason,
        }

        with httpx.Client(timeout=10) as client:
            client.post(config.webhook_url, json=payload)


# Global notifier instance
_notifier: Optional[Notifier] = None


def get_notifier() -> Notifier:
    """Get the global notifier instance."""
    global _notifier
    if _notifier is None:
        _notifier = Notifier()
    return _notifier


def set_notifier(notifier: Notifier):
    """Set the global notifier instance."""
    global _notifier
    _notifier = notifier
