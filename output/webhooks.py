"""
Webhook Dispatcher - Send notifications to external services.
"""

import os
import time
import json
import httpx
from typing import Any, Dict, List, Optional
from dataclasses import dataclass


@dataclass
class WebhookConfig:
    """Configuration for a webhook endpoint."""
    url: str
    method: str = "POST"
    headers: Dict[str, str] = None
    auth_token: str = ""
    enabled: bool = True
    retry_count: int = 3
    timeout: float = 30.0


class WebhookDispatcher:
    """
    Dispatches notifications to external webhooks.
    Supports Jira, Slack, PagerDuty, and custom HTTP endpoints.
    """

    def __init__(self, configs: List[WebhookConfig] = None):
        self.configs = configs or []
        self._load_from_env()

    def _load_from_env(self):
        """Load webhook configs from environment."""
        # Slack
        slack_url = os.getenv("SLACK_WEBHOOK_URL")
        if slack_url and not any(c.url == slack_url for c in self.configs):
            self.configs.append(WebhookConfig(url=slack_url))

        # PagerDuty
        pagerduty_key = os.getenv("PAGERDUTY_ROUTING_KEY")
        if pagerduty_key:
            self.configs.append(WebhookConfig(
                url="https://events.pagerduty.com/v2/enqueue",
                headers={"Content-Type": "application/json"},
                auth_token=pagerduty_key,
            ))

        # Custom webhook
        custom_url = os.getenv("DAST_WEBHOOK_URL")
        if custom_url:
            self.configs.append(WebhookConfig(
                url=custom_url,
                auth_token=os.getenv("DAST_WEBHOOK_TOKEN", ""),
            ))

    async def send_scan_complete(self, scan_result: Any) -> Dict[str, bool]:
        """
        Send scan completion notification.

        Args:
            scan_result: ScanResult object

        Returns:
            Dict of webhook URL -> success status
        """
        results = {}

        payload = self._build_scan_complete_payload(scan_result)

        for config in self.configs:
            if not config.enabled:
                continue

            try:
                success = await self._send(config, payload)
                results[config.url] = success
            except Exception as e:
                results[config.url] = False

        return results

    async def send_critical_finding(
        self,
        finding: Any,
        scan_id: str,
    ) -> Dict[str, bool]:
        """
        Send critical finding alert (real-time).

        Args:
            finding: Finding object
            scan_id: Associated scan ID

        Returns:
            Dict of webhook URL -> success status
        """
        results = {}

        payload = self._build_finding_payload(finding, scan_id)

        for config in self.configs:
            if not config.enabled:
                continue

            try:
                success = await self._send(config, payload)
                results[config.url] = success
            except Exception:
                results[config.url] = False

        return results

    async def _send(self, config: WebhookConfig, payload: dict) -> bool:
        """Send webhook with retries."""
        headers = dict(config.headers) if config.headers else {}
        headers["Content-Type"] = "application/json"

        if config.auth_token:
            headers["Authorization"] = f"Bearer {config.auth_token}"

        for attempt in range(config.retry_count):
            try:
                async with httpx.AsyncClient(timeout=config.timeout) as client:
                    response = await client.request(
                        method=config.method,
                        url=config.url,
                        json=payload,
                        headers=headers,
                    )
                    if response.status_code < 400:
                        return True
            except Exception:
                if attempt < config.retry_count - 1:
                    await asyncio.sleep(2 ** attempt)
                    continue
                raise

        return False

    def send_sync(self, config: WebhookConfig, payload: dict) -> bool:
        """Synchronous webhook send."""
        headers = dict(config.headers) if config.headers else {}
        headers["Content-Type"] = "application/json"

        if config.auth_token:
            headers["Authorization"] = f"Bearer {config.auth_token}"

        try:
            with httpx.Client(timeout=config.timeout) as client:
                response = client.request(
                    method=config.method,
                    url=config.url,
                    json=payload,
                    headers=headers,
                )
                return response.status_code < 400
        except Exception:
            return False

    def _build_scan_complete_payload(self, scan_result: Any) -> dict:
        """Build scan completion payload."""
        findings = scan_result.get_confirmed() if hasattr(scan_result, "get_confirmed") else scan_result.findings
        severity_counts = getattr(scan_result, "severity_counts", {}) or {}

        return {
            "event": "scan_complete",
            "scan_id": getattr(scan_result, "scan_id", ""),
            "target_url": getattr(scan_result, "target_url", ""),
            "status": getattr(scan_result, "status", "completed"),
            "timestamp": time.time(),
            "summary": {
                "risk_score": round(getattr(scan_result, "risk_score", 0), 2),
                "total_findings": len(findings),
                "critical": severity_counts.get("CRITICAL", 0),
                "high": severity_counts.get("HIGH", 0),
                "medium": severity_counts.get("MEDIUM", 0),
                "low": severity_counts.get("LOW", 0),
                "duration_seconds": round(getattr(scan_result, "duration", 0), 1),
            },
            "top_findings": [
                {
                    "title": f.get("title") if isinstance(f, dict) else getattr(f, "title", ""),
                    "severity": f.get("severity") if isinstance(f, dict) else str(getattr(f, "severity", "")),
                    "url": f.get("url") if isinstance(f, dict) else getattr(f, "url", ""),
                }
                for f in findings[:5]
            ],
        }

    def _build_finding_payload(self, finding: Any, scan_id: str) -> dict:
        """Build critical finding payload."""
        if hasattr(finding, "to_dict"):
            f = finding.to_dict()
        elif isinstance(finding, dict):
            f = finding
        else:
            f = {}

        return {
            "event": "critical_finding",
            "scan_id": scan_id,
            "timestamp": time.time(),
            "finding": {
                "id": f.get("finding_id", ""),
                "title": f.get("title", ""),
                "severity": f.get("severity", ""),
                "url": f.get("url", ""),
                "cwe_id": f.get("cwe_id", ""),
                "description": f.get("description", "")[:500],
            },
        }

    def add_slack_webhook(self, url: str):
        """Add a Slack webhook."""
        self.configs.append(WebhookConfig(url=url))

    def add_jira_webhook(
        self,
        url: str,
        auth_token: str,
        project_key: str = "",
    ):
        """Add a Jira webhook."""
        self.configs.append(WebhookConfig(
            url=url,
            auth_token=auth_token,
            headers={"X-Jira-Project": project_key},
        ))


# Import for async
import asyncio


# Global dispatcher
_dispatcher: Optional[WebhookDispatcher] = None


def get_webhook_dispatcher() -> WebhookDispatcher:
    """Get the global webhook dispatcher."""
    global _dispatcher
    if _dispatcher is None:
        _dispatcher = WebhookDispatcher()
    return _dispatcher


def set_webhook_dispatcher(dispatcher: WebhookDispatcher):
    """Set the global webhook dispatcher."""
    global _dispatcher
    _dispatcher = dispatcher
