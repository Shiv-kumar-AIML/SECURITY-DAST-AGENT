"""
Celery Application Configuration for the enterprise DAST system.
Provides distributed task queue with Redis broker.
"""

import os
from typing import Optional

from celery import Celery


def create_celery_app(
    broker_url: Optional[str] = None,
    result_backend: Optional[str] = None,
    task_default_queue: str = "dast_scans",
) -> Celery:
    """
    Create and configure a Celery application.

    Args:
        broker_url: Redis broker URL
        result_backend: Redis result backend URL
        task_default_queue: Default queue name

    Returns:
        Configured Celery application
    """
    broker = broker_url or os.getenv("CELERY_BROKER_URL", "redis://localhost:6379/0")
    backend = result_backend or os.getenv("CELERY_RESULT_BACKEND", "redis://localhost:6379/1")

    app = Celery(
        "dast_agent",
        broker=broker,
        backend=backend,
        include=["orchestration.tasks"],
    )

    app.conf.update(
        # Task settings
        task_default_queue=task_default_queue,
        task_serializer="json",
        accept_content=["json"],
        result_serializer="json",
        timezone="UTC",
        enable_utc=True,

        # Task execution
        task_acks_late=True,  # Ack after task completes (reliability)
        task_reject_on_worker_lost=True,  # Requeue if worker dies
        task_time_limit=3600,  # 1 hour hard limit
        task_soft_time_limit=3300,  # 55 minute soft limit (for graceful shutdown)

        # Result settings
        result_expires=86400,  # Results expire after 24 hours
        result_extended=True,  # Include task name in result

        # Worker settings
        worker_prefetch_multiplier=1,  # Fetch one task at a time
        worker_max_tasks_per_child=100,  # Restart worker after 100 tasks

        # Broker settings
        broker_connection_retry_on_startup=True,
        broker_connection_max_retries=10,

        # Task routing
        task_routes={
            "orchestration.tasks.run_scan_task": {"queue": "scans"},
            "orchestration.tasks.run_phase_task": {"queue": "phases"},
            "orchestration.tasks.run_attack_module": {"queue": "attacks"},
        },

        # Rate limiting (for external API calls)
        task_annotations={
            "orchestration.tasks.run_attack_module": {
                "rate_limit": "10/s",
            },
        },
    )

    return app


# Global Celery app instance
celery_app: Celery = create_celery_app()


def get_celery_app() -> Celery:
    """Get the global Celery application."""
    return celery_app


def configure_celery(
    broker_url: str = None,
    result_backend: str = None,
):
    """
    Reconfigure the global Celery app.

    Args:
        broker_url: New broker URL
        result_backend: New result backend URL
    """
    global celery_app

    if broker_url:
        celery_app.conf.broker_url = broker_url
    if result_backend:
        celery_app.conf.result_backend = result_backend
