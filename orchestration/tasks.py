"""
Celery Tasks for the enterprise DAST system.
Defines async tasks for scan execution and phase processing.
"""

import time
import traceback
from typing import Optional

from celery import shared_task, current_task
from celery.exceptions import SoftTimeLimitExceeded

from .celery_app import celery_app
from .state_manager import get_state_manager, ScanState


@celery_app.task(
    bind=True,
    name="orchestration.tasks.run_scan_task",
    max_retries=3,
    default_retry_delay=60,
    acks_late=True,
)
def run_scan_task(self, scan_id: str, scan_config: dict, resume: bool = False):
    """
    Main scan execution task.

    Args:
        scan_id: Unique scan identifier
        scan_config: Scan configuration dictionary
        resume: Whether to resume from checkpoint

    Returns:
        Scan result summary
    """
    state_manager = get_state_manager()

    try:
        # Initialize scan state
        state = state_manager.get_state(scan_id)
        if not state:
            state = ScanState(
                scan_id=scan_id,
                status="running",
                phase="init",
                config=scan_config,
                task_id=self.request.id,
            )
            state_manager.set_state(state)
        else:
            state.status = "running"
            state.task_id = self.request.id
            state_manager.set_state(state)

        # Import coordinator here to avoid circular imports
        from core.agents.coordinator import DASTCoordinator
        from core.models import ScanRequest

        # Build scan request
        target_url = scan_config.get("target_url") or scan_config.get("target", {}).get("base_url")
        if not target_url:
            raise ValueError("target_url is required in scan_config")

        request = ScanRequest.from_url(target_url)

        # Apply config overrides
        if "scan_type" in scan_config:
            request.scan_config.scan_type = scan_config["scan_type"]
        if "attack_modules" in scan_config:
            request.attack_modules = scan_config["attack_modules"]
        if "repo_url" in scan_config:
            request.target.repo_url = scan_config["repo_url"]

        # Create coordinator and run
        coordinator = DASTCoordinator(
            request=request,
            llm_provider=scan_config.get("llm_provider", "ollama"),
        )

        # Check for resume
        if resume:
            from .checkpoint import get_checkpoint_manager
            checkpoint_mgr = get_checkpoint_manager()
            checkpoint = checkpoint_mgr.load(scan_id)
            if checkpoint:
                coordinator.restore_from_checkpoint(checkpoint)

        # Execute scan
        result = coordinator.execute()

        # Update state
        state.status = "completed"
        state.phase = "done"
        state.result_summary = {
            "findings_count": len(result.get_confirmed()),
            "risk_score": result.risk_score,
            "duration": result.duration,
        }
        state_manager.set_state(state)

        # Update database
        _update_db_scan_completed(scan_id, result)

        return {
            "scan_id": scan_id,
            "status": "completed",
            "findings_count": len(result.get_confirmed()),
            "risk_score": round(result.risk_score, 2),
        }

    except SoftTimeLimitExceeded:
        # Save checkpoint before timeout
        state.status = "paused"
        state.error = "Task soft time limit exceeded"
        state_manager.set_state(state)

        _save_scan_checkpoint(scan_id)

        return {
            "scan_id": scan_id,
            "status": "paused",
            "reason": "timeout",
        }

    except Exception as e:
        error_msg = f"{type(e).__name__}: {str(e)}"
        state.status = "failed"
        state.error = error_msg
        state_manager.set_state(state)

        _update_db_scan_failed(scan_id, error_msg)

        # Retry on transient errors
        if _is_retryable_error(e):
            raise self.retry(exc=e)

        return {
            "scan_id": scan_id,
            "status": "failed",
            "error": error_msg,
        }


@celery_app.task(
    bind=True,
    name="orchestration.tasks.run_phase_task",
    max_retries=2,
    default_retry_delay=30,
)
def run_phase_task(self, scan_id: str, phase: str, phase_config: dict):
    """
    Execute a single scan phase.

    Args:
        scan_id: Scan identifier
        phase: Phase name (recon, plan, scan, exploit, analyze)
        phase_config: Phase-specific configuration

    Returns:
        Phase result
    """
    state_manager = get_state_manager()

    try:
        state = state_manager.get_state(scan_id)
        if not state:
            raise ValueError(f"No state found for scan {scan_id}")

        state.phase = phase
        state.phase_start_time = time.time()
        state_manager.set_state(state)

        # Execute phase based on type
        result = _execute_phase(scan_id, phase, phase_config, state)

        # Update state
        state.phase_complete = True
        state.last_completed_phase = phase
        state_manager.set_state(state)

        return {
            "scan_id": scan_id,
            "phase": phase,
            "status": "completed",
            "result": result,
        }

    except Exception as e:
        error_msg = f"Phase {phase} failed: {type(e).__name__}: {str(e)}"

        state = state_manager.get_state(scan_id)
        if state:
            state.error = error_msg
            state_manager.set_state(state)

        if _is_retryable_error(e):
            raise self.retry(exc=e)

        return {
            "scan_id": scan_id,
            "phase": phase,
            "status": "failed",
            "error": error_msg,
        }


@celery_app.task(
    name="orchestration.tasks.run_attack_module",
    rate_limit="10/s",
)
def run_attack_module(scan_id: str, module_name: str, endpoint: dict, config: dict):
    """
    Execute a single attack module against an endpoint.

    Args:
        scan_id: Scan identifier
        module_name: Attack module name (xss, sqli, etc.)
        endpoint: Target endpoint info
        config: Module configuration

    Returns:
        Module findings
    """
    try:
        from core.attacks import get_attack_module
        from core.scope_enforcer import ScopeEnforcer

        # Get the attack module
        module_class = get_attack_module(module_name)
        if not module_class:
            return {"error": f"Unknown module: {module_name}"}

        # Create scope enforcer
        target_url = endpoint.get("url", "")
        enforcer = ScopeEnforcer(
            target_domain=target_url,
            max_rps=config.get("max_rps", 10),
        )

        # Execute module
        module = module_class(enforcer=enforcer)
        findings = module.execute(endpoint, config)

        return {
            "module": module_name,
            "endpoint": endpoint.get("url"),
            "findings_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }

    except Exception as e:
        return {
            "module": module_name,
            "endpoint": endpoint.get("url"),
            "error": str(e),
        }


@celery_app.task(name="orchestration.tasks.cleanup_scan")
def cleanup_scan(scan_id: str):
    """
    Clean up scan resources after completion.

    Args:
        scan_id: Scan identifier
    """
    from .checkpoint import get_checkpoint_manager

    # Delete checkpoint
    checkpoint_mgr = get_checkpoint_manager()
    checkpoint_mgr.delete(scan_id)

    # Clean up state
    state_manager = get_state_manager()
    state_manager.delete_state(scan_id)

    return {"scan_id": scan_id, "cleaned": True}


def _execute_phase(scan_id: str, phase: str, config: dict, state: ScanState) -> dict:
    """Execute a specific scan phase."""
    # Import agents
    from core.agents.recon_agent import ReconAgent
    from core.agents.planner_agent import PlannerAgent
    from core.agents.scanner_agent import ScannerAgent
    from core.agents.exploit_agent import ExploitAgent
    from core.agents.analyzer_agent import AnalyzerAgent

    phase_map = {
        "recon": ReconAgent,
        "plan": PlannerAgent,
        "scan": ScannerAgent,
        "exploit": ExploitAgent,
        "analyze": AnalyzerAgent,
    }

    agent_class = phase_map.get(phase)
    if not agent_class:
        raise ValueError(f"Unknown phase: {phase}")

    # Instantiate and execute agent
    agent = agent_class(
        llm_provider=config.get("llm_provider", "ollama"),
        shared_memory=config.get("shared_memory"),
    )

    result = agent.execute(config.get("context", {}))
    return result


def _is_retryable_error(error: Exception) -> bool:
    """Check if an error is transient and worth retrying."""
    retryable_types = (
        ConnectionError,
        TimeoutError,
        OSError,
    )
    return isinstance(error, retryable_types)


def _save_scan_checkpoint(scan_id: str):
    """Save checkpoint for a paused scan."""
    from .checkpoint import get_checkpoint_manager

    checkpoint_mgr = get_checkpoint_manager()
    checkpoint_mgr.save_from_db(scan_id)


def _update_db_scan_completed(scan_id: str, result):
    """Update database with completed scan results."""
    try:
        from db.session import get_database
        from db.repositories import ScanRepository

        db = get_database()
        with db.session() as session:
            repo = ScanRepository(session)
            repo.complete(
                scan_id=scan_id,
                findings_count=len(result.get_confirmed()),
                endpoints_count=len(result.endpoints_discovered),
                requests_count=result.total_requests,
                risk_score=result.risk_score,
                severity_counts=result.severity_counts,
                tech_stack=result.tech_stack,
                duration_seconds=result.duration,
            )
    except Exception:
        pass  # Log but don't fail


def _update_db_scan_failed(scan_id: str, error: str):
    """Update database with scan failure."""
    try:
        from db.session import get_database
        from db.repositories import ScanRepository

        db = get_database()
        with db.session() as session:
            repo = ScanRepository(session)
            repo.fail(scan_id, error)
    except Exception:
        pass  # Log but don't fail
