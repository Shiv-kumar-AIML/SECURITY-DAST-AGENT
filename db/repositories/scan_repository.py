"""
Scan Repository - CRUD operations for DAST scans.
"""

from datetime import datetime
from typing import Optional, List
from sqlalchemy import select, update, and_, or_
from sqlalchemy.orm import Session

from db.models import ScanModel, FindingModel, EndpointModel


class ScanRepository:
    """Repository for scan CRUD operations."""

    def __init__(self, session: Session):
        self.session = session

    def create(
        self,
        target_url: str,
        actor_id: str,
        scan_config: dict = None,
        auth_config: dict = None,
        constraints: dict = None,
        repo_url: str = None,
        scope_contract_id: str = None,
    ) -> ScanModel:
        """
        Create a new scan.

        Args:
            target_url: Target URL to scan
            actor_id: ID of the actor creating the scan
            scan_config: Scan configuration
            auth_config: Authentication configuration
            constraints: Scan constraints
            repo_url: Optional repository URL
            scope_contract_id: Optional scope contract ID

        Returns:
            Created ScanModel
        """
        scan = ScanModel(
            target_url=target_url,
            repo_url=repo_url,
            scan_config=scan_config or {},
            auth_config=auth_config or {},
            constraints=constraints or {},
            status="pending",
            actor_id=actor_id,
            scope_contract_id=scope_contract_id,
        )
        self.session.add(scan)
        self.session.flush()
        return scan

    def get(self, scan_id: str) -> Optional[ScanModel]:
        """Get a scan by ID."""
        return self.session.get(ScanModel, scan_id)

    def get_by_actor(
        self,
        actor_id: str,
        status: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[ScanModel]:
        """Get scans by actor ID."""
        query = select(ScanModel).where(ScanModel.actor_id == actor_id)

        if status:
            query = query.where(ScanModel.status == status)

        query = query.order_by(ScanModel.created_at.desc())
        query = query.limit(limit).offset(offset)

        result = self.session.execute(query)
        return list(result.scalars().all())

    def get_active(self, limit: int = 100) -> List[ScanModel]:
        """Get all active (running/pending) scans."""
        query = select(ScanModel).where(
            ScanModel.status.in_(["pending", "running", "paused"])
        ).order_by(ScanModel.created_at.desc()).limit(limit)

        result = self.session.execute(query)
        return list(result.scalars().all())

    def get_recent(
        self,
        limit: int = 20,
        include_statuses: List[str] = None,
    ) -> List[ScanModel]:
        """Get recent scans."""
        query = select(ScanModel)

        if include_statuses:
            query = query.where(ScanModel.status.in_(include_statuses))

        query = query.order_by(ScanModel.created_at.desc()).limit(limit)

        result = self.session.execute(query)
        return list(result.scalars().all())

    def update_status(
        self,
        scan_id: str,
        status: str,
        error: str = None,
    ) -> bool:
        """Update scan status."""
        updates = {
            "status": status,
        }

        if status == "running" and not error:
            updates["started_at"] = datetime.utcnow()
        elif status in ("completed", "failed", "cancelled"):
            updates["completed_at"] = datetime.utcnow()

        if error:
            updates["last_error"] = error

        stmt = (
            update(ScanModel)
            .where(ScanModel.id == scan_id)
            .values(**updates)
        )
        result = self.session.execute(stmt)
        return result.rowcount > 0

    def start(self, scan_id: str) -> bool:
        """Mark scan as started."""
        return self.update_status(scan_id, "running")

    def complete(
        self,
        scan_id: str,
        findings_count: int = 0,
        endpoints_count: int = 0,
        requests_count: int = 0,
        risk_score: float = 0.0,
        severity_counts: dict = None,
        tech_stack: List[str] = None,
        duration_seconds: float = None,
    ) -> bool:
        """Mark scan as completed with results."""
        scan = self.get(scan_id)
        if not scan:
            return False

        scan.status = "completed"
        scan.completed_at = datetime.utcnow()
        scan.findings_count = findings_count
        scan.endpoints_count = endpoints_count
        scan.requests_count = requests_count
        scan.risk_score = risk_score
        scan.severity_counts = severity_counts or {}
        scan.tech_stack = tech_stack or []

        if duration_seconds:
            scan.duration_seconds = duration_seconds
        elif scan.started_at:
            scan.duration_seconds = (
                datetime.utcnow() - scan.started_at
            ).total_seconds()

        self.session.flush()
        return True

    def fail(self, scan_id: str, error: str) -> bool:
        """Mark scan as failed."""
        scan = self.get(scan_id)
        if not scan:
            return False

        scan.status = "failed"
        scan.completed_at = datetime.utcnow()
        scan.last_error = error
        if not scan.errors:
            scan.errors = []
        scan.errors.append({
            "timestamp": datetime.utcnow().isoformat(),
            "error": error,
        })

        if scan.started_at:
            scan.duration_seconds = (
                datetime.utcnow() - scan.started_at
            ).total_seconds()

        self.session.flush()
        return True

    def pause(self, scan_id: str, checkpoint_phase: str, checkpoint_data: dict) -> bool:
        """Pause scan with checkpoint."""
        scan = self.get(scan_id)
        if not scan:
            return False

        scan.status = "paused"
        scan.checkpoint_phase = checkpoint_phase
        scan.checkpoint_data = checkpoint_data

        self.session.flush()
        return True

    def cancel(self, scan_id: str) -> bool:
        """Cancel a scan."""
        return self.update_status(scan_id, "cancelled")

    def add_error(self, scan_id: str, error: str) -> bool:
        """Add an error to the scan."""
        scan = self.get(scan_id)
        if not scan:
            return False

        if not scan.errors:
            scan.errors = []
        scan.errors.append({
            "timestamp": datetime.utcnow().isoformat(),
            "error": error,
        })
        scan.last_error = error

        self.session.flush()
        return True

    def update_progress(
        self,
        scan_id: str,
        findings_count: int = None,
        endpoints_count: int = None,
        requests_count: int = None,
    ) -> bool:
        """Update scan progress counters."""
        scan = self.get(scan_id)
        if not scan:
            return False

        if findings_count is not None:
            scan.findings_count = findings_count
        if endpoints_count is not None:
            scan.endpoints_count = endpoints_count
        if requests_count is not None:
            scan.requests_count = requests_count

        self.session.flush()
        return True

    def set_attack_plan(self, scan_id: str, attack_plan: dict) -> bool:
        """Set the attack plan for a scan."""
        scan = self.get(scan_id)
        if not scan:
            return False

        scan.attack_plan = attack_plan
        self.session.flush()
        return True

    def set_recon_context(self, scan_id: str, recon_context: dict) -> bool:
        """Set the recon context for a scan."""
        scan = self.get(scan_id)
        if not scan:
            return False

        scan.recon_context = recon_context
        self.session.flush()
        return True

    def set_agent_reasoning(self, scan_id: str, agent_reasoning: dict) -> bool:
        """Set agent reasoning logs for a scan."""
        scan = self.get(scan_id)
        if not scan:
            return False

        scan.agent_reasoning = agent_reasoning
        self.session.flush()
        return True

    def delete(self, scan_id: str) -> bool:
        """Delete a scan and all related data."""
        scan = self.get(scan_id)
        if not scan:
            return False

        self.session.delete(scan)
        self.session.flush()
        return True

    def count_by_status(self, actor_id: str = None) -> dict:
        """Count scans by status."""
        from sqlalchemy import func

        query = select(
            ScanModel.status,
            func.count(ScanModel.id)
        ).group_by(ScanModel.status)

        if actor_id:
            query = query.where(ScanModel.actor_id == actor_id)

        result = self.session.execute(query)
        return dict(result.all())

    def search(
        self,
        target_url: str = None,
        status: str = None,
        actor_id: str = None,
        from_date: datetime = None,
        to_date: datetime = None,
        min_risk_score: float = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[ScanModel]:
        """Search scans with filters."""
        query = select(ScanModel)

        conditions = []

        if target_url:
            conditions.append(ScanModel.target_url.ilike(f"%{target_url}%"))
        if status:
            conditions.append(ScanModel.status == status)
        if actor_id:
            conditions.append(ScanModel.actor_id == actor_id)
        if from_date:
            conditions.append(ScanModel.created_at >= from_date)
        if to_date:
            conditions.append(ScanModel.created_at <= to_date)
        if min_risk_score is not None:
            conditions.append(ScanModel.risk_score >= min_risk_score)

        if conditions:
            query = query.where(and_(*conditions))

        query = query.order_by(ScanModel.created_at.desc())
        query = query.limit(limit).offset(offset)

        result = self.session.execute(query)
        return list(result.scalars().all())
