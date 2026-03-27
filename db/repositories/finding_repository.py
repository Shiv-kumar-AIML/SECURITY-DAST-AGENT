"""
Finding Repository - CRUD operations for security findings.
"""

from datetime import datetime
from typing import Optional, List
from sqlalchemy import select, update, and_, func
from sqlalchemy.orm import Session

from db.models import FindingModel


class FindingRepository:
    """Repository for finding CRUD operations."""

    def __init__(self, session: Session):
        self.session = session

    def create(
        self,
        scan_id: str,
        title: str,
        description: str,
        severity: str,
        source: str,
        url: str,
        method: str = "GET",
        endpoint: str = None,
        parameter: str = None,
        payload_used: str = None,
        evidence: str = None,
        response_code: int = None,
        response_snippet: str = None,
        request_headers: dict = None,
        response_headers: dict = None,
        cwe_id: str = None,
        owasp_category: str = None,
        cvss_score: float = 0.0,
        confidence: float = 0.0,
        remediation: str = None,
        references: List[str] = None,
    ) -> FindingModel:
        """
        Create a new finding.

        Returns:
            Created FindingModel
        """
        finding = FindingModel(
            scan_id=scan_id,
            title=title,
            description=description,
            severity=severity,
            source=source,
            url=url,
            method=method,
            endpoint=endpoint,
            parameter=parameter,
            payload_used=payload_used,
            evidence=evidence,
            response_code=response_code,
            response_snippet=response_snippet,
            request_headers=request_headers or {},
            response_headers=response_headers or {},
            cwe_id=cwe_id,
            owasp_category=owasp_category,
            cvss_score=cvss_score,
            confidence=confidence,
            remediation=remediation,
            references=references or [],
        )
        self.session.add(finding)
        self.session.flush()
        return finding

    def create_from_dict(self, scan_id: str, data: dict) -> FindingModel:
        """Create a finding from a dictionary."""
        return self.create(
            scan_id=scan_id,
            title=data.get("title", "Unknown"),
            description=data.get("description", ""),
            severity=data.get("severity", "INFO"),
            source=data.get("source", "custom_scanner"),
            url=data.get("url", ""),
            method=data.get("method", "GET"),
            endpoint=data.get("endpoint"),
            parameter=data.get("parameter"),
            payload_used=data.get("payload_used"),
            evidence=data.get("evidence"),
            response_code=data.get("response_code"),
            response_snippet=data.get("response_snippet"),
            request_headers=data.get("request_headers", {}),
            response_headers=data.get("response_headers", {}),
            cwe_id=data.get("cwe_id"),
            owasp_category=data.get("owasp_category"),
            cvss_score=data.get("cvss_score", 0.0),
            confidence=data.get("confidence", 0.0),
            remediation=data.get("remediation"),
            references=data.get("references", []),
        )

    def get(self, finding_id: str) -> Optional[FindingModel]:
        """Get a finding by ID."""
        return self.session.get(FindingModel, finding_id)

    def get_by_scan(
        self,
        scan_id: str,
        severity: str = None,
        include_false_positives: bool = False,
        confirmed_only: bool = False,
        limit: int = 500,
        offset: int = 0,
    ) -> List[FindingModel]:
        """Get findings for a scan."""
        query = select(FindingModel).where(FindingModel.scan_id == scan_id)

        if severity:
            query = query.where(FindingModel.severity == severity)

        if not include_false_positives:
            query = query.where(FindingModel.is_false_positive == False)

        if confirmed_only:
            query = query.where(FindingModel.is_confirmed == True)

        query = query.order_by(
            # Order by severity (CRITICAL first)
            func.case(
                (FindingModel.severity == "CRITICAL", 0),
                (FindingModel.severity == "HIGH", 1),
                (FindingModel.severity == "MEDIUM", 2),
                (FindingModel.severity == "LOW", 3),
                else_=4
            ),
            FindingModel.created_at.desc()
        )
        query = query.limit(limit).offset(offset)

        result = self.session.execute(query)
        return list(result.scalars().all())

    def get_by_cwe(
        self,
        cwe_id: str,
        scan_id: str = None,
        limit: int = 100,
    ) -> List[FindingModel]:
        """Get findings by CWE ID."""
        query = select(FindingModel).where(FindingModel.cwe_id == cwe_id)

        if scan_id:
            query = query.where(FindingModel.scan_id == scan_id)

        query = query.order_by(FindingModel.created_at.desc()).limit(limit)

        result = self.session.execute(query)
        return list(result.scalars().all())

    def get_by_url(
        self,
        url: str,
        scan_id: str = None,
        exact_match: bool = False,
    ) -> List[FindingModel]:
        """Get findings for a URL."""
        query = select(FindingModel)

        if exact_match:
            query = query.where(FindingModel.url == url)
        else:
            query = query.where(FindingModel.url.ilike(f"%{url}%"))

        if scan_id:
            query = query.where(FindingModel.scan_id == scan_id)

        query = query.order_by(FindingModel.created_at.desc())

        result = self.session.execute(query)
        return list(result.scalars().all())

    def mark_confirmed(self, finding_id: str, exploit_proof: str = None) -> bool:
        """Mark a finding as confirmed."""
        finding = self.get(finding_id)
        if not finding:
            return False

        finding.is_confirmed = True
        if exploit_proof:
            finding.exploit_proof = exploit_proof
        finding.updated_at = datetime.utcnow()

        self.session.flush()
        return True

    def mark_false_positive(self, finding_id: str, reason: str) -> bool:
        """Mark a finding as a false positive."""
        finding = self.get(finding_id)
        if not finding:
            return False

        finding.is_false_positive = True
        finding.false_positive_reason = reason
        finding.updated_at = datetime.utcnow()

        self.session.flush()
        return True

    def unmark_false_positive(self, finding_id: str) -> bool:
        """Unmark a finding as a false positive."""
        finding = self.get(finding_id)
        if not finding:
            return False

        finding.is_false_positive = False
        finding.false_positive_reason = None
        finding.updated_at = datetime.utcnow()

        self.session.flush()
        return True

    def update_severity(self, finding_id: str, severity: str, reason: str = None) -> bool:
        """Update finding severity."""
        finding = self.get(finding_id)
        if not finding:
            return False

        old_severity = finding.severity
        finding.severity = severity
        finding.updated_at = datetime.utcnow()

        # Add reason to evidence if provided
        if reason:
            evidence = finding.evidence or ""
            finding.evidence = f"{evidence}\n[Severity changed from {old_severity} to {severity}: {reason}]"

        self.session.flush()
        return True

    def add_remediation(self, finding_id: str, remediation: str) -> bool:
        """Add remediation guidance to a finding."""
        finding = self.get(finding_id)
        if not finding:
            return False

        finding.remediation = remediation
        finding.updated_at = datetime.utcnow()

        self.session.flush()
        return True

    def delete(self, finding_id: str) -> bool:
        """Delete a finding."""
        finding = self.get(finding_id)
        if not finding:
            return False

        self.session.delete(finding)
        self.session.flush()
        return True

    def delete_by_scan(self, scan_id: str) -> int:
        """Delete all findings for a scan."""
        stmt = FindingModel.__table__.delete().where(
            FindingModel.scan_id == scan_id
        )
        result = self.session.execute(stmt)
        return result.rowcount

    def count_by_severity(self, scan_id: str, include_false_positives: bool = False) -> dict:
        """Count findings by severity for a scan."""
        query = select(
            FindingModel.severity,
            func.count(FindingModel.id)
        ).where(FindingModel.scan_id == scan_id)

        if not include_false_positives:
            query = query.where(FindingModel.is_false_positive == False)

        query = query.group_by(FindingModel.severity)

        result = self.session.execute(query)
        return dict(result.all())

    def count_by_cwe(self, scan_id: str = None) -> dict:
        """Count findings by CWE."""
        query = select(
            FindingModel.cwe_id,
            func.count(FindingModel.id)
        ).where(
            FindingModel.cwe_id.isnot(None),
            FindingModel.is_false_positive == False
        )

        if scan_id:
            query = query.where(FindingModel.scan_id == scan_id)

        query = query.group_by(FindingModel.cwe_id)

        result = self.session.execute(query)
        return dict(result.all())

    def search(
        self,
        scan_id: str = None,
        title: str = None,
        severity: List[str] = None,
        cwe_id: str = None,
        url: str = None,
        from_date: datetime = None,
        to_date: datetime = None,
        confirmed_only: bool = False,
        include_false_positives: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> List[FindingModel]:
        """Search findings with filters."""
        query = select(FindingModel)

        conditions = []

        if scan_id:
            conditions.append(FindingModel.scan_id == scan_id)
        if title:
            conditions.append(FindingModel.title.ilike(f"%{title}%"))
        if severity:
            conditions.append(FindingModel.severity.in_(severity))
        if cwe_id:
            conditions.append(FindingModel.cwe_id == cwe_id)
        if url:
            conditions.append(FindingModel.url.ilike(f"%{url}%"))
        if from_date:
            conditions.append(FindingModel.created_at >= from_date)
        if to_date:
            conditions.append(FindingModel.created_at <= to_date)
        if confirmed_only:
            conditions.append(FindingModel.is_confirmed == True)
        if not include_false_positives:
            conditions.append(FindingModel.is_false_positive == False)

        if conditions:
            query = query.where(and_(*conditions))

        query = query.order_by(FindingModel.created_at.desc())
        query = query.limit(limit).offset(offset)

        result = self.session.execute(query)
        return list(result.scalars().all())

    def bulk_create(self, scan_id: str, findings: List[dict]) -> List[FindingModel]:
        """Create multiple findings at once."""
        models = []
        for finding_data in findings:
            model = self.create_from_dict(scan_id, finding_data)
            models.append(model)
        return models

    def get_statistics(self, scan_id: str) -> dict:
        """Get comprehensive statistics for a scan's findings."""
        severity_counts = self.count_by_severity(scan_id)
        cwe_counts = self.count_by_cwe(scan_id)

        # Get confirmed vs unconfirmed
        confirmed_query = select(func.count(FindingModel.id)).where(
            FindingModel.scan_id == scan_id,
            FindingModel.is_confirmed == True,
            FindingModel.is_false_positive == False
        )
        confirmed_count = self.session.execute(confirmed_query).scalar() or 0

        # Get false positives
        fp_query = select(func.count(FindingModel.id)).where(
            FindingModel.scan_id == scan_id,
            FindingModel.is_false_positive == True
        )
        fp_count = self.session.execute(fp_query).scalar() or 0

        # Total
        total_query = select(func.count(FindingModel.id)).where(
            FindingModel.scan_id == scan_id
        )
        total = self.session.execute(total_query).scalar() or 0

        return {
            "total": total,
            "confirmed": confirmed_count,
            "false_positives": fp_count,
            "severity_counts": severity_counts,
            "cwe_counts": cwe_counts,
        }
