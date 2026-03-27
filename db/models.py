"""
SQLAlchemy ORM Models for the enterprise DAST system.
Defines database schema for scans, findings, audit logs, and scope contracts.
"""

import uuid
import time
from datetime import datetime
from typing import Optional, Any

from sqlalchemy import (
    Column,
    String,
    Integer,
    Float,
    Boolean,
    Text,
    DateTime,
    JSON,
    ForeignKey,
    Index,
    Enum as SQLEnum,
)
from sqlalchemy.orm import declarative_base, relationship
from sqlalchemy.dialects.postgresql import UUID, JSONB

Base = declarative_base()


def generate_uuid() -> str:
    return str(uuid.uuid4())


def utcnow() -> datetime:
    return datetime.utcnow()


class ScanModel(Base):
    """Database model for DAST scans."""

    __tablename__ = "scans"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    target_url = Column(String(2048), nullable=False, index=True)
    repo_url = Column(String(2048), nullable=True)

    # Scan configuration (stored as JSON)
    scan_config = Column(JSONB, nullable=False, default=dict)
    auth_config = Column(JSONB, nullable=False, default=dict)
    constraints = Column(JSONB, nullable=False, default=dict)

    # Status
    status = Column(
        String(32),
        nullable=False,
        default="pending",
        index=True,
    )  # pending, running, paused, completed, failed, cancelled

    # Timing
    created_at = Column(DateTime, nullable=False, default=utcnow, index=True)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    duration_seconds = Column(Float, nullable=True)

    # Results summary
    findings_count = Column(Integer, nullable=False, default=0)
    endpoints_count = Column(Integer, nullable=False, default=0)
    requests_count = Column(Integer, nullable=False, default=0)
    risk_score = Column(Float, nullable=False, default=0.0)
    severity_counts = Column(JSONB, nullable=False, default=dict)

    # Discovered data
    tech_stack = Column(JSONB, nullable=False, default=list)
    attack_plan = Column(JSONB, nullable=True)
    recon_context = Column(JSONB, nullable=True)
    agent_reasoning = Column(JSONB, nullable=True)

    # Error tracking
    errors = Column(JSONB, nullable=False, default=list)
    last_error = Column(Text, nullable=True)

    # Authorization
    actor_id = Column(String(256), nullable=False, index=True)
    scope_contract_id = Column(UUID(as_uuid=False), nullable=True)

    # Checkpoint for pause/resume
    checkpoint_data = Column(JSONB, nullable=True)
    checkpoint_phase = Column(String(64), nullable=True)

    # Relationships
    findings = relationship("FindingModel", back_populates="scan", cascade="all, delete-orphan")
    endpoints = relationship("EndpointModel", back_populates="scan", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_scans_actor_created", "actor_id", "created_at"),
        Index("ix_scans_status_created", "status", "created_at"),
    )

    def to_dict(self) -> dict:
        return {
            "scan_id": self.id,
            "target_url": self.target_url,
            "repo_url": self.repo_url,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "duration_seconds": self.duration_seconds,
            "findings_count": self.findings_count,
            "endpoints_count": self.endpoints_count,
            "requests_count": self.requests_count,
            "risk_score": self.risk_score,
            "severity_counts": self.severity_counts,
            "tech_stack": self.tech_stack,
            "errors": self.errors,
            "actor_id": self.actor_id,
        }


class FindingModel(Base):
    """Database model for security findings."""

    __tablename__ = "findings"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    scan_id = Column(UUID(as_uuid=False), ForeignKey("scans.id"), nullable=False, index=True)

    # Finding identification
    title = Column(String(512), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(32), nullable=False, index=True)
    source = Column(String(64), nullable=False)

    # Location
    url = Column(String(2048), nullable=False, index=True)
    endpoint = Column(String(512), nullable=True)
    method = Column(String(16), nullable=False, default="GET")
    parameter = Column(String(256), nullable=True)

    # Evidence
    payload_used = Column(Text, nullable=True)
    evidence = Column(Text, nullable=True)
    response_code = Column(Integer, nullable=True)
    response_snippet = Column(Text, nullable=True)
    request_headers = Column(JSONB, nullable=False, default=dict)
    response_headers = Column(JSONB, nullable=False, default=dict)

    # Classification
    cwe_id = Column(String(32), nullable=True, index=True)
    owasp_category = Column(String(64), nullable=True)
    cvss_score = Column(Float, nullable=False, default=0.0)
    confidence = Column(Float, nullable=False, default=0.0)

    # Status
    is_confirmed = Column(Boolean, nullable=False, default=False)
    is_false_positive = Column(Boolean, nullable=False, default=False, index=True)
    false_positive_reason = Column(Text, nullable=True)
    exploit_proof = Column(Text, nullable=True)

    # Remediation
    remediation = Column(Text, nullable=True)
    references = Column(JSONB, nullable=False, default=list)

    # Timestamps
    created_at = Column(DateTime, nullable=False, default=utcnow, index=True)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    # Relationships
    scan = relationship("ScanModel", back_populates="findings")

    __table_args__ = (
        Index("ix_findings_scan_severity", "scan_id", "severity"),
        Index("ix_findings_cwe", "cwe_id"),
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "source": self.source,
            "url": self.url,
            "endpoint": self.endpoint,
            "method": self.method,
            "parameter": self.parameter,
            "payload_used": self.payload_used,
            "evidence": self.evidence,
            "response_code": self.response_code,
            "cwe_id": self.cwe_id,
            "owasp_category": self.owasp_category,
            "cvss_score": self.cvss_score,
            "confidence": self.confidence,
            "is_confirmed": self.is_confirmed,
            "is_false_positive": self.is_false_positive,
            "remediation": self.remediation,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class EndpointModel(Base):
    """Database model for discovered endpoints."""

    __tablename__ = "endpoints"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    scan_id = Column(UUID(as_uuid=False), ForeignKey("scans.id"), nullable=False, index=True)

    # Endpoint details
    url = Column(String(2048), nullable=False)
    path = Column(String(1024), nullable=False)
    method = Column(String(16), nullable=False, default="GET")

    # Parameters and headers
    parameters = Column(JSONB, nullable=False, default=list)
    headers = Column(JSONB, nullable=False, default=dict)
    content_type = Column(String(128), nullable=True)

    # Metadata
    requires_auth = Column(Boolean, nullable=False, default=False)
    risk_score = Column(Float, nullable=False, default=0.0)
    source = Column(String(64), nullable=False)  # crawl, repo, inferred

    # Timestamps
    discovered_at = Column(DateTime, nullable=False, default=utcnow)

    # Relationships
    scan = relationship("ScanModel", back_populates="endpoints")

    __table_args__ = (
        Index("ix_endpoints_scan_path", "scan_id", "path"),
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "url": self.url,
            "path": self.path,
            "method": self.method,
            "parameters": self.parameters,
            "requires_auth": self.requires_auth,
            "risk_score": self.risk_score,
            "source": self.source,
        }


class AuditLogModel(Base):
    """Database model for audit log entries."""

    __tablename__ = "audit_logs"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)

    # Event details
    timestamp = Column(DateTime, nullable=False, default=utcnow, index=True)
    action = Column(String(64), nullable=False, index=True)
    outcome = Column(String(32), nullable=False)

    # Actor
    actor_id = Column(String(256), nullable=False, index=True)
    actor_type = Column(String(32), nullable=False, default="user")

    # Resource
    resource_type = Column(String(64), nullable=True)
    resource_id = Column(String(256), nullable=True, index=True)

    # Context
    scan_id = Column(UUID(as_uuid=False), nullable=True, index=True)
    session_id = Column(String(256), nullable=True)
    ip_address = Column(String(64), nullable=True)
    user_agent = Column(String(512), nullable=True)

    # Details
    details = Column(JSONB, nullable=False, default=dict)

    # Chain integrity
    previous_hash = Column(String(64), nullable=True)
    entry_hash = Column(String(64), nullable=True)

    __table_args__ = (
        Index("ix_audit_actor_time", "actor_id", "timestamp"),
        Index("ix_audit_scan_time", "scan_id", "timestamp"),
        Index("ix_audit_action_time", "action", "timestamp"),
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "action": self.action,
            "outcome": self.outcome,
            "actor_id": self.actor_id,
            "actor_type": self.actor_type,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "scan_id": self.scan_id,
            "details": self.details,
        }


class ScopeContractModel(Base):
    """Database model for scope contracts."""

    __tablename__ = "scope_contracts"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)

    # Target specification
    allowed_domains = Column(JSONB, nullable=False, default=list)
    allowed_domain_patterns = Column(JSONB, nullable=False, default=list)
    excluded_paths = Column(JSONB, nullable=False, default=list)
    excluded_path_patterns = Column(JSONB, nullable=False, default=list)
    include_subdomains = Column(Boolean, nullable=False, default=False)

    # Restrictions
    allowed_scan_types = Column(JSONB, nullable=False, default=list)
    allow_exploitation = Column(Boolean, nullable=False, default=False)
    allow_destructive = Column(Boolean, nullable=False, default=False)

    # Time restrictions
    valid_from = Column(DateTime, nullable=True)
    valid_until = Column(DateTime, nullable=True, index=True)
    allowed_hours_start = Column(Integer, nullable=True)
    allowed_hours_end = Column(Integer, nullable=True)

    # Rate restrictions
    max_requests_per_second = Column(Integer, nullable=False, default=10)
    max_total_requests = Column(Integer, nullable=False, default=10000)
    max_concurrent_scans = Column(Integer, nullable=False, default=1)

    # Authorization
    authorized_by = Column(String(256), nullable=False)
    authorization_date = Column(DateTime, nullable=False, default=utcnow)
    authorization_reference = Column(String(512), nullable=True)
    notes = Column(Text, nullable=True)

    # State
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    # Actor bindings (many-to-many stored as JSON for simplicity)
    bound_actor_ids = Column(JSONB, nullable=False, default=list)

    __table_args__ = (
        Index("ix_scope_active", "is_active"),
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "allowed_domains": self.allowed_domains,
            "allowed_domain_patterns": self.allowed_domain_patterns,
            "excluded_paths": self.excluded_paths,
            "include_subdomains": self.include_subdomains,
            "allowed_scan_types": self.allowed_scan_types,
            "allow_exploitation": self.allow_exploitation,
            "valid_until": self.valid_until.isoformat() if self.valid_until else None,
            "max_requests_per_second": self.max_requests_per_second,
            "authorized_by": self.authorized_by,
            "is_active": self.is_active,
            "bound_actor_ids": self.bound_actor_ids,
        }


class CheckpointModel(Base):
    """Database model for scan checkpoints (pause/resume)."""

    __tablename__ = "checkpoints"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    scan_id = Column(UUID(as_uuid=False), nullable=False, unique=True, index=True)

    # Checkpoint state
    phase = Column(String(64), nullable=False)
    phase_index = Column(Integer, nullable=False, default=0)

    # Serialized state
    shared_memory = Column(JSONB, nullable=False, default=dict)
    findings_snapshot = Column(JSONB, nullable=False, default=list)
    endpoints_snapshot = Column(JSONB, nullable=False, default=list)
    attack_plan_snapshot = Column(JSONB, nullable=True)

    # Metadata
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "phase": self.phase,
            "phase_index": self.phase_index,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
