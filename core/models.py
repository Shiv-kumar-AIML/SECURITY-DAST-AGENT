"""
DAST-Agent Models — Pydantic v2 scan request schema + findings models.
Production-level input contract for the DAST multi-agent system.
"""
import json
import math
import uuid
import time
from typing import Optional, Literal
from dataclasses import dataclass, field, asdict
from enum import Enum

from pydantic import BaseModel, Field, field_validator, model_validator
from urllib.parse import urlparse


# ═══════════════════════════════════════════════════════════════
# SCAN REQUEST SCHEMA (Input Contract)
# ═══════════════════════════════════════════════════════════════

class TargetScope(BaseModel):
    """Defines the attack surface boundaries."""
    include_subdomains: bool = False
    allowed_paths: list[str] = Field(default_factory=list, description="Paths to include in scan")
    exclude_paths: list[str] = Field(default_factory=list, description="Paths to exclude from scan")

    @field_validator("allowed_paths", "exclude_paths", mode="before")
    @classmethod
    def normalize_paths(cls, v):
        """Ensure all paths start with /."""
        if not v:
            return v
        return [p if p.startswith("/") else f"/{p}" for p in v]


class ScanTarget(BaseModel):
    """Target application definition."""
    base_url: str = Field(..., description="Base URL of the target application")
    repo_url: Optional[str] = Field(None, description="Git repository URL for code context")
    scope: TargetScope = Field(default_factory=TargetScope)

    @field_validator("base_url")
    @classmethod
    def validate_url(cls, v):
        parsed = urlparse(v)
        if not parsed.scheme or not parsed.netloc:
            raise ValueError(f"Invalid URL: {v}. Must include scheme (http/https) and domain.")
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Only http/https URLs are supported, got: {parsed.scheme}")
        return v.rstrip("/")

    @field_validator("repo_url")
    @classmethod
    def validate_repo_url(cls, v):
        if v is None:
            return v
        if not (v.startswith("http") or v.startswith("git@")):
            raise ValueError(f"Invalid repo URL: {v}")
        return v


class ScanConfig(BaseModel):
    """Scan behavior configuration."""
    scan_type: Literal["light", "standard", "full"] = "standard"
    depth: int = Field(3, ge=1, le=10, description="Crawl depth")
    max_requests_per_second: int = Field(10, ge=1, le=100, description="Rate limit")
    timeout: int = Field(300, ge=10, le=3600, description="Per-request timeout (seconds)")


class AuthConfig(BaseModel):
    """Authentication configuration for scanning behind login."""
    type: Literal["none", "cookie", "bearer", "api_key", "basic", "oauth"] = "none"
    credentials: dict = Field(default_factory=dict, description="Login credentials")
    session_token: str = Field("", description="Pre-authenticated session token")
    login_url: Optional[str] = Field(None, description="Login endpoint URL")
    token_field: str = Field("", description="Response field containing the token")
    headers: dict[str, str] = Field(default_factory=dict, description="Auth-specific headers")


class PayloadConfig(BaseModel):
    """Payload intelligence configuration."""
    custom_payloads: list[str] = Field(default_factory=list, description="User-supplied payloads")
    mutation_level: Literal["low", "medium", "high"] = "medium"
    use_ai_mutation: bool = Field(True, description="Use LLM for adaptive payload mutation")


class Constraints(BaseModel):
    """Production safety constraints — non-negotiable."""
    rate_limit: bool = True
    safe_mode: bool = Field(True, description="Prevent destructive operations (DELETE, DROP, etc.)")
    max_scan_duration: int = Field(1800, ge=60, le=86400, description="Max total scan time (seconds)")
    max_findings: int = Field(500, ge=10, le=10000, description="Stop after N findings")
    respect_robots_txt: bool = True


class OutputConfig(BaseModel):
    """Report and output configuration."""
    report_format: list[Literal["json", "pdf", "sarif", "html"]] = Field(default_factory=lambda: ["json"])
    severity_threshold: Literal["critical", "high", "medium", "low", "info"] = "medium"
    include_evidence: bool = True
    include_remediation: bool = True


class ScheduleConfig(BaseModel):
    """Scheduling for recurring scans."""
    enabled: bool = False
    type: Literal["once", "daily", "weekly"] = "once"
    time: str = Field("02:00", description="HH:MM format")


class WebhookConfig(BaseModel):
    """Callback notification configuration."""
    url: Optional[str] = None
    method: Literal["POST", "PUT"] = "POST"
    headers: dict[str, str] = Field(default_factory=dict)


class ScanRequest(BaseModel):
    """
    Production-level DAST scan request contract.
    Validates all user input for safety, correctness, and completeness.
    """
    target: ScanTarget
    scan_config: ScanConfig = Field(default_factory=ScanConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    attack_modules: list[str] = Field(
        default_factory=list,
        description="Attack modules to activate. Empty = auto-detect based on recon."
    )
    headers: dict[str, str] = Field(
        default_factory=dict,
        description="Custom HTTP headers for all requests"
    )
    payload_config: PayloadConfig = Field(default_factory=PayloadConfig)
    constraints: Constraints = Field(default_factory=Constraints)
    output: OutputConfig = Field(default_factory=OutputConfig)
    schedule: ScheduleConfig = Field(default_factory=ScheduleConfig)
    webhook: WebhookConfig = Field(default_factory=WebhookConfig)
    # Multi-target support
    additional_targets: list[str] = Field(
        default_factory=list,
        description="Additional URLs to scan as part of this request"
    )

    @field_validator("attack_modules")
    @classmethod
    def validate_modules(cls, v):
        valid = {"xss", "sqli", "ssrf", "idor", "csrf", "auth_bypass", "security_headers", "ssti", "open_redirect"}
        for module in v:
            if module not in valid:
                raise ValueError(f"Unknown attack module: {module}. Valid: {valid}")
        return v

    @model_validator(mode="after")
    def apply_scan_profile(self):
        """Auto-adjust config based on scan_type profile if user didn't override."""
        from .constants import SCAN_TYPE_PROFILES
        profile = SCAN_TYPE_PROFILES.get(self.scan_config.scan_type, {})
        # Only apply profile defaults if user didn't explicitly set them
        if self.scan_config.depth == 3 and "depth" in profile:
            self.scan_config.depth = profile["depth"]
        if self.scan_config.timeout == 300 and "timeout" in profile:
            self.scan_config.timeout = profile["timeout"]
        return self

    @classmethod
    def from_url(cls, url: str) -> "ScanRequest":
        """Quick constructor: just a URL → full request with safe defaults."""
        return cls(target=ScanTarget(base_url=url))


# ═══════════════════════════════════════════════════════════════
# FINDINGS MODEL (Output)
# ═══════════════════════════════════════════════════════════════

class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def color(self):
        return {
            "CRITICAL": "bright_red", "HIGH": "red",
            "MEDIUM": "yellow", "LOW": "blue", "INFO": "dim",
        }.get(self.value, "white")

    @property
    def emoji(self):
        return {
            "CRITICAL": "🔴", "HIGH": "🟠",
            "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪",
        }.get(self.value, "⚪")

    @property
    def score(self):
        return {
            "CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 3, "INFO": 1,
        }.get(self.value, 0)


class FindingSource(Enum):
    TOOL_NUCLEI = "nuclei"
    TOOL_ZAP = "zap"
    TOOL_CUSTOM = "custom_scanner"
    AGENT_RECON = "recon_agent"
    AGENT_PLANNER = "planner_agent"
    AGENT_SCANNER = "scanner_agent"
    AGENT_EXPLOIT = "exploit_agent"
    AGENT_ANALYZER = "analyzer_agent"
    ATTACK_XSS = "attack_xss"
    ATTACK_SQLI = "attack_sqli"
    ATTACK_SSRF = "attack_ssrf"
    ATTACK_IDOR = "attack_idor"
    ATTACK_CSRF = "attack_csrf"
    ATTACK_AUTH = "attack_auth_bypass"
    ATTACK_CONFIG = "attack_config"
    ATTACK_SSTI = "attack_ssti"
    ATTACK_REDIRECT = "attack_open_redirect"


@dataclass
class Finding:
    """A single DAST security finding with full evidence chain."""
    title: str
    description: str
    severity: Severity
    source: FindingSource
    url: str = ""
    endpoint: str = ""
    method: str = "GET"
    parameter: str = ""
    payload_used: str = ""
    evidence: str = ""
    response_code: int = 0
    response_snippet: str = ""
    cwe_id: str = ""
    owasp_category: str = ""
    cvss_score: float = 0.0
    confidence: float = 0.0
    remediation: str = ""
    request_headers: dict = field(default_factory=dict)
    response_headers: dict = field(default_factory=dict)
    is_false_positive: bool = False
    false_positive_reason: str = ""
    is_confirmed: bool = False
    exploit_proof: str = ""
    references: list[str] = field(default_factory=list)
    finding_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    timestamp: float = field(default_factory=time.time)

    def to_dict(self):
        d = asdict(self)
        d["severity"] = self.severity.value
        d["source"] = self.source.value
        return d

    def to_json(self):
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        data["severity"] = Severity(data.get("severity", "INFO"))
        data["source"] = FindingSource(data.get("source", "custom_scanner"))
        data.pop("finding_id", None)
        data.pop("timestamp", None)
        return cls(**data)

    def severity_badge(self) -> str:
        return f"{self.severity.emoji} {self.severity.value}"


@dataclass
class EndpointInfo:
    """Discovered endpoint with parameter details."""
    url: str
    path: str
    method: str = "GET"
    parameters: list[dict] = field(default_factory=list)
    headers: dict = field(default_factory=dict)
    content_type: str = ""
    requires_auth: bool = False
    risk_score: float = 0.0
    source: str = ""  # "crawl", "repo", "inferred"

    def to_dict(self):
        return asdict(self)


@dataclass
class AttackPlan:
    """Attack strategy generated by the planner agent."""
    target_url: str
    endpoints: list[EndpointInfo] = field(default_factory=list)
    attack_sequence: list[dict] = field(default_factory=list)
    priority_order: list[str] = field(default_factory=list)
    estimated_duration: int = 0
    risk_assessment: str = ""

    def to_dict(self):
        return {
            "target_url": self.target_url,
            "endpoints": [e.to_dict() for e in self.endpoints],
            "attack_sequence": self.attack_sequence,
            "priority_order": self.priority_order,
            "estimated_duration": self.estimated_duration,
            "risk_assessment": self.risk_assessment,
        }


@dataclass
class ScanResult:
    """Aggregated results from a complete DAST scan."""
    target_url: str
    scan_request: dict = field(default_factory=dict)
    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    scan_start: float = field(default_factory=time.time)
    scan_end: float = 0.0
    status: str = "running"  # running, completed, failed, cancelled
    findings: list[Finding] = field(default_factory=list)
    endpoints_discovered: list[EndpointInfo] = field(default_factory=list)
    attack_plan: Optional[AttackPlan] = None
    tech_stack: list[str] = field(default_factory=list)
    agent_reasoning: dict = field(default_factory=dict)
    recon_context: dict = field(default_factory=dict)
    total_requests: int = 0
    errors: list[str] = field(default_factory=list)

    def add_finding(self, finding: Finding):
        self.findings.append(finding)

    def get_confirmed(self) -> list[Finding]:
        return [f for f in self.findings if not f.is_false_positive]

    @property
    def severity_counts(self) -> dict:
        confirmed = self.get_confirmed()
        return {s.value: len([f for f in confirmed if f.severity == s]) for s in Severity}

    @property
    def risk_score(self) -> float:
        confirmed = self.get_confirmed()
        if not confirmed:
            return 0.0

        seen = set()
        unique = []
        for f in confirmed:
            key = (f.title, f.url, f.parameter, f.severity.value)
            if key not in seen:
                seen.add(key)
                unique.append(f)

        fallback_conf = {
            Severity.CRITICAL: 0.95, Severity.HIGH: 0.90,
            Severity.MEDIUM: 0.80, Severity.LOW: 0.70, Severity.INFO: 0.60,
        }

        weighted_sum = 0.0
        conf_sum = 0.0
        for f in unique:
            conf = f.confidence if f.confidence > 0 else fallback_conf.get(f.severity, 0.70)
            conf = max(0.0, min(1.0, conf))
            weighted_sum += f.severity.score * conf
            conf_sum += conf

        if conf_sum <= 0:
            return 0.0

        base = weighted_sum / conf_sum
        volume_boost = min(2.0, math.log1p(len(unique)) * 0.8)
        return min(10.0, base + volume_boost)

    @property
    def duration(self) -> float:
        if self.scan_end > 0:
            return self.scan_end - self.scan_start
        return time.time() - self.scan_start

    def to_dict(self):
        return {
            "scan_id": self.scan_id,
            "target_url": self.target_url,
            "status": self.status,
            "scan_start": self.scan_start,
            "scan_end": self.scan_end,
            "duration_seconds": round(self.duration, 2),
            "tech_stack": self.tech_stack,
            "total_requests": self.total_requests,
            "endpoints_discovered": len(self.endpoints_discovered),
            "severity_counts": self.severity_counts,
            "risk_score": round(self.risk_score, 2),
            "findings": [f.to_dict() for f in self.get_confirmed()],
            "false_positives": [f.to_dict() for f in self.findings if f.is_false_positive],
            "errors": self.errors,
        }

    def to_json(self):
        return json.dumps(self.to_dict(), indent=2)
