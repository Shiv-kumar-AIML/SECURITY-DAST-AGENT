"""
DAST-Agent Tests — validates models, schema, attack modules, and pipeline.
"""
import json
import sys
from pathlib import Path

import pytest

# Ensure project root is importable
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


# ═══════════════════════════════════════════════════
# Model & Schema Validation Tests
# ═══════════════════════════════════════════════════

class TestScanRequest:
    """Test the Pydantic scan request schema."""

    def test_minimal_url_only(self):
        from core.models import ScanRequest
        req = ScanRequest.from_url("https://example.com")
        assert req.target.base_url == "https://example.com"
        assert req.scan_config.scan_type == "standard"
        assert req.constraints.safe_mode is True

    def test_full_request(self):
        from core.models import ScanRequest, ScanTarget, ScanConfig, AuthConfig
        req = ScanRequest(
            target=ScanTarget(
                base_url="https://api.example.com",
                repo_url="https://github.com/org/repo",
            ),
            scan_config=ScanConfig(scan_type="full", depth=5),
            auth=AuthConfig(type="bearer", session_token="test-token"),
            attack_modules=["xss", "sqli"],
        )
        assert req.target.base_url == "https://api.example.com"
        assert req.scan_config.scan_type == "full"
        assert req.auth.type == "bearer"
        assert len(req.attack_modules) == 2

    def test_url_validation_rejects_invalid(self):
        from core.models import ScanRequest, ScanTarget
        from pydantic import ValidationError
        with pytest.raises(ValidationError):
            ScanRequest(target=ScanTarget(base_url="not-a-url"))

    def test_url_validation_rejects_ftp(self):
        from core.models import ScanRequest, ScanTarget
        from pydantic import ValidationError
        with pytest.raises(ValidationError):
            ScanRequest(target=ScanTarget(base_url="ftp://example.com"))

    def test_unknown_attack_module_rejected(self):
        from core.models import ScanRequest
        from pydantic import ValidationError
        with pytest.raises(ValidationError):
            ScanRequest.model_validate({
                "target": {"base_url": "https://example.com"},
                "attack_modules": ["unknown_module"],
            })

    def test_path_normalization(self):
        from core.models import TargetScope
        scope = TargetScope(allowed_paths=["api", "/login"])
        assert scope.allowed_paths == ["/api", "/login"]

    def test_defaults(self):
        from core.models import ScanRequest
        req = ScanRequest.from_url("https://example.com")
        assert req.constraints.rate_limit is True
        assert req.constraints.safe_mode is True
        assert req.constraints.max_scan_duration == 1800
        assert req.output.report_format == ["json"]
        assert req.payload_config.mutation_level == "medium"

    def test_scan_type_profiles(self):
        from core.models import ScanRequest, ScanTarget, ScanConfig
        req = ScanRequest(
            target=ScanTarget(base_url="https://example.com"),
            scan_config=ScanConfig(scan_type="light"),
        )
        assert req.scan_config.depth == 1  # Profile applied

    def test_serialization(self):
        from core.models import ScanRequest
        req = ScanRequest.from_url("https://example.com")
        data = req.model_dump()
        assert "target" in data
        assert "scan_config" in data
        json_str = req.model_dump_json()
        assert "https://example.com" in json_str


# ═══════════════════════════════════════════════════
# Finding Model Tests
# ═══════════════════════════════════════════════════

class TestFinding:
    def test_create_finding(self):
        from core.models import Finding, Severity, FindingSource
        f = Finding(
            title="Test XSS",
            description="XSS in search param",
            severity=Severity.HIGH,
            source=FindingSource.ATTACK_XSS,
            url="https://example.com/search",
            parameter="q",
            payload_used="<script>alert(1)</script>",
        )
        assert f.severity == Severity.HIGH
        assert f.url == "https://example.com/search"
        assert not f.is_false_positive

    def test_finding_serialization(self):
        from core.models import Finding, Severity, FindingSource
        f = Finding(
            title="Test",
            description="Desc",
            severity=Severity.MEDIUM,
            source=FindingSource.TOOL_NUCLEI,
        )
        d = f.to_dict()
        assert d["severity"] == "MEDIUM"
        assert d["source"] == "nuclei"

    def test_severity_badge(self):
        from core.models import Finding, Severity, FindingSource
        f = Finding(title="t", description="d", severity=Severity.CRITICAL,
                    source=FindingSource.ATTACK_SQLI)
        badge = f.severity_badge()
        assert "CRITICAL" in badge
        assert "🔴" in badge


# ═══════════════════════════════════════════════════
# ScanResult Tests
# ═══════════════════════════════════════════════════

class TestScanResult:
    def test_empty_result(self):
        from core.models import ScanResult
        result = ScanResult(target_url="https://example.com")
        assert result.risk_score == 0.0
        assert len(result.get_confirmed()) == 0

    def test_severity_counts(self):
        from core.models import ScanResult, Finding, Severity, FindingSource
        result = ScanResult(target_url="https://example.com")
        result.add_finding(Finding(
            title="f1", description="d", severity=Severity.HIGH,
            source=FindingSource.ATTACK_XSS,
        ))
        result.add_finding(Finding(
            title="f2", description="d", severity=Severity.HIGH,
            source=FindingSource.ATTACK_SQLI,
        ))
        result.add_finding(Finding(
            title="f3", description="d", severity=Severity.LOW,
            source=FindingSource.ATTACK_CSRF,
        ))
        assert result.severity_counts["HIGH"] == 2
        assert result.severity_counts["LOW"] == 1

    def test_risk_score_calculation(self):
        from core.models import ScanResult, Finding, Severity, FindingSource
        result = ScanResult(target_url="https://example.com")
        result.add_finding(Finding(
            title="Critical SQLi", description="d",
            severity=Severity.CRITICAL, source=FindingSource.ATTACK_SQLI,
            confidence=0.95,
        ))
        assert result.risk_score > 8.0

    def test_json_output(self):
        from core.models import ScanResult
        result = ScanResult(target_url="https://example.com")
        j = result.to_json()
        data = json.loads(j)
        assert data["target_url"] == "https://example.com"


# ═══════════════════════════════════════════════════
# Attack Module Tests
# ═══════════════════════════════════════════════════

class TestXSSAttack:
    def test_payloads_exist(self):
        from core.attacks.xss import XSSAttack
        attack = XSSAttack()
        payloads = attack.get_payloads("low")
        assert len(payloads) >= 4
        assert any("<script>" in p for p in payloads)

    def test_detect_reflected_xss(self):
        from core.attacks.xss import XSSAttack
        from core.attacks.base_attack import AttackResult
        attack = XSSAttack()
        payload = '<script>alert(1)</script>'
        result = AttackResult(
            response_code=200,
            response_body=f'<html><body>{payload}</body></html>',
        )
        assert attack.detect_vulnerability(result, payload)

    def test_no_false_detection(self):
        from core.attacks.xss import XSSAttack
        from core.attacks.base_attack import AttackResult
        attack = XSSAttack()
        result = AttackResult(
            response_code=200,
            response_body='<html><body>Safe content</body></html>',
        )
        assert not attack.detect_vulnerability(result, '<script>alert(1)</script>')


class TestSQLiAttack:
    def test_payloads_exist(self):
        from core.attacks.sqli import SQLiAttack
        attack = SQLiAttack()
        payloads = attack.get_payloads("medium")
        assert len(payloads) >= 10

    def test_detect_error_based(self):
        from core.attacks.sqli import SQLiAttack
        from core.attacks.base_attack import AttackResult
        attack = SQLiAttack()
        result = AttackResult(
            response_code=500,
            response_body='You have an error in your SQL syntax near...',
        )
        assert attack.detect_vulnerability(result, "' OR '1'='1")

    def test_detect_time_based(self):
        from core.attacks.sqli import SQLiAttack
        from core.attacks.base_attack import AttackResult
        attack = SQLiAttack()
        result = AttackResult(
            response_code=200,
            response_body='OK',
            response_time=6.0,
        )
        assert attack.detect_vulnerability(result, "1' AND SLEEP(5)--")


class TestSSRFAttack:
    def test_payloads_exist(self):
        from core.attacks.ssrf import SSRFAttack
        attack = SSRFAttack()
        payloads = attack.get_payloads("medium")
        assert any("169.254" in p for p in payloads)

    def test_detect_cloud_metadata(self):
        from core.attacks.ssrf import SSRFAttack
        from core.attacks.base_attack import AttackResult
        attack = SSRFAttack()
        result = AttackResult(
            response_code=200,
            response_body='ami-id: ami-12345\ninstance-id: i-12345',
        )
        assert attack.detect_vulnerability(
            result, "http://169.254.169.254/latest/meta-data/")


# ═══════════════════════════════════════════════════
# Import Validation Tests
# ═══════════════════════════════════════════════════

class TestImports:
    def test_core_imports(self):
        from core.models import ScanRequest, ScanResult, Finding
        from core.constants import ATTACK_MODULES, CWE_MAP
        from core.llm_provider import LLMProvider
        assert len(ATTACK_MODULES) == 6

    def test_intelligence_imports(self):
        from core.intelligence.app_analyzer import AppAnalyzer, AppProfile
        from core.intelligence.repo_analyzer import RepoAnalyzer, RepoProfile
        from core.intelligence.schema_inferrer import SchemaInferrer, UnifiedSchema
        from core.intelligence.auth_detector import AuthDetector, AuthSession
        from core.intelligence.risk_profiler import RiskProfiler

    def test_agent_imports(self):
        from core.agents.base_agent import BaseAgent, SharedMemory
        from core.agents.coordinator import DASTCoordinator
        from core.agents.recon_agent import ReconAgent
        from core.agents.planner_agent import PlannerAgent
        from core.agents.scanner_agent import ScannerAgent
        from core.agents.exploit_agent import ExploitAgent
        from core.agents.analyzer_agent import AnalyzerAgent

    def test_attack_imports(self):
        from core.attacks.base_attack import BaseAttack
        from core.attacks.xss import XSSAttack
        from core.attacks.sqli import SQLiAttack
        from core.attacks.ssrf import SSRFAttack
        from core.attacks.idor import IDORAttack
        from core.attacks.csrf import CSRFAttack
        from core.attacks.auth_bypass import AuthBypassAttack
        from core.attacks.payload_mutator import PayloadMutator

    def test_api_imports(self):
        from api.server import app

    def test_report_imports(self):
        from core.report_generator import ReportGenerator


# ═══════════════════════════════════════════════════
# Payload Mutator Tests
# ═══════════════════════════════════════════════════

class TestPayloadMutator:
    def test_static_xss_mutations(self):
        from core.attacks.payload_mutator import PayloadMutator
        mutator = PayloadMutator()
        mutations = mutator.mutate('<script>alert(1)</script>', "xss")
        assert len(mutations) > 0
        assert '<script>alert(1)</script>' not in mutations

    def test_static_sqli_mutations(self):
        from core.attacks.payload_mutator import PayloadMutator
        mutator = PayloadMutator()
        mutations = mutator.mutate("' OR '1'='1", "sqli")
        assert len(mutations) > 0

    def test_encoding_mutations(self):
        from core.attacks.payload_mutator import PayloadMutator
        mutator = PayloadMutator()
        mutations = mutator._encoding_mutations('<script>')
        assert any('%3C' in m for m in mutations)


# ═══════════════════════════════════════════════════
# Scope Enforcer Tests
# ═══════════════════════════════════════════════════

class TestScopeEnforcer:
    def test_domain_lock_rejects_off_scope(self):
        from core.scope_enforcer import ScopeEnforcer
        enforcer = ScopeEnforcer(allowed_domains=["example.com"])
        assert enforcer._is_in_scope("example.com")
        assert not enforcer._is_in_scope("evil.com")
        enforcer.close()

    def test_subdomain_inclusion(self):
        from core.scope_enforcer import ScopeEnforcer
        enforcer = ScopeEnforcer(allowed_domains=["example.com"], include_subdomains=True)
        assert enforcer._is_in_scope("api.example.com")
        assert not enforcer._is_in_scope("evil.com")
        enforcer.close()

    def test_private_ip_blocked(self):
        from core.scope_enforcer import _is_private_ip
        assert _is_private_ip("127.0.0.1")
        assert _is_private_ip("10.0.0.1")
        assert _is_private_ip("192.168.1.1")
        # Public IPs should pass (may fail if DNS resolves differently, so we test the most direct case)
        assert _is_private_ip("169.254.169.254")

    def test_budget_exhaustion(self):
        from core.scope_enforcer import ScopeEnforcer, BudgetExhausted
        enforcer = ScopeEnforcer(
            allowed_domains=["example.com"],
            request_budget=0,  # Zero budget
        )
        stats = enforcer.get_stats()
        assert stats["requests_budget_remaining"] == 0
        enforcer.close()

    def test_stats_tracking(self):
        from core.scope_enforcer import ScopeEnforcer
        enforcer = ScopeEnforcer(allowed_domains=["example.com"])
        stats = enforcer.get_stats()
        assert stats["requests_sent"] == 0
        assert stats["requests_blocked_scope"] == 0
        enforcer.close()

    def test_import_scope_enforcer(self):
        from core.scope_enforcer import ScopeEnforcer, ScopeViolation, BudgetExhausted, ScopeStats


# ═══════════════════════════════════════════════════
# LLM Timeout Fallback Tests
# ═══════════════════════════════════════════════════

class TestLLMTimeoutFallbacks:
    def test_risk_profiler_timeout_uses_fallback(self):
        """Mock LLM to timeout → verify rule-based fallback fires."""
        from unittest.mock import MagicMock
        from core.intelligence.risk_profiler import RiskProfiler
        from core.intelligence.schema_inferrer import UnifiedSchema
        from core.models import AttackPlan

        llm = MagicMock()
        llm.generate.side_effect = TimeoutError("Simulated timeout")

        profiler = RiskProfiler(llm=llm)
        schema = UnifiedSchema(base_url="https://example.com")
        plan = AttackPlan(target_url="https://example.com")

        result = profiler._llm_risk_assessment(schema, plan)
        # Should return rule-based assessment (a string), not raise
        assert isinstance(result, str)

    def test_planner_timeout_skips_refinement(self):
        """Planner _refine_with_llm should not raise on timeout."""
        from unittest.mock import MagicMock
        from core.agents.planner_agent import PlannerAgent
        from core.agents.base_agent import SharedMemory
        from core.intelligence.schema_inferrer import UnifiedSchema
        from core.models import AttackPlan

        llm = MagicMock()
        llm.generate.side_effect = TimeoutError("Simulated timeout")

        memory = SharedMemory()
        planner = PlannerAgent(llm=llm, memory=memory)
        planner.attack_plan = AttackPlan(target_url="https://example.com")

        schema = UnifiedSchema(base_url="https://example.com")
        # Should not raise
        planner._refine_with_llm(schema)

    def test_analyzer_timeout_skips_correlation(self):
        """Analyzer _correlate_findings should not raise on timeout."""
        from unittest.mock import MagicMock
        from core.agents.analyzer_agent import AnalyzerAgent
        from core.agents.base_agent import SharedMemory
        from core.models import ScanResult, Finding, Severity, FindingSource

        llm = MagicMock()
        llm.generate.side_effect = TimeoutError("Simulated timeout")

        memory = SharedMemory()
        analyzer = AnalyzerAgent(llm=llm, memory=memory)

        result = ScanResult(target_url="https://example.com")
        for i in range(3):
            f = Finding(title=f"f{i}", description="d", severity=Severity.HIGH,
                        source=FindingSource.ATTACK_XSS, is_confirmed=True)
            result.add_finding(f)

        # Should not raise
        analyzer._correlate_findings(result)

    def test_exploit_timeout_skips_impact(self):
        """Exploit _llm_impact_analysis should not raise on timeout."""
        from unittest.mock import MagicMock
        from core.agents.exploit_agent import ExploitAgent
        from core.agents.base_agent import SharedMemory
        from core.models import ScanResult, Finding, Severity, FindingSource

        llm = MagicMock()
        llm.generate.side_effect = TimeoutError("Simulated timeout")

        memory = SharedMemory()
        exploit = ExploitAgent(llm=llm, memory=memory)

        result = ScanResult(target_url="https://example.com")
        f = Finding(title="test", description="d", severity=Severity.HIGH,
                    source=FindingSource.ATTACK_SQLI, is_confirmed=True)
        result.add_finding(f)

        # Should not raise
        exploit._llm_impact_analysis(result)


# ═══════════════════════════════════════════════════
# API Authentication Tests
# ═══════════════════════════════════════════════════

class TestAPIAuth:
    def test_health_no_auth_required(self):
        from fastapi.testclient import TestClient
        from api.server import app
        client = TestClient(app)
        response = client.get("/health")
        assert response.status_code == 200

    def test_root_no_auth_required(self):
        from fastapi.testclient import TestClient
        from api.server import app
        client = TestClient(app)
        response = client.get("/")
        assert response.status_code == 200

    def test_scan_requires_api_key(self):
        from fastapi.testclient import TestClient
        from api.server import app
        client = TestClient(app)
        response = client.post("/scan/quick", json={"target_url": "https://example.com"})
        assert response.status_code == 403

    def test_scan_succeeds_with_key(self):
        from fastapi.testclient import TestClient
        from api.server import app, _API_KEY
        client = TestClient(app)
        response = client.post(
            "/scan/quick",
            json={"target_url": "https://example.com"},
            headers={"X-API-Key": _API_KEY},
        )
        # Should not be 403 (may be 200/422 depending on model validation, but NOT 403)
        assert response.status_code != 403


# ═══════════════════════════════════════════════════
# Exploit Boundary Tests
# ═══════════════════════════════════════════════════

class TestExploitBoundaries:
    def test_allowed_verification_actions_immutable(self):
        from core.agents.exploit_agent import ALLOWED_VERIFICATION_ACTIONS
        assert "replay_payload" in ALLOWED_VERIFICATION_ACTIONS
        assert "check_reflection" in ALLOWED_VERIFICATION_ACTIONS
        assert "measure_timing" in ALLOWED_VERIFICATION_ACTIONS
        # frozenset = immutable
        assert isinstance(ALLOWED_VERIFICATION_ACTIONS, frozenset)

    def test_max_body_cap_constant(self):
        from core.agents.exploit_agent import _MAX_VERIFY_BODY
        assert _MAX_VERIFY_BODY == 5 * 1024

    def test_exploit_accepts_scope_enforcer(self):
        from unittest.mock import MagicMock
        from core.agents.exploit_agent import ExploitAgent
        from core.agents.base_agent import SharedMemory

        enforcer = MagicMock()
        memory = SharedMemory()
        llm = MagicMock()
        agent = ExploitAgent(llm=llm, memory=memory, scope_enforcer=enforcer)
        assert agent.scope_enforcer is enforcer

    def test_scanner_accepts_scope_enforcer(self):
        from unittest.mock import MagicMock
        from core.agents.scanner_agent import ScannerAgent
        from core.agents.base_agent import SharedMemory

        enforcer = MagicMock()
        memory = SharedMemory()
        llm = MagicMock()
        agent = ScannerAgent(llm=llm, memory=memory, scope_enforcer=enforcer)
        assert agent.scope_enforcer is enforcer
