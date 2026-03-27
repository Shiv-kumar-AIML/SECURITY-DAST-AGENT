"""
Analyzer Agent — post-scan analysis for deduplication, false positive filtering,
severity validation, and finding correlation.
"""
import json
import logging
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from typing import Optional

from .base_agent import BaseAgent, SharedMemory
from ..llm_provider import LLMProvider
from ..models import ScanResult, Finding, Severity


class AnalyzerAgent(BaseAgent):
    name = "analyzer_agent"
    role = "DAST Analysis & Validation Agent"
    description = (
        "You analyze raw scan findings to remove duplicates, filter false positives, "
        "validate severities, and correlate related findings."
    )

    def __init__(self, llm: LLMProvider, memory: SharedMemory, skills_dir=None):
        super().__init__(llm, memory, skills_dir)

    def execute(self, scan_result: ScanResult, console=None, **kwargs) -> dict:
        """Analyze and clean raw findings."""
        self.think("Starting post-scan analysis...")

        initial_count = len(scan_result.findings)
        results = {
            "initial_count": initial_count,
            "duplicates_removed": 0,
            "false_positives": 0,
            "severity_adjusted": 0,
            "final_count": 0,
        }

        if not scan_result.findings:
            self.conclude("No findings to analyze")
            return results

        # Phase 1: Deduplicate
        results["duplicates_removed"] = self._deduplicate(scan_result)

        if console:
            console.print(f"  [dim]→ Removed {results['duplicates_removed']} duplicates[/dim]")

        # Phase 2: False positive filtering
        results["false_positives"] = self._filter_false_positives(scan_result)

        if console:
            console.print(f"  [dim]→ Filtered {results['false_positives']} false positives[/dim]")

        # Phase 3: Severity validation
        results["severity_adjusted"] = self._validate_severities(scan_result)

        if console:
            console.print(f"  [dim]→ Adjusted {results['severity_adjusted']} severities[/dim]")

        # Phase 4: LLM-based correlation analysis
        if self.llm:
            self._correlate_findings(scan_result)

        results["final_count"] = len(scan_result.get_confirmed())

        self.share_knowledge("analysis_results", results)
        self.conclude(f"Analysis: {initial_count} → {results['final_count']} findings "
                      f"({results['duplicates_removed']} deduped, {results['false_positives']} FPs)")

        return results

    def _deduplicate(self, scan_result: ScanResult) -> int:
        """Remove duplicate findings."""
        seen = set()
        unique = []
        dupes = 0

        for finding in scan_result.findings:
            # Normalize URL: strip path segments that look like static assets
            # so "/static/media/font.woff2/admin" and "/admin" dedup together.
            norm_url = self._normalize_url(finding.url)

            key = (
                finding.title.lower().strip(),
                norm_url,
                finding.parameter,
                finding.cwe_id,
            )

            if key in seen:
                dupes += 1
                continue

            seen.add(key)
            unique.append(finding)

        scan_result.findings = unique
        return dupes

    @staticmethod
    def _normalize_url(url: str) -> str:
        """Normalize a URL for dedup — strip path segments that are static assets."""
        from urllib.parse import urlparse, urlunparse
        parsed = urlparse(url)
        segments = [s for s in parsed.path.split('/') if s]
        _STATIC_EXT = (
            '.css', '.js', '.png', '.jpg', '.jpeg', '.gif', '.svg',
            '.ico', '.woff', '.woff2', '.ttf', '.eot', '.otf',
            '.mp4', '.mp3', '.pdf', '.zip', '.map',
        )
        clean = [s for s in segments if not any(s.lower().endswith(ext) for ext in _STATIC_EXT)]
        clean_path = '/' + '/'.join(clean) if clean else '/'
        return urlunparse((parsed.scheme, parsed.netloc, clean_path, '', '', ''))

    def _filter_false_positives(self, scan_result: ScanResult) -> int:
        """Filter out common false positives."""
        fp_count = 0

        for finding in scan_result.findings:
            if finding.is_false_positive:
                continue

            is_fp, reason = self._check_false_positive(finding)
            if is_fp:
                finding.is_false_positive = True
                finding.false_positive_reason = reason
                fp_count += 1

        return fp_count

    def _check_false_positive(self, finding: Finding) -> tuple[bool, str]:
        """Check if a finding is likely a false positive."""
        # XSS: payload in URL but not in response body
        if "xss" in finding.title.lower():
            if finding.payload_used and finding.response_snippet:
                if finding.payload_used not in finding.response_snippet:
                    return True, "Payload not reflected in response"

        # CSRF: on GET endpoints (CSRF is POST-focused)
        if "csrf" in finding.title.lower() and finding.method == "GET":
            return True, "CSRF only applies to state-changing operations (POST/PUT/DELETE)"

        # Low confidence findings without evidence
        if finding.confidence < 0.3 and not finding.evidence and not finding.is_confirmed:
            return True, f"Low confidence ({finding.confidence}) with no evidence"

        # Static resource findings
        static_ext = (
            ".css", ".js", ".png", ".jpg", ".gif", ".svg", ".ico",
            ".woff", ".woff2", ".ttf", ".eot", ".otf",
        )
        if any(finding.url.endswith(ext) for ext in static_ext):
            return True, "Finding on static resource"

        return False, ""

    def _validate_severities(self, scan_result: ScanResult) -> int:
        """Validate and adjust finding severities based on context."""
        adjusted = 0

        for finding in scan_result.findings:
            if finding.is_false_positive:
                continue

            original = finding.severity

            # Confirmed findings get at least MEDIUM
            if finding.is_confirmed and finding.severity == Severity.LOW:
                finding.severity = Severity.MEDIUM
                adjusted += 1

            # Unconfirmed CRITICAL findings downgrade to HIGH
            if not finding.is_confirmed and finding.severity == Severity.CRITICAL:
                finding.severity = Severity.HIGH
                adjusted += 1

            # SQLi/RCE confirmed → always CRITICAL
            if finding.is_confirmed and finding.cwe_id in ("CWE-89", "CWE-78"):
                if finding.severity != Severity.CRITICAL:
                    finding.severity = Severity.CRITICAL
                    adjusted += 1

        return adjusted

    def _correlate_findings(self, scan_result: ScanResult):
        """Use LLM to find attack chains and correlations between findings."""
        confirmed = scan_result.get_confirmed()
        if len(confirmed) < 2:
            return

        findings_text = "\n".join([
            f"[{f.severity.value}] {f.title} at {f.url} "
            f"({f.cwe_id}) — {'CONFIRMED' if f.is_confirmed else 'unconfirmed'}"
            for f in confirmed[:30]
        ])

        prompt = f"""Analyze these DAST findings and identify:
1. Related findings that form attack chains
2. Duplicate findings that should be consolidated
3. Any findings whose severity should be reconsidered

Findings:
{findings_text}

Respond in this JSON format:
{{
  "attack_chains": ["chain description 1", "chain description 2"],
  "consolidation_suggestions": ["suggestion 1"],
  "severity_notes": ["note 1"]
}}"""

        try:
            with ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(self.llm.generate, prompt, temperature=0.2, json_mode=True)
                response = future.result(timeout=10)
            analysis = json.loads(response)
            self.share_knowledge("correlation_analysis", analysis)
        except TimeoutError:
            logging.warning("LLM finding correlation timed out (10s) — skipping")
        except Exception:
            logging.warning("LLM finding correlation failed — skipping")
