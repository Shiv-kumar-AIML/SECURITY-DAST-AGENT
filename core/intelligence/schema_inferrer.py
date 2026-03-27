"""
Schema Inference Engine — merges live app data + repo analysis into unified API schema.
This is what makes the system smarter than traditional DAST tools.
"""
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse, urljoin

from ..models import EndpointInfo
from .app_analyzer import AppProfile
from .repo_analyzer import RepoProfile


@dataclass
class APISchemaEntry:
    """Unified endpoint schema entry."""
    path: str
    method: str = "GET"
    url: str = ""
    parameters: list[dict] = field(default_factory=list)
    content_type: str = ""
    requires_auth: bool = False
    auth_type: str = ""
    sources: list[str] = field(default_factory=list)
    risk_indicators: list[str] = field(default_factory=list)
    risk_score: float = 0.0


@dataclass
class UnifiedSchema:
    """Merged API schema from all intelligence sources."""
    base_url: str
    endpoints: list[APISchemaEntry] = field(default_factory=list)
    tech_stack: list[str] = field(default_factory=list)
    auth_type: str = "unknown"
    security_posture: dict = field(default_factory=dict)
    high_value_targets: list[str] = field(default_factory=list)


class SchemaInferrer:
    """
    Merges intelligence from live crawling and repo analysis
    into a unified, prioritized API schema for attack planning.
    """

    def __init__(self, base_url: str, app_profile: Optional[AppProfile] = None,
                 repo_profile: Optional[RepoProfile] = None):
        self.base_url = base_url
        self.app_profile = app_profile
        self.repo_profile = repo_profile

    def infer(self) -> UnifiedSchema:
        """Build unified schema from all available sources."""
        schema = UnifiedSchema(base_url=self.base_url)

        # Merge tech stack
        if self.app_profile:
            schema.tech_stack.extend(self.app_profile.tech_stack)
            schema.security_posture = self.app_profile.security_headers
        if self.repo_profile:
            if self.repo_profile.framework:
                schema.tech_stack.append(self.repo_profile.framework)
            if self.repo_profile.language:
                schema.tech_stack.append(self.repo_profile.language)

        schema.tech_stack = list(set(schema.tech_stack))

        # Determine primary auth type
        schema.auth_type = self._determine_auth_type()

        # Merge endpoints from all sources
        endpoint_map: dict[str, APISchemaEntry] = {}

        # Live crawl endpoints
        if self.app_profile:
            for ep in self.app_profile.endpoints:
                key = f"{ep.method}:{ep.path}"
                if key not in endpoint_map:
                    endpoint_map[key] = APISchemaEntry(
                        path=ep.path, method=ep.method, url=ep.url,
                        parameters=ep.parameters, content_type=ep.content_type,
                        sources=["crawl"],
                    )
                else:
                    endpoint_map[key].sources.append("crawl")
                    # Merge parameters
                    existing_names = {p.get("name") for p in endpoint_map[key].parameters}
                    for p in ep.parameters:
                        if p.get("name") not in existing_names:
                            endpoint_map[key].parameters.append(p)

            # API endpoints from JS analysis
            for api in self.app_profile.api_endpoints:
                key = f"GET:{api.get('path', '')}"
                if key not in endpoint_map:
                    endpoint_map[key] = APISchemaEntry(
                        path=api["path"], method="GET",
                        url=api.get("url", ""), sources=["js_analysis"],
                    )
                else:
                    if "js_analysis" not in endpoint_map[key].sources:
                        endpoint_map[key].sources.append("js_analysis")

            # Form endpoints
            for form in self.app_profile.forms:
                path = urlparse(form["action"]).path
                key = f"{form['method']}:{path}"
                if key not in endpoint_map:
                    params = [{"name": i["name"], "type": "form", "input_type": i.get("type", "text")}
                              for i in form.get("inputs", [])]
                    endpoint_map[key] = APISchemaEntry(
                        path=path, method=form["method"],
                        url=form["action"], parameters=params,
                        content_type="application/x-www-form-urlencoded",
                        sources=["form"],
                    )
                    if not form.get("has_csrf_token"):
                        endpoint_map[key].risk_indicators.append("missing_csrf_token")

        # Repo endpoints (may reveal hidden routes)
        if self.repo_profile:
            for ep in self.repo_profile.endpoints:
                key = f"{ep.method}:{ep.path}"
                if key not in endpoint_map:
                    url = urljoin(self.base_url, ep.path) if self.base_url else ep.path
                    endpoint_map[key] = APISchemaEntry(
                        path=ep.path, method=ep.method, url=url,
                        sources=["repo"],
                    )
                else:
                    if "repo" not in endpoint_map[key].sources:
                        endpoint_map[key].sources.append("repo")

            # Add risk indicators from repo analysis
            for db in self.repo_profile.db_queries:
                if db["risk"] in ("high", "critical"):
                    # Try to associate with an endpoint
                    for key, entry in endpoint_map.items():
                        entry.risk_indicators.append(f"unsafe_db_query:{db['type']}")
                        break  # Simple association for now

        # Calculate risk scores
        for key, entry in endpoint_map.items():
            entry.risk_score = self._calculate_risk(entry)
            # Ensure URL is set
            if not entry.url and self.base_url:
                entry.url = urljoin(self.base_url, entry.path)

        # Sort by risk score (highest first)
        schema.endpoints = sorted(endpoint_map.values(), key=lambda e: e.risk_score, reverse=True)

        # Identify high-value targets
        schema.high_value_targets = [
            e.path for e in schema.endpoints
            if e.risk_score >= 7.0 or any(r in str(e.risk_indicators) for r in
                                          ["sql", "auth", "admin", "upload", "delete"])
        ]

        return schema

    def _determine_auth_type(self) -> str:
        """Determine the primary authentication type."""
        if self.repo_profile and self.repo_profile.auth_mechanisms:
            # Prioritize: jwt > oauth > session > api_key > bearer
            types_found = {m["type"] for m in self.repo_profile.auth_mechanisms}
            for pref in ["jwt", "oauth", "session_based", "api_key", "bearer_token"]:
                if pref in types_found:
                    return pref
        return "unknown"

    def _calculate_risk(self, entry: APISchemaEntry) -> float:
        """Calculate risk score for an endpoint (0-10)."""
        score = 0.0

        # POST/PUT/DELETE are riskier than GET
        method_risk = {"POST": 3, "PUT": 3, "DELETE": 4, "PATCH": 2, "GET": 1}
        score += method_risk.get(entry.method, 1)

        # Parameters = attack surface
        score += min(3.0, len(entry.parameters) * 0.5)

        # Path-based risk indicators
        risky_paths = ["admin", "delete", "upload", "exec", "config", "debug", "api", "auth", "login"]
        for rp in risky_paths:
            if rp in entry.path.lower():
                score += 1.5

        # Risk indicators from analysis
        score += len(entry.risk_indicators) * 1.5

        # Confirmed by multiple sources = higher confidence
        if len(entry.sources) > 1:
            score += 1.0

        return min(10.0, score)
