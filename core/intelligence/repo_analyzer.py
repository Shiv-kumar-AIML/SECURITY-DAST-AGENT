"""
Repository Analyzer — extracts routes, DB queries, auth logic from source code.
Provides code-level context that live crawling cannot discover (hidden endpoints, raw SQL, etc.)
"""
import os
import re
import subprocess
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional

from ..models import EndpointInfo


@dataclass
class RepoProfile:
    """Profile extracted from source code analysis."""
    repo_path: str = ""
    framework: str = ""
    language: str = ""
    routes: list[dict] = field(default_factory=list)
    db_queries: list[dict] = field(default_factory=list)
    auth_mechanisms: list[dict] = field(default_factory=list)
    env_vars: list[str] = field(default_factory=list)
    secrets_found: list[dict] = field(default_factory=list)
    file_uploads: list[dict] = field(default_factory=list)
    endpoints: list[EndpointInfo] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


# Framework-specific route extraction patterns
ROUTE_PATTERNS = {
    "fastapi": {
        "language": "python",
        "patterns": [
            # @app.get("/path"), @router.post("/path")
            r'@(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*["\']([^"\']+)["\']',
            # APIRouter prefix
            r'APIRouter\s*\(.*?prefix\s*=\s*["\']([^"\']+)["\']',
        ],
        "indicators": ["fastapi", "FastAPI", "APIRouter"],
    },
    "flask": {
        "language": "python",
        "patterns": [
            r'@(?:app|bp|blueprint)\.(route|get|post|put|delete)\s*\(\s*["\']([^"\']+)["\']',
            r'Blueprint\s*\(.*?url_prefix\s*=\s*["\']([^"\']+)["\']',
        ],
        "indicators": ["flask", "Flask", "Blueprint"],
    },
    "django": {
        "language": "python",
        "patterns": [
            r'path\s*\(\s*["\']([^"\']+)["\']',
            r'url\s*\(\s*r?["\']([^"\']+)["\']',
            r're_path\s*\(\s*r?["\']([^"\']+)["\']',
        ],
        "indicators": ["django", "Django", "urlpatterns"],
    },
    "express": {
        "language": "javascript",
        "patterns": [
            r'(?:app|router)\.(get|post|put|delete|patch|all)\s*\(\s*["\']([^"\']+)["\']',
            r'Router\s*\(\s*\)',
        ],
        "indicators": ["express", "Express", "require('express')"],
    },
    "spring": {
        "language": "java",
        "patterns": [
            r'@(?:Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:value\s*=\s*)?["\']([^"\']+)["\']',
            r'@RestController',
        ],
        "indicators": ["@RestController", "@SpringBootApplication", "springframework"],
    },
}

# Patterns for detecting raw/unsafe database queries
DB_QUERY_PATTERNS = [
    # Raw SQL
    (r'(?:execute|cursor\.execute|db\.execute|query)\s*\(\s*f?["\'].*?(?:SELECT|INSERT|UPDATE|DELETE|DROP)',
     "raw_sql", "high"),
    # String formatting in queries
    (r'(?:execute|query)\s*\(.*?%s.*?\)', "parameterized_sql", "low"),
    (r'(?:execute|query)\s*\(.*?\.format\(', "format_string_sql", "high"),
    (r'(?:execute|query)\s*\(.*?\+\s*(?:request|req|params|body)', "concatenated_sql", "critical"),
    # ORM unsafe
    (r'\.raw\s*\(', "raw_orm_query", "medium"),
    (r'\.extra\s*\(.*?select\s*=', "extra_orm_query", "medium"),
    # NoSQL injection patterns
    (r'\$where.*?(?:request|req|params|body)', "nosql_injection", "high"),
    (r'\.find\s*\(\s*\{.*?(?:request|req|params)', "nosql_find_injection", "high"),
]

# Auth mechanism detection
AUTH_PATTERNS = [
    (r'jwt\.(?:sign|verify|decode)', "jwt", "JWT token handling"),
    (r'(?:bcrypt|argon2|scrypt|pbkdf2)', "password_hashing", "Password hashing"),
    (r'session\[.*?\]\s*=', "session_based", "Session-based auth"),
    (r'(?:OAuth|oauth|passport)', "oauth", "OAuth implementation"),
    (r'api[_-]?key', "api_key", "API key authentication"),
    (r'Bearer\s+', "bearer_token", "Bearer token auth"),
    (r'(?:login|authenticate|sign_in)', "login_flow", "Login flow detected"),
]

SECRET_PATTERNS = [
    (r'(?:password|passwd|secret|api_key|apikey|token|auth_token)\s*=\s*["\']([^"\']{8,})["\']',
     "hardcoded_secret"),
    (r'(?:AWS_ACCESS_KEY|aws_access_key)\s*=\s*["\']([A-Z0-9]{20})["\']', "aws_key"),
    (r'(?:PRIVATE_KEY|private_key)\s*=\s*["\']([^"\']+)["\']', "private_key"),
]


class RepoAnalyzer:
    """
    Analyzes source code repository to extract security-relevant context.
    Discovers: routes, DB queries, auth logic, secrets, file uploads.
    """

    def __init__(self, repo_path: str, base_url: str = ""):
        self.repo_path = Path(repo_path)
        self.base_url = base_url
        self.profile = RepoProfile(repo_path=repo_path)

    def analyze(self) -> RepoProfile:
        """Run the full repository analysis."""
        if not self.repo_path.exists():
            self.profile.errors.append(f"Repository path does not exist: {self.repo_path}")
            return self.profile

        # Detect framework
        self._detect_framework()

        # Extract routes
        self._extract_routes()

        # Find DB queries
        self._find_db_queries()

        # Detect auth mechanisms
        self._detect_auth()

        # Find hardcoded secrets
        self._find_secrets()

        # Find file upload handlers
        self._find_file_uploads()

        # Extract env vars
        self._extract_env_vars()

        return self.profile

    def _detect_framework(self):
        """Detect the web framework used in the project."""
        all_content = ""
        for ext in ("*.py", "*.js", "*.ts", "*.java", "*.go"):
            for fpath in self.repo_path.rglob(ext):
                if self._should_skip(fpath):
                    continue
                try:
                    content = fpath.read_text(errors="ignore")[:5000]
                    all_content += content + "\n"
                except Exception:
                    continue

        for framework, config in ROUTE_PATTERNS.items():
            for indicator in config["indicators"]:
                if indicator in all_content:
                    self.profile.framework = framework
                    self.profile.language = config["language"]
                    return

    def _extract_routes(self):
        """Extract API routes from source code."""
        if not self.profile.framework:
            return

        config = ROUTE_PATTERNS.get(self.profile.framework)
        if not config:
            return

        ext_map = {"python": "*.py", "javascript": "*.js", "java": "*.java"}
        glob_pattern = ext_map.get(config["language"], "*.py")

        for fpath in self.repo_path.rglob(glob_pattern):
            if self._should_skip(fpath):
                continue
            try:
                content = fpath.read_text(errors="ignore")
                for pattern in config["patterns"]:
                    matches = re.finditer(pattern, content, re.IGNORECASE)
                    for match in matches:
                        groups = match.groups()
                        if len(groups) >= 2:
                            method, path = groups[0].upper(), groups[1]
                        elif len(groups) == 1:
                            method, path = "GET", groups[0]
                        else:
                            continue

                        route = {
                            "path": path,
                            "method": method,
                            "file": str(fpath.relative_to(self.repo_path)),
                            "line": content[:match.start()].count("\n") + 1,
                        }
                        self.profile.routes.append(route)

                        # Also create an EndpointInfo
                        if self.base_url:
                            from urllib.parse import urljoin
                            full_url = urljoin(self.base_url, path)
                        else:
                            full_url = path

                        endpoint = EndpointInfo(
                            url=full_url,
                            path=path,
                            method=method,
                            source="repo",
                        )
                        self.profile.endpoints.append(endpoint)

            except Exception as e:
                self.profile.errors.append(f"Route extraction error [{fpath}]: {e}")

    def _find_db_queries(self):
        """Find potentially unsafe database queries."""
        for ext in ("*.py", "*.js", "*.ts", "*.java", "*.php"):
            for fpath in self.repo_path.rglob(ext):
                if self._should_skip(fpath):
                    continue
                try:
                    content = fpath.read_text(errors="ignore")
                    for pattern, query_type, risk in DB_QUERY_PATTERNS:
                        for match in re.finditer(pattern, content, re.IGNORECASE | re.DOTALL):
                            self.profile.db_queries.append({
                                "type": query_type,
                                "risk": risk,
                                "file": str(fpath.relative_to(self.repo_path)),
                                "line": content[:match.start()].count("\n") + 1,
                                "snippet": match.group()[:200],
                            })
                except Exception:
                    continue

    def _detect_auth(self):
        """Detect authentication mechanisms in the codebase."""
        for ext in ("*.py", "*.js", "*.ts", "*.java"):
            for fpath in self.repo_path.rglob(ext):
                if self._should_skip(fpath):
                    continue
                try:
                    content = fpath.read_text(errors="ignore")
                    for pattern, auth_type, description in AUTH_PATTERNS:
                        if re.search(pattern, content, re.IGNORECASE):
                            self.profile.auth_mechanisms.append({
                                "type": auth_type,
                                "description": description,
                                "file": str(fpath.relative_to(self.repo_path)),
                            })
                except Exception:
                    continue

    def _find_secrets(self):
        """Find hardcoded secrets and credentials."""
        for ext in ("*.py", "*.js", "*.ts", "*.java", "*.env", "*.yaml", "*.yml", "*.json", "*.cfg", "*.ini"):
            for fpath in self.repo_path.rglob(ext):
                if self._should_skip(fpath):
                    continue
                try:
                    content = fpath.read_text(errors="ignore")
                    for pattern, secret_type in SECRET_PATTERNS:
                        for match in re.finditer(pattern, content, re.IGNORECASE):
                            self.profile.secrets_found.append({
                                "type": secret_type,
                                "file": str(fpath.relative_to(self.repo_path)),
                                "line": content[:match.start()].count("\n") + 1,
                            })
                except Exception:
                    continue

    def _find_file_uploads(self):
        """Find file upload handlers (potential RCE vectors)."""
        upload_patterns = [
            (r'\.save\s*\(.*?request\.files', "flask_upload"),
            (r'UploadFile|upload_file|formidable', "generic_upload"),
            (r'multer|busboy', "express_upload"),
            (r'@FileField|FileUploadParser', "django_upload"),
            (r'multipart/form-data', "multipart_handler"),
        ]
        for ext in ("*.py", "*.js", "*.ts", "*.java"):
            for fpath in self.repo_path.rglob(ext):
                if self._should_skip(fpath):
                    continue
                try:
                    content = fpath.read_text(errors="ignore")
                    for pattern, upload_type in upload_patterns:
                        if re.search(pattern, content, re.IGNORECASE):
                            self.profile.file_uploads.append({
                                "type": upload_type,
                                "file": str(fpath.relative_to(self.repo_path)),
                            })
                except Exception:
                    continue

    def _extract_env_vars(self):
        """Extract environment variable names (for understanding config)."""
        env_file = self.repo_path / ".env.example"
        if not env_file.exists():
            env_file = self.repo_path / ".env.sample"
        if not env_file.exists():
            env_file = self.repo_path / ".env"

        if env_file.exists():
            try:
                content = env_file.read_text(errors="ignore")
                for line in content.splitlines():
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        var_name = line.split("=")[0].strip()
                        self.profile.env_vars.append(var_name)
            except Exception:
                pass

    def _should_skip(self, path: Path) -> bool:
        """Check if a file should be skipped."""
        skip_dirs = {
            "node_modules", ".git", "__pycache__", ".venv", "venv",
            "dist", "build", ".next", "vendor", ".tox",
        }
        parts = path.parts
        return any(d in parts for d in skip_dirs)


def clone_repo(repo_url: str, workspace_dir: str = "/tmp/dast_workspace") -> str:
    """Clone a git repository for analysis."""
    os.makedirs(workspace_dir, exist_ok=True)
    repo_name = repo_url.rstrip("/").split("/")[-1].replace(".git", "")
    target_path = os.path.join(workspace_dir, repo_name)

    if os.path.exists(target_path):
        # Pull latest
        subprocess.run(["git", "pull"], cwd=target_path, capture_output=True)
    else:
        subprocess.run(
            ["git", "clone", "--depth", "1", repo_url, target_path],
            capture_output=True, check=True,
        )

    return target_path
