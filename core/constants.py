"""
DAST-Agent Constants — paths, defaults, CWE mappings, attack module registry.
"""
import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

# ═══════════════════════════════════════════════════
# Paths
# ═══════════════════════════════════════════════════
BASE_DIR = Path(__file__).resolve().parent.parent
SKILLS_DIR = BASE_DIR / "skills"
REPORTS_DIR = BASE_DIR / "reports"
WORKSPACE_DIR = BASE_DIR / "workspace"
SCAN_CACHE_DIR = BASE_DIR / ".scan_cache"

# ═══════════════════════════════════════════════════
# LLM Defaults
# ═══════════════════════════════════════════════════
DEFAULT_OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://localhost:11434")
DEFAULT_OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:latest")
DEFAULT_OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o")
DEFAULT_GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-pro")

# ═══════════════════════════════════════════════════
# Attack Module Registry
# ═══════════════════════════════════════════════════
ATTACK_MODULES = {
    "xss": {
        "name": "Cross-Site Scripting",
        "class": "core.attacks.xss.XSSAttack",
        "skill": "dast-xss-engine.md",
        "cwe": "CWE-79",
    },
    "sqli": {
        "name": "SQL Injection",
        "class": "core.attacks.sqli.SQLiAttack",
        "skill": "dast-sqli-engine.md",
        "cwe": "CWE-89",
    },
    "ssrf": {
        "name": "Server-Side Request Forgery",
        "class": "core.attacks.ssrf.SSRFAttack",
        "skill": "dast-ssrf-engine.md",
        "cwe": "CWE-918",
    },
    "idor": {
        "name": "Insecure Direct Object Reference",
        "class": "core.attacks.idor.IDORAttack",
        "skill": "dast-idor-engine.md",
        "cwe": "CWE-639",
    },
    "csrf": {
        "name": "Cross-Site Request Forgery",
        "class": "core.attacks.csrf.CSRFAttack",
        "skill": "dast-csrf-engine.md",
        "cwe": "CWE-352",
    },
    "auth_bypass": {
        "name": "Authentication Bypass",
        "class": "core.attacks.auth_bypass.AuthBypassAttack",
        "skill": "dast-auth-bypass-engine.md",
        "cwe": "CWE-287",
    },
    "security_headers": {
        "name": "Security Headers",
        "class": "core.attacks.security_headers.SecurityHeadersAttack",
        "skill": None,
        "cwe": "CWE-693",
    },
    "ssti": {
        "name": "Server-Side Template Injection",
        "class": "core.attacks.ssti.SSTIAttack",
        "skill": "dast-ssti-engine.md",
        "cwe": "CWE-1336",
    },
    "open_redirect": {
        "name": "Open Redirect",
        "class": "core.attacks.open_redirect.OpenRedirectAttack",
        "skill": "dast-redirect-engine.md",
        "cwe": "CWE-601",
    },
}

# ═══════════════════════════════════════════════════
# CWE Reference Mapping (DAST-focused)
# ═══════════════════════════════════════════════════
CWE_MAP = {
    "xss_reflected": {"id": "CWE-79", "name": "Reflected XSS", "owasp": "A03:2021 Injection"},
    "xss_stored": {"id": "CWE-79", "name": "Stored XSS", "owasp": "A03:2021 Injection"},
    "xss_dom": {"id": "CWE-79", "name": "DOM-based XSS", "owasp": "A03:2021 Injection"},
    "sql_injection": {"id": "CWE-89", "name": "SQL Injection", "owasp": "A03:2021 Injection"},
    "sql_injection_blind": {"id": "CWE-89", "name": "Blind SQL Injection", "owasp": "A03:2021 Injection"},
    "command_injection": {"id": "CWE-78", "name": "OS Command Injection", "owasp": "A03:2021 Injection"},
    "ssrf": {"id": "CWE-918", "name": "Server-Side Request Forgery", "owasp": "A10:2021 SSRF"},
    "idor": {"id": "CWE-639", "name": "Insecure Direct Object Reference", "owasp": "A01:2021 Broken Access Control"},
    "csrf": {"id": "CWE-352", "name": "Cross-Site Request Forgery", "owasp": "A01:2021 Broken Access Control"},
    "open_redirect": {"id": "CWE-601", "name": "Open Redirect", "owasp": "A01:2021 Broken Access Control"},
    "path_traversal": {"id": "CWE-22", "name": "Path Traversal", "owasp": "A01:2021 Broken Access Control"},
    "auth_bypass": {"id": "CWE-287", "name": "Authentication Bypass", "owasp": "A07:2021 Auth Failures"},
    "broken_auth": {"id": "CWE-287", "name": "Improper Authentication", "owasp": "A07:2021 Auth Failures"},
    "jwt_weak": {"id": "CWE-347", "name": "JWT Verification Failure", "owasp": "A02:2021 Crypto Failures"},
    "info_exposure": {"id": "CWE-209", "name": "Information Exposure via Error", "owasp": "A05:2021 Security Misconfig"},
    "insecure_cookie": {"id": "CWE-614", "name": "Insecure Cookie Flags", "owasp": "A05:2021 Security Misconfig"},
    "cors_misconfig": {"id": "CWE-942", "name": "CORS Misconfiguration", "owasp": "A05:2021 Security Misconfig"},
    "missing_headers": {"id": "CWE-693", "name": "Missing Security Headers", "owasp": "A05:2021 Security Misconfig"},
    "directory_listing": {"id": "CWE-548", "name": "Directory Listing", "owasp": "A05:2021 Security Misconfig"},
    "file_upload": {"id": "CWE-434", "name": "Unrestricted File Upload", "owasp": "A04:2021 Insecure Design"},
}

# ═══════════════════════════════════════════════════
# Severity Thresholds
# ═══════════════════════════════════════════════════
SEVERITY_THRESHOLDS = {
    "CRITICAL": {"min_cvss": 9.0, "color": "bright_red"},
    "HIGH": {"min_cvss": 7.0, "color": "red"},
    "MEDIUM": {"min_cvss": 4.0, "color": "yellow"},
    "LOW": {"min_cvss": 0.1, "color": "blue"},
    "INFO": {"min_cvss": 0.0, "color": "dim"},
}

# ═══════════════════════════════════════════════════
# Default Scan Settings
# ═══════════════════════════════════════════════════
DEFAULT_MAX_RPS = int(os.getenv("DEFAULT_MAX_RPS", "10"))
DEFAULT_SAFE_MODE = os.getenv("DEFAULT_SAFE_MODE", "true").lower() == "true"
DEFAULT_SCAN_TYPE = os.getenv("DEFAULT_SCAN_TYPE", "standard")
DEFAULT_SCAN_TIMEOUT = 300
DEFAULT_MAX_SCAN_DURATION = 1800

# Tech stack fingerprints (response header → technology)
TECH_FINGERPRINTS = {
    "x-powered-by": {
        "Express": "express",
        "PHP": "php",
        "ASP.NET": "aspnet",
        "Next.js": "nextjs",
    },
    "server": {
        "nginx": "nginx",
        "Apache": "apache",
        "gunicorn": "gunicorn",
        "uvicorn": "uvicorn",
        "Werkzeug": "flask",
    },
}

# User agent for scanning
SCANNER_USER_AGENT = "DAST-Agent/1.0 (Security Scanner)"

# Rate limit defaults per scan type
SCAN_TYPE_PROFILES = {
    "light": {"depth": 1, "max_rps": 5, "timeout": 60, "attack_intensity": "low"},
    "standard": {"depth": 3, "max_rps": 10, "timeout": 300, "attack_intensity": "medium"},
    "full": {"depth": 5, "max_rps": 20, "timeout": 600, "attack_intensity": "high"},
}
