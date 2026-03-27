"""
Live Application Analyzer — crawls target app to discover endpoints, forms, parameters.
Uses httpx for fast async crawling with Playwright fallback for JS-heavy SPAs.
"""
import re
import time
import asyncio
from typing import Optional
from urllib.parse import urljoin, urlparse, parse_qs
from dataclasses import dataclass, field

import httpx
from bs4 import BeautifulSoup

from ..constants import SCANNER_USER_AGENT, TECH_FINGERPRINTS
from ..models import EndpointInfo


@dataclass
class AppProfile:
    """Profile of a live application discovered through crawling."""
    base_url: str
    endpoints: list[EndpointInfo] = field(default_factory=list)
    forms: list[dict] = field(default_factory=list)
    api_endpoints: list[dict] = field(default_factory=list)
    tech_stack: list[str] = field(default_factory=list)
    cookies: list[dict] = field(default_factory=list)
    security_headers: dict = field(default_factory=dict)
    robots_txt: list[str] = field(default_factory=list)
    sitemap_urls: list[str] = field(default_factory=list)
    js_files: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class AppAnalyzer:
    """
    Analyzes a live web application through active crawling.
    Discovers endpoints, forms, parameters, tech stack, and security posture.
    """

    def __init__(self, base_url: str, max_depth: int = 3, max_rps: int = 10,
                 headers: dict = None, auth_headers: dict = None, timeout: int = 30):
        self.base_url = base_url.rstrip("/")
        self.max_depth = max_depth
        self.max_rps = max_rps
        self.timeout = timeout
        self.headers = {
            "User-Agent": SCANNER_USER_AGENT,
            **(headers or {}),
            **(auth_headers or {}),
        }
        self.visited: set[str] = set()
        self.endpoints: list[EndpointInfo] = []
        self.forms: list[dict] = []
        self.api_endpoints: list[dict] = []
        self.tech_stack: list[str] = []
        self.js_files: list[str] = []
        self._delay = 1.0 / max_rps if max_rps > 0 else 0.1

    async def analyze(self) -> AppProfile:
        """Run the full application analysis."""
        profile = AppProfile(base_url=self.base_url)

        async with httpx.AsyncClient(
            headers=self.headers,
            timeout=self.timeout,
            follow_redirects=True,
            verify=False,
        ) as client:
            # Phase 1: Fingerprint + robots.txt + sitemap
            await self._fingerprint(client, profile)
            await self._fetch_robots(client, profile)
            await self._fetch_sitemap(client, profile)

            # Phase 2: Crawl the application
            await self._crawl(client, self.base_url, depth=0, profile=profile)

            # Phase 3: Analyze discovered JS files for API endpoints
            await self._analyze_js_files(client, profile)

        profile.endpoints = self.endpoints
        profile.forms = self.forms
        profile.api_endpoints = self.api_endpoints
        profile.tech_stack = list(set(self.tech_stack))
        profile.js_files = self.js_files

        return profile

    def analyze_sync(self) -> AppProfile:
        """Synchronous wrapper for analyze()."""
        return asyncio.run(self.analyze())

    async def _fingerprint(self, client: httpx.AsyncClient, profile: AppProfile):
        """Fingerprint the target technology stack from response headers."""
        try:
            resp = await client.get(self.base_url)
            headers = dict(resp.headers)

            # Detect tech from headers
            for header_name, tech_map in TECH_FINGERPRINTS.items():
                value = headers.get(header_name, "")
                for pattern, tech in tech_map.items():
                    if pattern.lower() in value.lower():
                        self.tech_stack.append(tech)

            # Security headers check
            security_headers = {
                "x-frame-options": headers.get("x-frame-options", ""),
                "x-content-type-options": headers.get("x-content-type-options", ""),
                "x-xss-protection": headers.get("x-xss-protection", ""),
                "strict-transport-security": headers.get("strict-transport-security", ""),
                "content-security-policy": headers.get("content-security-policy", ""),
                "referrer-policy": headers.get("referrer-policy", ""),
                "permissions-policy": headers.get("permissions-policy", ""),
            }
            profile.security_headers = {k: v for k, v in security_headers.items() if v}

            # Detect framework from HTML content
            body = resp.text
            if "react" in body.lower() or "__NEXT_DATA__" in body:
                self.tech_stack.append("react")
            if "__nuxt" in body or "nuxt" in body.lower():
                self.tech_stack.append("nuxt")
            if "angular" in body.lower() or "ng-app" in body:
                self.tech_stack.append("angular")
            if "vue" in body.lower() or "__vue__" in body:
                self.tech_stack.append("vue")

            # Cookie analysis
            for cookie_header in resp.headers.get_list("set-cookie"):
                cookie_info = {
                    "raw": cookie_header,
                    "httponly": "httponly" in cookie_header.lower(),
                    "secure": "secure" in cookie_header.lower(),
                    "samesite": "samesite" in cookie_header.lower(),
                }
                profile.cookies.append(cookie_info)

        except Exception as e:
            profile.errors.append(f"Fingerprint failed: {e}")

    async def _fetch_robots(self, client: httpx.AsyncClient, profile: AppProfile):
        """Fetch and parse robots.txt for hidden paths."""
        try:
            resp = await client.get(f"{self.base_url}/robots.txt")
            if resp.status_code == 200:
                for line in resp.text.splitlines():
                    line = line.strip()
                    if line.startswith(("Disallow:", "Allow:")):
                        path = line.split(":", 1)[1].strip()
                        if path and path != "/":
                            profile.robots_txt.append(path)
        except Exception:
            pass

    async def _fetch_sitemap(self, client: httpx.AsyncClient, profile: AppProfile):
        """Fetch sitemap.xml for URL discovery."""
        try:
            resp = await client.get(f"{self.base_url}/sitemap.xml")
            if resp.status_code == 200 and "xml" in resp.headers.get("content-type", ""):
                urls = re.findall(r"<loc>(.*?)</loc>", resp.text)
                profile.sitemap_urls = urls[:100]  # Cap at 100
        except Exception:
            pass

    async def _crawl(self, client: httpx.AsyncClient, url: str, depth: int, profile: AppProfile):
        """Recursively crawl the application up to max_depth."""
        if depth > self.max_depth:
            return
        if url in self.visited:
            return
        if not url.startswith(self.base_url):
            return
        if len(self.visited) > 500:  # Safety cap
            return

        self.visited.add(url)

        try:
            await asyncio.sleep(self._delay)  # Rate limiting
            resp = await client.get(url)

            # Record as endpoint (skip static assets)
            parsed = urlparse(url)
            _STATIC_EXT = (
                ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg",
                ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf",
                ".mp4", ".mp3", ".pdf", ".zip", ".map",
            )
            if any(parsed.path.lower().endswith(ext) for ext in _STATIC_EXT):
                return

            params = []
            for key, values in parse_qs(parsed.query).items():
                params.append({"name": key, "value": values[0] if values else "", "type": "query"})

            endpoint = EndpointInfo(
                url=url,
                path=parsed.path or "/",
                method="GET",
                parameters=params,
                content_type=resp.headers.get("content-type", ""),
                source="crawl",
            )
            self.endpoints.append(endpoint)

            # Parse HTML
            if "text/html" in resp.headers.get("content-type", ""):
                soup = BeautifulSoup(resp.text, "lxml")

                # Extract forms
                for form in soup.find_all("form"):
                    form_info = self._extract_form(form, url)
                    if form_info:
                        self.forms.append(form_info)

                # Extract links for further crawling
                links = set()
                for tag in soup.find_all(["a", "link"], href=True):
                    href = tag["href"]
                    full_url = urljoin(url, href)
                    if full_url.startswith(self.base_url):
                        links.add(full_url.split("#")[0].split("?")[0])  # Clean URL

                # Extract JS files
                for script in soup.find_all("script", src=True):
                    js_url = urljoin(url, script["src"])
                    if js_url not in self.js_files:
                        self.js_files.append(js_url)

                # Recurse into discovered links
                for link in links:
                    await self._crawl(client, link, depth + 1, profile)

        except Exception as e:
            profile.errors.append(f"Crawl error [{url}]: {e}")

    def _extract_form(self, form, page_url: str) -> dict:
        """Extract form details including action, method, and inputs."""
        action = form.get("action", "")
        method = form.get("method", "GET").upper()
        full_action = urljoin(page_url, action) if action else page_url

        inputs = []
        for inp in form.find_all(["input", "textarea", "select"]):
            input_info = {
                "name": inp.get("name", ""),
                "type": inp.get("type", "text"),
                "value": inp.get("value", ""),
                "required": inp.has_attr("required"),
            }
            if input_info["name"]:
                inputs.append(input_info)

        if not inputs:
            return {}

        # Also record as endpoint
        form_endpoint = EndpointInfo(
            url=full_action,
            path=urlparse(full_action).path,
            method=method,
            parameters=[{"name": i["name"], "type": "form", "input_type": i["type"]} for i in inputs],
            content_type="application/x-www-form-urlencoded",
            source="form",
        )
        self.endpoints.append(form_endpoint)

        return {
            "action": full_action,
            "method": method,
            "inputs": inputs,
            "page_url": page_url,
            "has_csrf_token": any(
                i["name"].lower() in ("csrf", "csrftoken", "_csrf", "csrf_token", "xsrf", "_token")
                for i in inputs
            ),
        }

    async def _analyze_js_files(self, client: httpx.AsyncClient, profile: AppProfile):
        """Parse JS files to discover API endpoints and secrets."""
        api_patterns = [
            r'["\'](/api/[a-zA-Z0-9_/\-\.]+)["\']',
            r'["\'](/v[0-9]+/[a-zA-Z0-9_/\-\.]+)["\']',
            r'fetch\s*\(\s*["\']([^"\']+)["\']',
            r'axios\.[a-z]+\s*\(\s*["\']([^"\']+)["\']',
            r'\.ajax\s*\(\s*\{[^}]*url\s*:\s*["\']([^"\']+)["\']',
            r'XMLHttpRequest.*open\s*\(\s*["\'][A-Z]+["\']\s*,\s*["\']([^"\']+)["\']',
        ]

        for js_url in self.js_files[:20]:  # Cap JS analysis
            try:
                await asyncio.sleep(self._delay)
                resp = await client.get(js_url)
                if resp.status_code != 200:
                    continue

                content = resp.text
                for pattern in api_patterns:
                    matches = re.findall(pattern, content)
                    for match in matches:
                        if match.startswith("/"):
                            full_url = urljoin(self.base_url, match)
                        elif match.startswith("http"):
                            full_url = match
                        else:
                            continue

                        api_info = {
                            "url": full_url,
                            "path": urlparse(full_url).path,
                            "discovered_in": js_url,
                            "source": "js_analysis",
                        }
                        if api_info not in self.api_endpoints:
                            self.api_endpoints.append(api_info)

            except Exception:
                continue
