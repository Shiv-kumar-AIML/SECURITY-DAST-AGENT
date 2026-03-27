"""
Browser Crawler — Playwright-based JS-rendering crawler for SPAs.
Discovers forms, endpoints, and API calls that raw HTML crawling cannot see.
"""
import re
import asyncio
import logging
from typing import Optional
from urllib.parse import urljoin, urlparse
from dataclasses import dataclass, field

from ..models import EndpointInfo


@dataclass
class DiscoveredForm:
    """A form found in the rendered DOM."""
    url: str  # page URL where form was found
    action: str  # form action URL
    method: str  # GET or POST
    fields: list[dict] = field(default_factory=list)  # {name, type, required, placeholder}
    is_login: bool = False  # detected as login form
    has_csrf: bool = False


@dataclass
class BrowserCrawlResult:
    """Results from Playwright-based crawling."""
    endpoints: list[EndpointInfo] = field(default_factory=list)
    forms: list[DiscoveredForm] = field(default_factory=list)
    api_calls: list[dict] = field(default_factory=list)  # XHR/fetch calls captured
    login_forms: list[DiscoveredForm] = field(default_factory=list)
    cookies: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


_STATIC_EXT = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".pdf", ".zip", ".map",
)

_LOGIN_FIELD_NAMES = {
    "username", "user", "email", "login", "user_name", "user_email",
    "signin_email", "signin_username", "log", "usr",
}
_PASSWORD_FIELD_NAMES = {"password", "pass", "pwd", "passwd", "user_password"}


class BrowserCrawler:
    """
    Playwright-based crawler that renders JavaScript and discovers
    forms, endpoints, and API calls from the live DOM and network traffic.
    """

    def __init__(self, base_url: str, max_pages: int = 50,
                 timeout: int = 15000, headers: dict = None):
        self.base_url = base_url.rstrip("/")
        self.max_pages = max_pages
        self.timeout = timeout
        self.headers = headers or {}
        self.visited: set[str] = set()
        self._api_calls: list[dict] = []
        self._form_endpoints: list = []

    async def crawl(self) -> BrowserCrawlResult:
        """Run browser-based crawl. Returns discovered forms, endpoints, API calls."""
        from playwright.async_api import async_playwright

        result = BrowserCrawlResult()

        try:
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                context = await browser.new_context(
                    user_agent="DAST-Agent/1.0 (Security Scanner)",
                    extra_http_headers=self.headers,
                    ignore_https_errors=True,
                )
                page = await context.new_page()

                # Capture network API calls
                page.on("request", lambda req: self._capture_request(req))

                # Crawl starting from base URL
                await self._crawl_page(page, self.base_url, result)

                # Get cookies
                cookies = await context.cookies()
                result.cookies = [{"name": c["name"], "domain": c["domain"],
                                   "secure": c.get("secure", False),
                                   "httpOnly": c.get("httpOnly", False)}
                                  for c in cookies]

                result.api_calls = self._api_calls

                # Separate login forms
                result.login_forms = [f for f in result.forms if f.is_login]

                await browser.close()

        except Exception as e:
            result.errors.append(f"Browser crawl failed: {e}")
            logging.warning(f"Browser crawl error: {e}")

        return result

    def crawl_sync(self) -> BrowserCrawlResult:
        """Synchronous wrapper."""
        return asyncio.run(self.crawl())

    async def _crawl_page(self, page, url: str, result: BrowserCrawlResult):
        """Visit a single page, extract forms and links, then recurse."""
        if url in self.visited:
            return
        if len(self.visited) >= self.max_pages:
            return
        if not url.startswith(self.base_url):
            return

        # Skip static assets
        parsed = urlparse(url)
        if any(parsed.path.lower().endswith(ext) for ext in _STATIC_EXT):
            return

        self.visited.add(url)

        try:
            response = await page.goto(url, wait_until="networkidle", timeout=self.timeout)
            if not response:
                return

            status = response.status

            # Record endpoint
            result.endpoints.append(EndpointInfo(
                url=url,
                path=parsed.path or "/",
                method="GET",
                content_type=response.headers.get("content-type", ""),
                source="browser_crawl",
            ))

            # Wait for dynamic SPA elements to render (Streamlit/React load async)
            try:
                await page.wait_for_selector(
                    'input[type="password"], [data-testid="stForm"], form',
                    timeout=8000,
                )
                # Give extra time for all form fields to attach
                await page.wait_for_timeout(1000)
            except Exception:
                pass  # No form elements found — that's OK

            # Extract forms from rendered DOM
            forms = await self._extract_forms(page, url)
            result.forms.extend(forms)

            # Extract links for further crawling
            links = await page.evaluate("""() => {
                const links = new Set();
                document.querySelectorAll('a[href], link[href]').forEach(el => {
                    const href = el.getAttribute('href');
                    if (href && !href.startsWith('#') && !href.startsWith('javascript:')) {
                        try {
                            links.add(new URL(href, window.location.origin).href);
                        } catch(e) {}
                    }
                });
                return Array.from(links);
            }""")

            # Also extract button/onclick navigation
            nav_urls = await page.evaluate("""() => {
                const urls = new Set();
                document.querySelectorAll('[onclick], [data-href], [data-url]').forEach(el => {
                    const val = el.getAttribute('onclick') ||
                                el.getAttribute('data-href') ||
                                el.getAttribute('data-url') || '';
                    const match = val.match(/['"](\\/[^'"]+)['"]/);
                    if (match) {
                        try { urls.add(new URL(match[1], window.location.origin).href); }
                        catch(e) {}
                    }
                });
                return Array.from(urls);
            }""")

            all_links = set(links + nav_urls)

            # Recurse into discovered links (same domain only)
            for link in all_links:
                clean = link.split("#")[0].split("?")[0]
                if clean.startswith(self.base_url) and clean not in self.visited:
                    await self._crawl_page(page, clean, result)

        except Exception as e:
            result.errors.append(f"Page error [{url}]: {str(e)[:100]}")

    async def _extract_forms(self, page, page_url: str) -> list[DiscoveredForm]:
        """Extract all forms from the rendered DOM — supports standard HTML and Streamlit."""
        forms_data = await page.evaluate("""() => {
            const forms = [];

            // === Strategy 1: Standard <form> tags ===
            document.querySelectorAll('form').forEach(form => {
                const fields = [];
                form.querySelectorAll('input, textarea, select').forEach(inp => {
                    fields.push({
                        name: inp.name || inp.id || inp.getAttribute('aria-label') || '',
                        type: inp.type || 'text',
                        required: inp.required || false,
                        placeholder: inp.placeholder || '',
                        tag: inp.tagName.toLowerCase(),
                    });
                });
                forms.push({
                    action: form.action || '',
                    method: (form.method || 'GET').toUpperCase(),
                    fields: fields,
                    id: form.id || '',
                });
            });

            // === Strategy 2: Streamlit data-testid="stForm" containers ===
            document.querySelectorAll('[data-testid="stForm"]').forEach(container => {
                const fields = [];
                container.querySelectorAll('input, textarea, select').forEach(inp => {
                    fields.push({
                        name: inp.name || inp.id || inp.getAttribute('aria-label') || '',
                        type: inp.type || 'text',
                        required: inp.required || false,
                        placeholder: inp.placeholder || inp.getAttribute('aria-label') || '',
                        tag: inp.tagName.toLowerCase(),
                    });
                });
                if (fields.length > 0) {
                    forms.push({
                        action: window.location.href,
                        method: 'POST',
                        fields: fields,
                        id: '__streamlit_form',
                    });
                }
            });

            // === Strategy 3: Standalone password inputs (no form/stForm) ===
            if (forms.length === 0) {
                const pwInputs = document.querySelectorAll('input[type="password"]');
                if (pwInputs.length > 0) {
                    // Walk up to find the nearest container with related inputs
                    const container = pwInputs[0].closest(
                        '[data-testid], div[class*="form"], div[class*="login"], ' +
                        'div[class*="auth"], section, main'
                    ) || document.body;
                    const fields = [];
                    container.querySelectorAll('input, textarea').forEach(inp => {
                        fields.push({
                            name: inp.name || inp.id || inp.getAttribute('aria-label') || '',
                            type: inp.type || 'text',
                            required: inp.required || false,
                            placeholder: inp.placeholder || inp.getAttribute('aria-label') || '',
                            tag: inp.tagName.toLowerCase(),
                        });
                    });
                    if (fields.length > 0) {
                        forms.push({
                            action: window.location.href,
                            method: 'POST',
                            fields: fields,
                            id: '__detected_login',
                        });
                    }
                }
            }

            return forms;
        }""")

        discovered = []
        for fd in forms_data:
            fields = [f for f in fd["fields"] if f["name"]]  # only named fields
            if not fields:
                continue

            action = fd["action"] or page_url
            if not action.startswith("http"):
                action = urljoin(page_url, action)

            # Detect login form
            field_names = {f["name"].lower() for f in fields}
            field_types = {f["type"].lower() for f in fields}
            # Also check aria-label values for username/password keywords
            field_labels = {f.get("placeholder", "").lower() for f in fields}
            is_login = (
                "password" in field_types and (
                    bool(field_names & (_LOGIN_FIELD_NAMES | {"email"})) or
                    bool(field_labels & {"username", "password", "email", "login"})
                )
            )

            # Detect CSRF token
            csrf_names = {"csrf", "csrftoken", "_csrf", "csrf_token", "xsrf", "_token", "csrfmiddlewaretoken"}
            has_csrf = bool(field_names & csrf_names)

            form = DiscoveredForm(
                url=page_url,
                action=action,
                method=fd["method"],
                fields=fields,
                is_login=is_login,
                has_csrf=has_csrf,
            )
            discovered.append(form)

            # Also add as endpoint for attack testing
            params = [{"name": f["name"], "type": "form", "input_type": f["type"]}
                      for f in fields if f["name"]]
            endpoint = EndpointInfo(
                url=action,
                path=urlparse(action).path,
                method=fd["method"],
                parameters=params,
                content_type="application/x-www-form-urlencoded",
                source="browser_form",
            )
            # Avoid duplicate
            if not any(e.url == endpoint.url and e.method == endpoint.method
                       for e in self._form_endpoints):
                self._form_endpoints.append(endpoint)

        return discovered

    def _capture_request(self, request):
        """Capture XHR/fetch API calls from network traffic + POST body params."""
        if request.resource_type in ("xhr", "fetch"):
            parsed = urlparse(request.url)
            if any(parsed.path.lower().endswith(ext) for ext in _STATIC_EXT):
                return

            # Extract parameters from POST body
            params = []
            try:
                post_data = request.post_data
                if post_data:
                    import json as _json
                    try:
                        body = _json.loads(post_data)
                        if isinstance(body, dict):
                            params = [{"name": k, "type": "json", "input_type": "text"}
                                      for k in body.keys()]
                    except (ValueError, TypeError):
                        # Form-urlencoded: key=val&key2=val2
                        from urllib.parse import parse_qs
                        qs = parse_qs(post_data)
                        params = [{"name": k, "type": "form", "input_type": "text"}
                                  for k in qs.keys()]
            except Exception:
                pass

            # Also extract query string params from GET requests
            if parsed.query:
                from urllib.parse import parse_qs
                qs = parse_qs(parsed.query)
                for k in qs.keys():
                    if not any(p["name"] == k for p in params):
                        params.append({"name": k, "type": "query", "input_type": "text"})

            self._api_calls.append({
                "url": request.url,
                "method": request.method,
                "resource_type": request.resource_type,
                "path": parsed.path,
                "parameters": params,
            })




async def browser_login(base_url: str, form: DiscoveredForm,
                        username: str, password: str,
                        headers: dict = None) -> dict:
    """
    Use Playwright to fill a login form, submit it, and capture
    the authenticated session (cookies + any auth headers).

    Returns dict with 'cookies', 'headers', 'success'.
    """
    from playwright.async_api import async_playwright

    result = {"cookies": {}, "headers": {}, "success": False}

    try:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            context = await browser.new_context(
                user_agent="DAST-Agent/1.0 (Security Scanner)",
                extra_http_headers=headers or {},
                ignore_https_errors=True,
            )
            page = await context.new_page()

            # Navigate to the page with the login form
            await page.goto(form.url, wait_until="networkidle", timeout=15000)

            # Wait for Streamlit/SPA form elements to render
            try:
                await page.wait_for_selector(
                    'input[type="password"], [data-testid="stForm"], form',
                    timeout=8000,
                )
                await page.wait_for_timeout(1000)
            except Exception:
                pass

            # Find username and password field names/labels from form data
            # Check BOTH name AND placeholder (which holds aria-label for Streamlit)
            username_field = None
            username_label = None
            for f in form.fields:
                fname = f["name"].lower()
                fplaceholder = f.get("placeholder", "").lower()
                if (fname in _LOGIN_FIELD_NAMES or f["type"] == "email"
                        or fname in ("username", "email")
                        or fplaceholder in ("username", "email", "user", "login")):
                    username_field = f["name"]
                    username_label = f.get("placeholder", "") or f["name"]
                    break

            password_field = None
            password_label = None
            for f in form.fields:
                fname = f["name"].lower()
                fplaceholder = f.get("placeholder", "").lower()
                if (fname in _PASSWORD_FIELD_NAMES or f["type"] == "password"
                        or fname == "password" or fplaceholder == "password"):
                    password_field = f["name"]
                    password_label = f.get("placeholder", "") or f["name"]
                    break

            if username_field and password_field:
                # Fill username — try multiple selector strategies
                filled_user = False
                for selector in [
                    f'[name="{username_field}"]',
                    f'[aria-label="{username_label}"]',
                    f'[id="{username_field}"]',
                    'input[type="text"]',
                    'input[type="email"]',
                ]:
                    try:
                        await page.fill(selector, username)
                        filled_user = True
                        break
                    except Exception:
                        continue

                # Fill password — try multiple selector strategies
                filled_pass = False
                for selector in [
                    f'[name="{password_field}"]',
                    f'[aria-label="{password_label}"]',
                    f'[id="{password_field}"]',
                    'input[type="password"]',
                ]:
                    try:
                        await page.fill(selector, password)
                        filled_pass = True
                        break
                    except Exception:
                        continue

                if not filled_user or not filled_pass:
                    await browser.close()
                    return result

                # Capture page content before submit for comparison
                pre_content = await page.content()

                # Submit — try multiple strategies including Streamlit
                submitted = False
                for selector in [
                    '[data-testid="stBaseButton-secondaryFormSubmit"]',  # Streamlit
                    '[data-testid="stFormSubmitButton"] button',  # Streamlit alt
                    'button[type="submit"]',
                    'input[type="submit"]',
                    'button:has-text("Login")',
                    'button:has-text("Sign in")',
                    'button:has-text("Log in")',
                    'button:has-text("Submit")',
                ]:
                    try:
                        btn = await page.query_selector(selector)
                        if btn:
                            await btn.click()
                            submitted = True
                            break
                    except Exception:
                        continue
                if not submitted:
                    await page.keyboard.press("Enter")

                # Wait for response
                try:
                    await page.wait_for_load_state("networkidle", timeout=10000)
                except Exception:
                    await asyncio.sleep(3)

                # Check for successful login:
                # 1. URL changed (redirect to dashboard)
                current_url = page.url
                if current_url != form.url:
                    result["success"] = True

                # 2. Page content changed (SPA: same URL but different content)
                post_content = await page.content()
                if post_content != pre_content and len(post_content) > 200:
                    # Check if password field is gone (indicates login succeeded)
                    has_pw = await page.query_selector('input[type="password"]')
                    if not has_pw:
                        result["success"] = True

                # Capture cookies
                cookies = await context.cookies()
                for c in cookies:
                    result["cookies"][c["name"]] = c["value"]

                # Check for auth tokens in localStorage/sessionStorage
                storage_token = await page.evaluate("""() => {
                    const keys = ['token', 'auth_token', 'access_token', 'jwt',
                                  'session', 'Bearer', 'authorization'];
                    for (const key of keys) {
                        const val = localStorage.getItem(key) || sessionStorage.getItem(key);
                        if (val) return {key, val};
                    }
                    return null;
                }""")
                if storage_token:
                    result["headers"]["Authorization"] = f"Bearer {storage_token['val']}"
                    result["success"] = True

                # If we have session cookies, that's also a success
                if result["cookies"]:
                    result["success"] = True

            await browser.close()

    except Exception as e:
        logging.warning(f"Browser login failed: {e}")

    return result


def browser_login_sync(base_url: str, form: DiscoveredForm,
                       username: str, password: str,
                       headers: dict = None) -> dict:
    """Synchronous wrapper for browser_login."""
    return asyncio.run(browser_login(base_url, form, username, password, headers))
