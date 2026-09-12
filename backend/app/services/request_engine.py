import asyncio
from collections.abc import Mapping
from urllib.parse import urljoin, urlparse, urlunparse

import httpx

# Optional Playwright import for headless browser support
try:
    from playwright.async_api import async_playwright, Browser, Page
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False


class RequestEngine:
    def __init__(self, base_headers: Mapping[str, str] | None = None, timeout: float = 12.0, retries: int = 2, use_headless_fallback: bool = False) -> None:
        self._headers = {
            "User-Agent": "Astra-Scan/0.1 (+Standalone Product Track)",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
        if base_headers:
            self._headers.update(base_headers)
        self.timeout = timeout
        self.retries = retries
        self.use_headless_fallback = use_headless_fallback and PLAYWRIGHT_AVAILABLE
        self._client_follow: httpx.AsyncClient | None = None
        self._client_no_follow: httpx.AsyncClient | None = None
        self._browser: Browser | None = None
        self._playwright = None
        self._last_url: str | None = None
        self._auth_context: dict | None = None

    async def _ensure_browser(self) -> None:
        """Initialize headless browser if needed and available."""
        if not self.use_headless_fallback or self._browser:
            return

        if not PLAYWRIGHT_AVAILABLE:
            return

        self._playwright = await async_playwright().start()
        # Use Chromium for best compatibility
        self._browser = await self._playwright.chromium.launch(
            headless=True,
            args=[
                "--no-sandbox",
                "--disable-setuid-sandbox",
                "--disable-dev-shm-usage",
                "--accelerated-2d-canvas",
                "--no-first-run",
                "--no-zygote",
                "--single-process",  # For Docker compatibility
                "--disable-gpu"
            ]
        )

    async def request(self, method: str, url: str, **kwargs) -> httpx.Response:
        # Check if we should use headless browser
        use_headless = kwargs.pop("use_headless", False)
        if (use_headless and self.use_headless_fallback and
            method.upper() == "GET" and PLAYWRIGHT_AVAILABLE):
            return await self._get_with_headless(url, **kwargs)

        follow_redirects = kwargs.pop("follow_redirects", True)
        headers = dict(kwargs.pop("headers", {}) or {})
        if self._last_url and "Referer" not in headers:
            headers["Referer"] = self._last_url
        client = await self._ensure_client(follow_redirects=follow_redirects)
        request_url = url
        attempted_http_fallback = False
        for attempt in range(self.retries + 1):
            try:
                response = await client.request(method.upper(), request_url, headers=headers or None, **kwargs)
                self._last_url = str(response.url)
                return response
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                if not attempted_http_fallback and self._should_fallback_to_http(exc, request_url):
                    request_url = self._http_fallback_url(request_url)
                    attempted_http_fallback = True
                    continue
                if attempt >= self.retries:
                    raise
                await asyncio.sleep(0.35 * (attempt + 1))

    async def _get_with_headless(self, url: str, **kwargs) -> httpx.Response:
        """Fetch URL using headless browser."""
        await self._ensure_browser()
        if not self._browser:
            # Fallback to regular HTTPX if browser initialization failed
            return await self.get(url, **kwargs)

        # Create new page
        page = await self._browser.new_page()
        try:
            # Set timeout
            timeout = kwargs.get("timeout", self.timeout)
            await page.set_default_timeout(timeout * 1000)

            # Navigate to URL
            response = await page.goto(url)

            # Wait for network idle if needed
            if kwargs.get("wait_until") == "networkidle":
                await page.wait_for_load_state("networkidle")
            elif kwargs.get("wait_until") == "domcontentloaded":
                await page.wait_for_load_state("domcontentloaded")
            elif kwargs.get("wait_until") == "load":
                await page.wait_for_load_state("load")

            # Get response details
            status = response.status if response else 200
            headers = {}
            if response:
                headers = await response.all_headers()

            # Get page content
            text = await page.content()

            # Build response object compatible with httpx.Response
            # We'll create a minimal httpx.Response-like object
            class HeadlessResponse:
                def __init__(self, status_code: int, headers: dict, text: str, url: str):
                    self.status_code = status_code
                    self.headers = headers
                    self.text = text
                    self.url = url
                    # Mock elapsed time for compatibility
                    self.elapsed = type('MockElapsed', (), {'total_seconds': lambda self: 1.0})()

                def __getattr__(self, name):
                    # Delegate to httpx.Response for any missing attributes
                    # This maintains compatibility with existing code
                    raise AttributeError(f"'{self.__class__.__name__}' object has no attribute '{name}'")

            return HeadlessResponse(status, headers, text, str(response.url) if response else url)

        except Exception as e:
            # Fall back to regular HTTPX on any error
            return await self.get(url, **kwargs)
        finally:
            await page.close()

    async def get(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def close(self) -> None:
        if self._client_follow is not None:
            await self._client_follow.aclose()
            self._client_follow = None
        if self._client_no_follow is not None:
            await self._client_no_follow.aclose()
            self._client_no_follow = None

        if self._browser is not None:
            await self._browser.close()
            self._browser = None

        if self._playwright is not None:
            await self._playwright.stop()
            self._playwright = None

    async def apply_auth_context(self, target: str, auth_context: Mapping[str, object] | None) -> None:
        self._auth_context = dict(auth_context or {})
        if not self._auth_context:
            return
        client = await self._ensure_client(follow_redirects=True)
        cookies = self._auth_context.get("cookies") or {}
        if isinstance(cookies, Mapping):
            for key, value in cookies.items():
                client.cookies.set(str(key), str(value))
        headers = self._auth_context.get("headers") or {}
        if isinstance(headers, Mapping):
            for key, value in headers.items():
                self._headers[str(key)] = str(value)
            client.headers.update({str(key): str(value) for key, value in headers.items()})
        bearer = self._auth_context.get("bearer_token")
        if bearer:
            self._headers["Authorization"] = f"Bearer {bearer}"
            client.headers["Authorization"] = f"Bearer {bearer}"
        login_url = self._auth_context.get("login_url")
        username = self._auth_context.get("username")
        password = self._auth_context.get("password")
        if login_url and username is not None and password is not None:
            await self._bootstrap_login(target, str(login_url), str(username), str(password))

    async def _ensure_client(self, *, follow_redirects: bool) -> httpx.AsyncClient:
        if self._client_follow is None:
            self._client_follow = httpx.AsyncClient(
                timeout=self.timeout,
                follow_redirects=True,
                headers=self._headers,
                verify=True,
            )
        if self._client_no_follow is None:
            self._client_no_follow = httpx.AsyncClient(
                timeout=self.timeout,
                follow_redirects=False,
                headers=self._headers,
                verify=True,
            )
        if follow_redirects:
            if self._client_no_follow.cookies:
                self._client_follow.cookies.update(self._client_no_follow.cookies)
            return self._client_follow
        else:
            if self._client_follow.cookies:
                self._client_no_follow.cookies.update(self._client_follow.cookies)
            return self._client_no_follow

    async def _bootstrap_login(self, target: str, login_url: str, username: str, password: str) -> None:
        client = await self._ensure_client(follow_redirects=True)
        resolved_login = self.normalize(login_url, base=target)
        username_field = str((self._auth_context or {}).get("username_field") or "username")
        password_field = str((self._auth_context or {}).get("password_field") or "password")
        extra_fields = (self._auth_context or {}).get("extra_fields") or {}
        body = {username_field: username, password_field: password}
        if isinstance(extra_fields, Mapping):
            for key, value in extra_fields.items():
                body[str(key)] = str(value)
        response = await client.post(resolved_login, data=body)
        self._last_url = str(response.url)

    @staticmethod
    def _should_fallback_to_http(exc: Exception, url: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme.lower() != "https":
            return False
        text = str(exc).lower()
        markers = (
            "sslv3_alert_handshake_failure",
            "sslv3 alert handshake failure",
            "tlsv1 alert protocol version",
            "wrong version number",
            "handshake failure",
            "record layer failure",
            "certificate_verify_failed",
            "certificate verify failed",
            "hostname mismatch",
            "certificate is not valid for",
        )
        return any(marker in text for marker in markers)

    @staticmethod
    def _http_fallback_url(url: str) -> str:
        parsed = urlparse(url)
        return urlunparse(parsed._replace(scheme="http"))

    @staticmethod
    def normalize(url: str, base: str | None = None) -> str:
        raw = url.strip()
        if base:
            raw = urljoin(base, raw)
        parsed = urlparse(raw)
        if not parsed.scheme:
            raw = f"https://{raw}"
            parsed = urlparse(raw)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError(f"Unsupported target scheme: {parsed.scheme}")
        return raw
