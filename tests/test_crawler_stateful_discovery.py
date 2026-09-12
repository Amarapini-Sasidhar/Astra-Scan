import sys
import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.services.crawler import SameDomainCrawler
from app.services.crawler import get_form_replay_url
from app.services.request_engine import RequestEngine


def test_get_form_replay_url_builds_parameterized_target() -> None:
    replay = get_form_replay_url(
        "https://example.test/search",
        [
            {"name": "query", "type": "search", "value": ""},
            {"name": "csrf", "type": "hidden", "value": "token-123"},
            {"name": "submit", "type": "submit", "value": "Go"},
        ],
    )

    assert replay is not None
    assert "query=astrascan" in replay
    assert "csrf=token-123" in replay
    assert "submit=" not in replay


def test_request_engine_rejects_unsupported_scheme() -> None:
    with pytest.raises(ValueError):
        RequestEngine.normalize("javascript:alert(1)")


class ScopeHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/app":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b'<html><body><a href="/app/page">in</a><a href="/outside">out</a></body></html>')
            return
        if self.path == "/app/page":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>inside</body></html>")
            return
        if self.path == "/outside":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>outside</body></html>")
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def test_crawler_respects_target_path_scope() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), ScopeHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"

    async def run_test() -> list[str]:
        engine = RequestEngine()
        crawler = SameDomainCrawler(engine, max_pages=10)
        crawler.scope_prefix = "/app"
        try:
            result = await crawler.crawl(f"{base}/app")
            return result.pages
        finally:
            await engine.close()

    try:
        pages = asyncio.run(run_test())
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert any(page.endswith("/app") for page in pages)
    assert any(page.endswith("/app/page") for page in pages)
    assert not any(page.endswith("/outside") for page in pages)


class JavaScriptDiscoveryHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(
                b'<html><body><script src="/static/app.js"></script>'
                b'<script>fetch("/api/search?q=demo")</script>'
                b'<script src="https://cdn.example.test/lib.js"></script></body></html>'
            )
            return
        if self.path == "/static/app.js":
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(b'axios.get("/api/users?id=1"); const ignored = "https://other.example.test/api/x";')
            return
        if self.path.startswith("/api/"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def test_crawler_inventories_same_origin_javascript_routes_and_assets() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), JavaScriptDiscoveryHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"

    async def run_test():
        engine = RequestEngine()
        crawler = SameDomainCrawler(engine, max_pages=10)
        try:
            return await crawler.crawl(base)
        finally:
            await engine.close()

    try:
        result = asyncio.run(run_test())
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    route_urls = {row["url"] for row in result.js_routes}
    asset_urls = {row["url"] for row in result.js_assets}
    parameterized_sources = {row["source"] for row in result.parameterized}

    assert f"{base}/static/app.js" in asset_urls
    assert f"{base}/api/search?q=demo" in route_urls
    assert f"{base}/api/users?id=1" in route_urls
    assert "https://cdn.example.test/lib.js" in asset_urls
    assert "javascript-inline" in parameterized_sources
    assert "javascript-asset" in parameterized_sources
