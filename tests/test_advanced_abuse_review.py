import asyncio
import base64
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.services.advanced_abuse_review import AdvancedAbuseReviewEngine
from app.services.crawler import CrawlerResult, DiscoveredForm
from app.services.request_engine import RequestEngine


def jwt_token(header: dict, payload: dict) -> str:
    def enc(value: dict) -> str:
        raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{enc(header)}.{enc(payload)}.signature"


class AdvancedAbuseHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/websocket"):
            if self.headers.get("Upgrade", "").lower() == "websocket":
                self.send_response(101)
                self.send_header("Upgrade", "websocket")
                self.end_headers()
                return

        if self.path.startswith("/cache"):
            host = self.headers.get("X-Forwarded-Host", "")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Cache-Control", "public, max-age=60")
            self.end_headers()
            self.wfile.write(f"<html>{host}</html>".encode("utf-8"))
            return

        if self.path.startswith("/admin"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html>admin console</html>")
            return

        token = jwt_token({"alg": "none", "typ": "JWT"}, {"sub": "123"})
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(f"<html>{token}</html>".encode("utf-8"))

    def do_POST(self) -> None:  # noqa: N802
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8", "ignore")
        if self.path.startswith("/graphql"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if "__schema" in body:
                self.wfile.write(b'{"data":{"__schema":{"queryType":{"name":"Query"}}}}')
            else:
                self.wfile.write(b'{"data":{"__typename":"Query"}}')
            return

        if self.path.startswith("/xml"):
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.end_headers()
            self.wfile.write(b"<astra>astrascan-entity</astra>")
            return

        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def test_advanced_abuse_review_engine_flags_safe_posture_indicators() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), AdvancedAbuseHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"

    async def run_test() -> tuple[set[str], dict]:
        engine = RequestEngine()
        review = AdvancedAbuseReviewEngine(engine)
        crawl = CrawlerResult(
            pages=[f"{base}/", f"{base}/admin", f"{base}/xml", f"{base}/api/users"],
            parameterized=[{"url": f"{base}/fetch?url=https://example.test", "parameters": ["url"]}, {"url": f"{base}/api/export.json?limit=5", "parameters": ["limit"]}],
            forms=[
                DiscoveredForm(
                    method="POST",
                    action=f"{base}/upload",
                    enctype="multipart/form-data",
                    fields=[{"name": "file", "type": "file", "value": ""}],
                )
            ],
            js_routes=[{"url": f"{base}/api/metrics", "source": "javascript-asset"}],
        )
        try:
            findings, summary = await review.review(f"{base}/cache", crawl)
            return {finding.category for finding in findings}, summary
        finally:
            await engine.close()

    try:
        categories, summary = asyncio.run(run_test())
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert "graphql-abuse-posture" in categories
    assert "websocket-abuse-posture" in categories
    assert "cache-poisoning-posture" in categories
    assert "jwt-abuse-posture" in categories
    assert "xxe-posture" in categories
    assert "ssrf-chain-posture" in categories
    assert "auth-boundary-posture" in categories
    assert "upload-abuse-posture" in categories
    assert "api-security" in categories
    assert summary["advanced_findings"] >= 9
    assert summary["api_route_candidates"] >= 2
