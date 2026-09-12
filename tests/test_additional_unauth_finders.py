import asyncio
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.services.detectors import NativeDetectors
from app.services.request_engine import RequestEngine


class AdditionalFindersHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        if parsed.path == "/fetch":
            target = query.get("url", [""])[0]
            body = "<html><body>ok</body></html>"
            if "169.254.169.254" in target or "127.0.0.1" in target:
                body = "<html><body>instance-id meta-data</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))
            return
        if parsed.path == "/template":
            value = query.get("view", [""])[0]
            body = "<html><body>template</body></html>"
            if value in {"{{7*7}}", "${7*7}", "<%= 7*7 %>"}:
                body = "<html><body>49</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))
            return
        if parsed.path == "/hosted":
            host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "").lower()
            if "evil.example" in host:
                self.send_response(302)
                self.send_header("Location", "https://evil.example/reset")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>ok</body></html>")
            return
        if parsed.path == "/download":
            target = query.get("filename", [""])[0]
            body = "<html><body>download ok</body></html>"
            if "passwd" in target or "win.ini" in target or "php://filter" in target:
                body = "<html><body>root:x:0:0:system:/root:/bin/bash</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def test_ssrf_ssti_and_host_header_detectors() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), AdditionalFindersHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"

    async def run_test() -> set[str]:
        engine = RequestEngine()
        detector = NativeDetectors(engine, enable_time_probes=False)
        try:
            findings = []
            findings.extend(await detector.test_parameterized_endpoint(f"{base}/fetch?url=https://example.test", "url"))
            findings.extend(await detector.test_parameterized_endpoint(f"{base}/template?view=home", "view"))
            findings.extend(await detector.test_parameterized_endpoint(f"{base}/hosted?redirect=1", "redirect"))
            findings.extend(await detector.test_parameterized_endpoint(f"{base}/download?filename=report.txt", "filename"))
            return {finding.category for finding in findings}
        finally:
            await engine.close()

    try:
        categories = asyncio.run(run_test())
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert "ssrf" in categories
    assert "ssti" in categories
    assert "host-header-injection" in categories
    assert "path-traversal" in categories
