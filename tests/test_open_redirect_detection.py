import asyncio
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.services.detectors import NativeDetectors
from app.services.request_engine import RequestEngine


class RedirectMockHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/redir":
            location = parse_qs(parsed.query).get("next", ["/"])[0]
            self.send_response(302)
            self.send_header("Location", location)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html><body>ok</body></html>")

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def test_open_redirect_detector_flags_redirecting_parameter() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectMockHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_port}/redir?next=https://example.test"

    async def run_test() -> list:
        engine = RequestEngine()
        detector = NativeDetectors(engine, enable_time_probes=False)
        try:
            return await detector.test_parameterized_endpoint(url, "next")
        finally:
            await engine.close()

    try:
        findings = asyncio.run(run_test())
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    titles = {finding.title for finding in findings}
    assert "Open Redirect" in titles
