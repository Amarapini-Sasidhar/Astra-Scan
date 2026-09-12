import asyncio
import html
import sys
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.services.detectors import NativeDetectors
from app.services.request_engine import RequestEngine
from app.services.response_analysis import classify_confidence, meaningful_change, reflected_unencoded


class EscapedReflectionHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/echo":
            self.send_response(404)
            self.end_headers()
            return
        value = parse_qs(parsed.query).get("q", [""])[0]
        body = f"<html><body>{html.escape(value)}</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def test_response_analysis_helpers() -> None:
    baseline = "<html><body>Hello world</body></html>"
    candidate = "<html><body>Hello brave new world</body></html>"

    assert meaningful_change(baseline, candidate)
    assert reflected_unencoded("<script>alert(1)</script>", "", "<script>alert(1)</script>")
    assert not reflected_unencoded("<script>alert(1)</script>", "", html.escape("<script>alert(1)</script>"))
    assert classify_confidence(changed=True, similarity_ratio=0.85) == "high"
    assert classify_confidence(changed=True, similarity_ratio=0.97) == "low"
    assert classify_confidence(changed=True, similarity_ratio=1.0, timing_delta_seconds=5.0) == "medium"


def test_xss_detector_suppresses_escaped_reflection() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), EscapedReflectionHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/echo?q=test"
        findings = asyncio.run(NativeDetectors(RequestEngine(), enable_time_probes=False)._test_xss(url, "q", ""))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert findings == []
