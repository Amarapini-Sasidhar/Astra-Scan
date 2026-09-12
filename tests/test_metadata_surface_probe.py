import asyncio
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.services.passive_rules import PassiveRuleEngine
from app.services.request_engine import RequestEngine
from app.services.surface_probe_engine import SurfaceProbeEngine


class MetadataSurfaceHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/.git/HEAD":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ref: refs/heads/main\n")
            return
        if self.path == "/openapi.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"openapi":"3.1.0","paths":{"/v1/users":{}}}')
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def test_surface_probe_flags_sensitive_metadata_files() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), MetadataSurfaceHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    target = f"http://127.0.0.1:{server.server_port}/"

    async def run_test() -> tuple[set[str], set[str]]:
        engine = RequestEngine()
        prober = SurfaceProbeEngine(engine, PassiveRuleEngine())
        try:
            findings, reviewed = await prober.probe(target)
            return {finding.category for finding in findings}, set(reviewed)
        finally:
            await engine.close()

    try:
        categories, reviewed = asyncio.run(run_test())
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert "metadata-exposure" in categories
    assert f"{target}.git/HEAD" in reviewed
    assert f"{target}openapi.json" in reviewed
