import asyncio
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.services.crawler import DiscoveredForm
from app.services.form_attack_engine import FormAttackEngine
from app.services.request_engine import RequestEngine


class FormHeuristicHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/upload":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html><body>upload successful .php stored as uploads/astrascan-test.php</body></html>")

    def do_GET(self) -> None:  # noqa: N802
        if self.path != "/uploads/astrascan-test.php":
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"<?php echo 'astrascan'; ?>")

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def test_csrf_heuristic_and_file_upload_detection() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), FormHeuristicHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    action = f"http://127.0.0.1:{server.server_port}/upload"

    form = DiscoveredForm(
        method="POST",
        action=action,
        enctype="multipart/form-data",
        fields=[
            {"name": "avatar", "type": "file", "value": ""},
            {"name": "comment", "type": "text", "value": ""},
        ],
    )

    async def run_test() -> set[str]:
        engine = RequestEngine()
        attack_engine = FormAttackEngine(engine, enable_time_probes=False)
        try:
            findings = await attack_engine.test_form(form)
            return findings
        finally:
            await engine.close()

    try:
        findings = asyncio.run(run_test())
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    categories = {finding.category for finding in findings}
    assert "csrf" in categories
    assert "file-upload" in categories
    upload = next(f for f in findings if f.category == "file-upload")
    assert any("directly retrievable" in note.lower() for note in upload.evidence.notes)
