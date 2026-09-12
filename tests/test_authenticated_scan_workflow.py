import asyncio
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.api.schemas import TargetAuthContext
from app.runtime.scan_registry import ScanRecord
from app.services.report_store import report_store
from app.services.scanner import AstraNativeScanner


class AuthenticatedMockHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/":
            body = """
            <html><body>
              <a href="/profile?view=summary">profile</a>
              <form method="POST" action="/feedback">
                <input name="comment" type="text" value="">
              </form>
            </body></html>
            """
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))
            return

        if parsed.path == "/profile":
            if "auth=ok" not in (self.headers.get("Cookie") or ""):
                self.send_response(403)
                self.end_headers()
                return
            view = parse_qs(parsed.query).get("view", [""])[0]
            body = f"<html><body>Profile {view}</body></html>"
            if "'" in view:
                body += " database error: SQL syntax error"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/login":
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length).decode("utf-8", "ignore")
            params = parse_qs(body)
            if params.get("username", [""])[0] == "demo" and params.get("password", [""])[0] == "secret":
                self.send_response(200)
                self.send_header("Set-Cookie", "auth=ok")
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>logged in</body></html>")
                return
            self.send_response(403)
            self.end_headers()
            return

        if self.path == "/feedback":
            if "auth=ok" not in (self.headers.get("Cookie") or ""):
                self.send_response(403)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length).decode("utf-8", "ignore")
            response = f"<html><body>Feedback {body}</body></html>"
            if "<script>" in body:
                response += body
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(response.encode("utf-8"))
            return

        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def test_authenticated_scan_bootstrap_and_detection(tmp_path: Path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), AuthenticatedMockHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    report_store.root = tmp_path / "reports"
    report_store.root.mkdir(parents=True, exist_ok=True)
    target = f"http://127.0.0.1:{server.server_port}/"
    record = ScanRecord(id="auth-scan", target=target)

    try:
        asyncio.run(
            AstraNativeScanner().run(
                record,
                config={
                    "max_pages": 10,
                    "max_candidates": 10,
                    "max_forms": 10,
                    "enable_passive": True,
                    "enable_active": True,
                    "enable_form_attacks": True,
                    "enable_time_probes": False,
                    "auth_context": {
                        "login_url": "/login",
                        "username": "demo",
                        "password": "secret",
                        "username_field": "username",
                        "password_field": "password",
                    },
                },
            )
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    categories = {finding["category"] for finding in record.findings}
    assert record.status == "completed"
    assert "sqli" in categories
    assert "xss" in categories or "html-injection" in categories


def test_auth_context_requires_complete_login_bundle() -> None:
    try:
        TargetAuthContext(login_url="https://example.test/login", username="alice")
        assert False, "Expected validation failure for partial login bundle"
    except ValueError as exc:
        assert "username and password" in str(exc)
