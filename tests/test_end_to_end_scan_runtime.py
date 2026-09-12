import asyncio
import socketserver
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.runtime.scan_registry import ScanRecord
from app.services.report_store import report_store
from app.services.scanner import AstraNativeScanner


class MockTargetHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/":
            body = """
            <html>
              <body>
                <a href="/search?q=home">search</a>
                <a href="/redir?next=https://example.test">redir</a>
                <a href="/view?page=home">view</a>
                <a href="/exec?cmd=hello">exec</a>
                <a href="/admin">admin</a>
                <a href="/graphql">graphql</a>
                <a href="javascript:alert(1)">ignored</a>
                <form method="GET" action="/search">
                  <input name="q" type="search" value="">
                  <input name="csrf" type="hidden" value="csrf-token">
                </form>
                <form method="POST" action="/submit">
                  <input name="comment" type="text" value="">
                  <input name="token" type="hidden" value="hidden-token">
                </form>
              </body>
            </html>
            """
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "sessionid=abc123")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))
            return

        if parsed.path == "/search":
            if "sessionid=abc123" not in (self.headers.get("Cookie") or ""):
                self.send_response(403)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>auth required</body></html>")
                return
            query = parse_qs(parsed.query)
            q = query.get("q", [""])[0]
            body = f"<html><body>Search result {q}</body></html>"
            if "'" in q:
                body += " SQL syntax error near '"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))
            return

        if parsed.path == "/graphql":
            body = '<html><body>GraphQL console<script>const sock = new WebSocket("wss://example.test/live");</script></body></html>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))
            return

        if parsed.path == "/admin":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>admin panel</body></html>")
            return

        if parsed.path == "/openapi.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"openapi":"3.1.0","paths":{"/users":{"get":{}}}}')
            return

        if parsed.path == "/redir":
            query = parse_qs(parsed.query)
            location = query.get("next", ["/"])[0]
            self.send_response(302)
            self.send_header("Location", location)
            self.end_headers()
            return

        if parsed.path == "/view":
            if "sessionid=abc123" not in (self.headers.get("Cookie") or ""):
                self.send_response(403)
                self.end_headers()
                return
            page = parse_qs(parsed.query).get("page", [""])[0]
            if "passwd" in page or "win.ini" in page or "php://filter" in page:
                body = "<html><body>root:x:0:0:system:/root:/bin/bash</body></html>"
            else:
                body = f"<html><body>Viewing {page}</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))
            return

        if parsed.path == "/exec":
            if "sessionid=abc123" not in (self.headers.get("Cookie") or ""):
                self.send_response(403)
                self.end_headers()
                return
            cmd = parse_qs(parsed.query).get("cmd", [""])[0]
            if ";id" in cmd or "&& whoami" in cmd:
                body = "<html><body>uid=1000 gid=1000 www-data</body></html>"
            else:
                body = f"<html><body>Command {cmd}</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/submit":
            self.send_response(404)
            self.end_headers()
            return
        if "sessionid=abc123" not in (self.headers.get("Cookie") or ""):
            self.send_response(403)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length).decode("utf-8", "ignore")
        response = f"<html><body>Submitted {body}</body></html>"
        if "'" in body:
            response += " You have an error in your SQL syntax"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(response.encode("utf-8"))

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def test_end_to_end_scan_against_mock_target(tmp_path: Path) -> None:
    class PortHandler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            try:
                self.request.recv(8)
            except Exception:
                return

    port_server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), PortHandler)
    port_server.daemon_threads = True
    port_thread = threading.Thread(target=port_server.serve_forever, daemon=True)
    port_thread.start()
    exposed_port = port_server.server_address[1]
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockTargetHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    report_store.root = tmp_path / "reports"
    report_store.root.mkdir(parents=True, exist_ok=True)
    target = f"http://127.0.0.1:{server.server_port}/"
    record = ScanRecord(id="e2e-scan", target=target)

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
                    "port_probe_ports": [exposed_port],
                },
            )
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        port_server.shutdown()
        port_server.server_close()
        port_thread.join(timeout=2)

    categories = {finding["category"] for finding in record.findings}
    titles = {finding["title"] for finding in record.findings}

    assert record.status == "completed"
    assert "xss" in categories or "html-injection" in categories
    assert "sqli" in categories
    assert "lfi" in categories
    assert "command-injection" in categories
    assert "graphql-surface" in categories
    assert "websocket-surface" in categories
    assert "port-exposure" in categories
    assert "Wildcard CORS Policy" in titles
    assert "Potential Clickjacking Exposure" in titles
    assert record.summary["forms_tested"] >= 1
    assert record.summary["passive_pages_reviewed"] >= 1
    assert record.summary["surface_probe_pages_reviewed"] >= 1
    assert record.summary["open_ports_count"] >= 1
    assert record.summary["authorization_posture"]["sensitive_route_count"] >= 1
    assert record.reports["sarif"].endswith(".sarif")
