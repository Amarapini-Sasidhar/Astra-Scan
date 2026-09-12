import asyncio
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.runtime.scan_registry import scan_registry
from app.services.scan_launcher import launch_scan


HTML_TEMPLATE = """\
<html>
  <head><title>Astra Smoke</title></head>
  <body>
    <a href="/a">a</a>
    <a href="/b">b</a>
    <a href="/c">c</a>
    <form method="get" action="/echo">
      <input type="text" name="q" value="hello" />
      <input type="submit" value="go" />
    </form>
    <p>page:{page}</p>
  </body>
</html>
"""


class SlowHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        time.sleep(0.25)
        if self.path.startswith("/echo"):
            body = f"<html><body>echo:{self.path}</body></html>".encode("utf-8")
        else:
            page = self.path.strip("/") or "root"
            body = HTML_TEMPLATE.format(page=page).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


async def wait_for_status(scan_id: str, expected: str, timeout: float = 8.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        record = scan_registry.get(scan_id)
        if record and record.status == expected:
            return True
        await asyncio.sleep(0.1)
    return False


async def wait_for_task(scan_id: str, timeout: float = 12.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        record = scan_registry.get(scan_id)
        if record and record.status in {"stopped", "completed", "failed"}:
            return
        task = scan_registry._tasks.get(scan_id)  # noqa: SLF001
        if task is None:
            return
        await asyncio.sleep(0.1)
    raise TimeoutError("scan task did not finish in time")


async def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), SlowHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    target = f"http://127.0.0.1:{server.server_port}/"
    print(f"target={target}")
    record = None
    try:
        record = await launch_scan(
            target,
            source="smoke-test",
            scan_config={
                "enable_nuclei_web": False,
                "max_pages": 8,
                "max_candidates": 4,
                "max_forms": 2,
                "port_probe_ports": [server.server_port],
                "port_probe_concurrency": 8,
                "active_validation_concurrency": 4,
                "form_validation_concurrency": 2,
                "scan_timeout_seconds": 20,
            },
        )
        print(f"scan_id={record.id}")

        if not await wait_for_status(record.id, "running", timeout=5.0):
            current = scan_registry.get(record.id)
            print(f"startup_status={getattr(current, 'status', None)}")
            print(f"startup_error={getattr(current, 'error', None)}")
            if current is not None:
                print(f"startup_phase={getattr(current, 'phase', None)}")
                print(f"startup_logs={getattr(current, 'logs', None)}")
            raise RuntimeError(f"scan never entered running state: {getattr(current, 'status', None)}")

        await asyncio.sleep(0.4)
        paused = scan_registry.pause(record.id)
        print(f"pause={paused}")
        if not paused or not await wait_for_status(record.id, "paused", timeout=5.0):
            current = scan_registry.get(record.id)
            raise RuntimeError(f"pause failed: {getattr(current, 'status', None)}")

        await asyncio.sleep(0.3)
        resumed = scan_registry.resume(record.id)
        print(f"resume={resumed}")
        if not resumed or not await wait_for_status(record.id, "running", timeout=5.0):
            current = scan_registry.get(record.id)
            raise RuntimeError(f"resume failed: {getattr(current, 'status', None)}")

        await asyncio.sleep(0.5)
        stopped = scan_registry.stop(record.id)
        print(f"stop={stopped}")
        if not stopped:
            raise RuntimeError("stop request failed")

        await wait_for_task(record.id, timeout=12.0)
        final = scan_registry.get(record.id)
        if not final:
            raise RuntimeError("scan record disappeared")
        print(f"final_status={final.status}")
        print(f"final_phase={final.phase}")
        print(f"progress={final.progress}")
        if final.status not in {"stopped", "completed"}:
            raise RuntimeError(f"unexpected final status: {final.status}")
        return 0
    finally:
        server.shutdown()
        server.server_close()
        if record is not None:
            scan_registry.delete(record.id)


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
