from __future__ import annotations

import atexit
import ctypes
import os
import contextlib
import socket
import subprocess
import sys
import threading
import time
import traceback
import shutil
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Iterable

import psutil
import webview
import pystray
from PIL import Image, ImageDraw

FROZEN = getattr(sys, "frozen", False)
if FROZEN:
    # When packaged: exe lives in install dir; logs go to per-user AppData.
    # Works for both onefile (_MEIPASS) and directory builds.
    DIST_ROOT = Path(sys.executable).resolve().parent
    BUNDLE_ROOT = Path(getattr(sys, "_MEIPASS", DIST_ROOT / "_internal"))
    ROOT = BUNDLE_ROOT
    USER_APP_ROOT = Path(os.getenv("LOCALAPPDATA", str(Path.home()))) / "Astra-Scan"
    LOG_ROOT = USER_APP_ROOT / "logs"
    BACKEND_DIR = BUNDLE_ROOT / "backend"
    FRONTEND_DIR = BUNDLE_ROOT / "frontend_runtime"
    NODE_RUNTIME = BUNDLE_ROOT / "node.exe"
    # Icon is extracted to MEIPASS (onefile) or sits beside the exe (dir build)
    ICON_PATH = BUNDLE_ROOT / "astra-scan.ico"
    if not ICON_PATH.exists():
        ICON_PATH = DIST_ROOT / "astra-scan.ico"
else:
    # Development: all paths relative to repo root.
    # Logs go to desktop/logs/ sub-folder so they never pollute the source tree
    # root and are easy to find / gitignore.
    ROOT = Path(__file__).resolve().parents[1]
    LOG_ROOT = ROOT / "desktop" / "logs"
    BACKEND_DIR = ROOT / "backend"
    FRONTEND_DIR = ROOT / "frontend"
    NODE_RUNTIME = Path(r"C:\Program Files\nodejs\node.exe")
    ICON_PATH = ROOT / "desktop" / "astra-scan.ico"

APP_ID = "AstraScan.WebVulnerabilityScanner"
BACKEND_HOST = "127.0.0.1"
BACKEND_PORT = 8011
FRONTEND_HOST = "127.0.0.1"
FRONTEND_PORT = 3011

BACKEND_URL = f"http://{BACKEND_HOST}:{BACKEND_PORT}/api/health"
APP_URL = f"http://{FRONTEND_HOST}:{FRONTEND_PORT}/"
ERROR_LOG = LOG_ROOT / "launcher-error.log"
BACKEND_LOG = LOG_ROOT / "launcher-backend.log"
FRONTEND_LOG = LOG_ROOT / "launcher-frontend.log"
TRACE_LOG = LOG_ROOT / "launcher-trace.log"


class NativeBridge:
    def download_report(self, path: str, fallback_name: str = "astra-scan-report") -> dict[str, str | bool]:
        try:
            safe_path = str(path or "")
            if not safe_path.startswith("/api/scans/") or "/reports/" not in safe_path:
                raise ValueError("Unsupported download path")

            report_kind = _report_kind_from_path(safe_path)
            filename = _with_report_extension(_safe_download_name(fallback_name), report_kind)
            url = f"http://{BACKEND_HOST}:{BACKEND_PORT}{safe_path}"
            trace(f"native_download: request={url}")

            request = urllib.request.Request(url, headers={"Accept": "application/octet-stream"})
            with urllib.request.urlopen(request, timeout=60) as response:
                content = response.read()
                header_name = _filename_from_disposition(response.headers.get("Content-Disposition"))
                if header_name:
                    filename = _with_report_extension(_safe_download_name(header_name), report_kind)

            destination = _choose_save_path(filename, report_kind)
            if not destination:
                trace("native_download: cancelled")
                return {"ok": False, "cancelled": True, "message": "Download cancelled"}

            Path(destination).write_bytes(content)
            trace(f"native_download: saved={destination} bytes={len(content)}")
            return {"ok": True, "path": str(destination), "message": f"Saved {Path(destination).name}"}
        except Exception as exc:
            trace(f"native_download: failed={exc}")
            return {"ok": False, "message": str(exc)}


def _filename_from_disposition(value: str | None) -> str:
    if not value:
        return ""
    parts = value.split(";")
    for part in parts:
        key, _, raw = part.strip().partition("=")
        if key.lower() == "filename*":
            _, _, encoded = raw.partition("''")
            return urllib.parse.unquote(encoded.strip('"')) if encoded else ""
        if key.lower() == "filename":
            return raw.strip().strip('"')
    return ""


def _safe_download_name(value: str) -> str:
    name = Path(str(value or "astra-scan-report")).name.strip()
    blocked = '<>:"/\\|?*'
    cleaned = "".join("_" if char in blocked or ord(char) < 32 else char for char in name)
    return cleaned or "astra-scan-report"


def _report_kind_from_path(path: str) -> str:
    kind = path.rstrip("/").rsplit("/", 1)[-1].split("?", 1)[0].split("#", 1)[0].lower()
    return kind if kind in {"pdf", "json", "txt", "html", "htm"} else ""


def _with_report_extension(filename: str, kind: str) -> str:
    extension = _extension_for_kind(kind)
    if not extension:
        return filename
    suffix = Path(filename).suffix.lower()
    if suffix == extension:
        return filename
    if suffix in _REPORT_EXTENSIONS:
        return str(Path(filename).with_suffix(extension))
    return f"{filename}{extension}"


def _extension_for_kind(kind: str) -> str:
    return {
        "pdf": ".pdf",
        "json": ".json",
        "txt": ".txt",
        "html": ".html",
        "htm": ".htm",
    }.get(kind, "")


_REPORT_EXTENSIONS = {".pdf", ".json", ".txt", ".html", ".htm"}


def _dialog_file_types(kind: str) -> tuple[str, ...]:
    return {
        "pdf": ("PDF report (*.pdf)", "All files (*.*)"),
        "json": ("JSON report (*.json)", "All files (*.*)"),
        "txt": ("Text report (*.txt)", "All files (*.*)"),
        "html": ("HTML report (*.html)", "HTML report (*.htm)", "All files (*.*)"),
        "htm": ("HTML report (*.htm)", "HTML report (*.html)", "All files (*.*)"),
    }.get(kind, ("All files (*.*)",))


def _ensure_selected_extension(destination: str, kind: str) -> str:
    extension = _extension_for_kind(kind)
    if not extension:
        return destination
    path = Path(destination)
    suffix = path.suffix.lower()
    if suffix == extension:
        return str(path)
    if suffix in _REPORT_EXTENSIONS:
        return str(path.with_suffix(extension))
    return str(path.with_name(f"{path.name}{extension}"))


def _choose_save_path(filename: str, kind: str = "") -> str | None:
    if os.name == "nt":
        import ctypes
        import ctypes.wintypes
        import threading

        result_path = []

        def run_dialog():
            class OPENFILENAME(ctypes.Structure):
                _fields_ = [
                    ("lStructSize", ctypes.wintypes.DWORD),
                    ("hwndOwner", ctypes.wintypes.HWND),
                    ("hInstance", ctypes.wintypes.HINSTANCE),
                    ("lpstrFilter", ctypes.c_wchar_p),
                    ("lpstrCustomFilter", ctypes.c_wchar_p),
                    ("nMaxCustFilter", ctypes.wintypes.DWORD),
                    ("nFilterIndex", ctypes.wintypes.DWORD),
                    ("lpstrFile", ctypes.c_wchar_p),
                    ("nMaxFile", ctypes.wintypes.DWORD),
                    ("lpstrFileTitle", ctypes.c_wchar_p),
                    ("nMaxFileTitle", ctypes.wintypes.DWORD),
                    ("lpstrInitialDir", ctypes.c_wchar_p),
                    ("lpstrTitle", ctypes.c_wchar_p),
                    ("Flags", ctypes.wintypes.DWORD),
                    ("nFileOffset", ctypes.wintypes.WORD),
                    ("nFileExtension", ctypes.wintypes.WORD),
                    ("lpstrDefExt", ctypes.c_wchar_p),
                    ("lCustData", ctypes.wintypes.LPARAM),
                    ("lpfnHook", ctypes.c_void_p),
                    ("lpTemplateName", ctypes.c_wchar_p),
                    ("pvReserved", ctypes.c_void_p),
                    ("dwReserved", ctypes.wintypes.DWORD),
                    ("FlagsEx", ctypes.wintypes.DWORD),
                ]

            ofn = OPENFILENAME()
            ofn.lStructSize = ctypes.sizeof(OPENFILENAME)
            ofn.lpstrTitle = "Save Report"
            
            MAX_PATH = 260
            buffer = ctypes.create_unicode_buffer(filename, MAX_PATH)
            ofn.lpstrFile = ctypes.cast(buffer, ctypes.c_wchar_p)
            ofn.nMaxFile = MAX_PATH

            filter_str = "All files (*.*)\0*.*\0\0"
            if kind == "pdf":
                filter_str = "PDF report (*.pdf)\0*.pdf\0All files (*.*)\0*.*\0\0"
            elif kind == "json":
                filter_str = "JSON report (*.json)\0*.json\0All files (*.*)\0*.*\0\0"
            elif kind == "txt":
                filter_str = "Text report (*.txt)\0*.txt\0All files (*.*)\0*.*\0\0"
            elif kind == "html" or kind == "htm":
                filter_str = "HTML report (*.html)\0*.html;*.htm\0All files (*.*)\0*.*\0\0"

            ofn.lpstrFilter = filter_str
            ofn.lpstrDefExt = _extension_for_kind(kind).lstrip(".")
            ofn.Flags = 0x00000002 | 0x00000800  # OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST

            try:
                GetSaveFileNameW = ctypes.windll.comdlg32.GetSaveFileNameW
                if GetSaveFileNameW(ctypes.byref(ofn)):
                    result_path.append(buffer.value)
            except Exception:
                pass

        t = threading.Thread(target=run_dialog)
        t.start()
        t.join()

        if result_path:
            return _ensure_selected_extension(result_path[0], kind)
        return None

    window = webview.windows[0] if webview.windows else None
    if window:
        result = window.create_file_dialog(
            webview.SAVE_DIALOG,
            save_filename=filename,
            file_types=_dialog_file_types(kind),
        )
        if isinstance(result, (list, tuple)):
            return _ensure_selected_extension(str(result[0]), kind) if result else None
        return _ensure_selected_extension(str(result), kind) if result else None

    downloads = Path.home() / "Downloads"
    downloads.mkdir(parents=True, exist_ok=True)
    return _ensure_selected_extension(str(downloads / filename), kind)




class RuntimeManager:
    def __init__(self) -> None:
        self._children: list[subprocess.Popen] = []
        self._lock = threading.Lock()

    def ensure_runtime(self) -> None:
        trace("ensure_runtime: begin")
        self._ensure_playwright()
        self._ensure_backend_ready()
        self._ensure_frontend_ready()
        trace("ensure_runtime: runtime ready")

    def _ensure_playwright(self) -> None:
        trace("ensure_runtime: checking/installing playwright browsers")
        try:
            subprocess.run([sys.executable, "--playwright-install"], check=True, creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0)
            trace("ensure_runtime: playwright installed successfully")
        except Exception as exc:
            trace(f"ensure_runtime: failed to install playwright: {exc}")

    def stop(self) -> None:
        with self._lock:
            children = list(self._children)
            self._children.clear()

        for child in children:
            try:
                child.terminate()
                child.wait(timeout=5)
            except Exception:
                try:
                    child.kill()
                except Exception:
                    pass

    def _start_backend(self) -> None:
        env = os.environ.copy()
        env.setdefault("PYTHONIOENCODING", "utf-8")
        if FROZEN:
            command = [str(Path(sys.executable)), "--backend"]
        else:
            python_runtime = _python_runtime()
            command = [
                str(python_runtime),
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                BACKEND_HOST,
                "--port",
                str(BACKEND_PORT),
            ]
        trace(f"start_backend: {' '.join(command)}")
        self._spawn(command, BACKEND_DIR, env, BACKEND_LOG)

    def _ensure_backend_ready(self) -> None:
        if self._probe_http(BACKEND_HOST, BACKEND_PORT, "/api/health", timeout=3):
            if FROZEN:
                trace("ensure_backend_ready: existing backend healthy")
                return
            trace("ensure_backend_ready: restarting existing source backend to pick up local changes")
            _terminate_listeners(BACKEND_PORT)
            time.sleep(1)

        if is_port_open(BACKEND_HOST, BACKEND_PORT):
            trace("ensure_backend_ready: backend port open but unhealthy, terminating listener")
            _terminate_listeners(BACKEND_PORT)
            time.sleep(2)
            # Second check - force kill anything still holding the port
            if is_port_open(BACKEND_HOST, BACKEND_PORT):
                trace("ensure_backend_ready: port still open, force killing")
                _terminate_listeners(BACKEND_PORT)
                time.sleep(2)

        self._start_backend()
        wait_for_http(BACKEND_HOST, BACKEND_PORT, "/api/health", timeout=40)
        trace("ensure_backend_ready: backend started successfully")

    def _start_frontend(self) -> None:
        env = os.environ.copy()
        env.setdefault("INTERNAL_API_URL", f"http://{BACKEND_HOST}:{BACKEND_PORT}")
        env["HOSTNAME"] = FRONTEND_HOST
        env["PORT"] = str(FRONTEND_PORT)

        if FROZEN:
            standalone_server = FRONTEND_DIR / "server.js"
            if not standalone_server.exists():
                standalone_server = FRONTEND_DIR / ".next" / "standalone" / "server.js"
            if not standalone_server.exists():
                raise RuntimeError(f"Missing standalone frontend server: {standalone_server}")
            node_runtime = _node_runtime()
            command = [str(node_runtime), str(standalone_server)]
            trace(f"start_frontend: frozen standalone server={standalone_server} node={node_runtime}")
        else:
            standalone_server = FRONTEND_DIR / ".next" / "standalone" / "server.js"
            if standalone_server.exists():
                _sync_standalone_assets()
                node_runtime = _node_runtime()
                command = [str(node_runtime), str(standalone_server)]
                trace(f"start_frontend: standalone server={standalone_server} node={node_runtime}")
            else:
                frontend_cmd = FRONTEND_DIR / "node_modules" / ".bin" / "next.cmd"
                if not frontend_cmd.exists():
                    raise RuntimeError(f"Missing Next startup command: {frontend_cmd}")
                command = [
                    str(frontend_cmd),
                    "start",
                    "--hostname",
                    FRONTEND_HOST,
                    "--port",
                    str(FRONTEND_PORT),
                ]
                trace(f"start_frontend: fallback next start={frontend_cmd}")

        trace(f"start_frontend: {' '.join(command)}")
        self._spawn(command, FRONTEND_DIR, env, FRONTEND_LOG)

    def _ensure_frontend_ready(self) -> None:
        if self._probe_http(FRONTEND_HOST, FRONTEND_PORT, "/", timeout=3):
            if FROZEN:
                trace("ensure_frontend_ready: existing frontend healthy")
                return
            trace("ensure_frontend_ready: restarting existing source frontend to pick up local changes")
            _terminate_listeners(FRONTEND_PORT)
            time.sleep(1)

        if is_port_open(FRONTEND_HOST, FRONTEND_PORT):
            trace("ensure_frontend_ready: frontend port open but unhealthy, terminating listener")
            _terminate_listeners(FRONTEND_PORT)
            time.sleep(1)

        self._start_frontend()
        wait_for_http(FRONTEND_HOST, FRONTEND_PORT, "/", timeout=120)
        trace("ensure_frontend_ready: frontend started successfully")

    def _probe_http(self, host: str, port: int, path: str, timeout: int) -> bool:
        try:
            wait_for_http(host, port, path, timeout=timeout)
            return True
        except Exception:
            return False

    def _spawn(self, command: Iterable[str], cwd: Path, env: dict[str, str], log_path: Path) -> None:
        creationflags = 0
        startupinfo = None
        if os.name == "nt":
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            creationflags = subprocess.CREATE_NO_WINDOW

        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_handle = open(log_path, "a", encoding="utf-8")
        trace(f"spawn: cwd={cwd} log={log_path}")
        child = subprocess.Popen(
            list(command),
            cwd=str(cwd),
            env=env,
            stdout=log_handle,
            stderr=log_handle,
            stdin=subprocess.DEVNULL,
            startupinfo=startupinfo,
            creationflags=creationflags,
        )
        with self._lock:
            self._children.append(child)


def _python_runtime() -> Path:
    base = getattr(sys, "_base_executable", None)
    if base:
        return Path(base)
    found = shutil.which("python")
    if found:
        return Path(found)
    return Path(sys.executable)


def _node_runtime() -> Path:
    if FROZEN:
        return NODE_RUNTIME
    found = shutil.which("node") or shutil.which("node.exe")
    if found:
        return Path(found)
    return NODE_RUNTIME


def _sync_standalone_assets() -> None:
    static_source = FRONTEND_DIR / ".next" / "static"
    static_destination = FRONTEND_DIR / ".next" / "standalone" / ".next" / "static"
    public_source = FRONTEND_DIR / "public"
    public_destination = FRONTEND_DIR / ".next" / "standalone" / "public"

    if static_source.exists():
        shutil.copytree(static_source, static_destination, dirs_exist_ok=True)
        trace(f"sync_standalone_assets: {static_source} -> {static_destination}")
    if public_source.exists():
        shutil.copytree(public_source, public_destination, dirs_exist_ok=True)
        trace(f"sync_standalone_assets: {public_source} -> {public_destination}")


def _run_embedded_backend() -> None:
    os.chdir(BACKEND_DIR)
    sys.path.insert(0, str(BACKEND_DIR))
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=BACKEND_HOST,
        port=BACKEND_PORT,
        log_level="info",
    )


def _terminate_listeners(port: int) -> None:
    for conn in psutil.net_connections(kind="tcp"):
        if conn.laddr and conn.laddr.port == port and conn.pid:
            with contextlib.suppress(Exception):
                proc = psutil.Process(conn.pid)
                trace(f"terminate_listener: port={port} pid={proc.pid} name={proc.name()}")
                proc.terminate()
                with contextlib.suppress(Exception):
                    proc.wait(timeout=3)
                with contextlib.suppress(Exception):
                    if proc.is_running():
                        proc.kill()
                        proc.wait(timeout=3)
    # On Windows, also use taskkill as a hard fallback
    if os.name == "nt":
        import subprocess as _sp
        for conn in psutil.net_connections(kind="tcp"):
            if conn.laddr and conn.laddr.port == port and conn.pid:
                with contextlib.suppress(Exception):
                    _sp.run(["taskkill", "/F", "/PID", str(conn.pid)],
                            capture_output=True, check=False)
    time.sleep(0.5)


def trace(message: str) -> None:
    TRACE_LOG.parent.mkdir(parents=True, exist_ok=True)
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(TRACE_LOG, "a", encoding="utf-8") as handle:
        handle.write(f"[{timestamp}] {message}\n")


def is_port_open(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.25)
        return sock.connect_ex((host, port)) == 0


def wait_for_http(host: str, port: int, path: str, timeout: int) -> None:
    import urllib.request

    deadline = time.time() + timeout
    url = f"http://{host}:{port}{path}"
    last_error: Exception | None = None

    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if 200 <= response.status < 500:
                    return
        except Exception as exc:
            last_error = exc
            time.sleep(0.5)

    raise RuntimeError(f"Timed out waiting for {url}") from last_error


def main() -> None:
    if "--backend" in sys.argv:
        _run_embedded_backend()
        return

    if "--playwright-install" in sys.argv:
        try:
            from playwright._impl._main import main as pw_main
            sys.argv = ["playwright", "install", "chromium"]
            pw_main()
        except ImportError:
            pass
        return

    if os.name == "nt":
        with contextlib.suppress(Exception):
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)

    runtime = RuntimeManager()
    atexit.register(runtime.stop)
    runtime.ensure_runtime()

    trace("main: creating window")
    create_kwargs = {
        "title": "Astra-Scan - Web Vulnerability Scanner",
        "url": APP_URL,
        "width": 1440,
        "height": 920,
        "min_size": (1180, 760),
        "background_color": "#05090f",
        "text_select": True,
        "focus": True,
    }
    window = webview.create_window(**create_kwargs, js_api=NativeBridge())

    def on_closing():
        trace("window closing: minimizing to tray")
        window.hide()
        
        def show_window(icon, item):
            icon.stop()
            window.show()
            
        def exit_app(icon, item):
            icon.stop()
            window.destroy()
            runtime.stop()
            
        # Create a simple icon if astra-scan.ico exists, else generate one
        if ICON_PATH.exists():
            image = Image.open(str(ICON_PATH))
        else:
            image = Image.new('RGB', (64, 64), color=(5, 9, 15))
            d = ImageDraw.Draw(image)
            d.rectangle((16, 16, 48, 48), fill=(0, 200, 200))
            
        menu = pystray.Menu(
            pystray.MenuItem("Open Dashboard", show_window, default=True),
            pystray.MenuItem("Exit Completely", exit_app)
        )
        
        icon = pystray.Icon("Astra-Scan", image, "Astra-Scan (Running in background)", menu)
        threading.Thread(target=icon.run, daemon=True).start()
        return False

    window.events.closing += on_closing
    
    trace("main: starting webview")
    start_kwargs = {}
    if ICON_PATH.exists():
        start_kwargs["icon"] = str(ICON_PATH)
    webview.start(**start_kwargs)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        ERROR_LOG.write_text(traceback.format_exc(), encoding="utf-8")
        raise
