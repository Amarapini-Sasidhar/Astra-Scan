from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes import router
from app.core.branding import APP_NAME, APP_VERSION
from app.services.scheduler import native_scheduler

ROOT = Path(__file__).resolve().parents[2]


def resolve_frontend_root() -> Path:
    candidates = [
        ROOT / "frontend",
        ROOT / "desktop" / "runtime" / "frontend",
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


FRONTEND_ROOT = resolve_frontend_root()
STATIC_ROOT = FRONTEND_ROOT / "static"
INDEX_FILE = FRONTEND_ROOT / "index.html"

@asynccontextmanager
async def lifespan(_: FastAPI):
    native_scheduler.start()
    try:
        yield
    finally:
        await native_scheduler.stop()


app = FastAPI(title=APP_NAME, version=APP_VERSION, lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8011", "http://localhost:8011", "http://127.0.0.1:3011", "http://localhost:3011"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)
app.include_router(router, prefix="/api")
if STATIC_ROOT.exists():
    app.mount("/static", StaticFiles(directory=STATIC_ROOT), name="static")


@app.middleware("http")
async def set_security_headers(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-site")
    return response


@app.get("/")
def root() -> FileResponse:
    return FileResponse(INDEX_FILE)
