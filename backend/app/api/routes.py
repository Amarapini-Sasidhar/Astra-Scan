from pathlib import Path
from datetime import datetime, timezone
import asyncio

from fastapi import APIRouter, HTTPException, Request, Response, Depends
from fastapi.responses import FileResponse
from pydantic import BaseModel

from app.api.schemas import (
    AboutResponse,
    HealthResponse,
    ScanControlResponse,
    ScanCreateRequest,
    ScanDetailResponse,
    ScanSummaryResponse,
    ScheduleCreateRequest,
)
from app.core.branding import APP_NAME, APP_VERSION, CREATOR
from app.core.config import settings
from app.core.legal import legal_documents
from app.runtime.scan_registry import scan_registry
from app.services.report_store import report_store
from app.services.scan_launcher import launch_scan
from app.services.schedule_store import schedule_store
from app.services.supabase_auth import auth_service
from app.services.email_alerts import email_alert_service
import httpx

router = APIRouter()


class LoginRequest(BaseModel):
    email: str
    password: str


class SignupRequest(BaseModel):
    email: str
    password: str


class ForgotPasswordRequest(BaseModel):
    email: str


class ResetPasswordRequest(BaseModel):
    token: str
    password: str
    email: str = None

class ChangePasswordRequest(BaseModel):
    current_password: str
    password: str



class SetSessionRequest(BaseModel):
    access_token: str


class ResendRequest(BaseModel):
    email: str


async def get_current_user(request: Request) -> dict:
    # 1. Check Authorization header
    auth_header = request.headers.get("Authorization")
    token = None
    if auth_header and auth_header.startswith("Bearer "):
        token = auth_header.split(" ", 1)[1]
    else:
        # 2. Check session_token cookie
        token = request.cookies.get("session_token")
        
    if not token:
        raise HTTPException(status_code=401, detail="Session token required")
        
    user = await auth_service.get_user(token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid session")
    return user


def visible_scans(user_id: str) -> list:
    return [item for item in scan_registry.all() if item.owner_user_id == user_id]


def ensure_scan_owner(scan_id: str, current_user: dict):
    record = scan_registry.get(scan_id)
    if not record:
        raise HTTPException(status_code=404, detail="Scan not found")
    if record.owner_user_id != current_user["id"]:
        raise HTTPException(status_code=403, detail="Forbidden: You do not own this scan")
    return record


def visible_schedules(user_id: str) -> list[dict]:
    return [item for item in schedule_store.list() if item.get("owner_user_id") == user_id]


def ensure_schedule_owner(schedule_id: str, current_user: dict) -> dict:
    for item in schedule_store.list():
        if item.get("id") == schedule_id:
            if item.get("owner_user_id") != current_user["id"]:
                raise HTTPException(status_code=403, detail="Forbidden: You do not own this schedule")
            return item
    raise HTTPException(status_code=404, detail="Schedule not found")


def resolve_owned_report_path(report_path: str) -> Path:
    candidate = Path(report_path).resolve()
    allowed_root = report_store.root.resolve()
    try:
        candidate.relative_to(allowed_root)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="Report not found") from exc
    if not candidate.is_file():
        raise HTTPException(status_code=404, detail="Report not found")
    return candidate


# Public Routes
@router.get("/legal")
def legal_docs():
    return legal_documents()


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(ok=True, app=APP_NAME, version=APP_VERSION, mode=settings.environment)


@router.get("/system/version/check")
async def check_version():
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get("https://raw.githubusercontent.com/user/astra-scan/main/version.json", timeout=5.0)
            if resp.status_code == 200:
                data = resp.json()
                return {"latest_version": data.get("latest_version"), "current_version": APP_VERSION}
    except Exception:
        pass
    return {"latest_version": APP_VERSION, "current_version": APP_VERSION}


@router.get("/about", response_model=AboutResponse)
def about() -> AboutResponse:
    return AboutResponse(
        app=APP_NAME,
        version=APP_VERSION,
        creator=CREATOR,
        product_track="standalone-enterprise",
        architecture=["desktop-shell", "backend-control-plane", "frontend-product-ui", "native-request-engine", "native-detection-engine", "native-crawler", "form-attack-engine", "report-store", "scheduler"],
        inspirations=["active-scan", "same-domain-crawl", "form-replay", "managed-runtime"],
    )


import json

def check_and_notify_new_user(user_email: str, ip: str, ts: str):
    email = user_email.strip().lower()
    path = settings.data_root / "admin_notified_users.json"
    notified = []
    if path.exists():
        try:
            notified = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
    if email not in notified:
        asyncio.get_event_loop().run_in_executor(
            None,
            email_alert_service.notify_admin_registration,
            email, ip, ts
        )
        notified.append(email)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(notified), encoding="utf-8")

# Auth Endpoints
@router.post("/auth/signup")
async def api_signup(payload: SignupRequest, request: Request, response: Response):
    try:
        data = await auth_service.signup(payload.email, payload.password)
        # If email confirmations are disabled, Supabase returns the session/access_token directly.
        if "access_token" in data:
            response.set_cookie(
                key="session_token",
                value=data["access_token"],
                httponly=True,
                samesite="lax",
                secure=False,
                max_age=3600 * 24 * 7
            )
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            ip = request.headers.get("X-Forwarded-For", request.client.host if request.client else "unknown")
            user_obj = data.get("user", {})
            check_and_notify_new_user(user_obj.get("email", payload.email), ip, ts)
            return {"ok": True, "user": user_obj, "access_token": data["access_token"], "verified": True}
            
        return {"ok": True, "user": data.get("user") or data, "verified": False}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/auth/resend")
async def api_resend(payload: ResendRequest):
    try:
        await auth_service.resend_verification(payload.email)
        return {"ok": True}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/auth/set-session")
async def api_set_session(payload: SetSessionRequest, request: Request, response: Response):
    token = payload.access_token
    user = await auth_service.get_user(token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid token")
    
    response.set_cookie(
        key="session_token",
        value=token,
        httponly=True,
        samesite="lax",
        secure=False,
        max_age=3600 * 24 * 7
    )
    return {"ok": True, "user": user}


@router.post("/auth/login")
async def api_login(payload: LoginRequest, request: Request, response: Response):
    try:
        res = await auth_service.login(payload.email, payload.password)
        response.set_cookie(
            key="session_token",
            value=res["access_token"],
            httponly=True,
            samesite="lax",
            secure=False,
            max_age=3600 * 24 * 7
        )
        return {"ok": True, "user": res["user"], "access_token": res["access_token"]}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/auth/logout")
async def api_logout(request: Request, response: Response):
    token = request.cookies.get("session_token")
    if token:
        auth_service.logout(token)
    response.delete_cookie("session_token")
    return {"ok": True}


@router.get("/auth/me")
async def api_me(current_user: dict = Depends(get_current_user)):
    return current_user


@router.post("/auth/forgot-password")
async def api_forgot_password(payload: ForgotPasswordRequest, request: Request):
    email = payload.email.strip().lower()
    origin = request.headers.get("origin") or str(request.base_url)
    if origin.endswith("/"):
        origin = origin[:-1]
    try:
        await auth_service.recover_password(email, origin)
        return {"ok": True, "message": "Password reset email transmitted successfully"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to transmit reset email: {str(e)}")


@router.post("/auth/reset-password")
async def api_reset_password(payload: ResetPasswordRequest):
    try:
        await auth_service.update_password_with_token(payload.token, payload.password, payload.email)
        return {"ok": True, "message": "Password reset successfully"}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/auth/change-password")
async def api_change_password(payload: ChangePasswordRequest, current_user: dict = Depends(get_current_user)):
    try:
        try:
            await auth_service.login(current_user["email"], payload.current_password)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid current passphrase")
        
        await auth_service.update_password(current_user["email"], payload.password)
        return {"ok": True, "message": "Password updated successfully"}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# Protected Routes
@router.get("/dashboard")
def dashboard(current_user: dict = Depends(get_current_user)) -> dict:
    scans = visible_scans(current_user["id"])
    latest = scans[0] if scans else None
    return {
        "total_scans": len(scans),
        "latest_scan": (
            {
                "id": latest.id,
                "target": latest.target,
                "status": latest.status,
                "phase": latest.phase,
                "progress": latest.progress,
                "created_at": latest.created_at,
                "updated_at": latest.updated_at,
                "findings_count": len(latest.findings),
            }
            if latest
            else None
        ),
        "scans": [
            {
                "id": item.id,
                "target": item.target,
                "status": item.status,
                "phase": item.phase,
                "progress": item.progress,
                "created_at": item.created_at,
                "updated_at": item.updated_at,
                "findings_count": len(item.findings),
            }
            for item in scans
        ],
        "health": {"backend": "healthy", "scheduler": "running"},
        "queue": {"active": scan_registry.active_count()},
    }


@router.get("/scans", response_model=list[ScanSummaryResponse])
def list_scans(current_user: dict = Depends(get_current_user)) -> list[ScanSummaryResponse]:
    return [
        ScanSummaryResponse(
            id=item.id,
            target=item.target,
            status=item.status,
            phase=item.phase,
            progress=item.progress,
            created_at=item.created_at,
            updated_at=item.updated_at,
            findings_count=len(item.findings),
        )
        for item in visible_scans(current_user["id"])
    ]


@router.post("/scans", response_model=ScanSummaryResponse)
async def create_scan(payload: ScanCreateRequest, request: Request, current_user: dict = Depends(get_current_user)) -> ScanSummaryResponse:
    try:
        record = await launch_scan(
            payload.target,
            source="manual",
            auth_context=payload.auth.model_dump() if payload.auth else None,
            scan_config={
                "port_probe_profile": payload.port_probe_profile,
                "port_probe_ports": payload.port_probe_ports,
                "custom_payload_files": payload.custom_payload_files,
            },
            owner_user_id=current_user["id"],
            owner_email=current_user["email"],
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    # Email triggering moved to scan_launcher.py to cover both manual and scheduled scans
    return ScanSummaryResponse(
        id=record.id,
        target=record.target,
        status=record.status,
        phase=record.phase,
        progress=record.progress,
        created_at=record.created_at,
        updated_at=record.updated_at,
        findings_count=0,
    )


@router.delete("/scans/{scan_id}", response_model=dict)
def delete_scan(scan_id: str, current_user: dict = Depends(get_current_user)) -> dict:
    ensure_scan_owner(scan_id, current_user)
    if not scan_registry.delete(scan_id):
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"ok": True}


@router.get("/schedules")
def list_schedules(current_user: dict = Depends(get_current_user) ) -> list[dict]:
    return visible_schedules(current_user["id"])


@router.get("/reports/history")
def report_history(target: str, current_user: dict = Depends(get_current_user)) -> list[dict]:
    owned_scan_ids = {item.id for item in visible_scans(current_user["id"]) if item.target == target}
    if not owned_scan_ids:
        return []
    return [row for row in report_store.history_for_target(target) if row.get("id") in owned_scan_ids]


@router.post("/schedules")
def create_schedule(payload: ScheduleCreateRequest, current_user: dict = Depends(get_current_user)) -> dict:
    try:
        datetime.fromisoformat(payload.scheduled_at)
        return schedule_store.create(
            payload.target,
            payload.scheduled_at,
            auth=payload.auth.model_dump() if payload.auth else None,
            scan_config={
                "port_probe_profile": payload.port_probe_profile,
                "port_probe_ports": payload.port_probe_ports,
                "custom_payload_files": payload.custom_payload_files,
            },
            owner_user_id=current_user["id"],
            owner_email=current_user["email"],
        )
    except ValueError as exc:
        detail = str(exc)
        if "equivalent active schedule already exists" in detail:
            raise HTTPException(status_code=409, detail=detail) from exc
        raise HTTPException(status_code=400, detail=detail) from exc


@router.delete("/schedules/{schedule_id}", response_model=dict)
def delete_schedule(schedule_id: str, current_user: dict = Depends(get_current_user)) -> dict:
    ensure_schedule_owner(schedule_id, current_user)
    if not schedule_store.delete(schedule_id):
        raise HTTPException(status_code=404, detail="Schedule not found")
    return {"ok": True}


@router.get("/scans/{scan_id}", response_model=ScanDetailResponse)
def get_scan(scan_id: str, current_user: dict = Depends(get_current_user)) -> ScanDetailResponse:
    record = ensure_scan_owner(scan_id, current_user)
    return ScanDetailResponse(**record.to_dict())


@router.post("/scans/{scan_id}/pause", response_model=ScanControlResponse)
def pause_scan(scan_id: str, current_user: dict = Depends(get_current_user)) -> ScanControlResponse:
    ensure_scan_owner(scan_id, current_user)
    if not scan_registry.pause(scan_id):
        raise HTTPException(status_code=409, detail="Scan cannot be paused in its current state")
    record = scan_registry.get(scan_id)
    assert record is not None
    return ScanControlResponse(ok=True, scan_id=scan_id, status=record.status, phase=record.phase)


@router.post("/scans/{scan_id}/resume", response_model=ScanControlResponse)
def resume_scan(scan_id: str, current_user: dict = Depends(get_current_user)) -> ScanControlResponse:
    ensure_scan_owner(scan_id, current_user)
    if not scan_registry.resume(scan_id):
        raise HTTPException(status_code=409, detail="Scan cannot be resumed in its current state")
    record = scan_registry.get(scan_id)
    assert record is not None
    return ScanControlResponse(ok=True, scan_id=scan_id, status=record.status, phase=record.phase)


@router.post("/scans/{scan_id}/stop", response_model=ScanControlResponse)
def stop_scan(scan_id: str, current_user: dict = Depends(get_current_user)) -> ScanControlResponse:
    ensure_scan_owner(scan_id, current_user)
    if not scan_registry.stop(scan_id):
        raise HTTPException(status_code=409, detail="Scan cannot be stopped in its current state")
    record = scan_registry.get(scan_id)
    assert record is not None
    return ScanControlResponse(ok=True, scan_id=scan_id, status=record.status, phase=record.phase)


@router.get("/scans/{scan_id}/reports/{kind}")
def download_report(scan_id: str, kind: str) -> FileResponse:
    record = scan_registry.get(scan_id)
    if not record:
        raise HTTPException(status_code=404, detail="Scan not found")
        
    if kind not in {"txt", "html", "pdf", "sarif"}:
        raise HTTPException(status_code=404, detail="Report not found")

    if record.status == "completed":
        report_document = record.to_dict()
        record.reports = report_store.write_report_bundle(record.id, report_document)
        scan_registry.save(record.id)

    report_path = record.reports.get(kind)
    if report_path:
        try:
            safe_report_path = resolve_owned_report_path(report_path)
            basename = report_store._report_basename(record.target)
            filename = f"{basename}.{kind}"
            media_type_map = {
                "txt": "text/plain",
                "html": "text/html",
                "pdf": "application/pdf",
                "sarif": "application/json",
            }
            media_type = media_type_map.get(kind, "application/octet-stream")
            return FileResponse(
                safe_report_path,
                media_type=media_type,
                filename=filename,
            )
        except HTTPException:
            pass
            
    directory = report_store.report_dir(scan_id)
    compatibility_path = directory / f"report.{kind}"
    try:
        safe_compatibility_path = resolve_owned_report_path(str(compatibility_path))
        basename = report_store._report_basename(record.target)
        filename = f"{basename}.{kind}"
        media_type_map = {
            "txt": "text/plain",
            "html": "text/html",
            "pdf": "application/pdf",
            "sarif": "application/json",
        }
        media_type = media_type_map.get(kind, "application/octet-stream")
        return FileResponse(
            safe_compatibility_path,
            media_type=media_type,
            filename=filename,
        )
    except HTTPException:
        pass
    raise HTTPException(status_code=404, detail="Report not found")


@router.get("/scans/{scan_id}/cicd-summary")
def get_cicd_summary(scan_id: str, fail_on_severity: str = "high", current_user: dict = Depends(get_current_user)) -> dict:
    record = ensure_scan_owner(scan_id, current_user)

    if record.status != "completed":
        return {
            "exitCode": 0,
            "status": record.status,
            "message": f"Scan is still {record.status}",
            "findingsCount": 0,
            "severityBreakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        }

    findings = record.findings or []
    severity_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

    severity_levels = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    fail_level = severity_levels.get(fail_on_severity.lower(), 3)

    has_failing_severity = False

    for finding in findings:
        severity = finding.get("severity", "info").lower()
        severity_breakdown[severity] = severity_breakdown.get(severity, 0) + 1

        if severity_levels.get(severity, 0) >= fail_level:
            has_failing_severity = True

    exit_code = 1 if has_failing_severity else 0

    return {
        "exitCode": exit_code,
        "status": record.status,
        "target": record.target,
        "scanId": record.id,
        "findingsCount": len(findings),
        "severityBreakdown": severity_breakdown,
        "failOnSeverity": fail_on_severity,
        "message": f"Scan completed with {len(findings)} findings. Exit code: {exit_code}",
        "timestamp": record.updated_at or record.created_at
    }
