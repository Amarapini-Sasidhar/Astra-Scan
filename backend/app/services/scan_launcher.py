import asyncio

from app.runtime.scan_registry import scan_registry
from app.services.ml_pipeline import dataset_summary
from app.services.scanner import AstraNativeScanner
from app.services.email_alerts import email_alert_service
from datetime import datetime, timezone


scanner = AstraNativeScanner()
DEFAULT_SCAN_CONFIG = {
    "max_pages": 80,
    "max_candidates": 100,
    "max_forms": 20,
    "port_probe_profile": "enterprise-likely",
    "port_probe_concurrency": 96,
    "passive_analysis_concurrency": 32,
    "enable_passive": True,
    "enable_active": True,
    "enable_form_attacks": True,
    "enable_time_probes": True,
    "scan_timeout_seconds": None,
    "max_raw_findings": 500,
    "active_validation_concurrency": 32,
    "form_validation_concurrency": 16,
    "retry_attempts": 2,
    "retry_backoff_ms": 150,
}
MAX_ACTIVE_SCANS = 3
MAX_PENDING_SCANS = 12
_launch_queue: asyncio.Queue[tuple[object, dict | None, dict | None]] | None = None
_worker_tasks: list[asyncio.Task] = []


def summarize_auth_context(auth_context: dict | None) -> dict:
    auth_context = dict(auth_context or {})
    return {
        "has_cookies": bool(auth_context.get("cookies")),
        "has_headers": bool(auth_context.get("headers")),
        "has_bearer_token": bool(auth_context.get("bearer_token")),
        "has_login_bootstrap": bool(auth_context.get("login_url") and auth_context.get("username") is not None and auth_context.get("password") is not None),
        "login_url": str(auth_context.get("login_url") or "") if auth_context.get("login_url") else None,
    }


async def launch_scan(
    target: str,
    *,
    source: str = "manual",
    auth_context: dict | None = None,
    scan_config: dict | None = None,
    owner_user_id: str | None = None,
    owner_email: str | None = None,
) -> object:
    global _launch_queue
    if scan_registry.active_count() >= MAX_PENDING_SCANS:
        raise RuntimeError("Maximum pending scans reached")
    record = scan_registry.create(
        target,
        auth_summary=summarize_auth_context(auth_context),
        owner_user_id=owner_user_id,
        owner_email=owner_email,
    )
    record.summary["launch_source"] = source
    record.summary["ml_dataset"] = dataset_summary()
    record.summary["orchestration"] = {
        "mode": "central-queue",
        "max_active_scans": MAX_ACTIVE_SCANS,
        "max_pending_scans": MAX_PENDING_SCANS,
    }
    if auth_context:
        record.summary["auth_enabled"] = True
    record.log("info", f"Scan created from {source}")
    scan_registry.save(record.id)
    _ensure_workers()
    assert _launch_queue is not None
    await _launch_queue.put((record, auth_context, scan_config))
    scan_registry.save(record.id)
    
    # Notify admin about new scan (fire-and-forget)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    # For scheduled scans, IP is localhost context
    asyncio.get_event_loop().run_in_executor(
        None,
        email_alert_service.notify_admin_scan_started,
        owner_email or "unknown",
        target,
        record.id,
        "127.0.0.1" if source == "schedule" else "system",
        ts,
    )
    
    return record


def _ensure_workers() -> None:
    global _launch_queue
    if _launch_queue is None:
        _launch_queue = asyncio.Queue()
    alive = [task for task in _worker_tasks if not task.done()]
    _worker_tasks[:] = alive
    while len(_worker_tasks) < MAX_ACTIVE_SCANS:
        worker_index = len(_worker_tasks) + 1
        _worker_tasks.append(asyncio.create_task(_queue_worker(worker_index), name=f"scan-worker:{worker_index}"))


async def _queue_worker(worker_index: int) -> None:
    assert _launch_queue is not None
    while True:
        record, auth_context, scan_config = await _launch_queue.get()
        if scan_registry.is_stop_requested(record.id):
            _launch_queue.task_done()
            continue
        config = DEFAULT_SCAN_CONFIG.copy()
        config.update(scan_config or {})
        if auth_context:
            config["auth_context"] = auth_context
        record.summary.setdefault("orchestration", {})
        record.summary["orchestration"].update(
            {
                "worker": worker_index,
                "active_validation_concurrency": int(config.get("active_validation_concurrency", 32)),
                "form_validation_concurrency": int(config.get("form_validation_concurrency", 16)),
                "retry_attempts": int(config.get("retry_attempts", 2)),
                "retry_backoff_ms": int(config.get("retry_backoff_ms", 150)),
            }
        )
        scan_registry.save(record.id)

        async def runner() -> None:
            try:
                await scanner.run(record, config=config)
            finally:
                scan_registry.complete(record.id)
                _launch_queue.task_done()

        task = asyncio.create_task(runner(), name=f"scan:{record.id}")
        scan_registry.attach_task(record.id, task)
        await task

