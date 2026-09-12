from typing import Any

from app.runtime.scan_registry import ScanRecord


MODULE_ORDER = [
    "target_normalization",
    "port_assessment",
    "passive_analysis",
    "crawler",
    "active_parameter_validation",
    "form_attack_engine",
    "correlation",
    "reporting",
]


def initialize_modules(record: ScanRecord) -> None:
    record.summary["modules"] = {
        name: {"status": "pending", "started_at": None, "completed_at": None, "duration_ms": None, "details": {}}
        for name in MODULE_ORDER
    }


def module_start(record: ScanRecord, name: str, **details: Any) -> None:
    modules = record.summary.setdefault("modules", {})
    current = modules.setdefault(
        name,
        {"status": "pending", "started_at": None, "completed_at": None, "duration_ms": None, "details": {}},
    )
    current["status"] = "running"
    current["started_at"] = record.updated_at
    current["completed_at"] = None
    current["duration_ms"] = None
    if details:
        current["details"].update(details)


def module_complete(record: ScanRecord, name: str, **details: Any) -> None:
    modules = record.summary.setdefault("modules", {})
    current = modules.setdefault(
        name,
        {"status": "pending", "started_at": None, "completed_at": None, "duration_ms": None, "details": {}},
    )
    current["status"] = "completed"
    current["completed_at"] = record.updated_at
    current["duration_ms"] = _duration_ms(current.get("started_at"), current.get("completed_at"))
    if details:
        current["details"].update(details)


def module_fail(record: ScanRecord, name: str, error: str) -> None:
    modules = record.summary.setdefault("modules", {})
    current = modules.setdefault(
        name,
        {"status": "pending", "started_at": None, "completed_at": None, "duration_ms": None, "details": {}},
    )
    current["status"] = "failed"
    current["completed_at"] = record.updated_at
    current["duration_ms"] = _duration_ms(current.get("started_at"), current.get("completed_at"))
    current["details"]["error"] = error


def _duration_ms(started_at: Any, completed_at: Any) -> int | None:
    try:
        if not started_at or not completed_at:
            return None
        start_text = str(started_at).replace("Z", "+00:00")
        end_text = str(completed_at).replace("Z", "+00:00")
        from datetime import datetime

        delta = datetime.fromisoformat(end_text) - datetime.fromisoformat(start_text)
        return max(0, int(delta.total_seconds() * 1000))
    except Exception:
        return None
