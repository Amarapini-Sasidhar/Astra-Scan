import asyncio
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.services.fs_utils import atomic_write_json
from app.services.report_store import report_store


RUNTIME_ROOT = settings.data_root / "scans"
RUNTIME_ROOT.mkdir(parents=True, exist_ok=True)
MAX_SCAN_RECORDS = 250


class ScanStopped(Exception):
    pass


def now_iso() -> str:
    return datetime.now().astimezone().isoformat()


@dataclass
class ScanRecord:
    id: str
    target: str
    owner_user_id: str | None = None
    owner_email: str | None = None
    status: str = "queued"
    phase: str = "created"
    progress: int = 0
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)
    findings: list[dict[str, Any]] = field(default_factory=list)
    endpoints: list[dict[str, Any]] = field(default_factory=list)
    logs: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    project_id: str | None = None
    project_name: str | None = None
    project_scope: str | None = None
    policy_id: str | None = None
    policy_name: str | None = None
    reports: dict[str, str] = field(default_factory=dict)
    auth_summary: dict[str, Any] = field(default_factory=dict)

    def touch(self) -> None:
        self.updated_at = now_iso()

    def log(self, level: str, message: str, **extra: Any) -> None:
        entry = {"time": now_iso(), "level": level, "message": message}
        if extra:
            entry.update(extra)
        self.logs.append(entry)
        if len(self.logs) > 500:
            self.logs = self.logs[-500:]
        self.touch()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "target": self.target,
            "owner_user_id": self.owner_user_id,
            "owner_email": self.owner_email,
            "status": self.status,
            "phase": self.phase,
            "progress": self.progress,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "findings": self.findings,
            "endpoints": self.endpoints,
            "logs": self.logs,
            "summary": self.summary,
            "error": self.error,
            "project_id": self.project_id,
            "project_name": self.project_name,
            "project_scope": self.project_scope,
            "policy_id": self.policy_id,
            "policy_name": self.policy_name,
            "reports": self.reports,
            "auth_summary": self.auth_summary,
        }


class ScanRegistry:
    def __init__(self) -> None:
        self._records: dict[str, ScanRecord] = {}
        self._tasks: dict[str, asyncio.Task] = {}
        self._pause_events: dict[str, asyncio.Event] = {}
        self._stop_flags: set[str] = set()
        self._load_existing()

    def _scan_path(self, scan_id: str) -> Path:
        return RUNTIME_ROOT / f"{scan_id}.json"

    def _persist(self, record: ScanRecord) -> None:
        atomic_write_json(self._scan_path(record.id), record.to_dict())

    def _load_existing(self) -> None:
        for path in sorted(RUNTIME_ROOT.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                record = ScanRecord(**data)
                if record.status in {"queued", "running", "paused", "stopping"}:
                    record.status = "interrupted"
                    record.phase = "interrupted"
                    record.summary["recovery"] = {
                        "recoverable": False,
                        "reason": "The prior runtime stopped before scan completion.",
                    }
                    record.logs.append({"time": now_iso(), "level": "warning", "message": "Scan marked interrupted after runtime restart"})
                    record.touch()
                    atomic_write_json(path, record.to_dict())
                self._records[record.id] = record
            except Exception:
                continue

    def create(
        self,
        target: str,
        *,
        project_id: str | None = None,
        project_name: str | None = None,
        project_scope: str | None = None,
        policy_id: str | None = None,
        policy_name: str | None = None,
        auth_summary: dict[str, Any] | None = None,
        owner_user_id: str | None = None,
        owner_email: str | None = None,
    ) -> ScanRecord:
        record = ScanRecord(
            id=str(uuid.uuid4()),
            target=target,
            owner_user_id=owner_user_id,
            owner_email=owner_email,
            project_id=project_id,
            project_name=project_name,
            project_scope=project_scope,
            policy_id=policy_id,
            policy_name=policy_name,
            auth_summary=auth_summary or {},
        )
        self._records[record.id] = record
        self._pause_events[record.id] = asyncio.Event()
        self._pause_events[record.id].set()
        self._persist(record)
        self._prune_records()
        return record

    def all(self) -> list[ScanRecord]:
        return sorted(self._records.values(), key=lambda item: item.created_at, reverse=True)

    def get(self, scan_id: str) -> ScanRecord | None:
        return self._records.get(scan_id)

    def save(self, scan_id: str) -> None:
        record = self.get(scan_id)
        if record:
            self._persist(record)

    def attach_task(self, scan_id: str, task: asyncio.Task) -> None:
        self._tasks[scan_id] = task
        self._pause_events.setdefault(scan_id, asyncio.Event()).set()

    def pause(self, scan_id: str) -> bool:
        record = self.get(scan_id)
        event = self._pause_events.get(scan_id)
        if not record or not event or record.status not in {"running", "queued"}:
            return False
        event.clear()
        record.status = "paused"
        record.phase = "paused"
        record.log("control", "Pause requested")
        self.save(scan_id)
        return True

    def resume(self, scan_id: str) -> bool:
        record = self.get(scan_id)
        event = self._pause_events.get(scan_id)
        if not record or not event or record.status != "paused":
            return False
        event.set()
        record.status = "running"
        record.phase = "resuming"
        record.log("control", "Resume requested")
        self.save(scan_id)
        return True

    def is_stop_requested(self, scan_id: str) -> bool:
        return scan_id in self._stop_flags

    def stop(self, scan_id: str) -> bool:
        record = self.get(scan_id)
        if not record or record.status in {"completed", "failed", "stopped"}:
            return False
        self._stop_flags.add(scan_id)
        event = self._pause_events.get(scan_id)
        if event:
            event.set()
        record.status = "stopped"
        record.phase = "stopping"
        record.log("control", "Stop requested")
        self.save(scan_id)
        return True

    async def checkpoint(self, scan_id: str) -> None:
        event = self._pause_events.get(scan_id)
        if event is None:
            event = asyncio.Event()
            event.set()
            self._pause_events[scan_id] = event
        if not event.is_set():
            record = self.get(scan_id)
            if record and record.status != "paused":
                record.status = "paused"
                record.phase = "paused"
                record.log("control", "Execution paused")
                self.save(scan_id)
            await event.wait()
            record = self.get(scan_id)
            if record and record.status != "stopped":
                record.status = "running"
                record.phase = "resumed"
                record.log("control", "Execution resumed")
                self.save(scan_id)
        if scan_id in self._stop_flags:
            raise ScanStopped(scan_id)

    def complete(self, scan_id: str) -> None:
        self._tasks.pop(scan_id, None)
        self._stop_flags.discard(scan_id)
        self._pause_events.pop(scan_id, None)
        self.save(scan_id)

    def delete(self, scan_id: str) -> bool:
        record = self._records.pop(scan_id, None)
        if not record:
            return False
        self._pause_events.pop(scan_id, None)
        self._stop_flags.discard(scan_id)
        task = self._tasks.pop(scan_id, None)
        if task and not task.done():
            task.cancel()
        try:
            self._scan_path(scan_id).unlink(missing_ok=True)
        except Exception:
            pass
        report_store.delete_bundle(scan_id)
        return True

    def active_count(self) -> int:
        return sum(1 for record in self._records.values() if record.status in {"queued", "running", "paused", "stopping"})

    def _prune_records(self) -> None:
        if len(self._records) <= MAX_SCAN_RECORDS:
            return
        removable = sorted(
            (record for record in self._records.values() if record.status in {"completed", "failed", "stopped", "interrupted"}),
            key=lambda item: item.created_at,
        )
        while len(self._records) > MAX_SCAN_RECORDS and removable:
            record = removable.pop(0)
            self._records.pop(record.id, None)
            self._pause_events.pop(record.id, None)
            self._stop_flags.discard(record.id)
            self._tasks.pop(record.id, None)
            try:
                self._scan_path(record.id).unlink(missing_ok=True)
            except Exception:
                continue
            report_store.delete_bundle(record.id)


scan_registry = ScanRegistry()
