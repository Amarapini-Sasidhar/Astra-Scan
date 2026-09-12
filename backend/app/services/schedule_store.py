import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.services.fs_utils import atomic_write_json


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ScheduleStore:
    def __init__(self) -> None:
        self.root = settings.data_root / "schedules"
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / "schedules.json"

    def _read(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        try:
            rows = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            return []
        return rows if isinstance(rows, list) else []

    def _write(self, rows: list[dict[str, Any]]) -> None:
        atomic_write_json(self.path, rows)

    def list(self) -> list[dict[str, Any]]:
        rows = self._read()
        return sorted(rows, key=lambda item: item.get("scheduled_at", ""))

    def create(
        self,
        target: str,
        scheduled_at: str,
        auth: dict[str, Any] | None = None,
        scan_config: dict[str, Any] | None = None,
        owner_user_id: str | None = None,
        owner_email: str | None = None,
    ) -> dict[str, Any]:
        rows = self.list()
        normalized_target = target.strip()
        normalized_time = scheduled_at.strip()
        for row in rows:
            if row.get("target") == normalized_target and row.get("scheduled_at") == normalized_time and row.get("status") == "scheduled":
                raise ValueError("An equivalent active schedule already exists for this target and time")
        row = {
            "id": str(uuid.uuid4()),
            "target": normalized_target,
            "scheduled_at": normalized_time,
            "status": "scheduled",
            "created_at": now_iso(),
            "updated_at": now_iso(),
            "launched_scan_id": None,
            "last_error": None,
            "auth": auth or {},
            "scan_config": scan_config or {},
            "owner_user_id": owner_user_id,
            "owner_email": owner_email,
        }
        rows.append(row)
        self._write(rows)
        return row

    def delete(self, schedule_id: str) -> bool:
        rows = self.list()
        filtered = [row for row in rows if row.get("id") != schedule_id]
        if len(filtered) == len(rows):
            return False
        self._write(filtered)
        return True

    def mark_launched(self, schedule_id: str, scan_id: str) -> None:
        rows = self.list()
        for row in rows:
            if row.get("id") == schedule_id:
                row["status"] = "launched"
                row["launched_scan_id"] = scan_id
                row["updated_at"] = now_iso()
                break
        self._write(rows)

    def mark_failed(self, schedule_id: str, error: str) -> None:
        rows = self.list()
        for row in rows:
            if row.get("id") == schedule_id:
                row["status"] = "failed"
                row["last_error"] = error
                row["updated_at"] = now_iso()
                break
        self._write(rows)

    def due(self) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc)
        due_rows: list[dict[str, Any]] = []
        rows = self.list()
        dirty = False
        for row in rows:
            if row.get("status") != "scheduled":
                continue
            try:
                scheduled = datetime.fromisoformat(str(row.get("scheduled_at")))
            except Exception:
                row["status"] = "failed"
                row["last_error"] = "Invalid schedule timestamp"
                row["updated_at"] = now_iso()
                dirty = True
                continue
            if scheduled.tzinfo is None:
                scheduled = scheduled.replace(tzinfo=timezone.utc)
            if scheduled <= now:
                due_rows.append(row)
        if dirty:
            self._write(rows)
        return due_rows


schedule_store = ScheduleStore()
