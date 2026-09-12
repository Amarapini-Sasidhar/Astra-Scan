import sys
from pathlib import Path
from datetime import datetime, timedelta, timezone

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.services.schedule_store import ScheduleStore


def test_schedule_store_tolerates_corrupt_json(tmp_path: Path) -> None:
    store = ScheduleStore()
    store.root = tmp_path
    store.path = tmp_path / "schedules.json"
    store.path.write_text("{not-json", encoding="utf-8")

    assert store.list() == []


def test_schedule_store_rejects_duplicate_active_schedule(tmp_path: Path) -> None:
    store = ScheduleStore()
    store.root = tmp_path
    store.path = tmp_path / "schedules.json"
    when = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    store.create("https://example.test", when)

    try:
        store.create("https://example.test", when)
        assert False, "Expected duplicate schedule to be rejected"
    except ValueError as exc:
        assert "equivalent active schedule" in str(exc)


def test_schedule_store_persists_scan_config(tmp_path: Path) -> None:
    store = ScheduleStore()
    store.root = tmp_path
    store.path = tmp_path / "schedules.json"
    when = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    row = store.create("https://example.test", when, scan_config={"port_probe_profile": "enterprise-likely"})

    assert row["scan_config"]["port_probe_profile"] == "enterprise-likely"
    assert store.list()[0]["scan_config"]["port_probe_profile"] == "enterprise-likely"


def test_schedule_store_marks_invalid_timestamp_failed(tmp_path: Path) -> None:
    store = ScheduleStore()
    store.root = tmp_path
    store.path = tmp_path / "schedules.json"
    rows = [
        {
            "id": "bad",
            "target": "https://example.test",
            "scheduled_at": "not-a-date",
            "status": "scheduled",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "launched_scan_id": None,
            "last_error": None,
            "auth": {},
        },
        {
            "id": "good",
            "target": "https://example.test",
            "scheduled_at": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
            "status": "scheduled",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "launched_scan_id": None,
            "last_error": None,
            "auth": {},
        },
    ]
    store._write(rows)

    due = store.due()
    current = {row["id"]: row for row in store.list()}

    assert [row["id"] for row in due] == ["good"]
    assert current["bad"]["status"] == "failed"
    assert current["bad"]["last_error"] == "Invalid schedule timestamp"
