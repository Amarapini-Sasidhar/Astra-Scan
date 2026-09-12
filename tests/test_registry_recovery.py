import json
import sys
from pathlib import Path

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.runtime.scan_registry import ScanRegistry


def test_running_scan_is_marked_interrupted_on_reload(tmp_path: Path) -> None:
    import app.runtime.scan_registry as registry_module

    original_root = registry_module.RUNTIME_ROOT
    registry_module.RUNTIME_ROOT = tmp_path
    registry_module.RUNTIME_ROOT.mkdir(parents=True, exist_ok=True)
    try:
        payload = {
            "id": "scan-1",
            "target": "https://example.test",
            "status": "running",
            "phase": "crawling",
            "progress": 48,
            "created_at": "2026-01-01T00:00:00+00:00",
            "updated_at": "2026-01-01T00:00:00+00:00",
            "findings": [],
            "endpoints": [],
            "logs": [],
            "summary": {},
            "error": None,
            "project_id": None,
            "project_name": None,
            "project_scope": None,
            "policy_id": None,
            "policy_name": None,
            "reports": {},
        }
        (tmp_path / "scan-1.json").write_text(json.dumps(payload), encoding="utf-8")

        registry = ScanRegistry()
        record = registry.get("scan-1")

        assert record is not None
        assert record.status == "interrupted"
        assert record.phase == "interrupted"
        assert record.summary["recovery"]["recoverable"] is False
    finally:
        registry_module.RUNTIME_ROOT = original_root
