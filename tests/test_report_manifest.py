import json
from pathlib import Path

from app.services.report_store import ReportStore


def test_report_bundle_includes_manifest(tmp_path, monkeypatch):
    store = ReportStore()
    monkeypatch.setattr(store, "root", tmp_path)
    report = {
        "id": "scan-1",
        "target": "http://example.test",
        "status": "completed",
        "created_at": "2026-05-30T00:00:00+00:00",
        "updated_at": "2026-05-30T00:00:01+00:00",
        "findings": [],
        "summary": {"technology_fingerprints": [{"product": "nginx", "source": "header:server", "evidence": "nginx/1.24.0"}]},
    }
    outputs = store.write_report_bundle("scan-1", report)
    manifest_path = Path(outputs["manifest"])
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["artifact_count"] == 4
    assert str(manifest["integrity"]).startswith("sha256:")
    assert {"sarif", "txt", "html", "pdf"} <= set(manifest["artifacts"].keys())
    for row in manifest["artifacts"].values():
        assert len(str(row["sha256"])) == 64
        assert int(row["size_bytes"]) > 0
