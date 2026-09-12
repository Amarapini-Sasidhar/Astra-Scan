import asyncio
import sys
from types import SimpleNamespace

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.runtime.scan_registry import ScanRecord
from app.services import scanner as scanner_module
from app.services.scanner import AstraNativeScanner


def test_scan_timeout_marks_failure() -> None:
    async def run_test() -> ScanRecord:
        record = ScanRecord(id="timeout-scan", target="http://10.255.255.1/")
        await AstraNativeScanner().run(
            record,
            config={
                "scan_timeout_seconds": 0.01,
                "enable_passive": True,
                "enable_active": False,
                "enable_form_attacks": False,
            },
        )
        return record

    record = asyncio.run(run_test())
    assert record.status == "failed"
    assert "timed out" in (record.error or "")


def test_scan_timeout_with_partial_findings_completes(monkeypatch) -> None:
    class DummyFinding:
        def __init__(self, row: dict) -> None:
            self._row = row

        def to_dict(self) -> dict:
            return dict(self._row)

    class DummyResponse:
        def __init__(self, url: str) -> None:
            self.url = url
            self.headers = {}
            self.text = "<html></html>"
            self.status_code = 200
            self.elapsed = SimpleNamespace(total_seconds=lambda: 0.01)

    async def fake_get(self, url: str, **kwargs):  # noqa: ANN001
        return DummyResponse(url)

    async def fake_assess(self, target: str, **kwargs):  # noqa: ANN001
        return [], []

    async def fake_crawl(self, target: str, **kwargs):  # noqa: ANN001
        return SimpleNamespace(pages=[target], forms=[], parameterized=[], js_assets=[], js_routes=[])

    async def fake_probe(self, target: str, **kwargs):  # noqa: ANN001
        await asyncio.sleep(0.02)
        return [], []

    async def fake_checkpoint(scan_id: str, **kwargs) -> None:
        return None

    scanner = AstraNativeScanner()
    monkeypatch.setattr(scanner_module.scan_registry, "save", lambda scan_id: None)
    monkeypatch.setattr(scanner_module.scan_registry, "checkpoint", fake_checkpoint)
    monkeypatch.setattr(scanner.port_probe, "assess", fake_assess.__get__(scanner.port_probe, type(scanner.port_probe)))
    monkeypatch.setattr(
        scanner.passive_rules,
        "evaluate",
        lambda url, response: [
            DummyFinding(
                {
                    "title": "Missing Security Header: content-security-policy",
                    "category": "missing-security-header",
                    "severity": "medium",
                    "confidence": "high",
                    "url": url,
                    "evidence": {"response_status": 200},
                    "risk_score": 5.0,
                }
            )
        ],
    )
    monkeypatch.setattr(scanner_module.RequestEngine, "normalize", staticmethod(lambda target: target))
    monkeypatch.setattr(scanner_module.RequestEngine, "get", fake_get)
    monkeypatch.setattr(scanner_module.SameDomainCrawler, "crawl", fake_crawl)
    monkeypatch.setattr(scanner_module.SurfaceProbeEngine, "probe", fake_probe)
    monkeypatch.setattr(scanner_module, "fingerprint_technologies", lambda response=None, crawl_summary=None: [])
    monkeypatch.setattr(scanner_module.report_store, "write_report_bundle", lambda scan_id, report_document: {"sarif": f"{scan_id}.sarif"})
    monkeypatch.setattr(scanner_module.email_alert_service, "enabled", lambda: False)

    async def run_test() -> ScanRecord:
        record = ScanRecord(id="timeout-partial", target="http://example.com/")
        await scanner.run(
            record,
            config={
                "scan_timeout_seconds": 0.01,
                "enable_passive": True,
                "enable_active": False,
                "enable_form_attacks": False,
            },
        )
        return record

    record = asyncio.run(run_test())

    assert record.error is None, f"Scan failed with error: {record.error}"
    assert record.status == "completed", f"Status is {record.status}, expected completed. Error: {record.error}"
    assert record.summary.get("partial_scan") is True
    assert "time budget" in str(record.summary.get("completion_reason", "")).lower()
    assert len(record.findings) == 1
    assert record.reports["sarif"] == "timeout-partial.sarif"
