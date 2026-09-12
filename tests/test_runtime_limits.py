import asyncio
import sys

import pytest

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.runtime.scan_registry import ScanRecord, scan_registry
from app.services.scan_launcher import MAX_PENDING_SCANS, launch_scan


def test_active_scan_limit_is_enforced() -> None:
    created: list[str] = []
    try:
        for index in range(MAX_PENDING_SCANS):
            record = scan_registry.create(f"https://example{index}.test")
            record.status = "running"
            scan_registry.save(record.id)
            created.append(record.id)

        with pytest.raises(RuntimeError, match="Maximum pending scans reached"):
            asyncio.run(launch_scan("https://overflow.test"))
    finally:
        for scan_id in created:
            record = scan_registry.get(scan_id)
            if record:
                record.status = "stopped"
                scan_registry.save(scan_id)
