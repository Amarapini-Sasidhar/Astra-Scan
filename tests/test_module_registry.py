from types import SimpleNamespace

from app.services.module_registry import initialize_modules, module_complete, module_fail, module_start


def test_module_registry_records_duration_and_failure():
    record = SimpleNamespace(summary={}, updated_at="2026-05-30T10:00:00+00:00")
    initialize_modules(record)

    module_start(record, "target_normalization", target="https://example.test")
    record.updated_at = "2026-05-30T10:00:02+00:00"
    module_complete(record, "target_normalization", normalized_target="https://example.test")

    module_start(record, "crawler", max_pages=30)
    record.updated_at = "2026-05-30T10:00:05+00:00"
    module_fail(record, "crawler", "timeout")

    modules = record.summary["modules"]
    assert modules["target_normalization"]["duration_ms"] == 2000
    assert modules["target_normalization"]["details"]["normalized_target"] == "https://example.test"
    assert modules["crawler"]["status"] == "failed"
    assert modules["crawler"]["duration_ms"] == 3000
    assert modules["crawler"]["details"]["error"] == "timeout"
