import sys

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.models.finding import Evidence
from app.services.correlation import correlate_findings
from app.services.taxonomy import build_finding, build_owasp_top10_summary


def test_taxonomy_enrichment_and_correlation() -> None:
    first = build_finding(
        category="xss",
        title="Reflected XSS",
        severity="high",
        confidence="medium",
        url="https://example.test/a?query=1",
        description="reflected",
        remediation="encode output",
        evidence=Evidence(request_method="GET", url="https://example.test/a?query=1", payload="<svg>", parameter="query"),
        tags=["active"],
    )
    second = build_finding(
        category="xss",
        title="Reflected XSS",
        severity="high",
        confidence="medium",
        url="https://example.test/b?query=2",
        description="reflected",
        remediation="encode output",
        evidence=Evidence(request_method="GET", url="https://example.test/b?query=2", payload="<svg>", parameter="query"),
        tags=["active"],
    )

    rows = correlate_findings([first.to_dict(), second.to_dict()])

    assert len(rows) == 1
    assert rows[0]["alert_ref"] == "ASTRA-XSS-001"
    assert rows[0]["cwe_id"] == 79
    assert rows[0]["owasp_category"] == "A05:2025 - Injection"
    assert rows[0]["instance_count"] == 2
    assert len(rows[0]["affected_urls"]) == 2


def test_owasp_top10_summary_excludes_auth_required_operational_categories() -> None:
    finding = build_finding(
        category="html-injection",
        title="Context-Aware HTML Injection",
        severity="medium",
        confidence="high",
        url="https://example.test/?q=1",
        description="HTML was reflected.",
        remediation="Encode output.",
        evidence=Evidence(request_method="GET", url="https://example.test/?q=1", payload="<b>", parameter="q"),
    ).to_dict()

    summary = build_owasp_top10_summary([finding])

    assert summary["version"] == "OWASP Top 10:2025"
    assert "A07:2025 - Authentication Failures" in summary["excluded"]
    assert summary["coverage"]["A05:2025"]["finding_count"] == 1
    assert summary["coverage"]["A07:2025"]["status"] == "excluded-auth-required-or-operational"
