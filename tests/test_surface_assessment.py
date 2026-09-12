import sys

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.services.crawler import CrawlerResult, DiscoveredForm
from app.services.surface_assessment import analyze_authorization_posture


def test_authorization_posture_assessment_flags_sensitive_routes_and_identifier_params() -> None:
    crawl = CrawlerResult(
        pages=[
            "https://example.test/",
            "https://example.test/admin",
            "https://example.test/internal/jobs",
            "https://example.test/api/users?id=1",
        ],
        parameterized=[{"url": "https://example.test/api/users?id=1", "parameters": ["id"], "source": "crawl"}],
        forms=[DiscoveredForm(method="GET", action="https://example.test/search", fields=[])],
    )

    findings, summary = analyze_authorization_posture("https://example.test/", crawl)
    titles = {finding.title for finding in findings}

    assert "Sensitive Route Surface Exposed" in titles
    assert "Privilege Boundary Review Needed" in titles
    assert summary["sensitive_route_count"] == 2
    assert "id" in summary["resource_identifier_parameters"]
    assert summary["resource_route_count"] == 1
    assert summary["exposed_resource_examples"]
    assert summary["route_clusters"]
