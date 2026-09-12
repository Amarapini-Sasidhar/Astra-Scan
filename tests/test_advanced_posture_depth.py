import asyncio

from app.services.advanced_abuse_review import AdvancedAbuseReviewEngine
from app.services.crawler import CrawlerResult, DiscoveredForm


class MockElapsed:
    def total_seconds(self):
        return 0.05


class MockResponse:
    def __init__(self, url: str, text: str, status_code: int = 200, headers: dict | None = None):
        self.url = url
        self.text = text
        self.status_code = status_code
        self.headers = headers or {"content-type": "application/json"}
        self.elapsed = MockElapsed()


class MockEngine:
    def __init__(self, responses: dict[str, MockResponse]):
        self.responses = responses

    async def get(self, url: str, **kwargs):
        return self.responses[url]

    async def request(self, method: str, url: str, **kwargs):
        return self.responses[url]


def run(coro):
    return asyncio.run(coro)


def test_openapi_schema_review_flags_missing_security_for_sensitive_ops():
    target = "https://example.test/"
    schema_url = "https://example.test/openapi.json"
    schema = {
        "openapi": "3.0.0",
        "paths": {
            "/users/{id}": {
                "get": {"summary": "Get user"},
                "delete": {"summary": "Delete user"},
            },
            "/billing/invoices": {
                "post": {"summary": "Create invoice"}
            },
        }
    }
    engine = MockEngine({
        schema_url: MockResponse(schema_url, __import__("json").dumps(schema)),
    })
    review = AdvancedAbuseReviewEngine(engine)
    findings, summary = run(review.review(target, CrawlerResult(pages=[], parameterized=[], forms=[])))

    titles = {finding.title for finding in findings}
    assert "OpenAPI/Swagger Schema Exposed" in titles
    assert "Sensitive API Operations Lack Declared Security Requirements" in titles
    assert summary["advanced_findings"] >= 2


def test_openapi_schema_active_review_flags_unexpected_get_acceptance():
    target = "https://example.test/"
    schema_url = "https://example.test/openapi.json"
    route_url = "https://example.test/admin/reindex"
    schema = {
        "openapi": "3.0.0",
        "paths": {
            "/admin/reindex": {
                "post": {"summary": "Reindex admin data"},
            },
        },
    }
    engine = MockEngine({
        schema_url: MockResponse(schema_url, __import__("json").dumps(schema)),
        route_url: MockResponse(route_url, '{"ok":true}'),
    })
    review = AdvancedAbuseReviewEngine(engine)
    findings, _ = run(review.review(target, CrawlerResult(pages=[], parameterized=[], forms=[])))

    titles = {finding.title for finding in findings}
    assert "API Surface Accepted Unexpected Method or Payload Patterns" in titles


def test_upload_posture_uses_accept_and_multiple_signals():
    target = "https://example.test/"
    crawl = CrawlerResult(
        pages=[],
        parameterized=[],
        forms=[
            DiscoveredForm(
                method="POST",
                action="https://example.test/upload",
                enctype="multipart/form-data",
                fields=[
                    {"name": "avatar", "type": "file", "value": "", "accept": "image/svg+xml,*/*", "multiple": True},
                ],
            )
        ],
    )
    review = AdvancedAbuseReviewEngine(MockEngine({}))
    findings, _ = run(review.review(target, crawl))

    upload = next(f for f in findings if f.category == "upload-abuse-posture")
    assert upload.severity == "high"
    assert any("Accept attributes" in note for note in upload.evidence.notes)
    assert any("Multiple file support" in note for note in upload.evidence.notes)


def test_authorization_posture_groups_resource_routes():
    target = "https://example.test/"
    crawl = CrawlerResult(
        pages=[
            "https://example.test/users/100",
            "https://example.test/users/101",
            "https://example.test/orders/4001",
        ],
        parameterized=[],
        forms=[],
    )
    engine = MockEngine({
        "https://example.test/users/100": MockResponse("https://example.test/users/100", '{"id":100,"role":"user"}'),
        "https://example.test/users/101": MockResponse("https://example.test/users/101", '{"id":101,"role":"user"}'),
        "https://example.test/orders/4001": MockResponse("https://example.test/orders/4001", '{"id":4001,"status":"open"}'),
    })
    review = AdvancedAbuseReviewEngine(engine)
    findings, _ = run(review.review(target, crawl))

    authz = next(f for f in findings if f.category == "authorization-posture")
    assert "Repeated Resource Identifier Exposure Pattern" == authz.title
    assert any("Related resource routes discovered" in note for note in authz.evidence.notes)
    assert any("Compared response lengths" in note for note in authz.evidence.notes)
