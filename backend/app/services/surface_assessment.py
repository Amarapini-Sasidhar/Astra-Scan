from __future__ import annotations

from collections import Counter
from urllib.parse import urlparse

from app.models.finding import Evidence, Finding
from app.services.crawler import CrawlerResult
from app.services.taxonomy import build_finding


SENSITIVE_ROUTE_MARKERS = ("admin", "internal", "manage", "management", "debug", "backup", "console", "config")
IDENTIFIER_PARAMETERS = {"id", "user_id", "account_id", "order_id", "file", "path", "doc", "document", "profile"}


def analyze_authorization_posture(target: str, crawl: CrawlerResult) -> tuple[list[Finding], dict[str, object]]:
    findings: list[Finding] = []
    route_hits: list[str] = []
    exposed_identifier_params: set[str] = set()

    for page in crawl.pages:
        path = urlparse(page).path.lower()
        if any(marker in path for marker in SENSITIVE_ROUTE_MARKERS):
            route_hits.append(page)

    for row in crawl.parameterized:
        for parameter in row.get("parameters", []):
            if str(parameter).lower() in IDENTIFIER_PARAMETERS:
                exposed_identifier_params.add(str(parameter))

    if route_hits:
        findings.append(
            build_finding(
                category="authorization-posture",
                title="Sensitive Route Surface Exposed",
                severity="medium",
                confidence="medium",
                url=route_hits[0],
                description="Route inventory discovered potentially sensitive administrative or operational paths that should be reviewed for access-control exposure.",
                remediation="Review authentication and authorization requirements on administrative, internal, and operational routes and ensure they are not broadly reachable.",
                evidence=Evidence(
                    request_method="GET",
                    url=route_hits[0],
                    payload="surface-route-mapping",
                    notes=[f"Sensitive route markers discovered across {len(route_hits)} crawled page(s)."],
                ),
                tags=["passive", "authorization", "routes"],
            )
        )

    if route_hits and exposed_identifier_params:
        findings.append(
            build_finding(
                category="authorization-posture",
                title="Privilege Boundary Review Needed",
                severity="low",
                confidence="low",
                url=target,
                description="The discovered surface mixes potentially sensitive routes with direct object-style parameters, which deserves an access-control consistency review.",
                remediation="Review whether object references and privileged routes consistently enforce least privilege and resource ownership checks.",
                evidence=Evidence(
                    request_method="GET",
                    url=target,
                    payload="surface-authorization-review",
                    notes=[
                        f"Sensitive routes: {len(route_hits)}",
                        f"Identifier parameters: {', '.join(sorted(exposed_identifier_params))}",
                    ],
                ),
                tags=["passive", "authorization", "posture"],
            )
        )

    summary = {
        "sensitive_route_count": len(route_hits),
        "resource_identifier_parameters": sorted(exposed_identifier_params),
        "route_clusters": _cluster_routes(crawl.pages),
        "resource_route_count": _resource_route_count(crawl.parameterized),
        "exposed_resource_examples": sorted({row.get("url", "") for row in crawl.parameterized if any(str(param).lower() in IDENTIFIER_PARAMETERS for param in row.get("parameters", []))})[:5],
    }
    return findings, summary


def _cluster_routes(pages: list[str]) -> list[dict[str, object]]:
    counter: Counter[str] = Counter()
    for page in pages:
        path = urlparse(page).path.strip("/")
        if not path:
            counter["/"] += 1
            continue
        head = path.split("/", 1)[0]
        counter[f"/{head}"] += 1
    return [{"route": route, "count": count} for route, count in counter.most_common(10)]


def _resource_route_count(rows: list[dict]) -> int:
    count = 0
    for row in rows:
        if any(str(param).lower() in IDENTIFIER_PARAMETERS for param in row.get("parameters", [])):
            count += 1
    return count
