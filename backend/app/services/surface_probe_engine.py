from __future__ import annotations

from urllib.parse import urljoin, urlparse

from app.models.finding import Finding
from app.models.finding import Evidence
from app.services.evidence_utils import response_excerpt, safe_headers
from app.services.passive_rules import PassiveRuleEngine
from app.services.payloads import META_FILE_MARKERS, META_FILE_PATHS
from app.services.request_engine import RequestEngine
from app.services.soft404 import build_soft404_baseline, looks_like_soft_404
from app.services.taxonomy import build_finding


PROBE_PATHS = (
    "openapi.json",
    "swagger",
    "swagger-ui",
    "api-docs",
    "graphql",
    "graphiql",
    "playground",
    "socket",
    "socket.io/",
    "robots.txt",
    "sitemap.xml",
    ".well-known/openid-configuration",
    *META_FILE_PATHS,
)

ENTERPRISE_PROBE_PATHS = (
    "admin",
    "backup",
    "backups",
    "api",
    "api/v1",
    "api/v2",
    "internal",
    "manage",
    "console",
    "dashboard",
    "uploads",
    "files",
    "export",
    "download",
    ".git/config",
    ".svn/entries",
    ".env",
    "config.json",
)


class SurfaceProbeEngine:
    def __init__(self, engine: RequestEngine, passive_rules: PassiveRuleEngine) -> None:
        self.engine = engine
        self.passive_rules = passive_rules

    async def probe(self, target: str) -> tuple[list[Finding], list[str]]:
        parsed = urlparse(target)
        root = f"{parsed.scheme}://{parsed.netloc}/"
        base_dir = target if target.endswith("/") else target.rsplit("/", 1)[0] + "/"
        soft404_baseline = await build_soft404_baseline(self.engine, target)
        urls = []
        for probe in (*PROBE_PATHS, *ENTERPRISE_PROBE_PATHS):
            for base in {root, base_dir}:
                candidate = urljoin(base, probe)
                if candidate not in urls:
                    urls.append(candidate)

        findings: list[Finding] = []
        reviewed: list[str] = []
        for candidate in urls:
            try:
                response = await self.engine.get(candidate, follow_redirects=False)
            except Exception:
                continue
            if looks_like_soft_404(response, soft404_baseline):
                continue
            reviewed.append(str(response.url))
            findings.extend(self.passive_rules.evaluate(str(response.url), response))
            meta_finding = self._metadata_file_finding(candidate, response)
            if meta_finding:
                findings.append(meta_finding)
        return findings, reviewed

    @staticmethod
    def _metadata_file_finding(candidate: str, response) -> Finding | None:
        parsed = urlparse(candidate)
        path = parsed.path.lstrip("/")
        markers = META_FILE_MARKERS.get(path)
        if not markers:
            return None

        content_type = response.headers.get("content-type", "").lower()
        body_lower = response.text[:20000].lower()
        header_lower = " ".join(f"{key}: {value}" for key, value in response.headers.items()).lower()
        marker_hits = [marker for marker in markers if marker.lower() in body_lower or marker.lower() in header_lower]
        if not marker_hits:
            if path.endswith((".zip", ".tar.gz", ".sqlite")) and "html" not in content_type and response.content:
                marker_hits = ["binary-looking exposed artifact"]
            else:
                return None

        severity = "high" if path.startswith((".git", ".env")) or path.endswith((".sqlite", ".zip", ".tar.gz")) else "medium"
        title = "Sensitive Metadata File Exposed"
        if path in {"swagger.json", "openapi.json", "api-docs"}:
            title = "API Metadata Document Exposed"
            severity = "low"
        elif path.startswith(".well-known/"):
            title = "Well-Known Metadata Document Exposed"
            severity = "info"

        return build_finding(
            category="metadata-exposure",
            title=title,
            severity=severity,
            confidence="high",
            url=str(response.url),
            description="A common metadata, configuration, backup, or discovery document was reachable during surface probing.",
            remediation="Remove sensitive files from the web root, restrict operational endpoints, and publish only intentional discovery documents.",
            evidence=Evidence(
                request_method="GET",
                url=str(response.url),
                payload=path,
                status_code=response.status_code,
                response_time_ms=response.elapsed.total_seconds() * 1000,
                final_url=str(response.url),
                response_headers=safe_headers(response.headers),
                response_excerpt=response_excerpt(response.text),
                notes=[f"Matched metadata markers: {', '.join(marker_hits[:4])}"],
            ),
            tags=["active", "surface", "metadata-file", path],
        )
