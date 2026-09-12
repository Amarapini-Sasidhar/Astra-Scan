from __future__ import annotations

import base64
import json
import re
from urllib.parse import urljoin, urlparse

from app.models.finding import Evidence, Finding
from app.services.crawler import CrawlerResult
from app.services.evidence_utils import response_excerpt, safe_headers
from app.services.request_engine import RequestEngine
from app.services.taxonomy import build_finding


JWT_RE = re.compile(r"\beyJ[a-zA-Z0-9_-]{6,}\.[a-zA-Z0-9_-]{6,}\.[a-zA-Z0-9_-]{2,}\b")
GRAPHQL_CANDIDATES = ("graphql", "api/graphql", "v1/graphql", "query")
WEBSOCKET_CANDIDATES = ("socket.io/", "ws", "websocket", "live", "realtime")
XML_CANDIDATES = ("xml", "api/xml", "soap", "wsdl", "service.wsdl")
API_SCHEMA_CANDIDATES = ("openapi.json", "swagger.json", "swagger/v1/swagger.json", "api-docs", "v3/api-docs")
UPLOAD_ROUTE_MARKERS = ("upload", "file", "avatar", "attachment", "media", "import")
SSRF_ROUTE_MARKERS = ("fetch", "proxy", "webhook", "callback", "import", "preview", "render")
AUTH_ROUTE_MARKERS = ("admin", "manage", "account", "billing", "settings", "profile", "internal")
API_ROUTE_MARKERS = ("api", "rest", "rpc", "ajax", "graphql", "json", "v1", "v2", "v3")
RESOURCE_ROUTE_RE = re.compile(r"/(?:users?|accounts?|orders?|customers?|documents?|profiles?|projects?|invoices?)/(\d+)(?:/|$)", re.IGNORECASE)


class AdvancedAbuseReviewEngine:
    """Enterprise abuse-case review without exploit weaponization."""

    def __init__(self, engine: RequestEngine) -> None:
        self.engine = engine

    async def review(self, target: str, crawl: CrawlerResult, auth_context: dict | None = None) -> tuple[list[Finding], dict[str, object]]:
        findings: list[Finding] = []
        findings.extend(await self._api_schema_review(target))
        findings.extend(await self._api_route_review(target, crawl))
        findings.extend(await self._graphql_review(target))
        findings.extend(await self._websocket_review(target))
        findings.extend(await self._cache_poisoning_review(target))
        findings.extend(await self._jwt_review(target, crawl))
        findings.extend(await self._xxe_posture_review(target, crawl))
        findings.extend(self._ssrf_chain_surface_review(target, crawl))
        findings.extend(await self._authorization_posture_review(target, crawl, auth_context))
        findings.extend(self._upload_posture_review(target, crawl))
        return findings, self._summary(crawl, findings)

    async def _api_route_review(self, target: str, crawl: CrawlerResult) -> list[Finding]:
        candidates = self._api_route_candidates(target, crawl)
        if not candidates:
            return []
        notes = [f"API-like routes discovered from crawl and JavaScript inventory: {len(candidates)}"]
        permissive_notes: list[str] = []
        reviewed = 0
        issues = 0
        for candidate in candidates[:6]:
            reviewed += 1
            try:
                response = await self.engine.get(candidate, follow_redirects=False)
            except Exception:
                response = None
            if response is not None:
                content_type = response.headers.get("content-type", "").lower()
                if "json" in content_type:
                    notes.append(f"{candidate} returned JSON content directly (status {response.status_code}).")
            try:
                options = await self.engine.request("OPTIONS", candidate, follow_redirects=False)
            except Exception:
                options = None
            if options is not None:
                allow = options.headers.get("allow", "") or options.headers.get("access-control-allow-methods", "")
                allow_upper = allow.upper()
                if allow and any(method in allow_upper for method in ("PUT", "PATCH", "DELETE")):
                    issues += 1
                    permissive_notes.append(f"OPTIONS on {candidate} advertised write-capable methods: {allow}.")
            try:
                invalid = await self.engine.request(
                    "POST",
                    candidate,
                    content='{"astra":"invalid"',
                    headers={"Content-Type": "application/json"},
                    follow_redirects=False,
                )
            except Exception:
                invalid = None
            if invalid is not None and invalid.status_code not in {400, 401, 403, 404, 405, 415, 422}:
                issues += 1
                permissive_notes.append(f"{candidate} did not reject malformed JSON cleanly (status {invalid.status_code}).")
        notes.append(f"Light active REST review covered {reviewed} API-like route(s).")
        findings = [
            build_finding(
                category="api-security",
                title="Discovered API Route Surface Requires Validation Review",
                severity="medium" if issues else "low",
                confidence="medium",
                url=candidates[0],
                description="Crawler and JavaScript inventory exposed REST/API-like routes that were reviewed for method exposure and input-validation posture.",
                remediation="Constrain allowed methods, validate content types and JSON bodies, and ensure API routes return strict 4xx responses for malformed or unsupported requests.",
                evidence=Evidence(
                    request_method="GET",
                    url=candidates[0],
                    payload="api-route-surface-review",
                    notes=notes + permissive_notes,
                ),
                tags=["active", "api", "surface", "validation"],
            )
        ]
        if issues:
            findings.append(
                build_finding(
                    category="api-security",
                    title="Discovered API Route Surface Showed Permissive Method or Validation Behavior",
                    severity="medium",
                    confidence="medium",
                    url=candidates[0],
                    description="A light active review of discovered API-like routes found method exposure or malformed-request handling that was more permissive than expected.",
                    remediation="Audit the affected endpoints for explicit method enforcement, strict schema validation, and consistent rejection of malformed JSON or unsupported verbs.",
                    evidence=Evidence(
                        request_method="OPTIONS",
                        url=candidates[0],
                        payload="api-route-permissiveness-review",
                        notes=permissive_notes or notes,
                    ),
                    tags=["active", "api", "methods", "validation"],
                )
            )
        return findings

    async def _api_schema_review(self, target: str) -> list[Finding]:
        findings: list[Finding] = []
        for candidate in self._candidate_urls(target, API_SCHEMA_CANDIDATES):
            try:
                response = await self.engine.get(candidate, follow_redirects=False)
            except Exception:
                continue
            if response.status_code >= 400:
                continue
            schema = self._parse_json_document(response.text)
            if not schema:
                continue
            paths = schema.get("paths") if isinstance(schema, dict) else None
            if not isinstance(paths, dict) or not paths:
                continue
            methods = self._schema_method_inventory(paths)
            auth_present = self._schema_has_auth(paths, schema)
            sensitive_operations = self._schema_sensitive_operations(paths)
            server_count = len(schema.get("servers", [])) if isinstance(schema.get("servers"), list) else 0
            active_review = await self._schema_active_review(paths, candidate)
            notes = [
                f"Schema paths discovered: {len(paths)}",
                f"HTTP methods advertised: {', '.join(sorted(methods)) if methods else 'unknown'}",
                f"Sensitive operations detected: {sensitive_operations}",
                f"Security requirements present: {auth_present}",
                f"Declared servers: {server_count}",
                *active_review["notes"],
            ]
            severity = "medium" if not auth_present and sensitive_operations else "low"
            confidence = "high" if sensitive_operations or methods else "medium"
            findings.append(
                build_finding(
                    category="api-security",
                    title="OpenAPI/Swagger Schema Exposed",
                    severity=severity,
                    confidence=confidence,
                    url=str(response.url),
                    description="A machine-readable API schema was exposed and could be reviewed for operation inventory, authentication coverage, and sensitive route handling.",
                    remediation="Restrict public schema exposure where appropriate, document auth requirements consistently, and validate that sensitive operations are protected by explicit security schemes.",
                    evidence=self._evidence("GET", response, "api-schema-review", notes),
                    tags=["passive", "api", "schema", "inventory"],
                )
            )
            if not auth_present and sensitive_operations:
                findings.append(
                    build_finding(
                        category="authorization-posture",
                        title="Sensitive API Operations Lack Declared Security Requirements",
                        severity="medium",
                        confidence="medium",
                        url=str(response.url),
                        description="The exposed API schema advertises sensitive-looking operations without clear per-operation security requirements.",
                        remediation="Attach explicit security requirements to sensitive operations in the schema and verify they are enforced server-side.",
                        evidence=self._evidence("GET", response, "api-auth-coverage-review", notes),
                        tags=["passive", "api", "authorization", "schema"],
                    )
                )
            if active_review["issues"]:
                findings.append(
                    build_finding(
                        category="api-security",
                        title="API Surface Accepted Unexpected Method or Payload Patterns",
                        severity="medium",
                        confidence="medium",
                        url=str(response.url),
                        description="A light-touch active API review found operations that accepted unexpected HTTP verbs or content types more permissively than their schema suggested.",
                        remediation="Restrict handlers to explicit methods, validate content types, and return consistent 405/415 responses for unsupported requests.",
                        evidence=self._evidence("GET", response, "api-active-review", active_review["notes"]),
                        tags=["active", "api", "schema", "fuzz-light"],
                    )
                )
            break
        return findings

    async def _graphql_review(self, target: str) -> list[Finding]:
        findings: list[Finding] = []
        for candidate in self._candidate_urls(target, GRAPHQL_CANDIDATES):
            try:
                response = await self.engine.request("POST", candidate, json={"query": "{ __typename }"}, follow_redirects=False)
            except Exception:
                continue
            body_lower = response.text.lower()
            if response.status_code in {200, 400} and ("graphql" in body_lower or "__typename" in body_lower or "errors" in body_lower):
                findings.append(
                    build_finding(
                        category="graphql-abuse-posture",
                        title="GraphQL Endpoint Accepts Anonymous Query Probe",
                        severity="medium",
                        confidence="medium",
                        url=str(response.url),
                        description="A GraphQL endpoint responded to a harmless schema-neutral query probe, indicating the API surface should be reviewed for authentication, authorization, depth limits, and introspection policy.",
                        remediation="Require appropriate authentication, enforce query depth/complexity limits, and disable production introspection unless explicitly needed.",
                        evidence=self._evidence("POST", response, "{ __typename }", ["GraphQL query probe produced a GraphQL-like response."]),
                        tags=["active", "graphql", "abuse-posture"],
                    )
                )
                introspection = await self._graphql_introspection_indicator(candidate)
                if introspection:
                    findings.append(introspection)
                break
        return findings

    async def _graphql_introspection_indicator(self, endpoint: str) -> Finding | None:
        try:
            response = await self.engine.request(
                "POST",
                endpoint,
                json={"query": "query AstraScanIntrospectionCheck { __schema { queryType { name } } }"},
                follow_redirects=False,
            )
        except Exception:
            return None
        if "__schema" in response.text and "queryType" in response.text:
            return build_finding(
                category="graphql-abuse-posture",
                title="GraphQL Introspection Enabled",
                severity="medium",
                confidence="high",
                url=str(response.url),
                description="The GraphQL endpoint returned schema metadata to a harmless introspection query.",
                remediation="Disable unauthenticated introspection in production or restrict it to trusted operators and environments.",
                evidence=self._evidence("POST", response, "introspection metadata check", ["__schema metadata was returned."]),
                tags=["active", "graphql", "introspection"],
            )
        return None

    async def _websocket_review(self, target: str) -> list[Finding]:
        findings: list[Finding] = []
        for candidate in self._candidate_urls(target, WEBSOCKET_CANDIDATES):
            headers = {
                "Connection": "Upgrade",
                "Upgrade": "websocket",
                "Sec-WebSocket-Version": "13",
                "Sec-WebSocket-Key": "YXN0cmFzY2FuY2FuYXJ5IQ==",
                "Origin": "https://astra-scan.invalid",
            }
            try:
                response = await self.engine.get(candidate, headers=headers, follow_redirects=False)
            except Exception:
                continue
            upgrade = response.headers.get("upgrade", "").lower()
            if response.status_code == 101 or "websocket" in upgrade:
                findings.append(
                    build_finding(
                        category="websocket-abuse-posture",
                        title="WebSocket Upgrade Surface Responded to Cross-Origin Handshake",
                        severity="medium",
                        confidence="medium",
                        url=str(response.url),
                        description="A WebSocket candidate responded to an upgrade-style handshake that used an untrusted Origin canary.",
                        remediation="Validate WebSocket Origin headers, authenticate the handshake, and enforce message-level authorization after connection establishment.",
                        evidence=self._evidence("GET", response, "websocket-origin-canary", ["Upgrade-style request used Origin: https://astra-scan.invalid"]),
                        tags=["active", "websocket", "origin"],
                    )
                )
                break
        return findings

    async def _cache_poisoning_review(self, target: str) -> list[Finding]:
        headers = {
            "X-Forwarded-Host": "astra-scan.invalid",
            "X-Host": "astra-scan.invalid",
            "Forwarded": "host=astra-scan.invalid",
        }
        try:
            response = await self.engine.get(target, headers=headers, follow_redirects=False)
        except Exception:
            return []
        body_lower = response.text.lower()
        header_text = "\n".join(f"{key}: {value}" for key, value in response.headers.items()).lower()
        cache_headers = any(response.headers.get(name) for name in ("Age", "X-Cache", "CF-Cache-Status", "Cache-Control"))
        if "astra-scan.invalid" in body_lower or "astra-scan.invalid" in header_text:
            return [
                build_finding(
                    category="cache-poisoning-posture",
                    title="Untrusted Host Header Reflected in Response",
                    severity="medium",
                    confidence="medium" if cache_headers else "low",
                    url=str(response.url),
                    description="A cache-poisoning canary host value was reflected into the response body or headers.",
                    remediation="Do not use untrusted forwarding headers to build absolute URLs, redirects, cache keys, or response content without strict host allow-list validation.",
                    evidence=self._evidence("GET", response, "astra-scan.invalid", ["Forwarded host canary reflected in response.", f"Cache-related headers observed: {cache_headers}"]),
                    tags=["active", "cache-poisoning", "host-header"],
                )
            ]
        return []

    async def _jwt_review(self, target: str, crawl: CrawlerResult) -> list[Finding]:
        findings: list[Finding] = []
        for page in crawl.pages[:20] or [target]:
            try:
                response = await self.engine.get(page, follow_redirects=False)
            except Exception:
                continue
            for token in JWT_RE.findall(response.text):
                header, payload = self._decode_jwt(token)
                alg = str(header.get("alg", "")).lower()
                notes = [f"JWT header algorithm: {alg or 'unknown'}"]
                if alg in {"none", "hs256", "hs384", "hs512"}:
                    findings.append(
                        build_finding(
                            category="jwt-abuse-posture",
                            title="JWT Signing and Validation Posture Review Needed",
                            severity="medium" if alg != "none" else "high",
                            confidence="medium",
                            url=str(response.url),
                            description="A JWT-like token was observed with signing characteristics that deserve validation review. Astra-Scan does not forge or bypass tokens; it flags posture risk for authorized review.",
                            remediation="Enforce algorithm allow-lists, reject alg=none, validate issuer/audience/expiry, and rotate signing keys using strong secret management.",
                            evidence=self._evidence("GET", response, "jwt-posture-review", notes + [f"Decoded claim keys: {', '.join(sorted(payload.keys())) if payload else 'unavailable'}"]),
                            tags=["passive", "jwt", "validation"],
                        )
                    )
                    return findings
        return findings

    async def _xxe_posture_review(self, target: str, crawl: CrawlerResult) -> list[Finding]:
        candidates = [url for url in crawl.pages if any(marker in urlparse(url).path.lower() for marker in XML_CANDIDATES)]
        candidates.extend(self._candidate_urls(target, XML_CANDIDATES))
        for candidate in self._dedupe(candidates):
            body = '<?xml version="1.0"?><!DOCTYPE astra [<!ENTITY astra "astrascan-entity">]><astra>&astra;</astra>'
            try:
                response = await self.engine.request("POST", candidate, content=body, headers={"Content-Type": "application/xml"}, follow_redirects=False)
            except Exception:
                continue
            response_lower = response.text.lower()
            if "astrascan-entity" in response_lower or "doctype" in response_lower or "entity" in response_lower or "xml" in response.headers.get("content-type", "").lower():
                return [
                    build_finding(
                        category="xxe-posture",
                        title="XML Parser Entity Handling Review Needed",
                        severity="medium",
                        confidence="low",
                        url=str(response.url),
                        description="An XML endpoint responded to a non-external entity canary. This does not exploit XXE, but indicates XML parser posture should be reviewed for DTD/entity hardening.",
                        remediation="Disable DTD and external entity resolution for untrusted XML inputs unless explicitly required and sandboxed.",
                        evidence=self._evidence("POST", response, "internal-entity-canary", ["Used an internal-only entity canary, not an external entity fetch."]),
                        tags=["active", "xml", "xxe-posture"],
                    )
                ]
        return []

    def _ssrf_chain_surface_review(self, target: str, crawl: CrawlerResult) -> list[Finding]:
        hits = []
        for row in crawl.parameterized:
            url = row.get("url", "")
            params = {str(param).lower() for param in row.get("parameters", [])}
            path = urlparse(url).path.lower()
            if any(marker in path for marker in SSRF_ROUTE_MARKERS) or params & {"url", "uri", "target", "callback", "webhook", "feed", "preview"}:
                hits.append(url)
        if not hits:
            return []
        return [
            build_finding(
                category="ssrf-chain-posture",
                title="SSRF Chain Candidate Surface",
                severity="medium",
                confidence="low",
                url=hits[0],
                description="Crawler inventory found server-side fetch style routes or parameters that could participate in SSRF chains if destination validation is weak.",
                remediation="Enforce destination allow-lists, block link-local/internal ranges, disable redirects to internal addresses, and isolate server-side fetchers from metadata networks.",
                evidence=Evidence(request_method="GET", url=hits[0], payload="surface-inventory", notes=[f"SSRF-like candidates discovered: {len(hits)}"]),
                tags=["passive", "ssrf", "chain-analysis"],
            )
        ]

    async def _authorization_posture_review(self, target: str, crawl: CrawlerResult, auth_context: dict | None) -> list[Finding]:
        if auth_context:
            return []
        findings: list[Finding] = []
        candidates = [url for url in crawl.pages if any(marker in urlparse(url).path.lower() for marker in AUTH_ROUTE_MARKERS)]
        if candidates:
            url = candidates[0]
            try:
                response = await self.engine.get(url, follow_redirects=False)
            except Exception:
                response = None
            if response is not None and response.status_code < 400:
                findings.append(
                    build_finding(
                        category="auth-boundary-posture",
                        title="Sensitive Route Reachable Without Auth Context",
                        severity="medium",
                        confidence="low",
                        url=str(response.url),
                        description="A sensitive-looking route was reachable during an unauthenticated scan context. This is not proof of bypass, but it marks the route for access-control validation.",
                        remediation="Verify authentication and authorization enforcement on sensitive routes and add role-aware tests for this path.",
                        evidence=self._evidence("GET", response, "unauthenticated-route-review", ["No authentication context was configured for this scan."]),
                        tags=["passive", "auth", "boundary"],
                    )
                )

        resource_routes = self._resource_route_groups(crawl)
        if resource_routes:
            exemplar_url, siblings = next(iter(resource_routes.items()))
            comparison = await self._resource_route_comparison(siblings[:4])
            notes = [
                f"Related resource routes discovered: {len(siblings)}",
                f"Examples: {', '.join(siblings[:3])}",
                *comparison,
            ]
            findings.append(
                build_finding(
                    category="authorization-posture",
                    title="Repeated Resource Identifier Exposure Pattern",
                    severity="high" if any("near-identical" in note.lower() for note in comparison) else "medium",
                    confidence="high" if any("near-identical" in note.lower() for note in comparison) else "medium",
                    url=exemplar_url,
                    description="Crawler inventory found multiple resource-oriented routes with direct numeric identifiers, indicating object-level authorization should be reviewed for consistency across the surface.",
                    remediation="Validate object ownership and role permissions on every resource-oriented route, not only at navigation entry points.",
                    evidence=Evidence(request_method="GET", url=exemplar_url, payload="resource-route-inventory", notes=notes),
                    tags=["passive", "authorization", "idor", "resource-inventory"],
                )
            )
        return findings

    def _upload_posture_review(self, target: str, crawl: CrawlerResult) -> list[Finding]:
        upload_forms = []
        for form in crawl.forms:
            field_names = " ".join(str(field.get("name", "")).lower() for field in form.fields)
            if "file" in field_names or "multipart" in form.enctype or any(marker in urlparse(form.action).path.lower() for marker in UPLOAD_ROUTE_MARKERS):
                upload_forms.append(form)
        if not upload_forms:
            return []
        form = upload_forms[0]
        file_fields = [field for field in form.fields if field.get("type") == "file"]
        accepts = [str(field.get("accept") or "").strip() for field in file_fields if str(field.get("accept") or "").strip()]
        multi = any(bool(field.get("multiple")) for field in file_fields)
        risky_accept = any(token in ",".join(accepts).lower() for token in ("image/svg+xml", "*/*", ".svg", ".php", "application/octet-stream"))
        action_path = urlparse(form.action).path.lower()
        executable_route = any(marker in action_path for marker in ("upload", "import", "plugin", "theme", "template"))
        severity = "high" if risky_accept else "medium"
        confidence = "high" if accepts or multi else "medium"
        return [
            build_finding(
                category="upload-abuse-posture",
                title="File Upload Attack Surface Requires Validation Review",
                severity=severity,
                confidence=confidence,
                url=form.action,
                description="A file upload surface was discovered and should be reviewed for extension allow-lists, content sniffing, storage isolation, malware scanning, and executable path controls.",
                remediation="Allow-list expected file types, validate content server-side, store uploads outside executable roots, randomize names, and scan uploaded content before use.",
                evidence=Evidence(
                    request_method=form.method.upper(),
                    url=form.action,
                    payload="upload-surface-inventory",
                    notes=[
                        f"Form enctype: {form.enctype}",
                        f"Fields: {', '.join(field.get('name', '') for field in form.fields)}",
                        f"Accept attributes: {', '.join(accepts) if accepts else 'none declared'}",
                        f"Multiple file support: {multi}",
                        f"Executable route markers present: {executable_route}",
                    ],
                ),
                tags=["passive", "upload", "abuse-posture"],
            )
        ]

    def _candidate_urls(self, target: str, paths: tuple[str, ...]) -> list[str]:
        parsed = urlparse(target)
        root = f"{parsed.scheme}://{parsed.netloc}/"
        return [urljoin(root, path) for path in paths]

    def _api_route_candidates(self, target: str, crawl: CrawlerResult) -> list[str]:
        candidates: list[str] = []
        if target:
            candidates.extend(self._candidate_urls(target, ("api", "api/v1", "api/v2", "rest", "graphql")))
        for page in crawl.pages:
            path = urlparse(page).path.lower()
            if any(marker in path for marker in API_ROUTE_MARKERS) or path.endswith(".json"):
                candidates.append(page)
        for row in crawl.parameterized:
            url = str(row.get("url", ""))
            path = urlparse(url).path.lower()
            if any(marker in path for marker in API_ROUTE_MARKERS) or path.endswith(".json"):
                candidates.append(url)
        for row in crawl.js_routes:
            url = str(row.get("url", ""))
            path = urlparse(url).path.lower()
            if any(marker in path for marker in API_ROUTE_MARKERS) or path.endswith(".json"):
                candidates.append(url)
        return self._dedupe(candidates)

    def _summary(self, crawl: CrawlerResult, findings: list[Finding]) -> dict[str, object]:
        categories = sorted({finding.category for finding in findings})
        api_candidates = self._api_route_candidates("", crawl)
        return {
            "advanced_findings": len(findings),
            "advanced_categories": categories,
            "upload_surfaces": sum(1 for form in crawl.forms if "file" in " ".join(str(field.get("type", "")) for field in form.fields)),
            "parameterized_surfaces": len(crawl.parameterized),
            "api_route_candidates": len(api_candidates),
            "api_route_preview": api_candidates[:6],
        }

    def _parse_json_document(self, body: str) -> dict | None:
        try:
            value = json.loads(body)
        except Exception:
            return None
        return value if isinstance(value, dict) else None

    def _schema_method_inventory(self, paths: dict) -> set[str]:
        methods: set[str] = set()
        for item in paths.values():
            if not isinstance(item, dict):
                continue
            for method in item.keys():
                if method.lower() in {"get", "post", "put", "patch", "delete", "head", "options"}:
                    methods.add(method.upper())
        return methods

    def _schema_has_auth(self, paths: dict, schema: dict) -> bool:
        if schema.get("security"):
            return True
        components = schema.get("components")
        if isinstance(components, dict):
            security_schemes = components.get("securitySchemes")
            if isinstance(security_schemes, dict) and security_schemes:
                return True
        for item in paths.values():
            if isinstance(item, dict) and any(isinstance(spec, dict) and spec.get("security") for spec in item.values()):
                return True
        return False

    def _schema_sensitive_operations(self, paths: dict) -> int:
        count = 0
        for path, item in paths.items():
            if not isinstance(item, dict):
                continue
            path_lower = str(path).lower()
            for method, spec in item.items():
                if str(method).lower() not in {"post", "put", "patch", "delete"}:
                    continue
                summary = ""
                if isinstance(spec, dict):
                    summary = f"{spec.get('summary', '')} {spec.get('operationId', '')}".lower()
                if any(token in path_lower or token in summary for token in ("admin", "user", "account", "billing", "payment", "delete", "update", "role", "token", "secret")):
                    count += 1
        return count

    async def _schema_active_review(self, paths: dict, schema_url: str) -> dict[str, object]:
        issues = 0
        notes: list[str] = []
        checked = 0
        root = self._schema_root(schema_url)
        for path, item in list(paths.items())[:6]:
            if not isinstance(item, dict):
                continue
            supported = {str(method).upper() for method in item.keys() if str(method).lower() in {"get", "post", "put", "patch", "delete", "head", "options"}}
            if not supported:
                continue
            url = urljoin(root, str(path).lstrip("/"))
            checked += 1
            if "GET" not in supported:
                try:
                    response = await self.engine.request("GET", url, follow_redirects=False)
                except Exception:
                    response = None
                if response is not None and response.status_code < 400:
                    issues += 1
                    notes.append(f"Unexpected GET accepted on schema path {path} (status {response.status_code}).")
            if {"POST", "PUT", "PATCH"} & supported:
                method = next(iter({"POST", "PUT", "PATCH"} & supported))
                try:
                    response = await self.engine.request(
                        method,
                        url,
                        content="astra-scan-invalid-body",
                        headers={"Content-Type": "text/plain"},
                        follow_redirects=False,
                    )
                except Exception:
                    response = None
                if response is not None and response.status_code not in {400, 401, 403, 404, 405, 415, 422}:
                    issues += 1
                    notes.append(f"{method} on {path} did not reject an invalid content type cleanly (status {response.status_code}).")
        if checked and not notes:
            notes.append(f"Light active API review completed across {checked} schema paths with no unexpected acceptances.")
        return {"issues": issues, "notes": notes}

    def _resource_route_groups(self, crawl: CrawlerResult) -> dict[str, list[str]]:
        groups: dict[str, list[str]] = {}
        for url in crawl.pages:
            match = RESOURCE_ROUTE_RE.search(urlparse(url).path)
            if not match:
                continue
            template = RESOURCE_ROUTE_RE.sub(lambda m: m.group(0).replace(m.group(1), "{id}"), urlparse(url).path)
            groups.setdefault(template, []).append(url)
        return {urls[0]: urls for urls in groups.values() if len(urls) >= 2}

    async def _resource_route_comparison(self, siblings: list[str]) -> list[str]:
        if len(siblings) < 2:
            return []
        responses: list[tuple[str, int, int]] = []
        for url in siblings[:3]:
            try:
                response = await self.engine.get(url, follow_redirects=False)
            except Exception:
                continue
            responses.append((url, response.status_code, len(response.text)))
        if len(responses) < 2:
            return []
        statuses = {row[1] for row in responses}
        lengths = [row[2] for row in responses]
        if len(statuses) == 1 and max(lengths) - min(lengths) < 80:
            return [
                f"Sibling resource routes returned near-identical responses across {len(responses)} object IDs.",
                f"Compared response lengths: {', '.join(str(length) for length in lengths)}",
            ]
        return [
            f"Sibling resource route statuses: {', '.join(str(row[1]) for row in responses)}",
            f"Compared response lengths: {', '.join(str(length) for length in lengths)}",
        ]

    @staticmethod
    def _schema_root(schema_url: str) -> str:
        parsed = urlparse(schema_url)
        return f"{parsed.scheme}://{parsed.netloc}/"

    def _evidence(self, method: str, response, payload: str, notes: list[str]) -> Evidence:
        return Evidence(
            request_method=method,
            url=str(response.url),
            payload=payload,
            status_code=response.status_code,
            response_time_ms=response.elapsed.total_seconds() * 1000,
            final_url=str(response.url),
            response_headers=safe_headers(response.headers),
            response_excerpt=response_excerpt(response.text),
            notes=notes,
        )

    def _decode_jwt(self, token: str) -> tuple[dict, dict]:
        parts = token.split(".")
        if len(parts) != 3:
            return {}, {}

        def decode(part: str) -> dict:
            try:
                padding = "=" * (-len(part) % 4)
                raw = base64.urlsafe_b64decode((part + padding).encode("ascii"))
                value = json.loads(raw.decode("utf-8", "ignore"))
                return value if isinstance(value, dict) else {}
            except Exception:
                return {}

        return decode(parts[0]), decode(parts[1])

    def _dedupe(self, values: list[str]) -> list[str]:
        seen = set()
        output = []
        for value in values:
            if value in seen:
                continue
            seen.add(value)
            output.append(value)
        return output
