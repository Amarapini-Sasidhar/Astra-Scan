import base64
import json
import re

from app.models.finding import Evidence, Finding
from app.services.evidence_utils import response_excerpt, safe_headers
from app.services.taxonomy import build_finding


JWT_RE = re.compile(r"\beyJ[a-zA-Z0-9_-]{6,}\.[a-zA-Z0-9_-]{6,}\.[a-zA-Z0-9_-]{2,}\b")
WEBSOCKET_URL_RE = re.compile(r"""(?:new\s+WebSocket\(|['"])(wss?://[^'")\s]+)""", re.IGNORECASE)
SENSITIVE_JSON_KEYS = {"password", "secret", "token", "api_key", "apikey", "ssn", "creditcard", "access_token", "refresh_token"}
EDGE_HEADER_MARKERS = {
    "cf-ray": "Cloudflare",
    "cf-cache-status": "Cloudflare",
    "cf-request-id": "Cloudflare",
    "x-akamai-transformed": "Akamai",
    "akamai-grn": "Akamai",
    "x-sucuri-id": "Sucuri",
    "x-sucuri-cache": "Sucuri",
    "x-iinfo": "Imperva/Incapsula",
    "x-cdn": "CDN",
    "x-cache": "CDN or reverse proxy",
    "x-served-by": "Fastly or CDN",
    "x-timer": "Fastly",
    "x-fastly-request-id": "Fastly",
    "x-azure-ref": "Azure Front Door",
    "x-amz-cf-id": "AWS CloudFront",
    "x-amzn-requestid": "AWS edge service",
    "x-amzn-trace-id": "AWS edge service",
    "x-waf-event": "WAF",
}
EDGE_BODY_MARKERS = {
    "cloudflare ray id": "Cloudflare",
    "attention required! | cloudflare": "Cloudflare",
    "sucuri website firewall": "Sucuri",
    "incapsula incident id": "Imperva/Incapsula",
    "request unsuccessful. incapsula": "Imperva/Incapsula",
    "access denied | akamai": "Akamai",
    "the requested url was rejected": "F5/Akamai-style WAF",
    "blocked by wordfence": "Wordfence",
    "aws waf": "AWS WAF",
    "azure front door": "Azure Front Door",
}
EDGE_VERSION_PATTERNS = {
    "Akamai": [
        re.compile(r"\bakamai(?:ghost)?[/-](?P<version>[0-9][0-9A-Za-z._-]*)", re.IGNORECASE),
    ],
    "ModSecurity": [
        re.compile(r"\bmod_security[/-](?P<version>[0-9][0-9A-Za-z._-]*)", re.IGNORECASE),
        re.compile(r"\bmodsecurity[/-](?P<version>[0-9][0-9A-Za-z._-]*)", re.IGNORECASE),
    ],
    "nginx": [
        re.compile(r"\bnginx[/-](?P<version>[0-9][0-9A-Za-z._-]*)", re.IGNORECASE),
    ],
    "OpenResty": [
        re.compile(r"\bopenresty[/-](?P<version>[0-9][0-9A-Za-z._-]*)", re.IGNORECASE),
    ],
    "Wordfence": [
        re.compile(r"\bwordfence(?: security)?[/-]?(?P<version>[0-9][0-9A-Za-z._-]*)", re.IGNORECASE),
    ],
}


class PassiveRuleEngine:
    def evaluate(self, url: str, response) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._security_headers(url, response))
        findings.extend(self._transport_security(url, response))
        findings.extend(self._clickjacking(url, response))
        findings.extend(self._cookie_flags(url, response))
        findings.extend(self._server_disclosure(url, response))
        findings.extend(self._edge_protection(url, response))
        findings.extend(self._permissive_cors(url, response))
        findings.extend(self._cache_controls(url, response))
        findings.extend(self._api_surface(url, response))
        findings.extend(self._graphql_surface(url, response))
        findings.extend(self._websocket_surface(url, response))
        findings.extend(self._xml_surface(url, response))
        findings.extend(self._software_integrity(url, response))
        findings.extend(self._jwt_security(url, response))
        return findings

    def _security_headers(self, url: str, response) -> list[Finding]:
        findings: list[Finding] = []
        expected = {
            "content-security-policy": ("medium", "Add a Content-Security-Policy suited to the application response model."),
            "x-frame-options": ("medium", "Set X-Frame-Options or an equivalent CSP frame-ancestors directive to mitigate clickjacking."),
            "x-content-type-options": ("low", "Set X-Content-Type-Options: nosniff for MIME confusion protection."),
            "strict-transport-security": ("medium", "Enable HSTS on HTTPS responses to enforce secure transport."),
            "referrer-policy": ("low", "Set a Referrer-Policy to limit cross-origin referrer leakage."),
        }
        present = {key.lower() for key in response.headers.keys()}
        for header, (severity, remediation) in expected.items():
            if header in present:
                continue
            findings.append(
                build_finding(
                    category="header-security",
                    title=f"Missing Security Header: {header}",
                    severity=severity,
                    confidence="high",
                    url=url,
                    description="A passive response review found a commonly expected security header missing from the application response.",
                    remediation=remediation,
                    evidence=self._response_evidence(url, response, "passive-header-check", [f"Header not present: {header}"]),
                    tags=["passive", "headers", header],
                )
            )
        return findings

    def _cookie_flags(self, url: str, response) -> list[Finding]:
        raw = response.headers.get("set-cookie")
        if not raw:
            return []
        entries = [part.strip() for part in raw.split(",") if "=" in part]
        findings: list[Finding] = []
        for entry in entries:
            lower = entry.lower()
            cookie_name = entry.split("=", 1)[0].strip()
            if "httponly" not in lower:
                findings.append(self._cookie_finding(url, response, cookie_name, "HttpOnly", "medium", "Mark sensitive cookies as HttpOnly to reduce client-side script access."))
            if "secure" not in lower:
                findings.append(self._cookie_finding(url, response, cookie_name, "Secure", "medium", "Mark cookies as Secure so they are only sent over HTTPS transport."))
            if "samesite" not in lower:
                findings.append(self._cookie_finding(url, response, cookie_name, "SameSite", "low", "Set an explicit SameSite policy on cookies to reduce cross-site request exposure."))
            if cookie_name.lower() in {"session", "sessionid", "sid", "phpsessid", "jsessionid"} and not cookie_name.startswith(("__Host-", "__Secure-")):
                findings.append(
                    build_finding(
                        category="cookie-security",
                        title=f"Session Cookie Missing Prefix Hardening: {cookie_name}",
                        severity="low",
                        confidence="medium",
                        url=url,
                        description="A session-oriented cookie is set without the stronger __Host- or __Secure- prefix conventions.",
                        remediation="Prefer __Host- for host-bound sensitive cookies or __Secure- where host scoping constraints do not apply.",
                        evidence=self._response_evidence(url, response, "passive-cookie-review", [f"Session-like cookie {cookie_name} lacks __Host-/__Secure- prefix hardening."]),
                        tags=["passive", "cookies", "session"],
                    )
                )
        return findings

    def _transport_security(self, url: str, response) -> list[Finding]:
        if not url.lower().startswith("http://"):
            return []
        return [
            build_finding(
                category="transport-security",
                title="Plain HTTP Transport Observed",
                severity="medium",
                confidence="high",
                url=url,
                description="The application was reachable over plain HTTP, which can expose traffic to interception or modification on untrusted networks.",
                remediation="Serve sensitive application surfaces over HTTPS and redirect HTTP requests to HTTPS where appropriate.",
                evidence=self._response_evidence(url, response, "passive-transport-review", ["Target response was collected over http:// rather than https://."]),
                tags=["passive", "owasp-top-10", "crypto", "transport"],
            )
        ]

    def _server_disclosure(self, url: str, response) -> list[Finding]:
        server = response.headers.get("server", "").strip()
        powered_by = response.headers.get("x-powered-by", "").strip()
        values = [value for value in [server, powered_by] if value]
        if not values:
            return []
        return [
            build_finding(
                category="information-disclosure",
                title="Server Technology Disclosure",
                severity="low",
                confidence="high",
                url=url,
                description="The response exposes server or framework identifiers in headers, which can help attackers tune fingerprinting and exploit selection.",
                remediation="Suppress or generalize technology-identifying response headers where operationally feasible.",
                evidence=self._response_evidence(url, response, "passive-server-header-review", values),
                tags=["passive", "headers", "disclosure"],
            )
        ]

    def _edge_protection(self, url: str, response) -> list[Finding]:
        header_hits: list[str] = []
        providers: set[str] = set()
        for header, provider in EDGE_HEADER_MARKERS.items():
            value = response.headers.get(header)
            if value:
                header_hits.append(f"{provider}: {header}={value}")
                providers.add(provider)

        server = response.headers.get("server", "").lower()
        via = response.headers.get("via", "").lower()
        body_lower = response.text[:20000].lower()
        body_hits = [provider for marker, provider in EDGE_BODY_MARKERS.items() if marker in body_lower]
        providers.update(body_hits)
        if "cloudflare" in server:
            header_hits.append("Cloudflare: server header")
            providers.add("Cloudflare")
        if "akamai" in server or "akamai" in via:
            header_hits.append("Akamai: server/via header")
            providers.add("Akamai")
        if "fastly" in server or "fastly" in via:
            header_hits.append("Fastly: server/via header")
            providers.add("Fastly")
        if "incapsula" in server or "imperva" in server:
            header_hits.append("Imperva/Incapsula: server header")
            providers.add("Imperva/Incapsula")

        if not header_hits and not body_hits:
            return []

        status_indicates_block = response.status_code in {403, 406, 429, 503}
        version_hits = self._edge_version_hints(response)
        notes = []
        if providers:
            notes.append(f"Likely edge/WAF provider(s): {', '.join(sorted(providers))}")
        if version_hits:
            notes.append(f"Explicit version disclosure(s): {'; '.join(version_hits[:6])}")
        if header_hits:
            notes.append(f"Edge/WAF headers observed: {'; '.join(header_hits[:6])}")
        if body_hits:
            notes.append(f"Edge/WAF body markers observed: {', '.join(sorted(set(body_hits)))}")
        if status_indicates_block:
            notes.append(f"Status code can indicate filtering, rate limiting, or edge challenge: {response.status_code}")

        severity = "info" if not status_indicates_block else "low"
        return [
            build_finding(
                category="edge-protection",
                title="WAF or CDN Edge Protection Observed",
                severity=severity,
                confidence="high",
                url=url,
                description="Passive response analysis identified CDN, WAF, rate-limiting, or edge protection indicators.",
                remediation="For authorized assessments, coordinate scanner allow-listing or a staging/origin test window rather than attempting to bypass edge protection.",
                evidence=self._response_evidence(url, response, "passive-edge-protection-review", notes),
                tags=["passive", "waf", "cdn", "edge", *[self._tagify(provider) for provider in sorted(providers)]],
            )
        ]

    @staticmethod
    def _tagify(value: str) -> str:
        return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")

    def _edge_version_hints(self, response) -> list[str]:
        haystacks = [
            response.headers.get("server", ""),
            response.headers.get("via", ""),
            response.headers.get("x-powered-by", ""),
            response.headers.get("x-waf-version", ""),
            response.headers.get("x-mod-security", ""),
            response.text[:4000],
        ]
        hints: list[str] = []
        seen: set[str] = set()
        for provider, patterns in EDGE_VERSION_PATTERNS.items():
            for pattern in patterns:
                for haystack in haystacks:
                    match = pattern.search(haystack or "")
                    if not match:
                        continue
                    version = match.group("version").strip(".,;:) ]}")
                    if not version:
                        continue
                    hint = f"{provider} {version}"
                    if hint.lower() not in seen:
                        hints.append(hint)
                        seen.add(hint.lower())
        return hints

    def _cookie_finding(self, url: str, response, cookie_name: str, missing_flag: str, severity: str, remediation: str) -> Finding:
        return build_finding(
            category="cookie-security",
            title=f"Cookie Missing {missing_flag}: {cookie_name}",
            severity=severity,
            confidence="high",
            url=url,
            description="A passive cookie review found a missing defensive flag on a response cookie.",
            remediation=remediation,
            evidence=self._response_evidence(url, response, "passive-cookie-review", [f"Cookie {cookie_name} missing {missing_flag}."]),
            tags=["passive", "cookies", missing_flag.lower()],
        )

    def _permissive_cors(self, url: str, response) -> list[Finding]:
        origin = response.headers.get("access-control-allow-origin", "").strip()
        credentials = response.headers.get("access-control-allow-credentials", "").strip().lower()
        if not origin:
            return []
        findings: list[Finding] = []
        if origin == "*":
            findings.append(
                build_finding(
                    category="header-security",
                    title="Wildcard CORS Policy",
                    severity="medium",
                    confidence="high",
                    url=url,
                    description="The response allows any origin via Access-Control-Allow-Origin, which can widen cross-origin data exposure.",
                    remediation="Restrict Access-Control-Allow-Origin to trusted origins and avoid wildcard origin policies for sensitive resources.",
                    evidence=self._response_evidence(url, response, "passive-cors-review", ["Access-Control-Allow-Origin: *"]),
                    tags=["passive", "cors", "headers"],
                )
            )
        if origin and credentials == "true":
            findings.append(
                build_finding(
                    category="header-security",
                    title="Credentialed CORS Exposure",
                    severity="medium",
                    confidence="high",
                    url=url,
                    description="The response permits credentialed cross-origin access, which should be carefully restricted to trusted origins.",
                    remediation="Limit credentialed CORS to specific trusted origins and review whether credential sharing is necessary.",
                    evidence=self._response_evidence(url, response, "passive-cors-review", [f"Access-Control-Allow-Origin: {origin}", "Access-Control-Allow-Credentials: true"]),
                    tags=["passive", "cors", "headers"],
                )
            )
        return findings

    def _cache_controls(self, url: str, response) -> list[Finding]:
        cache_control = response.headers.get("cache-control", "").lower()
        pragma = response.headers.get("pragma", "").lower()
        content_type = response.headers.get("content-type", "").lower()
        body_lower = response.text.lower()
        if "html" not in content_type and "json" not in content_type:
            return []
        findings: list[Finding] = []
        if any(token in cache_control for token in ("public", "s-maxage")):
            findings.append(
                build_finding(
                    category="cache-security",
                    title="Public Cache Exposure Detected",
                    severity="medium",
                    confidence="medium",
                    url=url,
                    description="The response advertises shared-cache or explicitly public caching directives on content that may deserve tighter review.",
                    remediation="Review whether public/shared caching is intended for this route and scope cacheability carefully for dynamic or user-specific responses.",
                    evidence=self._response_evidence(url, response, "passive-cache-review", [f"Observed cache policy: {cache_control or 'n/a'}"]),
                    tags=["passive", "cache", "public"],
                )
            )
            if response.headers.get("set-cookie") or any(marker in body_lower for marker in SENSITIVE_JSON_KEYS):
                findings.append(
                    build_finding(
                        category="cache-security",
                        title="Sensitive Content Cache Exposure Indicator",
                        severity="high",
                        confidence="medium",
                        url=url,
                        description="The response appears cacheable while also carrying session or sensitive-content indicators.",
                        remediation="Avoid shared/public caching for responses carrying user context, session material, or sensitive data, and set restrictive cache directives for such routes.",
                        evidence=self._response_evidence(url, response, "passive-cache-review", ["Cacheable response also exposed cookie-setting or sensitive-content markers."]),
                        tags=["passive", "cache", "sensitive"],
                    )
                )
        if not any(token in cache_control for token in ("no-store", "private")) and "no-cache" not in pragma:
            findings.append(
                build_finding(
                    category="cache-security",
                    title="Potential Sensitive Response Caching",
                    severity="low",
                    confidence="medium",
                    url=url,
                    description="A dynamic-looking response does not advertise anti-caching controls, which may be undesirable for sensitive content.",
                    remediation="Review whether this response should include Cache-Control or Pragma directives that prevent storage by shared caches and browsers.",
                    evidence=self._response_evidence(url, response, "passive-cache-review", ["No explicit no-store/private cache control observed."]),
                    tags=["passive", "cache", "headers"],
                )
            )
        if response.headers.get("cf-cache-status") or response.headers.get("x-cache") or response.headers.get("age"):
            findings.append(
                build_finding(
                    category="cache-security",
                    title="CDN or Proxy Cache Behavior Observed",
                    severity="info",
                    confidence="medium",
                    url=url,
                    description="The response includes headers that suggest intermediary cache or CDN handling.",
                    remediation="Review cache-key construction, user-context variation, and whether intermediary cache behavior is appropriate for this route.",
                    evidence=self._response_evidence(url, response, "passive-cache-review", ["Observed intermediary cache headers such as X-Cache, CF-Cache-Status, or Age."]),
                    tags=["passive", "cache", "cdn"],
                )
            )
        return findings

    def _api_surface(self, url: str, response) -> list[Finding]:
        lower_url = url.lower()
        content_type = response.headers.get("content-type", "").lower()
        body_lower = response.text.lower()
        indicators = (
            "/api/" in lower_url
            or lower_url.endswith(("/openapi.json", "/swagger", "/swagger-ui", "/api-docs"))
            or "application/json" in content_type
            or '"openapi"' in body_lower
            or '"swagger"' in body_lower
        )
        if not indicators:
            return []
        notes: list[str] = []
        if "/api/" in lower_url:
            notes.append("Path indicates an API endpoint.")
        if "application/json" in content_type:
            notes.append("JSON response content type observed.")
        if '"openapi"' in body_lower or '"swagger"' in body_lower or "/openapi.json" in lower_url:
            notes.append("OpenAPI/Swagger markers observed.")
        findings = [
            build_finding(
                category="api-security",
                title="API Surface Exposed",
                severity="info",
                confidence="medium",
                url=url,
                description="An API or API documentation surface was identified during passive analysis.",
                remediation="Review authentication, authorization, schema exposure, and documentation visibility for exposed API surfaces.",
                evidence=self._response_evidence(url, response, "passive-api-surface-review", notes or ["API surface markers observed."]),
                tags=["passive", "api", "surface"],
            )
        ]
        if lower_url.endswith(("/openapi.json", "/swagger", "/swagger-ui", "/api-docs")) or '"openapi"' in body_lower or '"swagger"' in body_lower:
            findings.append(
                build_finding(
                    category="api-security",
                    title="API Documentation Surface Exposed",
                    severity="low",
                    confidence="medium",
                    url=url,
                    description="API documentation or schema exposure markers were identified during passive analysis.",
                    remediation="Review whether API documentation and schema endpoints should be publicly reachable and minimize unnecessary documentation exposure in production.",
                    evidence=self._response_evidence(url, response, "passive-api-doc-review", ["Swagger/OpenAPI markers were observed on the endpoint."]),
                    tags=["passive", "api", "documentation"],
                )
            )
        version_match = re.search(r"/v(\d+)(?:/|$)", lower_url)
        if version_match:
            findings.append(
                build_finding(
                    category="api-security",
                    title="API Version Surface Identified",
                    severity="info",
                    confidence="high",
                    url=url,
                    description="A versioned API route pattern was identified during passive endpoint review.",
                    remediation="Ensure versioned APIs inherit consistent authentication, deprecation, and exposure controls.",
                    evidence=self._response_evidence(url, response, "passive-api-version-review", [f"Observed version marker: v{version_match.group(1)}"]),
                    tags=["passive", "api", "versioning"],
                )
            )
        if not any(header in {key.lower() for key in response.headers.keys()} for header in ("x-ratelimit-limit", "ratelimit-limit", "retry-after")):
            findings.append(
                build_finding(
                    category="api-security",
                    title="API Rate-Limit Headers Not Observed",
                    severity="low",
                    confidence="low",
                    url=url,
                    description="The API response did not expose any obvious rate-limit signaling headers during passive review.",
                    remediation="Review whether rate limiting is enforced and whether clients should receive standard limit or retry guidance headers.",
                    evidence=self._response_evidence(url, response, "passive-api-rate-limit-review", ["No X-RateLimit-Limit, RateLimit-Limit, or Retry-After headers observed."]),
                    tags=["passive", "api", "rate-limit"],
                )
            )
        auth_markers = {key.lower() for key in response.headers.keys()}
        if "authorization" not in auth_markers and "www-authenticate" not in auth_markers and "bearer" not in body_lower:
            findings.append(
                build_finding(
                    category="api-security",
                    title="API Authentication Coverage Review Needed",
                    severity="low",
                    confidence="low",
                    url=url,
                    description="The API surface was observed without obvious authentication signaling in the passive response.",
                    remediation="Review whether the endpoint should require authentication and whether that requirement is consistently enforced and documented.",
                    evidence=self._response_evidence(url, response, "passive-api-auth-review", ["No obvious authentication headers or token-handling markers were observed in the response."]),
                    tags=["passive", "api", "auth"],
                )
            )
        sensitive_hits = [key for key in SENSITIVE_JSON_KEYS if f'"{key}"' in body_lower]
        if sensitive_hits:
            findings.append(
                build_finding(
                    category="api-security",
                    title="Potential Sensitive API Data Exposure",
                    severity="medium",
                    confidence="medium",
                    url=url,
                    description="The API response body contains key names commonly associated with secrets or sensitive user data.",
                    remediation="Review whether sensitive fields are necessary in this response and apply field-level authorization or redaction where appropriate.",
                    evidence=self._response_evidence(url, response, "passive-api-data-review", [f"Observed sensitive field markers: {', '.join(sorted(sensitive_hits))}"]),
                    tags=["passive", "api", "data-exposure"],
                )
            )
        return findings

    def _clickjacking(self, url: str, response) -> list[Finding]:
        content_type = response.headers.get("content-type", "").lower()
        if "html" not in content_type:
            return []
        xfo = response.headers.get("x-frame-options", "").strip()
        csp = response.headers.get("content-security-policy", "").lower()
        if xfo or "frame-ancestors" in csp:
            return []
        return [
            build_finding(
                category="clickjacking",
                title="Potential Clickjacking Exposure",
                severity="medium",
                confidence="high",
                url=url,
                description="The HTML response lacks both X-Frame-Options and a CSP frame-ancestors directive, leaving framing restrictions unclear.",
                remediation="Set X-Frame-Options or an explicit CSP frame-ancestors policy to restrict who can embed this page.",
                evidence=self._response_evidence(url, response, "passive-clickjacking-review", ["No X-Frame-Options or CSP frame-ancestors directive present."]),
                tags=["passive", "clickjacking", "headers"],
            )
        ]

    def _graphql_surface(self, url: str, response) -> list[Finding]:
        content_type = response.headers.get("content-type", "").lower()
        body_lower = response.text.lower()
        path = url.lower()
        if "graphql" not in path and "graphql" not in content_type and "__schema" not in body_lower and "graphql" not in body_lower:
            return []
        findings = [
            build_finding(
                category="graphql-surface",
                title="GraphQL Surface Exposed",
                severity="info",
                confidence="medium",
                url=url,
                description="A GraphQL endpoint or response signature was identified during passive analysis.",
                remediation="Review GraphQL endpoint exposure, introspection settings, schema authorization, and query complexity controls.",
                evidence=self._response_evidence(url, response, "passive-graphql-surface-review", ["GraphQL path, content type, or body markers were observed."]),
                tags=["passive", "graphql", "surface"],
            )
        ]
        if "__schema" in body_lower or "__type" in body_lower:
            findings.append(
                build_finding(
                    category="graphql-surface",
                    title="GraphQL Introspection Exposure Indicator",
                    severity="medium",
                    confidence="medium",
                    url=url,
                    description="GraphQL schema-introspection markers were observed in the response body.",
                    remediation="Review whether schema introspection should be restricted in exposed production environments.",
                    evidence=self._response_evidence(url, response, "passive-graphql-introspection-review", ["__schema or __type marker observed in response body."]),
                    tags=["passive", "graphql", "introspection"],
                )
            )
        if "mutation" in body_lower:
            findings.append(
                build_finding(
                    category="graphql-surface",
                    title="GraphQL Mutation Surface Identified",
                    severity="info",
                    confidence="low",
                    url=url,
                    description="Mutation-related GraphQL response content was observed during passive analysis.",
                    remediation="Review authorization and business-rule enforcement on GraphQL mutations that modify server state.",
                    evidence=self._response_evidence(url, response, "passive-graphql-mutation-review", ["Mutation marker observed in response body."]),
                    tags=["passive", "graphql", "mutation"],
                )
            )
        if any(marker in body_lower for marker in ("graphql playground", "graphiql", "apollo sandbox")):
            findings.append(
                build_finding(
                    category="graphql-surface",
                    title="GraphQL Interactive Console Exposed",
                    severity="low",
                    confidence="medium",
                    url=url,
                    description="An interactive GraphQL console or playground marker was observed in the response content.",
                    remediation="Review whether GraphQL IDE or playground interfaces should remain enabled or publicly reachable in production.",
                    evidence=self._response_evidence(url, response, "passive-graphql-console-review", ["GraphiQL, GraphQL Playground, or Apollo Sandbox marker observed."]),
                    tags=["passive", "graphql", "console"],
                )
            )
        sensitive_fields = [field for field in SENSITIVE_JSON_KEYS if field in body_lower]
        if sensitive_fields:
            findings.append(
                build_finding(
                    category="graphql-surface",
                    title="GraphQL Sensitive Field Indicator",
                    severity="medium",
                    confidence="low",
                    url=url,
                    description="The GraphQL response content references field names commonly associated with secrets or sensitive data.",
                    remediation="Review schema exposure, resolver authorization, and field-level response filtering for sensitive GraphQL fields.",
                    evidence=self._response_evidence(url, response, "passive-graphql-field-review", [f"Observed sensitive GraphQL field markers: {', '.join(sorted(sensitive_fields))}"]),
                    tags=["passive", "graphql", "sensitive-fields"],
                )
            )
        return findings

    def _websocket_surface(self, url: str, response) -> list[Finding]:
        body_lower = response.text.lower()
        upgrade = response.headers.get("upgrade", "").lower()
        if "websocket" not in upgrade and "new websocket(" not in body_lower and "ws://" not in body_lower and "wss://" not in body_lower:
            return []
        findings = [
            build_finding(
                category="websocket-surface",
                title="WebSocket Surface Exposed",
                severity="info",
                confidence="medium",
                url=url,
                description="WebSocket endpoint usage was identified in response headers or body content.",
                remediation="Review WebSocket authentication, origin validation, message authorization, and transport security controls.",
                evidence=self._response_evidence(url, response, "passive-websocket-surface-review", ["WebSocket markers were observed in headers or response content."]),
                tags=["passive", "websocket", "surface"],
            )
        ]
        discovered = sorted({match.group(1) for match in WEBSOCKET_URL_RE.finditer(response.text)})
        if discovered:
            findings.append(
                build_finding(
                    category="websocket-surface",
                    title="WebSocket Endpoint Discovery",
                    severity="info",
                    confidence="medium",
                    url=url,
                    description="Specific WebSocket endpoint references were discovered in response content.",
                    remediation="Inventory exposed WebSocket endpoints and review each for authentication, origin validation, and message-level authorization.",
                    evidence=self._response_evidence(url, response, "passive-websocket-endpoint-review", [f"Discovered endpoints: {', '.join(discovered)}"]),
                    tags=["passive", "websocket", "discovery"],
                )
            )
            if any("token=" in endpoint.lower() or "auth=" in endpoint.lower() for endpoint in discovered):
                findings.append(
                    build_finding(
                        category="websocket-surface",
                        title="WebSocket URL Token Transport Indicator",
                        severity="medium",
                        confidence="medium",
                        url=url,
                        description="A discovered WebSocket endpoint reference appears to carry token-like material in the URL itself.",
                        remediation="Prefer sending WebSocket authentication material through safer mechanisms than query-string URL parameters where feasible.",
                        evidence=self._response_evidence(url, response, "passive-websocket-auth-review", ["A discovered WebSocket endpoint reference included token-like query parameters."]),
                        tags=["passive", "websocket", "auth"],
                    )
                )
        if "ws://" in body_lower:
            findings.append(
                build_finding(
                    category="websocket-surface",
                    title="Insecure WebSocket Transport Indicator",
                    severity="medium",
                    confidence="high",
                    url=url,
                    description="A plain-text ws:// WebSocket reference was observed instead of a secure wss:// transport reference.",
                    remediation="Prefer wss:// for browser-exposed WebSocket endpoints and review mixed-content behavior under HTTPS pages.",
                    evidence=self._response_evidence(url, response, "passive-websocket-transport-review", ["Observed ws:// reference in response body."]),
                    tags=["passive", "websocket", "transport"],
                )
            )
        if "websocket" in upgrade and not response.headers.get("sec-websocket-protocol"):
            findings.append(
                build_finding(
                    category="websocket-surface",
                    title="WebSocket Handshake Protocol Review Needed",
                    severity="low",
                    confidence="low",
                    url=url,
                    description="A WebSocket upgrade was observed without an advertised subprotocol in the passive response headers.",
                    remediation="Review whether WebSocket subprotocol negotiation and handshake metadata are used consistently where they should be.",
                    evidence=self._response_evidence(url, response, "passive-websocket-handshake-review", ["Upgrade: websocket observed without Sec-WebSocket-Protocol header."]),
                    tags=["passive", "websocket", "handshake"],
                )
            )
        if "origin" not in {key.lower() for key in response.headers.keys()} and "access-control-allow-origin" not in {key.lower() for key in response.headers.keys()}:
            findings.append(
                build_finding(
                    category="websocket-surface",
                    title="WebSocket Origin Validation Review Needed",
                    severity="low",
                    confidence="low",
                    url=url,
                    description="WebSocket-related surface markers were observed, but no clear origin-handling hints were present in the passive response.",
                    remediation="Review WebSocket handshake origin validation and cross-origin policy handling on the endpoint.",
                    evidence=self._response_evidence(url, response, "passive-websocket-origin-review", ["No obvious origin-handling indicators observed alongside WebSocket surface markers."]),
                    tags=["passive", "websocket", "origin"],
                )
            )
        return findings

    def _xml_surface(self, url: str, response) -> list[Finding]:
        content_type = response.headers.get("content-type", "").lower()
        body = response.text
        body_lower = body.lower()
        if "xml" not in content_type and "<?xml" not in body_lower and "<!doctype" not in body_lower and "xml parser" not in body_lower:
            return []
        findings = [
            build_finding(
                category="xml-surface",
                title="XML Processing Surface Exposed",
                severity="info",
                confidence="medium",
                url=url,
                description="An XML response or XML-processing signature was identified during passive analysis.",
                remediation="Review XML parsing posture, disable unnecessary DTD/entity processing, and prefer hardened parser configurations.",
                evidence=self._response_evidence(url, response, "passive-xml-surface-review", ["XML content type or XML body markers observed."]),
                tags=["passive", "xml", "surface"],
            )
        ]
        if "<!doctype" in body_lower or "external entity" in body_lower or "dtd" in body_lower or "xml parser" in body_lower:
            findings.append(
                build_finding(
                    category="xml-surface",
                    title="Advanced XXE Exposure Indicator",
                    severity="medium",
                    confidence="medium",
                    url=url,
                    description="DTD, entity-processing, or XML parser markers suggest XML parsing behavior that should be reviewed for XXE risk.",
                    remediation="Disable external entity resolution and DTD processing unless explicitly required, and validate parser hardening for untrusted XML.",
                    evidence=self._response_evidence(url, response, "passive-xxe-review", ["DTD/entity/parser markers observed in XML-related response."]),
                    tags=["passive", "xml", "xxe"],
                )
            )
        if "<!doctype" in body_lower or "dtd" in body_lower:
            findings.append(
                build_finding(
                    category="xml-surface",
                    title="DTD Processing Indicator",
                    severity="low",
                    confidence="medium",
                    url=url,
                    description="DTD-related markers were observed in XML content, which may indicate parser configurations that warrant review.",
                    remediation="Review whether DTD processing is required and disable it where it is not necessary for untrusted XML handling.",
                    evidence=self._response_evidence(url, response, "passive-xml-dtd-review", ["DOCTYPE or DTD markers observed in XML-related content."]),
                    tags=["passive", "xml", "dtd"],
                )
            )
        parser_markers = [marker for marker in ("xerces", "expat", "libxml", "saxparseexception", "documentbuilderfactory", "xml parser") if marker in body_lower]
        if parser_markers:
            findings.append(
                build_finding(
                    category="xml-surface",
                    title="XML Parser Fingerprint Indicator",
                    severity="info",
                    confidence="medium",
                    url=url,
                    description="Parser or XML processing implementation markers were observed in the response content.",
                    remediation="Review whether parser errors or implementation details are exposed externally and reduce unnecessary parser disclosure where feasible.",
                    evidence=self._response_evidence(url, response, "passive-xml-parser-review", [f"Observed parser markers: {', '.join(sorted(set(parser_markers)))}"]),
                    tags=["passive", "xml", "parser"],
                )
            )
        return findings

    def _software_integrity(self, url: str, response) -> list[Finding]:
        content_type = response.headers.get("content-type", "").lower()
        if "html" not in content_type:
            return []
        external_script_count = len(re.findall(r"<script\b[^>]*\bsrc=['\"]https?://", response.text, re.IGNORECASE))
        if not external_script_count:
            return []
        scripts_with_integrity = len(re.findall(r"<script\b[^>]*\bsrc=['\"]https?://[^>]*\bintegrity=", response.text, re.IGNORECASE))
        if scripts_with_integrity >= external_script_count:
            return []
        return [
            build_finding(
                category="integrity-security",
                title="External Script Integrity Review Needed",
                severity="low",
                confidence="medium",
                url=url,
                description="One or more externally hosted scripts were referenced without obvious subresource integrity metadata.",
                remediation="Pin third-party script sources where possible, use Subresource Integrity for static external assets, and review dependency trust boundaries.",
                evidence=self._response_evidence(url, response, "passive-sri-review", [f"External scripts: {external_script_count}", f"With integrity attribute: {scripts_with_integrity}"]),
                tags=["passive", "owasp-top-10", "integrity", "sri"],
            )
        ]

    def _jwt_security(self, url: str, response) -> list[Finding]:
        body = response.text
        body_lower = body.lower()
        findings: list[Finding] = []
        if "localstorage" in body_lower and "token" in body_lower:
            findings.append(
                build_finding(
                    category="jwt-security",
                    title="Browser Token Storage Indicator",
                    severity="medium",
                    confidence="medium",
                    url=url,
                    description="The response suggests token material may be stored in browser-accessible storage such as localStorage.",
                    remediation="Prefer HttpOnly cookies for browser session tokens where feasible and minimize token exposure to client-side script contexts.",
                    evidence=self._response_evidence(url, response, "passive-jwt-storage-review", ["localStorage and token markers observed in response body."]),
                    tags=["passive", "jwt", "storage"],
                )
            )
        if "sessionstorage" in body_lower and "token" in body_lower:
            findings.append(
                build_finding(
                    category="jwt-security",
                    title="Session Storage Token Indicator",
                    severity="low",
                    confidence="medium",
                    url=url,
                    description="The response suggests token material may be stored in browser-accessible sessionStorage.",
                    remediation="Review browser token storage choices and prefer reducing exposure of bearer material to script-accessible storage where practical.",
                    evidence=self._response_evidence(url, response, "passive-jwt-storage-review", ["sessionStorage and token markers observed in response body."]),
                    tags=["passive", "jwt", "storage"],
                )
            )
        for token in JWT_RE.findall(body):
            header, payload = self._decode_jwt_segments(token)
            alg = str(header.get("alg", "")).lower()
            if alg == "none":
                findings.append(
                    build_finding(
                        category="jwt-security",
                        title="JWT None Algorithm Indicator",
                        severity="high",
                        confidence="medium",
                        url=url,
                        description="A JWT-like token with an alg=none header was observed in the response content.",
                        remediation="Reject unsecured JWT algorithms and enforce explicit allow-lists for accepted signing algorithms.",
                        evidence=self._response_evidence(url, response, "passive-jwt-header-review", ["Observed JWT-like token with alg=none header."]),
                        tags=["passive", "jwt", "algorithm"],
                    )
                )
            if alg.startswith("hs"):
                findings.append(
                    build_finding(
                        category="jwt-security",
                        title="JWT Symmetric Signing Review Needed",
                        severity="info",
                        confidence="low",
                        url=url,
                        description="A JWT-like token using a symmetric HMAC signing algorithm was observed in passive content.",
                        remediation="Review key management, algorithm allow-lists, and whether symmetric signing is appropriate for the token trust model in use.",
                        evidence=self._response_evidence(url, response, "passive-jwt-header-review", [f"Observed JWT-like token with symmetric alg={alg}."]),
                        tags=["passive", "jwt", "algorithm"],
                    )
                )
            if payload and "exp" not in payload:
                findings.append(
                    build_finding(
                        category="jwt-security",
                        title="JWT Expiration Claim Review Needed",
                        severity="low",
                        confidence="low",
                        url=url,
                        description="A JWT-like token was observed without an obvious exp claim in its decoded payload.",
                        remediation="Review token lifetime controls and prefer explicit expiration handling for issued bearer tokens.",
                        evidence=self._response_evidence(url, response, "passive-jwt-claim-review", ["Observed JWT-like token without exp claim in decoded payload."]),
                        tags=["passive", "jwt", "claims"],
                    )
                )
            if payload and isinstance(payload.get("exp"), (int, float)) and isinstance(payload.get("iat"), (int, float)):
                lifetime_seconds = int(payload["exp"]) - int(payload["iat"])
                if lifetime_seconds > 86400:
                    findings.append(
                        build_finding(
                            category="jwt-security",
                            title="JWT Long Lifetime Review Needed",
                            severity="low",
                            confidence="low",
                            url=url,
                            description="A JWT-like token was observed with a relatively long issued-to-expiration lifetime.",
                            remediation="Review whether token lifetime is appropriate for the asset sensitivity and whether shorter-lived access tokens are feasible.",
                            evidence=self._response_evidence(url, response, "passive-jwt-claim-review", [f"Observed JWT-like token lifetime of {lifetime_seconds} seconds."]),
                            tags=["passive", "jwt", "claims"],
                        )
                    )
            if payload and not any(key in payload for key in ("iss", "aud", "sub")):
                findings.append(
                    build_finding(
                        category="jwt-security",
                        title="JWT Claim Validation Review Needed",
                        severity="info",
                        confidence="low",
                        url=url,
                        description="A JWT-like token was observed with sparse standard claims, which may warrant token-validation review.",
                        remediation="Review whether issuer, audience, subject, and expiration claims are validated consistently where JWTs are accepted.",
                        evidence=self._response_evidence(url, response, "passive-jwt-claim-review", ["Observed JWT-like token with limited standard claim set."]),
                        tags=["passive", "jwt", "claims"],
                    )
                )
        return findings

    @staticmethod
    def _decode_jwt_segments(token: str) -> tuple[dict, dict]:
        parts = token.split(".")
        if len(parts) != 3:
            return {}, {}

        def _decode(part: str) -> dict:
            padding = "=" * (-len(part) % 4)
            try:
                raw = base64.urlsafe_b64decode((part + padding).encode("ascii"))
                value = json.loads(raw.decode("utf-8", "ignore"))
                return value if isinstance(value, dict) else {}
            except Exception:
                return {}

        return _decode(parts[0]), _decode(parts[1])

    @staticmethod
    def _response_evidence(url: str, response, payload: str, notes: list[str]) -> Evidence:
        return Evidence(
            request_method="GET",
            url=url,
            payload=payload,
            status_code=response.status_code,
            response_time_ms=response.elapsed.total_seconds() * 1000,
            final_url=str(response.url),
            response_headers=safe_headers(response.headers),
            response_excerpt=response_excerpt(response.text),
            notes=notes,
        )
