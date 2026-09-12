from urllib.parse import parse_qsl, urlparse

from app.models.finding import Evidence, Finding
from app.services.evidence_utils import query_parameter_map, response_excerpt, safe_headers
from app.services.payloads import COMMON_SQL_ERRORS, CLOUD_METADATA_ENDPOINTS, DESERIALIZATION_PAYLOADS, DOM_XSS_PAYLOADS, HOST_HEADER_MARKERS, IDOR_NUMERIC_OFFSETS, LDAP_MARKERS, LDAP_PARAMS, NOSQL_MARKERS, NOSQL_PARAMS, OPEN_REDIRECT_PAYLOADS, HTTP_REQUEST_SMUGGLING_PAYLOADS, RFI_MARKERS, RFI_PARAMS, RFI_PAYLOADS, SESSION_FIXATION_PARAMS, SESSION_FIXATION_PAYLOADS, SESSION_HIJACKING_PARAMS, SESSION_HIJACKING_PAYLOADS, SSRF_MARKERS, SSRF_PARAMS, SSTI_PARAMS, SSTI_PAYLOADS, TLS_TEST_PARAMS, TLS_WEAK_CONFIGURATIONS, XPATH_PAYLOADS, active_family_payloads, payload_pairs, replace_query_parameter, SUBDOMAIN_ENUM_PARAMS, COMMON_SUBDOMAINS, DNS_TEST_PARAMS, BUSINESS_LOGIC_PARAMS, BUSINESS_LOGIC_PAYLOADS
from app.services.response_analysis import classify_confidence, meaningful_change, reflected_unencoded, reflection_context, similarity
from app.services.request_engine import RequestEngine
from app.services.taxonomy import build_finding

LFI_PARAMS = {"file", "path", "page", "template", "include", "content", "document"}
LFI_MARKERS = ["root:x:", "[fonts]", "for 16-bit app support"]
CMD_PARAMS = {"cmd", "exec", "command", "ping", "host", "query"}
CMD_MARKERS = ["uid=", "gid=", "nt authority", "www-data", "root"]
CMD_MARKERS.extend(["astrascan_cmd_probe"])
IDOR_PARAMS = {"id", "user", "userid", "user_id", "account", "order", "profile", "customer", "document"}
PATH_TRAVERSAL_PARAMS = {"file", "path", "page", "template", "include", "content", "document", "download", "filename", "folder", "dir", "image", "img", "attachment"}


class NativeDetectors:
    def __init__(self, engine: RequestEngine, *, enable_time_probes: bool = True) -> None:
        self.engine = engine
        self.enable_time_probes = enable_time_probes

    async def test_parameterized_endpoint(self, url: str, parameter: str) -> list[Finding]:
        baseline = await self.engine.get(url, follow_redirects=False)
        import asyncio
        results = await asyncio.gather(
            self._test_idor(str(baseline.url), parameter, baseline),
            self._test_xss(url, parameter, baseline.text),
            self._test_html_injection(url, parameter, baseline.text),
            self._test_sqli(url, parameter, baseline),
            self._test_open_redirect(url, parameter),
            self._test_lfi(url, parameter, baseline.text),
            self._test_path_traversal(url, parameter, baseline.text),
            self._test_rfi(url, parameter, baseline),
            self._test_session_fixation(url, parameter, baseline),
            self._test_session_hijacking(url, parameter, baseline),
            self._test_directory_listing(url, parameter, baseline),
            self._test_command_injection(url, parameter, baseline),
            self._test_ssrf(url, parameter, baseline.text),
            self._test_ssti(url, parameter, baseline.text),
            self._test_dom_xss(url, parameter, baseline),
            self._test_xpath_injection(url, parameter, baseline),
            self._test_deserialization(url, parameter, baseline),
            self._test_http_request_smuggling(url, parameter, baseline),
            self._test_cloud_misconfiguration(url, parameter, baseline),
            self._test_tls_ssl_configuration(url, parameter, baseline),
            self._test_nosql_injection(url, parameter, baseline),
            self._test_ldap_injection(url, parameter, baseline),
            self._test_host_header_injection(url, parameter, baseline),
            self._test_subdomain_enumeration(url, parameter, baseline),
            self._test_dns_misconfiguration(url, parameter, baseline),
            self._test_business_logic(url, parameter, baseline),
            return_exceptions=True,
        )
        findings: list[Finding] = []
        for result in results:
            if isinstance(result, list):
                findings.extend(result)
        return dedupe_findings(findings)

    async def _test_dns_misconfiguration(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        """Test for DNS misconfigurations by checking DNS records and configurations."""
        findings: list[Finding] = []

        # Only test if this looks like a DNS test parameter
        if parameter.lower() not in DNS_TEST_PARAMS:
            return findings

        try:
            from urllib.parse import urlparse
            import socket

            parsed = urlparse(url)
            domain = parsed.netloc

            # Remove port if present
            if ':' in domain:
                domain = domain.split(':')[0]

            # Skip if it's an IP address
            if domain.replace('.', '').isdigit():
                return findings

            # Test for common DNS misconfigurations
            # 1. Check for wildcard DNS resolution (security concern)
            try:
                # Generate a random subdomain that likely doesn't exist
                import random
                random_subdomain = f"astrascan-test-{random.randint(10000, 99999)}.{domain}"
                try:
                    socket.gethostbyname(random_subdomain)
                    # If this resolves, it suggests wildcard DNS is enabled
                    findings.append(
                        build_finding(
                            category="dns-misconfiguration",
                            title="Wildcard DNS Resolution Enabled",
                            severity="medium",
                            confidence="medium",
                            url=url,
                            description=f"Wildcard DNS resolution appears to be enabled for domain '{domain}', which can lead to security issues.",
                            remediation="Review DNS configuration and disable wildcard DNS records unless explicitly required for legitimate use cases.",
                            evidence=self._evidence(
                                "GET",
                                type('MockResponse', (), {
                                    'status_code': 0,
                                    'headers': {},
                                    'url': url,
                                    'elapsed': type('MockElapsed', (), {'total_seconds': lambda self: 0.0})()
                                })(),
                                f"Wildcard DNS test: {random_subdomain} resolved",
                                parameter
                            ),
                            tags=["active", "dns-misconfiguration", "configuration"]
                        )
                    )
                except socket.gaierror:
                    # Expected behavior - random subdomain doesn't resolve
                    pass
            except Exception:
                pass

            # 2. Check for open DNS resolver (if we have the capability)
            # This would require making DNS queries, which is complex without DNS libraries
            # For now, we'll note the limitation

        except Exception as e:
            # Handle any unexpected errors
            pass

        return findings

    async def _test_business_logic(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        """Test for business logic vulnerabilities by manipulating business-critical parameters."""
        findings: list[Finding] = []

        # Only test if this looks like a business logic parameter
        if parameter.lower() not in BUSINESS_LOGIC_PARAMS:
            return findings

        baseline_text = baseline_response.text.lower()
        baseline_len = len(baseline_response.text)

        try:
            # Test each business logic payload
            for payload, note in BUSINESS_LOGIC_PAYLOADS:
                attack_url = replace_query_parameter(url, parameter, payload)
                response = await self.engine.get(attack_url)

                # Skip if we got an error response
                if response.status_code >= 500:
                    continue

                response_text = response.text.lower()
                response_len = len(response.text)

                # Look for indicators of successful business logic bypass
                # These are heuristic indicators that suggest the parameter was accepted
                business_logic_indicators = [
                    # Success indicators
                    "success",
                    "confirmed",
                    "approved",
                    "valid",
                    "accepted",
                    "processed",
                    "completed",
                    "thank you",
                    "receipt",
                    "order",
                    "purchase",
                    "added to cart",
                    "added to basket",

                    # Price/amount indicators (if we're testing price parameters)
                    "total:",
                    "amount:",
                    "price:",
                    "cost:",
                    "paid",
                    "charge",

                    # Error messages that indicate the parameter was processed
                    "invalid",
                    "not allowed",
                    "exceeds limit",
                    "too high",
                    "too low",
                    "minimum",
                    "maximum",
                ]

                # Check if any business logic indicators appear in the response that weren't in baseline
                # or if there's a significant change in response that suggests processing
                length_change = abs(response_len - baseline_len)
                significant_change = length_change > max(50, baseline_len * 0.1)  # 10% change or 50 chars

                # Simple heuristic: if we get a successful response (2xx) and there's significant change
                # or specific indicators, flag it for manual review
                if response.status_code < 400 and (significant_change or any(indicator in response_text for indicator in business_logic_indicators)):
                    findings.append(
                        build_finding(
                            category="business-logic",
                            title=f"Business Logic Parameter Manipulation Possible: {parameter}",
                            severity="medium",
                            confidence="low",
                            url=str(response.url),
                            description=f"The parameter '{parameter}' accepted value '{payload}' which may indicate a business logic vulnerability. Manual review is required to confirm if this represents a genuine security issue.",
                            remediation="Implement strict server-side validation for all business logic parameters. Validate type, range, format, and business rules. Use allow-lists where possible and reject unexpected values.",
                            evidence=self._evidence(
                                "GET",
                                response,
                                payload,
                                parameter,
                                notes=[note, f"Response length change: {length_change}", f"Status code: {response.status_code}"]
                            ),
                            tags=["active", "business-logic", "heuristic"]
                        )
                    )
                    # Only one finding per parameter to avoid noise
                    break

        except Exception as e:
            # Handle any unexpected errors
            pass

        return findings

    def passive_header_findings(self, url: str, response) -> list[Finding]:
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
                    evidence=Evidence(request_method="GET", url=url, payload="passive-header-check", status_code=response.status_code, response_time_ms=response.elapsed.total_seconds() * 1000, notes=[f"Header not present: {header}"]),
                    tags=["passive", "headers", header],
                )
            )
        return findings

    def passive_idor_candidate_findings(self, url: str, parameter: str) -> list[Finding]:
        if parameter.lower() not in IDOR_PARAMS:
            return []
        return [
            build_finding(
                category="idor",
                title="IDOR Candidate Parameter",
                severity="low",
                confidence="low",
                url=url,
                description="A parameter name commonly associated with direct object access was identified during native parameter analysis.",
                remediation="Verify object access is authorized server-side for every object identifier regardless of who supplies it.",
                evidence=Evidence(request_method="GET", url=url, payload="passive-idor-candidate", parameter=parameter, notes=["Review authorization checks for this object reference parameter."]),
                tags=["passive", "idor", "heuristic"],
            )
        ]

    async def _test_idor(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        findings = self.passive_idor_candidate_findings(url, parameter)
        if parameter.lower() not in IDOR_PARAMS:
            return findings
        current_value = self._current_parameter_value(url, parameter)
        if not current_value or not current_value.lstrip("-").isdigit():
            return findings

        baseline_markers = self._response_markers(baseline_response.text)
        baseline_length = len(baseline_response.text)
        original = int(current_value)
        for offset in IDOR_NUMERIC_OFFSETS:
            mutated_value = str(original + offset)
            attack_url = replace_query_parameter(url, parameter, mutated_value)
            response = await self.engine.get(attack_url)
            if response.status_code >= 400:
                continue
            mutated_markers = self._response_markers(response.text)
            length_delta = abs(len(response.text) - baseline_length)
            sim = similarity(baseline_response.text, response.text)
            if meaningful_change(baseline_response.text, response.text, similarity_threshold=0.97, min_delta=16) and mutated_markers and mutated_markers != baseline_markers and length_delta < max(1200, baseline_length * 0.65):
                findings.append(build_finding(category="idor", title="IDOR Heuristic Indicator", severity="medium", confidence=classify_confidence(changed=True, similarity_ratio=sim, marker_count=len(mutated_markers)), url=str(response.url), description="A numeric object reference was mutated and the application returned a different successful resource, suggesting authorization should be validated manually.", remediation="Enforce object-level authorization on every lookup and bind each object reference to the authenticated subject server-side.", evidence=Evidence(request_method="GET", url=str(response.url), payload=mutated_value, parameter=parameter, status_code=response.status_code, response_time_ms=response.elapsed.total_seconds() * 1000, notes=[f"Mutated object reference from {current_value} to {mutated_value}.", "Response remained successful and materially changed.", f"Response similarity ratio: {sim:.3f}"]), tags=["active", "idor", "heuristic"]))
                break
        return findings

    async def _test_xss(self, url: str, parameter: str, baseline_text: str) -> list[Finding]:
        findings: list[Finding] = []
        for probe in active_family_payloads("xss", parameter=parameter, limit=40):
            attack_url = replace_query_parameter(url, parameter, probe.payload)
            try:
                response = await self.engine.get(attack_url, follow_redirects=False)
            except Exception:
                continue
            sim = similarity(baseline_text, response.text)
            if reflected_unencoded(probe.payload, baseline_text, response.text) and meaningful_change(baseline_text, response.text, similarity_threshold=0.995, min_delta=8):
                context = reflection_context(probe.payload, response.text)
                findings.append(build_finding(category="xss", title="Context-Aware Reflected XSS Indicator", severity="high", confidence=classify_confidence(changed=True, similarity_ratio=sim), url=str(response.url), description="Input was reflected unencoded in a response context that can become script-relevant if browser parsing reaches it.", remediation="Apply contextual output encoding based on the sink context and validate accepted parameter formats server-side.", evidence=self._evidence("GET", response, probe.payload, parameter, notes=[probe.note, f"Reflection context: {context}", f"Response similarity ratio: {sim:.3f}"]), tags=["active", "xss", "reflected", context]))
                break
        return findings

    async def _test_html_injection(self, url: str, parameter: str, baseline_text: str) -> list[Finding]:
        findings: list[Finding] = []
        for probe in active_family_payloads("html-injection", parameter=parameter, limit=24):
            attack_url = replace_query_parameter(url, parameter, probe.payload)
            try:
                response = await self.engine.get(attack_url)
            except Exception:
                continue
            sim = similarity(baseline_text, response.text)
            if reflected_unencoded(probe.payload, baseline_text, response.text) and meaningful_change(baseline_text, response.text, similarity_threshold=0.995, min_delta=8):
                context = reflection_context(probe.payload, response.text)
                findings.append(build_finding(category="html-injection", title="Context-Aware HTML Injection", severity="medium", confidence=classify_confidence(changed=True, similarity_ratio=sim), url=str(response.url), description="HTML markup canaries were reflected in the response without neutralization.", remediation="Encode untrusted content before rendering it into HTML responses and constrain accepted input formats.", evidence=self._evidence("GET", response, probe.payload, parameter, notes=[probe.note, f"Reflection context: {context}", f"Response similarity ratio: {sim:.3f}"]), tags=["active", "html-injection", context]))
                break
        return findings

    async def _test_sqli(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        findings: list[Finding] = []
        baseline_text = baseline_response.text.lower()
        baseline_len = len(baseline_response.text)
        boolean_true_lengths: list[int] = []
        boolean_false_lengths: list[int] = []
        timing_hit = False
        timing_payload = None
        for payload, note in payload_pairs("sqli", parameter=parameter, include_time=self.enable_time_probes, limit=48):
            attack_url = replace_query_parameter(url, parameter, payload)
            response = await self.engine.get(attack_url)
            body_lower = response.text.lower()
            marker_hits = [marker for marker in COMMON_SQL_ERRORS if marker in body_lower and marker not in baseline_text]
            sim = similarity(baseline_response.text, response.text)
            if marker_hits and meaningful_change(baseline_response.text, response.text, similarity_threshold=0.99, min_delta=12):
                findings.append(build_finding(category="sqli", title="Error-Based SQL Injection Indicator", severity="critical", confidence=classify_confidence(changed=True, similarity_ratio=sim, marker_count=len(marker_hits)), url=str(response.url), description="Database-oriented error markers appeared after a native SQL injection probe.", remediation="Use parameterized queries or ORM-safe binding for the affected parameter and suppress database error leakage.", evidence=self._evidence("GET", response, payload, parameter, notes=[note, f"Error markers: {', '.join(marker_hits[:3])}", f"Response similarity ratio: {sim:.3f}"]), tags=["active", "sqli", "error-based"]))
                return findings
            if "boolean true" in note:
                boolean_true_lengths.append(len(response.text))
            if "boolean false" in note:
                boolean_false_lengths.append(len(response.text))
            if "time delay" in note and response.elapsed.total_seconds() - baseline_response.elapsed.total_seconds() > 4.0:
                timing_hit = True
                timing_payload = payload
        if boolean_true_lengths and boolean_false_lengths:
            delta_true = max(abs(length - baseline_len) for length in boolean_true_lengths)
            delta_false = min(abs(length - baseline_len) for length in boolean_false_lengths)
            if abs(delta_true - delta_false) > max(40, baseline_len * 0.1):
                findings.append(build_finding(category="sqli", title="Boolean-Based SQL Injection Indicator", severity="critical", confidence="medium", url=url, description="Boolean SQL probes produced materially different response bodies.", remediation="Use parameterized queries and enforce strict server-side validation for query-building inputs.", evidence=Evidence(request_method="GET", url=url, payload="boolean probe pair", parameter=parameter, request_parameters=query_parameter_map(url), notes=["True and false probes diverged in response length.", f"Length delta difference: {abs(delta_true - delta_false)}"]), tags=["active", "sqli", "boolean-based"]))
        if timing_hit and timing_payload:
            findings.append(build_finding(category="sqli", title="Time-Based SQL Injection Indicator", severity="critical", confidence=classify_confidence(changed=True, similarity_ratio=1.0, timing_delta_seconds=5.0), url=url, description="A time-delay SQL probe significantly slowed the response relative to baseline.", remediation="Eliminate dynamic SQL composition and validate the affected parameter server-side.", evidence=Evidence(request_method="GET", url=url, payload=timing_payload, parameter=parameter, request_parameters=query_parameter_map(url), notes=["Delay exceeded 4 seconds over baseline."]), tags=["active", "sqli", "time-based"]))
        return findings

    async def _test_open_redirect(self, url: str, parameter: str) -> list[Finding]:
        if parameter.lower() not in {"next", "url", "redirect", "return", "returnto", "continue", "dest"}:
            return []
        findings: list[Finding] = []
        for payload in OPEN_REDIRECT_PAYLOADS:
            attack_url = replace_query_parameter(url, parameter, payload)
            response = await self.engine.get(attack_url, follow_redirects=False)
            location = response.headers.get("location", "")
            if response.status_code in {301, 302, 303, 307, 308} and location.startswith(("http://", "https://", "//")):
                findings.append(build_finding(category="open-redirect", title="Open Redirect", severity="medium", confidence="high", url=str(response.url), description="The application redirected to a user-controlled external location.", remediation="Restrict redirect targets to an allow-list or relative paths only.", evidence=self._evidence("GET", response, payload, parameter, notes=[f"Redirect target: {location}"]), tags=["active", "open-redirect"]))
                break
        return findings

    async def _test_lfi(self, url: str, parameter: str, baseline_text: str) -> list[Finding]:
        if parameter.lower() not in LFI_PARAMS:
            return []
        findings: list[Finding] = []
        baseline_lower = baseline_text.lower()
        for payload, note in payload_pairs("lfi", parameter=parameter, include_time=False, limit=36):
            attack_url = replace_query_parameter(url, parameter, payload)
            response = await self.engine.get(attack_url)
            body_lower = response.text.lower()
            marker_hits = [marker for marker in LFI_MARKERS if marker in body_lower and marker not in baseline_lower]
            sim = similarity(baseline_text, response.text)
            if marker_hits and meaningful_change(baseline_text, response.text, similarity_threshold=0.99, min_delta=12):
                findings.append(build_finding(category="lfi", title="Local File Inclusion Indicator", severity="high", confidence=classify_confidence(changed=True, similarity_ratio=sim, marker_count=len(marker_hits)), url=str(response.url), description="A local file inclusion payload produced file-content-like response markers.", remediation="Restrict file access to an internal allow-list and avoid direct filesystem selection from user-controlled input.", evidence=self._evidence("GET", response, payload, parameter, notes=[note, "LFI content marker detected in response.", f"Markers: {', '.join(marker_hits)}", f"Response similarity ratio: {sim:.3f}"]), tags=["active", "lfi"]))
                break
        return findings

    async def _test_path_traversal(self, url: str, parameter: str, baseline_text: str) -> list[Finding]:
        if parameter.lower() not in PATH_TRAVERSAL_PARAMS or parameter.lower() in LFI_PARAMS:
            return []
        findings: list[Finding] = []
        baseline_lower = baseline_text.lower()
        for payload, note in payload_pairs("lfi", parameter=parameter, include_time=False, limit=36):
            attack_url = replace_query_parameter(url, parameter, payload)
            response = await self.engine.get(attack_url)
            body_lower = response.text.lower()
            marker_hits = [marker for marker in LFI_MARKERS if marker in body_lower and marker not in baseline_lower]
            sim = similarity(baseline_text, response.text)
            if marker_hits and meaningful_change(baseline_text, response.text, similarity_threshold=0.99, min_delta=12):
                findings.append(
                    build_finding(
                        category="path-traversal",
                        title="Path Traversal Indicator",
                        severity="high",
                        confidence=classify_confidence(changed=True, similarity_ratio=sim, marker_count=len(marker_hits)),
                        url=str(response.url),
                        description="A traversal-style payload produced local file content markers in the response.",
                        remediation="Constrain file access to canonical allow-listed paths and reject traversal sequences before filesystem resolution.",
                        evidence=self._evidence("GET", response, payload, parameter, notes=[note, "Traversal marker detected in response content.", f"Markers: {', '.join(marker_hits)}", f"Response similarity ratio: {sim:.3f}"]),
                        tags=["active", "path-traversal"],
                    )
                )
                break
        return findings

    async def _test_rfi(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        """Test for Remote File Inclusion by injecting payloads that attempt to include remote files."""
        findings: list[Finding] = []
        if parameter.lower() not in RFI_PARAMS:
            return findings
        baseline_lower = baseline_response.text.lower()
        for payload in RFI_PAYLOADS:
            attack_url = replace_query_parameter(url, parameter, payload)
            try:
                response = await self.engine.get(attack_url, follow_redirects=False)
            except Exception:
                continue

            # Check if the response contains indicators of successful RFI
            response_lower = response.text.lower()

            # Look for RFI markers that suggest the remote file was included
            for marker in RFI_MARKERS:
                if marker in response_lower and marker not in baseline_lower:
                    findings.append(
                        build_finding(
                            category="rfi",
                            title="Remote File Inclusion Indicator",
                            severity="high",
                            confidence="medium",
                            url=str(response.url),
                            description="A remote file inclusion payload was reflected in the response and may have led to the inclusion of external content.",
                            remediation="Disable remote file inclusion in PHP (allow_url_include=Off) and similar features in other platforms. Validate and sanitize user input used in file inclusion functions.",
                            evidence=self._evidence("GET", response, payload, parameter, notes=[f"RFI marker found: {marker}", f"Payload: {payload}"]),
                            tags=["active", "rfi", "remote-inclusion"],
                        )
                    )
                    break  # One finding per parameter is enough

        return findings

    async def _test_session_fixation(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        """Test for Session Fixation by attempting to set a known session ID."""
        findings: list[Finding] = []
        if parameter.lower() not in SESSION_FIXATION_PARAMS:
            return findings

        # Test each session fixation payload
        for payload in SESSION_FIXATION_PAYLOADS:
            # Create a cookie with the fixed session ID
            cookies = {parameter: payload}
            try:
                # Make request with the fixed session cookie
                response = await self.engine.get(url, follow_redirects=False, cookies=cookies)
            except Exception:
                continue

            # Check if the server accepted our session ID by checking the response cookies
            # or if the session ID appears in the response (indicating it was set)
            session_cookie = response.cookies.get(parameter)
            if session_cookie and session_cookie.value == payload:
                findings.append(
                    build_finding(
                        category="session-fixation",
                        title="Session Fixation Vulnerability",
                        severity="medium",
                        confidence="medium",
                        url=str(response.url),
                        description="The application accepted a fixed session ID, making it vulnerable to session fixation attacks.",
                        remediation="Regenerate session IDs after login and avoid accepting session IDs from untrusted sources (like GET parameters or cookies).",
                        evidence=self._evidence(
                            "GET", response, payload, parameter,
                            notes=[f"Session cookie set: {parameter}={session_cookie.value}"]
                        ),
                        tags=["active", "session-fixation", "session-management"]
                    )
                )
                break  # One finding per parameter is enough

        return findings

    async def _test_session_hijacking(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        """Test for Session Hijacking by attempting to use stolen/predictable session tokens."""
        findings: list[Finding] = []
        if parameter.lower() not in SESSION_HIJACKING_PARAMS:
            return findings

        baseline_lower = baseline_response.text.lower()
        baseline_cookies = dict(baseline_response.cookies)

        # Test each session hijacking payload
        for payload in SESSION_HIJACKING_PAYLOADS:
            # Create cookies with the hijacked session token
            cookies = baseline_cookies.copy()
            cookies[parameter] = payload

            try:
                # Make request with the hijacked session cookie
                response = await self.engine.get(url, follow_redirects=False, cookies=cookies)
            except Exception:
                continue

            # Check if the hijacked session was accepted (indicating weak session management)
            response_lower = response.text.lower()
            response_cookies = dict(response.cookies)

            # Check if we got a successful response (not redirect to login or error)
            hijacked_success = (
                response.status_code < 400 and
                "login" not in response_lower and
                "authenticate" not in response_lower and
                "access denied" not in response_lower
            )

            # Check if the server kept our hijacked session cookie
            session_cookie_maintained = (
                parameter in response_cookies and
                response_cookies[parameter] == payload
            )

            # If we successfully used a hijacked session, report it
            if hijacked_success and session_cookie_maintained:
                findings.append(
                    build_finding(
                        category="session-hijacking",
                        title="Session Hijacking Vulnerability",
                        severity="high",
                        confidence="medium",
                        url=str(response.url),
                        description="The application accepted a hijacked/predictable session token, allowing unauthorized access to user sessions.",
                        remediation="Use cryptographically secure, random session tokens. Implement proper session invalidation on logout and IP/user-agent change detection. Use HTTPS-only cookies with Secure and HttpOnly flags.",
                        evidence=self._evidence(
                            "GET", response, payload, parameter,
                            notes=[
                                f"Hijacked session cookie set: {parameter}={payload}",
                                f"Response status: {response.status_code}",
                                f"Session maintained: {session_cookie_maintained}"
                            ]
                        ),
                        tags=["active", "session-hijacking", "session-management"]
                    )
                )
                break  # One finding per parameter is enough

        return findings

    async def _test_directory_listing(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        """Test for directory listing by checking if URL exposes directory contents."""
        findings: list[Finding] = []

        # Directory listing is more about the URL path than parameters
        # We'll check if the URL looks like a directory path and if it returns a directory listing

        parsed = urlparse(url)
        path = parsed.path

        # Check if path ends with slash (indicating directory) or if we should test common directory indices
        is_directory_path = path.endswith('/') or '.' not in path.split('/')[-1]

        # Only test if it looks like a directory path
        if not is_directory_path:
            # Also test by appending slash to see if it reveals a directory listing
            test_urls = [url]
            if not path.endswith('/'):
                # Try with trailing slash
                test_url = url.rstrip('/') + '/'
                test_urls.append(test_url)
        else:
            test_urls = [url]

        # Common directory listing indicators
        directory_indicators = [
            # Apache directory listing
            "<title>Index of ",
            "Index of /",
            "<th>Name</th>",
            "<th>Last modified</th>",
            "<th>Size</th>",
            "<th>Description</th>",
            "Parent Directory",
            # nginx directory listing
            "nginx directory listing",
            # Microsoft IIS directory listing
            "<!--#include virtual=\"/header.asp\"-->",
            "http://schemas.microsoft.com/frontpage/ie5/",
            # Generic indicators
            "directory listing",
            "[DIR]",
        ]

        # Also check for common index files that shouldn't exist in production
        common_index_files = [
            "index.html",
            "index.htm",
            "index.php",
            "index.asp",
            "index.aspx",
            "default.html",
            "default.htm",
            "default.php",
            "default.asp",
            "default.aspx",
            "home.html",
            "home.php"
        ]

        for test_url in test_urls:
            try:
                response = await self.engine.get(test_url, follow_redirects=False)

                # Check if response indicates successful directory listing
                response_text = response.text.lower()

                # Look for directory listing indicators
                for indicator in directory_indicators:
                    if indicator.lower() in response_text:
                        findings.append(
                            build_finding(
                                category="directory-listing",
                                title="Directory Listing Exposure",
                                severity="medium",
                                confidence="medium",
                                url=str(response.url),
                                description="The web server is exposing directory contents through an active directory listing.",
                                remediation="Disable directory listing in web server configuration (e.g., Options -Indexes for Apache, autoindex off for nginx).",
                                evidence=self._evidence(
                                    "GET", response, test_url, parameter or "directory-check",
                                    notes=[f"Directory listing indicator found: {indicator}"]
                                ),
                                tags=["active", "directory-listing", "information-disclosure"]
                            )
                        )
                        return findings  # One finding is enough

                # Also check if we got a directory listing by looking for common patterns
                # Even without explicit indicators, certain structures suggest directory listing
                if (
                    response.status_code == 200 and
                    len(response.text) > 100 and  # Not empty
                    (
                        # Apache-like patterns
                        ("<a href=" in response_text and ("parent directory" in response_text or "[dir]" in response_text)) or
                        # Simple file listing
                        (response_text.count("<a href=") > 5 and any(ext in response_text for ext in [".html", ".txt", ".jpg", ".png"])) or
                        # Looks like a file index
                        ("name" in response_text and "size" in response_text and "date" in response_text)
                    )
                ):
                    # Additional check to avoid false positives - make sure it's not a regular web page
                    if not (
                        "<html" in response_text and
                        ("<head" in response_text or "<meta" in response_text or "<link" in response_text or
                         "<script" in response_text or "doctype" in response_text)
                    ):
                        findings.append(
                            build_finding(
                                category="directory-listing",
                                title="Potential Directory Listing Exposure",
                                severity="low",
                                confidence="low",
                                url=str(response.url),
                                description="The response may contain a directory listing based on structural analysis.",
                                remediation="Review the web server configuration to ensure directory listing is disabled if not intentionally exposed.",
                                evidence=self._evidence(
                                    "GET", response, test_url, parameter or "directory-check",
                                    notes=["Structural analysis suggests possible directory listing"]
                                ),
                                tags=["active", "directory-listing", "information-disclosure", "potential"]
                            )
                        )
                        return findings

            except Exception:
                # Continue to next test URL if this one fails
                continue

        return findings

    async def _test_tls_ssl_configuration(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        """Test for weak TLS/SSL configurations by checking SSL/TLS version and cipher suite."""
        findings: list[Finding] = []

        # Only test if this looks like a TLS/SSL test parameter
        if parameter.lower() not in TLS_TEST_PARAMS:
            return findings

        # Only test HTTPS URLs
        if not url.lower().startswith("https://"):
            return findings

        try:
            # Make the request - the RequestEngine already handles SSL/TLS
            # We'll check the response for any TLS/SSL related information in headers
            # or we can make a separate request to get more detailed SSL info

            # For now, we'll do a basic check - if we can connect via HTTPS,
            # we'll check for obvious SSL issues in the response or connection
            response = await self.engine.get(url, follow_redirects=False)

            # Check for HSTS header as a positive indicator
            hsts_header = response.headers.get("strict-transport-security", "").lower()

            # Look for indications of weak SSL in response (this is limited without direct SSL inspection)
            # In a real implementation, we would use ssl.SSLContext or similar to check the actual TLS config

            # Since we can't easily inspect the actual TLS version/cipher without deeper SSL access,
            # we'll check for security headers that indicate good SSL practices
            # and potentially make inferences

            # Check if HSTS is properly configured (good sign)
            has_hsts = "max-age=" in hsts_header

            # For now, we'll create a basic finding if we can detect obvious issues
            # A more advanced implementation would require direct SSL socket inspection

            # This is a placeholder - in reality, TLS/SSL testing requires
            # lower-level socket access to check the actual negotiated protocol/cipher

            # We'll check if the server responds at all over HTTPS (basic connectivity)
            if response.status_code < 500:  # Server is reachable
                # We could check for certificate transparency or other indicators
                # but for now, we'll note that HTTPS is working
                # A real implementation would check the actual TLS version and cipher suite

                # For demonstration purposes, we'll create a informational finding
                # about TLS/SSL testing capability
                pass  # No finding for now - this would require deeper SSL inspection

        except Exception as e:
            # Connection errors might indicate SSL/TLS issues
            error_str = str(e).lower()
            # Check if it's an SSL-related error
            ssl_error_indicators = [
                "certificate verify failed",
                "sslv3 alert handshake failure",
                "tlsv1 alert protocol version",
                "handshake failure",
                "wrong version number"
            ]

            if any(indicator in error_str for indicator in ssl_error_indicators):
                findings.append(
                    build_finding(
                        category="tls-ssl-configuration",
                        title="SSL/TLS Connection Error",
                        severity="medium",
                        confidence="medium",
                        url=url,
                        description="SSL/TLS connection error detected, possibly indicating weak or unsupported SSL/TLS configuration.",
                        remediation="Check SSL/TLS certificate validity, ensure strong protocols (TLSv1.2+) are enabled, and disable weak cipher suites.",
                        evidence=self._evidence(
                            "GET",
                            type('MockResponse', (), {
                                'status_code': 0,
                                'headers': {},
                                'text': str(e)[:200],
                                'url': url,
                                'elapsed': type('MockElapsed', (), {'total_seconds': lambda self: 0.0})()
                            })(),
                            f"SSL error: {str(e)[:100]}",
                            parameter
                        ),
                        tags=["active", "tls-ssl", "configuration"]
                    )
                )

        return findings

    async def _test_subdomain_enumeration(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        """Test for subdomain enumeration by checking common subdomains against the target domain."""
        findings: list[Finding] = []

        # Only test if this looks like a subdomain enumeration test parameter
        if parameter.lower() not in SUBDOMAIN_ENUM_PARAMS:
            return findings

        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            domain = parsed.netloc

            # Remove port if present
            if ':' in domain:
                domain = domain.split(':')[0]

            # Skip if it's an IP address
            if domain.replace('.', '').isdigit():
                return findings

            # Test common subdomains
            for subdomain in COMMON_SUBDOMAINS[:20]:  # Limit to first 20 for performance
                test_domain = f"{subdomain}.{domain}"
                test_url = f"https://{test_domain}"

                try:
                    # Make a HEAD request to check if subdomain exists
                    response = await self.engine.get(test_url, follow_redirects=False, timeout=5.0)

                    # If we get a successful response (2xx or 3xx), the subdomain exists
                    if response.status_code < 400:
                        findings.append(
                            build_finding(
                                category="subdomain-enumeration",
                                title="Subdomain Discovery",
                                severity="low",
                                confidence="medium",
                                url=str(response.url),
                                description=f"Subdomain '{test_domain}' was discovered and is accessible.",
                                remediation="Review subdomain exposure and ensure that internal or development subdomains are not publicly accessible without proper authentication.",
                                evidence=self._evidence(
                                    "GET",
                                    response,
                                    test_domain,
                                    parameter,
                                    notes=[f"Discovered subdomain: {test_domain}", f"Status code: {response.status_code}"]
                                ),
                                tags=["active", "subdomain-enumeration", "information-disclosure"]
                            )
                        )
                        # Limit findings to avoid too many reports
                        if len(findings) >= 5:
                            break

                except Exception:
                    # Subdomain not accessible or error occurred - continue to next
                    continue

        except Exception as e:
            # Handle any unexpected errors
            pass

        return findings

    async def _test_command_injection(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        if parameter.lower() not in CMD_PARAMS:
            return []
        findings: list[Finding] = []
        baseline_lower = baseline_response.text.lower()
        for payload, note in payload_pairs("command-injection", parameter=parameter, include_time=self.enable_time_probes, limit=24):
            attack_url = replace_query_parameter(url, parameter, payload)
            response = await self.engine.get(attack_url)
            body_lower = response.text.lower()
            marker_hits = [marker for marker in CMD_MARKERS if marker in body_lower and marker not in baseline_lower]
            sim = similarity(baseline_response.text, response.text)
            if marker_hits and meaningful_change(baseline_response.text, response.text, similarity_threshold=0.99, min_delta=12):
                findings.append(build_finding(category="command-injection", title="Command Injection Indicator", severity="critical", confidence=classify_confidence(changed=True, similarity_ratio=sim, marker_count=len(marker_hits)), url=str(response.url), description="A command-injection probe surfaced operating-system command output markers in the response.", remediation="Avoid passing untrusted input into command interpreters and use safe allow-listed command dispatch if system interaction is required.", evidence=self._evidence("GET", response, payload, parameter, notes=[note, f"Markers: {', '.join(marker_hits)}", f"Response similarity ratio: {sim:.3f}"]), tags=["active", "command-injection"]))
                return findings
            if "time delay" in note and response.elapsed.total_seconds() - baseline_response.elapsed.total_seconds() > 4.0:
                findings.append(build_finding(category="command-injection", title="Blind Command Injection Timing Indicator", severity="critical", confidence=classify_confidence(changed=True, similarity_ratio=1.0, timing_delta_seconds=5.0), url=str(response.url), description="A time-delay command-injection probe materially slowed the response relative to baseline.", remediation="Disallow shell metacharacters and remove command interpreter execution paths that consume untrusted input.", evidence=self._evidence("GET", response, payload, parameter, notes=["Timing anomaly exceeded 4 seconds over baseline."]), tags=["active", "command-injection", "blind"]))
                return findings
        return findings

    async def _test_ssrf(self, url: str, parameter: str, baseline_text: str) -> list[Finding]:
        if parameter.lower() not in SSRF_PARAMS:
            return []
        findings: list[Finding] = []
        baseline_lower = baseline_text.lower()
        for payload, note in payload_pairs("ssrf", parameter=parameter, include_time=False, limit=28):
            attack_url = replace_query_parameter(url, parameter, payload)
            try:
                response = await self.engine.get(attack_url, follow_redirects=False)
            except Exception:
                continue
            body_lower = response.text.lower()
            marker_hits = [marker for marker in SSRF_MARKERS if marker in body_lower and marker not in baseline_lower]
            sim = similarity(baseline_text, response.text)
            if marker_hits and meaningful_change(baseline_text, response.text, similarity_threshold=0.99, min_delta=12):
                findings.append(
                    build_finding(
                        category="ssrf",
                        title="Server-Side Request Forgery Indicator",
                        severity="high",
                        confidence=classify_confidence(changed=True, similarity_ratio=sim, marker_count=len(marker_hits)),
                        url=str(response.url),
                        description="A URL-based payload produced markers suggesting the server fetched internal or metadata-oriented content.",
                        remediation="Restrict server-side fetch destinations to an allow-list and block access to internal and cloud metadata ranges.",
                        evidence=self._evidence("GET", response, payload, parameter, notes=[note, "Potential internal fetch content detected in response.", f"Markers: {', '.join(marker_hits)}", f"Response similarity ratio: {sim:.3f}"]),
                        tags=["active", "ssrf"],
                    )
                )
                break
        return findings

    async def _test_ssti(self, url: str, parameter: str, baseline_text: str) -> list[Finding]:
        if parameter.lower() not in SSTI_PARAMS:
            return []
        findings: list[Finding] = []
        for payload, note, expected in SSTI_PAYLOADS:
            attack_url = replace_query_parameter(url, parameter, payload)
            response = await self.engine.get(attack_url)
            sim = similarity(baseline_text, response.text)
            if expected in response.text and expected not in baseline_text and payload not in response.text and meaningful_change(baseline_text, response.text, similarity_threshold=0.995, min_delta=4):
                findings.append(
                    build_finding(
                        category="ssti",
                        title="Server-Side Template Injection Indicator",
                        severity="high",
                        confidence=classify_confidence(changed=True, similarity_ratio=sim),
                        url=str(response.url),
                        description="A template expression payload appeared evaluated by the server rather than reflected literally.",
                        remediation="Avoid rendering untrusted input directly into server-side template contexts and apply strict sandboxing/escaping.",
                        evidence=self._evidence("GET", response, payload, parameter, notes=[note, f"Response similarity ratio: {sim:.3f}"]),
                        tags=["active", "ssti"],
                    )
                )
                break
        return findings

    async def _test_dom_xss(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        """Test for DOM-based XSS by injecting payloads that execute in DOM context."""
        findings: list[Finding] = []
        # Test DOM XSS payloads
        for payload in DOM_XSS_PAYLOADS:
            attack_url = replace_query_parameter(url, parameter, payload)
            try:
                # Use headless browser if available for better DOM XSS detection
                response = await self.engine.get(attack_url, follow_redirects=False, use_headless=True)
            except Exception:
                # Fallback to regular request if headless fails
                response = await self.engine.get(attack_url, follow_redirects=False)

            # Check if payload appears in response (reflected)
            if payload in response.text:
                # Additional checks could be added here for DOM-specific contexts
                # For now, we flag reflected DOM XSS payloads as potential findings
                findings.append(
                    build_finding(
                        category="dom-xss",
                        title="DOM-Based XSS Indicator",
                        severity="high",
                        confidence="medium",  # Medium confidence as DOM execution needs browser verification
                        url=str(response.url),
                        description="A DOM XSS payload was reflected in the response and may execute in DOM context.",
                        remediation="Validate and sanitize user input before using it in DOM manipulation contexts. Avoid using user input in dangerous DOM sinks like innerHTML, outerHTML, document.write(), etc.",
                        evidence=self._evidence("GET", response, payload, parameter, notes=[f"DOM XSS payload reflected: {payload}"]),
                        tags=["active", "dom-xss", "reflected"],
                    )
                )
                break  # One finding per parameter is enough

        return findings

    async def _test_xpath_injection(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        """Test for XPath injection by injecting payloads that manipulate XPath queries."""
        findings: list[Finding] = []
        # Test XPath injection payloads
        for payload in XPATH_PAYLOADS:
            attack_url = replace_query_parameter(url, parameter, payload)
            try:
                response = await self.engine.get(attack_url, follow_redirects=False)
            except Exception:
                continue

            # Check if payload appears in response (reflected)
            if payload in response.text:
                findings.append(
                    build_finding(
                        category="xpath-injection",
                        title="XPath Injection Indicator",
                        severity="high",
                        confidence="medium",
                        url=str(response.url),
                        description="An XPath injection payload was reflected in the response, indicating potential XPath query manipulation.",
                        remediation="Validate and sanitize user input before using it in XPath queries. Use parameterized queries or XPath escape functions to prevent injection.",
                        evidence=self._evidence("GET", response, payload, parameter, notes=[f"XPath injection payload reflected: {payload}"]),
                        tags=["active", "xpath-injection", "reflected"],
                    )
                )
                break  # One finding per parameter is enough

        return findings

    async def _test_deserialization(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        """Test for deserialization vulnerabilities by injecting payloads that trigger unsafe deserialization."""
        findings: list[Finding] = []
        # Test deserialization payloads
        for payload in DESERIALIZATION_PAYLOADS:
            attack_url = replace_query_parameter(url, parameter, payload)
            try:
                response = await self.engine.get(attack_url, follow_redirects=False)
            except Exception:
                continue

            # Check for common indicators of successful deserialization/RCE
            response_lower = response.text.lower()
            # Look for signs of command execution or file access
            deserialization_indicators = [
                "uid=", "gid=", "groups=",  # id command output
                "root:", "/bin/bash", "/etc/passwd",  # file contents
                "astrascan",  # our test marker
                "volume serial number",  # Windows dir output
                "directory of",  # Windows dir output
            ]

            # Check if any indicators appear in the response that weren't in the baseline
            baseline_lower = baseline_response.text.lower()
            for indicator in deserialization_indicators:
                if indicator in response_lower and indicator not in baseline_lower:
                    findings.append(
                        build_finding(
                            category="deserialization",
                            title="Deserialization Vulnerability Indicator",
                            severity="critical",
                            confidence="medium",
                            url=str(response.url),
                            description="A deserialization payload was reflected in the response and may have triggered unsafe deserialization leading to potential remote code execution.",
                            remediation="Avoid deserializing user input without proper validation and integrity checks. Use whitelists of allowed classes, implement integrity checks (e.g., digital signatures), and consider using serialization formats that do not allow code execution (e.g., JSON with strict type checking).",
                            evidence=self._evidence("GET", response, payload, parameter, notes=[f"Deserialization payload reflected: {payload}", f"Indicator found: {indicator}"]),
                            tags=["active", "deserialization", "rce-potential"],
                        )
                    )
                    break  # One finding per parameter is enough

        return findings

    async def _test_http_request_smuggling(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        """Test for HTTP request smuggling by injecting payloads that create ambiguous boundary conditions."""
        findings: list[Finding] = []
        # Test HTTP request smuggling payloads
        for payload in HTTP_REQUEST_SMUGGLING_PAYLOADS:
            attack_url = replace_query_parameter(url, parameter, payload)
            try:
                # For smuggling tests, we need to send raw HTTP payloads, not URL-encoded
                # We'll test by sending the payload in a custom header to see if it affects request parsing
                headers = {"X-Smug-Test": payload}
                response = await self.engine.get(attack_url, follow_redirects=False, headers=headers)
            except Exception:
                continue

            # Check for signs of successful smuggling in the response
            # Indicators might include: unusual response codes, missing expected content,
            # or evidence that the server processed the smuggled request
            response_text = response.text.lower()

            # Look for evidence that our smuggled data was processed
            smuggling_indicators = [
                "smuggled",  # If we echoed back our test marker
                "x-smug-test",  # If our header was reflected
                " Transfer-Encoding: ",  # Evidence of TE manipulation
                " Content-Length: ",   # Evidence of CL manipulation
            ]

            # Check if any indicators appear that suggest the smuggling attempt affected processing
            for indicator in smuggling_indicators:
                if indicator in response_text:
                    findings.append(
                        build_finding(
                            category="http-request-smuggling",
                            title="HTTP Request Smuggling Indicator",
                            severity="high",
                            confidence="medium",
                            url=str(response.url),
                            description="An HTTP request smuggling payload was detected in the response, indicating potential request boundary ambiguity that could be exploited for request smuggling attacks.",
                            remediation="Ensure consistent handling of Content-Length and Transfer-Encoding headers. Reject ambiguous requests with conflicting or duplicate length/chunked headers. Use HTTP/2 end-to-end where possible, or ensure frontend and backend servers use identical parsing logic.",
                            evidence=self._evidence("GET", response, payload, parameter, notes=[f"HTTP request smuggling payload tested: {payload[:50]}...", f"Indicator found: {indicator}"]),
                            tags=["active", "http-request-smuggling", "header-manipulation"],
                        )
                    )
                    break  # One finding per parameter is enough

        return findings

    async def _test_cloud_misconfiguration(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        """Test for cloud misconfiguration by checking for exposed cloud metadata endpoints."""
        findings: list[Finding] = []
        # Test cloud metadata endpoints
        for endpoint in CLOUD_METADATA_ENDPOINTS:
            try:
                # Test direct access to cloud metadata endpoint
                response = await self.engine.get(endpoint, follow_redirects=False, timeout=5.0)

                # Check if we got a successful response that might contain sensitive metadata
                if response.status_code == 200:
                    response_text = response.text.lower()

                    # Look for common cloud metadata indicators
                    cloud_indicators = [
                        # AWS
                        "ami-id", "instance-id", "instance-type", "security-credentials",
                        "placement/", "profile", "hostname", "local-ipv4", "public-ipv4",
                        # Azure
                        "compute", "vmId", "subscriptionId", "resourceGroupName", "name",
                        # GCP
                        "instance/id", "instance/name", "instance/zone", "project/",
                        # General indicators
                        "token", "key", "secret", "credential", "password", "metadata",
                        "api-version", "attributes/", "userdata"
                    ]

                    for indicator in cloud_indicators:
                        if indicator in response_text:
                            findings.append(
                                build_finding(
                                    category="cloud-misconfiguration",
                                    title="Exposed Cloud Metadata Endpoint",
                                    severity="high",
                                    confidence="high",
                                    url=str(response.url),
                                    description=f"Cloud metadata endpoint ({endpoint}) is accessible and may expose sensitive instance information.",
                                    remediation="Restrict access to instance metadata services. Use network security groups, firewall rules, or IMDSv2 (for AWS) to require session tokens. Ensure cloud metadata endpoints are not accessible from untrusted networks.",
                                    evidence=self._evidence("GET", response, endpoint, parameter or "cloud-metadata-test", notes=[f"Cloud indicator found: {indicator}", f"Status: {response.status_code}"]),
                                    tags=["active", "cloud-misconfiguration", "information-disclosure"],
                                )
                            )
                            break  # One finding per endpoint is enough

            except Exception:
                # Endpoint not accessible or error occurred - continue to next
                continue

        return findings

    async def _test_nosql_injection(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        if parameter.lower() not in NOSQL_PARAMS:
            return []
        findings: list[Finding] = []
        baseline_lower = baseline_response.text.lower()
        baseline_len = len(baseline_response.text)
        for payload, note in payload_pairs("nosql-injection", parameter=parameter, include_time=False, limit=24):
            attack_url = replace_query_parameter(url, parameter, payload)
            response = await self.engine.get(attack_url)
            body_lower = response.text.lower()
            marker_hits = [marker for marker in NOSQL_MARKERS if marker in body_lower and marker not in baseline_lower]
            sim = similarity(baseline_response.text, response.text)
            length_delta = abs(len(response.text) - baseline_len)
            if marker_hits and meaningful_change(baseline_response.text, response.text, similarity_threshold=0.99, min_delta=12):
                findings.append(
                    build_finding(
                        category="nosql-injection",
                        title="NoSQL Injection Indicator",
                        severity="high",
                        confidence=classify_confidence(changed=True, similarity_ratio=sim, marker_count=len(marker_hits)),
                        url=str(response.url),
                        description="A NoSQL-oriented operator probe produced database-specific error or behavior markers.",
                        remediation="Use typed query builders, reject operator-shaped user input, and bind query filters through server-side allow-lists.",
                        evidence=self._evidence("GET", response, payload, parameter, notes=[note, f"Markers: {', '.join(marker_hits)}", f"Response similarity ratio: {sim:.3f}"]),
                        tags=["active", "nosql", "injection"],
                    )
                )
                break
            if length_delta > max(80, baseline_len * 0.15) and sim < 0.9 and response.status_code < 500:
                findings.append(
                    build_finding(
                        category="nosql-injection",
                        title="NoSQL Query Behavior Anomaly",
                        severity="medium",
                        confidence="low",
                        url=str(response.url),
                        description="A NoSQL-shaped input materially changed a successful response, indicating query filter behavior should be manually reviewed.",
                        remediation="Validate filter parameters server-side and prevent client-supplied operators from entering NoSQL query documents.",
                        evidence=self._evidence("GET", response, payload, parameter, notes=[note, f"Length delta: {length_delta}", f"Response similarity ratio: {sim:.3f}"]),
                        tags=["active", "nosql", "heuristic"],
                    )
                )
                break
        return findings

    async def _test_ldap_injection(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        if parameter.lower() not in LDAP_PARAMS:
            return []
        findings: list[Finding] = []
        baseline_lower = baseline_response.text.lower()
        for payload, note in payload_pairs("ldap-injection", parameter=parameter, include_time=False, limit=24):
            attack_url = replace_query_parameter(url, parameter, payload)
            response = await self.engine.get(attack_url)
            body_lower = response.text.lower()
            marker_hits = [marker for marker in LDAP_MARKERS if marker in body_lower and marker not in baseline_lower]
            sim = similarity(baseline_response.text, response.text)
            if marker_hits and meaningful_change(baseline_response.text, response.text, similarity_threshold=0.99, min_delta=12):
                findings.append(
                    build_finding(
                        category="ldap-injection",
                        title="LDAP Injection Indicator",
                        severity="high",
                        confidence=classify_confidence(changed=True, similarity_ratio=sim, marker_count=len(marker_hits)),
                        url=str(response.url),
                        description="An LDAP filter probe produced directory-service error or behavior markers.",
                        remediation="Escape LDAP filter metacharacters, use safe directory APIs, and apply strict allow-lists for directory search inputs.",
                        evidence=self._evidence("GET", response, payload, parameter, notes=[note, f"Markers: {', '.join(marker_hits)}", f"Response similarity ratio: {sim:.3f}"]),
                        tags=["active", "ldap", "injection"],
                    )
                )
                break
        return findings

    async def _test_host_header_injection(self, url: str, parameter: str, baseline_response) -> list[Finding]:
        if parameter.lower() not in {"redirect", "next", "url", "dest"}:
            return []
        headers = {"Host": "evil.example", "X-Forwarded-Host": "evil.example"}
        response = await self.engine.get(url, follow_redirects=False, headers=headers)
        location = response.headers.get("location", "").lower()
        body_lower = response.text.lower()
        if any(marker in location or marker in body_lower for marker in HOST_HEADER_MARKERS):
            return [
                build_finding(
                    category="host-header-injection",
                    title="Host Header Injection Indicator",
                    severity="medium",
                    confidence="low",
                    url=str(response.url),
                    description="A modified Host/X-Forwarded-Host value appeared reflected into application behavior, indicating possible host header trust issues.",
                    remediation="Do not trust client-supplied Host-style headers for security decisions; validate against an allow-list of expected hosts.",
                    evidence=Evidence(
                        request_method="GET",
                        url=str(response.url),
                        payload="evil.example",
                        parameter=parameter,
                        status_code=response.status_code,
                        response_time_ms=response.elapsed.total_seconds() * 1000,
                        final_url=str(response.url),
                        request_headers=safe_headers(headers),
                        request_parameters=query_parameter_map(str(response.url)),
                        response_headers=safe_headers(response.headers),
                        response_excerpt=response_excerpt(response.text),
                        notes=["Host/X-Forwarded-Host manipulation affected response output or redirect behavior."],
                    ),
                    tags=["active", "host-header"],
                )
            ]
        return []

    @staticmethod
    def _current_parameter_value(url: str, parameter: str) -> str | None:
        for name, value in parse_qsl(urlparse(url).query, keep_blank_values=True):
            if name == parameter:
                return value
        return None

    @staticmethod
    def _response_markers(text: str) -> set[str]:
        markers: set[str] = set()
        lower = text.lower()
        for token in ("account", "customer", "profile", "order", "invoice", "user", "balance", "email", "name"):
            if token in lower:
                markers.add(token)
        return markers

    @staticmethod
    def _evidence(method: str, response, payload: str, parameter: str | None, notes: list[str] | None = None) -> Evidence:
        return Evidence(
            request_method=method,
            url=str(response.url),
            payload=payload,
            parameter=parameter,
            status_code=response.status_code,
            response_time_ms=response.elapsed.total_seconds() * 1000,
            final_url=str(response.url),
            request_parameters=query_parameter_map(str(response.url)),
            response_headers=safe_headers(response.headers),
            response_excerpt=response_excerpt(response.text),
            notes=notes or [],
        )


def query_parameters(url: str) -> list[str]:
    return sorted({name for name, _ in parse_qsl(urlparse(url).query, keep_blank_values=True)})


def dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str | None, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.category, finding.url, finding.evidence.parameter, finding.evidence.payload)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique
