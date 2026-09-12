import re

from app.models.finding import Evidence, Finding
from app.services.crawler import DiscoveredForm
from app.services.evidence_utils import response_excerpt, safe_headers
from app.services.payloads import COMMON_SQL_ERRORS, CSRF_FIELD_HINTS, LDAP_MARKERS, LDAP_PARAMS, NOSQL_MARKERS, NOSQL_PARAMS, active_family_payloads, payload_pairs
from app.services.response_analysis import classify_confidence, meaningful_change, reflected_unencoded, reflection_context, similarity
from app.services.request_engine import RequestEngine
from app.services.taxonomy import build_finding


class FormAttackEngine:
    def __init__(self, engine: RequestEngine, *, enable_time_probes: bool = True) -> None:
        self.engine = engine
        self.enable_time_probes = enable_time_probes

    async def test_form(self, form: DiscoveredForm) -> list[Finding]:
        findings: list[Finding] = []
        csrf_finding = self._test_csrf_heuristic(form)
        if csrf_finding:
            findings.append(csrf_finding)
        csrf_findings = await self._test_csrf_active(form)
        findings.extend(csrf_findings)
        upload_finding = await self._test_file_upload(form)
        if upload_finding:
            findings.append(upload_finding)

        injectable_fields = [field for field in form.fields if field.get("type", "text") not in {"hidden", "submit", "button", "checkbox", "radio", "file"}]
        if not injectable_fields:
            injectable_fields = [field for field in form.fields if field.get("type", "text") not in {"submit", "button"}]
        if not injectable_fields:
            return dedupe_form_findings(findings)

        baseline = await self._submit(form, None, None)
        if baseline is None:
            return findings
        baseline_text = baseline.text.lower()
        baseline_len = len(baseline.text)

        for field in injectable_fields:
            field_name = field["name"]
            xss = await self._test_reflection(form, field_name, baseline.text)
            if xss:
                findings.append(xss)

            html = await self._test_markup(form, field_name, baseline.text)
            if html:
                findings.append(html)

            sqli = await self._test_sql(form, field_name, baseline_text, baseline_len, baseline.elapsed.total_seconds())
            findings.extend(sqli)

            nosql = await self._test_nosql(form, field_name, baseline.text)
            findings.extend(nosql)

            ldap = await self._test_ldap(form, field_name, baseline.text)
            findings.extend(ldap)

        return dedupe_form_findings(findings)

    async def _submit(self, form: DiscoveredForm, field_name: str | None, payload: str | None, *, files: dict | None = None):
        data: dict[str, str] = {}
        for field in form.fields:
            name = field.get("name", "")
            field_type = field.get("type", "text")
            value = field.get("value", "")
            if field_type == "file":
                continue
            if name == field_name and payload is not None:
                data[name] = payload
            elif field_type == "hidden":
                data[name] = value
            elif field_type in {"email"}:
                data[name] = value or "astra@example.test"
            elif field_type in {"password"}:
                data[name] = value or "AstraScan!2026"
            elif field_type in {"search"}:
                data[name] = value or "astrascan"
            else:
                data[name] = value or "astrascan"
        method = form.method.upper()
        if method == "GET":
            return await self.engine.request("GET", form.action, params=data)
        if files:
            return await self.engine.request(method, form.action, data=data, files=files)
        return await self.engine.request(method, form.action, data=data)

    async def _test_reflection(self, form: DiscoveredForm, field_name: str, baseline_text: str) -> Finding | None:
        for probe in active_family_payloads("xss", parameter=field_name, limit=40):
            response = await self._submit(form, field_name, probe.payload)
            if response is None:
                continue
            sim = similarity(baseline_text, response.text)
            if reflected_unencoded(probe.payload, baseline_text, response.text) and meaningful_change(baseline_text, response.text, similarity_threshold=0.995, min_delta=8):
                context = reflection_context(probe.payload, response.text)
                return build_finding(
                    category="xss",
                    title="Context-Aware Reflected XSS via Form Submission",
                    severity="high",
                    confidence=classify_confidence(changed=True, similarity_ratio=sim),
                    url=str(response.url),
                    description="A native form submission reflected attacker-controlled canary markup in a script-relevant response context.",
                    remediation="Apply contextual output encoding and server-side validation for submitted form fields before reflecting them.",
                    evidence=self._evidence(form, response, probe.payload, field_name, notes=[probe.note, f"Reflection context: {context}", f"Response similarity ratio: {sim:.3f}"]),
                    tags=["active", "xss", "form", context],
                )
        return None

    async def _test_markup(self, form: DiscoveredForm, field_name: str, baseline_text: str) -> Finding | None:
        for probe in active_family_payloads("html-injection", parameter=field_name, limit=24):
            response = await self._submit(form, field_name, probe.payload)
            if response is None:
                continue
            sim = similarity(baseline_text, response.text)
            if reflected_unencoded(probe.payload, baseline_text, response.text) and meaningful_change(baseline_text, response.text, similarity_threshold=0.995, min_delta=8):
                context = reflection_context(probe.payload, response.text)
                return build_finding(
                    category="html-injection",
                    title="Context-Aware HTML Injection via Form Submission",
                    severity="medium",
                    confidence=classify_confidence(changed=True, similarity_ratio=sim),
                    url=str(response.url),
                    description="Submitted form data was rendered as markup in the response without neutralization.",
                    remediation="HTML-encode untrusted form fields before rendering them into the response document.",
                    evidence=self._evidence(form, response, probe.payload, field_name, notes=[probe.note, f"Reflection context: {context}", f"Response similarity ratio: {sim:.3f}"]),
                    tags=["active", "html-injection", "form", context],
                )
        return None

    async def _test_sql(self, form: DiscoveredForm, field_name: str, baseline_text: str, baseline_len: int, baseline_seconds: float) -> list[Finding]:
        findings: list[Finding] = []
        boolean_true_lengths: list[int] = []
        boolean_false_lengths: list[int] = []
        timing_payload: str | None = None
        for payload, note in payload_pairs("sqli", parameter=field_name, include_time=self.enable_time_probes, limit=48):
            response = await self._submit(form, field_name, payload)
            if response is None:
                continue
            body_lower = response.text.lower()
            marker_hits = [marker for marker in COMMON_SQL_ERRORS if marker in body_lower and marker not in baseline_text]
            sim = similarity(baseline_text, response.text)
            if marker_hits and meaningful_change(baseline_text, response.text, similarity_threshold=0.99, min_delta=12):
                findings.append(
                    build_finding(
                        category="sqli",
                        title="Error-Based SQL Injection via Form Submission",
                        severity="critical",
                        confidence=classify_confidence(changed=True, similarity_ratio=sim, marker_count=len(marker_hits)),
                        url=str(response.url),
                        description="Database-oriented error markers appeared after a native form submission SQL probe.",
                        remediation="Use parameterized queries for form-driven database access and suppress internal database error output.",
                        evidence=self._evidence(form, response, payload, field_name, notes=[note, f"Error markers: {', '.join(marker_hits[:3])}", f"Response similarity ratio: {sim:.3f}"]),
                        tags=["active", "sqli", "form", "error-based"],
                    )
                )
                return findings
            if "boolean true" in note:
                boolean_true_lengths.append(len(response.text))
            if "boolean false" in note:
                boolean_false_lengths.append(len(response.text))
            if "time delay" in note and response.elapsed.total_seconds() - baseline_seconds > 4.0:
                timing_payload = payload

        if boolean_true_lengths and boolean_false_lengths:
            delta_true = max(abs(length - baseline_len) for length in boolean_true_lengths)
            delta_false = min(abs(length - baseline_len) for length in boolean_false_lengths)
            if abs(delta_true - delta_false) > max(40, baseline_len * 0.1):
                findings.append(
                    build_finding(
                        category="sqli",
                        title="Boolean-Based SQL Injection via Form Submission",
                        severity="critical",
                        confidence="medium",
                        url=form.action,
                        description="Boolean SQL probes submitted through a native form caused materially different responses.",
                        remediation="Validate and parameterize form-driven query inputs before any database interaction occurs.",
                        evidence=Evidence(request_method=form.method.upper(), url=form.action, payload="boolean probe pair", parameter=field_name, notes=["True and false form probes diverged in response length.", f"Length delta difference: {abs(delta_true - delta_false)}"]),
                        tags=["active", "sqli", "form", "boolean-based"],
                    )
                )
        if timing_payload:
            findings.append(
                build_finding(
                    category="sqli",
                    title="Time-Based SQL Injection via Form Submission",
                    severity="critical",
                    confidence=classify_confidence(changed=True, similarity_ratio=1.0, timing_delta_seconds=5.0),
                    url=form.action,
                    description="A native form submission with a time-delay SQL payload materially slowed the response.",
                    remediation="Remove dynamic SQL composition paths and parameterize all form-derived database inputs.",
                    evidence=Evidence(request_method=form.method.upper(), url=form.action, payload=timing_payload, parameter=field_name, notes=["Delay exceeded 4 seconds over baseline during form submission."]),
                    tags=["active", "sqli", "form", "time-based"],
                )
            )
        return findings

    async def _test_nosql(self, form: DiscoveredForm, field_name: str, baseline_text: str) -> list[Finding]:
        if field_name.lower() not in NOSQL_PARAMS:
            return []
        findings: list[Finding] = []
        baseline_lower = baseline_text.lower()
        for payload, note in payload_pairs("nosql-injection", parameter=field_name, include_time=False, limit=24):
            response = await self._submit(form, field_name, payload)
            if response is None:
                continue
            body_lower = response.text.lower()
            marker_hits = [marker for marker in NOSQL_MARKERS if marker in body_lower and marker not in baseline_lower]
            sim = similarity(baseline_text, response.text)
            if marker_hits and meaningful_change(baseline_text, response.text, similarity_threshold=0.99, min_delta=12):
                findings.append(
                    build_finding(
                        category="nosql-injection",
                        title="NoSQL Injection via Form Submission",
                        severity="high",
                        confidence=classify_confidence(changed=True, similarity_ratio=sim, marker_count=len(marker_hits)),
                        url=str(response.url),
                        description="A NoSQL-oriented operator probe submitted through a native form produced database-specific markers.",
                        remediation="Reject operator-shaped user input and build NoSQL filters from server-side allow-listed fields only.",
                        evidence=self._evidence(form, response, payload, field_name, notes=[note, f"Markers: {', '.join(marker_hits)}", f"Response similarity ratio: {sim:.3f}"]),
                        tags=["active", "nosql", "form"],
                    )
                )
                break
        return findings

    async def _test_ldap(self, form: DiscoveredForm, field_name: str, baseline_text: str) -> list[Finding]:
        if field_name.lower() not in LDAP_PARAMS:
            return []
        findings: list[Finding] = []
        baseline_lower = baseline_text.lower()
        for payload, note in payload_pairs("ldap-injection", parameter=field_name, include_time=False, limit=24):
            response = await self._submit(form, field_name, payload)
            if response is None:
                continue
            body_lower = response.text.lower()
            marker_hits = [marker for marker in LDAP_MARKERS if marker in body_lower and marker not in baseline_lower]
            sim = similarity(baseline_text, response.text)
            if marker_hits and meaningful_change(baseline_text, response.text, similarity_threshold=0.99, min_delta=12):
                findings.append(
                    build_finding(
                        category="ldap-injection",
                        title="LDAP Injection via Form Submission",
                        severity="high",
                        confidence=classify_confidence(changed=True, similarity_ratio=sim, marker_count=len(marker_hits)),
                        url=str(response.url),
                        description="An LDAP filter probe submitted through a native form produced directory-service markers.",
                        remediation="Escape LDAP filter metacharacters and construct directory queries through safe APIs and allow-listed fields.",
                        evidence=self._evidence(form, response, payload, field_name, notes=[note, f"Markers: {', '.join(marker_hits)}", f"Response similarity ratio: {sim:.3f}"]),
                        tags=["active", "ldap", "form"],
                    )
                )
                break
        return findings

    def _test_csrf_heuristic(self, form: DiscoveredForm) -> Finding | None:
        if form.method.upper() == "GET":
            return None
        names = {str(field.get("name", "")).lower() for field in form.fields if field.get("name")}
        if any(name in CSRF_FIELD_HINTS or "csrf" in name or "token" in name for name in names):
            return None
        return build_finding(
            category="csrf",
            title="Potential Missing CSRF Protection",
            severity="medium",
            confidence="low",
            url=form.action,
            description="A state-changing form was identified without an obvious anti-CSRF token field.",
            remediation="Include a per-request or per-session CSRF token and validate it server-side for state-changing form submissions.",
            evidence=Evidence(
                request_method=form.method.upper(),
                url=form.action,
                payload="passive-csrf-form-review",
                notes=["POST form missing obvious CSRF token field."],
            ),
            tags=["passive", "csrf", "form"],
        )

    async def _test_csrf_active(self, form: DiscoveredForm) -> list[Finding]:
        """Active CSRF testing by submitting forms with missing or invalid CSRF tokens."""
        findings: list[Finding] = []

        # Only test state-changing methods (POST, PUT, DELETE, etc.)
        if form.method.upper() in {"GET", "HEAD", "OPTIONS", "TRACE"}:
            return findings

        # Identify potential CSRF token fields
        csrf_fields = []
        for field in form.fields:
            name = str(field.get("name", "")).lower()
            if name in CSRF_FIELD_HINTS or "csrf" in name or "token" in name:
                csrf_fields.append(field.get("name"))

        # If no CSRF fields found, we already have the heuristic finding
        # For active testing, we need at least one field to test
        if not csrf_fields:
            # Try to find any hidden field that might be a CSRF token
            hidden_fields = [field.get("name") for field in form.fields
                           if field.get("type", "").lower() == "hidden" and field.get("name")]
            if hidden_fields:
                csrf_fields = hidden_fields[:1]  # Test the first hidden field

        # If we still don't have fields to test, skip active testing
        if not csrf_fields:
            return findings

        # Get baseline response with legitimate token
        baseline = await self._submit(form, None, None)
        if baseline is None:
            return findings

        baseline_success = baseline.status_code < 400  # Consider 2xx and 3xx as success

        # Test 1: Submit form without CSRF token
        for csrf_field in csrf_fields:
            # Test missing token
            response_no_token = await self._submit(form, csrf_field, "")
            if response_no_token is not None:
                no_token_success = response_no_token.status_code < 400
                # If baseline succeeded but request without token also succeeded,
                # it suggests missing CSRF protection
                if baseline_success and no_token_success:
                    findings.append(
                        build_finding(
                            category="csrf",
                            title="Missing CSRF Token Protection",
                            severity="high",
                            confidence="medium",
                            url=str(response_no_token.url),
                            description="The application accepted a state-changing form submission without a CSRF token, indicating missing CSRF protection.",
                            remediation="Implement proper CSRF protection by including and validating unpredictable CSRF tokens in state-changing forms.",
                            evidence=self._evidence(
                                form, response_no_token, "", csrf_field,
                                notes=[f"Baseline status: {baseline.status_code}",
                                       f"Request without token status: {response_no_token.status_code}"]
                            ),
                            tags=["active", "csrf", "form", "missing-token"]
                        )
                    )
                    # Only need one finding per form for missing token
                    break

            # Test 2: Submit form with invalid CSRF token
            response_invalid_token = await self._submit(form, csrf_field, "invalid_csrf_token_" + str(hash(form.action) % 10000))
            if response_invalid_token is not None:
                invalid_token_success = response_invalid_token.status_code < 400
                # If baseline succeeded but request with invalid token also succeeded,
                # it suggests CSRF token is not being validated
                if baseline_success and invalid_token_success:
                    findings.append(
                        build_finding(
                            category="csrf",
                            title="Invalid CSRF Token Accepted",
                            severity="high",
                            confidence="medium",
                            url=str(response_invalid_token.url),
                            description="The application accepted a state-changing form submission with an invalid CSRF token, indicating insufficient CSRF token validation.",
                            remediation="Ensure CSRF tokens are cryptographically validated and tied to user sessions. Reject requests with missing or invalid tokens.",
                            evidence=self._evidence(
                                form, response_invalid_token, "invalid_csrf_token_" + str(hash(form.action) % 10000), csrf_field,
                                notes=[f"Baseline status: {baseline.status_code}",
                                       f"Request with invalid token status: {response_invalid_token.status_code}"]
                            ),
                            tags=["active", "csrf", "form", "invalid-token"]
                        )
                    )
                    # Only need one finding per form for invalid token
                    break

        return findings

    async def _test_file_upload(self, form: DiscoveredForm) -> Finding | None:
        file_fields = [field for field in form.fields if field.get("type") == "file"]
        if not file_fields:
            return None
        target_field = file_fields[0].get("name", "")
        if not target_field:
            return None
        upload_variants = [
            ("astrascan-test.php", "<?php echo 'astrascan'; ?>", "application/x-php"),
            ("astrascan-test.svg", "<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>", "image/svg+xml"),
            ("astrascan-test.jpg.php", "<?php echo 'astrascan'; ?>", "image/jpeg"),
        ]
        notes = [
            f"Upload form enctype: {form.enctype or 'unknown'}",
        ]
        file_field = file_fields[0]
        accept = str(file_field.get("accept") or "").strip()
        if accept:
            notes.append(f"Accept attribute: {accept}")
        if file_field.get("multiple"):
            notes.append("Upload field accepts multiple files.")
        if "multipart/form-data" not in (form.enctype or ""):
            notes.append("Upload-capable form did not advertise multipart/form-data enctype.")
        accepted_variants: list[str] = []
        accessible_reference: str | None = None
        accessible_fetch_note: str | None = None
        last_response = None
        for filename, body, content_type in upload_variants:
            response = await self._submit(form, None, None, files={target_field: (filename, body, content_type)})
            if response is None:
                continue
            last_response = response
            body_lower = response.text.lower()
            if any(marker in body_lower for marker in ("upload successful", "stored as", ".php", ".svg", "file accepted", "saved upload", filename.lower())):
                accepted_variants.append(filename)
                accessible_reference = self._extract_uploaded_reference(response.text, str(response.url), filename)
                if accessible_reference:
                    fetched = await self._fetch_uploaded_reference(accessible_reference, str(response.url))
                    if fetched:
                        accessible_fetch_note = fetched
        if accepted_variants and last_response is not None:
            upload_notes = notes + [
                "Multipart upload endpoint accepted server-side validation probes.",
                f"Accepted variants: {', '.join(accepted_variants)}",
            ]
            if accessible_reference:
                upload_notes.append(f"Application returned an apparent uploaded-file reference: {accessible_reference}")
            if accessible_fetch_note:
                upload_notes.append(accessible_fetch_note)
            if any(name.endswith(".php") or ".php." in name for name in accepted_variants):
                title = "Executable Extension Upload Posture Weakness"
                description = "The upload workflow appeared willing to accept executable-looking filename variants during native validation."
                severity = "high"
            else:
                title = "Upload Validation Posture Weakness"
                description = "The upload workflow accepted risky content/extension combinations that should be tightly restricted."
                severity = "medium"
            return build_finding(
                category="file-upload",
                title=title,
                severity=severity,
                confidence="medium",
                url=str(last_response.url),
                description=description,
                remediation="Restrict uploads to explicit allow-listed content types and extensions, validate magic bytes server-side, store uploads outside executable roots, and require safe download handlers.",
                evidence=self._evidence(form, last_response, ",".join(accepted_variants), target_field, notes=upload_notes),
                tags=["active", "file-upload", "form", "validation"],
            )
        return None

    @staticmethod
    def _extract_uploaded_reference(body: str, base_url: str, filename: str) -> str | None:
        lowered = body.lower()
        filename_lower = filename.lower()
        if filename_lower not in lowered:
            return None
        snippet_start = max(0, lowered.find(filename_lower) - 120)
        snippet = body[snippet_start : snippet_start + 320]
        pattern = re.compile(rf"((?:https?://|/)?[^\s\"'<>]*{re.escape(filename)}(?:[^\s\"'<>]*)?)", re.IGNORECASE)
        match = pattern.search(snippet)
        if match:
            token = match.group(1).strip()
            if token.startswith(("http://", "https://", "/")):
                return token
            return f"/{token.lstrip('/')}"
        for token in snippet.replace('"', " ").replace("'", " ").split():
            if filename_lower in token.lower():
                cleaned = token.strip().strip(".,);:][}")
                cleaned = cleaned.split("<", 1)[0].split(">", 1)[0]
                if cleaned.startswith(("http://", "https://", "/")):
                    return cleaned
                return f"/{cleaned.lstrip('/')}"
        return None

    async def _fetch_uploaded_reference(self, reference: str, base_url: str) -> str | None:
        try:
            resolved_reference = RequestEngine.normalize(reference, base=base_url)
            response = await self.engine.request("GET", resolved_reference, follow_redirects=False)
        except Exception:
            return None
        if response.status_code >= 400:
            return None
        lower = response.text.lower()
        if "astrascan" in lower or "<?php" in lower or "<svg" in lower:
            return f"Returned upload reference remained directly retrievable (status {response.status_code})."
        return f"Returned upload reference was reachable for follow-up retrieval (status {response.status_code})."

    @staticmethod
    def _evidence(form: DiscoveredForm, response, payload: str, field_name: str, notes: list[str]) -> Evidence:
        return Evidence(
            request_method=form.method.upper(),
            url=str(response.url),
            payload=payload,
            parameter=field_name,
            status_code=response.status_code,
            response_time_ms=response.elapsed.total_seconds() * 1000,
            final_url=str(response.url),
            response_headers=safe_headers(response.headers),
            response_excerpt=response_excerpt(response.text),
            notes=notes,
        )


def dedupe_form_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str | None, str]] = set()
    output: list[Finding] = []
    for finding in findings:
        key = (finding.category, finding.url, finding.evidence.parameter, finding.evidence.payload)
        if key in seen:
            continue
        seen.add(key)
        output.append(finding)
    return output
