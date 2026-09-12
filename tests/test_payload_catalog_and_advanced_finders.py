import asyncio
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.services.detectors import NativeDetectors
from app.services.payloads import META_FILE_PATHS, active_family_payloads, family_payloads, payload_pairs, safe_active_payloads
from app.services.request_engine import RequestEngine
from app.services.response_analysis import reflection_context, reflected_payload_value, reflected_unencoded


class AdvancedFinderHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        body = "<html><body>ok</body></html>"

        if parsed.path == "/nosql":
            value = query.get("filter", [""])[0]
            if "$ne" in value or "$gt" in value:
                body = "<html><body>MongoError: BSON query operator rejected</body></html>"

        if parsed.path == "/ldap":
            value = query.get("uid", [""])[0]
            if "*" in value or "uid=" in value:
                body = "<html><body>LDAP bad search filter</body></html>"

        if parsed.path == "/cmd":
            value = query.get("cmd", [""])[0]
            if "astrascan_cmd_probe" in value:
                body = "<html><body>astrascan_cmd_probe</body></html>"

        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def test_payload_catalog_has_safe_family_metadata() -> None:
    probes = safe_active_payloads()
    families = {probe.family for probe in probes}

    assert {"xss", "sqli", "ssrf", "ssti", "lfi", "command-injection", "nosql-injection", "ldap-injection", "meta-file"} <= families
    assert all(probe.family and probe.payload and probe.note for probe in probes)
    assert ".git/HEAD" in META_FILE_PATHS


def test_payload_catalog_generates_context_and_encoded_variants() -> None:
    xss_probes = family_payloads("xss")
    payloads = {probe.payload for probe in xss_probes}

    assert any("%3C" in payload for payload in payloads)
    assert any("attribute context canary" in probe.note for probe in xss_probes)
    assert any(probe.source == "portswigger-context-model" for probe in xss_probes)
    assert len(family_payloads("sqli")) >= 30
    assert any("%252e" in probe.payload.lower() for probe in family_payloads("lfi"))
    assert any("/**/" in probe.payload for probe in family_payloads("sqli"))
    assert any("%09" in probe.payload for probe in family_payloads("sqli"))
    assert any("2130706433" in probe.payload for probe in family_payloads("ssrf"))


def test_payload_engine_prioritizes_parameter_affinity_and_time_controls() -> None:
    ssrf_probes = active_family_payloads("ssrf", parameter="url", limit=5)
    sql_pairs = payload_pairs("sqli", parameter="q", include_time=False)

    assert ssrf_probes
    assert all(probe.family == "ssrf" for probe in ssrf_probes)
    assert not any("time delay" in note for _, note in sql_pairs)
    assert any("boolean true" in note for _, note in sql_pairs)


def test_reflection_analysis_understands_decoding_and_context() -> None:
    payload = "%3Castra-scan%20data-probe%3D%22html%22%3E"
    candidate = '<html><body><astra-scan data-probe="html"></body></html>'

    assert reflected_payload_value(payload, candidate) == '<astra-scan data-probe="html">'
    assert reflected_unencoded(payload, "", candidate)
    assert reflection_context('" autofocus data-astrascan="xss', '<input value="" autofocus data-astrascan="xss">') == "attribute"


def test_nosql_ldap_and_command_canary_detectors() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), AdvancedFinderHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"

    async def run_test() -> set[str]:
        engine = RequestEngine()
        detector = NativeDetectors(engine, enable_time_probes=False)
        try:
            findings = []
            findings.extend(await detector.test_parameterized_endpoint(f"{base}/nosql?filter=name", "filter"))
            findings.extend(await detector.test_parameterized_endpoint(f"{base}/ldap?uid=alice", "uid"))
            findings.extend(await detector.test_parameterized_endpoint(f"{base}/cmd?cmd=ping", "cmd"))
            return {finding.category for finding in findings}
        finally:
            await engine.close()

    try:
        categories = asyncio.run(run_test())
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert "nosql-injection" in categories
    assert "ldap-injection" in categories
    assert "command-injection" in categories
