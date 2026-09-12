from app.models.finding import Evidence
from app.services.finding_fingerprint import build_finding_fingerprint


def test_finding_fingerprint_is_stable_for_same_inputs():
    evidence = Evidence(request_method="GET", url="http://example.test", payload="probe", parameter="q")
    left = build_finding_fingerprint(category="xss", title="Reflected XSS", url="http://example.test?q=probe", evidence=evidence)
    right = build_finding_fingerprint(category="xss", title="Reflected XSS", url="http://example.test?q=probe", evidence=evidence)
    assert left == right
