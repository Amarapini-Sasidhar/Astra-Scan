import sys

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\backend")

from app.services.scanner import dedupe_reportable_findings, verify_finding_signal


def test_verify_finding_signal_suppresses_low_confidence_csrf() -> None:
    accepted, reason = verify_finding_signal(
        {
            "category": "csrf",
            "confidence": "low",
            "classification": {"predicted_confidence": "low"},
            "evidence": {"notes": ["POST form missing obvious CSRF token field."], "status_code": 200},
            "tags": ["passive", "csrf", "form"],
        }
    )
    assert accepted is False
    assert "low-confidence heuristic" in reason.lower()


def test_verify_finding_signal_keeps_corroborated_sqli() -> None:
    accepted, reason = verify_finding_signal(
        {
            "category": "sqli",
            "confidence": "medium",
            "classification": {"predicted_confidence": "medium"},
            "evidence": {
                "notes": [
                    "Error markers: mysql syntax error",
                    "Response similarity ratio: 0.812",
                ],
                "status_code": 200,
            },
            "tags": ["active", "sqli", "error-based"],
        }
    )
    assert accepted is True
    assert reason == "Verified for reporting"


def test_dedupe_reportable_findings_aggregates_repeated_passive_posture() -> None:
    findings = [
        {
            "category": "header-security",
            "title": "Missing Security Header: content-security-policy",
            "url": "https://example.com/",
            "evidence": {"payload": "passive-header-check", "parameter": None},
        },
        {
            "category": "header-security",
            "title": "Missing Security Header: content-security-policy",
            "url": "https://example.com/profile",
            "evidence": {"payload": "passive-header-check", "parameter": None},
        },
        {
            "category": "xss",
            "title": "Context-Aware Reflected XSS Indicator",
            "url": "https://example.com/search?q=test",
            "evidence": {"payload": "<svg/onload=1>", "parameter": "q"},
        },
    ]

    deduped = dedupe_reportable_findings(findings)
    assert len(deduped) == 2
    assert deduped[0]["category"] == "header-security"
    assert deduped[1]["category"] == "xss"


def test_dedupe_reportable_findings_keeps_strongest_verified_signal_per_endpoint() -> None:
    findings = [
        {
            "category": "sqli",
            "title": "Boolean-Based SQL Injection Indicator",
            "url": "https://example.com/search?id=1",
            "confidence": "medium",
            "risk_score": 9.8,
            "classification": {"predicted_confidence": "medium"},
            "evidence": {"payload": "' OR 1=1--", "parameter": "id", "notes": ["Length delta difference: 84"]},
        },
        {
            "category": "sqli",
            "title": "Error-Based SQL Injection Indicator",
            "url": "https://example.com/search?id=1",
            "confidence": "high",
            "risk_score": 9.8,
            "classification": {"predicted_confidence": "high"},
            "evidence": {"payload": "'", "parameter": "id", "notes": ["Error markers: mysql syntax error", "Response similarity ratio: 0.812"]},
        },
    ]

    deduped = dedupe_reportable_findings(findings)
    assert len(deduped) == 1
    assert deduped[0]["title"] == "Error-Based SQL Injection Indicator"



def test_verify_finding_signal_requires_upload_corroboration() -> None:
    accepted, reason = verify_finding_signal(
        {
            "category": "file-upload",
            "confidence": "low",
            "classification": {"predicted_confidence": "low"},
            "evidence": {
                "notes": ["Upload field discovered on multipart form."],
                "status_code": 200,
            },
            "tags": ["form", "upload"],
        }
    )
    assert accepted is False
    assert "upload" in reason.lower()


def test_verify_finding_signal_keeps_upload_with_retrievable_reference() -> None:
    accepted, reason = verify_finding_signal(
        {
            "category": "file-upload",
            "confidence": "medium",
            "classification": {"predicted_confidence": "medium"},
            "evidence": {
                "notes": [
                    "Accepted upload variant: svg",
                    "Retrievable at /uploads/avatar.svg",
                ],
                "status_code": 200,
            },
            "tags": ["form", "upload"],
        }
    )
    assert accepted is True
    assert reason == "Verified for reporting"
