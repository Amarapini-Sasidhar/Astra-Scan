from app.services.ml_classifier import classify_finding


def test_classifier_marks_injection_style_finding_as_high_or_critical():
    finding = {
        "category": "sqli",
        "severity": "critical",
        "confidence": "high",
        "risk_score": 9.8,
        "evidence": {
            "payload": "' OR 1=1--",
            "response_headers": {"content-type": "text/html"},
            "notes": ["Error markers: mysql", "Response similarity ratio: 0.301"],
        },
    }
    result = classify_finding(finding)
    assert result["predicted_severity"] in {"high", "critical"}
    assert result["model"] == "local-centroid-v1"
