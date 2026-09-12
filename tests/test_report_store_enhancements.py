import json
import sys
from pathlib import Path

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\backend")

from app.services.report_store import ReportStore


def test_report_store_generates_summaries_and_trend_output(tmp_path: Path) -> None:
    store = ReportStore()
    store.root = tmp_path
    store.root.mkdir(parents=True, exist_ok=True)

    scans_dir = store.root.parent / "scans"
    scans_dir.mkdir(parents=True, exist_ok=True)

    (scans_dir / "previous-scan.json").write_text(
        json.dumps(
            {
                "id": "previous-scan",
                "target": "https://example.test",
                "created_at": "2026-05-30T05:30:00+00:00",
                "updated_at": "2026-05-30T05:30:00+00:00",
                "findings": [{"severity": "high", "risk_score": 8.1}, {"severity": "low", "risk_score": 3.2}],
            }
        ),
        encoding="utf-8",
    )
    (scans_dir / "previous-scan-2.json").write_text(
        json.dumps(
            {
                "id": "previous-scan-2",
                "target": "https://example.test",
                "created_at": "2026-05-30T05:35:00+00:00",
                "updated_at": "2026-05-30T05:35:00+00:00",
                "findings": [{"severity": "medium", "risk_score": 6.5, "fingerprint": "fp-jwt-001"}],
                "summary": {"overall_posture_score": 84},
            }
        ),
        encoding="utf-8",
    )

    report = {
        "id": "current-scan",
        "target": "https://example.test",
        "status": "completed",
        "created_at": "2026-05-30T05:40:00+00:00",
        "updated_at": "2026-05-30T05:40:00+00:00",
        "findings": [
            {
                "title": "JWT None Algorithm Indicator",
                "severity": "high",
                "risk_score": 7.5,
                "category": "jwt-security",
                "confidence": "medium",
                "confidence_code": 2,
                "url": "https://example.test/api/token",
                "description": "desc",
                "remediation": "fix",
                "alert_ref": "ASTRA-JWT-001",
                "cwe_id": 345,
                "owasp_category": "A07:2025 - Authentication Failures",
                "references": ["https://example.test/ref"],
                "fingerprint": "fp-jwt-001",
                "instance_count": 1,
                "affected_urls": ["https://example.test/api/token"],
                "evidence": {
                    "payload": "passive",
                    "status_code": 200,
                    "response_time_ms": 22,
                    "request_parameters": {},
                    "notes": ["note"],
                    "response_excerpt": "excerpt",
                },
            }
        ],
        "summary": {
            "pages_discovered": 3,
            "passive_pages_reviewed": 2,
            "forms_discovered": 1,
            "forms_tested": 1,
            "parameterized_candidates": 2,
            "surface_probe_pages_reviewed": 3,
            "javascript_assets_discovered": 1,
            "javascript_routes_discovered": 1,
            "javascript_routes": [{"url": "https://example.test/api/users?id=1", "source": "javascript-asset"}],
            "raw_findings_total": 1,
            "authorization_posture": {
                "sensitive_route_count": 1,
                "resource_identifier_parameters": ["id"],
                "resource_route_count": 1,
                "route_clusters": [{"route": "/api", "count": 2}],
            },
            "posture_scores": {
                "api": {"score": 72, "findings": 2},
                "authorization": {"score": 88, "findings": 1},
            },
            "overall_posture_score": 80,
            "modules": {"passive_analysis": {"status": "completed"}},
            "owasp_top10": {"coverage": {"A07": {"finding_count": 1, "status": "covered"}}},
            "technology_fingerprints": [{"product": "nginx", "confidence": "high"}],
            "cve_matches": ["CVE-2024-23897"],
            "advanced_abuse_review": {
                "advanced_findings": 4,
                "advanced_categories": ["api-security", "upload-abuse-posture"],
                "upload_surfaces": 1,
                "parameterized_surfaces": 2,
                "api_route_candidates": 3,
                "api_route_preview": ["https://example.test/api/users", "https://example.test/api/export.json"],
            },
            "attack_surface_inventory": {
                "open_ports": ["443/https", "8443/https-alt"],
                "javascript_routes": 1,
                "forms_discovered": 1,
                "api_route_candidates": 3,
                "sensitive_routes": 1,
                "upload_surfaces": 1,
                "resource_identifier_parameters": ["id"],
            },
            "ml_dataset": {
                "rows": 14,
                "model": "local-centroid-v1",
                "model_version": "dataset-20260605-121500",
                "trained_at": "2026-06-05T12:15:00+00:00",
                "sample_count": 14,
                "calibration": {"status": "dataset-derived"},
            },

        },
    }

    (scans_dir / "current-scan.json").write_text(json.dumps(report), encoding="utf-8")
    bundle = store.write_report_bundle("current-scan", report)
    txt = Path(bundle["txt"]).read_text(encoding="utf-8")
    html = Path(bundle["html"]).read_text(encoding="utf-8")

    assert "Executive Summary:" in txt
    assert "Technical Summary:" in txt
    assert "Trend Summary:" in txt
    assert "Highest Risk: 7.5/10" in txt
    assert "Average Risk: 7.5/10" in txt
    assert "Confidence Breakdown:" in txt
    assert "Category Breakdown:" in txt
    assert "Attack Surface Summary:" in txt
    assert "JavaScript Assets Discovered: 1" in txt
    assert "JavaScript Routes Discovered: 1" in txt
    assert "JavaScript Route Inventory:" in txt
    assert "Remediation Priorities:" in txt
    assert "Surface Probe Pages Reviewed: 3" in txt
    assert "Passive Pages Reviewed: 2" in txt
    assert "Severity Breakdown:" in txt
    assert "Advanced Posture Summary:" in txt
    assert "ML Dataset Summary:" in txt
    assert "2.3 Attack Surface Inventory" in txt
    assert "2.4 Remediation Roadmap" in txt
    assert "2.5 Module Coverage Appendix" in txt
    assert "Advanced API / Abuse Review" in txt
    assert "api_route_candidates=3" in txt
    assert "Overall Posture Score:" not in txt
    assert "Posture Scorecards:" not in txt
    assert "Executive Summary:" in html
    assert "Technical Summary:" in html
    assert "Trend Summary:" in html
    assert "Highest Risk:</strong> 7.5/10" in html
    assert "Average Risk:</strong> 7.5/10" in html
    assert "Confidence Breakdown:</strong>" in html
    assert "Category Breakdown:</strong>" in html
    assert "Attack Surface Summary:</strong>" in html
    assert "JavaScript Assets:</strong> 1" in html
    assert "JavaScript Routes:</strong> 1" in html
    assert "JavaScript Route Inventory:</strong>" in html
    assert "Remediation Priorities:</strong>" in html
    assert "Surface Probe Pages Reviewed:</strong> 3" in html
    assert "Passive Pages Reviewed:</strong> 2" in html
    assert "Advanced Posture Summary:</strong>" in html
    assert "ML Dataset Summary:</strong>" in html
    assert "2.3 Attack Surface Inventory" in html
    assert "2.4 Remediation Roadmap" in html
    assert "2.5 Module Coverage Appendix" in html
    assert "Advanced API / Abuse Review" in html
    assert "api_route_candidates=3" in html
    assert "Overall Posture Score:</strong>" not in html
    assert "Posture Scorecards:</strong>" not in html
    assert Path(bundle["pdf"]).exists()

    history = store.history_for_target("https://example.test")
    assert len(history) == 3
    assert history[0]["highest_risk_score"] == 7.5
    assert history[1]["highest_risk_score"] == 6.5
    assert history[0]["delta"]["findings_delta"] == 0
    assert history[0]["delta"]["highest_risk_delta"] == 1.0
    assert history[0]["top_categories"][0]["category"] == "jwt-security"
    assert isinstance(history[0]["remediation_priorities"], list)
    assert history[0]["recurring_fingerprints"] == ["fp-jwt-001"]
    assert history[0]["new_fingerprints"] == []
    assert history[0]["resolved_fingerprints"] == []
    assert history[0]["technology_products"] == ["nginx"]
    assert history[0]["cve_count"] == 1
