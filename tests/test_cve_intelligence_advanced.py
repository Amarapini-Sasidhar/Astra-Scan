from app.services.cve_intelligence import enrich_with_cves


def test_cve_intelligence_matches_additional_curated_products():
    finding = {
        "classification": {},
        "evidence": {
            "response_headers": {
                "server": "Apache/2.4.51",
                "x-application-context": "application:prod:8080",
                "x-jenkins-session": "abc123",
            },
            "notes": [],
            "response_excerpt": "wp-content/themes/site/style.css",
        },
    }
    enriched = enrich_with_cves(finding)
    assert "CVE-2021-41773" in enriched["cve_ids"]
    assert "CVE-2021-42013" in enriched["cve_ids"]
    assert "CVE-2022-22965" in enriched["cve_ids"]
    assert "CVE-2024-23897" in enriched["cve_ids"]
    assert "CVE-2024-27956" in enriched["cve_ids"]
