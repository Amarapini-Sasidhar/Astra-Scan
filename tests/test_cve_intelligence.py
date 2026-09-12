from app.services.cve_intelligence import enrich_with_cves


def test_apache_version_maps_to_curated_cve():
    finding = {
        "category": "metadata-exposure",
        "evidence": {
            "response_headers": {"server": "Apache/2.4.49 (Unix)"},
            "notes": [],
            "response_excerpt": "",
        },
    }
    enriched = enrich_with_cves(finding)
    assert "CVE-2021-41773" in enriched["cve_ids"]
