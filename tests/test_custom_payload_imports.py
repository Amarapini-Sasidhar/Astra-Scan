from app.services.payloads import active_family_payloads, custom_payload_scope, import_custom_payloads, infer_payload_family


def test_custom_payload_import_infers_family_from_filename_and_shape() -> None:
    files = [
        {"filename": "advanced-sqli.txt", "content": "' OR '1'='1\n' UNION SELECT NULL--"},
        {"filename": "mixed.txt", "content": "<svg/onload=alert(1337)>\n../../../../etc/passwd"},
    ]

    probes, summary = import_custom_payloads(files)
    families = {probe.family for probe in probes}

    assert {"sqli", "xss", "lfi"} <= families
    assert summary[0]["accepted"] == 2


def test_custom_payload_import_supports_json_family_bundles() -> None:
    files = [
        {
            "filename": "payloads.json",
            "content": '{"cmdi":["; echo astrascan_cmd_probe"],"ssrf":["http://127.0.0.1:80/"],"html":["<b>astrascan-html</b>"]}',
        }
    ]

    probes, _ = import_custom_payloads(files)
    rows = {(probe.family, probe.payload) for probe in probes}

    assert ("command-injection", "; echo astrascan_cmd_probe") in rows
    assert ("ssrf", "http://127.0.0.1:80/") in rows
    assert ("html-injection", "<b>astrascan-html</b>") in rows


def test_custom_payload_scope_is_scan_local() -> None:
    probes, _ = import_custom_payloads([{"filename": "xss.txt", "content": "<custom-xss-probe>"}])

    assert all(probe.payload != "<custom-xss-probe>" for probe in active_family_payloads("xss", include_encoded=False))
    with custom_payload_scope(probes):
        assert any(probe.payload == "<custom-xss-probe>" for probe in active_family_payloads("xss", include_encoded=False))
    assert all(probe.payload != "<custom-xss-probe>" for probe in active_family_payloads("xss", include_encoded=False))


def test_payload_family_inference_handles_common_formats() -> None:
    assert infer_payload_family("lfi-payloads.lst", "safe") == "lfi"
    assert infer_payload_family("unknown.txt", "{{7*7}}") == "ssti"
    assert infer_payload_family("unknown.txt", '{"$ne": null}') == "nosql-injection"
