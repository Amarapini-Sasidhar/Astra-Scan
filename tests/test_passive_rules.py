import sys
from datetime import timedelta

import httpx

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.services.passive_rules import PassiveRuleEngine


def test_passive_rules_detect_wildcard_cors() -> None:
    request = httpx.Request("GET", "https://example.test")
    response = httpx.Response(
        200,
        request=request,
        headers={
            "content-type": "text/html",
            "access-control-allow-origin": "*",
        },
        text="<html>hello</html>",
    )
    response.elapsed = timedelta(milliseconds=120)

    findings = PassiveRuleEngine().evaluate("https://example.test", response)
    titles = {finding.title for finding in findings}

    assert "Wildcard CORS Policy" in titles


def test_passive_rules_detect_clickjacking_graphql_websocket_and_session_cookie_issues() -> None:
    request = httpx.Request("GET", "https://example.test/graphql")
    response = httpx.Response(
        200,
        request=request,
        headers={
            "content-type": "text/html",
            "set-cookie": "sessionid=abc123",
        },
        text='<html><body><script>const sock = new WebSocket("wss://example.test/live");</script>GraphQL playground</body></html>',
    )
    response.elapsed = timedelta(milliseconds=95)

    findings = PassiveRuleEngine().evaluate("https://example.test/graphql", response)
    titles = {finding.title for finding in findings}

    assert "Potential Clickjacking Exposure" in titles
    assert "GraphQL Surface Exposed" in titles
    assert "WebSocket Surface Exposed" in titles
    assert "Session Cookie Missing Prefix Hardening: sessionid" in titles


def test_passive_rules_detect_api_surface() -> None:
    request = httpx.Request("GET", "https://example.test/api/openapi.json")
    response = httpx.Response(
        200,
        request=request,
        headers={"content-type": "application/json"},
        text='{"openapi":"3.1.0","paths":{}}',
    )
    response.elapsed = timedelta(milliseconds=60)

    findings = PassiveRuleEngine().evaluate("https://example.test/api/openapi.json", response)
    titles = {finding.title for finding in findings}

    assert "API Surface Exposed" in titles
    assert "API Authentication Coverage Review Needed" in titles


def test_passive_rules_detect_xml_jwt_and_api_data_indicators() -> None:
    request = httpx.Request("GET", "https://example.test/api/v1/token.xml")
    token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjMifQ.c2ln"
    response = httpx.Response(
        200,
        request=request,
        headers={
            "content-type": "application/xml",
            "cache-control": "public, max-age=600",
            "set-cookie": "sessionid=abc123",
        },
        text=(
            '<?xml version="1.0"?><!DOCTYPE foo><response>{"token":"abc","password":"x"}'
            f'<jwt>{token}</jwt><script>localStorage.setItem("token","{token}")</script></response>'
        ),
    )
    response.elapsed = timedelta(milliseconds=80)

    findings = PassiveRuleEngine().evaluate("https://example.test/api/v1/token.xml", response)
    titles = {finding.title for finding in findings}

    assert "XML Processing Surface Exposed" in titles
    assert "Advanced XXE Exposure Indicator" in titles
    assert "API Version Surface Identified" in titles
    assert "Potential Sensitive API Data Exposure" in titles
    assert "JWT None Algorithm Indicator" in titles
    assert "JWT Expiration Claim Review Needed" in titles
    assert "Browser Token Storage Indicator" in titles


def test_passive_rules_detect_cache_graphql_websocket_and_jwt_posture_details() -> None:
    request = httpx.Request("GET", "https://example.test/api/graphql")
    response = httpx.Response(
        200,
        request=request,
        headers={
            "content-type": "application/json",
            "cache-control": "public, max-age=600",
            "set-cookie": "sessionid=abc123",
            "x-cache": "HIT",
        },
        text=(
            '{"data":{"password":"secret","mutation":"updateUser"}}'
            '<script>const sock = new WebSocket("ws://example.test/live");'
            'sessionStorage.setItem("token","eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2ln")</script>'
        ),
    )
    response.elapsed = timedelta(milliseconds=85)

    findings = PassiveRuleEngine().evaluate("https://example.test/api/graphql", response)
    titles = {finding.title for finding in findings}

    assert "Public Cache Exposure Detected" in titles
    assert "Sensitive Content Cache Exposure Indicator" in titles
    assert "CDN or Proxy Cache Behavior Observed" in titles
    assert "GraphQL Sensitive Field Indicator" in titles
    assert "WebSocket Endpoint Discovery" in titles
    assert "Insecure WebSocket Transport Indicator" in titles
    assert "Session Storage Token Indicator" in titles
    assert "JWT Symmetric Signing Review Needed" in titles


def test_passive_rules_detect_api_docs_graphql_console_websocket_auth_and_xml_dtd_details() -> None:
    request = httpx.Request("GET", "https://example.test/swagger")
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDA4OTAwMH0.c2ln"
    response = httpx.Response(
        200,
        request=request,
        headers={
            "content-type": "application/xml",
            "upgrade": "websocket",
        },
        text=(
            '<!DOCTYPE foo><html><body>Swagger GraphQL Playground '
            '__schema mutation password '
            'new WebSocket("wss://example.test/live?token=abc") '
            f'{token}</body></html>'
        ),
    )
    response.elapsed = timedelta(milliseconds=90)

    findings = PassiveRuleEngine().evaluate("https://example.test/swagger", response)
    titles = {finding.title for finding in findings}

    assert "API Documentation Surface Exposed" in titles
    assert "GraphQL Interactive Console Exposed" in titles
    assert "WebSocket URL Token Transport Indicator" in titles
    assert "WebSocket Handshake Protocol Review Needed" in titles
    assert "DTD Processing Indicator" in titles
    assert "JWT Long Lifetime Review Needed" in titles


def test_passive_rules_detect_owasp_crypto_and_integrity_signals() -> None:
    request = httpx.Request("GET", "http://example.test")
    response = httpx.Response(
        200,
        request=request,
        headers={"content-type": "text/html"},
        text='<html><script src="https://cdn.example.test/app.js"></script></html>',
    )
    response.elapsed = timedelta(milliseconds=70)

    findings = PassiveRuleEngine().evaluate("http://example.test", response)
    titles = {finding.title for finding in findings}
    owasp = {finding.title: finding.owasp_category for finding in findings}

    assert "Plain HTTP Transport Observed" in titles
    assert "External Script Integrity Review Needed" in titles
    assert owasp["Plain HTTP Transport Observed"] == "A04:2025 - Cryptographic Failures"
    assert owasp["External Script Integrity Review Needed"] == "A08:2025 - Software or Data Integrity Failures"


def test_passive_rules_detect_waf_and_cdn_edge_protection() -> None:
    request = httpx.Request("GET", "https://example.test/login")
    response = httpx.Response(
        403,
        request=request,
        headers={
            "content-type": "text/html",
            "cf-ray": "abc123-SIN",
            "server": "cloudflare; ModSecurity/3.0.12",
        },
        text="<html><title>Attention Required! | Cloudflare</title>Cloudflare Ray ID</html>",
    )
    response.elapsed = timedelta(milliseconds=70)

    findings = PassiveRuleEngine().evaluate("https://example.test/login", response)
    edge = [finding for finding in findings if finding.category == "edge-protection"]

    assert edge
    assert edge[0].title == "WAF or CDN Edge Protection Observed"
    notes = " ".join(edge[0].evidence.notes)
    assert "Likely edge/WAF provider(s): Cloudflare" in notes
    assert "ModSecurity 3.0.12" in notes
    assert "cloudflare" in edge[0].tags
