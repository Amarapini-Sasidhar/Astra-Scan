from types import SimpleNamespace

from app.services.technology_fingerprint import fingerprint_technologies


def test_fingerprint_technologies_detects_header_and_body_stack():
    response = SimpleNamespace(
        headers={"server": "nginx/1.24.0", "x-powered-by": "Express"},
        text="""
        <html>
          <head><meta name="generator" content="WordPress 6.5"></head>
          <body><script src="/_next/static/app.js"></script></body>
        </html>
        """,
    )
    summary = {"javascript_assets": [{"url": "https://example.test/static/jquery-3.7.1.min.js"}]}
    rows = fingerprint_technologies(response=response, crawl_summary=summary)
    products = {row["product"] for row in rows}
    assert {"nginx", "express", "wordpress", "next.js", "jquery"} <= products
    nginx = next(row for row in rows if row["product"] == "nginx")
    wordpress = next(row for row in rows if row["product"] == "wordpress")
    assert nginx["confidence"] == "high"
    assert nginx["cpe"].startswith("cpe:2.3")
    assert "header:server" in nginx["sources"]
    assert int(nginx["evidence_count"]) >= 1
    assert wordpress["confidence"] == "high"
