from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class FingerprintRule:
    product: str
    pattern: str
    confidence: str = "medium"
    cpe: str | None = None


HEADER_PATTERNS: dict[str, list[FingerprintRule]] = {
    "server": [
        FingerprintRule("nginx", r"\bnginx(?:/[\d.]+)?\b", "high", "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"),
        FingerprintRule("apache", r"\bapache(?:/[\d.]+)?\b", "high", "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"),
        FingerprintRule("iis", r"\biis\b|microsoft-iis", "high", "cpe:2.3:a:microsoft:iis:*:*:*:*:*:*:*:*"),
        FingerprintRule("openresty", r"\bopenresty\b", "high", "cpe:2.3:a:openresty:openresty:*:*:*:*:*:*:*:*"),
        FingerprintRule("caddy", r"\bcaddy\b", "high", "cpe:2.3:a:caddyserver:caddy:*:*:*:*:*:*:*:*"),
        FingerprintRule("gunicorn", r"\bgunicorn\b", "high"),
        FingerprintRule("uvicorn", r"\buvicorn\b", "high"),
        FingerprintRule("tomcat", r"\btomcat\b|apache-coyote", "high", "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*"),
    ],
    "x-powered-by": [
        FingerprintRule("express", r"\bexpress\b", "high"),
        FingerprintRule("php", r"\bphp(?:/[\d.]+)?\b", "high", "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"),
        FingerprintRule("asp.net", r"\basp\.?net\b", "high", "cpe:2.3:a:microsoft:asp.net:*:*:*:*:*:*:*:*"),
        FingerprintRule("next.js", r"\bnext\.?js\b", "high"),
    ],
}

BODY_PATTERNS: list[FingerprintRule] = [
    FingerprintRule("react", r"__next|data-reactroot|react-dom", "medium"),
    FingerprintRule("next.js", r"_next/static|__next_f", "high"),
    FingerprintRule("angular", r"ng-version|angular\.module", "medium"),
    FingerprintRule("vue", r"__vue__|data-v-[a-f0-9]+", "medium"),
    FingerprintRule("jquery", r"jquery(?:\.min)?\.js", "medium"),
    FingerprintRule("bootstrap", r"bootstrap(?:\.min)?\.(?:css|js)", "medium"),
    FingerprintRule("wordpress", r"wp-content|wp-includes", "high", "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*"),
    FingerprintRule("drupal", r"drupal-settings-json|sites/default/files", "high", "cpe:2.3:a:drupal:drupal:*:*:*:*:*:*:*:*"),
    FingerprintRule("joomla", r"joomla!|/media/system/js/", "high", r"cpe:2.3:a:joomla:joomla\!:*:*:*:*:*:*:*:*"),
    FingerprintRule("graphql", r"__schema|graphiql|graphql-playground", "medium"),
    FingerprintRule("swagger-ui", r"swagger-ui|swagger-ui-bundle", "medium"),
    FingerprintRule("redoc", r"redoc(?:\.standalone)?", "medium"),
    FingerprintRule("tailwindcss", r"tailwind(?:\.min)?\.css|--tw-ring-offset", "medium"),
    FingerprintRule("material-ui", r"mui-|material-ui", "medium"),
]

GENERATOR_PATTERNS: list[FingerprintRule] = [
    FingerprintRule("wordpress", r"wordpress", "high", "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*"),
    FingerprintRule("drupal", r"drupal", "high", "cpe:2.3:a:drupal:drupal:*:*:*:*:*:*:*:*"),
    FingerprintRule("joomla", r"joomla", "high", r"cpe:2.3:a:joomla:joomla\!:*:*:*:*:*:*:*:*"),
    FingerprintRule("next.js", r"next\.js", "medium"),
]

SCRIPT_NAME_PATTERNS: list[FingerprintRule] = [
    FingerprintRule("react", r"react(?:\.production)?(?:\.min)?\.js", "medium"),
    FingerprintRule("vue", r"vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js", "medium"),
    FingerprintRule("angular", r"angular(?:\.min)?\.js", "medium"),
    FingerprintRule("jquery", r"jquery(?:-\d+\.\d+\.\d+)?(?:\.min)?\.js", "medium"),
    FingerprintRule("bootstrap", r"bootstrap(?:\.bundle)?(?:\.min)?\.js", "medium"),
    FingerprintRule("tailwindcss", r"tailwind(?:\.min)?\.js|tailwind(?:\.min)?\.css", "medium"),
    FingerprintRule("swagger-ui", r"swagger-ui(?:-bundle)?(?:\.min)?\.js", "medium"),
    FingerprintRule("redoc", r"redoc(?:\.standalone)?(?:\.min)?\.js", "medium"),
]


def fingerprint_technologies(*, response, crawl_summary: dict[str, Any] | None = None) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    seen: dict[str, dict[str, Any]] = {}
    headers = {str(key).lower(): str(value) for key, value in response.headers.items()}
    body = response.text[:300000]
    lower_body = body.lower()

    for header, rules in HEADER_PATTERNS.items():
        value = headers.get(header, "")
        for rule in rules:
            if value and re.search(rule.pattern, value, re.IGNORECASE):
                _append(findings, seen, rule=rule, source=f"header:{header}", evidence=value)

    for rule in BODY_PATTERNS:
        if re.search(rule.pattern, lower_body, re.IGNORECASE):
            _append(findings, seen, rule=rule, source="body", evidence=rule.pattern)

    generator = _generator_content(body)
    if generator:
        for rule in GENERATOR_PATTERNS:
            if re.search(rule.pattern, generator, re.IGNORECASE):
                _append(findings, seen, rule=rule, source="meta:generator", evidence=generator)

    crawl_summary = crawl_summary or {}
    for row in (crawl_summary.get("javascript_assets") or [])[:200]:
        url = str((row or {}).get("url") or "")
        for rule in SCRIPT_NAME_PATTERNS:
            if url and re.search(rule.pattern, url, re.IGNORECASE):
                _append(findings, seen, rule=rule, source="javascript-asset", evidence=url)

    for item in findings:
        item["sources"] = ", ".join(sorted(item["sources"]))
        item["evidence_count"] = str(len(item["evidence_samples"]))
        item["evidence"] = " | ".join(item["evidence_samples"][:3])
        del item["evidence_samples"]

    return sorted(findings, key=lambda item: (item["product"], item["confidence"], item["sources"]))


def _generator_content(body: str) -> str:
    match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', body, re.IGNORECASE)
    return match.group(1) if match else ""


def _append(
    bucket: list[dict[str, Any]],
    seen: dict[str, dict[str, Any]],
    *,
    rule: FingerprintRule,
    source: str,
    evidence: str,
) -> None:
    current = seen.get(rule.product)
    if not current:
        current = {
            "product": rule.product,
            "confidence": rule.confidence,
            "cpe": rule.cpe or "",
            "sources": set(),
            "evidence_samples": [],
        }
        seen[rule.product] = current
        bucket.append(current)

    current["sources"].add(source)
    if evidence and len(current["evidence_samples"]) < 3:
        current["evidence_samples"].append(evidence[:160])
    current["confidence"] = _strongest_confidence(current["confidence"], rule.confidence)
    if rule.cpe and not current["cpe"]:
        current["cpe"] = rule.cpe


def _strongest_confidence(existing: str, incoming: str) -> str:
    ranking = {"low": 1, "medium": 2, "high": 3}
    return incoming if ranking.get(incoming, 0) >= ranking.get(existing, 0) else existing
