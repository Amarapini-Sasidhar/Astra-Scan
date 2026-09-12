from __future__ import annotations

from collections import defaultdict
from typing import Any


SURFACE_CATEGORY_MAP = {
    "api": {"api-security"},
    "graphql": {"graphql-surface"},
    "websocket": {"websocket-surface"},
    "jwt": {"jwt-security"},
    "xml": {"xml-surface"},
    "cache": {"cache-security"},
    "authorization": {"authorization-posture", "idor"},
    "headers": {"header-security", "cookie-security", "clickjacking", "information-disclosure"},
    "input": {"xss", "html-injection", "sqli", "command-injection", "ssti", "host-header-injection"},
    "files": {"file-upload", "lfi", "path-traversal"},
    "server-side": {"ssrf", "open-redirect"},
}

SEVERITY_IMPACT = {"critical": 28, "high": 18, "medium": 10, "low": 4, "info": 1}


def build_posture_scores(findings: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    uncategorized: list[dict[str, Any]] = []
    for finding in findings:
        category = str(finding.get("category", "")).lower()
        matched = False
        for surface, categories in SURFACE_CATEGORY_MAP.items():
            if category in categories:
                grouped[surface].append(finding)
                matched = True
        if not matched:
            uncategorized.append(finding)
    if uncategorized:
        grouped["other"] = uncategorized

    scorecards: dict[str, dict[str, Any]] = {}
    for surface, rows in grouped.items():
        severity_counts = _severity_breakdown(rows)
        raw_penalty = sum(SEVERITY_IMPACT.get(str(row.get("severity", "info")).lower(), 0) for row in rows)
        score = max(0, 100 - min(raw_penalty, 100))
        scorecards[surface] = {
            "score": score,
            "findings": len(rows),
            "severity_breakdown": severity_counts,
            "top_titles": _top_titles(rows),
        }
    return dict(sorted(scorecards.items(), key=lambda item: item[0]))


def overall_posture_score(posture_scores: dict[str, dict[str, Any]]) -> int:
    if not posture_scores:
        return 100
    total = sum(int(card.get("score", 100)) for card in posture_scores.values())
    return round(total / max(1, len(posture_scores)))


def _severity_breakdown(rows: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for row in rows:
        severity = str(row.get("severity", "info")).lower()
        counts[severity] = counts.get(severity, 0) + 1
    return counts


def _top_titles(rows: list[dict[str, Any]]) -> list[str]:
    seen: list[str] = []
    for row in sorted(rows, key=lambda item: (SEVERITY_IMPACT.get(str(item.get("severity", "info")).lower(), 0) * -1, str(item.get("title", "")))):
        title = str(row.get("title", "")).strip()
        if title and title not in seen:
            seen.append(title)
        if len(seen) >= 3:
            break
    return seen
