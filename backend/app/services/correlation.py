from collections import defaultdict
from typing import Any


def correlate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for finding in findings:
        key = (
            str(finding.get("alert_ref", "")),
            str(finding.get("evidence", {}).get("parameter") or ""),
            str(finding.get("title", "")),
        )
        grouped[key].append(finding)

    correlated: list[dict[str, Any]] = []
    for rows in grouped.values():
        primary = dict(rows[0])
        primary["instances"] = [
            {
                "url": row.get("url"),
                "severity": row.get("severity"),
                "confidence": row.get("confidence"),
                "parameter": (row.get("evidence") or {}).get("parameter"),
                "payload": (row.get("evidence") or {}).get("payload"),
            }
            for row in rows
        ]
        primary["instance_count"] = len(primary["instances"])
        primary["affected_urls"] = sorted({str(instance.get("url") or "") for instance in primary["instances"] if instance.get("url")})
        if len(rows) > 1:
            primary["description"] = f"{primary.get('description', '')} Correlated across {len(rows)} related instances.".strip()
        correlated.append(primary)

    correlated.sort(key=lambda item: (_severity_rank(item.get("severity")), str(item.get("title"))))
    return correlated


def _severity_rank(severity: Any) -> int:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return order.get(str(severity).lower(), 5)
