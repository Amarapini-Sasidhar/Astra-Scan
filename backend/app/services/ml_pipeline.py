from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.services.fs_utils import atomic_write_json


SEVERITY_TO_SCORE = {"critical": 9.2, "high": 7.6, "medium": 5.3, "low": 2.8, "info": 0.5}
CONFIDENCE_TO_SCORE = {"confirmed": 1.0, "high": 0.85, "medium": 0.65, "low": 0.35, "false-positive": 0.05}
DEFAULT_PROTOTYPES = {
    "critical": (0.96, 0.80, 1.0, 0.85),
    "high": (0.78, 0.68, 0.85, 0.65),
    "medium": (0.56, 0.52, 0.55, 0.45),
    "low": (0.31, 0.40, 0.25, 0.25),
    "info": (0.08, 0.25, 0.10, 0.10),
}
INJECTION_CATEGORIES = {
    "xss",
    "html-injection",
    "sqli",
    "command-injection",
    "ssti",
    "nosql-injection",
    "ldap-injection",
}

ML_ROOT = settings.data_root / "ml"
DATASET_PATH = ML_ROOT / "labeled_findings.jsonl"
EXPORT_ROOT = ML_ROOT / "feature_exports"
MODEL_ROOT = ML_ROOT / "models"
LATEST_MODEL_PATH = MODEL_ROOT / "latest.json"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _ensure_dirs() -> None:
    ML_ROOT.mkdir(parents=True, exist_ok=True)
    EXPORT_ROOT.mkdir(parents=True, exist_ok=True)
    MODEL_ROOT.mkdir(parents=True, exist_ok=True)


def build_feature_vector(finding: dict[str, Any]) -> dict[str, float]:
    evidence = finding.get("evidence") or {}
    category = str(finding.get("category") or "").lower()
    notes = [str(item).lower() for item in (evidence.get("notes") or [])]
    payload = str(evidence.get("payload") or "")
    headers = evidence.get("response_headers") or {}

    score = 0.2
    if category in INJECTION_CATEGORIES:
        score += 0.35
    if any("similarity ratio" in note or "error markers" in note or "delay exceeded" in note for note in notes):
        score += 0.25
    if any("reflection context" in note for note in notes):
        score += 0.15
    if headers:
        score += 0.05

    return {
        "risk": round(min(float(finding.get("risk_score", 0.0)) / 10.0, 1.0), 3),
        "base_confidence": round(CONFIDENCE_TO_SCORE.get(str(finding.get("confidence") or "low").lower(), 0.35), 3),
        "payload_presence": 1.0 if payload else 0.0,
        "context_strength": round(min(score, 1.0), 3),
    }


def _builtin_artifact() -> dict[str, Any]:
    return {
        "model": "local-centroid-v1",
        "model_version": "builtin-1",
        "trained_at": None,
        "sample_count": 0,
        "thresholds": {"high_cutoff": 0.18, "medium_cutoff": 0.32, "severity_gap_cutoff": 1.8},
        "prototypes": {label: list(values) for label, values in DEFAULT_PROTOTYPES.items()},
        "calibration": {"status": "builtin-defaults"},
    }


def load_model_artifact() -> dict[str, Any]:
    _ensure_dirs()
    if not LATEST_MODEL_PATH.exists():
        return _builtin_artifact()
    try:
        artifact = json.loads(LATEST_MODEL_PATH.read_text(encoding="utf-8"))
    except Exception:
        return _builtin_artifact()
    builtin = _builtin_artifact()
    builtin.update({key: value for key, value in artifact.items() if value is not None})
    builtin["prototypes"] = artifact.get("prototypes") or builtin["prototypes"]
    builtin["thresholds"] = artifact.get("thresholds") or builtin["thresholds"]
    return builtin


def persist_labeled_findings(findings: list[dict[str, Any]], *, scan_id: str, target: str) -> dict[str, Any]:
    _ensure_dirs()
    rows: list[dict[str, Any]] = []
    for finding in findings:
        classification = finding.get("classification") or {}
        verification = finding.get("verification") or {}
        row = {
            "captured_at": _now_iso(),
            "scan_id": scan_id,
            "target": target,
            "title": finding.get("title"),
            "category": finding.get("category"),
            "severity": str(finding.get("severity") or "info").lower(),
            "confidence": str(finding.get("confidence") or "low").lower(),
            "risk_score": float(finding.get("risk_score", 0.0) or 0.0),
            "fingerprint": finding.get("fingerprint"),
            "verification": verification,
            "classification": {
                "model": classification.get("model"),
                "model_version": classification.get("model_version"),
                "predicted_severity": classification.get("predicted_severity"),
                "predicted_confidence": classification.get("predicted_confidence"),
            },
            "feature_vector": classification.get("feature_vector") or build_feature_vector(finding),
        }
        rows.append(row)

    if rows:
        with DATASET_PATH.open("a", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    export_path = EXPORT_ROOT / f"{scan_id}.json"
    atomic_write_json(export_path, {"scan_id": scan_id, "target": target, "captured_at": _now_iso(), "rows": rows})
    return {"rows_written": len(rows), "export_path": str(export_path), "dataset_path": str(DATASET_PATH)}


def _read_dataset_rows() -> list[dict[str, Any]]:
    if not DATASET_PATH.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in DATASET_PATH.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except Exception:
            continue
    return rows


def dataset_summary() -> dict[str, Any]:
    artifact = load_model_artifact()
    rows = _read_dataset_rows()
    severity = Counter(str(row.get("severity") or "info").lower() for row in rows)
    confidence = Counter(str(row.get("confidence") or "low").lower() for row in rows)
    return {
        "rows": len(rows),
        "dataset_path": str(DATASET_PATH),
        "model": artifact.get("model"),
        "model_version": artifact.get("model_version"),
        "trained_at": artifact.get("trained_at"),
        "sample_count": artifact.get("sample_count", len(rows)),
        "severity_distribution": dict(severity),
        "confidence_distribution": dict(confidence),
        "calibration": artifact.get("calibration") or {},
    }


def retrain_model(min_rows: int = 10) -> dict[str, Any]:
    _ensure_dirs()
    rows = _read_dataset_rows()
    usable = [row for row in rows if isinstance(row.get("feature_vector"), dict)]
    if len(usable) < min_rows:
        raise RuntimeError(f"Need at least {min_rows} labeled rows to retrain; only {len(usable)} available.")

    grouped: dict[str, list[dict[str, float]]] = defaultdict(list)
    for row in usable:
        severity = str(row.get("severity") or "info").lower()
        grouped[severity].append({key: float(value or 0.0) for key, value in (row.get("feature_vector") or {}).items()})

    field_order = ["risk", "base_confidence", "payload_presence", "context_strength"]
    prototypes: dict[str, list[float]] = {}
    for severity, items in grouped.items():
        totals = {field: 0.0 for field in field_order}
        for item in items:
            for field in field_order:
                totals[field] += float(item.get(field, 0.0) or 0.0)
        prototypes[severity] = [round(totals[field] / len(items), 4) for field in field_order]

    built = _builtin_artifact()
    for severity, values in built["prototypes"].items():
        prototypes.setdefault(severity, values)

    version = datetime.now(UTC).strftime("dataset-%Y%m%d-%H%M%S")
    artifact = {
        "model": "local-centroid-v1",
        "model_version": version,
        "trained_at": _now_iso(),
        "sample_count": len(usable),
        "thresholds": built["thresholds"],
        "prototypes": prototypes,
        "calibration": {
            "status": "dataset-derived",
            "severity_counts": {key: len(value) for key, value in grouped.items()},
        },
    }
    version_path = MODEL_ROOT / f"{version}.json"
    atomic_write_json(version_path, artifact)
    atomic_write_json(LATEST_MODEL_PATH, artifact)
    return {"artifact_path": str(version_path), "latest_path": str(LATEST_MODEL_PATH), "sample_count": len(usable), "model_version": version}


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Astra-Scan ML dataset pipeline")
    parser.add_argument("command", choices=["summary", "retrain"])
    parser.add_argument("--min-rows", type=int, default=10)
    args = parser.parse_args()
    if args.command == "summary":
        print(json.dumps(dataset_summary(), indent=2))
    else:
        print(json.dumps(retrain_model(args.min_rows), indent=2))
