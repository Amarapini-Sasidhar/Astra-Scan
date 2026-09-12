from __future__ import annotations

from math import sqrt
from typing import Any

from app.services.ml_pipeline import build_feature_vector, load_model_artifact


SEVERITY_TO_SCORE = {"critical": 9.2, "high": 7.6, "medium": 5.3, "low": 2.8, "info": 0.5}
CONFIDENCE_TO_SCORE = {"confirmed": 1.0, "high": 0.85, "medium": 0.65, "low": 0.35, "false-positive": 0.05}
INJECTION_CATEGORIES = {
    "xss",
    "html-injection",
    "sqli",
    "command-injection",
    "ssti",
    "nosql-injection",
    "ldap-injection",
}


def classify_finding(finding: dict[str, Any]) -> dict[str, Any]:
    evidence = finding.get("evidence") or {}
    category = str(finding.get("category") or "").lower()
    notes = [str(item).lower() for item in (evidence.get("notes") or [])]
    headers = evidence.get("response_headers") or {}
    artifact = load_model_artifact()
    prototypes = {
        label: tuple(float(value) for value in values)
        for label, values in (artifact.get("prototypes") or {}).items()
    }
    feature_vector = build_feature_vector(finding)
    features = (
        feature_vector["risk"],
        feature_vector["base_confidence"],
        feature_vector["payload_presence"],
        feature_vector["context_strength"],
    )
    predicted_severity, distance = min(
        ((label, _distance(features, prototype)) for label, prototype in prototypes.items()),
        key=lambda item: item[1],
    )
    severity_gap = abs(SEVERITY_TO_SCORE.get(str(finding.get("severity") or "info").lower(), 0.0) - SEVERITY_TO_SCORE[predicted_severity])
    predicted_confidence = _confidence_from_distance(distance, severity_gap, artifact.get("thresholds") or {})
    return {
        "model": artifact.get("model", "local-centroid-v1"),
        "model_version": artifact.get("model_version", "builtin-1"),
        "predicted_severity": predicted_severity,
        "predicted_confidence": predicted_confidence,
        "priority_band": _priority_band(predicted_severity, predicted_confidence),
        "feature_vector": feature_vector,
        "distance": round(distance, 3),
        "rationale": _rationale(category, predicted_severity, notes, headers),
    }


def _distance(features: tuple[float, float, float, float], prototype: tuple[float, float, float, float]) -> float:
    return sqrt(sum((left - right) ** 2 for left, right in zip(features, prototype, strict=False)))


def _confidence_from_distance(distance: float, severity_gap: float, thresholds: dict[str, Any]) -> str:
    high_cutoff = float(thresholds.get("high_cutoff", 0.18) or 0.18)
    medium_cutoff = float(thresholds.get("medium_cutoff", 0.32) or 0.32)
    severity_gap_cutoff = float(thresholds.get("severity_gap_cutoff", 1.8) or 1.8)
    if distance <= high_cutoff and severity_gap <= severity_gap_cutoff:
        return "high"
    if distance <= medium_cutoff:
        return "medium"
    return "low"


def _rationale(category: str, predicted_severity: str, notes: list[str], headers: dict[str, Any]) -> list[str]:
    rationale = [f"Predicted {predicted_severity} based on local response-feature similarity."]
    if category in INJECTION_CATEGORIES:
        rationale.append("Injection-family category increased model confidence.")
    if any("delay exceeded" in note for note in notes):
        rationale.append("Time-delay evidence was observed during validation.")
    if any("reflection context" in note for note in notes):
        rationale.append("Context-aware reflection evidence was observed.")
    if headers:
        rationale.append("Response headers were available for additional context.")
    return rationale


def _priority_band(predicted_severity: str, predicted_confidence: str) -> str:
    if predicted_severity == "critical":
        return "urgent"
    if predicted_severity == "high" and predicted_confidence in {"high", "medium"}:
        return "priority"
    if predicted_severity == "medium":
        return "planned"
    return "routine"
