from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class Evidence:
    request_method: str
    url: str
    payload: str
    parameter: str | None = None
    status_code: int | None = None
    response_time_ms: float | None = None
    final_url: str | None = None
    request_headers: dict[str, str] = field(default_factory=dict)
    request_parameters: dict[str, str] = field(default_factory=dict)
    request_body: str | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_excerpt: str | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    id: str
    fingerprint: str
    alert_ref: str
    category: str
    title: str
    severity: str
    severity_code: int
    risk_score: float
    confidence: str
    confidence_code: int
    url: str
    description: str
    remediation: str
    evidence: Evidence
    cwe_id: int | None = None
    cve_ids: list[str] = field(default_factory=list)
    owasp_category: str | None = None
    owasp_category_2021: str | None = None
    owasp_category_2025: str | None = None
    references: list[str] = field(default_factory=list)
    classification: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["evidence"] = self.evidence.to_dict()
        return data
