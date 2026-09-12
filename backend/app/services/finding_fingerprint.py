from __future__ import annotations

import hashlib
import json
from typing import Any


def build_finding_fingerprint(*, category: str, title: str, url: str, evidence: Any) -> str:
    payload = {
        "category": category,
        "title": title,
        "url": url,
        "parameter": getattr(evidence, "parameter", None),
        "method": getattr(evidence, "request_method", None),
        "payload": getattr(evidence, "payload", None),
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:16]
