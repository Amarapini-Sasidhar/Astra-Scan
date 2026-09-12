from __future__ import annotations

from difflib import SequenceMatcher
import html
import re
from urllib.parse import unquote


TAG_RE = re.compile(r"<[^>]+>")
WHITESPACE_RE = re.compile(r"\s+")


def normalize_text(text: str) -> str:
    stripped = TAG_RE.sub(" ", text)
    compact = WHITESPACE_RE.sub(" ", stripped).strip().lower()
    return compact


def similarity(a: str, b: str) -> float:
    return SequenceMatcher(None, normalize_text(a), normalize_text(b)).ratio()


def meaningful_change(baseline: str, candidate: str, *, similarity_threshold: float = 0.985, min_delta: int = 24) -> bool:
    if candidate == baseline:
        return False
    if abs(len(candidate) - len(baseline)) >= min_delta:
        return True
    return similarity(baseline, candidate) < similarity_threshold


def reflected_unencoded(payload: str, baseline: str, candidate: str) -> bool:
    reflected = reflected_payload_value(payload, candidate)
    if not reflected:
        return False
    if reflected in baseline or payload in baseline:
        return False
    escaped = html.escape(reflected, quote=True)
    if escaped in candidate and payload not in candidate.replace(escaped, ""):
        return False
    return True


def reflected_payload_value(payload: str, candidate: str) -> str | None:
    """Return the raw or decoded reflected payload value when present."""
    candidates = [payload]
    decoded_once = unquote(payload)
    decoded_twice = unquote(decoded_once)
    for item in (decoded_once, decoded_twice):
        if item and item not in candidates:
            candidates.append(item)

    for value in candidates:
        if value and value in candidate:
            return value
    return None


def reflection_context(payload: str, candidate: str) -> str:
    """Classify a reflected payload's likely HTML/JS context."""
    reflected = reflected_payload_value(payload, candidate)
    if not reflected:
        return "none"
    idx = candidate.find(reflected)
    before = candidate[max(0, idx - 120):idx].lower()
    after = candidate[idx:idx + 120].lower()
    if "<script" in before and "</script" in after:
        return "script"
    if re.search(r"""(?:href|src|action)\s*=\s*['"][^'"]*$""", before):
        return "url-attribute"
    if re.search(r"""<[a-z0-9:-]+[^>]*\s[a-z0-9:-]+\s*=\s*['"][^'"]*$""", before):
        return "attribute"
    if "<" in before and ">" not in before.rsplit("<", 1)[-1]:
        return "tag"
    return "html"


def classify_confidence(*, changed: bool, similarity_ratio: float, marker_count: int = 0, timing_delta_seconds: float = 0.0) -> str:
    if timing_delta_seconds >= 4.5:
        return "medium"
    if marker_count >= 2 and changed and similarity_ratio <= 0.92:
        return "high"
    if marker_count >= 1 and changed and similarity_ratio <= 0.96:
        return "medium"
    if changed and similarity_ratio <= 0.88:
        return "high"
    if changed and similarity_ratio <= 0.96:
        return "medium"
    return "low"
