from __future__ import annotations

from dataclasses import dataclass
from difflib import SequenceMatcher
import re
from uuid import uuid4
from urllib.parse import urlparse

from app.services.request_engine import RequestEngine

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_SOFT_404_MARKERS = (
    "404",
    "not found",
    "page not found",
    "doesn't exist",
    "does not exist",
    "cannot be found",
    "requested url was not found",
    "the page you requested could not be found",
)


@dataclass(slots=True)
class Soft404Baseline:
    title: str
    signature: str
    length: int
    status_code: int


def _extract_title(text: str) -> str:
    match = _TITLE_RE.search(text or "")
    if not match:
        return ""
    return " ".join(match.group(1).split()).strip().lower()


def _signature(text: str) -> str:
    cleaned = " ".join((text or "")[:2000].split()).strip().lower()
    return cleaned[:800]


async def build_soft404_baseline(engine: RequestEngine, target: str) -> Soft404Baseline | None:
    parsed = urlparse(target)
    if not parsed.scheme or not parsed.netloc:
        return None
    candidate = f"{parsed.scheme}://{parsed.netloc}/astra-scan-missing-{uuid4().hex}"
    try:
        response = await engine.get(candidate, follow_redirects=False)
    except Exception:
        return None
    text = response.text or ""
    return Soft404Baseline(
        title=_extract_title(text),
        signature=_signature(text),
        length=len(text),
        status_code=int(response.status_code or 0),
    )


def looks_like_soft_404(response, baseline: Soft404Baseline | None) -> bool:
    status_code = int(getattr(response, "status_code", 0) or 0)
    if status_code >= 400:
        return True

    text = getattr(response, "text", "") or ""
    lowered = text[:4000].lower()
    title = _extract_title(text)
    if any(marker in lowered or marker in title for marker in _SOFT_404_MARKERS):
        return True

    if not baseline or baseline.status_code >= 400:
        return False

    signature = _signature(text)
    if not signature or not baseline.signature:
        return False
    same_title = bool(title and baseline.title and title == baseline.title)
    size_close = abs(len(text) - baseline.length) <= max(120, int(max(1, baseline.length) * 0.18))
    similar = SequenceMatcher(None, baseline.signature, signature).ratio() >= 0.88
    return same_title and size_close and similar
