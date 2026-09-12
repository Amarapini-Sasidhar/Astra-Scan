from collections.abc import Mapping
from urllib.parse import parse_qsl, urlparse


def response_excerpt(text: str, *, max_length: int = 320) -> str:
    compact = " ".join(text.split())
    return compact[:max_length]


def query_parameter_map(url: str) -> dict[str, str]:
    return {name: value for name, value in parse_qsl(urlparse(url).query, keep_blank_values=True)}


def safe_headers(headers: Mapping[str, str] | Mapping[str, object]) -> dict[str, str]:
    output: dict[str, str] = {}
    for key, value in headers.items():
        lower = str(key).lower()
        if lower in {"authorization", "cookie", "set-cookie", "proxy-authorization"}:
            continue
        output[str(key)] = str(value)
    return output
