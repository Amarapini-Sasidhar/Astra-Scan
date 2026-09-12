from collections import deque
from dataclasses import asdict, dataclass, field
import re
from urllib.parse import parse_qsl, urlencode, urlparse

from bs4 import BeautifulSoup

from app.services.request_engine import RequestEngine
from app.services.soft404 import build_soft404_baseline, looks_like_soft_404

JS_ENDPOINT_RE = re.compile(
    r"""(?P<quote>['"])(?P<path>/(?:api|graphql|v\d+|admin|internal|assets|ajax|rest|rpc|upload|download|search|users|accounts|reports)[^'"\s<>{}\\]*)""",
    re.IGNORECASE,
)
JS_FETCH_RE = re.compile(r"""(?:fetch|axios\.(?:get|post|put|delete)|open)\s*\(\s*['"](?P<path>[^'"]+)""", re.IGNORECASE)


@dataclass
class DiscoveredForm:
    method: str
    action: str
    enctype: str = "application/x-www-form-urlencoded"
    fields: list[dict] = field(default_factory=list)


@dataclass
class CrawlerResult:
    pages: list[str]
    parameterized: list[dict]
    forms: list[DiscoveredForm]
    js_assets: list[dict] = field(default_factory=list)
    js_routes: list[dict] = field(default_factory=list)


class SameDomainCrawler:
    def __init__(self, engine: RequestEngine, max_pages: int = 30, use_headless_for_ajax: bool = True) -> None:
        self.engine = engine
        self.max_pages = max_pages
        self.use_headless_for_ajax = use_headless_for_ajax
        self.scope_prefix = "/"

    def _should_use_headless_browser(self, url: str) -> bool:
        """Determine if we should use headless browser for a given URL."""
        url_lower = url.lower()

        # Use headless browser for AJAX/API endpoints that likely return JSON/data
        ajax_indicators = [
            '/ajax/', '/api/', '/graphql', '/rest/', '/rpc/',
            '.json', '.xml', 'callback=', 'jsonp=',
            'wp-admin/admin-ajax.php',  # WordPress AJAX
            'wp-json/',  # WordPress REST API
        ]

        # Use headless browser for paths that likely involve client-side rendering
        spa_indicators = [
            '/app/', '/dashboard/', '/ui/', '/webapp/',
            '/react/', '/vue/', '/angular/', '/spa/'
        ]

        return any(indicator in url_lower for indicator in ajax_indicators + spa_indicators)

    async def crawl(self, target: str, progress_callback=None) -> CrawlerResult:
        normalized = self.engine.normalize(target)
        origin = urlparse(normalized).netloc
        soft404_baseline = await build_soft404_baseline(self.engine, normalized)
        queue = deque([normalized])
        seen: set[str] = set()
        pages: list[str] = []
        parameterized: list[dict] = []
        forms: list[DiscoveredForm] = []
        js_assets: list[dict] = []
        js_routes: list[dict] = []

        while queue and len(pages) < self.max_pages:
            url = queue.popleft()
            if url in seen:
                continue
            seen.add(url)
            # Determine if we should use headless browser for this URL
            use_headless = (
                self.use_headless_for_ajax and
                self._should_use_headless_browser(url)
            )

            try:
                if use_headless:
                    response = await self.engine.get(url, follow_redirects=False, use_headless=True)
                else:
                    response = await self.engine.get(url, follow_redirects=False)
            except Exception:
                continue
            content_type = response.headers.get("content-type", "")
            if looks_like_soft_404(response, soft404_baseline):
                continue
            pages.append(str(response.url))
            if progress_callback:
                await _maybe_await(progress_callback(len(pages), self.max_pages, str(response.url)))
            parsed = urlparse(str(response.url))
            params = [name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)]
            if params:
                parameterized.append({"url": str(response.url), "parameters": params, "source": "crawl"})
            location = response.headers.get("location", "").strip()
            if location:
                try:
                    redirect_candidate = self.engine.normalize(location, base=str(response.url))
                except ValueError:
                    redirect_candidate = None
                if redirect_candidate and self._in_scope(redirect_candidate, origin) and redirect_candidate not in seen:
                    queue.append(redirect_candidate)
            if "html" not in content_type.lower():
                continue
            soup = BeautifulSoup(response.text, "html.parser")
            script_candidates = self._script_endpoint_candidates(response.text, str(response.url), origin, source="inline-script")
            for row in script_candidates:
                candidate = row["url"]
                js_routes.append(row)
                params = [name for name, _ in parse_qsl(urlparse(candidate).query, keep_blank_values=True)]
                if params:
                    parameterized.append({"url": candidate, "parameters": params, "source": "javascript-inline"})
                if candidate not in seen:
                    queue.append(candidate)
            for anchor in soup.select("a[href]"):
                href = anchor.get("href", "").strip()
                if not href or href.startswith("#") or href.lower().startswith(("javascript:", "mailto:", "tel:", "data:")):
                    continue
                try:
                    candidate = self.engine.normalize(href, base=str(response.url))
                except ValueError:
                    continue
                if self._in_scope(candidate, origin) and candidate not in seen:
                    queue.append(candidate)
            for script in soup.select("script[src]"):
                src = script.get("src", "").strip()
                if not src:
                    continue
                try:
                    script_url = self.engine.normalize(src, base=str(response.url))
                except ValueError:
                    continue
                same_origin = self._in_scope(script_url, origin)
                js_assets.append({"url": script_url, "source_page": str(response.url), "same_origin": same_origin})
                if not same_origin:
                    continue
                try:
                    script_response = await self.engine.get(script_url, follow_redirects=False)
                except Exception:
                    continue
                if looks_like_soft_404(script_response, soft404_baseline):
                    continue
                for row in self._script_endpoint_candidates(script_response.text, script_url, origin, source="javascript-asset"):
                    candidate = row["url"]
                    js_routes.append(row)
                    params = [name for name, _ in parse_qsl(urlparse(candidate).query, keep_blank_values=True)]
                    if params:
                        parameterized.append({"url": candidate, "parameters": params, "source": "javascript-asset"})
                    if candidate not in seen:
                        queue.append(candidate)
            for form in soup.select("form"):
                action = form.get("action") or str(response.url)
                try:
                    action_url = self.engine.normalize(action, base=str(response.url))
                except ValueError:
                    continue
                fields: list[dict] = []
                for field in form.select("input[name], textarea[name], select[name]"):
                    name = field.get("name")
                    if name:
                        field_type = (field.get("type") or field.name or "text").lower()
                        default_value = field.get("value") or ""
                        fields.append(
                            {
                                "name": name,
                                "type": field_type,
                                "value": default_value,
                                "accept": field.get("accept") or "",
                                "multiple": field.has_attr("multiple"),
                            }
                        )
                deduped_fields = dedupe_form_fields(fields)
                method = (form.get("method") or "GET").upper()
                enctype = (form.get("enctype") or "application/x-www-form-urlencoded").lower()
                if not self._in_scope(action_url, origin):
                    continue
                forms.append(DiscoveredForm(method=method, action=action_url, enctype=enctype, fields=deduped_fields))
                if method == "GET":
                    replay_url = get_form_replay_url(action_url, deduped_fields)
                    if replay_url:
                        replay_params = [field["name"] for field in deduped_fields if field.get("name")]
                        parameterized.append({"url": replay_url, "parameters": replay_params, "source": "form-get"})
        return CrawlerResult(
            pages=pages,
            parameterized=dedupe_parameterized(parameterized),
            forms=dedupe_forms(forms),
            js_assets=dedupe_js_assets(js_assets),
            js_routes=dedupe_js_routes(js_routes),
        )

    def _in_scope(self, candidate: str, origin: str) -> bool:
        parsed = urlparse(candidate)
        if parsed.netloc != origin:
            return False
        prefix = self.scope_prefix or "/"
        path = parsed.path or "/"
        if prefix == "/":
            return True
        normalized_prefix = prefix.rstrip("/")
        return path == normalized_prefix or path.startswith(f"{normalized_prefix}/")

    def _script_endpoint_candidates(self, body: str, base_url: str, origin: str, source: str) -> list[dict]:
        candidates: list[dict] = []
        for pattern in (JS_ENDPOINT_RE, JS_FETCH_RE):
            for match in pattern.finditer(body[:250000]):
                raw = match.group("path").strip()
                if not raw or raw.startswith(("#", "data:", "mailto:", "javascript:")):
                    continue
                if any(token in raw for token in ("${", "{{", "<%", "\\x")):
                    continue
                try:
                    candidate = self.engine.normalize(raw, base=base_url)
                except ValueError:
                    continue
                if self._in_scope(candidate, origin) and not any(row["url"] == candidate for row in candidates):
                    candidates.append({"url": candidate, "source": source, "source_asset": base_url})
        return candidates


def dedupe_parameterized(rows: list[dict]) -> list[dict]:
    seen: set[tuple[str, tuple[str, ...]]] = set()
    clean: list[dict] = []
    for row in rows:
        key = (row["url"], tuple(sorted(row["parameters"])))
        if key in seen:
            continue
        seen.add(key)
        clean.append(row)
    return clean


def dedupe_form_fields(rows: list[dict]) -> list[dict]:
    seen: set[tuple[str, str]] = set()
    clean: list[dict] = []
    for row in rows:
        key = (row["name"], row.get("type", "text"))
        if key in seen:
            continue
        seen.add(key)
        clean.append(row)
    return clean


def dedupe_forms(forms: list[DiscoveredForm]) -> list[DiscoveredForm]:
    seen: set[tuple[str, str, tuple[str, ...]]] = set()
    clean: list[DiscoveredForm] = []
    for form in forms:
        key = (form.method, form.action, tuple(sorted(field["name"] for field in form.fields)))
        if key in seen:
            continue
        seen.add(key)
        clean.append(DiscoveredForm(method=form.method, action=form.action, enctype=form.enctype, fields=[asdict_field(field) for field in form.fields]))
    return clean


def dedupe_js_assets(rows: list[dict]) -> list[dict]:
    seen: set[tuple[str, str]] = set()
    clean: list[dict] = []
    for row in rows:
        key = (row.get("url", ""), row.get("source_page", ""))
        if key in seen:
            continue
        seen.add(key)
        clean.append({"url": row.get("url", ""), "source_page": row.get("source_page", ""), "same_origin": bool(row.get("same_origin"))})
    return clean


def dedupe_js_routes(rows: list[dict]) -> list[dict]:
    seen: set[str] = set()
    clean: list[dict] = []
    for row in rows:
        url = row.get("url", "")
        if not url or url in seen:
            continue
        seen.add(url)
        clean.append({"url": url, "source": row.get("source", "javascript"), "source_asset": row.get("source_asset", "")})
    return clean


def asdict_field(field: dict) -> dict:
    return {
        "name": field.get("name", ""),
        "type": field.get("type", "text"),
        "value": field.get("value", ""),
        "accept": field.get("accept", ""),
        "multiple": bool(field.get("multiple", False)),
    }


def get_form_replay_url(action_url: str, fields: list[dict]) -> str | None:
    params: list[tuple[str, str]] = []
    for field in fields:
        name = field.get("name", "")
        field_type = field.get("type", "text")
        default_value = field.get("value", "")
        if not name or field_type in {"submit", "button", "file"}:
            continue
        if field_type == "hidden":
            value = default_value
        elif field_type == "email":
            value = default_value or "astra@example.test"
        elif field_type == "password":
            value = default_value or "AstraScan!2026"
        elif field_type == "search":
            value = default_value or "astrascan"
        else:
            value = default_value or "astrascan"
        params.append((name, value))
    if not params:
        return None
    separator = "&" if urlparse(action_url).query else "?"
    return f"{action_url}{separator}{urlencode(params)}"


async def _maybe_await(result):
    if hasattr(result, "__await__"):
        await result
