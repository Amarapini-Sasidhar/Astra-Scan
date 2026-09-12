import asyncio
import sys

import httpx

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.services.request_engine import RequestEngine


class StubTransport(httpx.AsyncBaseTransport):
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(str(request.url))
        if request.url.scheme == "https":
            raise httpx.ConnectError("[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] sslv3 alert handshake failure", request=request)
        return httpx.Response(200, request=request, text="ok")


def test_request_engine_falls_back_to_http_on_tls_handshake_failure() -> None:
    engine = RequestEngine()

    async def run() -> tuple[int, list[str]]:
        engine._client = httpx.AsyncClient(transport=StubTransport(), follow_redirects=True, headers=engine._headers, verify=True)
        response = await engine.get("https://example.test")
        try:
            calls = list(engine._client._transport.calls)  # type: ignore[attr-defined]
        finally:
            await engine.close()
        return response.status_code, calls

    status_code, calls = asyncio.run(run())
    assert status_code == 200
    assert calls == ["https://example.test", "http://example.test"]


class HostnameMismatchTransport(httpx.AsyncBaseTransport):
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(str(request.url))
        if request.url.scheme == "https":
            raise httpx.ConnectError(
                "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: Hostname mismatch, certificate is not valid for 'altoro.testfire.net'. (_ssl.c:1081)",
                request=request,
            )
        return httpx.Response(200, request=request, text="ok")


def test_request_engine_falls_back_to_http_on_hostname_mismatch() -> None:
    engine = RequestEngine()

    async def run() -> tuple[int, list[str]]:
        engine._client = httpx.AsyncClient(
            transport=HostnameMismatchTransport(),
            follow_redirects=True,
            headers=engine._headers,
            verify=True,
        )
        response = await engine.get("https://altoro.testfire.net")
        try:
            calls = list(engine._client._transport.calls)  # type: ignore[attr-defined]
        finally:
            await engine.close()
        return response.status_code, calls

    status_code, calls = asyncio.run(run())
    assert status_code == 200
    assert calls == ["https://altoro.testfire.net", "http://altoro.testfire.net"]
