import asyncio
import sys

sys.path.insert(0, r"C:\Users\msi\Desktop\Astra-Scan\astrascan\backend")

from app.services.port_probe import DYNAMIC_PORT_RANGE, ENTERPRISE_LIKELY_PORTS, PortProbeEngine, resolve_ports


async def _handle_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        await reader.read(16)
        writer.write(b"ASTRA-TEST-SERVICE ready\r\n")
        await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


def test_port_probe_detects_open_port() -> None:
    async def run() -> tuple[list, list]:
        server = await asyncio.start_server(_handle_echo, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            findings, open_ports = await PortProbeEngine(timeout=0.4).assess(
                "http://127.0.0.1/",
                ports=[port],
            )
            return findings, open_ports
        finally:
            server.close()
            await server.wait_closed()

    findings, open_ports = asyncio.run(run())
    assert len(findings) == 1
    assert findings[0].category == "port-exposure"
    assert open_ports[0]["port"] > 0
    assert "banner" in open_ports[0]
    assert "ASTRA-TEST-SERVICE" in findings[0].evidence.response_excerpt


def test_port_profiles_cover_well_known_and_registered_but_exclude_dynamic() -> None:
    ports = resolve_ports(profile="well-known-registered")

    assert ports[0] == 1
    assert 1024 in ports
    assert 49151 in ports
    assert DYNAMIC_PORT_RANGE[0] not in ports
    assert 65535 not in ports
    assert len(ports) == 49151


def test_custom_ports_are_deduped_and_validated() -> None:
    ports = resolve_ports(ports=[80, 80, 0, 65536, 443])

    assert ports == [80, 443]


def test_enterprise_likely_profile_has_exactly_150_non_dynamic_ports() -> None:
    ports = resolve_ports(profile="enterprise-likely")

    assert len(ports) == 150
    assert len(set(ports)) == 150
    assert ports == list(ENTERPRISE_LIKELY_PORTS)
    assert all(1 <= port < DYNAMIC_PORT_RANGE[0] for port in ports)
    assert 80 in ports
    assert 27017 in ports
    assert 8090 in ports
