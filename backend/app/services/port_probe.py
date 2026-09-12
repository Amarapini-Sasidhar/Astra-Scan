import asyncio
from urllib.parse import urlparse

from app.models.finding import Evidence, Finding
from app.services.taxonomy import build_finding


COMMON_PORTS: dict[int, dict[str, str]] = {
    21: {"service": "ftp", "severity": "medium"},
    22: {"service": "ssh", "severity": "low"},
    23: {"service": "telnet", "severity": "medium"},
    25: {"service": "smtp", "severity": "low"},
    53: {"service": "dns", "severity": "low"},
    80: {"service": "http", "severity": "info"},
    110: {"service": "pop3", "severity": "low"},
    143: {"service": "imap", "severity": "low"},
    443: {"service": "https", "severity": "info"},
    445: {"service": "smb", "severity": "medium"},
    587: {"service": "submission", "severity": "low"},
    993: {"service": "imaps", "severity": "low"},
    995: {"service": "pop3s", "severity": "low"},
    1433: {"service": "mssql", "severity": "medium"},
    1521: {"service": "oracle", "severity": "medium"},
    2375: {"service": "docker", "severity": "high"},
    3000: {"service": "node-dev", "severity": "low"},
    3306: {"service": "mysql", "severity": "medium"},
    3389: {"service": "rdp", "severity": "medium"},
    5000: {"service": "flask-dev", "severity": "low"},
    5432: {"service": "postgres", "severity": "medium"},
    5601: {"service": "kibana", "severity": "medium"},
    6379: {"service": "redis", "severity": "high"},
    8000: {"service": "alt-http", "severity": "low"},
    8080: {"service": "http-alt", "severity": "low"},
    8443: {"service": "https-alt", "severity": "low"},
    9200: {"service": "elasticsearch", "severity": "high"},
    9300: {"service": "elasticsearch-transport", "severity": "high"},
    11211: {"service": "memcached", "severity": "high"},
    27017: {"service": "mongodb", "severity": "high"},
}

IANA_TCP_PORT_METADATA: dict[int, dict[str, str]] = {
    22: {"service": "ssh", "description": "The Secure Shell (SSH) Protocol"},
    23: {"service": "telnet", "description": "Telnet"},
    25: {"service": "smtp", "description": "Simple Mail Transfer"},
    53: {"service": "domain", "description": "Domain Name Server"},
    67: {"service": "bootps", "description": "Bootstrap Protocol Server"},
    68: {"service": "bootpc", "description": "Bootstrap Protocol Client"},
    69: {"service": "tftp", "description": "Trivial File Transfer"},
    80: {"service": "http", "description": "World Wide Web HTTP"},
    81: {"service": "unknown", "description": "unknown"},
    82: {"service": "xfer", "description": "XFER Utility"},
    83: {"service": "mit-ml-dev", "description": "MIT ML Device"},
    84: {"service": "ctf", "description": "Common Trace Facility"},
    85: {"service": "mit-ml-dev", "description": "MIT ML Device"},
    86: {"service": "mfcobol", "description": "Micro Focus Cobol"},
    87: {"service": "unknown", "description": "any private terminal link"},
    88: {"service": "kerberos", "description": "Kerberos"},
    89: {"service": "su-mit-tg", "description": "SU/MIT Telnet Gateway"},
    90: {"service": "dnsix", "description": "DNSIX Securit Attribute Token Map"},
    99: {"service": "metagram", "description": "Metagram Relay"},
    100: {"service": "unknown", "description": "unknown"},
    110: {"service": "pop3", "description": "Post Office Protocol - Version 3"},
    111: {"service": "sunrpc", "description": "SUN Remote Procedure Call"},
    123: {"service": "ntp", "description": "Network Time Protocol"},
    135: {"service": "epmap", "description": "DCE endpoint resolution"},
    137: {"service": "netbios-ns", "description": "NETBIOS Name Service"},
    138: {"service": "netbios-dgm", "description": "NETBIOS Datagram Service"},
    139: {"service": "netbios-ssn", "description": "NETBIOS Session Service"},
    143: {"service": "imap", "description": "Internet Message Access Protocol"},
    161: {"service": "snmp", "description": "SNMP"},
    162: {"service": "snmptrap", "description": "SNMPTRAP"},
    179: {"service": "bgp", "description": "Border Gateway Protocol"},
    389: {"service": "ldap", "description": "Lightweight Directory Access Protocol"},
    443: {"service": "https", "description": "http protocol over TLS/SSL"},
    445: {"service": "microsoft-ds", "description": "Microsoft-DS"},
    464: {"service": "kpasswd", "description": "kpasswd"},
    465: {"service": "urd", "description": "URL Rendezvous Directory for SSM"},
    514: {"service": "shell", "description": "cmd like exec, but automatic authentication is performed as for login server"},
    587: {"service": "submission", "description": "Message Submission"},
    593: {"service": "http-rpc-epmap", "description": "HTTP RPC Ep Map"},
    636: {"service": "ldaps", "description": "ldap protocol over TLS/SSL (was sldap)"},
    873: {"service": "rsync", "description": "rsync"},
    993: {"service": "imaps", "description": "IMAP over TLS protocol"},
    995: {"service": "pop3s", "description": "POP3 over TLS protocol"},
    1194: {"service": "openvpn", "description": "OpenVPN"},
    1433: {"service": "ms-sql-s", "description": "Microsoft-SQL-Server"},
    1434: {"service": "ms-sql-m", "description": "Microsoft-SQL-Monitor"},
    1521: {"service": "ncube-lm", "description": "nCube License Manager"},
    1522: {"service": "ricardo-lm", "description": "Ricardo North America License Manager"},
    1701: {"service": "l2f", "description": "l2f"},
    1723: {"service": "pptp", "description": "pptp"},
    1812: {"service": "radius", "description": "RADIUS"},
    1813: {"service": "radius-acct", "description": "RADIUS Accounting"},
    1830: {"service": "net8-cman", "description": "Oracle Net8 CMan Admin"},
    1883: {"service": "mqtt", "description": "Message Queuing Telemetry Transport Protocol"},
    2000: {"service": "cisco-sccp", "description": "Cisco SCCP"},
    2001: {"service": "dc", "description": "unknown"},
    2020: {"service": "xinupageserver", "description": "unknown"},
    2022: {"service": "down", "description": "unknown"},
    2049: {"service": "shilp", "description": "unknown"},
    2082: {"service": "infowave", "description": "Infowave Mobility Server"},
    2083: {"service": "radsec", "description": "Secure Radius Service"},
    2086: {"service": "gnunet", "description": "GNUnet"},
    2087: {"service": "eli", "description": "ELI - Event Logging Integration"},
    2095: {"service": "nbx-ser", "description": "NBX SER"},
    2096: {"service": "nbx-dir", "description": "NBX DIR"},
    2222: {"service": "EtherNet-IP-1", "description": "EtherNet/IP I/O"},
    2375: {"service": "docker", "description": "Docker REST API (plain text)"},
    2376: {"service": "docker-s", "description": "Docker REST API (ssl)"},
    24007: {"service": "unknown", "description": "unknown"},
    24008: {"service": "unknown", "description": "unknown"},
    2483: {"service": "ttc", "description": "Oracle TTC"},
    2484: {"service": "ttc-ssl", "description": "Oracle TTC SSL"},
    3000: {"service": "hbci", "description": "HBCI"},
    3001: {"service": "origo-native", "description": "OrigoDB Server Native Interface"},
    3128: {"service": "ndl-aas", "description": "Active API Server Port"},
    3268: {"service": "msft-gc", "description": "Microsoft Global Catalog"},
    3269: {"service": "msft-gc-ssl", "description": "Microsoft Global Catalog with LDAP/SSL"},
    3306: {"service": "mysql", "description": "MySQL"},
    3307: {"service": "opsession-prxy", "description": "OP Session Proxy"},
    3389: {"service": "ms-wbt-server", "description": "MS WBT Server"},
    4317: {"service": "opentelemetry", "description": "OpenTelemetry Protocol"},
    4318: {"service": "unknown", "description": "unknown"},
    4433: {"service": "vop", "description": "Versile Object Protocol"},
    4443: {"service": "pharos", "description": "Pharos"},
    4500: {"service": "ipsec-nat-t", "description": "IPsec NAT-Traversal"},
    4789: {"service": "unknown", "description": "Reserved"},
    4848: {"service": "appserv-http", "description": "App Server - Admin HTTP"},
    5000: {"service": "commplex-main", "description": "unknown"},
    5001: {"service": "commplex-link", "description": "unknown"},
    5432: {"service": "postgresql", "description": "PostgreSQL Database"},
    5433: {"service": "pyrrho", "description": "Pyrrho DBMS"},
    5601: {"service": "esmagent", "description": "Enterprise Security Agent"},
    5671: {"service": "amqps", "description": "amqp protocol over TLS/SSL"},
    5672: {"service": "amqp", "description": "AMQP"},
    5900: {"service": "rfb", "description": "Remote Framebuffer"},
    5901: {"service": "unknown", "description": "unknown"},
    5984: {"service": "couchdb", "description": "CouchDB"},
    5985: {"service": "wsman", "description": "WBEM WS-Management HTTP"},
    5986: {"service": "wsmans", "description": "WBEM WS-Management HTTP over TLS/SSL"},
    5987: {"service": "wbem-rmi", "description": "WBEM RMI"},
    6080: {"service": "unknown", "description": "Reserved"},
    6379: {"service": "redis", "description": "An advanced key-value cache and store"},
    6380: {"service": "unknown", "description": "unknown"},
    6443: {"service": "sun-sr-https", "description": "Service Registry Default HTTPS Domain"},
    6783: {"service": "unknown", "description": "unknown"},
    6784: {"service": "unknown", "description": "Reserved"},
    7001: {"service": "afs3-callback", "description": "callbacks to cache managers"},
    7002: {"service": "afs3-prserver", "description": "users & groups database"},
    7443: {"service": "oracleas-https", "description": "Oracle Application Server HTTPS"},
    7447: {"service": "unknown", "description": "unknown"},
    7473: {"service": "rise", "description": "Rise: The Vieneo Province"},
    7474: {"service": "neo4j", "description": "Neo4j Graph Database"},
    7687: {"service": "bolt", "description": "Bolt database connection"},
    7777: {"service": "cbt", "description": "cbt"},
    8000: {"service": "irdmi", "description": "iRDMI"},
    8001: {"service": "vcom-tunnel", "description": "VCOM Tunnel"},
    8008: {"service": "http-alt", "description": "HTTP Alternate"},
    8069: {"service": "unknown", "description": "unknown"},
    8080: {"service": "http-alt", "description": "HTTP Alternate (see port 80)"},
    8081: {"service": "sunproxyadmin", "description": "Sun Proxy Admin Service"},
    8082: {"service": "us-cli", "description": "Utilistor (Client)"},
    8083: {"service": "us-srv", "description": "Utilistor (Server)"},
    8086: {"service": "d-s-n", "description": "Distributed SCADA Networking Rendezvous Port"},
    8088: {"service": "radan-http", "description": "Radan HTTP"},
    8090: {"service": "opsmessaging", "description": "Vehicle to station messaging"},
    8243: {"service": "synapse-nhttps", "description": "Synapse Non Blocking HTTPS"},
    8280: {"service": "synapse-nhttp", "description": "Synapse Non Blocking HTTP"},
    8443: {"service": "pcsync-https", "description": "PCsync HTTPS"},
    8888: {"service": "ddi-tcp-1", "description": "NewsEDGE server TCP (TCP 1)"},
    9000: {"service": "cslistener", "description": "CSlistener"},
    9080: {"service": "glrpc", "description": "Groove GLRPC"},
    9090: {"service": "websm", "description": "WebSM"},
    9091: {"service": "xmltec-xmlmail", "description": "xmltec-xmlmail"},
    9092: {"service": "XmlIpcRegSvc", "description": "Xml-Ipc Server Reg"},
    9100: {"service": "hp-pdl-datastr", "description": "PDL Data Streaming Port"},
    9200: {"service": "wap-wsp", "description": "WAP connectionless session service"},
    9300: {"service": "vrace", "description": "Virtual Racing Service"},
    9443: {"service": "tungsten-https", "description": "WSO2 Tungsten HTTPS"},
    9444: {"service": "wso2esb-console", "description": "WSO2 ESB Administration Console HTTPS"},
    10000: {"service": "ndmp", "description": "Network Data Management Protocol"},
    10250: {"service": "unknown", "description": "unknown"},
    10255: {"service": "unknown", "description": "unknown"},
    10443: {"service": "cirrossp", "description": "CirrosSP Workstation Communication"},
    11211: {"service": "memcache", "description": "Memory cache service"},
    11443: {"service": "unknown", "description": "unknown"},
    12443: {"service": "unknown", "description": "unknown"},
    16686: {"service": "unknown", "description": "unknown"},
    27017: {"service": "mongodb", "description": "Mongo database system"},
    27018: {"service": "unknown", "description": "unknown"},
    27019: {"service": "unknown", "description": "unknown"},
}

WELL_KNOWN_PORT_RANGE = (1, 1023)
REGISTERED_PORT_RANGE = (1024, 49151)
DYNAMIC_PORT_RANGE = (49152, 65535)
WELL_KNOWN_AND_REGISTERED_PORTS = tuple(range(1, 49152))
ENTERPRISE_LIKELY_PORTS = (
    80,
    443,
    8080,
    8443,
    8000,
    8008,
    8081,
    8082,
    8888,
    9000,
    9443,
    3000,
    3001,
    5000,
    5001,
    7001,
    7002,
    9080,
    9090,
    22,
    23,
    2222,
    3389,
    5900,
    5901,
    5985,
    5986,
    10000,
    88,
    135,
    137,
    138,
    139,
    389,
    445,
    464,
    593,
    636,
    3268,
    3269,
    111,
    873,
    2049,
    24007,
    24008,
    1433,
    1434,
    1521,
    1522,
    1830,
    3306,
    3307,
    5432,
    5433,
    6379,
    6380,
    9200,
    9300,
    11211,
    27017,
    27018,
    27019,
    25,
    110,
    143,
    465,
    587,
    993,
    995,
    2375,
    2376,
    6443,
    6783,
    6784,
    8001,
    8086,
    9091,
    10250,
    10255,
    5601,
    9092,
    9100,
    16686,
    4317,
    4318,
    1883,
    5671,
    5672,
    1812,
    1813,
    53,
    67,
    68,
    69,
    123,
    161,
    162,
    179,
    514,
    1194,
    1701,
    1723,
    4500,
    4789,
    81,
    82,
    83,
    84,
    85,
    86,
    87,
    89,
    90,
    99,
    100,
    4433,
    4443,
    7443,
    8243,
    8280,
    9444,
    10443,
    11443,
    12443,
    2000,
    2001,
    2020,
    2022,
    2082,
    2083,
    2086,
    2087,
    2095,
    2096,
    2483,
    2484,
    3128,
    4848,
    5984,
    5987,
    6080,
    7447,
    7473,
    7474,
    7687,
    7777,
    8069,
    8083,
    8088,
    8090,
)
PORT_PROFILES = {
    "common": tuple(COMMON_PORTS.keys()),
    "enterprise-likely": ENTERPRISE_LIKELY_PORTS,
    "startup-enterprise": ENTERPRISE_LIKELY_PORTS,
    "asset-likely": ENTERPRISE_LIKELY_PORTS,
    "well-known": tuple(range(WELL_KNOWN_PORT_RANGE[0], WELL_KNOWN_PORT_RANGE[1] + 1)),
    "registered": tuple(range(REGISTERED_PORT_RANGE[0], REGISTERED_PORT_RANGE[1] + 1)),
    "well-known-registered": WELL_KNOWN_AND_REGISTERED_PORTS,
    "iana": WELL_KNOWN_AND_REGISTERED_PORTS,
    "full-registered": WELL_KNOWN_AND_REGISTERED_PORTS,
}


class PortProbeEngine:
    def __init__(self, *, timeout: float = 0.8, concurrency: int = 1) -> None:
        self.timeout = timeout
        self.concurrency = max(1, concurrency)

    async def assess(
        self,
        target: str,
        *,
        ports: list[int] | None = None,
        profile: str = "enterprise-likely",
        concurrency: int | None = None,
        progress_callback=None,
    ) -> tuple[list[Finding], list[dict[str, str | int]]]:
        parsed = urlparse(target)
        host = parsed.hostname or parsed.netloc
        if not host:
            # For scheme-less URLs, the host might be in the path
            path = parsed.path.lstrip('/')
            if path:
                # Take the first segment of the path as the host
                host = path.split('/')[0]
                # Remove any port specification if present
                host = host.split(':')[0]
        if not host:
            return [], []
        candidate_ports = resolve_ports(ports=ports, profile=profile)
        open_ports: list[dict[str, str | int]] = []
        completed = 0
        semaphore = asyncio.Semaphore(max(1, concurrency or self.concurrency))

        async def run_check(port: int) -> tuple[int, dict[str, str | int] | None]:
            row = await self._check_port(host, port, semaphore)
            return port, row

        tasks = [asyncio.create_task(run_check(port)) for port in candidate_ports]
        for task in asyncio.as_completed(tasks):
            port, row = await task
            if row is not None:
                open_ports.append(row)
            completed += 1
            if progress_callback:
                await maybe_await(progress_callback(completed, len(candidate_ports), port, row))
        findings = [self._build_finding(host, row) for row in open_ports]
        return findings, open_ports

    async def _check_port(self, host: str, port: int, semaphore: asyncio.Semaphore) -> dict[str, str | int] | None:
        async with semaphore:
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=self.timeout)
            except Exception:
                return None
            try:
                metadata = COMMON_PORTS.get(port) or IANA_TCP_PORT_METADATA.get(port) or {}
                service = metadata.get("service", "unknown")
                banner = await self._banner(reader, writer, host, port)
                row: dict[str, str | int] = {"port": port, "service": service}
                description = metadata.get("description")
                if description:
                    row["description"] = description
                if banner:
                    row["banner"] = banner
                return row
            finally:
                writer.close()
                await writer.wait_closed()

    async def _banner(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, port: int) -> str:
        try:
            if port in {80, 8000, 8080}:
                writer.write(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii", "ignore"))
                await writer.drain()
            elif port in {443, 8443}:
                return "tls-service-open"
            else:
                writer.write(b"\r\n")
                await writer.drain()
            raw = await asyncio.wait_for(reader.read(256), timeout=self.timeout)
            return raw.decode("utf-8", "ignore").replace("\r", " ").replace("\n", " ").strip()[:160]
        except Exception:
            return ""

    def _build_finding(self, host: str, row: dict[str, str | int]) -> Finding:
        port = int(row["port"])
        metadata = COMMON_PORTS.get(port) or IANA_TCP_PORT_METADATA.get(port) or {}
        service = str(row.get("service") or metadata.get("service", "unknown"))
        severity = COMMON_PORTS.get(port, {}).get("severity", "low")
        description = str(row.get("description") or metadata.get("description") or "").strip()
        notes = [f"TCP connection to {host}:{port} completed successfully.", f"Classified service: {service}"]
        if description:
            notes.append(f"IANA service description: {description}")
        banner = str(row.get("banner") or "")
        if banner:
            notes.append(f"Banner excerpt: {banner}")
        return build_finding(
            category="port-exposure",
            title=f"Open Port Exposure: {port}/{service}",
            severity=severity,
            confidence="confirmed",
            url=f"tcp://{host}:{port}",
            description=f"The target host accepted a TCP connection on port {port}, indicating an exposed {service} service.",
            remediation="Limit externally reachable services to those required for the application, bind internal services to private interfaces, and enforce host-based network filtering.",
            evidence=Evidence(
                request_method="TCP",
                url=f"tcp://{host}:{port}",
                payload="tcp-connect-probe",
                status_code=None,
                response_time_ms=None,
                response_excerpt=banner or None,
                notes=notes,
            ),
            tags=["active", "network", "port", service],
        )


def resolve_ports(*, ports: list[int] | None = None, profile: str = "enterprise-likely") -> list[int]:
    if ports:
        return _dedupe_ports(ports)
    selected = PORT_PROFILES.get(str(profile or "enterprise-likely").lower(), PORT_PROFILES["enterprise-likely"])
    return list(selected)


def _dedupe_ports(ports: list[int]) -> list[int]:
    clean: list[int] = []
    for port in ports:
        try:
            value = int(port)
        except Exception:
            continue
        if 1 <= value <= 65535 and value not in clean:
            clean.append(value)
    return clean


async def maybe_await(result):
    if asyncio.iscoroutine(result):
        await result

