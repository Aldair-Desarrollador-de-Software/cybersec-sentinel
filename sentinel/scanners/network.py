"""Escáner de puertos TCP y verificación de exposición de servicios."""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import List, Optional


COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5672: "AMQP",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

# Puertos considerados de alto riesgo si están expuestos públicamente
HIGH_RISK_PORTS = {21, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 27017}


@dataclass
class PortFinding:
    port: int
    service: str
    state: str
    banner: str = ""
    risk: str = "info"

    def to_dict(self) -> dict:
        return {
            "port": self.port,
            "service": self.service,
            "state": self.state,
            "banner": self.banner,
            "risk": self.risk,
        }


@dataclass
class ScanResult:
    target: str
    findings: List[PortFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def open_ports(self) -> List[PortFinding]:
        return [f for f in self.findings if f.state == "open"]

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "open_ports": [f.to_dict() for f in self.open_ports],
            "total_scanned": len(self.findings),
            "errors": self.errors,
        }


class PortScanner:
    """Escáner TCP simple para evaluación de superficie de ataque."""

    def __init__(self, timeout: float = 0.8, workers: int = 100):
        self.timeout = timeout
        self.workers = workers

    def _grab_banner(self, sock: socket.socket) -> str:
        try:
            sock.settimeout(0.5)
            data = sock.recv(128)
            return data.decode("utf-8", errors="ignore").strip().replace("\n", " ")[:120]
        except Exception:
            return ""

    def scan_port(self, host: str, port: int) -> PortFinding:
        service = COMMON_PORTS.get(port, "unknown")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            result = sock.connect_ex((host, port))
            if result == 0:
                banner = self._grab_banner(sock)
                risk = "high" if port in HIGH_RISK_PORTS else "medium" if port not in (80, 443, 8443) else "info"
                return PortFinding(port=port, service=service, state="open", banner=banner, risk=risk)
            return PortFinding(port=port, service=service, state="closed")
        except socket.gaierror:
            return PortFinding(port=port, service=service, state="error", risk="info")
        except Exception:
            return PortFinding(port=port, service=service, state="filtered")
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def scan(self, host: str, ports: Optional[List[int]] = None) -> ScanResult:
        ports = ports or sorted(COMMON_PORTS.keys())
        result = ScanResult(target=host)

        # Resolve first to fail fast on bad host
        try:
            socket.gethostbyname(host)
        except socket.gaierror as e:
            result.errors.append(f"No se pudo resolver el host '{host}': {e}")
            return result

        with ThreadPoolExecutor(max_workers=min(self.workers, max(1, len(ports)))) as ex:
            futures = {ex.submit(self.scan_port, host, p): p for p in ports}
            for fut in as_completed(futures):
                try:
                    result.findings.append(fut.result())
                except Exception as e:
                    result.errors.append(f"Error escaneando puerto {futures[fut]}: {e}")

        result.findings.sort(key=lambda f: f.port)
        return result
