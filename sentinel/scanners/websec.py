"""Escáner pasivo de seguridad web: headers, TLS y configuración básica."""
from __future__ import annotations

import ssl
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError


SECURITY_HEADERS = {
    "strict-transport-security": {
        "name": "Strict-Transport-Security",
        "desc": "Fuerza HTTPS (HSTS). Previene downgrade attacks.",
        "severity": "high",
    },
    "content-security-policy": {
        "name": "Content-Security-Policy",
        "desc": "Mitiga XSS e inyección de contenido.",
        "severity": "high",
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "desc": "Previene MIME sniffing (usar 'nosniff').",
        "severity": "medium",
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "desc": "Mitiga clickjacking.",
        "severity": "medium",
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "desc": "Controla fuga de información en Referer.",
        "severity": "low",
    },
    "permissions-policy": {
        "name": "Permissions-Policy",
        "desc": "Restringe APIs del navegador (cámara, geo, etc.).",
        "severity": "low",
    },
    "x-xss-protection": {
        "name": "X-XSS-Protection",
        "desc": "Protección XSS legacy (complementaria).",
        "severity": "low",
    },
}

INSECURE_HEADERS = ["server", "x-powered-by", "x-aspnet-version"]


@dataclass
class Finding:
    category: str
    severity: str  # critical/high/medium/low/info
    title: str
    detail: str
    recommendation: str = ""

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "recommendation": self.recommendation,
        }


@dataclass
class WebScanResult:
    url: str
    status_code: Optional[int] = None
    headers: Dict[str, str] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    tls: Dict[str, object] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "status_code": self.status_code,
            "tls": self.tls,
            "findings": [f.to_dict() for f in self.findings],
            "summary": self.summary(),
            "errors": self.errors,
        }

    def summary(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


class WebSecurityScanner:
    """Escaneo pasivo de configuración de seguridad web."""

    def __init__(self, timeout: float = 8.0, user_agent: str = "CyberSec-Sentinel/1.0"):
        self.timeout = timeout
        self.user_agent = user_agent

    def _normalize_url(self, url: str) -> str:
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        return url

    def _fetch(self, url: str):
        req = Request(url, headers={"User-Agent": self.user_agent})
        ctx = ssl.create_default_context()
        return urlopen(req, timeout=self.timeout, context=ctx)

    def _check_tls(self, hostname: str, port: int = 443) -> Dict[str, object]:
        info: Dict[str, object] = {"enabled": False}
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    info["enabled"] = True
                    info["protocol"] = ssock.version()
                    subject = {}
                    for item in cert.get("subject", []):
                        for k, v in item:
                            subject[k] = v
                    issuer = {}
                    for item in cert.get("issuer", []):
                        for k, v in item:
                            issuer[k] = v
                    info["subject"] = subject.get("commonName", "")
                    info["issuer"] = issuer.get("organizationName", issuer.get("commonName", ""))
                    not_after = cert.get("notAfter")
                    if not_after:
                        # Format: 'Jun  1 12:00:00 2026 GMT'
                        exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        info["expires"] = exp.isoformat()
                        days_left = (exp - datetime.now(timezone.utc)).days
                        info["days_left"] = days_left
                        info["expired"] = days_left < 0
                    san = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
                    info["san_count"] = len(san)
        except Exception as e:
            info["error"] = str(e)
        return info

    def _check_headers(self, headers: Dict[str, str], result: WebScanResult) -> None:
        lower = {k.lower(): v for k, v in headers.items()}

        for key, meta in SECURITY_HEADERS.items():
            if key not in lower:
                result.findings.append(Finding(
                    category="headers",
                    severity=meta["severity"],
                    title=f"Header faltante: {meta['name']}",
                    detail=meta["desc"],
                    recommendation=f"Agregar el header {meta['name']} en la respuesta del servidor.",
                ))
            else:
                result.findings.append(Finding(
                    category="headers",
                    severity="info",
                    title=f"Header presente: {meta['name']}",
                    detail=f"Valor: {lower[key][:120]}",
                ))

        for h in INSECURE_HEADERS:
            if h in lower:
                result.findings.append(Finding(
                    category="headers",
                    severity="low",
                    title=f"Header informativo expuesto: {h}",
                    detail=f"Valor: {lower[h][:120]}",
                    recommendation=f"Remover o minimizar el header '{h}' para reducir fingerprinting.",
                ))

        # Cookie flags
        cookies = []
        # urllib folds multiple Set-Cookie oddly; also check get_all
        raw_cookie = headers.get("Set-Cookie") or headers.get("set-cookie")
        if raw_cookie:
            cookies = [raw_cookie]
        for c in cookies:
            lc = c.lower()
            if "secure" not in lc:
                result.findings.append(Finding(
                    category="cookies",
                    severity="medium",
                    title="Cookie sin flag Secure",
                    detail=c[:120],
                    recommendation="Agregar flag Secure a las cookies.",
                ))
            if "httponly" not in lc:
                result.findings.append(Finding(
                    category="cookies",
                    severity="medium",
                    title="Cookie sin flag HttpOnly",
                    detail=c[:120],
                    recommendation="Agregar flag HttpOnly para mitigar robo por XSS.",
                ))
            if "samesite" not in lc:
                result.findings.append(Finding(
                    category="cookies",
                    severity="low",
                    title="Cookie sin atributo SameSite",
                    detail=c[:120],
                    recommendation="Definir SameSite=Lax o Strict según el caso.",
                ))

    def _check_tls_findings(self, tls: Dict[str, object], result: WebScanResult) -> None:
        if not tls.get("enabled"):
            err = tls.get("error", "desconocido")
            result.findings.append(Finding(
                category="tls",
                severity="high",
                title="No se pudo establecer TLS",
                detail=str(err),
                recommendation="Verificar certificado y configuración TLS del servidor.",
            ))
            return

        proto = str(tls.get("protocol", ""))
        if proto in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
            result.findings.append(Finding(
                category="tls",
                severity="critical",
                title=f"Protocolo TLS obsoleto: {proto}",
                detail="Protocolos antiguos son vulnerables (POODLE, BEAST, etc.).",
                recommendation="Deshabilitar TLS < 1.2 y usar TLS 1.2/1.3.",
            ))
        else:
            result.findings.append(Finding(
                category="tls",
                severity="info",
                title=f"Protocolo TLS: {proto}",
                detail="Versión de protocolo negociada.",
            ))

        days_left = tls.get("days_left")
        if isinstance(days_left, int):
            if days_left < 0:
                result.findings.append(Finding(
                    category="tls",
                    severity="critical",
                    title="Certificado TLS expirado",
                    detail=f"Expiró hace {abs(days_left)} días ({tls.get('expires')}).",
                    recommendation="Renovar el certificado inmediatamente.",
                ))
            elif days_left <= 30:
                result.findings.append(Finding(
                    category="tls",
                    severity="medium",
                    title="Certificado TLS por expirar",
                    detail=f"Expira en {days_left} días ({tls.get('expires')}).",
                    recommendation="Planear renovación del certificado.",
                ))
            else:
                result.findings.append(Finding(
                    category="tls",
                    severity="info",
                    title="Certificado TLS vigente",
                    detail=f"Expira en {days_left} días. Emisor: {tls.get('issuer')}.",
                ))

    def scan(self, url: str) -> WebScanResult:
        url = self._normalize_url(url)
        result = WebScanResult(url=url)
        parsed = urlparse(url)
        hostname = parsed.hostname or ""

        # TLS check (only for https)
        if parsed.scheme == "https" and hostname:
            port = parsed.port or 443
            result.tls = self._check_tls(hostname, port)
            self._check_tls_findings(result.tls, result)
        elif parsed.scheme == "http":
            result.findings.append(Finding(
                category="transport",
                severity="high",
                title="Sitio sin HTTPS",
                detail="La URL usa HTTP sin cifrado.",
                recommendation="Forzar HTTPS y habilitar HSTS.",
            ))

        # HTTP headers
        try:
            resp = self._fetch(url)
            result.status_code = getattr(resp, "status", 200)
            result.headers = dict(resp.headers.items())
            self._check_headers(result.headers, result)
            resp.close()
        except HTTPError as e:
            result.status_code = e.code
            result.headers = dict(e.headers.items()) if e.headers else {}
            self._check_headers(result.headers, result)
            result.errors.append(f"Respuesta HTTP {e.code}: {e.reason}")
        except URLError as e:
            result.errors.append(f"No se pudo conectar a {url}: {e.reason}")
        except Exception as e:
            result.errors.append(f"Error al escanear {url}: {e}")

        # Sort: critical first
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        result.findings.sort(key=lambda f: (order.get(f.severity, 9), f.category))
        return result
