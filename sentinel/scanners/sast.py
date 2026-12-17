"""Escáner SAST simple: detecta patrones inseguros en código fuente."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import List, Dict, Iterable


@dataclass
class CodeFinding:
    file: str
    line: int
    severity: str
    rule: str
    message: str
    snippet: str

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "line": self.line,
            "severity": self.severity,
            "rule": self.rule,
            "message": self.message,
            "snippet": self.snippet,
        }


@dataclass
class SastResult:
    scanned_files: int = 0
    findings: List[CodeFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def summary(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "scanned_files": self.scanned_files,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }


# (regex, severity, rule_id, message)
RULES: List[tuple] = [
    (r"\b(eval|exec)\s*\(", "critical", "DANGEROUS_EVAL",
     "Uso de eval/exec permite ejecución de código arbitrario."),
    (r"\bsubprocess\.(call|run|Popen)\s*\(.*shell\s*=\s*True", "high", "SHELL_INJECTION",
     "subprocess con shell=True facilita inyección de comandos."),
    (r"\bos\.system\s*\(", "high", "OS_SYSTEM",
     "os.system ejecuta comandos en shell; preferir subprocess con lista de args."),
    (r"\bpickle\.loads?\s*\(", "high", "INSECURE_DESERIALIZATION",
     "pickle deserializa datos no confiables y puede ejecutar código."),
    (r"\byaml\.load\s*\([^)]*\)", "high", "YAML_UNSAFE_LOAD",
     "yaml.load sin SafeLoader puede ejecutar objetos arbitrarios."),
    (r"(password|passwd|pwd|secret|api[_-]?key|token)\s*=\s*['\"][^'\"]{4,}['\"]", "high", "HARDCODED_SECRET",
     "Posible secreto/contraseña hardcodeada en código."),
    (r"AKIA[0-9A-Z]{16}", "critical", "AWS_ACCESS_KEY",
     "Posible AWS Access Key ID hardcodeada."),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "critical", "PRIVATE_KEY",
     "Clave privada embebida en el código."),
    (r"(?i)(select|insert|update|delete).*(\+|%s|%d|f['\"]|\{).*(from|where|into|set)", "high", "SQL_INJECTION",
     "Posible construcción de SQL por concatenación/formato."),
    (r"\bmd5\s*\(|\bsha1\s*\(", "medium", "WEAK_HASH",
     "Uso de hash débil (MD5/SHA1). Preferir SHA-256 o bcrypt/argon2 para contraseñas."),
    (r"verify\s*=\s*False", "high", "TLS_VERIFY_DISABLED",
     "Verificación TLS deshabilitada (verify=False)."),
    (r"DEBUG\s*=\s*True", "medium", "DEBUG_ENABLED",
     "Modo debug habilitado; puede exponer información sensible."),
    (r"\bCORS_ALLOW_ALL_ORIGINS\s*=\s*True|Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*['\"]", "medium", "CORS_WILDCARD",
     "CORS permisivo con '*'."),
    (r"0\.0\.0\.0", "low", "BIND_ALL_INTERFACES",
     "Servicio enlazado a 0.0.0.0; verificar exposición."),
    (r"(?i)TODO:? *(fix|remove)? *security", "low", "SECURITY_TODO",
     "TODO de seguridad pendiente en el código."),
]

SUPPORTED_EXT = {".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".cs", ".yaml", ".yml", ".json", ".env", ".conf", ".sh"}
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".idea"}


class SecureCodeScanner:
    """Analiza archivos de código en busca de patrones inseguros."""

    def __init__(self, extra_rules: List[tuple] | None = None):
        self.rules = list(RULES) + (extra_rules or [])
        self._compiled = [(re.compile(p, re.IGNORECASE), sev, rid, msg) for p, sev, rid, msg in self.rules]

    def _iter_files(self, path: str) -> Iterable[str]:
        if os.path.isfile(path):
            yield path
            return
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in files:
                ext = os.path.splitext(name)[1].lower()
                if ext in SUPPORTED_EXT or name.startswith(".env"):
                    yield os.path.join(root, name)

    def scan_file(self, filepath: str) -> List[CodeFinding]:
        findings: List[CodeFinding] = []
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                for lineno, line in enumerate(f, start=1):
                    text = line.rstrip("\n\r")
                    # skip long minified lines
                    if len(text) > 500:
                        continue
                    for pattern, sev, rid, msg in self._compiled:
                        if pattern.search(text):
                            snippet = text.strip()[:160]
                            # Avoid flagging obvious env var lookups as hardcoded secrets
                            if rid == "HARDCODED_SECRET":
                                if any(x in text for x in ("os.environ", "getenv", "process.env", "ENV[", "<%=")):
                                    continue
                                if re.search(r"=\s*['\"](changeme|password|xxx|TODO|example|\*+)['\"]", text, re.IGNORECASE):
                                    pass  # still flag placeholder defaults
                            findings.append(CodeFinding(
                                file=filepath,
                                line=lineno,
                                severity=sev,
                                rule=rid,
                                message=msg,
                                snippet=snippet,
                            ))
        except Exception:
            # unreadable file; ignore
            return []
        return findings

    def scan(self, path: str) -> SastResult:
        result = SastResult()
        if not os.path.exists(path):
            result.errors.append(f"La ruta no existe: {path}")
            return result
        for filepath in self._iter_files(path):
            result.scanned_files += 1
            result.findings.extend(self.scan_file(filepath))

        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        result.findings.sort(key=lambda f: (order.get(f.severity, 9), f.file, f.line))
        return result
