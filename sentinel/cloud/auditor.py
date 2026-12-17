"""Auditor de configuraciones cloud (AWS / Azure / GCP) basado en reglas."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class CloudFinding:
    provider: str  # aws/azure/gcp/general
    severity: str
    rule: str
    resource: str
    message: str
    recommendation: str

    def to_dict(self) -> dict:
        return {
            "provider": self.provider,
            "severity": self.severity,
            "rule": self.rule,
            "resource": self.resource,
            "message": self.message,
            "recommendation": self.recommendation,
        }


@dataclass
class CloudAuditResult:
    source: str
    provider_hint: str = "general"
    findings: List[CloudFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    checks_run: int = 0

    def summary(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "provider_hint": self.provider_hint,
            "checks_run": self.checks_run,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }


def _walk(obj: Any, prefix: str = ""):
    """Yield (path, value) for all scalar leaves in a nested structure."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            yield from _walk(v, path)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk(v, f"{prefix}[{i}]")
    else:
        yield prefix, obj


def _get_str(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


class CloudAuditor:
    """Audita configuraciones cloud contra buenas prácticas básicas."""

    def detect_provider(self, data: Any, text: str = "") -> str:
        blob = (text or "").lower()
        try:
            blob += " " + json.dumps(data).lower()
        except Exception:
            pass
        scores = {"aws": 0, "azure": 0, "gcp": 0}
        aws_markers = ["aws", "s3", "ec2", "iam", "cloudtrail", "securitygroup", "arn:aws"]
        azure_markers = ["azure", "microsoft.", "subscription", "resourcegroup", "storageaccount", "nsg"]
        gcp_markers = ["gcp", "google", "gcloud", "project_id", "compute.googleapis", "bigquery", "gke"]
        for m in aws_markers:
            if m in blob:
                scores["aws"] += 1
        for m in azure_markers:
            if m in blob:
                scores["azure"] += 1
        for m in gcp_markers:
            if m in blob:
                scores["gcp"] += 1
        best = max(scores, key=lambda k: scores[k])
        return best if scores[best] > 0 else "general"

    def _add(self, result: CloudAuditResult, provider: str, severity: str, rule: str,
             resource: str, message: str, recommendation: str):
        result.findings.append(CloudFinding(provider, severity, rule, resource, message, recommendation))

    def audit_data(self, data: Any, source: str = "<memory>", provider_hint: Optional[str] = None) -> CloudAuditResult:
        result = CloudAuditResult(source=source)
        result.provider_hint = provider_hint or self.detect_provider(data)
        provider = result.provider_hint

        leaves = list(_walk(data))
        lower_map = {p.lower(): v for p, v in leaves}

        def has_key_containing(*parts: str) -> List[tuple]:
            hits = []
            for path, val in leaves:
                lp = path.lower()
                if all(p in lp for p in parts):
                    hits.append((path, val))
            return hits

        # --- General / cross-cloud checks ---
        result.checks_run += 1
        # Public access flags
        for path, val in leaves:
            lp = path.lower()
            sv = _get_str(val).lower().strip()
            if any(k in lp for k in ["publicly_accessible", "publicaccess", "public_access", "allowpublic"]):
                result.checks_run += 1
                if sv in ("true", "1", "yes", "enabled", "allow", "*", "all"):
                    self._add(result, provider, "high", "PUBLIC_ACCESS",
                              path, f"Recurso potencialmente público: {path}={val}",
                              "Restringir acceso público salvo justificación de negocio.")

            if lp.endswith("acl") or ".acl" in lp or lp == "acl":
                result.checks_run += 1
                if sv in ("public-read", "public-read-write", "authenticated-read"):
                    self._add(result, provider, "high", "PUBLIC_ACL",
                              path, f"ACL permisiva: {val}",
                              "Usar ACL privada y políticas de acceso de mínimo privilegio.")

        # Encryption
        result.checks_run += 1
        for path, val in leaves:
            lp = path.lower()
            sv = _get_str(val).lower().strip()
            if "encrypt" in lp:
                if sv in ("false", "0", "no", "disabled", "none"):
                    self._add(result, provider, "high", "ENCRYPTION_DISABLED",
                              path, f"Cifrado deshabilitado: {path}={val}",
                              "Habilitar cifrado en reposo (at-rest) para el recurso.")

        # Logging / monitoring
        result.checks_run += 1
        for path, val in leaves:
            lp = path.lower()
            sv = _get_str(val).lower().strip()
            if any(k in lp for k in ["logging", "enablelogging", "auditlog", "cloudtrail", "flowlogs"]):
                if sv in ("false", "0", "no", "disabled"):
                    self._add(result, provider, "medium", "LOGGING_DISABLED",
                              path, f"Registro/auditoría deshabilitado: {path}={val}",
                              "Habilitar logs de auditoría y monitoreo.")

        # MFA
        for path, val in leaves:
            lp = path.lower()
            sv = _get_str(val).lower().strip()
            if "mfa" in lp and sv in ("false", "0", "no", "disabled"):
                self._add(result, provider, "high", "MFA_DISABLED",
                          path, f"MFA deshabilitado: {path}={val}",
                          "Habilitar MFA para cuentas privilegiadas y accesos sensibles.")

        # Wildcard permissions
        for path, val in leaves:
            lp = path.lower()
            sv = _get_str(val).strip()
            if any(k in lp for k in ["action", "permission", "role", "policy", "principal"]):
                if sv == "*" or sv == "*:*":
                    self._add(result, provider, "critical", "WILDCARD_PERMISSION",
                              path, f"Permiso comodín '*': {path}",
                              "Aplicar principio de mínimo privilegio; evitar comodines.")

        # Open ingress 0.0.0.0/0
        for path, val in leaves:
            sv = _get_str(val).strip()
            if sv in ("0.0.0.0/0", "::/0"):
                self._add(result, provider, "high", "OPEN_INGRESS",
                          path, f"Rango abierto a Internet: {sv}",
                          "Restringir CIDR a rangos necesarios; usar bastion/VPN.")

        # Insecure ports in config
        for path, val in leaves:
            lp = path.lower()
            if "port" in lp:
                try:
                    port = int(str(val).strip())
                    if port in (22, 3389, 3306, 5432, 6379, 27017):
                        # only flag if appears near ingress/public context (heuristic)
                        if any(x in lp for x in ["ingress", "inbound", "from", "to", "source", "public"]):
                            self._add(result, provider, "medium", "SENSITIVE_PORT_EXPOSED",
                                      path, f"Puerto sensible expuesto en regla: {port}",
                                      "Limitar acceso al puerto a redes confiables.")
                except Exception:
                    pass

        # Hardcoded secrets in config
        secret_re = re.compile(r"(password|secret|api_?key|access_?key|token|client_?secret)", re.IGNORECASE)
        for path, val in leaves:
            if secret_re.search(path):
                sv = _get_str(val)
                if sv and len(sv) >= 4 and not sv.lower().startswith("${") and not sv.lower().startswith("{{"):
                    if not any(x in sv.lower() for x in ["changeme", "example", "dummy", "placeholder", "<", ">"]):
                        # Avoid flagging references
                        if not re.search(r"^(arn:|ref:|/|projects/|subscriptions/)", sv, re.IGNORECASE):
                            self._add(result, provider, "high", "SECRET_IN_CONFIG",
                                      path, f"Posible secreto en configuración: {path}",
                                      "Usar gestor de secretos (AWS Secrets Manager / Azure Key Vault / GCP Secret Manager).")

        # --- Provider-specific hints ---
        if provider == "aws":
            self._audit_aws(leaves, result)
        elif provider == "azure":
            self._audit_azure(leaves, result)
        elif provider == "gcp":
            self._audit_gcp(leaves, result)

        # De-duplicate
        seen = set()
        uniq = []
        for f in result.findings:
            key = (f.rule, f.resource, f.message)
            if key not in seen:
                seen.add(key)
                uniq.append(f)
        result.findings = uniq

        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        result.findings.sort(key=lambda f: (order.get(f.severity, 9), f.rule))
        return result

    def _audit_aws(self, leaves: list, result: CloudAuditResult):
        for path, val in leaves:
            lp = path.lower()
            sv = _get_str(val).lower()
            if "versioning" in lp and sv in ("false", "disabled", "suspended"):
                self._add(result, "aws", "medium", "S3_VERSIONING_OFF",
                          path, "Versionamiento S3 deshabilitado.",
                          "Habilitar versionamiento en buckets S3 críticos.")
            if "cloudtrail" in lp and "multiregion" in lp and sv in ("false", "no"):
                self._add(result, "aws", "medium", "CLOUDTRAIL_SINGLE_REGION",
                          path, "CloudTrail no es multi-región.",
                          "Habilitar CloudTrail multi-región.")
            if "ssealgorithm" in lp and sv in ("none", ""):
                self._add(result, "aws", "high", "S3_NO_SSE",
                          path, "Bucket S3 sin algoritmo de cifrado SSE.",
                          "Configurar SSE-S3 o SSE-KMS.")

    def _audit_azure(self, leaves: list, result: CloudAuditResult):
        for path, val in leaves:
            lp = path.lower()
            sv = _get_str(val).lower()
            if "securetransferrequired" in lp and sv in ("false", "no"):
                self._add(result, "azure", "high", "AZURE_INSECURE_TRANSFER",
                          path, "Storage Account permite transferencia no segura.",
                          "Habilitar 'Secure transfer required'.")
            if "httpsonly" in lp and sv in ("false", "no"):
                self._add(result, "azure", "high", "AZURE_HTTP_ALLOWED",
                          path, "App/servicio permite HTTP.",
                          "Forzar HTTPS only.")
            if "minimaltlsversion" in lp and sv in ("tls1_0", "tls1_1", "1.0", "1.1"):
                self._add(result, "azure", "high", "AZURE_WEAK_TLS",
                          path, f"TLS mínimo débil: {val}",
                          "Configurar TLS mínimo 1.2.")

    def _audit_gcp(self, leaves: list, result: CloudAuditResult):
        for path, val in leaves:
            lp = path.lower()
            sv = _get_str(val).lower()
            if "uniformbucketlevelaccess" in lp and sv in ("false", "no", "disabled"):
                self._add(result, "gcp", "medium", "GCP_NO_UNIFORM_BUCKET_ACCESS",
                          path, "Bucket sin Uniform Bucket-Level Access.",
                          "Habilitar uniform bucket-level access.")
            if "enableprivatenodes" in lp and sv in ("false", "no"):
                self._add(result, "gcp", "medium", "GKE_GKE_PUBLIC_NODES",
                          path, "Clúster GKE con nodos públicos.",
                          "Habilitar private nodes en GKE.")
            if "shieldedinstance" in lp and sv in ("false", "no"):
                self._add(result, "gcp", "low", "GCP_NO_SHIELDED_VM",
                          path, "VM sin Shielded Instance.",
                          "Habilitar Shielded VM.")

    def _load_file(self, path: str) -> Any:
        # utf-8-sig strips BOM if present (common on Windows/PowerShell files)
        with open(path, "r", encoding="utf-8-sig", errors="ignore") as f:
            text = f.read()
        # try JSON
        try:
            return json.loads(text)
        except Exception:
            pass
        # try very simple YAML-ish key: value parser for basic cases
        data: Dict[str, Any] = {}
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"^([A-Za-z0-9_.\-]+)\s*[:=]\s*(.+)$", line)
            if m:
                k, v = m.group(1), m.group(2).strip().strip('"').strip("'")
                if v.lower() in ("true", "false"):
                    data[k] = v.lower() == "true"
                else:
                    try:
                        data[k] = int(v)
                    except ValueError:
                        data[k] = v
        if data:
            return data
        # fallback: return raw text wrapper
        return {"_raw": text}

    def audit_file(self, path: str, provider_hint: Optional[str] = None) -> CloudAuditResult:
        if not os.path.exists(path):
            r = CloudAuditResult(source=path)
            r.errors.append(f"Archivo no encontrado: {path}")
            return r
        try:
            data = self._load_file(path)
        except Exception as e:
            r = CloudAuditResult(source=path)
            r.errors.append(f"No se pudo leer {path}: {e}")
            return r
        result = self.audit_data(data, source=path, provider_hint=provider_hint)

        # Also run raw-text heuristics for secrets/0.0.0.0 when JSON parse lost structure
        try:
            with open(path, "r", encoding="utf-8-sig", errors="ignore") as f:
                raw = f.read()
            if "0.0.0.0/0" in raw and not any(f.rule == "OPEN_INGRESS" for f in result.findings):
                self._add(result, result.provider_hint, "high", "OPEN_INGRESS",
                          path, "Se encontró '0.0.0.0/0' en el archivo.", "Restringir CIDR.")
            if re.search(r"AKIA[0-9A-Z]{16}", raw):
                self._add(result, "aws", "critical", "AWS_ACCESS_KEY",
                          path, "Posible AWS Access Key ID en archivo.", "Rotar clave y usar IAM roles/Secrets Manager.")
        except Exception:
            pass
        return result

    def audit_path(self, path: str, provider_hint: Optional[str] = None) -> CloudAuditResult:
        """Audita un archivo o todos los archivos de config en una carpeta."""
        if os.path.isfile(path):
            return self.audit_file(path, provider_hint)
        aggregate = CloudAuditResult(source=path, provider_hint=provider_hint or "general")
        if not os.path.isdir(path):
            aggregate.errors.append(f"Ruta no encontrada: {path}")
            return aggregate
        exts = {".json", ".yaml", ".yml", ".tf", ".tfvars", ".env", ".conf", ".ini", ".toml"}
        count = 0
        for root, _, files in os.walk(path):
            for name in files:
                if os.path.splitext(name)[1].lower() in exts or name.startswith(".env"):
                    count += 1
                    r = self.audit_file(os.path.join(root, name), provider_hint)
                    aggregate.findings.extend(r.findings)
                    aggregate.errors.extend(r.errors)
                    aggregate.checks_run += r.checks_run
        if count == 0:
            aggregate.errors.append("No se encontraron archivos de configuración cloud en la ruta.")
        # dedupe
        seen = set()
        uniq = []
        for f in aggregate.findings:
            key = (f.rule, f.resource, f.message)
            if key not in seen:
                seen.add(key)
                uniq.append(f)
        aggregate.findings = uniq
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        aggregate.findings.sort(key=lambda f: (order.get(f.severity, 9), f.rule))
        return aggregate
