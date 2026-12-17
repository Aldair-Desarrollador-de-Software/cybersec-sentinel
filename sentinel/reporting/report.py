"""Generador de reportes en consola, JSON y HTML."""
from __future__ import annotations

import html
import json
from datetime import datetime
from typing import Any, Dict, List


SEVERITY_COLORS = {
    "critical": "#b91c1c",
    "high": "#dc2626",
    "medium": "#d97706",
    "low": "#2563eb",
    "info": "#6b7280",
}

SEVERITY_LABELS = {
    "critical": "CRÍTICO",
    "high": "ALTO",
    "medium": "MEDIO",
    "low": "BAJO",
    "info": "INFO",
}


def _sev_badge(sev: str) -> str:
    label = SEVERITY_LABELS.get(sev, sev.upper())
    return f"[{label}]"


class ReportBuilder:
    def __init__(self, title: str = "CyberSec Sentinel - Reporte de Evaluación"):
        self.title = title
        self.generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.sections: List[Dict[str, Any]] = []

    def add_section(self, name: str, data: Dict[str, Any]) -> None:
        self.sections.append({"name": name, "data": data})

    def to_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "generated_at": self.generated_at,
            "sections": self.sections,
        }

    # ---------------- Console ----------------
    def render_console(self) -> str:
        lines: List[str] = []
        lines.append("=" * 72)
        lines.append(self.title)
        lines.append(f"Generado: {self.generated_at}")
        lines.append("=" * 72)

        for sec in self.sections:
            lines.append("")
            lines.append(f"## {sec['name']}")
            lines.append("-" * 72)
            data = sec["data"]
            lines.extend(self._render_console_data(data, indent=0))

        lines.append("")
        lines.append("=" * 72)
        lines.append("Fin del reporte - CyberSec Sentinel")
        return "\n".join(lines)

    def _render_console_data(self, data: Any, indent: int = 0) -> List[str]:
        pad = "  " * indent
        lines: List[str] = []
        if isinstance(data, dict):
            # Special handling for common shapes
            if "summary" in data and isinstance(data["summary"], dict):
                lines.append(f"{pad}Resumen:")
                for k, v in data["summary"].items():
                    lines.append(f"{pad}  - {k}: {v}")
            for k, v in data.items():
                if k == "summary":
                    continue
                if k == "findings" and isinstance(v, list):
                    lines.append(f"{pad}Hallazgos ({len(v)}):")
                    for i, f in enumerate(v, 1):
                        if isinstance(f, dict):
                            sev = f.get("severity", "info")
                            title = f.get("title") or f.get("rule") or f.get("message") or "Hallazgo"
                            lines.append(f"{pad}  {i}. {_sev_badge(sev)} {title}")
                            detail = f.get("detail") or f.get("message")
                            if detail and detail != title:
                                lines.append(f"{pad}     Detalle: {detail}")
                            rec = f.get("recommendation")
                            if rec:
                                lines.append(f"{pad}     Recomendación: {rec}")
                            extra = {kk: vv for kk, vv in f.items() if kk not in {"severity", "title", "rule", "message", "detail", "recommendation"}}
                            if extra:
                                lines.append(f"{pad}     Datos: {self._short(extra)}")
                        else:
                            lines.append(f"{pad}  - {f}")
                elif k == "open_ports" and isinstance(v, list):
                    lines.append(f"{pad}Puertos abiertos ({len(v)}):")
                    for p in v:
                        if isinstance(p, dict):
                            lines.append(f"{pad}  - {p.get('port')}/tcp {p.get('service')} [{p.get('risk','')}] {p.get('banner','')}".rstrip())
                        else:
                            lines.append(f"{pad}  - {p}")
                elif isinstance(v, (dict, list)):
                    lines.append(f"{pad}{k}:")
                    lines.extend(self._render_console_data(v, indent + 1))
                else:
                    lines.append(f"{pad}{k}: {v}")
        elif isinstance(data, list):
            for item in data:
                if isinstance(item, (dict, list)):
                    lines.extend(self._render_console_data(item, indent))
                else:
                    lines.append(f"{pad}- {item}")
        else:
            lines.append(f"{pad}{data}")
        return lines

    def _short(self, obj: dict) -> str:
        try:
            s = json.dumps(obj, ensure_ascii=False)
            return s if len(s) <= 200 else s[:197] + "..."
        except Exception:
            return str(obj)[:200]

    # ---------------- JSON ----------------
    def render_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)

    # ---------------- HTML ----------------
    def render_html(self) -> str:
        sections_html = []
        for sec in self.sections:
            sections_html.append(f"<section class='card'><h2>{html.escape(sec['name'])}</h2>{self._html_data(sec['data'])}</section>")

        return f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(self.title)}</title>
<style>
  :root {{ --bg:#0f172a; --card:#111827; --muted:#94a3b8; --text:#e5e7eb; --accent:#22c55e; --border:#1f2937; }}
  body {{ font-family: Segoe UI, Arial, sans-serif; background: #0b1220; color: var(--text); margin:0; padding:24px; }}
  .wrap {{ max-width: 1100px; margin: 0 auto; }}
  h1 {{ margin: 0 0 4px 0; font-size: 28px; }}
  .meta {{ color: var(--muted); margin-bottom: 20px; }}
  .card {{ background: #121a2b; border: 1px solid #24324a; border-radius: 10px; padding: 18px; margin-bottom: 16px; }}
  h2 {{ margin-top: 0; color: #93c5fd; font-size: 20px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 14px; }}
  th, td {{ border-bottom: 1px solid #24324a; padding: 8px; text-align: left; vertical-align: top; }}
  th {{ color: #bfdbfe; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 700; color: white; }}
  .sev-critical {{ background: {SEVERITY_COLORS['critical']}; }}
  .sev-high {{ background: {SEVERITY_COLORS['high']}; }}
  .sev-medium {{ background: {SEVERITY_COLORS['medium']}; }}
  .sev-low {{ background: {SEVERITY_COLORS['low']}; }}
  .sev-info {{ background: {SEVERITY_COLORS['info']}; }}
  .summary {{ display: flex; gap: 10px; flex-wrap: wrap; margin: 10px 0; }}
  .pill {{ background: #1a2438; border: 1px solid #2a3a57; padding: 8px 12px; border-radius: 8px; }}
  pre {{ white-space: pre-wrap; word-break: break-word; background:#0b1220; padding:10px; border-radius:6px; }}
  .muted {{ color: var(--muted); }}
  ul {{ margin: 6px 0; }}
</style>
</head>
<body>
  <div class="wrap">
    <h1>{html.escape(self.title)}</h1>
    <div class="meta">Generado: {html.escape(self.generated_at)} | Herramienta: CyberSec Sentinel v1.0.0</div>
    {''.join(sections_html)}
    <div class="muted">Reporte generado automáticamente. Validar hallazgos en entorno autorizado.</div>
  </div>
</body>
</html>"""

    def _html_data(self, data: Any) -> str:
        if isinstance(data, dict):
            parts = []
            if "summary" in data and isinstance(data["summary"], dict):
                parts.append(self._html_summary(data["summary"]))
            # simple scalar fields
            scalar_items = {k: v for k, v in data.items() if not isinstance(v, (dict, list))}
            if scalar_items:
                parts.append("<table><tbody>")
                for k, v in scalar_items.items():
                    parts.append(f"<tr><th>{html.escape(str(k))}</th><td>{html.escape(str(v))}</td></tr>")
                parts.append("</tbody></table>")
            # findings
            if isinstance(data.get("findings"), list):
                parts.append(self._html_findings(data["findings"]))
            if isinstance(data.get("open_ports"), list):
                parts.append(self._html_ports(data["open_ports"]))
            # other nested
            for k, v in data.items():
                if k in ("summary", "findings", "open_ports") or not isinstance(v, (dict, list)):
                    continue
                parts.append(f"<h3>{html.escape(str(k))}</h3>")
                parts.append(self._html_data(v))
            if isinstance(data.get("errors"), list) and data["errors"]:
                parts.append("<h3>Errores</h3><ul>")
                for e in data["errors"]:
                    parts.append(f"<li>{html.escape(str(e))}</li>")
                parts.append("</ul>")
            return "".join(parts)
        if isinstance(data, list):
            if not data:
                return "<p class='muted'>Sin datos.</p>"
            if all(isinstance(x, dict) for x in data):
                # generic table
                keys = []
                for item in data:
                    for k in item.keys():
                        if k not in keys:
                            keys.append(k)
                rows = ["<table><thead><tr>"]
                for k in keys:
                    rows.append(f"<th>{html.escape(str(k))}</th>")
                rows.append("</tr></thead><tbody>")
                for item in data:
                    rows.append("<tr>")
                    for k in keys:
                        rows.append(f"<td>{html.escape(str(item.get(k, '')))}</td>")
                    rows.append("</tr>")
                rows.append("</tbody></table>")
                return "".join(rows)
            return "<ul>" + "".join(f"<li>{html.escape(str(x))}</li>" for x in data) + "</ul>"
        return f"<pre>{html.escape(str(data))}</pre>"

    def _html_summary(self, summary: Dict[str, Any]) -> str:
        parts = ["<div class='summary'>"]
        for k in ["critical", "high", "medium", "low", "info"]:
            if k in summary:
                parts.append(f"<div class='pill'><span class='badge sev-{k}'>{SEVERITY_LABELS.get(k,k.upper())}</span> <strong>{html.escape(str(summary[k]))}</strong></div>")
        # any other keys
        for k, v in summary.items():
            if k in ("critical", "high", "medium", "low", "info"):
                continue
            parts.append(f"<div class='pill'>{html.escape(str(k))}: <strong>{html.escape(str(v))}</strong></div>")
        parts.append("</div>")
        return "".join(parts)

    def _html_findings(self, findings: List[Any]) -> str:
        if not findings:
            return "<p class='muted'>No se encontraron hallazgos.</p>"
        rows = ["<table><thead><tr><th>Severidad</th><th>Hallazgo</th><th>Detalle</th><th>Recomendación</th><th>Datos</th></tr></thead><tbody>"]
        for f in findings:
            if not isinstance(f, dict):
                rows.append(f"<tr><td colspan='5'>{html.escape(str(f))}</td></tr>")
                continue
            sev = str(f.get("severity", "info")).lower()
            title = f.get("title") or f.get("rule") or "Hallazgo"
            detail = f.get("detail") or f.get("message") or ""
            rec = f.get("recommendation") or ""
            extra = {k: v for k, v in f.items() if k not in {"severity", "title", "rule", "message", "detail", "recommendation"}}
            rows.append("<tr>")
            rows.append(f"<td><span class='badge sev-{html.escape(sev)}'>{html.escape(SEVERITY_LABELS.get(sev, sev.upper()))}</span></td>")
            rows.append(f"<td>{html.escape(str(title))}</td>")
            rows.append(f"<td>{html.escape(str(detail))}</td>")
            rows.append(f"<td>{html.escape(str(rec))}</td>")
            rows.append(f"<td><code>{html.escape(self._short(extra))}</code></td>")
            rows.append("</tr>")
        rows.append("</tbody></table>")
        return "".join(rows)

    def _html_ports(self, ports: List[Any]) -> str:
        if not ports:
            return "<p class='muted'>No se detectaron puertos abiertos.</p>"
        rows = ["<table><thead><tr><th>Puerto</th><th>Servicio</th><th>Riesgo</th><th>Banner</th></tr></thead><tbody>"]
        for p in ports:
            if not isinstance(p, dict):
                rows.append(f"<tr><td colspan='4'>{html.escape(str(p))}</td></tr>")
                continue
            risk = str(p.get("risk", "info"))
            rows.append("<tr>")
            rows.append(f"<td>{html.escape(str(p.get('port','')))}</td>")
            rows.append(f"<td>{html.escape(str(p.get('service','')))}</td>")
            rows.append(f"<td><span class='badge sev-{html.escape(risk)}'>{html.escape(risk.upper())}</span></td>")
            rows.append(f"<td>{html.escape(str(p.get('banner','')))}</td>")
            rows.append("</tr>")
        rows.append("</tbody></table>")
        return "".join(rows)

    def save(self, path: str, fmt: str = "html") -> str:
        fmt = fmt.lower()
        if fmt == "json":
            content = self.render_json()
        elif fmt == "html":
            content = self.render_html()
        elif fmt == "txt":
            content = self.render_console()
        else:
            raise ValueError("Formato no soportado. Use: html, json, txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        return path
