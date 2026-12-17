"""CLI principal de CyberSec Sentinel."""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__
from .scanners.network import PortScanner, COMMON_PORTS
from .scanners.websec import WebSecurityScanner
from .scanners.sast import SecureCodeScanner
from .cloud.auditor import CloudAuditor
from .crypto.utils import (
    hash_text, verify_hash, generate_password, password_strength,
    encode_base64, decode_base64, SUPPORTED_HASHES,
)
from .reporting.report import ReportBuilder


BANNER = r"""
   ____      _                 ____            ____             _   _            _ 
  / ___|   _| |__   ___ _ __  / ___|  ___  ___/ ___|  ___ _ __ | |_(_)_ __   ___| |
 | |  | | | | '_ \ / _ \ '__| \___ \ / _ \/ __\___ \ / _ \ '_ \| __| | '_ \ / _ \ |
 | |__| |_| | |_) |  __/ |     ___) |  __/ (__ ___) |  __/ | | | |_| | | | |  __/ |
  \____\__, |_.__/ \___|_|    |____/ \___|\___|____/ \___|_| |_|\__|_|_| |_|\___|_|
       |___/  Toolkit de Ciberseguridad | v{ver}
""".format(ver=__version__)


def _print_banner():
    print(BANNER)


def _add_output_args(parser: argparse.ArgumentParser):
    parser.add_argument("--output", "-o", help="Ruta de archivo de salida (reporte)")
    parser.add_argument("--format", "-f", choices=["html", "json", "txt"], default="html",
                        help="Formato del reporte (default: html)")


def _emit(result: dict, report: ReportBuilder, args: argparse.Namespace):
    # Console always shows human-readable summary
    print(report.render_console())
    # Save if requested
    out = getattr(args, "output", None)
    fmt = getattr(args, "format", "html")
    if out:
        report.save(out, fmt=fmt)
        print(f"\n[+] Reporte guardado en: {os.path.abspath(out)} ({fmt})")
    else:
        # If no output file, still offer json to stdout via --format json? keep simple.
        pass


def cmd_scan_ports(args: argparse.Namespace) -> int:
    _print_banner()
    ports: Optional[List[int]] = None
    if args.ports:
        ports = []
        for part in args.ports.split(","):
            part = part.strip()
            if "-" in part:
                a, b = part.split("-", 1)
                ports.extend(range(int(a), int(b) + 1))
            elif part:
                ports.append(int(part))
    else:
        ports = sorted(COMMON_PORTS.keys())

    print(f"[*] Escaneando {args.target} ({len(ports)} puertos)...")
    scanner = PortScanner(timeout=args.timeout, workers=args.workers)
    result = scanner.scan(args.target, ports)
    data = result.to_dict()

    report = ReportBuilder("CyberSec Sentinel - Escaneo de Puertos")
    report.add_section(f"Escaneo TCP: {args.target}", data)
    _emit(data, report, args)
    return 0 if not result.errors else 1


def cmd_scan_web(args: argparse.Namespace) -> int:
    _print_banner()
    print(f"[*] Analizando seguridad web: {args.url} ...")
    scanner = WebSecurityScanner(timeout=args.timeout)
    result = scanner.scan(args.url)
    data = result.to_dict()

    report = ReportBuilder("CyberSec Sentinel - Evaluación de Seguridad Web")
    report.add_section(f"Web Security: {args.url}", data)
    _emit(data, report, args)
    # exit non-zero on critical/high? no, keep 0 for completed scan
    return 0


def cmd_scan_code(args: argparse.Namespace) -> int:
    _print_banner()
    print(f"[*] Analizando código en: {args.path} ...")
    scanner = SecureCodeScanner()
    result = scanner.scan(args.path)
    data = result.to_dict()

    report = ReportBuilder("CyberSec Sentinel - Análisis de Código (SAST)")
    report.add_section(f"SAST: {args.path}", data)
    _emit(data, report, args)
    return 0 if not result.errors else 1


def cmd_audit_cloud(args: argparse.Namespace) -> int:
    _print_banner()
    print(f"[*] Auditando configuración cloud: {args.path} (provider={args.provider or 'auto'}) ...")
    auditor = CloudAuditor()
    result = auditor.audit_path(args.path, provider_hint=args.provider)
    data = result.to_dict()

    report = ReportBuilder("CyberSec Sentinel - Auditoría de Configuración Cloud")
    report.add_section(f"Cloud Audit: {args.path}", data)
    _emit(data, report, args)
    return 0 if not result.errors else 1


def cmd_hash(args: argparse.Namespace) -> int:
    value = args.text
    salt = args.salt or ""
    try:
        if args.verify:
            ok = verify_hash(value, args.verify, algorithm=args.algorithm, salt=salt)
            print(f"Algoritmo: {args.algorithm}")
            print(f"Coincide:  {'SI' if ok else 'NO'}")
            return 0 if ok else 2
        digest = hash_text(value, algorithm=args.algorithm, salt=salt)
        print(f"Algoritmo: {args.algorithm}")
        print(f"Salt:      {'(vacío)' if not salt else salt}")
        print(f"Hash:      {digest}")
        return 0
    except ValueError as e:
        print(f"[!] {e}")
        return 1


def cmd_password(args: argparse.Namespace) -> int:
    if args.generate:
        pwd = generate_password(length=args.length, use_symbols=not args.no_symbols)
        rep = password_strength(pwd)
        print("Contraseña generada (guárdala en un gestor seguro):")
        print(pwd)
        print(f"Fortaleza: {rep.level} ({rep.score}/100)")
        return 0

    if not args.check:
        print("[!] Proporciona --check 'PASSWORD' o usa --generate")
        return 1

    rep = password_strength(args.check)
    report = ReportBuilder("CyberSec Sentinel - Evaluación de Contraseña")
    report.add_section("Password Strength", rep.to_dict())
    print(report.render_console())
    if args.output:
        report.save(args.output, fmt=args.format)
        print(f"\n[+] Reporte guardado en: {os.path.abspath(args.output)}")
    return 0


def cmd_encode(args: argparse.Namespace) -> int:
    if args.mode == "encode":
        print(encode_base64(args.text))
    else:
        try:
            print(decode_base64(args.text))
        except Exception as e:
            print(f"[!] Error decodificando base64: {e}")
            return 1
    return 0


def cmd_full(args: argparse.Namespace) -> int:
    """Ejecuta una evaluación combinada (web + code + cloud opcionales)."""
    _print_banner()
    report = ReportBuilder("CyberSec Sentinel - Evaluación Integral de Ciberseguridad")

    if args.url:
        print(f"[*] [1/3] Web security: {args.url}")
        web = WebSecurityScanner(timeout=args.timeout).scan(args.url)
        report.add_section(f"Web Security: {args.url}", web.to_dict())
    else:
        print("[*] [1/3] Web security: omitido (sin --url)")

    if args.path:
        print(f"[*] [2/3] SAST: {args.path}")
        sast = SecureCodeScanner().scan(args.path)
        report.add_section(f"SAST: {args.path}", sast.to_dict())
    else:
        print("[*] [2/3] SAST: omitido (sin --path)")

    if args.cloud:
        print(f"[*] [3/3] Cloud audit: {args.cloud}")
        cloud = CloudAuditor().audit_path(args.cloud, provider_hint=args.provider)
        report.add_section(f"Cloud Audit: {args.cloud}", cloud.to_dict())
    else:
        print("[*] [3/3] Cloud audit: omitido (sin --cloud)")

    if len(report.sections) == 0:
        print("[!] No se indicó ningún objetivo. Usa --url, --path y/o --cloud.")
        return 1

    print(report.render_console())
    if args.output:
        report.save(args.output, fmt=args.format)
        print(f"\n[+] Reporte guardado en: {os.path.abspath(args.output)} ({args.format})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="CyberSec Sentinel - Toolkit de evaluación de ciberseguridad (pentest básico, SAST, cloud audit).",
    )
    parser.add_argument("--version", action="version", version=f"CyberSec Sentinel {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # scan-ports
    p = sub.add_parser("scan-ports", help="Escaneo TCP de puertos (reconocimiento de superficie de ataque)")
    p.add_argument("target", help="Host o IP objetivo (ej. 127.0.0.1)")
    p.add_argument("--ports", "-p", help="Puertos: '22,80,443' o '1-1024' (default: puertos comunes)")
    p.add_argument("--timeout", type=float, default=0.8, help="Timeout por puerto en segundos (default: 0.8)")
    p.add_argument("--workers", type=int, default=100, help="Hilos concurrentes (default: 100)")
    _add_output_args(p)
    p.set_defaults(func=cmd_scan_ports)

    # scan-web
    p = sub.add_parser("scan-web", help="Revisión pasiva de headers de seguridad y TLS")
    p.add_argument("url", help="URL objetivo (ej. https://example.com)")
    p.add_argument("--timeout", type=float, default=8.0, help="Timeout en segundos (default: 8)")
    _add_output_args(p)
    p.set_defaults(func=cmd_scan_web)

    # scan-code
    p = sub.add_parser("scan-code", help="Análisis estático (SAST) de patrones inseguros en código")
    p.add_argument("path", help="Archivo o carpeta a analizar")
    _add_output_args(p)
    p.set_defaults(func=cmd_scan_code)

    # audit-cloud
    p = sub.add_parser("audit-cloud", help="Auditoría de configuración cloud (AWS/Azure/GCP)")
    p.add_argument("path", help="Archivo o carpeta de configuración (JSON/YAML/Terraform/env)")
    p.add_argument("--provider", choices=["aws", "azure", "gcp", "general"], help="Forzar proveedor (auto por defecto)")
    _add_output_args(p)
    p.set_defaults(func=cmd_audit_cloud)

    # hash
    p = sub.add_parser("hash", help="Generar/verificar hashes (MD5/SHA1/SHA256/SHA512)")
    p.add_argument("text", help="Texto a hashear o verificar")
    p.add_argument("--algorithm", "-a", default="sha256", choices=sorted(SUPPORTED_HASHES.keys()))
    p.add_argument("--salt", "-s", help="Salt opcional")
    p.add_argument("--verify", help="Hash esperado para verificación")
    p.set_defaults(func=cmd_hash)

    # password
    p = sub.add_parser("password", help="Generar contraseña segura o evaluar fortaleza")
    p.add_argument("--generate", "-g", action="store_true", help="Generar una contraseña segura")
    p.add_argument("--length", "-l", type=int, default=16, help="Longitud (default: 16)")
    p.add_argument("--no-symbols", action="store_true", help="Sin símbolos")
    p.add_argument("--check", "-c", help="Contraseña a evaluar")
    _add_output_args(p)
    p.set_defaults(func=cmd_password)

    # encode/decode
    p = sub.add_parser("base64", help="Codificar/decodificar Base64")
    p.add_argument("mode", choices=["encode", "decode"])
    p.add_argument("text", help="Texto a codificar/decodificar")
    p.set_defaults(func=cmd_encode)

    # full assessment
    p = sub.add_parser("full-scan", help="Evaluación integral (web + código + cloud)")
    p.add_argument("--url", help="URL objetivo para análisis web")
    p.add_argument("--path", help="Ruta de código para SAST")
    p.add_argument("--cloud", help="Ruta de config cloud para auditoría")
    p.add_argument("--provider", choices=["aws", "azure", "gcp", "general"], help="Proveedor cloud")
    p.add_argument("--timeout", type=float, default=8.0, help="Timeout web (s)")
    _add_output_args(p)
    p.set_defaults(func=cmd_full)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\n[!] Interrumpido por el usuario.")
        return 130
    except Exception as e:
        print(f"[!] Error inesperado: {e}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
