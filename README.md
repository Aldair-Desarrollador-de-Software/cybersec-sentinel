# CyberSec Sentinel

<p align="left">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Windows" src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?logo=windows11&logoColor=white">
  <img alt="Ubuntu" src="https://img.shields.io/badge/Ubuntu-22.04%2B-E95420?logo=ubuntu&logoColor=white">
  <img alt="Kali Linux" src="https://img.shields.io/badge/Kali%20Linux-compatible-557C94?logo=kalilinux&logoColor=white">
  <img alt="macOS" src="https://img.shields.io/badge/macOS-12%2B-000000?logo=apple&logoColor=white">
  <img alt="Licencia de uso ético" src="https://img.shields.io/badge/uso-%C3%A9tico%20%2F%20autorizado-critical">
</p>

**CyberSec Sentinel** es un toolkit de ciberseguridad en **Python (CLI)** diseñado como proyecto técnico/portafolio para la vacante **Ciberseguridad - Desarrollador**. Permite ejecutar evaluaciones básicas de seguridad y generar reportes de evidencia.

## ¿Qué hace este proyecto?

- **Escaneo de puertos (pentest básico / reconocimiento):** detecta puertos TCP abiertos, servicios comunes y exposición de puertos sensibles (RDP, SSH, DBs, etc.).
- **Análisis de seguridad web (pasivo):** revisa headers de seguridad (HSTS, CSP, X-Frame-Options, etc.), cookies inseguras y configuración TLS/certificado.
- **SAST ligero (desarrollo seguro):** detecta patrones inseguros en código (secretos hardcodeados, `eval/exec`, `shell=True`, `pickle.loads`, SQL por concatenación, hash débil, `verify=False`, debug activo).
- **Auditoría cloud (AWS / Azure / GCP):** revisa configuraciones (JSON/YAML/env/Terraform-like) buscando acceso público, cifrado deshabilitado, logging/MFA apagados, permisos `*`, `0.0.0.0/0`, TLS débil y secretos.
- **Crypto/codificación:** hash con salt/verificación (SHA-256, etc.), evaluación/generación de contraseñas seguras y Base64.
- **Reportes:** salida en consola y exportación a **HTML, JSON o TXT**.

> **Uso ético:** usar únicamente en sistemas propios o con autorización expresa.

---

## Arquitectura del proyecto

![Arquitectura de CyberSec Sentinel](docs/architecture.svg)

```text
cybersec-sentinel/
├── pyproject.toml               # Configuración de build/paquete
├── requirements.txt             # Dependencias (PyInstaller opcional)
├── README.md
├── sentinel.bat                 # Lanzador Windows (sin instalar)
├── docs/                        # Diagramas del README
│   └── img/                     # Capturas por sistema operativo
├── sentinel/
│   ├── cli.py                   # CLI principal
│   ├── scanners/network.py      # Escaneo de puertos
│   ├── scanners/websec.py       # Headers/TLS/cookies
│   ├── scanners/sast.py         # Análisis estático de código
│   ├── cloud/auditor.py         # Auditoría AWS/Azure/GCP
│   ├── crypto/utils.py          # Hash/contraseñas/base64
│   └── reporting/report.py      # Reportes HTML/JSON/TXT
├── examples/                    # Ejemplos vulnerables para demo
└── tests/                       # Pruebas unitarias
```

---

## Cómo compila / se construye el proyecto

Este proyecto está hecho en **Python**, por lo que no requiere compilación nativa (C/C++). “Compilar/construir” significa una de estas 3 opciones:

![Flujo de compilación/build](docs/compile-flow.svg)

| Opción | Qué genera | Cuándo usarla |
|---|---|---|
| **A. Ejecutar directo** | No genera binario; corre con Python | Desarrollo, pruebas rápidas |
| **B. Build de paquete** | `dist/*.whl` y `dist/*.tar.gz` | Distribución/instalación limpia |
| **C. Build ejecutable** | `dist/sentinel.exe` (Windows) o `dist/sentinel` (Linux/macOS) | Entregar un ejecutable standalone |

### Opción A — Ejecutar sin compilar (rápido)
```bash
python -m sentinel --help
```

### Opción B — Compilar paquete (wheel/sdist)
```bash
python -m pip install --upgrade pip build
python -m build
```
Salida:
- `dist/cybersec_sentinel-1.0.0-py3-none-any.whl`
- `dist/cybersec_sentinel-1.0.0.tar.gz`

Instalar el paquete generado:
```bash
python -m pip install dist/cybersec_sentinel-1.0.0-py3-none-any.whl
sentinel --help
```

### Opción C — Compilar ejecutable (PyInstaller)
```bash
python -m pip install --upgrade pip pyinstaller
python -m PyInstaller --onefile --name sentinel --console -m sentinel
```
Salida:
- Windows: `dist\sentinel.exe`
- Linux/macOS: `dist/sentinel`

Ejecutar:
```bash
# Windows
.\dist\sentinel.exe --help

# Linux/macOS
./dist/sentinel --help
```

---

## Capturas por sistema operativo

Misma herramienta, mismo comando (`scan-code` sobre la carpeta `examples/`), en la terminal nativa de cada sistema operativo.

### Windows 11 — Windows Terminal / PowerShell
![CyberSec Sentinel en Windows 11 (PowerShell)](docs/img/windows-terminal.png)

### Ubuntu — GNOME Terminal / Bash
![CyberSec Sentinel en Ubuntu (GNOME Terminal)](docs/img/ubuntu-terminal.png)

### macOS — Terminal / zsh
![CyberSec Sentinel en macOS (Terminal)](docs/img/macos-terminal.png)

> Nota: la salida mostrada es la que produce `python -m sentinel scan-code ./examples`. Las ventanas reproducen el aspecto de cada sistema (Windows 11, Ubuntu/GNOME y macOS). Si quieres reemplazarlas por capturas propias, guárdalas con los mismos nombres en `docs/img/`.

---

## Ejemplo real: análisis web (`scan-web`) en Windows

Ejecución real en Windows 11 (CMD) del comando:

```cmd
python -m sentinel scan-web https://SITIO-AUTORIZADO -o reporte_web.html -f html
```

> El dominio analizado fue ocultado en las capturas. Usa este comando únicamente contra sitios propios o con autorización expresa.

### 1) Inicio del análisis y resumen
![scan-web en Windows - inicio y resumen](docs/img/windows-scan-web-1.png)

Se lanza el comando y la herramienta muestra el banner y el resumen de hallazgos por severidad: **0 críticos, 2 altos, 2 medios, 4 bajos y 2 informativos**.

### 2) Estado HTTP y certificado TLS
![scan-web en Windows - TLS y primeros hallazgos](docs/img/windows-scan-web-2.png)

- `status_code: 200`: el sitio respondió correctamente.
- **TLS 1.3** habilitado, certificado vigente (`expired: False`) con **150 días** restantes, lo que indica una configuración de cifrado sana.
- Primeros hallazgos de **headers de seguridad faltantes**:
  - `[ALTO]` `Strict-Transport-Security` (HSTS): fuerza HTTPS y previene ataques de downgrade.
  - `[ALTO]` `Content-Security-Policy`: mitiga XSS e inyección de contenido.
  - `[MEDIO]` `X-Content-Type-Options`: evita el MIME sniffing.

### 3) Más hallazgos y recomendaciones
![scan-web en Windows - hallazgos de headers](docs/img/windows-scan-web-3.png)

Cada hallazgo incluye severidad, detalle y **recomendación concreta**:
- `[MEDIO]` `X-Frame-Options` ausente: mitiga clickjacking.
- `[BAJO]` `Referrer-Policy`, `Permissions-Policy` y `X-XSS-Protection` ausentes.
- `[BAJO]` header informativo `server: Apache` expuesto: conviene ocultarlo o minimizarlo para reducir el *fingerprinting*.

### 4) Cierre y reporte generado
![scan-web en Windows - reporte guardado](docs/img/windows-scan-web-4.png)

- Los dos últimos hallazgos son **informativos** (versión de TLS y vigencia del certificado).
- `errors:` aparece vacío: el análisis terminó sin fallos.
- La herramienta confirma `[+] Reporte guardado en: ...\reporte_web.html`, un archivo HTML que se abre con doble clic en el navegador para compartir la evidencia.

> El análisis es **pasivo**: solo lee la respuesta del servidor (headers, cookies y certificado). No intenta explotar vulnerabilidades.

---

## Instalación por sistema operativo

| Sistema | Terminal | Comando de Python | Lanzador |
|---|---|---|---|
| ![Windows](https://img.shields.io/badge/-Windows-0078D4?logo=windows11&logoColor=white) | PowerShell | `python` / `py -3` | `sentinel.bat` |
| ![Ubuntu](https://img.shields.io/badge/-Ubuntu%20%2F%20Debian-E95420?logo=ubuntu&logoColor=white) | Bash | `python3` | `python3 -m sentinel` |
| ![Kali](https://img.shields.io/badge/-Kali%20Linux-557C94?logo=kalilinux&logoColor=white) | Bash / zsh | `python3` | `python3 -m sentinel` |
| ![macOS](https://img.shields.io/badge/-macOS-000000?logo=apple&logoColor=white) | Terminal (zsh) | `python3` | `python3 -m sentinel` |

Requisito común: **Python 3.10 o superior** (recomendado 3.11+). No necesita dependencias externas para funcionar (solo librería estándar).

### 1) Windows (PowerShell)

#### 1.1 Instalar Python
- Descarga Python desde https://www.python.org/downloads/windows/ o instala con winget:
```powershell
winget install Python.Python.3.12
```
- Verifica:
```powershell
py -3 --version
python --version
```

#### 1.2 Descargar y descomprimir el proyecto
- Descomprime `cybersec-sentinel.zip` en una carpeta (ej. `Documentos`).
- Abre PowerShell en la carpeta del proyecto:

```powershell
cd "C:\Users\TU_USUARIO\Documents\cybersec-sentinel"
```

#### 1.3 (Recomendado) Crear entorno virtual
```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
```

> Si PowerShell bloquea la activación, ejecuta una vez:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

#### 1.4 Instalar / ejecutar
Opción rápida (sin instalar):
```powershell
python -m sentinel --help
# o
.\sentinel.bat --help
```

Opción instalación editable (registra el comando `sentinel`):
```powershell
pip install -e .
sentinel --help
```

#### 1.5 (Opcional) Compilar a `.exe`
```powershell
pip install pyinstaller
python -m PyInstaller --onefile --name sentinel --console -m sentinel
.\dist\sentinel.exe --help
```

---

### 2) Linux (Ubuntu/Debian)

#### 2.1 Instalar Python y herramientas
```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip unzip
python3 --version
```

> Fedora/RHEL: `sudo dnf install python3 python3-pip unzip`  
> Arch: `sudo pacman -S python python-pip unzip`

#### 2.2 Descargar y descomprimir
```bash
cd ~/Descargas   # o la carpeta donde esté el ZIP
unzip cybersec-sentinel.zip -d ~/cybersec-sentinel
cd ~/cybersec-sentinel
```

#### 2.3 (Recomendado) Crear entorno virtual
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

#### 2.4 Instalar / ejecutar
Opción rápida (sin instalar):
```bash
python -m sentinel --help
```

Opción instalación editable:
```bash
pip install -e .
sentinel --help
```

#### 2.5 (Opcional) Compilar binario con PyInstaller
```bash
pip install pyinstaller
python -m PyInstaller --onefile --name sentinel --console -m sentinel
./dist/sentinel --help
```

---

### 3) macOS (Terminal / zsh)

#### 3.1 Instalar Python
Opción recomendada (Homebrew):
```bash
brew install python
python3 --version
```
También puedes usar el instalador oficial de python.org.

#### 3.2 Descargar y descomprimir
```bash
cd ~/Downloads
unzip cybersec-sentinel.zip -d ~/cybersec-sentinel
cd ~/cybersec-sentinel
```

#### 3.3 (Recomendado) Crear entorno virtual
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

#### 3.4 Instalar / ejecutar
Opción rápida (sin instalar):
```bash
python -m sentinel --help
```

Opción instalación editable:
```bash
pip install -e .
sentinel --help
```

#### 3.5 (Opcional) Compilar binario con PyInstaller
```bash
pip install pyinstaller
python -m PyInstaller --onefile --name sentinel --console -m sentinel
./dist/sentinel --help
```

> Nota: el binario generado por PyInstaller es para el SO donde se construye (compila en Windows para obtener `.exe`, en Linux para Linux, en macOS para macOS).

---

## Uso rápido (ejemplos)

```bash
# Ver ayuda
python -m sentinel --help

# 1) SAST (desarrollo seguro)
python -m sentinel scan-code ./examples -o reporte_sast.html -f html

# 2) Auditoría cloud (AWS/Azure/GCP)
python -m sentinel audit-cloud ./examples/aws_insecure.json -o reporte_aws.html -f html
python -m sentinel audit-cloud ./examples/azure_insecure.json --provider azure -o reporte_azure.html -f html
python -m sentinel audit-cloud ./examples/gcp_insecure.json --provider gcp -o reporte_gcp.html -f html

# 3) Seguridad web (headers + TLS) - objetivo autorizado
python -m sentinel scan-web https://example.com -o reporte_web.html -f html

# 4) Escaneo de puertos (recon) - objetivo autorizado
python -m sentinel scan-ports 127.0.0.1 --ports 22,80,443,3389 -o reporte_puertos.html

# 5) Evaluación integral
python -m sentinel full-scan --url https://example.com --path ./examples --cloud ./examples --output reporte_integral.html

# 6) Hash / contraseñas / base64
python -m sentinel hash "Texto" -a sha256
python -m sentinel password --generate --length 16
python -m sentinel password --check "MiPass123!"
python -m sentinel base64 encode "hola"
```

## Ejecutar pruebas
```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

## Alineación con la vacante (Ciberseguridad - Desarrollador)
- **Desarrollo seguro / controles de seguridad:** SAST con hallazgos y recomendaciones.
- **Pruebas de penetración / hacking:** reconocimiento de puertos y superficie expuesta.
- **AWS / Azure / GCP:** auditoría de configuraciones cloud.
- **Cifrado y codificación:** hashing, salt, verificación y generación segura de contraseñas.
- **Arquitectura/redes:** identificación de servicios sensibles y exposición de red.

## Limitaciones
- El SAST es heurístico (puede generar falsos positivos/negativos).
- El escaneo de puertos y web es básico/pasivo; no realiza explotación.
- Usar solo con autorización.

