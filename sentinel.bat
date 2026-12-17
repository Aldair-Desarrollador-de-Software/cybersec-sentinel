@echo off
REM Ejecuta CyberSec Sentinel sin instalar (desde la carpeta del proyecto)
set PYTHONPATH=%~dp0
python -m sentinel %*
