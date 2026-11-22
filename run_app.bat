@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment .venv not found!
    pause
    exit /b 1
)

echo [INFO] Starting Sentinel DLP AI Desktop (PySide6)...
start "" ".venv\Scripts\pythonw.exe" run_app.py
exit /b 0
