@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment .venv not found!
    pause
    exit /b 1
)

echo [INFO] Starting Demo Scenarios Menu...
".venv\Scripts\python.exe" scripts\demo_scenarios.py
pause
exit /b 0
