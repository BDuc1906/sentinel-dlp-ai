@echo off
chcp 65001 >nul
title DLP Agent - Kịch bản Demo Hội đồng
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [!] Chưa tìm thấy môi trường ảo .venv. Hãy chạy install.bat trước.
    pause
    exit /b 1
)

".venv\Scripts\python.exe" scripts\demo_scenarios.py
pause
