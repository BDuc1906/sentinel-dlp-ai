@echo off
chcp 65001 >nul
title DLP Sentinel AI - PySide6 Desktop Application

cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Không tìm thấy môi trường ảo .venv!
    echo Vui lòng cài đặt môi trường bằng: python -m venv .venv
    pause
    exit /b 1
)

echo [INFO] Đang khởi động giao diện Desktop DLP Sentinel AI (PySide6)...
start "" ".venv\Scripts\pythonw.exe" run_app.py
exit /b 0
