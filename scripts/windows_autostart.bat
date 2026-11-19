@echo off
REM Đăng ký agent chạy ngầm mỗi khi đăng nhập Windows (Task Scheduler).
REM Chạy file này từ thư mục gốc của dự án. Gỡ bỏ:  schtasks /delete /tn DLPAgent /f
set ROOT=%~dp0..
schtasks /create /tn "DLPAgent" /sc onlogon /rl limited /f ^
  /tr "\"%ROOT%\.venv\Scripts\pythonw.exe\" \"%ROOT%\run_agent.py\""
