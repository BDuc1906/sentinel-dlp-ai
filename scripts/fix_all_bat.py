"""Fix line endings for all Windows batch files to CRLF and clean ASCII strings."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# 1. build.bat
build_bat = """@echo off
setlocal
cd /d "%~dp0"

echo ========================================================
echo   Sentinel DLP AI - Windows PyInstaller Build Tool
echo ========================================================
echo.

if not exist ".venv\\Scripts\\python.exe" (
    echo [ERROR] Virtual environment .venv not found!
    echo Please make sure .venv exists.
    pause
    exit /b 1
)

echo [1/3] Checking PyInstaller...
".venv\\Scripts\\python.exe" -m pip install pyinstaller --quiet

echo [2/3] Building standalone executable via dlp_agent.spec...
".venv\\Scripts\\pyinstaller.exe" dlp_agent.spec --noconfirm

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [ERROR] Build failed! Please review the error messages above.
    pause
    exit /b 1
)

echo.
echo ========================================================
echo [SUCCESS] Build completed successfully!
echo Executable located at: dist\\SentinelDLP\\SentinelDLP.exe
echo ========================================================
echo.
pause
endlocal
"""

# 2. run_app.bat
run_app_bat = """@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\\Scripts\\python.exe" (
    echo [ERROR] Virtual environment .venv not found!
    pause
    exit /b 1
)

echo [INFO] Starting Sentinel DLP AI Desktop (PySide6)...
start "" ".venv\\Scripts\\pythonw.exe" run_app.py
exit /b 0
"""

# 3. run_demo.bat
run_demo_bat = """@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\\Scripts\\python.exe" (
    echo [ERROR] Virtual environment .venv not found!
    pause
    exit /b 1
)

echo [INFO] Starting Demo Scenarios Menu...
".venv\\Scripts\\python.exe" scripts\\demo_scenarios.py
pause
exit /b 0
"""

def write_crlf(filename, content):
    path = ROOT / filename
    crlf_content = content.replace("\r\n", "\n").replace("\n", "\r\n")
    path.write_bytes(crlf_content.encode("utf-8"))
    print(f"Updated {filename} with CRLF ({len(crlf_content)} bytes)")

write_crlf("build.bat", build_bat)
write_crlf("run_app.bat", run_app_bat)
write_crlf("run_demo.bat", run_demo_bat)
