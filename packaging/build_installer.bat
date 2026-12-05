@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0\.."

echo ====================================================================
echo   Sentinel DLP AI - Dual Binary ^& Windows Setup Installer Builder
echo ====================================================================
echo.

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Khong tim thay .venv\Scripts\python.exe!
    exit /b 1
)

for /f "usebackq delims=" %%i in (`".venv\Scripts\python.exe" -c "from shared.version import APP_VERSION; print(APP_VERSION)"`) do set "APP_VERSION=%%i"
if "%APP_VERSION%"=="" set "APP_VERSION=2.2.0"
echo [*] Phien ban dong goi: %APP_VERSION%

echo [1/4] Kiem tra PyInstaller...
".venv\Scripts\python.exe" -m pip install pyinstaller --quiet

echo [2/4] Dong goi SentinelDLP.exe va SentinelAgent.exe (dlp_agent.spec)...
".venv\Scripts\pyinstaller.exe" dlp_agent.spec --noconfirm
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] PyInstaller build that bai!
    exit /b 1
)

if not exist "dist\SentinelDLP\SentinelDLP.exe" (
    echo [ERROR] Khong tim thay dist\SentinelDLP\SentinelDLP.exe
    exit /b 1
)
if not exist "dist\SentinelDLP\SentinelAgent.exe" (
    echo [ERROR] Khong tim thay dist\SentinelDLP\SentinelAgent.exe
    exit /b 1
)
echo [OK] Da tao thanh cong SentinelDLP.exe + SentinelAgent.exe trong dist\SentinelDLP\

echo [3/4] Tim kiem Inno Setup 6 Compiler (ISCC.exe)...
set "ISCC_BIN="
for %%P in (
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
    "C:\Program Files\Inno Setup 6\ISCC.exe"
    "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
) do (
    if exist %%P set "ISCC_BIN=%%~P"
)
if "%ISCC_BIN%"=="" (
    where iscc >nul 2>nul
    if %ERRORLEVEL% EQU 0 set "ISCC_BIN=iscc"
)

if "%ISCC_BIN%"=="" (
    echo [WARN] Chua cai dat Inno Setup 6 tren may nay.
    echo        De tao Sentinel-DLP-AI-Setup.exe, vui long cai Inno Setup 6 bang lenh:
    echo          winget install JRSoftware.InnoSetup
    echo        Sau do chay lai: packaging\build_installer.bat
    exit /b 0
)

echo [4/4] Dang bien dich bo cai Windows bang Inno Setup...
"%ISCC_BIN%" /DMyAppVersion=%APP_VERSION% "packaging\sentinel_setup.iss"
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Bien dich Inno Setup that bai!
    exit /b 1
)

if exist "dist_installer\Sentinel-DLP-AI-Setup.exe" (
    ".venv\Scripts\python.exe" -c "import hashlib, pathlib; p = pathlib.Path('dist_installer/Sentinel-DLP-AI-Setup.exe'); h = hashlib.sha256(p.read_bytes()).hexdigest(); pathlib.Path('dist_installer/Sentinel-DLP-AI-Setup.exe.sha256').write_text(f'{h}  {p.name}\n', encoding='utf-8'); print(f'[OK] SHA-256: {h}')"
    echo.
    echo ====================================================================
    echo [SUCCESS] Hoan tat bo cai: dist_installer\Sentinel-DLP-AI-Setup.exe
    echo ====================================================================
)
endlocal
