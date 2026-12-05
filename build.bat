@echo off
setlocal
cd /d "%~dp0"

echo ========================================================
echo   Sentinel DLP AI - Windows PyInstaller Build Tool
echo ========================================================
echo.

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment .venv not found!
    echo Please make sure .venv exists.
    pause
    exit /b 1
)

echo [1/3] Checking PyInstaller...
".venv\Scripts\python.exe" -m pip install pyinstaller --quiet

echo [2/3] Building Desktop App + Security Agent via dlp_agent.spec...
".venv\Scripts\pyinstaller.exe" dlp_agent.spec --noconfirm

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [ERROR] Build failed! Please review the error messages above.
    pause
    exit /b 1
)

echo.
echo ========================================================
echo [SUCCESS] Build completed successfully!
echo - Desktop GUI   : dist\SentinelDLP\SentinelDLP.exe
echo - Security Agent: dist\SentinelDLP\SentinelAgent.exe
echo - Tao Setup .exe: packaging\build_installer.bat
echo ========================================================
echo.
pause
endlocal
