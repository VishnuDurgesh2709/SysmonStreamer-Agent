@echo off
REM Removes the boot task and uninstalls Sysmon. Requires Administrator.
setlocal
cd /d "%~dp0"
net session >nul 2>&1
if %errorLevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs" >nul 2>&1
    exit /b
)
echo.
echo   Removing SysmonStreamer boot task and uninstalling Sysmon...
echo.
if exist "SysmonStreamer.exe" (
    SysmonStreamer.exe uninstall
) else if exist "%ProgramData%\SysmonStreamer\SysmonStreamer.exe" (
    "%ProgramData%\SysmonStreamer\SysmonStreamer.exe" uninstall
) else (
    schtasks /Delete /TN SysmonStreamerAgent /F 2>nul
    echo   [!] Agent binary not found; removed the boot task only.
    echo       Uninstall Sysmon manually:  Sysmon64.exe -u force
)
echo.
pause
