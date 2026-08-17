@echo off
REM ===========================================================================
REM  SysmonStreamer -- Install
REM  Double-click this file. It requests Administrator rights, then runs setup.
REM ===========================================================================

setlocal
cd /d "%~dp0"

REM --- Elevate if we are not already Administrator -------------------------
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo.
    echo   Requesting Administrator rights...
    echo.
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs" >nul 2>&1
    if errorlevel 1 (
        echo   [!] Could not elevate. Right-click this file and choose
        echo       "Run as administrator".
        echo.
        pause
    )
    exit /b
)

if not exist "SysmonStreamer.exe" (
    echo.
    echo   [!] SysmonStreamer.exe not found in this folder.
    echo       This package ships as source; run build.bat on a Windows
    echo       machine with Python installed to produce the executable.
    echo.
    pause
    exit /b 1
)

REM --- Optional pre-flight -------------------------------------------------
if /i "%~1"=="plan" (
    SysmonStreamer.exe plan
    pause
    exit /b
)

echo.
echo   You will be asked for the collector address, then Sysmon is
echo   installed and log streaming begins.
echo.

SysmonStreamer.exe setup %*
exit /b %errorlevel%
