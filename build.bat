@echo off
REM ===========================================================================
REM  SysmonStreamer -- build the agent .exe
REM  Run this ON A WINDOWS MACHINE (PyInstaller cannot cross-compile).
REM  Requires: Python 3.8+ (64-bit) on PATH.
REM  Use Python 3.8 if the exe must run on Windows 7 -- 3.9+ will not launch there.
REM ===========================================================================

setlocal enabledelayedexpansion
cd /d "%~dp0"

echo.
echo [*] SysmonStreamer build
echo.

python --version >nul 2>&1
if errorlevel 1 (
    echo [!] Python not found on PATH. Install 64-bit Python 3.8+ and retry.
    exit /b 1
)

REM --- Warn if this Python cannot produce a Win7-compatible binary ---------
for /f "tokens=2" %%v in ('python --version 2^>^&1') do set PYVER=%%v
echo [*] Python !PYVER!
echo !PYVER! | findstr /b "3.8." >nul
if errorlevel 1 (
    echo [!] This Python is newer than 3.8. Python 3.8 is the LAST release
    echo     supporting Windows 7 -- the exe you build will NOT run there.
    echo     Install 64-bit Python 3.8 if Windows 7 is a target.
    echo.
)

echo [*] Installing build dependencies...
python -m pip install --upgrade pip >nul
if exist build\requirements-build.txt (
    python -m pip install -r build\requirements-build.txt
) else (
    python -m pip install pyinstaller pywin32
)
if errorlevel 1 (
    echo [!] Dependency install failed.
    exit /b 1
)

REM --- Stage the files that get embedded into the exe ---------------------
if not exist build_stage mkdir build_stage
copy /y config\agent.json         build_stage\ >nul
copy /y config\sysmonconfig.win7.xml  build_stage\ >nul
copy /y config\sysmonconfig.win81.xml build_stage\ >nul
copy /y config\sysmonconfig.win10.xml build_stage\ >nul
copy /y config\sysmon_versions.json build_stage\ >nul

set CERT_ARG=
if exist certs\ca.crt (
    copy /y certs\ca.crt build_stage\ >nul
    set CERT_ARG=--add-data "build_stage\ca.crt;."
    echo [*] Embedding CA certificate.
) else (
    echo [!] certs\ca.crt not found -- agent will NOT verify the collector's
    echo     identity. Generate certs first for anything beyond a lab.
)

set MTLS_ARG=
if exist certs\client.crt if exist certs\client.key (
    copy /y certs\client.crt build_stage\ >nul
    copy /y certs\client.key build_stage\ >nul
    set MTLS_ARG=--add-data "build_stage\client.crt;." --add-data "build_stage\client.key;."
    echo [*] Embedding client certificate for mutual TLS.
)

REM --- Optional: embed per-track Sysmon binaries --------------------------
REM  Layout:  sysmon\12\Sysmon64.exe   (Windows 7 / Server 2008 R2)  <- v12.02
REM           sysmon\14\Sysmon64.exe   (Win 8/8.1, Win10 pre-1809, Server 2016)
REM           sysmon\15\Sysmon64.exe   (Win10 1809+, Win11, Server 2019+)
REM  Track 13 is also honoured if you later source it (see README).
REM
REM  Microsoft publishes ONLY the current release, so tracks 13 and 14 cannot be
REM  fetched at runtime -- stage them here, or host them on sysmon_repo_url.
REM  Embed only what your Sysinternals licensing permits redistributing.

set SYSMON_ARG=
set FOUND_TRACKS=
for %%T in (12 13 14 15) do (
    if exist sysmon\%%T\Sysmon64.exe (
        if not exist build_stage\sysmon\%%T mkdir build_stage\sysmon\%%T
        copy /y sysmon\%%T\Sysmon64.exe build_stage\sysmon\%%T\ >nul
        if exist sysmon\%%T\Sysmon.exe copy /y sysmon\%%T\Sysmon.exe build_stage\sysmon\%%T\ >nul
        set SYSMON_ARG=!SYSMON_ARG! --add-data "build_stage\sysmon\%%T;sysmon\%%T"
        set FOUND_TRACKS=!FOUND_TRACKS! %%T
    )
)

if "!FOUND_TRACKS!"=="" (
    echo [!] No sysmon\^<track^>\Sysmon64.exe staged.
    echo     Windows 10 1809+/11 endpoints will fetch the current Sysmon from
    echo     Microsoft at first run. Windows 7/8.1/Server 2016 endpoints WILL
    echo     FAIL unless you stage sysmon\12\ and sysmon\14\.
    echo     NOTE: in a lab behind INetSim, runtime download is intercepted by
    echo     the simulator -- stage ALL tracks you intend to deploy.
) else (
    echo [*] Embedding Sysmon tracks:!FOUND_TRACKS!
)

REM --- Verify staged binaries are genuinely Microsoft-signed ----------------
if not "!FOUND_TRACKS!"=="" (
    echo [*] Verifying Authenticode signatures on staged binaries...
    for %%T in (12 13 14 15) do (
        if exist build_stage\sysmon\%%T\Sysmon64.exe (
            for /f "delims=" %%S in ('powershell -NoProfile -Command ^
                "$s=Get-AuthenticodeSignature 'build_stage\sysmon\%%T\Sysmon64.exe'; $s.Status"') do (
                if /i not "%%S"=="Valid" (
                    echo [!] track %%T: signature %%S -- NOT Valid. Aborting.
                    exit /b 1
                )
                echo     track %%T: signature Valid
            )
            for /f "delims=" %%H in ('powershell -NoProfile -Command ^
                "(Get-FileHash 'build_stage\sysmon\%%T\Sysmon64.exe' -Algorithm SHA256).Hash"') do (
                echo     track %%T SHA256: %%H
            )
        )
    )
)

echo.
echo [*] Building...
pyinstaller ^
    --onefile ^
    --name SysmonStreamer ^
    --uac-admin ^
    --console ^
    --clean ^
    --noconfirm ^
    --hidden-import win32evtlog ^
    --hidden-import setup_ui ^
    --hidden-import sysmon_policy ^
    --hidden-import win32evtlogutil ^
    --paths agent ^
    --add-data "build_stage\agent.json;." ^
    --add-data "build_stage\sysmonconfig.win7.xml;." ^
    --add-data "build_stage\sysmonconfig.win81.xml;." ^
    --add-data "build_stage\sysmonconfig.win10.xml;." ^
    --add-data "build_stage\sysmon_versions.json;." ^
    !CERT_ARG! ^
    !MTLS_ARG! ^
    !SYSMON_ARG! ^
    agent\agent.py

if errorlevel 1 (
    echo [!] Build failed.
    exit /b 1
)

REM --- Verify the exe before packaging it -----------------------------------
echo.
echo [*] Verifying build...
python build\verify_build.py dist\SysmonStreamer.exe
if errorlevel 1 (
    echo [!] Build verification failed -- see above. Not packaging a bad exe.
    exit /b 1
)

REM --- Assemble the deployable folder --------------------------------------
echo.
echo [*] Assembling deployment package...
if exist deploy rmdir /s /q deploy
mkdir deploy
copy /y dist\SysmonStreamer.exe deploy\ >nul
copy /y Install.bat              deploy\ >nul
copy /y Uninstall.bat            deploy\ >nul
copy /y README.md                deploy\ >nul

powershell -NoProfile -Command ^
  "Compress-Archive -Path 'deploy\*' -DestinationPath 'SysmonStreamer-Deploy.zip' -Force"

echo.
echo [+] Build complete: dist\SysmonStreamer.exe
echo.
echo     Deploy that single file to endpoints and run it. It will:
echo       - prompt for Administrator rights via UAC
echo       - detect the Windows version and pick the matching Sysmon track
echo       - Authenticode-verify the binary before installing it
echo       - install Sysmon with the schema-matched config
echo       - register a boot task so it survives reboots
echo       - stream events to the collector in agent.json
echo.
echo [+] Deployable package: SysmonStreamer-Deploy.zip
echo     Contains SysmonStreamer.exe + Install.bat + Uninstall.bat.
echo     Everything else (configs, certs, Sysmon binaries) is INSIDE the exe.
echo.
echo     On each endpoint: unzip, double-click Install.bat.
echo     Dry run first:      SysmonStreamer.exe plan
echo     Then connectivity:  SysmonStreamer.exe test
echo.
endlocal
