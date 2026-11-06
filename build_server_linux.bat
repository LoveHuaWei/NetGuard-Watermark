@echo off
rem ============================================================================
rem NetGuard v3.0 - build the Linux native self-contained server package
rem Produces: release\server\linux-arm64\NetGuardServer (single-file, ~70MB)
rem           + release\NetGuard-server-linux-arm64-v3.0.zip (ship-to-Kylin zip)
rem Target   : Galaxy Kylin V10 (aarch64/ARM64) - zero runtime deps on target
rem Requires : .NET 8 SDK (user-scope install OK; auto-searched below)
rem Also runs: a win-x64 publish for local smoke verification (same source)
rem
rem v3.0.3: double-click friendly - dotnet searched in several known locations
rem         (elevated "run as administrator" no longer breaks discovery), every
rem         exit path pauses so the window never flashes away silently, and the
rem         ship-to-Kylin zip is produced automatically.
rem ============================================================================
setlocal EnableExtensions EnableDelayedExpansion
title NetGuard Linux server package builder (v3.0)
set "ROOT=%~dp0"
cd /d "%ROOT%"

echo ======================================================================
echo  NetGuard v3.0 - Kylin V10 (linux-arm64) server package builder
echo ======================================================================
echo.

rem -- locate dotnet: elevated runs point LOCALAPPDATA at the admin profile,
rem    so also check ProgramFiles and every user profile before giving up --
set "DOTNET="
if exist "%LOCALAPPDATA%\Microsoft\dotnet\dotnet.exe" set "DOTNET=%LOCALAPPDATA%\Microsoft\dotnet\dotnet.exe"
if not defined DOTNET if exist "%ProgramFiles%\dotnet\dotnet.exe" set "DOTNET=%ProgramFiles%\dotnet\dotnet.exe"
if not defined DOTNET (
    for /d %%U in ("%SystemDrive%\Users\*") do (
        if not defined DOTNET if exist "%%U\AppData\Local\Microsoft\dotnet\dotnet.exe" set "DOTNET=%%U\AppData\Local\Microsoft\dotnet\dotnet.exe"
    )
)
if not defined DOTNET (
    where dotnet >nul 2>&1
    if not errorlevel 1 set "DOTNET=dotnet"
)
if not defined DOTNET (
    color 0C
    echo [X] .NET 8 SDK not found - searched LOCALAPPDATA, ProgramFiles, all user profiles, PATH.
    echo     Install it once - the exact two commands are in README section 17.5.
    echo     Summary: download https://dot.net/v1/dotnet-install.ps1 then run it with
    echo     -Channel 8.0 -InstallDir pointing to any folder this script can find.
    echo.
    pause
    exit /b 1
)
echo [1/5] .NET SDK found: %DOTNET%
for /f "delims=" %%V in ('"%DOTNET%" --version 2^>nul') do echo       SDK version: %%V
echo.

echo [2/5] Publishing linux-arm64 self-contained single-file (1-3 min)...
"%DOTNET%" publish server-dotnet\NetGuardServer.csproj -c Release -r linux-arm64 --self-contained true ^
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:PublishTrimmed=false ^
  -o server-dotnet\publish\linux-arm64
if errorlevel 1 (
    color 0C
    echo [X] linux-arm64 publish failed - see errors above.
    pause
    exit /b 2
)
echo       done.
echo.

echo [3/5] Publishing win-x64 self-contained (local smoke build)...
"%DOTNET%" publish server-dotnet\NetGuardServer.csproj -c Release -r win-x64 --self-contained true ^
  -o server-dotnet\publish\win-x64
if errorlevel 1 (
    color 0C
    echo [X] win-x64 publish failed - see errors above.
    pause
    exit /b 3
)
echo       done.
echo.

echo [4/5] Assembling release\server\linux-arm64 ...
set "OUT=%ROOT%release\server\linux-arm64"
if not exist "%OUT%" mkdir "%OUT%"
copy /y server-dotnet\publish\linux-arm64\NetGuardServer "%OUT%\" >nul
copy /y "%ROOT%templates\start_server.sh" "%OUT%\" >nul
copy /y "%ROOT%templates\netguard-server.service" "%OUT%\" >nul
copy /y "%ROOT%release\server\index.html" "%OUT%\" >nul
copy /y "%ROOT%release\server\login.html" "%OUT%\" >nul
if not exist "%OUT%\NetGuardServer" (
    color 0C
    echo [X] NetGuardServer missing after copy - abort.
    pause
    exit /b 4
)
for %%A in ("%OUT%\NetGuardServer") do echo       NetGuardServer: %%~zA bytes
echo.

echo [5/5] Packing ship-to-Kylin zip ...
set "ZIP=%ROOT%release\NetGuard-server-linux-arm64-v3.0.zip"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Compress-Archive -Path '%OUT%\*' -DestinationPath '%ZIP%' -Force" >nul 2>&1
if errorlevel 1 (
    color 0C
    echo [X] zip packing failed - the linux-arm64 folder is still usable.
    pause
    exit /b 5
)
for %%A in ("%ZIP%") do echo       zip: %%~zA bytes  %ZIP%
echo.
echo ======================================================================
echo  [OK] All done. Deliverable: release\NetGuard-server-linux-arm64-v3.0.zip
echo  Ship to Kylin V10:
echo    1) copy the zip to the server, unzip it
echo    2) sudo install -d -o netguard -g netguard -m 0750 /opt/netguard/server
echo    3) sudo cp NetGuardServer start_server.sh netguard-server.service index.html login.html /opt/netguard/server/
echo    4) sudo chmod +x /opt/netguard/server/NetGuardServer /opt/netguard/server/start_server.sh
echo    5) systemd + firewall steps: see README "Linux server" section
echo ======================================================================
echo.
pause
endlocal
exit /b 0
