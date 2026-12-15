@echo off
rem ============================================================================
rem NetGuard v3.0 - build the Kylin V10 headless client packages (phase 0/1)
rem Produces: client-dotnet\publish\win-x64\NetGuardKylinClient.exe
rem             (self-contained single-file, local smoke on the build machine)
rem           client-dotnet\publish\linux-arm64\NetGuardKylinClient
rem             (self-contained single-file, ship-to-Kylin, do NOT run on Windows)
rem           + templates\netguard-kylin-client.service copied into both folders
rem Target   : Galaxy Kylin V10 (aarch64/ARM64) headless client foundation
rem Requires : .NET 8 SDK (user-scope install OK; auto-searched below, same
rem            probe order as build_server_linux.bat)
rem Offline  : NuGet cache probe order NG_NUGET_PACKAGES env var, then the
rem            repo-local folder "nuget-cache", then the default user profile.
rem            This script NEVER installs or downloads anything: the
rem            linux-arm64 runtime packs must already be in the resolved cache
rem            (copy "%USERPROFILE%\.nuget\packages" into the repo-local folder
rem            "nuget-cache" to move the build machine offline, same recipe as
rem            build_server_linux.bat).
rem Output   : everything goes to client-dotnet\publish only - nothing is
rem            written to the release tree, so the Windows .NET 3.5 client
rem            deliverable in the release folder is untouched.
rem ============================================================================

setlocal EnableExtensions EnableDelayedExpansion
set "DOTNET_CLI_TELEMETRY_OPTOUT=1"
set "DOTNET_NOLOGO=1"
title NetGuard Kylin client package builder (v3.0)
set "ROOT=%~dp0"
cd /d "%ROOT%"

echo ======================================================================
echo  NetGuard v3.0 - Kylin V10 (linux-arm64) headless client builder
echo  Phase 0/1 foundation: --self-check/--version core only, no X11
echo  watermark, no Watch daemon. See README section 18 for boundaries.
echo ======================================================================
echo.

rem -- locate dotnet (same portable order as build_server_linux.bat) --
set "DOTNET="
if defined NG_DOTNET if exist "%NG_DOTNET%" set "DOTNET=%NG_DOTNET%"
if not defined DOTNET if exist "%ROOT%dotnet\dotnet.exe" set "DOTNET=%ROOT%dotnet\dotnet.exe"
if not defined DOTNET if exist "%LOCALAPPDATA%\Microsoft\dotnet\dotnet.exe" set "DOTNET=%LOCALAPPDATA%\Microsoft\dotnet\dotnet.exe"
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
    echo [X] .NET 8 SDK not found - searched NG_DOTNET, repo-local dotnet folder,
    echo     LOCALAPPDATA, ProgramFiles, all user profiles, PATH.
    echo     This script never downloads one. Install the SDK once on the build
    echo     machine, see README section 17.6, or copy an existing user-scope SDK
    echo     folder into the repo-local folder "dotnet", or set NG_DOTNET to the
    echo     full path of dotnet.exe.
    echo.
    pause
    exit /b 1
)
echo [1/5] .NET SDK found: %DOTNET%
for /f "delims=" %%V in ('"%DOTNET%" --version 2^>nul') do echo       SDK version: %%V

rem -- portable NuGet cache (offline restore reuses it, nothing is downloaded) --
if not defined NG_NUGET_PACKAGES if exist "%ROOT%nuget-cache" set "NG_NUGET_PACKAGES=%ROOT%nuget-cache"
if defined NG_NUGET_PACKAGES (
    set "NUGET_PACKAGES=%NG_NUGET_PACKAGES%"
    echo       NuGet cache portable: %NG_NUGET_PACKAGES%
) else (
    echo       NuGet cache: default user profile - %USERPROFILE%\.nuget\packages
)
echo.

rem -- bake the uninstall password MD5 into the compiled Kylin client source --
set "CFG_UPWD="
if defined NG_UNINSTALL_PWD set "CFG_UPWD=!NG_UNINSTALL_PWD!"
if not defined CFG_UPWD set /p "CFG_UPWD=    Uninstall password (ASCII only, Enter = default 666888): "
if not defined CFG_UPWD set "CFG_UPWD=666888"
> "%TEMP%\ng_kylin_pwd.txt" echo !CFG_UPWD!
set "BAKE_HASH="
for /f "tokens=1" %%h in ('certutil -hashfile "%TEMP%\ng_kylin_pwd.txt" MD5 ^| findstr /r /c:"^[0-9a-f]...............................$"') do (
    if not defined BAKE_HASH set "BAKE_HASH=%%h"
)
del /f /q "%TEMP%\ng_kylin_pwd.txt" >nul 2>&1
if not defined BAKE_HASH (
    echo      - [WARN] certutil failed - fallback to default password 666888
    > "%TEMP%\ng_kylin_pwd_default.txt" echo 666888
    for /f "tokens=1" %%d in ('certutil -hashfile "%TEMP%\ng_kylin_pwd_default.txt" MD5 ^| findstr /r /c:"^[0-9a-f]...............................$"') do (
        if not defined BAKE_HASH set "BAKE_HASH=%%d"
    )
    del /f /q "%TEMP%\ng_kylin_pwd_default.txt" >nul 2>&1
)
if not defined BAKE_HASH (
    echo      - [WARN] certutil unavailable - using built-in constant MD5 of 666888
    set "BAKE_HASH=4785507d686d918efb022c81796ea945"
)
> "%ROOT%client-dotnet\KylinClient.Baked.cs" (
    echo // AUTO-GENERATED by build_client_kylin.bat bake step - do not edit by hand.
    echo // Baked deployment parameters compiled into the Kylin client.
    echo internal static class KylinBakedConfig
    echo {
    echo     public const string UninstallKeyHash = "!BAKE_HASH!";
    echo }
)
echo      - [OK] Baked KylinClient.Baked.cs: uninstall_key=[MD5 hash]
echo.

echo [2/5] Restoring and publishing linux-arm64 from the local cache only...
if not exist "%ROOT%client-dotnet\publish\.offline-source" mkdir "%ROOT%client-dotnet\publish\.offline-source"
"%DOTNET%" restore client-dotnet\NetGuardKylinClient.csproj -r linux-arm64 --source "%ROOT%client-dotnet\publish\.offline-source"
if errorlevel 1 (
    color 0C
    echo [X] linux-arm64 offline restore failed - populate the NuGet cache first.
    pause
    exit /b 2
)
"%DOTNET%" publish client-dotnet\NetGuardKylinClient.csproj -c Release -r linux-arm64 --self-contained true --no-restore ^
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:PublishTrimmed=false ^
  -o client-dotnet\publish\linux-arm64
if errorlevel 1 (
    color 0C
    echo [X] linux-arm64 publish failed - see errors above.
    pause
    exit /b 2
)
echo       done.
echo.

echo [3/5] Restoring and publishing win-x64 from the local cache only...
"%DOTNET%" restore client-dotnet\NetGuardKylinClient.csproj -r win-x64 --source "%ROOT%client-dotnet\publish\.offline-source"
if errorlevel 1 (
    color 0C
    echo [X] win-x64 offline restore failed - populate the NuGet cache first.
    pause
    exit /b 3
)
"%DOTNET%" publish client-dotnet\NetGuardKylinClient.csproj -c Release -r win-x64 --self-contained true --no-restore ^
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:PublishTrimmed=false ^
  -o client-dotnet\publish\win-x64
if errorlevel 1 (
    color 0C
    echo [X] win-x64 publish failed - see errors above.
    pause
    exit /b 3
)
echo       done.
echo.

echo [4/5] Assembling packages (binary + systemd unit only)...
if exist "client-dotnet\publish\linux-arm64\*.pdb" del /q "client-dotnet\publish\linux-arm64\*.pdb"
if exist "client-dotnet\publish\win-x64\*.pdb" del /q "client-dotnet\publish\win-x64\*.pdb"
copy /y "%ROOT%templates\netguard-kylin-client.service" "%ROOT%client-dotnet\publish\linux-arm64\" >nul
copy /y "%ROOT%templates\netguard-kylin-client.service" "%ROOT%client-dotnet\publish\win-x64\" >nul
if not exist "%ROOT%client-dotnet\publish\linux-arm64\NetGuardKylinClient" (
    color 0C
    echo [X] linux-arm64 NetGuardKylinClient missing after publish - abort.
    pause
    exit /b 4
)
if not exist "%ROOT%client-dotnet\publish\win-x64\NetGuardKylinClient.exe" (
    color 0C
    echo [X] win-x64 NetGuardKylinClient.exe missing after publish - abort.
    pause
    exit /b 4
)
for %%A in ("%ROOT%client-dotnet\publish\linux-arm64\NetGuardKylinClient") do echo       linux-arm64 NetGuardKylinClient: %%~zA bytes
for %%A in ("%ROOT%client-dotnet\publish\win-x64\NetGuardKylinClient.exe") do echo       win-x64 NetGuardKylinClient.exe: %%~zA bytes
echo.

echo [5/5] Local smoke (win-x64 only; the linux-arm64 binary must NOT be
echo       executed on Windows - verify ELF/size/content on the Kylin target)...
"%ROOT%client-dotnet\publish\win-x64\NetGuardKylinClient.exe" --self-check
if errorlevel 1 (
    color 0C
    echo [X] win-x64 --self-check failed.
    pause
    exit /b 5
)
"%ROOT%client-dotnet\publish\win-x64\NetGuardKylinClient.exe" --version
if errorlevel 1 (
    color 0C
    echo [X] win-x64 --version failed.
    pause
    exit /b 5
)
echo.
echo ======================================================================
echo  [OK] All done. Packages (client-dotnet\publish only):
echo    win-x64\NetGuardKylinClient.exe + netguard-kylin-client.service
echo      - proven only on THIS Windows build machine (smoke above)
echo    linux-arm64\NetGuardKylinClient + netguard-kylin-client.service
echo      - ship to Kylin V10: install under /opt/netguard/client,
echo        install the unit with systemd; ALL real Kylin behavior
echo        (systemd, X11, permissions) is not_run until field validation.
echo ======================================================================
echo.
pause
endlocal
exit /b 0
