@echo off
setlocal EnableExtensions
rem Build NetGuardClientSetup.exe without the legacy full build or baked config.
rem Usage: build_singlefile_installer.cmd [payload-directory] [output-exe]
rem Defaults: release\client and release\client\NetGuardClientSetup.exe.
rem The input directory must contain the eleven audited delivery files.
rem The CLR companion is copied next to OUTPUT as <output-exe>.config, since
rem the CLR loads <exename>.exe.config from the exe's own directory.
rem Exit codes: 0 built, 1 build/payload failure, 2 usage/toolchain error.
set "ROOT=%~dp0"
if not "%~3"=="" (
    echo Usage: build_singlefile_installer.cmd [payload-directory] [output-exe]
    exit /b 2
)
set "PAYLOAD=%~1"
if not defined PAYLOAD set "PAYLOAD=%ROOT%release\client"
set "OUTPUT=%~2"
if not defined OUTPUT set "OUTPUT=%ROOT%release\client\NetGuardClientSetup.exe"
for %%I in ("%PAYLOAD%") do set "PAYLOAD=%%~fI"
for %%I in ("%OUTPUT%") do set "OUTPUT=%%~fI"
set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v3.5\csc.exe"
if not exist "%CSC%" set "CSC=%SystemRoot%\Microsoft.NET\Framework\v3.5\csc.exe"
if not exist "%CSC%" (
    echo [X] .NET Framework 3.5 csc.exe not found
    exit /b 2
)
if not defined TEMP (
    echo [X] TEMP is required for the isolated manifest-helper build
    exit /b 2
)
if not exist "%PAYLOAD%\install.cmd" (
    echo [X] Payload directory is missing install.cmd: %PAYLOAD%
    exit /b 1
)
if exist "%PAYLOAD%\bin\_names.cmd" (
    echo [X] bin\_names.cmd found: renamed builds must use the folder package
    exit /b 1
)
for %%I in ("%OUTPUT%") do set "OUTDIR=%%~dpI"
if not exist "%OUTDIR%" (
    echo [X] Output directory does not exist: %OUTDIR%
    exit /b 1
)
set "WORK=%TEMP%\ng-singlefile-build-%RANDOM%-%RANDOM%"
if exist "%WORK%" (
    echo [X] Temporary build directory already exists: %WORK%
    exit /b 1
)
mkdir "%WORK%" || exit /b 1
set "RC=1"

"%CSC%" /nologo /codepage:65001 /target:exe /platform:anycpu /main:NetGuard.SingleFile.ManifestBuilderMain /r:System.dll /out:"%WORK%\ManifestBuilder.exe" "%ROOT%SingleFileInstaller.cs" "%ROOT%SingleFileInstallerManifest.cs"
if errorlevel 1 goto :CLEANUP
"%WORK%\ManifestBuilder.exe" "%PAYLOAD%" "%WORK%\payload.sha256"
if errorlevel 1 goto :CLEANUP

"%CSC%" /nologo /codepage:65001 /target:exe /platform:anycpu /optimize+ /main:NetGuard.SingleFile.InstallerMain /r:System.dll /out:"%OUTPUT%" ^
 /resource:"%PAYLOAD%\install.cmd",NetGuard.Payload.install.cmd ^
 /resource:"%PAYLOAD%\bin\WatermarkOverlay.exe",NetGuard.Payload.bin.WatermarkOverlay.exe ^
 /resource:"%PAYLOAD%\bin\WatermarkOverlay.exe.config",NetGuard.Payload.bin.WatermarkOverlay.exe.config ^
 /resource:"%PAYLOAD%\bin\WatermarkGuard.exe",NetGuard.Payload.bin.WatermarkGuard.exe ^
 /resource:"%PAYLOAD%\bin\WatermarkGuard.exe.config",NetGuard.Payload.bin.WatermarkGuard.exe.config ^
 /resource:"%PAYLOAD%\bin\WatermarkService.exe",NetGuard.Payload.bin.WatermarkService.exe ^
 /resource:"%PAYLOAD%\bin\WatermarkService.exe.config",NetGuard.Payload.bin.WatermarkService.exe.config ^
 /resource:"%PAYLOAD%\bin\_version.cmd",NetGuard.Payload.bin._version.cmd ^
 /resource:"%PAYLOAD%\bin\uninstall.cmd",NetGuard.Payload.bin.uninstall.cmd ^
 /resource:"%PAYLOAD%\bin\diagnose.cmd",NetGuard.Payload.bin.diagnose.cmd ^
 /resource:"%PAYLOAD%\bin\export_shots.cmd",NetGuard.Payload.bin.export_shots.cmd ^
 /resource:"%WORK%\payload.sha256",NetGuard.Payload.payload.sha256 ^
 "%ROOT%SingleFileInstaller.cs"
if errorlevel 1 goto :CLEANUP
copy /y "%ROOT%NetGuardClientSetup.exe.config" "%OUTPUT%.config" >nul
if errorlevel 1 goto :CLEANUP
set "RC=0"
echo [OK] Built %OUTPUT% with eleven payload files and payload.sha256

:CLEANUP
if exist "%WORK%" rmdir /s /q "%WORK%"
if exist "%WORK%" (
    echo [X] Could not clean temporary build directory: %WORK%
    set "RC=1"
)
exit /b %RC%
