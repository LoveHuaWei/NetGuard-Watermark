@echo off
rem ============================================================================
rem NetGuard v2.28 - build the single-file client setup (NetGuard-Setup.exe)
rem Prereq: release\client has the 3 exes/3 configs/4 cmd scripts built already.
rem The setup embeds all payloads and runs install.cmd /silent /elevated.
rem ============================================================================
setlocal EnableExtensions EnableDelayedExpansion
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
cd /d "%ROOT%"

set "CSC=%WINDIR%\Microsoft.NET\Framework\v3.5\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework64\v3.5\csc.exe"
if not exist "%CSC%" (
  echo [X] .NET Framework 3.5 csc.exe not found.
  exit /b 1
)

set "PAYLOAD=%ROOT%\release\client"
set "OUT=%ROOT%\release\NetGuard-Setup.exe"
if exist "%OUT%" del /f /q "%OUT%"

set "RES="
for %%F in (WatermarkOverlay.exe WatermarkGuard.exe WatermarkService.exe WatermarkOverlay.exe.config WatermarkGuard.exe.config WatermarkService.exe.config install.cmd uninstall.cmd diagnose.cmd export_shots.cmd) do (
  if not exist "%PAYLOAD%\%%F" (
    echo [X] missing payload: %PAYLOAD%\%%F
    exit /b 2
  )
  set "RES=!RES! /resource:"%PAYLOAD%\%%F",%%F"
)

echo [*] compiling %OUT%
"%CSC%" /nologo /codepage:65001 /target:winexe /platform:anycpu /optimize+ ^
  /win32manifest:"%ROOT%\setup\app.manifest" ^
  /r:System.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll ^
  /out:"%OUT%" "%ROOT%\setup\NetGuardSetup.cs" !RES!
if errorlevel 1 (
  echo [X] setup compile failed.
  exit /b 3
)

copy /y "%OUT%" "%PAYLOAD%\NetGuard-Setup.exe" >nul
echo [OK] %OUT%
echo [OK] %PAYLOAD%\NetGuard-Setup.exe
endlocal
exit /b 0
