@echo off
setlocal
set "ROOT=%~dp0.."
set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v3.5\csc.exe"
if not exist "%CSC%" set "CSC=%SystemRoot%\Microsoft.NET\Framework\v3.5\csc.exe"
if not exist "%CSC%" exit /b 2
if not exist "%~dp0bin" mkdir "%~dp0bin"
"%CSC%" /nologo /codepage:65001 /target:exe /platform:x86 /main:WatchV1ClientTests /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /out:"%~dp0bin\WatchV1ClientTests.exe" "%ROOT%\WatchV1Protocol.cs" "%ROOT%\WatermarkClient.IdentityV1.cs" "%ROOT%\WatermarkClient.PolicyCacheV1.cs" "%ROOT%\client\WatermarkGuard.cs" "%ROOT%\EvidenceCrypto.cs" "%ROOT%\ScreenVault.cs" "%ROOT%\StoragePaths.cs" "%ROOT%\ConfigBaked.cs" "%ROOT%\client\WatermarkOverlay.cs" "%ROOT%\WatermarkService.WatchV1.cs" "%~dp0WatchV1ClientTests.cs"
if errorlevel 1 exit /b 1
"%~dp0bin\WatchV1ClientTests.exe" %*
