@echo off
setlocal
set "ROOT=%~dp0.."
set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v3.5\csc.exe"
if not exist "%CSC%" set "CSC=%SystemRoot%\Microsoft.NET\Framework\v3.5\csc.exe"
if not exist "%CSC%" exit /b 2
if not exist "%~dp0bin" mkdir "%~dp0bin"
"%CSC%" /nologo /codepage:65001 /target:exe /platform:x86 /main:WatchV1GuardTests /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.ServiceProcess.dll /r:System.Management.dll /out:"%~dp0bin\WatchV1GuardTests.exe" "%ROOT%\client\WatermarkClient.cs" "%ROOT%\client\WatermarkGuard.cs" "%ROOT%\client\WatermarkOverlay.cs" "%ROOT%\WatermarkService.cs" "%ROOT%\WatermarkService.WatchV1.cs" "%ROOT%\WatchV1Protocol.cs" "%ROOT%\WatermarkClient.IdentityV1.cs" "%ROOT%\WatermarkClient.PolicyCacheV1.cs" "%ROOT%\EvidenceCrypto.cs" "%ROOT%\ScreenVault.cs" "%ROOT%\StoragePaths.cs" "%ROOT%\ConfigBaked.cs" "%~dp0WatchV1GuardTests.cs"
if errorlevel 1 exit /b 1
rem Keep service-log and install-root probes inside the isolated test bundle, never the real install.
set "NG_INSTALL_ROOT=%~dp0bin"
"%~dp0bin\WatchV1GuardTests.exe" %*
