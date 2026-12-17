@echo off
setlocal
set "ROOT=%~dp0.."
set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v3.5\csc.exe"
if not exist "%CSC%" set "CSC=%SystemRoot%\Microsoft.NET\Framework\v3.5\csc.exe"
if not exist "%CSC%" exit /b 2
if not exist "%~dp0bin" mkdir "%~dp0bin"
"%CSC%" /nologo /codepage:65001 /target:exe /platform:x86 /main:WatermarkRenderingTests /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /out:"%~dp0bin\WatermarkRenderingTests.exe" "%ROOT%\client\WatermarkOverlay.cs" "%ROOT%\client\WatermarkGuard.cs" "%ROOT%\EvidenceCrypto.cs" "%ROOT%\ScreenVault.cs" "%ROOT%\StoragePaths.cs" "%ROOT%\WatermarkClient.IdentityV1.cs" "%ROOT%\WatermarkClient.PolicyCacheV1.cs" "%ROOT%\ConfigBaked.cs" "%~dp0WatermarkRenderingTests.cs"
if errorlevel 1 exit /b 1
"%~dp0bin\WatermarkRenderingTests.exe" %*
