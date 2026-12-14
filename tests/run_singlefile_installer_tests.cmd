@echo off
setlocal EnableExtensions
rem NetGuard single-file installer tests: compile the real C# 3.5 source,
rem build a fixture installer with eleven harmless payload files, then run
rem isolated behavioral/resource tests. The fixture install.cmd is NEVER run.
rem Exit codes: 0 all green, 1 build/test failure, 2 toolchain missing.
set "ROOT=%~dp0.."
set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v3.5\csc.exe"
if not exist "%CSC%" set "CSC=%SystemRoot%\Microsoft.NET\Framework\v3.5\csc.exe"
if not exist "%CSC%" (
    echo [X] .NET Framework 3.5 csc.exe not found
    exit /b 2
)
if not exist "%~dp0bin" mkdir "%~dp0bin"
set "WORK=%~dp0bin\singlefile-tests"
if exist "%WORK%" rmdir /s /q "%WORK%"
if exist "%WORK%" exit /b 1
mkdir "%WORK%\payload\bin" || exit /b 1
mkdir "%WORK%\temp" || exit /b 1
mkdir "%WORK%\tmp" || exit /b 1
mkdir "%WORK%\sentinel" || exit /b 1

>"%WORK%\payload\install.cmd" echo @echo off
>>"%WORK%\payload\install.cmd" echo rem TEST FIXTURE ONLY - NEVER EXECUTED
for %%F in (WatermarkOverlay WatermarkGuard WatermarkService) do (
    >"%WORK%\payload\bin\%%F.exe" echo fixture-%%F
    for /l %%N in (1,1,160) do >>"%WORK%\payload\bin\%%F.exe" echo 0123456789ABCDEF0123456789ABCDEF
    >"%WORK%\payload\bin\%%F.exe.config" echo ^<configuration/^>
)
for %%F in (_version uninstall diagnose export_shots) do (
    >"%WORK%\payload\bin\%%F.cmd" echo rem fixture-%%F - never executed
)
>"%WORK%\sentinel\NetGuard_install.log" echo ISOLATED-SENTINEL-DO-NOT-CHANGE

"%CSC%" /nologo /codepage:65001 /target:exe /platform:anycpu /main:SingleFileInstallerTests /r:System.dll /out:"%~dp0bin\SingleFileInstallerTests.exe" "%ROOT%\SingleFileInstaller.cs" "%~dp0SingleFileInstallerTests.cs"
if errorlevel 1 exit /b 1

rem TEMP/TMP are redirected to two DIFFERENT isolated roots before the build
rem and all tests, so the production wrapper must read %TEMP% (not TMP-first
rem Path.GetTempPath()) and has no route to the machine's real TEMP.
set "TEMP=%WORK%\temp"
set "TMP=%WORK%\tmp"
set "NG_TEST_INSTALL_LOG_SENTINEL=%WORK%\sentinel\NetGuard_install.log"
call "%ROOT%\build_singlefile_installer.cmd" "%WORK%\payload" "%WORK%\NetGuardClientSetup.exe"
if errorlevel 1 exit /b 1

"%~dp0bin\SingleFileInstallerTests.exe" --built-installer "%WORK%\NetGuardClientSetup.exe" %*
exit /b %ERRORLEVEL%
