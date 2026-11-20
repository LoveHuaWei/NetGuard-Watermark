@echo off
setlocal
rem NetGuard visual installer Task 1: compile the real product source
rem (SetupWizard.cs) with the test bundle into one .NET 3.5 / C# 3 exe.
rem Exit codes: 0 all green, 1 compile or test failure, 2 toolchain missing.
set "ROOT=%~dp0.."
set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v3.5\csc.exe"
if not exist "%CSC%" set "CSC=%SystemRoot%\Microsoft.NET\Framework\v3.5\csc.exe"
if not exist "%CSC%" (
    echo [X] .NET Framework 3.5 csc.exe not found
    exit /b 2
)
if not exist "%~dp0bin" mkdir "%~dp0bin"
"%CSC%" /nologo /codepage:65001 /target:exe /platform:x86 /main:SetupWizardTests /r:System.dll /out:"%~dp0bin\SetupWizardTests.exe" "%ROOT%\SetupWizard.cs" "%~dp0SetupWizardTests.cs"
if errorlevel 1 exit /b 1
"%~dp0bin\SetupWizardTests.exe" %*
