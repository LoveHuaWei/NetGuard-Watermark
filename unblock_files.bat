@echo off
setlocal
cd /d "%~dp0"
title NetGuard File Unlock Tool
color 0A

echo ======================================================================
echo          NetGuard - Unblocking files, Zone.Identifier
echo ======================================================================
echo.

powershell -ExecutionPolicy Bypass -NoProfile -Command "Get-ChildItem -LiteralPath '%~dp0' -Recurse | Unblock-File" 2>nul

echo [OK] Files unblocked successfully!
echo.
echo Please run build_all.bat now.
echo ======================================================================
echo.
pause
