@echo off
setlocal enabledelayedexpansion
title NetGuard 水印策略服务端 v2.25
set "ELEVATED=0"
echo %* | findstr /i /c:"/elevated" >nul 2>&1
if not errorlevel 1 set "ELEVATED=1"

cd /d "%~dp0"

:: v2.25 管理员判定改为"多信号", 任一成立即认定已具备管理员权限。
::   单靠 net session 会误判: 它需要 SMB Server 服务在跑, 而加固过的内网机器
::   常把 Server 服务禁用 -> 真管理员被当成非管理员 -> 反复自提权 -> 疯狂弹窗。
net session >nul 2>&1
if not errorlevel 1 goto :ADMIN_OK
fsutil dirty query %SystemDrive% >nul 2>&1
if not errorlevel 1 goto :ADMIN_OK
whoami /groups 2>nul | findstr /c:"S-1-16-12288" >nul 2>&1
if not errorlevel 1 goto :ADMIN_OK
if "!ELEVATED!"=="1" goto :NG_NEED_ADMIN
if exist "%SystemRoot%\system32\windowspowershell\v1.0\powershell.exe" (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '/elevated' -Verb RunAs" >nul 2>&1
    if not errorlevel 1 exit /b 0
)
:NG_NEED_ADMIN
echo [X] 需要管理员权限: 监听 8888 与 8889 端口必须以管理员身份运行。
pause
exit /b 1
:ADMIN_OK

echo 服务启动后请勿关闭本窗口 [关闭窗口即服务下线]。
echo   Web 控制台 : http://127.0.0.1:8888
echo   TCP 广播   : 8889
echo.
WatermarkServer.exe
echo.
echo [X] 服务进程已退出。若为端口占用或权限错误, 请检查后重试。
pause
