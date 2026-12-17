@echo off
setlocal enabledelayedexpansion
title NetGuard Watermark Compiler v3.0
color 0A
cd /d "%~dp0"

echo ======================================================================
echo    NetGuard Watermark System - Offline Compiler v3.0
echo    Client: .NET 3.5 REQUIRED [Win7 zero-install / XP SP3 compatible; 4.x only with NG_ALLOW_CLR4=1]
echo ======================================================================
echo.

:: ── 1. 定位 C# 编译器: 客户端必须 .NET 3.5 [Win7 免装直接跑 / XP 离线装 3.5] ──
:: FIX BLD-01: 找不到 3.5 csc 时默认报错退出; 仅当显式 set NG_ALLOW_CLR4=1 才允许 4.x 回退.
set "CSC="
if exist "%SystemRoot%\Microsoft.NET\Framework64\v3.5\csc.exe" set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v3.5\csc.exe"
if not defined CSC if exist "%SystemRoot%\Microsoft.NET\Framework\v3.5\csc.exe" set "CSC=%SystemRoot%\Microsoft.NET\Framework\v3.5\csc.exe"
if not defined CSC if exist "%WINDIR%\Microsoft.NET\Framework64\v3.5\csc.exe" set "CSC=%WINDIR%\Microsoft.NET\Framework64\v3.5\csc.exe"
if not defined CSC if exist "%WINDIR%\Microsoft.NET\Framework\v3.5\csc.exe" set "CSC=%WINDIR%\Microsoft.NET\Framework\v3.5\csc.exe"
if defined CSC goto :CSC_READY
if /i not "!NG_ALLOW_CLR4!"=="1" (
    color 0C
    echo [ERROR] Microsoft .NET Framework 3.5 compiler csc.exe not found.
    echo         客户端必须用 .NET 3.5 编译, XP SP3 与未装 4.x 的 Win7 才能运行.
    echo         1. 请先启用 .NET Framework 3.5 - 控制面板 - 程序 - 启用或关闭 Windows 功能;
    echo         2. 仅本机调试且无 XP 终端时, 可先执行 set NG_ALLOW_CLR4=1 再运行本脚本.
    echo.
    pause
    exit /b 1
)
:: FIX BLD-01: 显式 NG_ALLOW_CLR4=1 才允许回退 4.x (4.x csc 产物 CLR 头为 v4)
if not defined CSC if exist "%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not defined CSC if exist "%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\csc.exe" set "CSC=%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not defined CSC if exist "%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not defined CSC if exist "%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not defined CSC (
    for /f "delims=" %%i in ('where csc.exe 2^>nul') do (
        if not defined CSC set "CSC=%%i"
    )
)
if not defined CSC (
    color 0C
    echo [ERROR] Cannot find Microsoft .NET Framework compiler csc.exe!
    echo Please enable .NET Framework 3.5 or set NG_ALLOW_CLR4=1 for 4.x fallback.
    echo.
    pause
    exit /b 1
)
:CSC_READY
echo [*] Found Compiler: "!CSC!"
:: FIX BLD-01: 4.x csc 产物无法在 XP/仅装 .NET 3.5 的 Win7 运行, 给现场醒目提示
echo !CSC! | findstr /i "v4.0.30319" >nul 2>&1
if not errorlevel 1 (
    color 0E
    echo [WARN] 当前使用 .NET 4.x csc: 产物无法在 XP SP3 / 仅装 .NET 3.5 的 Win7 上运行.
    echo [WARN] 上线前请换用已启用 .NET 3.5 的构建机重新构建.
    color 0A
)
echo.

:: ------------------------------------------------------------------
:: FIX BLD-03: 发布版本单一来源 [version.txt]
::   version.txt 只用于发布清单的版本号: 不改页面 footer, 不影响 Console 页面版本门禁 [当前 v3.0].
::   缺失时自动创建 3.0 [ASCII + LF + 无 BOM], 内容只允许数字和点.
:: ------------------------------------------------------------------
echo ------------------------------------------------------------------
echo  [Step V] Release version [single source: version.txt]
echo ------------------------------------------------------------------
set "NG_VERSION="
if not exist "version.txt" (
    echo      - [WARN] version.txt missing - creating default 3.0
    set "NG_VERSEED=3.0"
    powershell -NoProfile -Command "$t='!NG_VERSEED!'+[char]10; [System.IO.File]::WriteAllText('version.txt',$t)" >nul 2>&1
    if not exist "version.txt" (
        > "version.txt" echo !NG_VERSEED!
        echo      - [WARN] PowerShell unavailable - version.txt created with CRLF line ending
    )
)
for /f "usebackq delims=" %%v in ("version.txt") do if not defined NG_VERSION set "NG_VERSION=%%v"
set "NG_VERSION=!NG_VERSION: =!"
if not defined NG_VERSION (
    color 0C
    echo ======================================================================
    echo  [ERROR] version.txt is empty or unreadable - build aborted.
    echo ======================================================================
    echo  Fix: save version.txt as ASCII or UTF-8 without BOM, one line, e.g. 3.0
    echo.
    pause
    exit /b 1
)
set "NG_VCHK="
for /f "eol= delims=0123456789." %%x in ("!NG_VERSION!") do set "NG_VCHK=1"
if defined NG_VCHK (
    color 0C
    echo ======================================================================
    echo  [ERROR] version.txt must contain digits and dots only [example: 3.0]
    echo ======================================================================
    echo  The rejected value is not printed on purpose [it may be unsafe].
    echo  Rewrite version.txt as ASCII / UTF-8 without BOM, one line, digits and dots.
    echo.
    pause
    exit /b 1
)
echo      - [OK] Release version !NG_VERSION! [from version.txt]
echo.
:: ── Step 0: 管理员部署参数 [烧进客户端包, 员工零输入] ──
echo ------------------------------------------------------------------
echo  [Step 0] Admin deployment parameters (baked into client package)
echo ------------------------------------------------------------------
:: v2.26: 支持环境变量无人值守构建 (SCCM/批量):
::   set NG_SERVER_IP=10.1.2.3 & set NG_SERVER_PORT=8888 & set NG_UNINSTALL_PWD=xxx & build_all.bat
set "CFG_IP="
if defined NG_SERVER_IP set "CFG_IP=!NG_SERVER_IP!"
if not defined CFG_IP set /p "CFG_IP=    Server IP or hostname for ALL clients [default 127.0.0.1]: "
if not defined CFG_IP set "CFG_IP=127.0.0.1"
set "CFG_IP=!CFG_IP: =!"
:: ------------------------------------------------------------------
:: FIX BLD-02: 发布凭据门禁 [空地址始终拒绝, 回环地址默认拒绝, exit 2]
::   回环地址的客户端包到现场只会连本机, 无法下发到 5000 台终端.
::   本机开发回环测试必须显式 set NG_ALLOW_LOOPBACK=1 [放行但 WARN, 严禁下发]; 空地址不受此开关放行.
::   正式发布必须填现场服务器的真实 IP.
:: ------------------------------------------------------------------
set "NG_IP_BAD=0"
if not defined CFG_IP (
    color 0C
    echo ======================================================================
    echo  [ERROR] 发布凭据门禁: CFG_IP 为空, 已拒绝生成可发布包 [exit 2]
    echo ======================================================================
    echo  空地址的客户端没有部署目标, 必须填现场服务器的真实 IP.
    echo  空地址不受 NG_ALLOW_LOOPBACK 放行: 本机测试请显式 set NG_SERVER_IP=127.0.0.1
    echo  并同时 set NG_ALLOW_LOOPBACK=1.
    echo ======================================================================
    echo.
    if not defined NG_SERVER_IP pause
    exit /b 2
)
:: 字符白名单: 只允许 字母/数字/点/连字符/冒号/下划线; 拒绝批处理元字符与非 ASCII
set "NG_IPCHK="
if defined CFG_IP for /f "eol= delims=0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._-:" %%x in ("!CFG_IP!") do set "NG_IPCHK=1"
if defined NG_IPCHK (
    color 0C
    echo ======================================================================
    echo  [ERROR] Release credential gate: illegal characters in CFG_IP [exit 2]
    echo ======================================================================
    echo  Allowed: letters, digits, dot, hyphen, colon, underscore only [IP address or hostname].
    echo  Rejected: batch metacharacters and any non-ASCII character.
    echo  The value is NOT printed here on purpose [it may be unsafe to echo].
    echo.
    if not defined NG_SERVER_IP pause
    exit /b 2
)
if defined CFG_IP if "!CFG_IP:~0,4!"=="127." set "NG_IP_BAD=1"
if defined CFG_IP if /i "!CFG_IP!"=="localhost" set "NG_IP_BAD=1"
if defined CFG_IP if "!CFG_IP!"=="::1" set "NG_IP_BAD=1"
if "!NG_IP_BAD!"=="1" if /i not "!NG_ALLOW_LOOPBACK!"=="1" (
    color 0C
    echo ======================================================================
    echo  [ERROR] 发布凭据门禁: CFG_IP 是回环或空地址, 已拒绝生成可发布包 [exit 2]
    echo ======================================================================
    echo  当前 CFG_IP = [!CFG_IP!]
    echo.
    echo  原因: 回环地址的客户端到现场只会连本机, 5000 台终端无法下发.
    echo  1] 本机开发回环测试: 必须显式放开, 再重新运行本脚本:
    echo         set NG_ALLOW_LOOPBACK=1
    echo     放开后仍会打印 WARN, 该构建产物严禁发给现场.
    echo  2] 正式发布: 必须填现场服务器的真实 IP, 例如:
    echo         set NG_SERVER_IP=10.1.2.3
    echo     或运行本脚本时, 在 Server IP 提示处直接输入现场真实 IP.
    echo ======================================================================
    echo.
    if not defined NG_SERVER_IP pause
    exit /b 2
)
if "!NG_IP_BAD!"=="1" (
    color 0E
    echo [WARN] NG_ALLOW_LOOPBACK=1 已放开回环地址 [!CFG_IP!], 仅限本机开发测试.
    echo [WARN] 该构建产物严禁下发到现场终端.
    color 0A
)
echo      - [OK] Release credential gate passed [CFG_IP=!CFG_IP!]
echo.
set "CFG_PORT="
if defined NG_SERVER_PORT set "CFG_PORT=!NG_SERVER_PORT!"
if not defined CFG_PORT set /p "CFG_PORT=    Server HTTP port [default 8888]: "
echo !CFG_PORT!| findstr /r "^[0-9][0-9]*$" >nul 2>&1
if errorlevel 1 set "CFG_PORT="
if not defined CFG_PORT set "CFG_PORT=8888"
set "CFG_TCP="
if defined NG_TCP_PORT set "CFG_TCP=!NG_TCP_PORT!"
if not defined CFG_TCP set /p "CFG_TCP=    Server TCP broadcast port [default 8889]: "
echo !CFG_TCP!| findstr /r "^[0-9][0-9]*$" >nul 2>&1
if errorlevel 1 set "CFG_TCP="
if not defined CFG_TCP set "CFG_TCP=8889"
set "CFG_UPWD="
if defined NG_UNINSTALL_PWD set "CFG_UPWD=!NG_UNINSTALL_PWD!"
if not defined CFG_UPWD set /p "CFG_UPWD=    Uninstall password (ASCII only, Enter = default 666888): "
if not defined CFG_UPWD set "CFG_UPWD=666888"
:: v3.0.11: company baking removed (the {company} feature was removed by request).
echo      - [OK] Baking: server=!CFG_IP!:!CFG_PORT!  tcp=!CFG_TCP!  uninstall_key=[MD5 hash]
echo.

:: ── Step 0b: 卸载密码 MD5 ──
::   v2.17 修复: 旧版 findstr 字符类 [0-9a-f] 不区分大小写, certutil 输出的
::   "CertUtil: ..." 行也命中 ^[0-9a-f], skip=1 恰好跳过真哈希、把 "CertUtil:"
::   烧进 ConfigBaked.cs。现改为 "首字符十六进制 + 整行恰 32 位" 双重锚定,
::   永远取到真哈希; certutil 全失败时回退默认密码, 再回退内置常量。
> "%TEMP%\ng_build_pwd.txt" echo !CFG_UPWD!
set "BAKE_HASH="
for /f "tokens=1" %%h in ('certutil -hashfile "%TEMP%\ng_build_pwd.txt" MD5 ^| findstr /r /c:"^[0-9a-f]...............................$"') do (
    if not defined BAKE_HASH set "BAKE_HASH=%%h"
)
del /f /q "%TEMP%\ng_build_pwd.txt" >nul 2>&1
if not defined BAKE_HASH (
    echo      - [WARN] certutil failed - fallback to default password 666888
    > "%TEMP%\ng_pwd_default.txt" echo 666888
    for /f "tokens=1" %%d in ('certutil -hashfile "%TEMP%\ng_pwd_default.txt" MD5 ^| findstr /r /c:"^[0-9a-f]...............................$"') do (
        if not defined BAKE_HASH set "BAKE_HASH=%%d"
    )
    del /f /q "%TEMP%\ng_pwd_default.txt" >nul 2>&1
)
if not defined BAKE_HASH (
    echo      - [WARN] certutil unavailable - using built-in constant MD5 of 666888
    set "BAKE_HASH=4785507d686d918efb022c81796ea945"
)
if not "!BAKE_HASH!"=="4785507d686d918efb022c81796ea945" echo      - [OK] Uninstall key MD5: !BAKE_HASH!
echo.

:: -- Step 0d: process/service naming [optional hardening; default keeps current names] --
::   To obscure names, set env vars BEFORE running this script, e.g.:
::     set NG_OVERLAY=svcimg.exe
::     set NG_GUARD=ngsvcguard.exe
::     set NG_SVCNAME=NgImageSvc
::   The 3 components and the deploy scripts all take names from here
::   (compiled into ConfigBaked.cs + written to _names.cmd) so they can never disagree.
if not defined NG_OVERLAY set "NG_OVERLAY=WatermarkOverlay.exe"
if not defined NG_GUARD   set "NG_GUARD=WatermarkGuard.exe"
if not defined NG_SERVICE set "NG_SERVICE=WatermarkService.exe"
if not defined NG_SVCNAME set "NG_SVCNAME=NetGuardWatermarkService"
set "NG_OVERLAY_PROC=!NG_OVERLAY:.exe=!"
set "NG_GUARD_PROC=!NG_GUARD:.exe=!"
echo      - [OK] Naming: overlay=!NG_OVERLAY! guard=!NG_GUARD! service=!NG_SERVICE! (SCM=!NG_SVCNAME!)
echo.
:: ── Step 0c: 生成 ConfigBaked.cs [编译进 3 个客户端 exe] ──
> "ConfigBaked.cs" (
    echo // AUTO-GENERATED by build_all.bat Step 0 - do not edit by hand.
    echo // Baked deployment parameters compiled into every client exe.
    echo internal static class BakedConfig
    echo {
    echo     public const string ServerIp = "!CFG_IP!";
    echo     public const int ServerPort = !CFG_PORT!;
    echo     public const int TcpPort = !CFG_TCP!;
    echo     public const string UninstallKeyHash = "!BAKE_HASH!";
    echo     public const string OverlayExe = "!NG_OVERLAY!";
    echo     public const string GuardExe = "!NG_GUARD!";
    echo     public const string ServiceExe = "!NG_SERVICE!";
    echo     public const string OverlayProc = "!NG_OVERLAY_PROC!";
    echo     public const string GuardProc = "!NG_GUARD_PROC!";
    echo     public const string ServiceName = "!NG_SVCNAME!";
    echo }
)
echo      - [OK] Baked into exes: ConfigBaked.cs generated for compilation.

:: ── 2. 产物目录 ──
if not exist "release\client" mkdir "release\client"
if not exist "release\client\bin" mkdir "release\client\bin"
if not exist "release\server" mkdir "release\server"
if not exist "templates\install.cmd" (
    color 0C
    echo [ERROR] templates\install.cmd missing! Deploy scripts live in templates\ since v2.17.
    echo.
    pause
    exit /b 1
)

:: ------------------------------------------------------------------
:: FIX BLD-04: 构建前归档旧产物 + 清理已知测试数据
::   release22 只移动到 _archive, 绝不删除; 测试数据先打印清单再删除.
::   保留: admins.json / index.html / login.html / start_server.* / watermark_config.json / *.cmd
:: ------------------------------------------------------------------
if exist "release22" call :NG_ARCHIVE_RELEASE22
set "NG_ADMINS_BEFORE=0"
if exist "release\server\admins.json" set "NG_ADMINS_BEFORE=1"
echo.
echo ------------------------------------------------------------------
echo  [Step 2b] Release clean-up [list printed BEFORE any deletion]
echo ------------------------------------------------------------------
echo   ARCHIVE: release22 -^> _archive\release22-20261019
echo   DELETE the following known test data only:
echo      release\server\watermark_clients.json
echo      release\server\watermark_auth.jsonl
echo      release\server\ev_*.ngs
echo      release\server\watermark_audit_*.jsonl
echo      release\server\server_shots*        [files and directories]
echo      release\server\evidence\            [whole directory]
echo      release\server\logs\                [whole directory]
echo      release\VERSION.txt                 [stale manifest]
echo      release\client\ flat runtime files [pre-bin\ layout only]
echo   KEEP: admins.json, index.html, login.html, start_server.cmd/.sh, netguard-server.service, watermark_config.json
call :NG_DEL_FILE "release\server\watermark_clients.json"
call :NG_DEL_FILE "release\server\watermark_auth.jsonl"
call :NG_DEL_FILE "release\server\ev_*.ngs"
call :NG_DEL_FILE "release\server\watermark_audit_*.jsonl"
call :NG_DEL_GLOB "release\server\server_shots*"
call :NG_DEL_DIR  "release\server\evidence"
call :NG_DEL_DIR  "release\server\logs"
call :NG_DEL_FILE "release\VERSION.txt"
:: v3.3.x bin\ layout: delete the OLD flat root-level runtime files so an
:: incremental rebuild never ships flat+bin duplicates (they live in bin\ now).
call :NG_DEL_FILE "release\client\!NG_OVERLAY!"
call :NG_DEL_FILE "release\client\!NG_GUARD!"
call :NG_DEL_FILE "release\client\!NG_SERVICE!"
call :NG_DEL_FILE "release\client\!NG_OVERLAY!.config"
call :NG_DEL_FILE "release\client\!NG_GUARD!.config"
call :NG_DEL_FILE "release\client\!NG_SERVICE!.config"
call :NG_DEL_FILE "release\client\_version.cmd"
call :NG_DEL_FILE "release\client\_names.cmd"
call :NG_DEL_FILE "release\client\uninstall.cmd"
call :NG_DEL_FILE "release\client\diagnose.cmd"
call :NG_DEL_FILE "release\client\export_shots.cmd"
if "!NG_ADMINS_BEFORE!"=="1" if not exist "release\server\admins.json" (
    color 0C
    echo ======================================================================
    echo  [ERROR] release\server\admins.json disappeared - build aborted.
    echo ======================================================================
    echo  Login data must be preserved. Restore admins.json before publishing.
    echo.
    pause
    exit /b 1
)
echo del /f /q "release\server\*.bak" >nul 2>&1
     - [OK] test data cleaned, login data preserved
echo.
:: ── 3. 编译 5 个组件 ──
::   /codepage:65001: 源码为无 BOM UTF-8, 必须显式声明; 否则 csc 按 ANSI/GBK
::   误读, 水印里的中文文本会整体乱码。五条编译命令全部带上。
echo [*] [1/5] Compiling WatermarkOverlay.exe...
"!CSC!" /nologo /codepage:65001 /target:winexe /optimize+ /platform:x86 /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /out:"release\client\bin\!NG_OVERLAY!" WatermarkOverlay.cs WatermarkClient.IdentityV1.cs WatermarkClient.PolicyCacheV1.cs ConfigBaked.cs
if !errorlevel! neq 0 (
    color 0C
    echo [ERROR] WatermarkOverlay.exe compilation failed!
    echo.
    pause
    exit /b 1
)
:: .config 双保险: CLR 优先 2.0(3.5) 缺失时回退 4.0 [Win10 未启用 3.5 也能跑];
:: legacyUnhandledExceptionPolicy 兜底任何漏网异常, 进程不再弹系统错误框
> "release\client\bin\!NG_OVERLAY!.config" echo ^<?xml version="1.0" encoding="utf-8"?^>
>> "release\client\bin\!NG_OVERLAY!.config" echo ^<configuration^>
>> "release\client\bin\!NG_OVERLAY!.config" echo   ^<startup^>
>> "release\client\bin\!NG_OVERLAY!.config" echo     ^<supportedRuntime version="v2.0.50727"/^>
>> "release\client\bin\!NG_OVERLAY!.config" echo     ^<supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.0"/^>
>> "release\client\bin\!NG_OVERLAY!.config" echo   ^</startup^>
>> "release\client\bin\!NG_OVERLAY!.config" echo   ^<runtime^>
>> "release\client\bin\!NG_OVERLAY!.config" echo     ^<legacyUnhandledExceptionPolicy enabled="1"/^>
>> "release\client\bin\!NG_OVERLAY!.config" echo   ^</runtime^>
>> "release\client\bin\!NG_OVERLAY!.config" echo ^</configuration^>
echo      - [OK] release\client\bin\WatermarkOverlay.exe

echo [*] [2/5] Compiling WatermarkGuard.exe...
"!CSC!" /nologo /codepage:65001 /target:winexe /optimize+ /platform:x86 /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /out:"release\client\bin\!NG_GUARD!" WatermarkGuard.cs EvidenceCrypto.cs ScreenVault.cs StoragePaths.cs WatermarkClient.IdentityV1.cs WatermarkClient.PolicyCacheV1.cs ConfigBaked.cs
if !errorlevel! neq 0 (
    color 0C
    echo [ERROR] WatermarkGuard.exe compilation failed!
    echo.
    pause
    exit /b 1
)
> "release\client\bin\!NG_GUARD!.config" echo ^<?xml version="1.0" encoding="utf-8"?^>
>> "release\client\bin\!NG_GUARD!.config" echo ^<configuration^>
>> "release\client\bin\!NG_GUARD!.config" echo   ^<startup^>
>> "release\client\bin\!NG_GUARD!.config" echo     ^<supportedRuntime version="v2.0.50727"/^>
>> "release\client\bin\!NG_GUARD!.config" echo     ^<supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.0"/^>
>> "release\client\bin\!NG_GUARD!.config" echo   ^</startup^>
>> "release\client\bin\!NG_GUARD!.config" echo   ^<runtime^>
>> "release\client\bin\!NG_GUARD!.config" echo     ^<legacyUnhandledExceptionPolicy enabled="1"/^>
>> "release\client\bin\!NG_GUARD!.config" echo   ^</runtime^>
>> "release\client\bin\!NG_GUARD!.config" echo ^</configuration^>
echo      - [OK] release\client\bin\WatermarkGuard.exe

echo [*] [client skeleton] Compiling WatermarkClient.exe...
"!CSC!" /nologo /codepage:65001 /target:winexe /optimize+ /platform:x86 /main:NetGuard.Client.ClientMain /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.ServiceProcess.dll /out:"release\client\bin\WatermarkClient.exe" client\WatermarkClient.cs WatermarkOverlay.cs WatermarkGuard.cs EvidenceCrypto.cs ScreenVault.cs StoragePaths.cs WatermarkService.cs WatchV1Protocol.cs WatermarkClient.IdentityV1.cs WatermarkClient.PolicyCacheV1.cs WatermarkService.WatchV1.cs ConfigBaked.cs
if !errorlevel! neq 0 (
    color 0C
    echo [ERROR] WatermarkClient.exe compilation failed!
    echo.
    pause
    exit /b 1
)
echo      - [OK] release\client\bin\WatermarkClient.exe

echo [*] [3/5] Compiling WatermarkService.exe...
"!CSC!" /nologo /codepage:65001 /target:exe /optimize+ /platform:x86 /r:System.dll /r:System.ServiceProcess.dll /r:System.Core.dll /out:"release\client\bin\!NG_SERVICE!" WatermarkService.cs EvidenceCrypto.cs StoragePaths.cs WatchV1Protocol.cs WatermarkClient.IdentityV1.cs WatermarkClient.PolicyCacheV1.cs WatermarkService.WatchV1.cs ConfigBaked.cs
if !errorlevel! neq 0 (
    color 0C
    echo [ERROR] WatermarkService.exe compilation failed!
    echo.
    pause
    exit /b 1
)
> "release\client\bin\!NG_SERVICE!.config" echo ^<?xml version="1.0" encoding="utf-8"?^>
>> "release\client\bin\!NG_SERVICE!.config" echo ^<configuration^>
>> "release\client\bin\!NG_SERVICE!.config" echo   ^<startup^>
>> "release\client\bin\!NG_SERVICE!.config" echo     ^<supportedRuntime version="v2.0.50727"/^>
>> "release\client\bin\!NG_SERVICE!.config" echo     ^<supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.0"/^>
>> "release\client\bin\!NG_SERVICE!.config" echo   ^</startup^>
>> "release\client\bin\!NG_SERVICE!.config" echo   ^<runtime^>
>> "release\client\bin\!NG_SERVICE!.config" echo     ^<legacyUnhandledExceptionPolicy enabled="1"/^>
>> "release\client\bin\!NG_SERVICE!.config" echo   ^</runtime^>
>> "release\client\bin\!NG_SERVICE!.config" echo ^</configuration^>
echo      - [OK] release\client\bin\WatermarkService.exe

echo [*] [4/5] Compiling NetGuardSetup.exe...
"!CSC!" /nologo /codepage:65001 /target:winexe /optimize+ /platform:anycpu /main:NetGuard.Setup.NetGuardSetup /r:System.dll /r:System.Core.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll /out:"release\client\NetGuardSetup.exe" SetupWizard.cs
if !errorlevel! neq 0 (
    color 0C
    echo [ERROR] NetGuardSetup.exe compilation failed!
    echo.
    pause
    exit /b 1
)
rem v3.3 visual setup wizard: AnyCPU is required - on x64 the elevated
rem process must read the native HKLM view and launch System32 cmd.exe
rem exactly like the interactive install.cmd; an x86 build would split
rem InstallMode across Wow6432Node and allow a user-mode overlay on an
rem admin install. install.cmd calls it with --validate-dest and requires
rem it beside the scripts; deleting it disables every /dest install.
> "release\client\NetGuardSetup.exe.config" echo ^<?xml version="1.0" encoding="utf-8"?^>
>> "release\client\NetGuardSetup.exe.config" echo ^<configuration^>
>> "release\client\NetGuardSetup.exe.config" echo   ^<startup^>
>> "release\client\NetGuardSetup.exe.config" echo     ^<supportedRuntime version="v2.0.50727"/^>
>> "release\client\NetGuardSetup.exe.config" echo     ^<supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.0"/^>
>> "release\client\NetGuardSetup.exe.config" echo   ^</startup^>
>> "release\client\NetGuardSetup.exe.config" echo   ^<runtime^>
>> "release\client\NetGuardSetup.exe.config" echo     ^<legacyUnhandledExceptionPolicy enabled="1"/^>
>> "release\client\NetGuardSetup.exe.config" echo   ^</runtime^>
>> "release\client\NetGuardSetup.exe.config" echo ^</configuration^>
echo      - [OK] release\client\NetGuardSetup.exe

echo [*] [5/5] Compiling WatermarkServer.exe...
"!CSC!" /nologo /codepage:65001 /target:exe /optimize+ /platform:anycpu /r:System.dll /r:System.Core.dll /out:"release\server\WatermarkServer.exe" WatermarkServer.cs WatchV1Protocol.cs WatermarkServer.WatchV1Store.cs WatermarkServer.PolicyV1.cs WatermarkServer.WatchV1Registry.cs ConfigBaked.cs
if !errorlevel! neq 0 (
    color 0C
    echo [ERROR] WatermarkServer.exe compilation failed!
    echo.
    pause
    exit /b 1
)
echo      - [OK] release\server\WatermarkServer.exe

:: ── 4. 部署 Web 控制台 [v3.0 版本闸门: 旧页面禁止混入] ──
set "CONSOLE_SRC=console\index.html"
set "CONSOLE_DST=release\server\index.html"
if not exist "%CONSOLE_SRC%" set "CONSOLE_SRC=release\server\index.html"
if exist "%CONSOLE_SRC%" (
    findstr /c:"Console v3.0" "%CONSOLE_SRC%" >nul 2>&1
    if errorlevel 1 (
        color 0C
        echo [ERROR] %CONSOLE_SRC% is NOT the v3.0 console page - version mark missing.
        echo         Deploy stopped - restore the v3.0 file from the delivery package.
        echo.
        pause
        exit /b 1
    )
    if not "%CONSOLE_SRC%"=="%CONSOLE_DST%" copy /y "%CONSOLE_SRC%" "%CONSOLE_DST%" >nul
    echo      - [OK] Web console v3.0 deployed: release\server\index.html
) else (
    color 0C
    echo [ERROR] No web console page found.
    echo.
    pause
    exit /b 1
)
findstr /c:"Console v3.0" "%CONSOLE_DST%" >nul 2>&1
if errorlevel 1 (
    color 0C
    echo [ERROR] release\server\index.html is NOT v3.0 after deploy!
    echo.
    pause
    exit /b 1
)
echo      - [OK] Console page version verified: v3.0

:: ── 4b. 部署独立管理员登录页 (v2.26) ──
if exist "console\login.html" (
    copy /y "console\login.html" "release\server\login.html" >nul
    echo      - [OK] Admin login page deployed: release\server\login.html
) else (
    color 0C
    echo [ERROR] console\login.html missing - admin login page can not be deployed.
    echo.
    pause
    exit /b 1
)

:: ── 5. 部署 XP/Win7 兼容客户端脚本 [v2.17 起模板化于 templates\, 不再 echo 逐行生成] ──
copy /y "templates\install.cmd" "release\client\install.cmd" >nul
copy /y "templates\uninstall.cmd" "release\client\bin\uninstall.cmd" >nul
copy /y "templates\diagnose.cmd" "release\client\bin\diagnose.cmd" >nul
copy /y "templates\export_shots.cmd" "release\client\bin\export_shots.cmd" >nul

:: v3.0.2: _version.cmd -- install.cmd reads NG_VERSION from here so the
:: registry Version / ARP DisplayVersion always match version.txt.
:: v3.0.3: also ship NG_UNINSTALL_HASH so uninstall.cmd can verify the
:: password LOCALLY when Guard.exe is unrunnable (missing CLR etc).
> "release\client\bin\_version.cmd" echo @echo off
>> "release\client\bin\_version.cmd" echo set "NG_VERSION=!NG_VERSION!"
>> "release\client\bin\_version.cmd" echo set "NG_UNINSTALL_HASH=!BAKE_HASH!"
echo      - [OK] release\client\bin\_version.cmd (NG_VERSION=!NG_VERSION! + uninstall hash)

:: v3.0: default names -> skip _names.cmd generation (scripts fall back to built-ins;
::         fewer files shipped to end users). Only generated when names were changed.
if /i "!NG_OVERLAY!"=="WatermarkOverlay.exe" if /i "!NG_GUARD!"=="WatermarkGuard.exe" if /i "!NG_SERVICE!"=="WatermarkService.exe" if /i "!NG_SVCNAME!"=="NetGuardWatermarkService" goto :AFTER_NAMES
:: v3.0: _names.cmd -- deploy scripts read exe/service names from here.
:: Generated from the same vars that named the compiled exes, so scripts and
:: binaries can never disagree (critical for the 3-way watchdog).
> "release\client\bin\_names.cmd" echo @echo off
>> "release\client\bin\_names.cmd" echo REM AUTO-GENERATED by build_all.bat - do not edit.
>> "release\client\bin\_names.cmd" echo set "NG_OVERLAY=!NG_OVERLAY!"
>> "release\client\bin\_names.cmd" echo set "NG_GUARD=!NG_GUARD!"
>> "release\client\bin\_names.cmd" echo set "NG_SERVICE=!NG_SERVICE!"
>> "release\client\bin\_names.cmd" echo set "NG_SVCNAME=!NG_SVCNAME!"
>> "release\client\bin\_names.cmd" echo set "NG_RUNDISPLAY=!NG_SVCNAME!"
echo      - [OK] release\client\bin\_names.cmd (overlay=!NG_OVERLAY! guard=!NG_GUARD! svc=!NG_SVCNAME!)

:AFTER_NAMES
copy /y "templates\start_server.cmd" "release\server\start_server.cmd" >nul
copy /y "templates\start_server.sh" "release\server\start_server.sh" >nul
copy /y "templates\netguard-server.service" "release\server\netguard-server.service" >nul
echo      - [OK] release\client\install.cmd + release\client\bin\uninstall.cmd / diagnose.cmd / export_shots.cmd (XP/Win7 compatible)
echo      - [OK] release\server\start_server.cmd
echo      - [OK] release\server\start_server.sh / netguard-server.service (Ubuntu 22.04)
echo.

:: ------------------------------------------------------------------
:: FIX BLD-05: 编译后产物完整性校验
::   4 个客户端 exe 必须大于 4KB, 服务端 exe 必须存在; 缺任一立即报错退出.
::   不使用 start, 不启动服务端, 不运行任何产品 exe.
:: ------------------------------------------------------------------
echo ======================================================================
echo  [Step 6] Verify compiled artifacts
echo ======================================================================
set "NG_VFAIL=0"
for %%F in ("release\client\bin\!NG_OVERLAY!" "release\client\bin\!NG_GUARD!" "release\client\bin\!NG_SERVICE!" "release\client\NetGuardSetup.exe") do (
    set "NG_SZ=%%~zF"
    if "!NG_SZ!"=="" set "NG_SZ=0"
    if !NG_SZ! LEQ 4096 (
        echo [ERROR] bad or missing artifact: %%~F size=!NG_SZ! bytes, must be over 4096
        set "NG_VFAIL=1"
    ) else (
        echo      - [OK] %%~F !NG_SZ! bytes
    )
)
if not exist "release\server\WatermarkServer.exe" (
    echo [ERROR] missing artifact: release\server\WatermarkServer.exe
    set "NG_VFAIL=1"
) else (
    echo      - [OK] release\server\WatermarkServer.exe
)
if not exist "release\server\start_server.sh" (
    echo [ERROR] missing Linux server launcher: release\server\start_server.sh
    set "NG_VFAIL=1"
)
if not exist "release\server\netguard-server.service" (
    echo [ERROR] missing Linux systemd unit: release\server\netguard-server.service
    set "NG_VFAIL=1"
)
if "!NG_VFAIL!"=="1" (
    color 0C
    echo ======================================================================
    echo  [ERROR] artifact verification failed - no manifest written, ABORT
    echo ======================================================================
    echo  Nothing was shipped. Fix the compile errors above and rebuild.
    echo.
    pause
    exit /b 1
)
echo.

:: ------------------------------------------------------------------
:: FIX BLD-06: 生成发布清单 release\VERSION.txt [版本 + 构建 UTC 时间 + 7 个 SHA256]
::   SHA256 优先 certutil [Win7+], 失败回退 PowerShell Get-FileHash; 都失败则报错退出.
::   清单为纯 ASCII, 无 BOM, 明确写出 DO NOT SHIP if any hash missing.
:: ------------------------------------------------------------------
echo ======================================================================
echo  [Step 7] Build manifest: release\VERSION.txt
echo ======================================================================
set "NG_BUILD_UTC="
set "NG_UTCF=%TEMP%\ng_utc_%RANDOM%%RANDOM%.txt"
powershell -NoProfile -Command "(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')+'Z'" > "!NG_UTCF!" 2>nul
if exist "!NG_UTCF!" set /p NG_BUILD_UTC=<"!NG_UTCF!"
del /f /q "!NG_UTCF!" >nul 2>&1
set "NG_UTC_NOTE="
if not defined NG_BUILD_UTC (
    set "NG_BUILD_UTC=%DATE% %TIME%"
    set "NG_UTC_NOTE=   [WARN: PowerShell missing, local time, NOT verified UTC]"
)
call :NG_SHA256 "release\client\bin\!NG_OVERLAY!"
set "NG_SHA_OVL=!NG_HASH!"
call :NG_SHA256 "release\client\bin\!NG_GUARD!"
set "NG_SHA_GRD=!NG_HASH!"
call :NG_SHA256 "release\client\bin\!NG_SERVICE!"
set "NG_SHA_SVC=!NG_HASH!"
call :NG_SHA256 "release\client\NetGuardSetup.exe"
set "NG_SHA_SETUP=!NG_HASH!"
call :NG_SHA256 "release\server\WatermarkServer.exe"
set "NG_SHA_SRV=!NG_HASH!"
call :NG_SHA256 "release\server\start_server.sh"
set "NG_SHA_LINUX_SH=!NG_HASH!"
call :NG_SHA256 "release\server\netguard-server.service"
set "NG_SHA_LINUX_SVC=!NG_HASH!"
set "NG_SHA_MISS="
if not defined NG_SHA_OVL set "NG_SHA_MISS=!NG_SHA_MISS! [!NG_OVERLAY!]"
if not defined NG_SHA_GRD set "NG_SHA_MISS=!NG_SHA_MISS! [!NG_GUARD!]"
if not defined NG_SHA_SVC set "NG_SHA_MISS=!NG_SHA_MISS! [!NG_SERVICE!]"
if not defined NG_SHA_SETUP set "NG_SHA_MISS=!NG_SHA_MISS! [NetGuardSetup.exe]"
if not defined NG_SHA_SRV set "NG_SHA_MISS=!NG_SHA_MISS! [WatermarkServer.exe]"
if not defined NG_SHA_LINUX_SH set "NG_SHA_MISS=!NG_SHA_MISS! [start_server.sh]"
if not defined NG_SHA_LINUX_SVC set "NG_SHA_MISS=!NG_SHA_MISS! [netguard-server.service]"
if defined NG_SHA_MISS (
    color 0C
    echo ======================================================================
    echo  [ERROR] SHA256 failed for:!NG_SHA_MISS!
    echo ======================================================================
    echo  certutil [Win7+] failed AND PowerShell Get-FileHash failed.
    echo  No manifest was written - this build must NOT be shipped.
    echo.
    pause
    exit /b 1
)
set "NG_CLR=3.5"
echo !CSC!| findstr /i "v4.0.30319" >nul 2>&1
if not errorlevel 1 set "NG_CLR=4.x [NG_ALLOW_CLR4=1]"
> "release\VERSION.txt" echo NetGuard Watermark System - Release Manifest
>> "release\VERSION.txt" echo Version: !NG_VERSION!
>> "release\VERSION.txt" echo Build UTC: !NG_BUILD_UTC!!NG_UTC_NOTE!
>> "release\VERSION.txt" echo Server baked: !CFG_IP!   HTTP !CFG_PORT!   TCP !CFG_TCP!
>> "release\VERSION.txt" echo Compiler: .NET !NG_CLR! csc
>> "release\VERSION.txt" echo.
>> "release\VERSION.txt" echo SHA256 [verify: certutil -hashfile ^<file^> SHA256]:
>> "release\VERSION.txt" echo !NG_SHA_OVL!  release\client\bin\!NG_OVERLAY!
>> "release\VERSION.txt" echo !NG_SHA_GRD!  release\client\bin\!NG_GUARD!
>> "release\VERSION.txt" echo !NG_SHA_SVC!  release\client\bin\!NG_SERVICE!
>> "release\VERSION.txt" echo !NG_SHA_SETUP!  release\client\NetGuardSetup.exe
>> "release\VERSION.txt" echo !NG_SHA_SRV!  release\server\WatermarkServer.exe
>> "release\VERSION.txt" echo !NG_SHA_LINUX_SH!  release\server\start_server.sh
>> "release\VERSION.txt" echo !NG_SHA_LINUX_SVC!  release\server\netguard-server.service
if "!NG_IP_BAD!"=="1" >> "release\VERSION.txt" echo WARNING: built with NG_ALLOW_LOOPBACK=1 [loopback client] - DEV BUILD ONLY, DO NOT SHIP
>> "release\VERSION.txt" echo.
>> "release\VERSION.txt" echo DO NOT SHIP if any hash missing.
if not exist "release\VERSION.txt" (
    color 0C
    echo [ERROR] failed to write release\VERSION.txt - ABORT
    echo.
    pause
    exit /b 1
)
echo      - [OK] release\VERSION.txt [version !NG_VERSION!, 7 SHA256 entries]
echo.
echo ======================================================================
echo [OK] All components compiled successfully!
echo.
echo WHAT TO DO NEXT:
echo   1. Give employees the WHOLE release\client folder:
echo        install.cmd + NetGuardSetup.exe at the folder root + bin\ with uninstall.cmd + diagnose.cmd + export_shots.cmd + _version.cmd + 3 exe + 3 config
echo      They double-click NetGuardSetup.exe (visual setup) or install.cmd, click "Yes" once, done.
echo   2. Start policy server : Run as Admin release\server\start_server.cmd
echo      Ubuntu 22.04 : use release\server\start_server.sh and netguard-server.service
echo   3. Web console         : http://127.0.0.1:8888 (admin login required)
echo   4. Windows XP clients  : install .NET Framework 3.5 offline first,
echo      then run install.cmd the same way (see README section 5).
echo   5. Before shipping     : check release\VERSION.txt [SHA256 manifest],
echo      DO NOT SHIP if any hash missing
echo ======================================================================
echo.
pause

:: ------------------------------------------------------------------
:: 主流程结束. 下面全部是子程序区, 只能由 call 进入.
:: ------------------------------------------------------------------
exit /b 0

:: ------------------------------------------------------------------
:: :NG_ARCHIVE_RELEASE22 - 归档旧产物 release22 到 _archive [只移动, 不删除]
::   目标 _archive\release22-20261019; 已存在则追加 UTC 时间戳与序号, 不覆盖
:: ------------------------------------------------------------------
:NG_ARCHIVE_RELEASE22
if not exist "release22" goto :eof
if not exist "_archive" mkdir "_archive" >nul 2>&1
set "NG_ASTAMP="
set "NG_ATMP=%TEMP%\ng_ts_%RANDOM%%RANDOM%.txt"
powershell -NoProfile -Command "(Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')" > "!NG_ATMP!" 2>nul
if exist "!NG_ATMP!" set /p NG_ASTAMP=<"!NG_ATMP!"
del /f /q "!NG_ATMP!" >nul 2>&1
if not defined NG_ASTAMP set "NG_ASTAMP=unknown"
set "NG_ADST=_archive\release22-20261019"
if exist "!NG_ADST!" set "NG_ADST=_archive\release22-20261019-!NG_ASTAMP!"
set /a NG_AN=0
:NG_ARCH_UNIQ
if not exist "!NG_ADST!" goto :NG_ARCH_MOVE
set /a NG_AN+=1
if !NG_AN! GTR 99 (
    echo      - [WARN] no free name under _archive, release22 left in place
    goto :eof
)
set "NG_ADST=_archive\release22-20261019-!NG_ASTAMP!-!NG_AN!"
goto :NG_ARCH_UNIQ
:NG_ARCH_MOVE
move "release22" "!NG_ADST!" >nul 2>&1
if errorlevel 1 (
    echo      - [WARN] move failed, release22 left in place
    goto :eof
)
echo      - [OK] archived release22 -^> !NG_ADST!
goto :eof

:: ------------------------------------------------------------------
:: :NG_DEL_FILE <文件或通配符> - 存在才删; 删成功才打印, 失败给 WARN
:: ------------------------------------------------------------------
:NG_DEL_FILE
if not exist "%~1" goto :eof
del /f /q "%~1" >nul 2>&1
if exist "%~1" (
    echo      - [WARN] delete failed, still present: %~1
    goto :eof
)
echo      - [DEL] %~1
goto :eof

:: ------------------------------------------------------------------
:: :NG_DEL_GLOB <通配符> - 同时清理匹配的文件与同名目录 [server_shots*]
:: ------------------------------------------------------------------
:NG_DEL_GLOB
if exist "%~1" (
    del /f /q "%~1" >nul 2>&1
    echo      - [DEL] %~1
)
for /d %%D in ("%~1") do (
    rd /s /q "%%~D" >nul 2>&1
    if exist "%%~D\" (
        echo      - [WARN] dir delete failed, still present: %%~D
    ) else (
        echo      - [DEL] %%~D  [dir]
    )
)
goto :eof

:: ------------------------------------------------------------------
:: :NG_DEL_DIR <目录> - 只在确实是目录时删除, 避免误删同名文件
:: ------------------------------------------------------------------
:NG_DEL_DIR
if not exist "%~1\" goto :eof
rd /s /q "%~1" >nul 2>&1
if exist "%~1\" (
    echo      - [WARN] dir delete failed, still present: %~1
    goto :eof
)
echo      - [DEL] %~1\
goto :eof

:: ------------------------------------------------------------------
:: :NG_SHA256 <文件> - 计算 SHA256 写入变量 NG_HASH [长度 64 的十六进制]
::   1) certutil -hashfile [Win7+]   2) PowerShell Get-FileHash   3) 都失败留空
::   不 echo 变量值, 只用 for /f 白名单校验, 避免命令注入
:: ------------------------------------------------------------------
:NG_SHA256
set "NG_HASH="
if not exist "%~1" goto :eof
for /f "delims=" %%h in ('certutil -hashfile "%~1" SHA256 2^>nul ^| findstr /r /c:"^[0-9a-fA-F]"') do (
    set "NG_TRY=%%h"
    set "NG_TRY=!NG_TRY: =!"
    if not defined NG_HASH if "!NG_TRY:~64,1!"=="" if not "!NG_TRY:~63,1!"=="" set "NG_HASH=!NG_TRY!"
)
call :NG_SHA_CHECK
if defined NG_HASH goto :eof
set "NG_SHA_TMP=%TEMP%\ng_sha_%RANDOM%%RANDOM%.txt"
powershell -NoProfile -Command "Get-FileHash -Algorithm SHA256 -LiteralPath '%~1' | Select-Object -ExpandProperty Hash" > "!NG_SHA_TMP!" 2>nul
if exist "!NG_SHA_TMP!" set /p NG_HASH=<"!NG_SHA_TMP!"
del /f /q "!NG_SHA_TMP!" >nul 2>&1
if defined NG_HASH set "NG_HASH=!NG_HASH: =!"
call :NG_SHA_CHECK
goto :eof

:: ------------------------------------------------------------------
:: :NG_SHA_CHECK - 校验 NG_HASH: 只允许 0-9a-fA-F 且长度正好 64, 否则清空
:: ------------------------------------------------------------------
:NG_SHA_CHECK
if not defined NG_HASH goto :eof
set "NG_HCHK="
for /f "eol= delims=0123456789abcdefABCDEF" %%x in ("!NG_HASH!") do set "NG_HCHK=1"
if defined NG_HCHK set "NG_HASH="
if not "!NG_HASH:~64,1!"=="" set "NG_HASH="
if "!NG_HASH:~63,1!"=="" set "NG_HASH="
goto :eof
