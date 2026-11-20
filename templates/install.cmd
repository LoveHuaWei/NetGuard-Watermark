@echo off
setlocal enabledelayedexpansion
title NetGuard 水印客户端安装 v3.0

:: ==================================================================
::  NetGuard v3.0 客户端安装 (Windows XP SP3 / Win7 / Win10 全兼容)
::
::  两种用法:
::    1) 交互安装: 双击 / 右键以管理员运行  —— 有提示, 结束停留
::    2) 静默推送: install.cmd /silent      —— 零提示零停顿, 用退出码汇报
::       (适合 SCCM / 域启动脚本 / 管理软件推送; 可从网络共享 UNC 直接运行)
::
::  静默模式退出码: 0=成功 10=非管理员 11=文件部署失败 12=服务注册失败
::  日志: %TEMP%\NetGuard_install.log (静默模式全部输出写这里)
::
::  v3.0 加固: 安全模式启动注册 + 服务 DACL 收紧 + HKLM Run 自启 +
::             安装目录 ACL 收紧 + 安装标记写注册表 (便于后台检测)
::  服务器地址与卸载密码已在构建时编译进 exe, 全程无需输入。
:: ==================================================================

:: -- 参数 --
set "SILENT=0"
echo %* | findstr /i /c:"/silent" >nul 2>&1
if not errorlevel 1 set "SILENT=1"
set "ELEVATED=0"
set "USERMODE=0"
echo %* | findstr /i /c:"/user" >nul 2>&1
if not errorlevel 1 set "USERMODE=1"
echo %* | findstr /i /c:"/elevated" >nul 2>&1
if not errorlevel 1 set "ELEVATED=1"
rem Task 14: standalone Watch v1 provisioning / downgrade modes (admin only).
set "PROVISION_WATCH=0"
echo %* | findstr /i /c:"/provision-watch" >nul 2>&1
if not errorlevel 1 set "PROVISION_WATCH=1"
set "DOWNGRADE_WATCH=0"
echo %* | findstr /i /c:"/downgrade-watch" >nul 2>&1
if not errorlevel 1 set "DOWNGRADE_WATCH=1"
set "MODE=interactive"
if "!SILENT!"=="1" set "MODE=silent"
:: v3.0: 可选安装目录 /dest:D:\NetGuardWatermark (默认优先 D: 等非系统盘)
rem v3.2: unified setup destination channel (visual installer Task 1): explicit
rem /dest wins; without /dest the GUI-injected NG_INSTALL_DEST environment
rem variable is used. BOTH sources run through the SAME validation: a local
rem drive-letter absolute directory only; spaces, parentheses and non-ASCII
rem stay allowed; relative, UNC, root, device, newline and every cmd/PowerShell
rem metacharacter (" ' ` & < > | % ! ^) are rejected - conservative product
rem restrictions documented in the spec (install.cmd runs with delayed
rem expansion, so ! and ^ would otherwise be silently corrupted into a
rem DIFFERENT directory, and a quote-and-ampersand value could splice a
rem second command into a command line). The value is only ever handled
rem through delayed expansion - which passes ! and ^ through verbatim - or
rem as raw `set` output piped as data; before validation it never enters a
rem command line, an environment dump or the install log.
rem v3.2.1: the argument walk uses `shift /1` so ANY number of arguments is
rem inspected; `shift /1` preserves %0 and therefore the %~f0 / %~dp0
rem resolution below (a plain `shift` would overwrite %0 and break it). Each
rem argument is staged twice: NGD_PA with delayed expansion ON (a ! is
rem dropped from that copy) and NGD_RA with delayed expansion OFF (a ! or ^
rem survives); the two copies only agree when the argument carries no ! or
rem ^ - a disagreement means the parser would silently corrupt the value, so
rem the install is rejected (exit 11) instead of installing into a mangled
rem directory. The copies are compared with percent expansion INSIDE the OFF
rem scope (an endlocal & set chain would re-parse the value under delayed
rem expansion and eat the ! again). An explicit /dest: with an EMPTY value is
rem rejected whether or not NG_INSTALL_DEST is set; NG_INSTALL_DEST is only
rem read when NO /dest argument was supplied, and an environment-only
rem destination is tagged NGD_FROMENV so the interactive self-elevation
rem below can pass it to the elevated instance.
set "DEST="
set "NGD_HAVDEST=0"
set "NGD_FROMENV=0"
set "NGD_PA="
set "NGD_RA="
:NGD_ARGWALK
set "NGD_PA=%~1"
if not defined NGD_PA goto :NGD_WALKDONE
setlocal disabledelayedexpansion
set "NGD_RA=%~1"
if not "%NGD_PA%"=="%NGD_RA%" goto :NGD_WREJECT
endlocal
if /i not "!NGD_PA:~0,6!"=="/dest:" goto :NGD_WALKNEXT
set "DEST=!NGD_PA:~6!"
set "NGD_HAVDEST=1"
:NGD_WALKNEXT
shift /1
goto :NGD_ARGWALK
:NGD_WREJECT
endlocal
goto :NGD_REJECT
:NGD_WALKDONE
set "NGD_PA="
set "NGD_RA="
if "!NGD_HAVDEST!"=="1" if not defined DEST goto :NGD_REJECT
if "!NGD_HAVDEST!"=="0" if defined NG_INSTALL_DEST set "DEST=!NG_INSTALL_DEST!"
if "!NGD_HAVDEST!"=="0" if defined DEST set "NGD_FROMENV=1"
if defined DEST call :NGD_VALIDATE
if defined DEST if not "!NGD_RC!"=="0" goto :NGD_REJECT
goto :NGD_DESTDONE
:NGD_REJECT
echo [X] invalid setup destination - use a local drive absolute directory; UNC, relative, root, device, newline, quotes and cmd/PowerShell metacharacters are rejected
exit /b 11
:NGD_DESTDONE
set "NGD_RC="
set "NGD_HAVDEST="

:: -- 名称来源: 构建生成的 _names.cmd (与 exe 编译名同源); 缺失则回退默认 --
set "NG_OVERLAY=WatermarkOverlay.exe"
set "NG_GUARD=WatermarkGuard.exe"
set "NG_SERVICE=WatermarkService.exe"
set "NG_SVCNAME=NetGuardWatermarkService"
:: v3.0.2: 版本号来源 _version.cmd (构建期生成, 与 version.txt 同源); 缺失回退默认
set "NG_VERSION=3.0"
if exist "%~dp0_version.cmd" call "%~dp0_version.cmd"
:: v2.29.4: _names.cmd content sanity check before call - a corrupted or
:: garbage _names.cmd (bad build / partial copy) used to execute random lines
:: and pop up errors on some machines only. Only call it when it looks valid.
if exist "%~dp0_names.cmd" (
    findstr /b /c:"set" "%~dp0_names.cmd" >nul 2>&1
    if not errorlevel 1 call "%~dp0_names.cmd"
)

:: -- 网络共享推送: cd /d 对 UNC 会失败, pushd 会自动映射盘符 --
pushd "%~dp0"
if errorlevel 1 (
    echo [X] 无法进入脚本所在目录: %~dp0
    if "!SILENT!"=="0" pause
    exit /b 11
)

set "LOG=%TEMP%\NetGuard_install.log"
:: v2.29.4: log the install context BEFORE any elevation attempt, so failures
:: during elevation (the intermittent "cannot find path" popup) leave evidence
:: in the log even when the elevated instance never starts.
>> "%LOG%" echo ===== NetGuard install log =====
>> "%LOG%" echo phase=pre src="%~f0" args=%* mode=!MODE! time=%DATE% %TIME% user=%USERNAME%
rem v3.2.1: log the validated, normalized destination (non-secret
rem observability, same phase channel as phase=pre) so a silent run's log
rem proves the exact accepted directory.
if defined DEST >> "%LOG%" echo phase=dest value="!DEST!"

:: -- 管理员检查 --
:: v3.0 管理员判定改为"多信号", 任一成立即认定已具备管理员权限。
::   单靠 net session 会误判: 它需要 SMB Server 服务在跑, 而加固过的内网机器
::   常把 Server 服务禁用 -> 真管理员被当成非管理员 -> 反复自提权 -> 疯狂弹窗。
net session >nul 2>&1
if not errorlevel 1 goto :ADMIN_OK
fsutil dirty query %SystemDrive% >nul 2>&1
if not errorlevel 1 goto :ADMIN_OK
whoami /groups 2>nul | findstr /c:"S-1-16-12288" >nul 2>&1
if not errorlevel 1 goto :ADMIN_OK
:: ---- 非管理员: 不再只是报错, 而是先尝试提权一次, 失败则降级为用户模式安装 ----
if "!SILENT!"=="1" (
    if "!USERMODE!"=="1" goto :USER_MODE
    echo [X] silent install needs admin/SYSTEM. For user-mode silent install add /user. >> "%LOG%" 2>&1
    popd
    exit /b 10
)
if "!USERMODE!"=="1" goto :USER_MODE
:: 防死循环: 已被本脚本提权过一次仍不满足判定 -> 绝不再提权 (UAC 关闭时 RunAs
::   会以同样权限静默重启自己, 无此标记即无限套娃弹窗), 直接走用户模式。
if "!ELEVATED!"=="1" goto :USER_MODE
echo.
echo   未检测到管理员权限。先尝试获取管理员权限 (弹出 UAC 请点"是");
echo   若取消或没有管理员账号, 会自动改为按【用户模式】安装:
echo     水印/截图管控照常生效, 但进程以你的身份运行, 可以被结束。
echo.
if not exist "%SystemRoot%\system32\windowspowershell\v1.0\powershell.exe" goto :USER_MODE
>> "%LOG%" echo phase=elevate src="%~f0"
rem v3.2.2 (fix round 2): an environment-only destination (NGD_FROMENV=1) is
rem NOT part of %%* - it is appended to the elevation argument list as a
rem WHOLE-ARGUMENT quoted /dest argument ("/dest:...") so the elevated
rem receiver's %%~1 strips only the OUTER quotes and the argument walker
rem gets the exact unquoted destination (the accepted position-11 quoted
rem form). The earlier /dest:"value" shape kept the quotes after %%~1, split
rem the argument at the first space and aborted the batch with a cmd
rem PARSER ERROR rc=255 ("was unexpected at this time") - never a clean
rem validation exit 11, and the elevated instance NEVER received the
rem destination (both outcomes fail closed; the parser abort was measured
rem at runtime, fix round 3 report correction). An explicit /dest
rem stays in %%* and is never duplicated. The metacharacter validation above
rem makes this handoff safe: the accepted destination carries no quote,
rem apostrophe, backtick, &, %%, ! or ^ that could break the PowerShell
rem command line or the batch argument parser.
set "NGD_ELEVARGS=/elevated %*"
if defined DEST if "!NGD_FROMENV!"=="1" set "NGD_ELEVARGS=/elevated %* "/dest:!DEST!""
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -WorkingDirectory '%~dp0' -ArgumentList '!NGD_ELEVARGS!' -Verb RunAs" >nul 2>&1
set "NGD_ELEVARGS="
set "NGD_FROMENV="
if not errorlevel 1 ( popd & exit /b 0 )
echo   提权未成功, 转为用户模式安装 (如需防杀模式请右键"以管理员身份运行")。

:USER_MODE
set "USERMODE=1"
set "MODE=user"
:: v2.26: 本机已是管理员模式时, 不再按用户模式装第二份 (会与系统服务抢同一个 Local 互斥体)
set "IMODE="
for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\NetGuard" /v InstallMode 2^>nul ^| findstr /i "InstallMode"') do set "IMODE=%%B"
set "IINST="
for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\NetGuard" /v Installed 2^>nul ^| findstr /i "Installed"') do set "IINST=%%B"
if /i "!IMODE!"=="admin" goto :ALREADY_ADMIN
echo !IINST! | findstr /i "0x1" >nul 2>&1
if not errorlevel 1 goto :ALREADY_ADMIN
goto :USER_BODY_CONT
:ALREADY_ADMIN
echo.
echo [X] 本机已安装【管理员模式】(SYSTEM 服务), 不能再按用户模式覆盖。
echo     如确需重装, 请让管理员运行 install.cmd; 卸载请用 uninstall.cmd。
popd
if "!SILENT!"=="0" pause
exit /b 0
:USER_BODY_CONT

:ADMIN_OK
rem Task 14: standalone provisioning/downgrade modes - admin was verified above.
if "!PROVISION_WATCH!"=="1" goto :WATCH_PROVISION
if "!DOWNGRADE_WATCH!"=="1" goto :WATCH_DOWNGRADE

:: -- 执行主体: 静默=只写日志; 交互=写日志并同步打印到屏幕 --
set "BODYLBL=:BODY"
if "!USERMODE!"=="1" set "BODYLBL=:USER_BODY"
>> "%LOG%" echo ----- body start -----
>> "%LOG%" echo mode=!MODE! time=%DATE% %TIME% user=%USERNAME%

if "!SILENT!"=="1" (
    call !BODYLBL! >> "%LOG%" 2>&1
    set "RC=!ERRORLEVEL!"
) else (
    call !BODYLBL! > "%LOG%" 2>&1
    set "RC=!ERRORLEVEL!"
    type "%LOG%"
)

if "!RC!"=="0" (
    if "!SILENT!"=="0" (
        echo.
        if "!USERMODE!"=="1" (
            echo [OK] 已按【用户模式】安装完成 —— 水印已上屏, 但进程可被你自己结束。
        ) else (
            echo [OK] 水印客户端已安装; 重启电脑后自动恢复。日志: !LOG!
        )
    ) else (
        >> "%LOG%" echo [RESULT] SUCCESS rc=0
    )
) else (
    if "!SILENT!"=="0" (
        echo.
        echo [X] 安装未完成, 退出码 !RC! —— 请把日志 !LOG! 反馈管理员。
    ) else (
        >> "%LOG%" echo [RESULT] FAILED rc=!RC!
    )
)

popd
if "!SILENT!"=="0" pause
exit /b !RC!


:: ================ 主体 (call 调用, 便于统一日志与退出码) ================
:BODY

:: -- 1. 安装目录 + 权限 --
if not defined DEST call :PickDrive admin
if not defined DEST set "DEST=%ALLUSERSPROFILE%\NetGuardWatermark"
set "DEST_CREATED=0"
if not exist "%DEST%" set "DEST_CREATED=1"
if not exist "%DEST%" mkdir "%DEST%" >nul 2>&1
if not exist "%DEST%" (
    echo [X] 无法创建安装目录: %DEST%
    exit /b 11
)
if not exist "%DEST%\audit" mkdir "%DEST%\audit" >nul 2>&1
:: v3.1: 截图暂存固定在当前用户 %LOCALAPPDATA%\NetGuard\Evidence\Staging (由 Guard 运行时
::        创建), 机器保管库固定在 %ALLUSERSPROFILE%\NetGuard\Vault —— 安装目录不再创建
::        也不再加固 data\screens 与 data\Vault。
if not exist "%DEST%\data" mkdir "%DEST%\data" >nul 2>&1
if not exist "%DEST%\data\logs" mkdir "%DEST%\data\logs" >nul 2>&1
if not exist "%DEST%\backup" mkdir "%DEST%\backup" >nul 2>&1
:: 审计目录: Users 可写 (Guard 以用户身份写审计)
icacls "%DEST%\audit" /grant *S-1-5-32-545:(OI)(CI)M >nul 2>&1
if errorlevel 1 cacls "%DEST%\audit" /e /g Users:C >nul 2>&1
:: 备份: 普通用户不可读、不可删; SYSTEM+Administrators 完全控制
icacls "%DEST%\backup" /inheritance:r /grant *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F >nul 2>&1
if errorlevel 1 cacls "%DEST%\backup" /t /e /g System:F Administrators:F >nul 2>&1
:: v3.1(终审加固): 机器保管库父目录 %ALLUSERSPROFILE%\NetGuard 与保管库本体均由
::        安装器在服务启动前接管并加固: 父目录 SetOwner(SYSTEM) + 断继承, 仅
::        SYSTEM+Administrators 完全控制 —— 普通用户预建父目录后无法保留 owner 再
::        改名/替换保管库。父目录或保管库已是攻击者预埋的联接/重解析点, 或接管/
::        加固失败, 一律中止安装 (exit 11): 不复制文件、不注册服务、不启动搬移,
::        截图证据保留在各用户暂存目录, 排查修复后重装即可。服务端每轮还会全链
::        复检 owner/DACL 并再加固兜底。不预写任何用户暂存目录。
set "MACHVAULT=%ALLUSERSPROFILE%\NetGuard\Vault"
set "VAULT_SKIP=0"
dir /al /b "%ALLUSERSPROFILE%" 2>nul | findstr /i /x "NetGuard" >nul 2>&1
if not errorlevel 1 set "VAULT_SKIP=1"
dir /al /b "%ALLUSERSPROFILE%\NetGuard" 2>nul | findstr /i /x "Vault" >nul 2>&1
if not errorlevel 1 set "VAULT_SKIP=1"
if "!VAULT_SKIP!"=="1" goto :VAULT_ACL_FAILED
:: v3.1(定向复验): 先创建 NetGuard 父目录, 紧接着完成父目录接管, 再创建/加固保管库
::        本体 —— 保管库绝不先于父目录接管而存在, 攻击者无法在接管前用联接替换。
if not exist "%ALLUSERSPROFILE%\NetGuard" mkdir "%ALLUSERSPROFILE%\NetGuard" >nul 2>&1
if not exist "%ALLUSERSPROFILE%\NetGuard" goto :VAULT_ACL_FAILED
set "VAULT_ACL_OK=1"
if exist "%SystemRoot%\system32\icacls.exe" goto :VAULT_PARENT_ICACLS
cacls "%ALLUSERSPROFILE%\NetGuard" /t /e /g System:F Administrators:F >nul 2>&1
if errorlevel 1 set "VAULT_ACL_OK=0"
goto :VAULT_CREATE_CHECK
:VAULT_PARENT_ICACLS
icacls "%ALLUSERSPROFILE%\NetGuard" /setowner *S-1-5-18 >nul 2>&1
if errorlevel 1 set "VAULT_ACL_OK=0"
icacls "%ALLUSERSPROFILE%\NetGuard" /inheritance:r /grant *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F >nul 2>&1
if errorlevel 1 set "VAULT_ACL_OK=0"
:VAULT_CREATE_CHECK
if "!VAULT_ACL_OK!"=="0" goto :VAULT_ACL_FAILED
if not exist "!MACHVAULT!" mkdir "!MACHVAULT!" >nul 2>&1
if not exist "!MACHVAULT!" goto :VAULT_ACL_FAILED
if exist "%SystemRoot%\system32\icacls.exe" goto :VAULT_ICACLS
cacls "!MACHVAULT!" /t /e /g System:F Administrators:F >nul 2>&1
if errorlevel 1 set "VAULT_ACL_OK=0"
goto :VAULT_ACL_CHECK
:VAULT_ICACLS
icacls "!MACHVAULT!" /inheritance:r /grant *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F >nul 2>&1
if errorlevel 1 set "VAULT_ACL_OK=0"
:VAULT_ACL_CHECK
if "!VAULT_ACL_OK!"=="1" goto :VAULT_AFTER_CREATE
:VAULT_ACL_FAILED
echo [X] 机器保管库父目录/保管库接管或加固失败, 或检测到联接/重解析点。
echo     为保护截图证据已中止安装: 未复制文件、未注册服务、未搬移证据, 证据保留在各用户暂存目录。
echo     请管理员排查 %ALLUSERSPROFILE%\NetGuard 后重新运行本脚本。
exit /b 11
:VAULT_AFTER_CREATE
:: v3.0 加固: 主目录收紧为"用户只读", 防止普通用户替换 exe 借 SYSTEM 服务提权。
:: 子目录已各自显式授权, 不受影响。XP 无 icacls 时用 cacls 回退; 失败仅告警不阻断。
icacls "%DEST%" /inheritance:r >nul 2>&1
icacls "%DEST%" /grant *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX >nul 2>&1
if errorlevel 1 (
    echo [WARN] 安装目录 ACL 收紧失败（XP 常见: 无 icacls）, 尝试 cacls 回退...
    cacls "%DEST%" /t /e /g System:F Administrators:F >nul 2>&1
    if errorlevel 1 echo [WARN] 主目录权限未能收紧, 建议参考文档手动加固。
)

echo [2/7] 停止旧版服务/进程并部署程序文件 ...
:: v2.26 修复: 升级时旧 Guard/Overlay/Service 正在运行, copy /y 会因文件占用失败;
:: 旧脚本先复制后杀进程, 且只检查"文件存在且>4KB", 于是静默保留了旧 exe,
:: 表现为"控制台已切 audit, 终端仍按旧版 block 拦截"。必须先停服务/杀进程, 再复制。
sc stop "!NG_SVCNAME!" >nul 2>&1
sc stop NetGuardWatermarkService >nul 2>&1
ping -n 3 127.0.0.1 >nul
taskkill /f /im "!NG_SERVICE!" >nul 2>&1
taskkill /f /im "!NG_OVERLAY!" >nul 2>&1
taskkill /f /im "!NG_GUARD!" >nul 2>&1
taskkill /f /im WatermarkService.exe >nul 2>&1
taskkill /f /im WatermarkOverlay.exe >nul 2>&1
taskkill /f /im WatermarkGuard.exe   >nul 2>&1
taskkill /f /im Water.exe >nul 2>&1
taskkill /f /im Watermark.exe >nul 2>&1
taskkill /f /im Guard.exe >nul 2>&1
ping -n 3 127.0.0.1 >nul
set "SRCDIR=%~dp0"
set "COPY_FAIL=0"
:: v3.0: 记住升级前的安装路径/版本 —— 新安装目录可能在 D:, 回滚必须回到旧 C: 安装。
set "PREV_INSTALL="
set "PREV_VERSION="
for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\NetGuard" /v InstallPath 2^>nul ^| findstr /i "REG_SZ"') do set "PREV_INSTALL=%%B"
if not defined PREV_INSTALL for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\NetGuard" /v InstallPath /reg:32 2^>nul ^| findstr /i "REG_SZ"') do set "PREV_INSTALL=%%B"
for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\NetGuard" /v Version 2^>nul ^| findstr /i "REG_SZ"') do set "PREV_VERSION=%%B"
if not defined PREV_VERSION for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\NetGuard" /v Version /reg:32 2^>nul ^| findstr /i "REG_SZ"') do set "PREV_VERSION=%%B"
:: v3.1: 先捕获旧安装根作为证据迁移源 —— 下面回滚用的 exe 判断清空 PREV_INSTALL
::        不影响 MIG_SRC, 迁移源绝不在安装侧被丢弃。
set "MIG_SRC=!PREV_INSTALL!"
if defined PREV_INSTALL if not exist "!PREV_INSTALL!\!NG_SERVICE!" set "PREV_INSTALL="
:: v3.0 升级事务: 先备份旧程序, 复制/注册失败时还原并重启旧服务
set "ROLLBACK_READY=0"
set "RBDIR=!DEST!\rollback"
set "BACKUP_SRC=!DEST!"
if defined PREV_INSTALL set "BACKUP_SRC=!PREV_INSTALL!"
if exist "!BACKUP_SRC!\!NG_SERVICE!" (
    if not exist "!RBDIR!" mkdir "!RBDIR!" >nul 2>&1
    for %%F in ("!NG_OVERLAY!" "!NG_GUARD!" "!NG_SERVICE!" "!NG_OVERLAY!.config" "!NG_GUARD!.config" "!NG_SERVICE!.config") do (
        if exist "!BACKUP_SRC!\%%~F" copy /y "!BACKUP_SRC!\%%~F" "!RBDIR!\" >nul 2>&1
    )
    if exist "!RBDIR!\!NG_SERVICE!" set "ROLLBACK_READY=1"
)
for %%F in ("!NG_OVERLAY!" "!NG_GUARD!" "!NG_SERVICE!") do (
    copy /y "!SRCDIR!%%~F" "!DEST!\" >nul 2>&1
    if not exist "!DEST!\%%~F" set "COPY_FAIL=1"
    fc /b "!SRCDIR!%%~F" "!DEST!\%%~F" >nul 2>&1
    if errorlevel 1 set "COPY_FAIL=1"
)
for %%F in ("!NG_OVERLAY!.config" "!NG_GUARD!.config" "!NG_SERVICE!.config") do (
    copy /y "!SRCDIR!%%~F" "!DEST!\" >nul 2>&1
)
:: 0 字节/极小文件同样判失败 (源被占用/磁盘满/杀软隔离)
for %%F in ("!NG_OVERLAY!" "!NG_GUARD!" "!NG_SERVICE!") do (
    for %%S in ("!DEST!\%%~F") do if %%~zS LSS 4096 set "COPY_FAIL=1"
)
if "!COPY_FAIL!"=="1" (
    echo [X] 程序文件部署失败。请确认本目录含 3 个 exe 且非 0 字节,
    echo     并检查磁盘空间与杀软隔离。当前目录: !SRCDIR!
    call :ROLLBACK
    exit /b 11
)
:: 解除"来自网络"的文件阻止 (从共享/邮件推送时 exe 可能被标记)
if exist "%SystemRoot%\system32\windowspowershell" (
    powershell -NoProfile -Command "Get-ChildItem -LiteralPath '!DEST!' -Filter *.exe -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue" >nul 2>&1
)

:: v3.0: 自愈备份已随安装目录放到 DEST\backup。旧 C: 备份不删除:
::        服务启动后会按新版本重新播种, 避免升级失败时无备份可用。

echo [3/7] 清理旧版进程与残留自启 ...
taskkill /f /im "!NG_OVERLAY!" >nul 2>&1
taskkill /f /im "!NG_GUARD!" >nul 2>&1
taskkill /f /im "!NG_SERVICE!" >nul 2>&1
taskkill /f /im WatermarkOverlay.exe >nul 2>&1
taskkill /f /im WatermarkGuard.exe   >nul 2>&1
taskkill /f /im WatermarkService.exe >nul 2>&1
taskkill /f /im Water.exe     >nul 2>&1
taskkill /f /im Watermark.exe >nul 2>&1
taskkill /f /im Guard.exe     >nul 2>&1

:: v2.26: 升级时清理当前用户的"用户模式"残留 (同用户 UAC 提权场景;
:: 以 SYSTEM 推送时这里清的是 SYSTEM 的 HKCU, 各用户残留需由管理员另行清理)
reg delete "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v NetGuardWatermarkUser /f >nul 2>&1
reg delete "HKCU\SOFTWARE\NetGuard" /f >nul 2>&1
:: v3.1: 不再整体删除当前用户的 %LOCALAPPDATA%\NetGuardWatermark —— 旧用户模式安装的
::        data\ 下可能留有加密证据, 保留待迁移/取证; 其运行残留已由上面的 HKCU 清理移除。

echo [4/7] 注册 SYSTEM 服务 (防杀核心, 崩溃 1 秒自动重启) ...
reg add "HKLM\SOFTWARE\NetGuard" /f >nul 2>&1
:: v3.0: WER exclusion list -- a transient CLR early-startup failure (delay-load
:: 0xc06d007e, seen randomly on FIRST boot after install/.NET setup) pops a scary
:: system error dialog. The watchdog revives the process within 2s anyway; adding
:: overlay/guard to WER "Excluded Applications" suppresses only the popup.
reg add "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Excluded Applications" /v "!NG_OVERLAY!" /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Excluded Applications" /v "!NG_GUARD!" /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Excluded Applications" /v WatermarkOverlay.exe /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Excluded Applications" /v WatermarkGuard.exe /t REG_DWORD /d 1 /f >nul 2>&1
sc stop "!NG_SVCNAME!" >nul 2>&1
ping -n 2 127.0.0.1 >nul
:: v3.0 升级事务: 不先 sc delete —— 服务注册保留, 只更新 binPath;
::        复制/配置失败可回滚旧程序并重启旧服务, 避免"服务被删+新程序没起来"。
sc query "!NG_SVCNAME!" >nul 2>&1
if errorlevel 1 (
    sc create "!NG_SVCNAME!" binPath= "\"!DEST!\!NG_SERVICE!\"" start= auto DisplayName= "!NG_SVCNAME!" >nul 2>&1
    if errorlevel 1 (
        echo [X] 注册 SYSTEM 服务失败（sc create 返回错误）。
        echo     常见原因: 服务名被占用 / 组策略禁止 / 安全软件拦截。
        call :ROLLBACK
        exit /b 12
    )
) else (
    sc config "!NG_SVCNAME!" binPath= "\"!DEST!\!NG_SERVICE!\"" start= auto >nul 2>&1
    if errorlevel 1 (
        echo [X] 更新 SYSTEM 服务路径失败（sc config 返回错误）。
        call :ROLLBACK
        exit /b 12
    )
)
sc description "!NG_SVCNAME!" "NetGuard watermark client guard service" >nul 2>&1
sc failure "!NG_SVCNAME!" reset= 86400 actions= restart/1000/restart/1000/restart/1000 >nul 2>&1
if errorlevel 1 echo [WARN] 崩溃自动重启策略未生效 (服务已注册, 互保自愈仍可用)。

:: v3.0 加固 A: 安全模式也启动服务 (堵住开机 F8 进安全模式绕过水印)
reg add "HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\!NG_SVCNAME!" /ve /t REG_SZ /d "Service" /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\!NG_SVCNAME!" /ve /t REG_SZ /d "Service" /f >nul 2>&1
if errorlevel 1 echo [WARN] 安全模式注册失败 (F8 安全模式仍可绕过水印)。

:: v3.0 加固 B: 服务 DACL 收紧 —— 仅 SYSTEM + Administrators
:: (默认 DACL 本已拒绝非管理员停止; SDDL 若非法 sc 会拒绝, 不影响服务)
sc sdset "!NG_SVCNAME!" D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA) >nul 2>&1
if errorlevel 1 echo [WARN] 服务 DACL 收紧未生效 (不影响基本防杀)。

:: v3.0 加固 C: HKLM Run 自启 (普通用户无权删改 HKLM), 登录即拉起水印进程
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v "!NG_SVCNAME!" /t REG_SZ /d "\"!DEST!\!NG_OVERLAY!\"" /f >nul 2>&1
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v NetGuardWatermark /f >nul 2>&1

echo [5/7] 注册开机自启计划任务 (第二保险) ...
schtasks /create /f /tn "NetGuardWatermarkBoot" /ru SYSTEM /sc onstart /tr "net start !NG_SVCNAME!" >nul 2>&1
if errorlevel 1 echo [WARN] 开机计划任务注册失败 (服务 start= auto 本身仍会开机自启)。

:: v3.0: 必须在服务/Guard 启动前写入 InstallPath —— StoragePaths 用它把
::        截图/保管库/日志定位到 DEST\data; 升级时若仍是旧 C: 路径会写回 C:。
:: v3.1: 覆盖 InstallPath 前, 把"非空且规范化后不同于新 DEST"的旧根记为
::        MigrationSourcePath (64/32 位同视图) —— SYSTEM 服务会把旧根下 data\screens
::        与 data\Vault 的加密证据一次性迁入机器保管库; 完整迁移成功才由服务清除,
::        安装器与回滚路径都不清除该标记。
if defined MIG_SRC if "!MIG_SRC:~-1!"=="\" set "MIG_SRC=!MIG_SRC:~0,-1!"
set "MIG_DEST=!DEST!"
if "!MIG_DEST:~-1!"=="\" set "MIG_DEST=!MIG_DEST:~0,-1!"
if defined MIG_SRC if /i not "!MIG_SRC!"=="!MIG_DEST!" reg add "HKLM\SOFTWARE\NetGuard" /v MigrationSourcePath /t REG_SZ /d "!MIG_SRC!" /f >nul 2>&1
if defined MIG_SRC if /i not "!MIG_SRC!"=="!MIG_DEST!" reg add "HKLM\SOFTWARE\NetGuard" /v MigrationSourcePath /t REG_SZ /d "!MIG_SRC!" /f /reg:32 >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v InstallPath /t REG_SZ /d "!DEST!" /f >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v Version     /t REG_SZ /d "!NG_VERSION!"  /f >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v InstallMode /t REG_SZ /d "admin" /f >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v OverlayExe  /t REG_SZ /d "!NG_OVERLAY!" /f >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v GuardExe    /t REG_SZ /d "!NG_GUARD!"   /f >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v InstallPath /t REG_SZ /d "!DEST!" /f /reg:32 >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v Version     /t REG_SZ /d "!NG_VERSION!"  /f /reg:32 >nul 2>&1

echo [6/7] 启动服务与水印 ...
sc start "!NG_SVCNAME!" >nul 2>&1
if errorlevel 1 echo [WARN] 服务启动返回错误, 以下直启兜底仍会拉起水印进程。
ping -n 2 127.0.0.1 >nul
:: 静默推送常以 SYSTEM/会话0 运行: 此处直启会落在会话0(不可见),
:: 交给服务按会话穿透拉起更正确, 故静默模式跳过直启。
if "!SILENT!"=="1" if not "%NG_INSTALL_UI%"=="1" goto :AFTER_LAUNCH
start "" "!DEST!\!NG_OVERLAY!"
start "" "!DEST!\!NG_GUARD!"
ping -n 4 127.0.0.1 >nul
:AFTER_LAUNCH

echo [7/7] 写入安装标记 (供后台/SCCM 检测) ...
reg add "HKLM\SOFTWARE\NetGuard" /v Installed   /t REG_DWORD /d 1             /f >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v Version     /t REG_SZ    /d "!NG_VERSION!"        /f >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v InstallPath /t REG_SZ    /d "!DEST!"      /f >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v ServiceName /t REG_SZ    /d "!NG_SVCNAME!" /f >nul 2>&1
:: FIX SRV-05/C5: 客户端是 x86 服务, 自愈/升级检测经 WOW64 32 位视图读 HKLM; 关键值同时写 32 位视图.
::               XP/32 位系统不支持 /reg:32, 失败忽略.
reg add "HKLM\SOFTWARE\NetGuard" /v Installed   /t REG_DWORD /d 1             /f /reg:32 >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v Version     /t REG_SZ    /d "!NG_VERSION!"        /f /reg:32 >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v InstallPath /t REG_SZ    /d "!DEST!"      /f /reg:32 >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v ServiceName /t REG_SZ    /d "!NG_SVCNAME!" /f /reg:32 >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v OverlayExe  /t REG_SZ    /d "!NG_OVERLAY!" /f >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v GuardExe    /t REG_SZ    /d "!NG_GUARD!"   /f >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v InstallMode /t REG_SZ    /d "admin"      /f >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v InstallModeDetail /t REG_SZ /d "!MODE!" /f >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard" /v InstalledAt /t REG_SZ    /d "%DATE% %TIME%" /f >nul 2>&1

:: v3.0: 注册“程序和功能”卸载入口（管理员可在控制面板卸载）
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v DisplayName     /t REG_SZ    /d "NetGuard 水印客户端" /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v DisplayVersion  /t REG_SZ    /d "!NG_VERSION!" /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v Publisher       /t REG_SZ    /d "NetGuard" /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v InstallLocation /t REG_SZ    /d "!DEST!" /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v DisplayIcon     /t REG_SZ    /d "!DEST!\!NG_OVERLAY!" /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v UninstallString /t REG_SZ    /d "\"!DEST!\uninstall.cmd\"" /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v NoModify        /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v NoRepair        /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v DisplayName     /t REG_SZ    /d "NetGuard 水印客户端" /f /reg:32 >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v DisplayVersion  /t REG_SZ    /d "!NG_VERSION!" /f /reg:32 >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v Publisher       /t REG_SZ    /d "NetGuard" /f /reg:32 >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v InstallLocation /t REG_SZ    /d "!DEST!" /f /reg:32 >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v DisplayIcon     /t REG_SZ    /d "!DEST!\!NG_OVERLAY!" /f /reg:32 >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v UninstallString /t REG_SZ    /d "\"!DEST!\uninstall.cmd\"" /f /reg:32 >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v NoModify        /t REG_DWORD /d 1 /f /reg:32 >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /v NoRepair        /t REG_DWORD /d 1 /f /reg:32 >nul 2>&1


:: 安装报告 (管理员可见, 便于现场核对)
> "!DEST!\install_report.txt" echo Install OK %DATE% %TIME% user=%USERNAME% mode=!MODE!
>> "!DEST!\install_report.txt" echo dest=!DEST! service=!NG_SVCNAME! overlay=!NG_OVERLAY! vault=!MACHVAULT!
ver >> "!DEST!\install_report.txt"

echo [OK] 安装完成。
exit /b 0


:ROLLBACK
:: v3.0: 升级失败优先还原 DEST\rollback 中的旧程序并重启旧服务;
::        仅全新安装且无旧程序时才删除本次新建目录。
set "ROLLBACK_DIR=!DEST!"
if defined PREV_INSTALL set "ROLLBACK_DIR=!PREV_INSTALL!"
if "!ROLLBACK_READY!"=="1" (
    taskkill /f /im "!NG_OVERLAY!" >nul 2>&1
    taskkill /f /im "!NG_GUARD!"   >nul 2>&1
    sc stop "!NG_SVCNAME!" >nul 2>&1
    for %%F in ("!NG_OVERLAY!" "!NG_GUARD!" "!NG_SERVICE!" "!NG_OVERLAY!.config" "!NG_GUARD!.config" "!NG_SERVICE!.config") do (
        if exist "!RBDIR!\%%~F" copy /y "!RBDIR!\%%~F" "!ROLLBACK_DIR!\" >nul 2>&1
    )
    if defined PREV_INSTALL (
        reg add "HKLM\SOFTWARE\NetGuard" /v InstallPath /t REG_SZ /d "!PREV_INSTALL!" /f >nul 2>&1
        if defined PREV_VERSION reg add "HKLM\SOFTWARE\NetGuard" /v Version /t REG_SZ /d "!PREV_VERSION!" /f >nul 2>&1
    )
    sc config "!NG_SVCNAME!" binPath= "\"!ROLLBACK_DIR!\!NG_SERVICE!\"" start= auto >nul 2>&1
    sc start "!NG_SVCNAME!" >nul 2>&1
    echo [i] 升级失败: 已从 rollback 还原旧程序并尝试重启旧服务。
    exit /b 40
)
if defined PREV_INSTALL (
    sc stop "!NG_SVCNAME!" >nul 2>&1
    reg add "HKLM\SOFTWARE\NetGuard" /v InstallPath /t REG_SZ /d "!PREV_INSTALL!" /f >nul 2>&1
    if defined PREV_VERSION reg add "HKLM\SOFTWARE\NetGuard" /v Version /t REG_SZ /d "!PREV_VERSION!" /f >nul 2>&1
    sc config "!NG_SVCNAME!" binPath= "\"!PREV_INSTALL!\!NG_SERVICE!\"" start= auto >nul 2>&1
    if exist "!PREV_INSTALL!\!NG_SERVICE!" sc start "!NG_SVCNAME!" >nul 2>&1
    echo [i] 升级失败: 旧安装未被覆盖, 已恢复旧 InstallPath 并尝试重启旧服务。
    exit /b 40
)
if "!DEST_CREATED!"=="1" (
    taskkill /f /im "!NG_OVERLAY!" >nul 2>&1
    taskkill /f /im "!NG_GUARD!"   >nul 2>&1
    sc stop "!NG_SVCNAME!" >nul 2>&1
    sc delete "!NG_SVCNAME!" >nul 2>&1
    rd /s /q "!DEST!" >nul 2>&1
    echo [i] 已回滚本次新建的安装目录。
)
exit /b 40

:PickDrive
:: v3.0: 优先 D:/E:/F: 等非系统固定盘; 无权限/无盘时回退 C:。
:: 用 mkdir + 写测试文件判断可写, 不依赖 WMIC/PowerShell (XP 也兼容)。
:: v3.1: 仅管理员模式用其探测程序目录; 用户模式固定 %LOCALAPPDATA%, 不再探测数据盘。
set "PD_SUFFIX=NetGuardWatermark"
for %%D in (D E F G H I J) do (
    if not defined DEST (
        if /i not "%%D"=="%SystemDrive:~0,1%" (
            if exist "%%D:\" (
                if not exist "%%D:\!PD_SUFFIX!" mkdir "%%D:\!PD_SUFFIX!" >nul 2>&1
                if exist "%%D:\!PD_SUFFIX!" (
                    > "%%D:\!PD_SUFFIX!\.ng_write_test" echo ok
                    if exist "%%D:\!PD_SUFFIX!\.ng_write_test" (
                        set "DEST=%%D:\!PD_SUFFIX!"
                        del /q "%%D:\!PD_SUFFIX!\.ng_write_test" >nul 2>&1
                    )
                )
            )
        )
    )
)
if defined DEST (echo [i] 安装目录: !DEST!) else (echo [WARN] 未找到可写的非系统固定盘, 回退 C: 用户配置目录。)
exit /b 40

:: ================ 用户模式主体 (无管理员权限时使用, 不注册服务) ================
::   能力: 水印显示 / 截图管控(热键·剪贴板·取证工具) / 审计上报 / 截图加密存证 /
::         当前用户登录自启 (HKCU Run) / Overlay 与 Guard 互相守护复活
::   限制: 不注册 SYSTEM 服务 => 进程以用户身份运行, 可被用户结束;
::         无 SYSTEM 保管库 => 存证就在用户目录下, 用户可删除;
::         无 SafeBoot/服务 DACL/安装目录 ACL 等加固。
:USER_BODY

:: v3.1: 用户模式固定安装到当前用户 %LOCALAPPDATA% (无 /dest 时), 不再探测数据盘;
::        不预建任何证据目录 —— 截图暂存由 Guard 运行时创建于
::        %LOCALAPPDATA%\NetGuard\Evidence\Staging, 用户模式没有机器保管库。
if not defined LOCALAPPDATA if not defined DEST set "DEST=%USERPROFILE%\NetGuardWatermark"
if not defined DEST set "DEST=%LOCALAPPDATA%\NetGuardWatermark"
if not exist "%DEST%" mkdir "%DEST%" >nul 2>&1
if not exist "%DEST%" (
    echo [X] 无法创建用户安装目录: %DEST%
    exit /b 11
)
if not exist "%DEST%\audit" mkdir "%DEST%\audit" >nul 2>&1
if not exist "%DEST%\data" mkdir "%DEST%\data" >nul 2>&1
if not exist "%DEST%\data\logs" mkdir "%DEST%\data\logs" >nul 2>&1
:: FIX OPS-01: 用户模式升级必须先停旧进程再复制 —— 旧版 Guard/Overlay 正在运行时
::             copy /y 会因文件占用失败, 而目标旧文件仍存在且 >4096 字节, 旧逻辑
::             会误判安装成功(静默保留旧 exe), 表现为"管理端改了终端没反应"。
echo [1/5] 停止旧水印进程 ...
:: 先杀 Guard 再杀 Overlay: 两者互保, 反序会被对方在 2 秒内拉起
taskkill /f /im "!NG_GUARD!" >nul 2>&1
taskkill /f /im "!NG_OVERLAY!" >nul 2>&1
taskkill /f /im "!NG_SERVICE!" >nul 2>&1
taskkill /f /im WatermarkGuard.exe   >nul 2>&1
taskkill /f /im WatermarkOverlay.exe >nul 2>&1
ping -n 3 127.0.0.1 >nul
:: 互保可能在等待期内又拉起对方, 再补杀一次并等文件解锁
taskkill /f /im "!NG_GUARD!" >nul 2>&1
taskkill /f /im "!NG_OVERLAY!" >nul 2>&1
ping -n 3 127.0.0.1 >nul

echo [2/5] 部署程序文件到用户目录 ...
echo       目录: %DEST%
set "SRCDIR=%~dp0"
set "COPY_FAIL=0"
for %%F in ("!NG_OVERLAY!" "!NG_GUARD!" "!NG_SERVICE!") do (
    copy /y "!SRCDIR!%%~F" "!DEST!\" >nul 2>&1
    if not exist "!DEST!\%%~F" set "COPY_FAIL=1"
    rem FIX OPS-01: 复制后二进制校验, 不一致按部署失败处理
    fc /b "!SRCDIR!%%~F" "!DEST!\%%~F" >nul 2>&1
    if errorlevel 1 set "COPY_FAIL=1"
)
for %%F in ("!NG_OVERLAY!.config" "!NG_GUARD!.config" "!NG_SERVICE!.config") do (
    copy /y "!SRCDIR!%%~F" "!DEST!\" >nul 2>&1
    if not exist "!DEST!\%%~F" set "COPY_FAIL=1"
    rem FIX OPS-01: .config 同样校验
    fc /b "!SRCDIR!%%~F" "!DEST!\%%~F" >nul 2>&1
    if errorlevel 1 set "COPY_FAIL=1"
)
for %%F in ("!NG_OVERLAY!" "!NG_GUARD!" "!NG_SERVICE!") do (
    for %%S in ("!DEST!\%%~F") do if %%~zS LSS 4096 set "COPY_FAIL=1"
)
if "!COPY_FAIL!"=="1" (
    echo [X] 程序文件部署失败（源文件缺失/被占用/复制后校验不一致）。当前目录: !SRCDIR!
    exit /b 11
)


echo [3/5] 注册当前用户登录自启 (HKCU Run) ...
reg add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v NetGuardWatermarkUser /t REG_SZ /d "\"!DEST!\!NG_OVERLAY!\"" /f >nul 2>&1
if errorlevel 1 echo [WARN] HKCU Run 自启写入失败 (登录后可能需要手工启动一次)。

echo [4/5] 写入用户级安装标记 ...
:: v3.1: 覆盖 HKCU InstallPath 前, 把旧用户根记为 HKCU MigrationSourcePath (换目录时),
::        与管理员模式的 HKLM 记录等价。
set "UMIG_SRC="
for /f "tokens=2,*" %%A in ('reg query "HKCU\SOFTWARE\NetGuard" /v InstallPath 2^>nul ^| findstr /i "REG_SZ"') do set "UMIG_SRC=%%B"
if defined UMIG_SRC if "!UMIG_SRC:~-1!"=="\" set "UMIG_SRC=!UMIG_SRC:~0,-1!"
set "UMIG_DEST=!DEST!"
if "!UMIG_DEST:~-1!"=="\" set "UMIG_DEST=!UMIG_DEST:~0,-1!"
if defined UMIG_SRC if /i not "!UMIG_SRC!"=="!UMIG_DEST!" reg add "HKCU\SOFTWARE\NetGuard" /v MigrationSourcePath /t REG_SZ /d "!UMIG_SRC!" /f >nul 2>&1
reg add "HKCU\SOFTWARE\NetGuard" /v Installed   /t REG_DWORD /d 1        /f >nul 2>&1
reg add "HKCU\SOFTWARE\NetGuard" /v Version     /t REG_SZ    /d "!NG_VERSION!"   /f >nul 2>&1
reg add "HKCU\SOFTWARE\NetGuard" /v InstallMode /t REG_SZ    /d "user"   /f >nul 2>&1
reg add "HKCU\SOFTWARE\NetGuard" /v InstallPath /t REG_SZ    /d "!DEST!" /f >nul 2>&1
reg add "HKCU\SOFTWARE\NetGuard" /v OverlayExe  /t REG_SZ    /d "!NG_OVERLAY!" /f >nul 2>&1
reg add "HKCU\SOFTWARE\NetGuard" /v GuardExe    /t REG_SZ    /d "!NG_GUARD!"   /f >nul 2>&1
reg add "HKCU\SOFTWARE\NetGuard" /v InstalledAt /t REG_SZ    /d "%DATE% %TIME%" /f >nul 2>&1

echo [5/5] 启动水印与守护进程 ...
start "" "!DEST!\!NG_OVERLAY!"
start "" "!DEST!\!NG_GUARD!"
ping -n 4 127.0.0.1 >nul

> "!DEST!\install_report.txt" echo Install OK (USER MODE) %DATE% %TIME% user=%USERNAME%
>> "!DEST!\install_report.txt" echo dest=!DEST! overlay=!NG_OVERLAY! guard=!NG_GUARD!
ver >> "!DEST!\install_report.txt"

echo.
echo ==================================================================
echo   已按【非管理员 / 用户模式】安装完成
echo ------------------------------------------------------------------
echo  生效的功能:
echo    * 全屏水印显示 (含自适应变色、右上角标语)
echo    * 截图管控 (热键拦截 / 剪贴板清理 / 取证工具阻断)
echo    * 截图加密存证 (压缩+加密, 按 年\月\日 归档)
echo    * 审计事件实时上报服务端
echo    * 开机自启: 当前用户登录时自动启动
echo    * 两个进程互相守护: 被杀一个会在 2 秒内自动复活
echo.
echo  本模式的固有限制 (如实说明):
echo    * 未注册 SYSTEM 服务 → 进程以你的身份运行, 在任务管理器里可以把它们结束;
echo      两个进程都被结束后, 水印会一直消失到下次登录。
echo    * 无 SYSTEM 保管库 → 截图存证留在当前用户暂存目录, 你本人可以删除。
echo      暂存目录: %LOCALAPPDATA%\NetGuard\Evidence\Staging
echo    * 未写入系统级加固项 (安全模式注册 / 服务权限 / 安装目录权限)。
echo.
echo  如需"杀不掉 + 存证用户不可删"的防杀模式:
echo    请让系统管理员在本机双击 install.cmd (或右键"以管理员身份运行") 重新安装,
echo    管理员模式会覆盖本用户模式安装。
echo ==================================================================
exit /b 0


rem ================= Task 14 Watch v1 provisioning (admin only) =================
rem Invoke: install.cmd /provision-watch
rem The device secret arrives OUT OF BAND through the environment:
rem   NG_WATCH_DEVICE_ID / NG_WATCH_KEY_ID / NG_WATCH_DEVICE_SECRET
rem   (NG_WATCH_DEVICE_SECRET is hex REG_SZ, at least 32 bytes = 256 bits).
rem The PUBLIC package never contains a device secret. This block writes the
rem credentials ONLY into the dedicated HKLM\SOFTWARE\NetGuard\WatchV1Credentials
rem subkey, hardened to SYSTEM/Administrators (normal users cannot read the
rem secret). The NetGuard ROOT key is NEVER hardened here: normal users keep
rem reading PolicyCache. The secret value is never echoed to the log.
:WATCH_PROVISION
if "!USERMODE!"=="1" (
    echo [X] /provision-watch needs admin/SYSTEM. Watch mode needs the SYSTEM service.
    exit /b 10
)
if not defined NG_WATCH_DEVICE_ID (
    echo [X] NG_WATCH_DEVICE_ID is not set. Provision it out of band.
    exit /b 11
)
if not defined NG_WATCH_KEY_ID (
    echo [X] NG_WATCH_KEY_ID is not set.
    exit /b 11
)
if not defined NG_WATCH_DEVICE_SECRET (
    echo [X] NG_WATCH_DEVICE_SECRET is not set - hex with at least 64 characters is required
    exit /b 11
)
for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\NetGuard" /v InstallPath 2^>nul ^| findstr /i "REG_SZ"') do set "NG_INSTALL_PATH=%%B"
if not defined NG_INSTALL_PATH (
    echo [X] InstallPath is not registered - run the admin install first.
    exit /b 11
)
if not exist "!NG_INSTALL_PATH!\!NG_SERVICE!" (
    echo [X] The installed service was not found: !NG_INSTALL_PATH!\!NG_SERVICE!
    exit /b 11
)
set "WATCH_AUDIT=!NG_INSTALL_PATH!\audit"
rem (1) validate the out-of-band secret IN MEMORY first (fix round 1 I2): hex chars
rem     only, at least 64 hex chars = 32 bytes = 256 bits. A bad value FAILS CLOSED:
rem     nothing is written, no flag, no restart. The validator never echoes the secret.
call :WATCH_VALIDATE_SECRET
if "!WATCH_SECRET_OK!"=="0" (
    echo [X] NG_WATCH_DEVICE_SECRET is not valid hex - at least 64 hex characters is required
    echo     No secret was written, WatchV1BundleEnabled was NOT set, nothing was restarted.
    exit /b 13
)
rem (2) create the dedicated credential subkey and HARDEN ITS ACL BEFORE any secret
rem     value exists (fix round 1 I2): regini [1 17] = Administrators full + SYSTEM full;
rem     normal users get NO ACE, so they can never read the secret. A regini failure
rem     FAILS CLOSED with exit 13 BEFORE the secret is written and before the enablement
rem     flag or any restart - never continue with a normal-user-readable subkey.
reg add "HKLM\SOFTWARE\NetGuard\WatchV1Credentials" /f >nul 2>&1
set "WATCH_REGINI=%TEMP%\ng_watch_creds_acl.txt"
> "!WATCH_REGINI!" echo \Registry\Machine\SOFTWARE\NetGuard\WatchV1Credentials [1 17]
regini "!WATCH_REGINI!" >nul 2>&1
if errorlevel 1 (
    echo [X] The WatchV1Credentials subkey ACL hardening FAILED. No secret was written,
    echo     WatchV1BundleEnabled was NOT set and nothing was restarted. Fix the regini
    echo     access manually and re-run install.cmd /provision-watch.
    exit /b 13
)
del /q "!WATCH_REGINI!" >nul 2>&1
rem (3) the credential values from the environment, into the hardened subkey only.
reg add "HKLM\SOFTWARE\NetGuard\WatchV1Credentials" /v WatchDeviceId /t REG_SZ /d "%NG_WATCH_DEVICE_ID%" /f >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard\WatchV1Credentials" /v WatchKeyId /t REG_SZ /d "%NG_WATCH_KEY_ID%" /f >nul 2>&1
reg add "HKLM\SOFTWARE\NetGuard\WatchV1Credentials" /v WatchDeviceSecret /t REG_SZ /d "%NG_WATCH_DEVICE_SECRET%" /f >nul 2>&1
rem (4) BOTH capability markers must prove protocol 2 (the plaintext identity wire)
rem     BEFORE the enablement flag is set - old protocol-1 consumers would freeze
rem     on the new wire, so a partial bundle stays Legacy.
set "WATCH_MARKERS_BAD=0"
for %%F in ("watch_v1_guard.cap" "watch_v1_overlay.cap") do if not exist "!WATCH_AUDIT!\%%~F" set "WATCH_MARKERS_BAD=1"
if "!WATCH_MARKERS_BAD!"=="1" (
    echo [X] The Guard/Overlay capability markers are missing. Start the NEW
    echo     Guard and Overlay once first so they publish their markers, then retry.
    exit /b 12
)
findstr /c:"policyWatchV1 2 guard" "!WATCH_AUDIT!\watch_v1_guard.cap" >nul 2>&1
if errorlevel 1 (
    echo [X] The Guard capability marker does not prove protocol 2 - identity wire
    echo     Upgrade Guard to the new build and start it once, then retry.
    exit /b 12
)
findstr /c:"policyWatchV1 2 overlay" "!WATCH_AUDIT!\watch_v1_overlay.cap" >nul 2>&1
if errorlevel 1 (
    echo [X] The Overlay capability marker does not prove protocol 2 - identity wire
    echo     Upgrade Overlay to the new build and start it once, then retry.
    exit /b 12
)
rem (5) the enablement flag: the Service bundle gate reads it; this script NEVER
rem     starts Watch mode by itself.
reg add "HKLM\SOFTWARE\NetGuard" /v WatchV1BundleEnabled /t REG_SZ /d "1" /f >nul 2>&1
rem (6) restart the WHOLE bundle: the Service re-evaluates the gate on start, the
rem     new Guard/Overlay resolve Watch mode from the fresh v1 wire on their start.
rem     Never leave a running old Guard/Overlay on its own channels (no dual channel).
call :WATCH_RESTART_BUNDLE
echo [OK] Watch v1 enabled: credentials provisioned into the hardened subkey,
echo     WatchV1BundleEnabled=1 set, Service + Guard + Overlay restarted as one bundle.
exit /b 0

rem ================= Task 14 Watch v1 downgrade (admin only) =================
rem Invoke: install.cmd /downgrade-watch
rem Clears the enablement flag, DELETES both capability markers (a stale
rem re-enable can never pass the gate over stale markers) and restarts the
rem whole bundle: the Service returns to the legacy 30 s pull and Guard/Overlay
rem resolve Legacy from the legacy wire on their next start. The server/client
rem revisions and high-water marks NEVER roll back.
:WATCH_DOWNGRADE
if "!USERMODE!"=="1" (
    echo [X] /downgrade-watch needs admin/SYSTEM.
    exit /b 10
)
for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\NetGuard" /v InstallPath 2^>nul ^| findstr /i "REG_SZ"') do set "NG_INSTALL_PATH=%%B"
if not defined NG_INSTALL_PATH (
    echo [X] InstallPath is not registered - run the admin install first.
    exit /b 11
)
set "WATCH_AUDIT=!NG_INSTALL_PATH!\audit"
rem (1) clear the enablement flag FIRST: the Service gate never re-enables while
rem     the flag is off.
reg delete "HKLM\SOFTWARE\NetGuard" /v WatchV1BundleEnabled /f >nul 2>&1
rem (2) invalidate BOTH capability markers: a later WatchV1BundleEnabled re-set
rem     must fail the gate until fresh protocol-2 consumers publish them again.
del /q "!WATCH_AUDIT!\watch_v1_guard.cap" >nul 2>&1
del /q "!WATCH_AUDIT!\watch_v1_overlay.cap" >nul 2>&1
rem (3) restart the whole bundle back onto the legacy channels.
call :WATCH_RESTART_BUNDLE
echo [OK] Watch v1 downgraded: WatchV1BundleEnabled cleared, capability markers
echo     deleted, Service + Guard + Overlay restarted on the legacy channels.
exit /b 0

rem ================= Task 14 whole-bundle restart (internal) =================
rem Stops the Service and kills Guard/Overlay, then starts all three again as
rem ONE bundle: the enable order is markers confirmed, flag set, whole-group
rem restart (never a dual-channel window), and the downgrade order is flag
rem cleared, markers invalidated, whole-group restart.
:WATCH_RESTART_BUNDLE
sc stop "!NG_SVCNAME!" >nul 2>&1
ping -n 3 127.0.0.1 >nul
taskkill /f /im "!NG_OVERLAY!" >nul 2>&1
taskkill /f /im "!NG_GUARD!" >nul 2>&1
taskkill /f /im "!NG_SERVICE!" >nul 2>&1
ping -n 3 127.0.0.1 >nul
sc config "!NG_SVCNAME!" binPath= "\"!NG_INSTALL_PATH!\!NG_SERVICE!\"" start= auto >nul 2>&1
sc start "!NG_SVCNAME!" >nul 2>&1
ping -n 2 127.0.0.1 >nul
start "" "!NG_INSTALL_PATH!\!NG_OVERLAY!"
start "" "!NG_INSTALL_PATH!\!NG_GUARD!"
ping -n 4 127.0.0.1 >nul
goto :eof

rem ================= Task 14 secret validator (internal, fix round 1 I2) ==============
rem Validates NG_WATCH_DEVICE_SECRET purely in memory: hex chars only and at least
rem 64 hex chars (32 bytes = 256 bits). Sets WATCH_SECRET_OK=1 only for a valid value;
rem anything else leaves it 0 and the caller FAILS CLOSED with exit 13 (no write, no
rem flag, no restart). The secret is NEVER echoed to a pipe/subshell (delayed
rem expansion only, so nothing in the value can execute).
:WATCH_VALIDATE_SECRET
set "WATCH_SECRET_OK=0"
set "WATCH_VS=!NG_WATCH_DEVICE_SECRET!"
if not defined WATCH_VS goto :eof
if "!WATCH_VS:~63!"=="" goto :eof
set "WATCH_VS_POS=0"
:WATCH_VS_CHAR
set "WATCH_VS_C=!WATCH_VS:~%WATCH_VS_POS%,1!"
if not defined WATCH_VS_C goto :WATCH_VS_DONE
if "!WATCH_VS_C!"=="0" goto :WATCH_VS_NEXT
if "!WATCH_VS_C!"=="1" goto :WATCH_VS_NEXT
if "!WATCH_VS_C!"=="2" goto :WATCH_VS_NEXT
if "!WATCH_VS_C!"=="3" goto :WATCH_VS_NEXT
if "!WATCH_VS_C!"=="4" goto :WATCH_VS_NEXT
if "!WATCH_VS_C!"=="5" goto :WATCH_VS_NEXT
if "!WATCH_VS_C!"=="6" goto :WATCH_VS_NEXT
if "!WATCH_VS_C!"=="7" goto :WATCH_VS_NEXT
if "!WATCH_VS_C!"=="8" goto :WATCH_VS_NEXT
if "!WATCH_VS_C!"=="9" goto :WATCH_VS_NEXT
if /i "!WATCH_VS_C!"=="a" goto :WATCH_VS_NEXT
if /i "!WATCH_VS_C!"=="b" goto :WATCH_VS_NEXT
if /i "!WATCH_VS_C!"=="c" goto :WATCH_VS_NEXT
if /i "!WATCH_VS_C!"=="d" goto :WATCH_VS_NEXT
if /i "!WATCH_VS_C!"=="e" goto :WATCH_VS_NEXT
if /i "!WATCH_VS_C!"=="f" goto :WATCH_VS_NEXT
goto :eof
:WATCH_VS_NEXT
set /a WATCH_VS_POS+=1
goto :WATCH_VS_CHAR
:WATCH_VS_DONE
set "WATCH_SECRET_OK=1"
set "WATCH_VS="
set "WATCH_VS_C="
set "WATCH_VS_POS="
goto :eof
rem ============ setup destination validation (visual installer Task 1) ============
rem Validates DEST (from /dest or NG_INSTALL_DEST): a local drive-letter absolute
rem directory only. The value is touched ONLY through delayed substring/compare
rem syntax - which passes ! and ^ through verbatim; percent expansion would
rem silently corrupt them - and through the raw `set` output piped as data;
rem the raw value never enters a command line, so it cannot inject one.
rem Rejects relative, UNC, root, device and newline paths plus every
rem cmd/PowerShell metacharacter (" ' ` & < > | % ! ^ - conservative product
rem restrictions documented in the spec); spaces, parentheses and non-ASCII
rem pass. Rejects ".." traversal components (embedded and terminal),
rem component-final "."/" " alias components, doubled separators and 8.3
rem short-name alias components (~ plus digit): Win32 normalizes all of them
rem onto a DIFFERENT directory that may be the Vault or Staging, and an alias
rem that cannot resolve fails safely (rejected) instead of being trusted.
rem Refuses to install at, into or above the machine Vault and the per-user
rem Staging evidence paths, comparing BOTH the long (%%~fI) and short
rem (%%~sI) alias of each side - the short form is an alias oracle ONLY,
rem never the install destination. Sets NGD_RC=0 (accept) or 1 (reject);
rem DEST keeps the validated, backslash-stripped, canonical long form (the
rem user's own non-traversing path text is preserved in the log).
:NGD_VALIDATE
set "NGD_RC=1"
:NGD_STRIP
if not "!DEST:~-1!"=="\" goto :NGD_STRIPPED
set "DEST=!DEST:~0,-1!"
goto :NGD_STRIP
:NGD_STRIPPED
if not "!DEST:~1,2!"==":\" goto :NGD_VREJECT
if "!DEST:~3,1!"=="" goto :NGD_VREJECT
set "NGD_DRV=0"
for %%L in (A B C D E F G H I J K L M N O P Q R S T U V W X Y Z) do if /i "!DEST:~0,1!"=="%%L" set "NGD_DRV=1"
if "!NGD_DRV!"=="0" goto :NGD_VREJECT
set "NGD_SCAN=!DEST!"
set "NGD_NL=0"
set NGD_SCAN | findstr /v /b /l /c:"NGD_SCAN=" >nul && set "NGD_NL=1"
if "!NGD_NL!"=="1" goto :NGD_VREJECT
set "NGD_BANG=^!"
set "NGD_CARET=^^"
set "NGD_CARET=!NGD_CARET:~0,1!"
set NGD_QUOTE=^"
set "NGD_APOS='"
set "NGD_BTICK=`"
set "NGD_AMP=&"
set "NGD_LT=<"
set "NGD_GT=>"
set "NGD_PIPE=|"
set "NGD_PCT=%%"
set "NGD_PCT=!NGD_PCT:~0,1!"
set "NGD_BAD=0"
set "NGD_I=0"
set "NGD_PREV="
:NGD_SCANCHAR
set "NGD_C=!DEST:~%NGD_I%,1!"
if not defined NGD_C goto :NGD_SCANEND
if "!NGD_C!"=="!NGD_BANG!" set "NGD_BAD=1"
if "!NGD_C!"=="!NGD_CARET!" set "NGD_BAD=1"
if "!NGD_C!"=="!NGD_QUOTE!" set "NGD_BAD=1"
if "!NGD_C!"=="!NGD_APOS!" set "NGD_BAD=1"
if "!NGD_C!"=="!NGD_BTICK!" set "NGD_BAD=1"
if "!NGD_C!"=="!NGD_AMP!" set "NGD_BAD=1"
if "!NGD_C!"=="!NGD_LT!" set "NGD_BAD=1"
if "!NGD_C!"=="!NGD_GT!" set "NGD_BAD=1"
if "!NGD_C!"=="!NGD_PIPE!" set "NGD_BAD=1"
if "!NGD_C!"=="!NGD_PCT!" set "NGD_BAD=1"
if "!NGD_PREV!"=="~" for %%D in (0 1 2 3 4 5 6 7 8 9) do if "!NGD_C!"=="%%D" set "NGD_BAD=1"
if "!NGD_BAD!"=="1" goto :NGD_SCANEND
set "NGD_PREV=!NGD_C!"
set /a "NGD_I+=1"
goto :NGD_SCANCHAR
:NGD_SCANEND
if "!NGD_BAD!"=="1" goto :NGD_VREJECT
rem traversal and alias components (delayed substitution tests - verbatim)
if not "!DEST!"=="!DEST:..\=!" goto :NGD_VREJECT
if not "!DEST!"=="!DEST:.\=!" goto :NGD_VREJECT
if not "!DEST!"=="!DEST: \=!" goto :NGD_VREJECT
if "!DEST:~-2!"==".." goto :NGD_VREJECT
if "!DEST:~-1!"=="." goto :NGD_VREJECT
if "!DEST:~-1!"==" " goto :NGD_VREJECT
set "NGD_TAIL=!DEST:~2!"
if not "!NGD_TAIL!"=="!NGD_TAIL:\\=!" goto :NGD_VREJECT
set "NGD_TAIL="
rem evidence paths with long and 8.3 aliases (%%~sI = alias oracle only)
set "NGD_VAULT=%ALLUSERSPROFILE%\NetGuard\Vault"
set "NGD_STAG=%LOCALAPPDATA%\NetGuard\Evidence\Staging"
for %%I in ("!DEST!") do set "NGD_DLONG=%%~fI"
for %%I in ("!DEST!") do set "NGD_DSHORT=%%~sI"
for %%I in ("!NGD_VAULT!") do set "NGD_VLONG=%%~fI"
for %%I in ("!NGD_VAULT!") do set "NGD_VSHORT=%%~sI"
for %%I in ("!NGD_STAG!") do set "NGD_SLONG=%%~fI"
for %%I in ("!NGD_STAG!") do set "NGD_SSHORT=%%~sI"
if not defined NGD_DLONG goto :NGD_VREJECT
set "NGD_EV=0"
if /i "!NGD_DLONG!"=="!NGD_VLONG!" set "NGD_EV=1"
if /i "!NGD_DSHORT!"=="!NGD_VSHORT!" set "NGD_EV=1"
if /i "!NGD_DLONG!"=="!NGD_SLONG!" set "NGD_EV=1"
if /i "!NGD_DSHORT!"=="!NGD_SSHORT!" set "NGD_EV=1"
set "NGD_SW_A=!NGD_DLONG!"
set "NGD_SW_B=!NGD_VLONG!\"
call :NGD_PFX
if "!NGD_SW_R!"=="1" set "NGD_EV=1"
set "NGD_SW_A=!NGD_DSHORT!"
set "NGD_SW_B=!NGD_VSHORT!\"
call :NGD_PFX
if "!NGD_SW_R!"=="1" set "NGD_EV=1"
set "NGD_SW_A=!NGD_VLONG!"
set "NGD_SW_B=!NGD_DLONG!\"
call :NGD_PFX
if "!NGD_SW_R!"=="1" set "NGD_EV=1"
set "NGD_SW_A=!NGD_VSHORT!"
set "NGD_SW_B=!NGD_DSHORT!\"
call :NGD_PFX
if "!NGD_SW_R!"=="1" set "NGD_EV=1"
set "NGD_SW_A=!NGD_DLONG!"
set "NGD_SW_B=!NGD_SLONG!\"
call :NGD_PFX
if "!NGD_SW_R!"=="1" set "NGD_EV=1"
set "NGD_SW_A=!NGD_DSHORT!"
set "NGD_SW_B=!NGD_SSHORT!\"
call :NGD_PFX
if "!NGD_SW_R!"=="1" set "NGD_EV=1"
set "NGD_SW_A=!NGD_SLONG!"
set "NGD_SW_B=!NGD_DLONG!\"
call :NGD_PFX
if "!NGD_SW_R!"=="1" set "NGD_EV=1"
set "NGD_SW_A=!NGD_SSHORT!"
set "NGD_SW_B=!NGD_DSHORT!\"
call :NGD_PFX
if "!NGD_SW_R!"=="1" set "NGD_EV=1"
if "!NGD_EV!"=="1" goto :NGD_VREJECT
set "DEST=!NGD_DLONG!"
rem (fix round 3) reparse-point and SUBST alias rejection, fail-closed:
rem lexical canonicalization cannot see a junction or symlink ON the accepted
rem path, and a SUBST drive letter is an alias for another path, so the FILE
rem SYSTEM is asked after the alias checks above and before the value is
rem accepted - and the SAME walk now also covers the machine Vault and the
rem per-user Staging roots, so a forged ALLUSERSPROFILE/LOCALAPPDATA alias
rem cannot point the evidence roots at the real Vault/Staging either. The
rem reparse probe is a cmd BUILTIN - `dir /al /b` on the PARENT plus an exact
rem component-name compare - so it cannot fail open because an external tool
rem or a subcommand is missing (the fix round 2 `fsutil reparsepoint query`
rem probe had exactly that hole on XP). Every EXISTING component of the
rem destination and of both evidence roots is checked up to the drive root; a
rem nonexistent tail falls back to the nearest existing ancestor. A parent
rem listing that itself fails REJECTS - an empty or error result is never
rem read as proof of safety: the parent is proven enumerable first (`dir
rem /b /a` returns 0 even for an empty directory, so a nonzero rc means a
rem missing or unlistable parent, and an existing component proves its
rem parent nonempty). Because the evidence-root values come from the
rem environment, they pass the same metacharacter and shape restrictions
rem the destination passed BEFORE any probe: the dir probes put the value on
rem a for /f child command line, where an unvalidated quote can splice a
rem second command (runtime-proven); the value reaches a command line only
rem delayed-quoted after that scan. The destination drive AND both
rem evidence-root drives are looked up in the `subst` listing through the
rem ABSOLUTE %SystemRoot%\system32\subst.exe path: a missing subst.exe, a
rem nonzero enumeration rc or a SUBST-mapped drive letter on any of the
rem three paths rejects - a normal empty mapping list is allowed.
set "NGD_RP=!DEST!"
call :NGD_RPWALK
if "!NGD_RPHIT!"=="1" goto :NGD_VREJECT
set "NGD_EVVAL=!NGD_VLONG!"
call :NGD_EVSCAN
if "!NGD_EVOK!"=="0" goto :NGD_VREJECT
set "NGD_RP=!NGD_EVVAL!"
call :NGD_RPWALK
if "!NGD_RPHIT!"=="1" goto :NGD_VREJECT
set "NGD_EVVAL=!NGD_SLONG!"
call :NGD_EVSCAN
if "!NGD_EVOK!"=="0" goto :NGD_VREJECT
set "NGD_RP=!NGD_EVVAL!"
call :NGD_RPWALK
if "!NGD_RPHIT!"=="1" goto :NGD_VREJECT
if not exist "%SystemRoot%\system32\subst.exe" goto :NGD_VREJECT
%SystemRoot%\system32\subst.exe >nul 2>&1
if errorlevel 1 goto :NGD_VREJECT
set "NGD_RPDRV=!DEST:~0,2!"
%SystemRoot%\system32\subst.exe | findstr /l /i /b /c:"%NGD_RPDRV%" >nul 2>&1
if not errorlevel 1 goto :NGD_VREJECT
set "NGD_RPDRV=!NGD_VLONG:~0,2!"
%SystemRoot%\system32\subst.exe | findstr /l /i /b /c:"%NGD_RPDRV%" >nul 2>&1
if not errorlevel 1 goto :NGD_VREJECT
set "NGD_RPDRV=!NGD_SLONG:~0,2!"
%SystemRoot%\system32\subst.exe | findstr /l /i /b /c:"%NGD_RPDRV%" >nul 2>&1
if not errorlevel 1 goto :NGD_VREJECT
set "NGD_RC=0"
:NGD_VCLEAN
set "NGD_SCAN="
set "NGD_NL="
set "NGD_DRV="
set "NGD_BANG="
set "NGD_CARET="
set "NGD_QUOTE="
set "NGD_APOS="
set "NGD_BTICK="
set "NGD_AMP="
set "NGD_LT="
set "NGD_GT="
set "NGD_PIPE="
set "NGD_PCT="
set "NGD_BAD="
set "NGD_I="
set "NGD_C="
set "NGD_PREV="
set "NGD_TAIL="
set "NGD_RP="
set "NGD_RPDRV="
set "NGD_CMP="
set "NGD_NAME="
set "NGD_LINE="
set "NGD_RPHIT="
set "NGD_EVVAL="
set "NGD_EVOK="
set "NGD_EVDRV="
set "NGD_EVNL="
set "NGD_EVS="
set "NGD_EVC="
set "NGD_EV="
set "NGD_VAULT="
set "NGD_STAG="
set "NGD_DLONG="
set "NGD_DSHORT="
set "NGD_VLONG="
set "NGD_VSHORT="
set "NGD_SLONG="
set "NGD_SSHORT="
set "NGD_SW_A="
set "NGD_SW_B="
set "NGD_SW_R="
goto :eof
:NGD_VREJECT
set "NGD_RC=1"
goto :NGD_VCLEAN
rem NGD_PFX: sets NGD_SW_R=1 when NGD_SW_A starts with NGD_SW_B
rem (case-insensitive). Delayed substring/compare only - the values never
rem enter a command line, so no character can splice a second command.
:NGD_PFX
set "NGD_SW_R=0"
if not defined NGD_SW_B goto :eof
if not defined NGD_SW_A goto :eof
set "NGD_SW_S=!NGD_SW_B!"
set "NGD_SW_N=0"
:NGD_PFXLEN
if not defined NGD_SW_S goto :NGD_PFXCMP
set "NGD_SW_S=!NGD_SW_S:~1!"
set /a "NGD_SW_N+=1"
goto :NGD_PFXLEN
:NGD_PFXCMP
set "NGD_SW_H=!NGD_SW_A:~0,%NGD_SW_N%!"
if /i "!NGD_SW_H!"=="!NGD_SW_B!" set "NGD_SW_R=1"
set "NGD_SW_S="
set "NGD_SW_N="
set "NGD_SW_H="
goto :eof
rem NGD_RPWALK: walks every EXISTING component of NGD_RP (a validated,
rem backslash-stripped, drive-absolute path) up to and excluding the drive
rem root and sets NGD_RPHIT=1 when any component is a reparse point or a
rem parent listing cannot be verified. dir is a cmd builtin, so the probe
rem cannot fail open because a tool is missing; every command line uses the
rem delayed value only, and the caller guarantees the value passed the full
rem metacharacter scan (a for /f child re-parses its command line, where an
rem unvalidated quote could splice a second command).
:NGD_RPWALK
set "NGD_RPHIT=0"
:NGD_RPW
if "!NGD_RP:~-2!"==":\" goto :eof
set "NGD_CMP=!NGD_RP!"
:NGD_RPPAR
if "!NGD_CMP:~-1!"=="\" goto :NGD_RPEXIST
set "NGD_CMP=!NGD_CMP:~0,-1!"
goto :NGD_RPPAR
:NGD_RPEXIST
if not exist "!NGD_RP!\" goto :NGD_RPNEXT
set "NGD_NAME=!NGD_RP!"
:NGD_RPNAM
if "!NGD_NAME!"=="!NGD_NAME:\=!" goto :NGD_RPLIST
set "NGD_NAME=!NGD_NAME:~1!"
goto :NGD_RPNAM
:NGD_RPLIST
dir /b /a "!NGD_CMP!" >nul 2>&1
if errorlevel 1 goto :NGD_RPHIT
dir /al /b "!NGD_CMP!" >nul 2>&1
if errorlevel 1 goto :NGD_RPNEXT
for /f "eol=? delims=" %%L in ('dir /al /b "!NGD_CMP!" 2^>nul') do (
    set "NGD_LINE=%%L"
    if /i "!NGD_LINE!"=="!NGD_NAME!" goto :NGD_RPHIT
)
:NGD_RPNEXT
if "!NGD_CMP:~-2!"==":\" goto :eof
set "NGD_RP=!NGD_CMP:~0,-1!"
goto :NGD_RPW
:NGD_RPHIT
set "NGD_RPHIT=1"
goto :eof
rem NGD_EVSCAN: NGD_EVVAL must pass the same metacharacter and shape
rem restrictions the destination passed (drive-absolute directory, no cmd/
rem PowerShell metacharacter, no newline) before any evidence-root probe puts
rem the value on a for /f child command line. Trailing backslashes are
rem stripped from NGD_EVVAL itself; sets NGD_EVOK=1 for a clean value and
rem leaves it 0 otherwise (the caller then rejects the install).
:NGD_EVSCAN
set "NGD_EVOK=0"
if not defined NGD_EVVAL goto :eof
:NGD_EVSSTRIP
if not "!NGD_EVVAL:~-1!"=="\" goto :NGD_EVSSTRIPPED
set "NGD_EVVAL=!NGD_EVVAL:~0,-1!"
goto :NGD_EVSSTRIP
:NGD_EVSSTRIPPED
if not "!NGD_EVVAL:~1,2!"==":\" goto :eof
if "!NGD_EVVAL:~3,1!"=="" goto :eof
set "NGD_EVDRV=0"
for %%L in (A B C D E F G H I J K L M N O P Q R S T U V W X Y Z) do if /i "!NGD_EVVAL:~0,1!"=="%%L" set "NGD_EVDRV=1"
if "!NGD_EVDRV!"=="0" goto :eof
set "NGD_EVNL=0"
set NGD_EVVAL | findstr /v /b /l /c:"NGD_EVVAL=" >nul && set "NGD_EVNL=1"
if "!NGD_EVNL!"=="1" goto :eof
set "NGD_EVS=0"
:NGD_EVSCHAR
set "NGD_EVC=!NGD_EVVAL:~%NGD_EVS%,1!"
if not defined NGD_EVC goto :NGD_EVSDONE
if "!NGD_EVC!"=="!NGD_BANG!" goto :eof
if "!NGD_EVC!"=="!NGD_CARET!" goto :eof
if "!NGD_EVC!"=="!NGD_QUOTE!" goto :eof
if "!NGD_EVC!"=="!NGD_APOS!" goto :eof
if "!NGD_EVC!"=="!NGD_BTICK!" goto :eof
if "!NGD_EVC!"=="!NGD_AMP!" goto :eof
if "!NGD_EVC!"=="!NGD_LT!" goto :eof
if "!NGD_EVC!"=="!NGD_GT!" goto :eof
if "!NGD_EVC!"=="!NGD_PIPE!" goto :eof
if "!NGD_EVC!"=="!NGD_PCT!" goto :eof
set /a "NGD_EVS+=1"
goto :NGD_EVSCHAR
:NGD_EVSDONE
set "NGD_EVOK=1"
goto :eof
