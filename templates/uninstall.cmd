@echo off
setlocal enabledelayedexpansion
title NetGuard 水印客户端卸载 v3.0

:: ==================================================================
::  NetGuard v3.0 卸载 (XP SP3 / Win7 / Win10 全兼容; 需管理员 + 卸载密码)
::
::  两种用法:
::    1) 交互卸载: 双击 / 右键以管理员运行           (掩码输入卸载密码)
::    2) 静默卸载: uninstall.cmd /silent /key:<密码>  (后台批量推送用)
::
::  静默模式退出码: 0=成功 10=非管理员 11=未找到客户端 12=密码错误或未提供
::  与安装脚本完全对称: 服务 / 计划任务 / Run 自启 / 安全模式项 / 注册表标记
::  一并清除。全程用标签跳转而非嵌套括号块 —— 嵌套块在含 & 时解析极其脆弱。
:: ==================================================================

:: -- 参数 --
set "SILENT=0"
echo %* | findstr /i /c:"/silent" >nul 2>&1
if not errorlevel 1 set "SILENT=1"
set "ELEVATED=0"
echo %* | findstr /i /c:"/elevated" >nul 2>&1
if not errorlevel 1 set "ELEVATED=1"
:: FIX OPS-02: 是否已具备管理员权限 (决定 :PWD_OK 是否强制走完整卸载)
set "ISADMIN=0"
set "KEY=%~2"
if defined KEY set "KEY=!KEY:/key:=!"

:: -- 名称来源 --
set "NG_CLIENT=WatermarkClient.exe"
set "NG_OVERLAY=WatermarkOverlay.exe"
set "NG_GUARD=WatermarkGuard.exe"
set "NG_SERVICE=WatermarkService.exe"
set "NG_SVCNAME=NetGuardWatermarkService"
if exist "%~dp0_names.cmd" call "%~dp0_names.cmd"
:: 安装标记优先 (改名部署后也能正确卸载)
for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\NetGuard" /v ServiceName 2^>nul ^| findstr /i "ServiceName"') do set "NG_SVCNAME=%%B"
for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\NetGuard" /v InstallPath 2^>nul ^| findstr /i "InstallPath"') do set "DESTREG=%%B"
set "DEST=%ALLUSERSPROFILE%\NetGuardWatermark"
if defined DESTREG set "DEST=!DESTREG!"

:: v3.1 检测安装模式: HKLM 管理员标记优先, 陈旧 HKCU=user 不得把管理员安装降级为
::        用户模式; 仅无管理员标记时才按用户模式卸载。同时记录机器保管库与当前用户
::        暂存路径 —— 卸载一律保留证据, 结尾提示残留位置。
set "ADMININST=0"
reg query "HKLM\SOFTWARE\NetGuard" /v InstallMode 2>nul | findstr /i "admin" >nul 2>&1
if not errorlevel 1 set "ADMININST=1"
reg query "HKLM\SOFTWARE\NetGuard" /v Installed 2>nul | findstr /i "0x1" >nul 2>&1
if not errorlevel 1 set "ADMININST=1"
set "USERINST=0"
if "!ADMININST!"=="0" reg query "HKCU\SOFTWARE\NetGuard" /v InstallMode 2>nul | findstr /i "user" >nul 2>&1
if "!ADMININST!"=="0" if not errorlevel 1 set "USERINST=1"
set "UDEST=%LOCALAPPDATA%\NetGuardWatermark"
if not defined LOCALAPPDATA set "UDEST=%USERPROFILE%\NetGuardWatermark"
if "!ADMININST!"=="0" if exist "!UDEST!\!NG_OVERLAY!" set "USERINST=1"
if "!ADMININST!"=="0" if exist "!UDEST!\!NG_CLIENT!" set "USERINST=1"
set "USTAGING=%LOCALAPPDATA%\NetGuard\Evidence\Staging"
if not defined LOCALAPPDATA set "USTAGING=%USERPROFILE%\NetGuard\Evidence\Staging"
set "MACHVAULT=%ALLUSERSPROFILE%\NetGuard\Vault"

pushd "%~dp0"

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
:: ---- 非管理员分支: 若本机是"用户模式"安装, 允许以用户身份卸载 (仍需卸载密码) ----
if "!SILENT!"=="1" (
    if "!USERINST!"=="1" goto :USER_ADMIN_OK
    goto :EXIT_NONADMIN
)
if "!USERINST!"=="0" goto :NO_INSTALL_FOUND
:: 防死循环: 已提权过一次仍不满足判定 -> 不再提权, 直接按用户模式卸载
if "!ELEVATED!"=="1" goto :USER_ADMIN_OK
if not exist "%SystemRoot%\system32\windowspowershell\v1.0\powershell.exe" goto :USER_ADMIN_OK
echo 需要管理员权限, 正在请求提权 (UAC 窗口请点"是")...
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '/elevated %*' -Verb RunAs" >nul 2>&1
if not errorlevel 1 goto :EXIT_OK
echo 提权未成功 —— 本机为【用户模式】安装, 按用户身份继续卸载。
goto :USER_ADMIN_OK

:NO_INSTALL_FOUND
echo [X] 未检测到本机的 NetGuard 安装 (既无管理员模式也无用户模式)。
echo     若确实装过, 请右键本脚本选择"以管理员身份运行"。
pause
goto :EXIT_NONADMIN

:USER_ADMIN_OK
set "USERINST=1"
set "DEST=!UDEST!"
goto :TOOL_RESOLVE

:NEED_ADMIN
echo [X] 需要管理员权限: 请右键本脚本, 选择"以管理员身份运行"后重试。
echo     若你没有管理员账号, 请联系系统管理员卸载。
pause
goto :EXIT_NONADMIN

:ADMIN_OK
:: FIX OPS-02: 已具备管理员权限
set "ISADMIN=1"
:: v3.0.3: load build-time uninstall hash - fallback verification when Guard.exe
:: cannot run (missing CLR / corrupted exe). _version.cmd ships with the package.
set "NG_UNINSTALL_HASH="
if exist "%~dp0_version.cmd" call "%~dp0_version.cmd"
:TOOL_RESOLVE
:: -- 定位客户端工具 --
set "TOOL=!DEST!\!NG_CLIENT!"
if not exist "!TOOL!" set "TOOL=%~dp0!NG_CLIENT!"
rem Legacy Guard fallback keeps old three-exe installs uninstallable.
if not exist "!TOOL!" set "TOOL=!DEST!\!NG_GUARD!"
if not exist "!TOOL!" set "TOOL=%~dp0!NG_GUARD!"
if not exist "!TOOL!" set "TOOL=!DEST!\WatermarkGuard.exe"
if not exist "!TOOL!" set "TOOL=%~dp0WatermarkGuard.exe"
if not exist "!TOOL!" goto :EXIT_NOTOOL

:: -- 密码校验 --
set "VERDICT="
if "!SILENT!"=="1" goto :PWD_SILENT

echo ==============================================
echo  NetGuard 卸载需要验证卸载密码 [输入回显为星号]
echo ==============================================
set "HASH="
:: 用临时文件而非 for /f 反引号: for /f usebackq 下 cmd /c 会剥掉最外层引号,
:: 单层引号会报 "目录名称无效", 临时文件法彻底规避 (v2.16 起的老缺陷一并修正)
"!TOOL!" /readpwd > "%TEMP%\zng_pw.txt" 2>nul
for /f "usebackq delims=" %%h in ("%TEMP%\zng_pw.txt") do set "HASH=%%h"
del /f /q "%TEMP%\zng_pw.txt" >nul 2>&1
echo !HASH!| findstr /r /c:"^[0-9a-f]...............................$" >nul 2>&1
if not errorlevel 1 goto :PWD_VERIFY_HASH
:: 第二级: PowerShell 掩码输入 (Win7 自带 PS 2.0; XP 装过 PS 亦可用)
if not exist "%SystemRoot%\system32\windowspowershell\v1.0\powershell.exe" goto :PWD_PLAIN
echo [i] 用 PowerShell 掩码输入 (回车确认, 输入不回显)。
> "%TEMP%\zng_pw.ps1" echo $ErrorActionPreference='SilentlyContinue'
>> "%TEMP%\zng_pw.ps1" echo $s = Read-Host -AsSecureString "Uninstall password"
>> "%TEMP%\zng_pw.ps1" echo $p = (New-Object PSCredential 0,$s).GetNetworkCredential().Password
>> "%TEMP%\zng_pw.ps1" echo $b = [Text.Encoding]::UTF8.GetBytes($p + [char]13 + [char]10)
>> "%TEMP%\zng_pw.ps1" echo $h = (New-Object Security.Cryptography.MD5CryptoServiceProvider).ComputeHash($b)
>> "%TEMP%\zng_pw.ps1" echo -join ($h ^| ForEach-Object { $_.ToString("x2") })
"%SystemRoot%\system32\windowspowershell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%TEMP%\zng_pw.ps1" > "%TEMP%\zng_ph.txt" 2>nul
set "HASH="
for /f "usebackq delims=" %%h in ("%TEMP%\zng_ph.txt") do set "HASH=%%h"
del /f /q "%TEMP%\zng_ph.txt" "%TEMP%\zng_pw.ps1" >nul 2>&1
echo !HASH!| findstr /r /c:"^[0-9a-f]...............................$" >nul 2>&1
if not errorlevel 1 goto :PWD_VERIFY_HASH
echo [X] PowerShell 掩码输入未成功, 改用最后的兼容方式。

:PWD_PLAIN
echo [i] 最后的兼容方式: 明文输入 —— 输入内容会显示在屏幕上, 请确认无人旁观。
set "UPWD="
set /p "UPWD=Uninstall password: "
if not defined UPWD goto :EXIT_NOPWD
> "%TEMP%\ng_u.txt" echo !UPWD!
set "HASH="
for /f "tokens=1" %%h in ('certutil -hashfile "%TEMP%\ng_u.txt" MD5 ^| findstr /r /c:"^[0-9a-f]...............................$"') do (
    if not defined HASH set "HASH=%%h"
)
del /f /q "%TEMP%\ng_u.txt" >nul 2>&1
if not defined HASH goto :EXIT_NOPWD
:PWD_VERIFY_HASH
"!TOOL!" /verifyhash !HASH! > "%TEMP%\zng_vf.txt" 2>nul
for /f "usebackq delims=" %%v in ("%TEMP%\zng_vf.txt") do set "VERDICT=%%v"
del /f /q "%TEMP%\zng_vf.txt" >nul 2>&1
rem v3.0.3: Guard unrunnable (no CLR / broken exe) outputs nothing - fall back
rem to LOCAL comparison against the build-time hash from _version.cmd.
if not "!VERDICT!"=="OK" if not "!VERDICT!"=="NO" if defined NG_UNINSTALL_HASH (
    if /i "!HASH!"=="!NG_UNINSTALL_HASH!" set "VERDICT=OK"
)
goto :PWD_CHECK

:PWD_SILENT
if not defined KEY goto :EXIT_NOPWD
"!TOOL!" /verifyplain "!KEY!" > "%TEMP%\zng_vp.txt" 2>nul
for /f "usebackq delims=" %%v in ("%TEMP%\zng_vp.txt") do set "VERDICT=%%v"
del /f /q "%TEMP%\zng_vp.txt" >nul 2>&1

:PWD_CHECK
if /i "!VERDICT!"=="OK" goto :PWD_OK
goto :PWD_BAD

:PWD_OK
:: FIX OPS-02: 本机存在管理员模式(SYSTEM 服务或管理员安装标记)时, 即使当前用户有用户模式
::             残留, 也必须走完整卸载; 否则只清用户目录却返回成功, SYSTEM 服务/自启残留。
if not "!ISADMIN!"=="1" goto :PWD_OK_USERCHECK
sc query "!NG_SVCNAME!" >nul 2>&1
if not errorlevel 1 goto :DO_UNINSTALL
reg query "HKLM\SOFTWARE\NetGuard" /v InstallMode 2>nul | findstr /i "admin" >nul 2>&1
if not errorlevel 1 goto :DO_UNINSTALL
:PWD_OK_USERCHECK
if "!USERINST!"=="1" goto :USER_UNINSTALL
goto :DO_UNINSTALL

:PWD_BAD
if "!SILENT!"=="1" goto :EXIT_BADPWD
echo [X] 卸载密码错误, 已取消。
pause
goto :EXIT_BADPWD

:USER_UNINSTALL
echo [1/4] 通知管理端把本终端标记为已卸载 ...
"!TOOL!" /notify-offline >nul 2>&1

echo [2/4] 结束水印进程并移除当前用户登录自启 ...
taskkill /f /im "!NG_CLIENT!" >nul 2>&1
taskkill /f /im "!NG_GUARD!" >nul 2>&1
taskkill /f /im "!NG_OVERLAY!" >nul 2>&1
reg delete "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v NetGuardWatermarkUser /f >nul 2>&1
ping -n 2 127.0.0.1 >nul

echo [3/4] 清理用户级安装标记 ...
reg delete "HKCU\SOFTWARE\NetGuard" /f >nul 2>&1

echo [4/4] 清理用户安装目录 (保留 data\ 历史证据与用户暂存) ...
ping -n 2 127.0.0.1 >nul
:: v3.1: 不再 rd /s /q 整个用户安装目录 —— 其 data\ 下可能留有旧模式加密证据;
::        当前用户暂存目录也一律保留 (结尾统一提示)。
if exist "!UDEST!\audit" rd /s /q "!UDEST!\audit" >nul 2>&1
del /q "!UDEST!\*.exe" "!UDEST!\*.config" "!UDEST!\*.cmd" "!UDEST!\*.txt" >nul 2>&1

echo [OK] 已卸载【用户模式】安装 (本机没有 SYSTEM 服务可移除)。
echo 提示: 截图证据默认保留, 需要时手动删除:
echo   - 当前用户暂存: !USTAGING!
echo   - 用户安装目录数据: !UDEST!\data
if "!SILENT!"=="0" (
    echo 提示: 若管理员模式也曾安装过, 请再以管理员身份运行本脚本清理服务与系统级加固项。
    ping -n 3 127.0.0.1 >nul
    pause
)
goto :EXIT_OK

:DO_UNINSTALL
:: 管理员模式卸载: 顺带清掉当前登录用户可能残留的"用户模式"安装 (HKCU 只能动自己)
:: FIX OPS-02: 管理员模式成功后清理 HKCU Run / HKCU 标记 / 用户目录残留, 失败忽略, 退出码不变
taskkill /f /im "!NG_CLIENT!" >nul 2>&1
taskkill /f /im "!NG_GUARD!" >nul 2>&1
taskkill /f /im "!NG_OVERLAY!" >nul 2>&1
reg delete "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v NetGuardWatermarkUser /f >nul 2>&1
reg delete "HKCU\SOFTWARE\NetGuard" /f >nul 2>&1
:: v3.1: 不再整体删除当前用户的用户模式安装目录 —— 其 data\ 下可能留有加密证据,
::        其 HKCU 运行残留已由上面清除; 目录数据与用户暂存在结尾统一提示。

echo [1/5] 通知管理端把本终端标记为已卸载 ...
"!TOOL!" /notify-offline >nul 2>&1

echo [2/5] 停止并移除服务 / 自启 / 计划任务 ...
taskkill /f /im "!NG_CLIENT!" >nul 2>&1
taskkill /f /im "!NG_GUARD!" >nul 2>&1
taskkill /f /im "!NG_OVERLAY!" >nul 2>&1
taskkill /f /im WatermarkGuard.exe   >nul 2>&1
taskkill /f /im WatermarkOverlay.exe >nul 2>&1
taskkill /f /im WatermarkService.exe >nul 2>&1
taskkill /f /im Water.exe >nul 2>&1
taskkill /f /im Watermark.exe >nul 2>&1
taskkill /f /im Guard.exe >nul 2>&1
taskkill /f /im "!NG_SERVICE!" >nul 2>&1
ping -n 2 127.0.0.1 >nul
sc stop "!NG_SVCNAME!" >nul 2>&1
ping -n 3 127.0.0.1 >nul
sc delete "!NG_SVCNAME!" >nul 2>&1
sc stop NetGuardWatermarkService >nul 2>&1
sc delete NetGuardWatermarkService >nul 2>&1
schtasks /delete /f /tn "NetGuardWatermarkBoot" >nul 2>&1

echo [3/5] 清理注册表 (自启 / 安全模式项 / 策略 / 安装标记) ...
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v "!NG_SVCNAME!" /f >nul 2>&1
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v NetGuardWatermark /f >nul 2>&1
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\!NG_SVCNAME!" /f >nul 2>&1
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\!NG_SVCNAME!" /f >nul 2>&1
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\NetGuardWatermarkService" /f >nul 2>&1
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\NetGuardWatermarkService" /f >nul 2>&1
rem v3.0.2: remove WER exclusion entries written by install.cmd
reg delete "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Excluded Applications" /v WatermarkClient.exe /f >nul 2>&1
reg delete "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Excluded Applications" /v WatermarkService.exe /f >nul 2>&1
reg delete "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Excluded Applications" /v WatermarkOverlay.exe /f >nul 2>&1
reg delete "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Excluded Applications" /v WatermarkGuard.exe /f >nul 2>&1
reg delete "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Excluded Applications" /v "!NG_OVERLAY!" /f >nul 2>&1
reg delete "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Excluded Applications" /v "!NG_GUARD!" /f >nul 2>&1
:: v3.1(终审): 删键前留档迁移旧根 —— 卸载后按此提示定位残留证据目录。
echo [i] 旧安装根记录 MigrationSourcePath 删除前留档:
reg query "HKLM\SOFTWARE\NetGuard" /v MigrationSourcePath 2>nul
:: FIX SRV-05/C5: 同时清理 64/32 位视图, 避免残留安装标记 (失败忽略)
reg delete "HKLM\SOFTWARE\NetGuard" /f >nul 2>&1
reg delete "HKLM\SOFTWARE\NetGuard" /f /reg:32 >nul 2>&1

echo [4/5] 删除程序目录（保留 data\ 历史数据）...
ping -n 2 127.0.0.1 >nul
:: v2.28/v3.1: 机器保管库已移至 %ALLUSERSPROFILE%\NetGuard\Vault, 但安装目录
::        data\ 仍可能留有旧版证据 —— 只清程序与审计/备份/回滚目录, 绝不递归删除 DEST。
if exist "!DEST!\audit"    rd /s /q "!DEST!\audit"    >nul 2>&1
if exist "!DEST!\backup"   rd /s /q "!DEST!\backup"   >nul 2>&1
if exist "!DEST!\rollback" rd /s /q "!DEST!\rollback" >nul 2>&1
del /q "!DEST!\*.exe" "!DEST!\*.config" "!DEST!\*.cmd" "!DEST!\*.txt" >nul 2>&1
if exist "!DEST!\data" (
    echo [i] 已保留截图证据与暂存: !DEST!\data
    echo     需要彻底清除时, 管理员删除该 data 目录即可。
)

echo [5/5] 复查残留进程 ...
taskkill /f /im "!NG_CLIENT!" >nul 2>&1
taskkill /f /im "!NG_GUARD!" >nul 2>&1
taskkill /f /im "!NG_OVERLAY!" >nul 2>&1
taskkill /f /im "!NG_SERVICE!" >nul 2>&1

:: v3.1: 机器保管库 (!MACHVAULT!) 与各用户暂存目录含历史证据, 默认保留;
:: 需要彻底清除时, 管理员直接删除对应目录即可 (管理员有完全控制权)。
:: FIX SVC-03: 管理员模式卸载成功后清掉自愈备份 (不删 Vault 存证); 失败忽略
if exist "%ProgramData%\NetGuard\backup" rd /s /q "%ProgramData%\NetGuard\backup" >nul 2>&1
if exist "%ALLUSERSPROFILE%\Application Data\NetGuard\backup" rd /s /q "%ALLUSERSPROFILE%\Application Data\NetGuard\backup" >nul 2>&1

:: v2.28: 移除“程序和功能”卸载入口
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /f >nul 2>&1
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetGuardWatermark" /f /reg:32 >nul 2>&1

echo [OK] 水印客户端已卸载 (截图证据默认保留)。
if "!SILENT!"=="1" goto :EXIT_OK
echo 提示: 以下证据位置默认保留, 需要时请管理员手动删除:
echo   - 机器保管库: !MACHVAULT!
echo   - 当前用户暂存: !USTAGING!
echo   - 安装目录数据: !DEST!\data
echo   - 旧安装根的 data 子目录（迁移标记 MigrationSourcePath 已随注册表清除）
ping -n 6 127.0.0.1 >nul
goto :EXIT_OK

:EXIT_NOTOOL
if "!SILENT!"=="1" goto :EXIT_TOOL_Q
echo [X] 未找到客户端程序, 可能已经卸载。
pause
:EXIT_TOOL_Q
popd
exit /b 11

:EXIT_NONADMIN
popd
exit /b 10

:EXIT_NOPWD
echo [X] 静默卸载必须提供密码, 用法: uninstall.cmd /silent /key:PASSWORD
popd
exit /b 12

:EXIT_BADPWD
popd
exit /b 12

:EXIT_OK
popd
exit /b 0
