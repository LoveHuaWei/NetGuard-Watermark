@echo off
setlocal enabledelayedexpansion
title NetGuard 诊断工具 v3.0

set "ELEVATED=0"
echo %* | findstr /i /c:"/elevated" >nul 2>&1
if not errorlevel 1 set "ELEVATED=1"
:: v2.26: 服务 DACL 只允许 SYSTEM/管理员查询; 普通用户跑 diagnose 会看不到服务状态。
:: 先尝试提权, 取消则以普通用户继续并给出提示。
net session >nul 2>&1
if not errorlevel 1 goto :NG_ADMIN_OK
fsutil dirty query %SystemDrive% >nul 2>&1
if not errorlevel 1 goto :NG_ADMIN_OK
whoami /groups 2>nul | findstr /c:"S-1-16-12288" >nul 2>&1
if not errorlevel 1 goto :NG_ADMIN_OK
if "!ELEVATED!"=="1" goto :NG_NO_ADMIN
if not exist "%SystemRoot%\system32\windowspowershell\v1.0\powershell.exe" goto :NG_NO_ADMIN
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '/elevated' -Verb RunAs" >nul 2>&1
if not errorlevel 1 exit /b 0
:NG_NO_ADMIN
echo [WARN] 当前不是管理员: 服务状态/DACL/安全模式/保管库可能显示"拒绝访问"。
echo        建议右键本脚本选择"以管理员身份运行"后重试。
:NG_ADMIN_OK

:: 名称优先读安装标记 (改名部署后也能正确诊断)
set "NG_OVERLAY=WatermarkOverlay.exe"
set "NG_GUARD=WatermarkGuard.exe"
set "NG_SERVICE=WatermarkService.exe"
set "NG_SVCNAME=NetGuardWatermarkService"
if exist "%~dp0_names.cmd" call "%~dp0_names.cmd"
for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\NetGuard" /v ServiceName 2^>nul ^| findstr /i "ServiceName"') do set "NG_SVCNAME=%%B"
set "DEST=%ALLUSERSPROFILE%\NetGuardWatermark"
for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\NetGuard" /v InstallPath 2^>nul ^| findstr /i "InstallPath"') do set "DEST=%%B"

echo ===== 0. 安装模式识别 =====
:: v3.1: HKLM 管理员标记优先, 陈旧 HKCU=user 不得把管理员安装降级为用户模式;
::        机器保管库 V 与当前用户暂存 U 分开报告。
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
set "USTAGING=%LOCALAPPDATA%\NetGuard\Evidence\Staging"
if not defined LOCALAPPDATA set "USTAGING=%USERPROFILE%\NetGuard\Evidence\Staging"
set "MACHVAULT=%ALLUSERSPROFILE%\NetGuard\Vault"
if "!ADMININST!"=="1" (
    echo [管理员模式安装] 机器保管库: !MACHVAULT!
    echo   当前用户证据暂存: !USTAGING!  （约 3 秒搬入保管库, 详情见第 12 节）
) else (
    if "!USERINST!"=="1" (
        echo [用户模式安装] 未注册 SYSTEM 服务 —— 进程以当前用户身份运行, 可以被结束。
        echo   用户安装目录: !UDEST!
        echo   用户证据暂存: !USTAGING!  （无服务搬运, 本人可读取/删除）
        echo   登录自启 HKCU Run:
        reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v NetGuardWatermarkUser 2>nul
        echo   用户级标记 HKCU\\SOFTWARE\\NetGuard:
        reg query "HKCU\SOFTWARE\NetGuard" 2>nul
    ) else (
        echo [未安装或残留] 未检测到管理员标记与用户模式标记 —— 继续按系统级检查（见下方各节）。
    )
)
if "!USERINST!"=="1" set "DEST=!UDEST!"

echo ===== 0. 安装标记 (后台/SCCM 检测用) =====
reg query "HKLM\SOFTWARE\NetGuard" 2>nul | findstr /i "Installed Version InstallPath ServiceName OverlayExe GuardExe InstallMode"
echo ===== 1. 操作系统版本 =====
ver
echo ===== 2. 服务状态 =====
sc query "!NG_SVCNAME!"
echo ===== 3. 服务注册信息 =====
sc qc "!NG_SVCNAME!"
echo ===== 3b. 服务 DACL (v3.0 收紧后应只有 SY/BA, 无 IU/SU) =====
sc sdshow "!NG_SVCNAME!"
echo ===== 3c. 安全模式启动项 (v3.0 加固: 应存在) =====
reg query "HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\!NG_SVCNAME!" 2>nul
if errorlevel 1 echo [X] 未注册安全模式启动 - F8 安全模式可绕过水印
echo ===== 4. 开机任务 =====
schtasks /query /tn "NetGuardWatermarkBoot" 2>nul
echo ===== 5. 安装目录 =====
dir "%DEST%" 2>nul
echo ===== 6. 水印进程 =====
tasklist 2>nul | findstr /i "!NG_OVERLAY! !NG_GUARD! !NG_SERVICE!"
if errorlevel 1 echo [X] 未发现任何 Watermark 进程
echo ===== 7. HKLM 策略缓存 =====
reg query "HKLM\SOFTWARE\NetGuard" 2>nul
echo ===== 8. 服务日志尾部 =====
if not exist "%DEST%\data\logs\service_log.txt" (
    echo 服务日志不存在 - 服务可能从未启动
    goto STEP9
)
if exist "%SystemRoot%\system32\windowspowershell" (
    powershell -NoProfile -Command "Get-Content -LiteralPath '%DEST%\data\logs\service_log.txt' | Select-Object -Last 25" 2>nul
    if not errorlevel 1 goto STEP9
)
type "%DEST%\data\logs\service_log.txt"
:STEP9
echo ===== 9. 客户端错误日志 =====
if exist "%DEST%\audit\overlay_error.log" type "%DEST%\audit\overlay_error.log"
if exist "%DEST%\audit\client_error.log"  type "%DEST%\audit\client_error.log"
if exist "%DEST%\overlay_error.log" type "%DEST%\overlay_error.log"
if exist "%DEST%\client_error.log"  type "%DEST%\client_error.log"
if exist "%DEST%\audit\guard_error.log" type "%DEST%\audit\guard_error.log"
echo ===== 10. 服务端连通性 - 本机不监听 8888 是正常的 =====
netstat -ano 2>nul | findstr ":8888" | findstr /i "ESTABLISHED"
if errorlevel 1 echo [i] 未发现到 8888 的活动连接。请到服务端确认 8888/8889 监听, 或在客户端浏览器打开 http://服务器IP:8888 测试。
echo ===== 11. 截图存证: 机器保管库 (v3.1) =====
:: /vaultpath 在管理员模式解析机器保管库 V (旧安装回退 data\Vault), 用户模式返回当前用户暂存 U。
set "VAULTTOOL=%~dp0WatermarkClient.exe"
if not exist "!VAULTTOOL!" set "VAULTTOOL=!DEST!\WatermarkClient.exe"
set "VAULT="
if exist "!VAULTTOOL!" for /f "delims=" %%P in ('"!VAULTTOOL!" /vaultpath 2^>nul') do set "VAULT=%%P"
if "!VAULT!"=="" (
    echo [X] 无法解析保管库路径 - WatermarkClient.exe 缺失或为旧版
) else (
    echo 保管库路径（管理员=机器保管库, 用户模式=当前用户暂存）: !VAULT!
    set /a VN_N=0
    set "VN_LATEST="
    set "VN_LASTFILE="
    :: 必须 for /f + dir (for /r 的路径参数不吃 !延迟展开!, 会静默数到 0)
    for /f "delims=" %%F in ('dir /b /s "!VAULT!\*.ngs" 2^>nul') do (
        set /a VN_N+=1
        set "VN_LATEST=%%~tF"
        set "VN_LASTFILE=%%F"
    )
    if !VN_N!==0 (
        echo 保管库中暂无可读存证。三种可能:
        echo   a^) 该终端尚无截图存证
        echo   b^) 水印服务未运行（服务负责把暂存搬入保管库）
        echo   c^) 当前不是管理员 —— 保管库为 SYSTEM 独占, 需管理员查看
    ) else (
        echo 已归档存证数: !VN_N!
        echo 最近一份: !VN_LASTFILE!
        echo 最近时间: !VN_LATEST!
        echo 取证导出: 右键以管理员运行 export_shots.cmd 一键解密为 PNG
    )
)
echo ===== 12. 截图存证: 当前用户暂存目录 (v3.1, 约 3 秒搬运窗口) =====
:: 暂存固定在当前用户 %LOCALAPPDATA%\NetGuard\Evidence\Staging (安装目录 data\screens 已退役)。
if exist "!USTAGING!" (
    set /a SHOT_N=0
    for /f "delims=" %%F in ('dir /b /s "!USTAGING!\*.ngs" 2^>nul') do set /a SHOT_N+=1
    echo 暂存待搬文件数: !SHOT_N! （正常应接近 0; 持续不降说明服务未搬运, 或为用户模式）
) else (
    echo [i] 当前用户暂存目录尚未生成: !USTAGING!
    echo     首次截图后生成; 管理员模式下 SYSTEM 服务约 3 秒搬入机器保管库。
    echo     用户模式无服务搬运, 证据一直留在暂存目录, 本人可读取/删除。
)
echo.
echo 诊断完成。请把本窗口全部内容复制或截图反馈给管理员。
pause
exit /b 0
