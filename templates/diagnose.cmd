@echo off
setlocal enabledelayedexpansion
title NetGuard 诊断工具 v2.25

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
set "USERINST=0"
reg query "HKCU\SOFTWARE\NetGuard" /v InstallMode 2>nul | findstr /i "user" >nul 2>&1
if not errorlevel 1 set "USERINST=1"
set "UDEST=%LOCALAPPDATA%\NetGuardWatermark"
if not defined LOCALAPPDATA set "UDEST=%USERPROFILE%\NetGuardWatermark"
if exist "%UDEST%\!NG_OVERLAY!" set "USERINST=1"
if "!USERINST!"=="1" (
    echo [用户模式安装] 未注册 SYSTEM 服务 —— 进程以当前用户身份运行, 可以被结束。
    echo   用户安装目录: !UDEST!
    if exist "!UDEST!" ( dir "!UDEST!" 2>nul )
    echo   登录自启 HKCU Run:
    reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v NetGuardWatermarkUser 2>nul
    echo   用户级标记 HKCU\\SOFTWARE\\NetGuard:
    reg query "HKCU\SOFTWARE\NetGuard" 2>nul
    echo   存证目录（用户模式无 SYSTEM 保管库, 明文目录即密文存放处）:
    if exist "!UDEST!\data\screens" ( dir /b /s "!UDEST!\data\screens\*.ngs" 2>nul )
) else (
    echo [管理员模式安装] 或未安装 —— 继续按系统级安装检查（见下方各节）。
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
echo ===== 3b. 服务 DACL (v2.25 收紧后应只有 SY/BA, 无 IU/SU) =====
sc sdshow "!NG_SVCNAME!"
echo ===== 3c. 安全模式启动项 (v2.25 加固: 应存在) =====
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
echo ===== 11. 截图存证: 受保护保管库 (v2.25) =====
set "VAULT="
for /f "delims=" %%P in ('"%DEST%\!NG_GUARD!" /vaultpath 2^>nul') do set "VAULT=%%P"
if "!VAULT!"=="" (
    echo [X] 无法解析保管库路径 - WatermarkGuard.exe 缺失或为旧版
) else (
    echo 保管库路径: !VAULT!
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
echo ===== 12. 截图存证: 暂存目录 (用户可写, 服务每 3 秒搬入保管库) =====
if exist "%DEST%\data\screens" (
    set /a SHOT_N=0
    for /f "delims=" %%F in ('dir /b /s "%DEST%\data\screens\*.ngs" 2^>nul') do set /a SHOT_N+=1
    echo 暂存待搬文件数: !SHOT_N! （正常应接近 0, 持续不降说明水印服务未运行）
) else (
    echo [X] 暂存目录不存在 - 安装未完成或为旧版
)
echo.
echo 诊断完成。请把本窗口全部内容复制或截图反馈给管理员。
pause
exit /b 0
