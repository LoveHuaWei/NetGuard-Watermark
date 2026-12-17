@echo off
setlocal enabledelayedexpansion
title NetGuard 截图存证取证导出 v3.0
set "ELEVATED=0"
echo %* | findstr /i /c:"/elevated" >nul 2>&1
if not errorlevel 1 set "ELEVATED=1"


:: ==================================================================
::  NetGuard v3.0 截图存证取证导出 (管理员工具)
::  - 导出【单张】: 输入存证 ID (或路径), 只解密那一张 —— 快, 不浪费时间
::  - 导出【全部】: 直接回车
::  - 也可把 ID 或 .ngs 文件作为参数传入, 或直接把 .ngs 文件拖到本脚本上
::  保管库为 SYSTEM 独占 ACL, 普通用户不可读 —— 本脚本需管理员权限,
::  会自动提权; 提权失败时给出手动步骤并停留, 窗口不会一闪而退。
::  Windows XP SP3 / Win7 / Win10 全兼容。
:: ==================================================================

:: v3.0 管理员判定改为"多信号", 任一成立即认定已具备管理员权限。
::   单靠 net session 会误判: 它需要 SMB Server 服务在跑, 而加固过的内网机器
::   常把 Server 服务禁用 -> 真管理员被当成非管理员 -> 反复自提权 -> 疯狂弹窗。
:: v3.1 先看本机是哪种安装: HKLM 管理员标记优先, 陈旧 HKCU=user 不得把管理员安装
::        降级为用户模式; 仅无管理员标记时才按用户模式处理 (用户模式读当前用户暂存,
::        不需要管理员; 机器保管库为 SYSTEM 独占, 需要管理员)。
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
if "!ADMININST!"=="0" if exist "!UDEST!\WatermarkOverlay.exe" set "USERINST=1"
set "USTAGING=%LOCALAPPDATA%\NetGuard\Evidence\Staging"
if not defined LOCALAPPDATA set "USTAGING=%USERPROFILE%\NetGuard\Evidence\Staging"
if "!USERINST!"=="1" goto :ADMIN_OK

net session >nul 2>&1
if not errorlevel 1 goto :ADMIN_OK
fsutil dirty query %SystemDrive% >nul 2>&1
if not errorlevel 1 goto :ADMIN_OK
whoami /groups 2>nul | findstr /c:"S-1-16-12288" >nul 2>&1
if not errorlevel 1 goto :ADMIN_OK
echo   本工具需要管理员权限（保管库 SYSTEM 独占, 普通用户不可读）。
if "!ELEVATED!"=="1" goto :NG_NEED_ADMIN
if exist "%SystemRoot%\system32\windowspowershell\v1.0\powershell.exe" (
    echo   正在请求提权, 若出现 UAC 窗口请点"是"...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '/elevated %*' -Verb RunAs" >nul 2>&1
    if not errorlevel 1 exit /b 0
)
:NG_NEED_ADMIN
echo.
echo [X] 自动提权未成功。请手动操作:
echo     1. 开始菜单搜索 cmd, 右键选择"以管理员身份运行"
echo     2. 执行:  cd /d "%~dp0"
echo     3. 执行:  export_shots.cmd
echo.
pause
exit /b 1
:ADMIN_OK

cd /d "%~dp0"

echo ==================================================================
echo   NetGuard 截图存证取证导出工具 v3.0
echo ==================================================================
echo.

:: v3.0: 参数在顶层先存下 —— :MAIN 是子过程, 其 %1/%2 是子过程自己的
:: 参数 (call :MAIN 未传参即为空), 直接在 :MAIN 里用 %~1 会拿不到拖拽/命令行参数。
set "ARG1=%~1"
set "ARG2=%~2"

call :MAIN
echo.
pause
exit /b 0

:: ================= 主体 (用 call 调用, 保证任何分支都回到 pause) =================
:MAIN
set "TOOL=%~dp0WatermarkClient.exe"
if not exist "!TOOL!" (
    echo [X] 未找到 WatermarkClient.exe
    echo     请把本脚本放在 NetGuard 安装目录下运行
    echo     默认目录: 管理员 %ALLUSERSPROFILE%\NetGuardWatermark, 用户 %LOCALAPPDATA%\NetGuardWatermark
    exit /b 1
)
:: 终审(兼容补丁): exe/证据根路径可能含括号/空格等特殊字符 —— 全部 for /f 命令改用
::        usebackq 反引号形式, 引号内的括号/空格安全 (实测 %%~sI 短路径可能仍含括号,
::        如 TOOLS(~1, 不可靠; usebackq+引号为等效安全方式, 保留原 for /f 解析)。

set "VAULT="
for /f "usebackq delims=" %%P in (`"!TOOL!" /vaultpath`) do set "VAULT=%%P"
if "!VAULT!"=="" (
    echo [X] 无法解析保管库路径。
    exit /b 1
)
:: 可选: 第二个参数指定源目录 (例如从别的机器拷贝回来的归档保管库)
if not "!ARG2!"=="" set "VAULT=!ARG2!"
if "!VAULT:~-1!"=="\" set "VAULT=!VAULT:~0,-1!"
echo   受保护保管库: !VAULT!
if not exist "!VAULT!" (
    if "!USERINST!"=="1" (
        echo   [用户模式] 用户模式无机器保管库, 改用当前用户暂存目录: !USTAGING!
        set "VAULT=!USTAGING!"
    )
)
if not exist "!VAULT!" (
    echo [X] 保管库不存在 —— 该终端还没有截图存证, 或水印客户端尚未运行。
    if "!USERINST!"=="1" echo     用户模式的存证应在当前用户暂存目录: !USTAGING!
    exit /b 1
)
:: 终审(多根轮): 用户模式无显式源目录时改走多根流程 —— 单查跨根搜索, 全部导出由
::        Guard 默认聚合 (staging 优先 + 迁移旧根, 合并被永久阻塞时旧独有文件仍
::        可导出)。管理员模式/显式源目录流程保持单根语义不变。
set "MULTIROOT=0"
if "!USERINST!"=="1" if "!ARG2!"=="" set "MULTIROOT=1"
if "!MULTIROOT!"=="1" echo   多根模式: 首选根 !VAULT!, 单查与全部导出会聚合全部有效证据根。

:: 注意: 必须用 for /f + dir, 不能用 for /r "!VAULT!" ——
:: for /r 的路径参数在解析阶段求值, !延迟展开! 取不到值, 会静默枚举到 0 个文件
:: (实测: for /r "!V!" = 0 个, for /f + dir "!V!\*.ngs" = 正确数量)。
set /a ALL_N=0
if "!MULTIROOT!"=="1" (
    for /f "usebackq delims=" %%R in (`"!TOOL!" /vaultpaths 2^>nul`) do (
        for /f "usebackq delims=" %%F in (`dir /b /s "%%R\*.ngs" 2^>nul`) do set /a ALL_N+=1
    )
) else (
    for /f "usebackq delims=" %%F in (`dir /b /s "!VAULT!\*.ngs" 2^>nul`) do set /a ALL_N+=1
)
:: 终审(兼容补丁): 多根模式下逐根计数仅用于"无证据"判定 —— 同名文件会被导出去重,
::        提示不再承诺可能过计数的 !ALL_N! (实际导出数以 Guard 输出 active roots /
::        merged shots 为准); 单根模式沿用原计数提示。
if "!MULTIROOT!"=="1" (
    echo   多根模式: 单查与全部导出聚合全部有效证据根, 导出数以 Guard 输出为准。
) else (
    echo   库内存证总数: !ALL_N! 个
)
if !ALL_N!==0 (
    echo.
    echo [X] 保管库中没有可读的 .ngs 存证。
    echo     三种可能: 还没有截图 / 水印服务未运行 / 当前不是管理员
    echo     （若刚截图不久, 请等 3 到 5 秒后重试, 服务每 3 秒把暂存搬入保管库）
    exit /b 1
)

:: 目标: 命令行参数优先 (支持拖拽), 否则交互输入
set "WANT=!ARG1!"
if "!WANT!"=="" (
    echo.
    echo   要导出【单张】: 输入存证 ID 或路径, 例:
    echo       NG_20261011_180734_705d
    echo       Vault\2026\10\11\NG_20261011_180734_705d.ngs
    if "!MULTIROOT!"=="1" (
        echo   直接回车 = 导出【全部】存证 （多根聚合, 导出数以 Guard 输出为准）
    ) else (
        echo   直接回车 = 导出【全部】!ALL_N! 张
    )
    echo.
    set /p "WANT=   请输入 ID 或回车: "
)

set "OUT=%USERPROFILE%\Desktop\NetGuard取证_%DATE:~0,4%%DATE:~5,2%%DATE:~8,2%"
if not exist "!OUT!" mkdir "!OUT!" >nul 2>&1

if "!WANT!"=="" goto :EXPORT_ALL

:: ── 单张导出 ──
set "ONE="
if exist "!WANT!" set "ONE=!WANT!"
if "!MULTIROOT!"=="1" (
    for /f "usebackq delims=" %%R in (`"!TOOL!" /vaultpaths 2^>nul`) do (
        if "!ONE!"=="" if exist "%%R\!WANT!" set "ONE=%%R\!WANT!"
        if "!ONE!"=="" for /f "usebackq delims=" %%F in (`dir /b /s "%%R\*!WANT!*.ngs" 2^>nul`) do if "!ONE!"=="" set "ONE=%%F"
    )
) else (
    if "!ONE!"=="" if exist "!VAULT!\!WANT!" set "ONE=!VAULT!\!WANT!"
    if "!ONE!"=="" for /f "usebackq delims=" %%F in (`dir /b /s "!VAULT!\*!WANT!*.ngs" 2^>nul`) do if "!ONE!"=="" set "ONE=%%F"
)
:: 单张搜索同样避开 for /r 的延迟展开陷阱
if "!ONE!"=="" (
    echo.
    echo [X] 未找到匹配的存证: !WANT!
    echo     请在控制台“审计日志”里核对 shotId, 或直接回车导出全部。
    exit /b 1
)

:: 输出名: 去掉路径与 .ngs 后缀, 换成 .png
for %%N in ("!ONE!") do set "BASE=%%~nN"
set "OUTPNG=!OUT!\!BASE!.png"
echo.
echo [*] 单张导出 ...
"!TOOL!" /exportshot "!ONE!" "!OUTPNG!"
if errorlevel 1 (
    echo.
    echo [X] 导出失败, 请确认该存证文件仍在保管库中。
    exit /b 1
)
echo.
echo [OK] 完成: !OUTPNG!
start "" "!OUT!" >nul 2>&1
exit /b 0

:: ── 全部导出 ──
:EXPORT_ALL
echo.
if "!MULTIROOT!"=="1" (
    echo [*] 用户模式多根合并导出: 当前暂存优先, 旧根独有文件一并导出 ...
    "!TOOL!" /exportshots "" "!OUT!"
) else (
    echo [*] 导出全部 !ALL_N! 张 （数量多时会慢一些） ...
    "!TOOL!" /exportshots "!VAULT!" "!OUT!"
)
echo.
echo [OK] 完成。目录: !OUT!
start "" "!OUT!" >nul 2>&1
exit /b 0
