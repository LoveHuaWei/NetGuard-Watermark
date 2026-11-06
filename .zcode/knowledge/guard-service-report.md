# NetGuard 守护进程与系统服务 · 基线架构报告

> 组件定位：客户端三进程互保体系（Service / Guard / Overlay）中的**守护与服务生命周期层**。
> 本报告覆盖 `WatermarkGuard.cs`（用户态轻量守护）与 `WatermarkService.cs`（SYSTEM 服务）两份源码，
> 并引用构建脚本、安装/卸载脚本、配置生成文件与 Overlay/Server 的交叉点作为佐证。
> 适用读者：后续开发、答疑、代码评审、安全复核。

## 0. 基线、范围与读法（务必先读）

- **必读文件已全文通读，未抽样跳读**：`WatermarkGuard.cs`（2396 行）与 `WatermarkService.cs`（2001 行）。
  两份均 >2000 行，按要求分段读取：Guard 用 offset `0 / 1000 / 2000` 三段（0-999 / 1000-1999 / 2000-2396），
  Service 用 offset `0 / 1000 / 2000` 三段（0-999 / 1000-1999 / 2000-2001）；每段均 ≤1000 行以适配工具 token 上限。
- **辅助核查文件**（为第 6/7 节改名与卸载链路必须）：`build_all.bat`、`ConfigBaked.cs`、`StoragePaths.cs`、
  `templates/install.cmd`、`templates/uninstall.cmd`、`WatermarkOverlay.cs`（仅 IPC/反向看门狗/心跳相关段落）、
  `WatermarkServer.cs`（仅 Guard/Service 用到的 HTTP 端点）。Overlay 主进程由其他专家负责，本报告不展开其水印渲染。
- **行号口径**：所有锚点均为 `grep -n` 的 **1-based 物理行号**（`file:line`，可点击）。
  Read 工具本次显示为 0-based 标签，故已统一换算为 1-based。锚点数字均经 `grep -n` 实测核对。
- **本次未执行编译/运行/测试**（任务未要求），仅做静态源码与脚本通读；"服务崩溃 1 秒重启"来自安装脚本的 SCM
  配置（`templates/install.cmd:328`），并非在 C# 源码内实现，下文会明确标注证据来源。
- **编译期常量**：`ConfigBaked.cs` 为 `build_all.bat` Step 0 自动生成、编译进 3 个客户端 exe 的烘焙配置，
  含服务器地址/端口/卸载密码哈希/三进程改名（`ConfigBaked.cs:1-14`）。

---

## 1. 三进程互保状态机（结论先行）

**结论**：这是一个"三角互护 + SCM 兜底"的**纯轮询式**自愈体系——没有任何进程句柄等待、WMI 事件或 OS 级
父子关系，全部靠 `Process.GetProcessesByName` + `MainModule.FileName` 完整路径校验的**轮询快照**判断存活；
Guard 与 Overlay **互相**看门狗，Service 以 SYSTEM 身份**同时**守护 Guard+Overlay，Service 自身的崩溃由 **SCM
`sc failure`** 在 1 秒内重启。单实例 `Local\` 互斥体保证"重复拉起不产生双图层"。

### 1.1 谁监控谁（拓扑）

| 监控方 | 被监控方 | 手段 | 周期 | 锚点 |
|---|---|---|---|---|
| Service（SYSTEM） | Guard + Overlay（**所有登录会话**） | 每轮一次 `Process.GetProcesses()` 全量快照 → (进程名, SessionId) 索引 → `MainModule.FileName` 路径比对（fail-closed） | 2 秒 / 事件唤醒 | `WatermarkService.cs:1533`, `:1579`, `:1580`, `:1590`, `:1621`, `:1665` |
| Guard（用户态） | Overlay | `Process.GetProcessesByName(overlayProc)` + 完整路径 fail-closed 校验 | 2 秒 | `WatermarkGuard.cs:810-895`, `:828`, `:894` |
| Overlay（用户态） | Guard（**反向看门狗**） | `Process.GetProcessesByName(guardProc)` + 路径校验 | 2 秒 | `WatermarkOverlay.cs:787-844`, `:807`, `:839` |
| SCM（服务控制管理器） | Service 进程 | `sc failure` 异常终止后自动重启 | 1 秒 | `templates/install.cmd:328` |
| Overlay | 服务端（心跳 + 篡改告警） | 心跳 POST；`--respawn` 首帧带 `tamperEvent` | 4.5-6 秒 | `WatermarkOverlay.cs:639-649`, `:1133`, `:1145-1172` |

- Service 守护的是 **Guard+Overlay 两个进程**（`WatermarkService.cs:1590` Overlay、`:1621` Guard）；
  Guard 只守护 Overlay（`WatermarkGuard.cs:811`）；Overlay 反向守护 Guard（`WatermarkOverlay.cs:787`）。
  三方共同构成 `WatermarkGuard.cs:21-24` 注释所称"防护模型（三角互护）"。
- **User-mode 安装**（无服务）时只有 Guard↔Overlay 互保 + HKCU Run 自启，且安装脚本明确注释"两者互保，
  反序会被对方在 2 秒内拉起"，所以卸载/升级必须**先杀 Guard 再杀 Overlay 并补杀两轮**：
  `templates/install.cmd:480-486`, `:504-515`。

### 1.2 监控手段：轮询 + 进程名 + 完整路径（不是句柄/WMI/心跳通道）

- **判定存活**：Service 每轮 `Process.GetProcesses()` 全量快照后建 `(ProcessName, SessionId)` 索引
  （`WatermarkService.cs:1464-1495`, `:1502-1524`, `:1579-1580`），只对命中 Overlay/Guard 名字的进程读
  `MainModule.FileName` 并与安装目录期望路径比对（`WatermarkService.cs:1721-1767`）。
  Guard 的看门狗同样（`:828` `GetProcessesByName`、`:845-863` 路径比对）。
- **fail-closed 路径校验**：Service（`WatermarkService.cs:1736-1754`）与 Guard（`WatermarkGuard.cs:833-863`）
  均把"读不到 MainModule / 路径不相等 / 异常"一律视为**未运行**并触发拉起，防止用户放一个同名空壳
  `WatermarkOverlay.exe` 骗过看门狗；`Local\` 单实例互斥体阻止真被拉起时产生双开
  （`WatermarkGuard.cs:277-278`, `WatermarkOverlay.cs:2992`）。
  > 例外（风险见第 9 节）：Overlay 的反向看门狗 `pathOk` 初值为 `true`，是 **fail-open**（`WatermarkOverlay.cs:812`）。
- **`seenOnce` 状态**：Guard 看门狗仅在"曾经见过 → 消失"时复活（`WatermarkGuard.cs:819`, `:876`），避免与
  Service 首次拉起竞争造成双图层；Service 按 sessionId 维护每会话独立的 `overlaySeen/guardSeen`
  （`WatermarkService.cs:1540-1543`）。复活时携带 `--respawn` 参数，Overlay 首帧心跳上报 `tamperEvent`
  （`WatermarkGuard.cs:881-887`, `WatermarkService.cs:1611`, `:1642`, `WatermarkOverlay.cs:573-581`, `:1145-1149`）。

### 1.3 "2 秒复活"与"1 秒重启"的确切位置

- **2 秒（用户态互保）**：
  - Guard 看门狗循环 `Thread.Sleep(2000)`，注释明确"3s→2s，与 SYSTEM 服务 2s 巡检对齐"：`WatermarkGuard.cs:893-894`。
  - Overlay 反向看门狗 `Thread.Sleep(2000)`：`WatermarkOverlay.cs:839`。
  - Guard 主线程 `SetTimer(..., 2000, ...)` 每 2 秒投递 WM_TIMER 防 "未响应"：`WatermarkGuard.cs:371`；
    另有 PolicyWatch/CaptureToolGuard 各 `Thread.Sleep(2000)`（`:804`, `:1238`）。
- **2 秒（Service 巡检）**：`WorkerLoopInner` 末尾 `_wakeSignal.WaitOne(2000)`，注释"2 秒轮询 + 事件唤醒双驱动"：
  `WatermarkService.cs:1663-1665`；`MaintenanceLoop` 亦 `Thread.Sleep(2000)`（`:1387`）。
- **1 秒（Service 崩溃）**：**不在 C# 源码内**，由安装脚本 `sc failure "!NG_SVCNAME!" reset= 86400 actions=
  restart/1000/restart/1000/restart/1000` 配置 SCM，前 3 次失败各 1 秒后重启：`templates/install.cmd:296`,
  `:328`。ServiceLog 的诊断口诀也指向 `sc qfailure`（`WatermarkService.cs:1799`）。
- **重要限定**：`sc failure` 只对**异常终止**（被 kill / 崩溃 / 非零退出）生效；Service `CanStop=true`
  （`WatermarkService.cs:41`）允许管理员 `sc stop`/`net stop` **干净停机**，此时 SCM 不会重启，只能等开机
  `start=auto`（`templates/install.cmd:312`）或 `schtasks /sc onstart`（`:346`）再拉起。见第 9 节疑点。

### 1.4 崩溃/卡死重启逻辑

- **Service 永不因线程异常而崩**：`WorkerLoop` 外壳全包 try/catch，异常仅记录并 `Sleep(3000)` 后继续巡检
  （`WatermarkService.cs:1310-1326`）；`MaintenanceLoop` 同样全包（`:1369-1389`）。因此"服务崩溃 1 秒重启"
  实际很少触发，是最后兜底。`OnStop` 用信号 + `Join(5000)` 优雅停机，**弃用 Thread.Abort**
  （`:166-183`）。
- **Guard 崩溃/卡死自愈**：`SetErrorMode(SEM_*|NOGPFAULTERRORBOX)` 抑制系统错误弹窗
  （`:285-286`）、`UnhandledException` 兜底写 `guard_error.log`（`:290-302`）、独立
  `MessagePumpWatchdogLoop` 检测消息泵停滞 >4.5 秒即 `Environment.Exit(73)` 干净退出，由 Service 2 秒内
  重新拉起（`:402-439`, `:434`）；睡眠/唤醒宽限 60 秒避免误杀（`:411-418`）。
- **WER 排除清单**：Service 维护线程一次性把 Overlay/Guard 写入 WER Excluded Applications，压住
  0xc06d007e 首启弹窗（`WatermarkService.cs:1340-1367`），安装脚本同步写入
  （`templates/install.cmd:302-305`）。
- **拉活指数退避（Service）**：连续拉起失败时按 `delay = 2 << Fail`（封顶 300s）指数退避
  （`WatermarkService.cs:1403-1426`, `:1416-1417`），登录/解锁/唤醒事件置 `_forceRetry` 清空退避立即补拉
  （`:125-150`, `:1556-1561`）。**因此"2 秒内复活"只对首次缺口成立**，持续失败会退避到最长 5 分钟（见第 9 节）。

---

## 2. WatermarkService（SCM 服务入口、安装/卸载/启动、SYSTEM 特权、巡检周期）

**结论**：标准 `ServiceBase` 服务，以 SYSTEM 运行，独占"需要高权限"的四类职责——跨 Session 穿透拉起用户态
进程、写 HKLM 策略缓存、SYSTEM 独占的取证保管库/ACL 加固、安装目录自愈；巡检拉活与维护 I/O 分两个线程，
巡检恒定 2 秒。

### 2.1 SCM 入口

- `WatermarkWindowsService : ServiceBase`（`WatermarkService.cs:20`）；构造时从 `BakedConfig.ServiceName`
  取服务名，缺省 `NetGuardWatermarkService`（`:33-40`），并开启 `CanStop/CanShutdown/CanHandleSessionChangeEvent/
  CanHandlePowerEvent`（`:40-45`）。
- 进程入口 `ServiceRunner.Main` → `ServiceBase.Run(ServicesToRun)`（`WatermarkService.cs:1990-1999`, `:1998`）。
  **源码内没有任何 `sc create` / `InstallUtil` / 自安装逻辑**；安装完全由 `templates/install.cmd` 完成。
- `OnStart`：注册卸载密钥 → 创建 data 目录 → 启动 `WorkerLoop`（巡检）+ `MaintenanceLoop`（维护）两条后台线程
  （`WatermarkService.cs:152-164`）。`OnStop` 置 `_isRunning=false`、唤醒并 `Join(5000)`（`:166-183`）。

### 2.2 安装 / 启动 / 卸载方式（全部在脚本侧）

- **注册**：`sc create "!NG_SVCNAME!" binPath= "\"!DEST!\!NG_SERVICE!\"" start= auto`（不存在时）或
  `sc config` 更新 binPath（已存在时，升级事务不先删服务）：`templates/install.cmd:310-326`。
- **崩溃重启**：`sc failure ... restart/1000/...`（`:328`）。
- **加固**：SafeBoot Minimal/Network 注册（堵 F8 安全模式绕过，`:331-334`）、服务 DACL 仅 SYSTEM+BA
  （`sc sdset`, `:336-339`）、HKLM Run 自启（`:341-343`）、开机计划任务 `/ru SYSTEM /sc onstart`（`:345-347`）、
  安装目录/子目录 `icacls` 收紧（`:194-206`）。
- **启动**：`sc start "!NG_SVCNAME!"`（`:360`），非静默模式再 `start` 直启 Overlay/Guard 兜底（`:366-367`）。
- **卸载**：`sc stop` → `sc delete` → 删计划任务 / Run / SafeBoot / WER / HKLM 注册表键，见第 6 节
  （`templates/uninstall.cmd:236-255`）。
- **改名一致性**：安装脚本的名字来自构建生成的 `_names.cmd`（`templates/install.cmd:47-60`）；服务名与
  `BakedConfig.ServiceName` 同源（`:375` 写入 HKLM ServiceName）。

### 2.3 以 SYSTEM 运行的特权操作

- **跨 Session 穿透拉起用户态进程**：`SessionHelper` 用 `WTSQueryUserToken` → `DuplicateTokenEx` →
  `CreateProcessAsUser`（`lpDesktop = @"winsta0\default"`，显式完整命令行）在真实交互桌面会话启动 Overlay/Guard
  （`WatermarkService.cs:1836-1987`, `:1864`, `:1884`, `:1870`, `:1924-1963`, `:1944`, `:1951`）。
  枚举所有登录会话 `WTSEnumerateSessions`（`:1675-1711`, `:1682`），Vista+ 跳过无交互桌面的 Session 0（`:1698`）。
- **HKLM 策略缓存（唯一持久层）**：每 30 秒 `GET /api/policy` 拉取 KV 文本，追加 `#hmac=`（HMAC-SHA256，
  密钥由卸载密码哈希派生）后写 `HKLM\SOFTWARE\NetGuard\PolicyCache`，普通用户只读
  （`WatermarkService.cs:209-239`, `:213`, `:225-236`, `:266-308`）。注册表值被删/不同都会重写，内容未变零写入
  （`:230-235`）。
- **SYSTEM 独占取证保管库**：`EnsureVaultSecured` 把 `data\Vault` 设为 SYSTEM 属主、仅 SYSTEM+Administrators
  完全控制，普通用户不可读/写/删（`:449-499`, `:475-485`）；`data\screens` 暂存目录由 `EnsureStagingWritable`
  兜底授予 Users=Modify（`:521-565`）；`MoveStagedShots` 把用户态加密存证 `.ngs` 搬入保管库（`:586-624`）；
  `PruneVault` 按保留天数/容量配额清理（`:647-705`）。
- **安装目录自愈（SelfHealTick）**：每 10 分钟把 Overlay/Guard/Service 的 exe+config 与 SYSTEM 独占的
  `backup` 目录比对，仅当 live 缺失/0 字节时从备份恢复，带版本清单 manifest 绝不覆盖新版本
  （`:1026-1127`, `:1039-1042`, `:1048-1093`）；`SecureBackupDir` 同样 SYSTEM 独占（`:1207-1240`）。
- **其他 SYSTEM 特权**：注册 WER 排除清单（`:1340-1367`）、写 `HKLM\...\UninstallKey`（`:105-117`）、
  历史 C: 数据一次性迁移到安装目录（`:361-394`）。

### 2.4 巡检/维护周期一览

| 动作 | 周期 | 锚点 |
|---|---|---|
| 会话巡检拉活 `WorkerLoopInner` | 2 秒（或事件唤醒） | `WatermarkService.cs:1665` |
| 维护循环 `MaintenanceLoop` | 2 秒 | `WatermarkService.cs:1387` |
| 策略拉取 `PolicyPullTick` | 30 秒 | `WatermarkService.cs:213` |
| 暂存→保管库搬移 | 3 秒 | `WatermarkService.cs:1254-1257` |
| 保管库配额清理 | 5 分钟 | `WatermarkService.cs:1259-1262` |
| 暂存可写自愈 | 10 分钟 | `WatermarkService.cs:1249-1252` |
| 取证取件轮询 `ForensicFetchTick` | 15 秒 | `WatermarkService.cs:728` |
| 安装目录自愈 `SelfHealTick` | 10 分钟 | `WatermarkService.cs:1030` |
| 存证自动同步 `AutoShotSyncTick` | 抖动 300-3600s 起步，之后 15 分钟/次 | `WatermarkService.cs:840-848` |

---

## 3. WatermarkGuard（启动方式、与 Overlay 的守护关系、自身防杀）

**结论**：Guard 是运行在**登录用户会话**（非 SYSTEM）的 `/target:winexe` 多后台线程进程，由 Service 用
`CreateProcessAsUser` 拉起（或用户模式由 HKCU Run / install.cmd 直启）；它一边做截图管控四级策略、取证保险库、
审计与自检上报，一边以 2 秒看门狗复活 Overlay；它**自身不主动防杀**，靠 Overlay 反向看门狗 + Service 巡检 +
单实例互斥体实现"被杀即复活"。

### 3.1 启动方式与进程形态

- 由 Service `CreateProcessAsUser` 在用户会话拉起，因为键盘钩子/剪贴板/进程操作必须作用于真实交互桌面
  （`WatermarkGuard.cs:18-19`）；用户模式由 `HKCU Run`（`templates/install.cmd:545`）与
  `start "" "!DEST!\!NG_GUARD!"`（`:559`）拉起；管理员模式还有 `HKLM Run` 兜底（`:342` 实为 Overlay，
  Guard 主要靠服务）。
- 编译为 x86 `/target:winexe`（`build_all.bat:344`）。`Main` 先处理一串命令行辅助模式
  （`/readpwd`、`/verifyplain`、`/verifyhash`、`/notify-offline`、`/exportshot*`、`/vaultpath`），
  否则进入常规守护（`WatermarkGuard.cs:164-269`）。
- `Main` 用 `Local\NetGuard_Watermark_Guard` 互斥体做**同会话单实例**（`WatermarkGuard.cs:276-281`）。
- 常规启动的后台线程：审计落盘 `AuditFlushLoop`（`:309-311`）、HKLM 策略轮询 `PolicyWatchLoop`（`:314-316`）、
  Overlay 看门狗 `WatchdogLoop`（`:319-321`）、HTTP 策略 `HttpPolicyLoop`（`:326-328`）、剪贴板位图防护
  `ClipboardGuardLoop`（STA，`:333-336`）、`ScreenVault.Start()`（`:339-340`）、截屏工具阻断
  `CaptureToolGuardLoop`（`:343-345`）、自检上报 `SelfCheckReportLoop`（`:349-353`）、消息泵看门狗
  （`:374-379`）；主线程装低级键盘钩子 `SetWindowsHookEx(WH_KEYBOARD_LL,...)` 并跑消息泵
  （`:361-399`, `:364`, `:387-399`）。
- 键盘钩子委托必须由静态字段 `_hookProc` 全程保活，否则 GC 回收后 native 崩溃（`:50-55`）；`MSG` 结构
  x64 下补齐 WPARAM/LPARAM 8 字节避免越界（`:146-159`）。

### 3.2 与 Overlay 的守护关系

- Guard **只守护 Overlay**：`WatchdogLoop` 每 2 秒按 `BakedConfig.OverlayExe/OverlayProc` 找 Overlay，
  路径 fail-closed 校验，`seenOnce→消失` 才用 `Process.Start(overlayPath, "--respawn")` 复活并记
  `overlay_respawned` 审计事件（`WatermarkGuard.cs:810-895`, `:816-817`, `:828`, `:876-887`, `:894`）。
- Overlay **反向守护 Guard**：`StartGuardWatchdog` 每 2 秒按 `BakedConfig.GuardExe/GuardProc` 找 Guard 并
  `Process.Start` 复活（`WatermarkOverlay.cs:787-844`, `:792-795`, `:830-834`, `:839`）。
- 两者之上 Service 同时守护二者（第 1 节）。因此普通用户从任务管理器杀任一用户态进程，2 秒内必被另两方之一复活。

### 3.3 自身防杀 / 自恢复

- Guard **没有**主动反调试/反结束/隐藏进程等"防杀"代码；其"防杀"是**体系性**的：
  被杀后由 Overlay 反向看门狗（2s，`WatermarkOverlay.cs:839`）与 Service 巡检（2s，
  `WatermarkService.cs:1665`）复活；`Local\` 互斥体防双开（`:277-278`）。
- 自身健壮性：`SetErrorMode` 静默崩溃（`:285-286`）、`UnhandledException` 写日志（`:290-302`）、
  消息泵停滞 >4.5s 主动 `Exit(73)` 让 Service 重拉（`:402-439`）、单次消息异常就地吞掉不退出泵
  （`:387-399`）、60 秒工作集回收 `TrimWorkingSetIfLarge`（`:1199-1211`, `:1237`）。
- Guard 还负责截图管控（四级策略 `block/audit/watermark/allow`，`WatermarkGuard.cs:9-17`, `:443-475` 热键钩子、
  `:484-535` 剪贴板、`:634-806` 截屏工具）、取证保险库（`ScreenVault`，`:339-340`）、审计分段队列
  （`:1249-1662`）与错误日志上报（`:1664-2383`）。

---

## 4. 进程间通信（三进程之间怎么传命令与状态）

**结论**：三个客户端进程之间**没有**命名管道、Socket、共享内存、窗口消息或 Windows 事件等直接 IPC；它们靠
**① 文件、② HKLM 注册表、③ 命令行参数（`--respawn`）、④ 进程名+完整路径枚举、⑤ `Local\` 互斥体**这五种
"松散耦合"机制协同，命令与状态最终都要绕经服务端 HTTP 或注册表落地。三进程**互不建立连接**。

| 机制 | 方向 | 内容 | 锚点 |
|---|---|---|---|
| **审计分段文件** `audit\audit_queue.<ticks>.<seq>.jsonl` | Guard **唯一写入** → Overlay **唯一上传** | 截图/复活/工具/存证等审计 JSONL；单段 512KB、最多 20 段、>7 天清理；旧 `audit_queue.jsonl` 视为最旧段 | `WatermarkGuard.cs:1253-1263`, `:1443-1586`, `:1591-1662`; `WatermarkOverlay.cs:1534-1575`, `:1682` |
| **HKLM 注册表** `SOFTWARE\NetGuard\PolicyCache` | Service **写**（HMAC-SHA256 签名）→ Guard/Overlay **只读** | `screenshot_policy/policy_rev/shot_vault*` 等 KV | `WatermarkService.cs:225-236`; `WatermarkGuard.cs:1026-1052`, `:1213-1240`; `WatermarkOverlay.cs:866-981` |
| **HKLM 注册表** 其他键值 | Service/install 写 → Guard 读 | `InstallPath/Version/InstallMode/UninstallKey/ServiceName/OverlayExe/GuardExe` | `templates/install.cmd:351-385`; `WatermarkGuard.cs:2303-2330` |
| **命令行参数** `--respawn` | Service→Overlay/Guard、Guard→Overlay | 标记"被守护复活"，Overlay 首帧心跳带 `tamperEvent:guard-respawn` | `WatermarkGuard.cs:881-882`; `WatermarkService.cs:1611`, `:1642`; `WatermarkOverlay.cs:573-581`, `:1145-1149` |
| **进程名 + 完整路径枚举** | 互相发现 | `GetProcessesByName` + `MainModule.FileName` 比对安装目录 | `WatermarkGuard.cs:828`, `:845-863`; `WatermarkService.cs:1579-1580`, `:1721-1767`; `WatermarkOverlay.cs:807-827` |
| **`Local\` 单实例互斥体** | 防双开（隐式协同） | `NetGuard_Watermark_Guard` / `NetGuard_Watermark_Overlay` | `WatermarkGuard.cs:277-278`; `WatermarkOverlay.cs:2992` |
| **Guard 读 Service 日志** | Service→Guard（间接） | 自检上报采集 `service_log.txt` 等 6 类日志尾部 | `WatermarkGuard.cs:1696-1699`, `:1808-1823` |
| **进程内 AutoResetEvent** | 仅线程间，非 IPC | `_auditSignal`（Guard 线程）、`_wakeSignal`（Service 线程） | `WatermarkGuard.cs:1251`; `WatermarkService.cs:79-80` |

- 明确核查：`grep -an` 在 `WatermarkGuard.cs`/`WatermarkService.cs`/`WatermarkOverlay.cs` 中**未发现**
  `NamedPipe`/`CreateNamedPipe`/`TcpClient`/`MemoryMapped`/`RegisterWindowMessage`/`SendMessage`/`WM_COPYDATA`
  等跨进程通道；唯一的 `AutoResetEvent` 是各进程**内部**线程同步。
- 服务端 TCP 8889 广播通道在客户端已废弃：Guard 的 v2.24 注释（`WatermarkGuard.cs:1148-1151`）是**过时文档**，
  源码无 TCP 客户端代码；Overlay v2.26 注释明确"取消 TCP 长连"（`WatermarkOverlay.cs:587`）；服务端仍保留
  `TcpListener(8889)` 与 `BroadcastPolicyToTcpClients`（`WatermarkServer.cs:65`, `:1315`, `:1392`）——见第 9 节。

---

## 5. 与服务端的交互（Guard/Service 是否直连、接收什么命令）

**结论**：Guard 与 Service **都直连服务端**，但只走**出站 HTTP**（`BakedConfig.ServerIp:ServerPort`，默认 8888，
无 TLS、无任何入站监听）；客户端**不开放端口**，全部通过轮询响应承载"软命令"。没有推送式命令通道，服务端
无法主动连接客户端。服务端地址是硬编码到 exe 的**公网 IP 明文**（`ConfigBaked.cs:5` `20.8.254.57`）。

### 5.1 Guard 发起的出站 HTTP

| 动作 | 方法/端点 | 周期 | 锚点 |
|---|---|---|---|
| 拉有效策略 | `GET /api/policy?deviceId=&username=` | 10 秒 | `WatermarkGuard.cs:1158-1189`, `:1166`, `:1187` |
| 自检/错误日志+健康上报 | `POST /api/client/errors` | 60 秒（健康 5 分钟） | `WatermarkGuard.cs:1669-1683`, `:1701-1709`, `:2332-2361` |
| 卸载前标记离线 | `POST /api/clients/offline` | 卸载时一次 | `WatermarkGuard.cs:906-937`, `:917` |
| （辅助模式）导出存证等 | 本地文件，非网络 | — | `WatermarkGuard.cs:217-268` |

- Guard 的策略拉取**带 deviceId/username**，服务端按"精确计算机名 > 用户名 > IP"解析定向策略
  （`WatermarkGuard.cs:1153-1157`）；成功则 `_lastHttpPolicyAt` 置位，`PolicyWatchLoop` 在 120 秒内**不再读
  HKLM 签名策略**（`:1221-1226`）——见第 9 节风险。
- 自检上报 body 含 `deviceId/hostname/username/agentVersion/os/installMode/health/errors[]`
  （`WatermarkGuard.cs:2228-2235`），`health` 内含 `overlayRunning/guardWorkingSetMB/uptimeMin/screenshotPolicy`
  （`:2242-2262`）。失败指数退避 30s→600s（`:1681-1682`, `:1770-1778`）。

### 5.2 Service 发起的出站 HTTP

| 动作 | 方法/端点 | 周期 | 锚点 |
|---|---|---|---|
| 拉策略并写 HKLM | `GET /api/policy?deviceId=&username=` | 30 秒 | `WatermarkService.cs:209-239`, `:216-220` |
| 取证取件轮询 | `GET /api/forensic/pending?device=` | 15 秒 | `WatermarkService.cs:723-735` |
| 取件回传密文 | `POST /api/forensic/upload` | 有待取任务时 | `WatermarkService.cs:772-779` |
| 存证自动同步 | `POST /api/forensic/sync` | 15 分钟/张 | `WatermarkService.cs:835-893`, `:872-875` |

### 5.3 "接收什么命令"——没有独立命令通道，命令藏在轮询响应里

- 服务端 `/api/policy` GET 返回**纯 KV 文本**（非 JSON 命令对象），`BuildPolicyKvText` 输出
  `screenshot_policy=...`、`shot_vault*`、`forensic_fetch`、`shot_auto_sync` 等
  （`WatermarkServer.cs:2583-2599`, `:3729-3747`, `:5128-5135`）。Guard/Service 解析 KV 行后改变本地行为
  （`WatermarkGuard.cs:1077-1145`; `WatermarkService.cs:1269-1308`）。
- `/api/forensic/pending` 返回 `{"success":true,"path":"..."}`，等价于"请上传该保管库文件"的取件命令；
  Service 校验路径必须位于 Vault 根内、拒绝 rooted/`..`/非 `.ngs`（`WatermarkService.cs:737-758`,
  `WatermarkServer.cs:3068-3091`）。
- 服务端还有 TCP 8889 广播（`WatermarkServer.cs:1392`），但 v3.0 客户端已不订阅（见第 4/9 节）。
- 上述 Guard/Service 用到的端点在服务端多为**免认证**（`WatermarkServer.cs:3781-3792` 把 `/api/policy`、
  `/api/client/errors`、`/api/clients/offline`、`/api/forensic/*`、`/api/audit/events` POST 列入 public path）——
  见第 9 节风险。

---

## 6. 卸载机制（密码校验、命令链路、防未授权卸载）

**结论**：卸载不是由 C# 服务执行，而是**管理员运行 `templates/uninstall.cmd`**：先做权限/安装模式判定，
再用 Guard.exe 的辅助模式做**离线 MD5 密码校验**，校验通过才按"先停互保、再删服务、后清注册表"的顺序拆除，
**全程不依赖服务端在线**。防未授权卸载的真正屏障是"普通用户无权停 SYSTEM 服务/改 HKLM/删加固目录"，
密码是防普通用户与社会工程的第二道闸。

### 6.1 卸载密码校验流程（全部在 Guard.exe 辅助模式 + 脚本）

- 密码哈希来源：构建期 `NG_UNINSTALL_PWD` → `certutil -hashfile ... MD5` 得 `BAKE_HASH`
  （`build_all.bat:195`, `:220-224`），编入 `ConfigBaked.UninstallKeyHash`（`:251`, `ConfigBaked.cs:8`），
  同时明文写入 `release\client\_version.cmd` 的 `NG_UNINSTALL_HASH`（`build_all.bat:449-454`）。
- Guard 辅助模式（均在 `Main` 开头，直接 `return`）：
  - `/readpwd`：掩码读密码、星号回显到 stderr，stdout 输出 `MD5(密码+"\r\n")` 十六进制；空输入输出 `EMPTY`
    （`WatermarkGuard.cs:165-173`, `:939-980`, `:970-977`）。
  - `/verifyhash <md5>`：与 `BakedConfig.UninstallKeyHash` 比对，输出 `OK`/`NO`（`:199-209`）。
  - `/verifyplain <明文>`：内部算 `MD5(明文+"\r\n")` 比对，输出 `OK`/`NO`（供静默卸载，明文短暂出现在命令行）
    （`:174-198`）。
  - `/notify-offline`：`POST /api/clients/offline` 让控制台立即标记"已卸载"，失败不阻断（`:210-215`, `:906-937`）。
- 脚本三级输入降级（`templates/uninstall.cmd:108-161`）：
  1. `Guard.exe /readpwd` 取 MD5（`:118-121`）；
  2. 失败则 PowerShell `Read-Host -AsSecureString` 掩码输入算 MD5（`:123-137`）；
  3. 再失败则明文 `set /p` + `certutil -hashfile` 算 MD5（`:140-151`）；
  统一 `Guard.exe /verifyhash !HASH!`（`:153`）；Guard 不可运行时用 `_version.cmd` 的
  `NG_UNINSTALL_HASH` **本地比对**兜底（`:156-160`）。静默模式 `/silent` 走
  `Guard.exe /verifyplain "!KEY!"`（`:163-167`）。`Verdict=OK` 才进 `:PWD_OK`（`:169-171`）。

### 6.2 卸载命令链路（管理员模式）

顺序见 `templates/uninstall.cmd:216-289`：
1. `:PWD_OK` 判定存在 SYSTEM 服务或 `InstallMode=admin` 则必须走完整卸载（`:173-183`）。
2. `Guard.exe /notify-offline` 通知服务端（`:226`）。
3. **先按自定义名 + 默认名双重 `taskkill /f` 杀 Guard/Overlay/Service**（`:229-234`）——因三者互保，
   必须同时杀再等 1-2 秒（`:235`）。
4. `sc stop` → `sc delete`（含默认服务名兜底）（`:236-240`）。
5. 删开机计划任务（`:241`）、HKLM Run（`:244-245`）、SafeBoot（`:246-247`）、WER 排除项（`:249-252`）、
   `HKLM\SOFTWARE\NetGuard`（含 /reg:32 视图，`:254-255`）、"程序和功能"卸载入口（`:282-283`）。
6. 再补杀一轮进程、删除安装目录（`:271-285`）；**取证保管库默认保留**（`:285`）。
- 用户模式卸载（无服务）分支：通知离线 → 杀 Guard/Overlay → 删 HKCU Run / HKCU 标记 / 用户目录
  （`:191-214`）。

### 6.3 防未授权卸载

- **权限闸**：脚本先判管理员，非管理员且非用户模式残留则拒绝（`:43-91`）；非管理员可用
  PowerShell `Start-Process -Verb RunAs` 自提权（`:69-72`），但仍要过密码。
- **SYSTEM 服务不可被普通用户停/删**：`sc sdset` 仅 SYSTEM+BA（`templates/install.cmd:338`）、
  安装目录 ACL 普通用户仅 RX（`:194-206`）、保管库/备份目录 SYSTEM 属主（`WatermarkService.cs:484`,
  `:1234`）。
- **密码校验离线**：不依赖服务端在线（本地哈希比对），但哈希与判定逻辑都在客户端，可被本地管理员绕过——
  设计目标是防普通用户而非防管理员（见第 9 节）。
- **卸载入口受控**："程序和功能"的 `UninstallString` 指向 `uninstall.cmd`（`:394`），设 `NoModify/NoRepair`
  （`:395-396`）。

---

## 7. 改名部署（NG_OVERLAY / NG_GUARD / NG_SVCNAME 如何消费、是否依赖名字约定）

**结论**：改名是**构建期**行为，不是运行期环境变量。三个客户端 exe **不读** `NG_*` 环境变量，而是读编译进
自身 `ConfigBaked.cs` 的常量；`NG_OVERLAY/NG_GUARD/NG_SERVICE/NG_SVCNAME` 只在 `build_all.bat` 里被消费一次，
固化为 `BakedConfig.*` 并生成 `_names.cmd/_version.cmd` 给脚本使用。**三进程互相寻找依赖"烘焙名字 + 进程名
去 .exe + 同目录完整路径"的约定**，同名同源保证不会对不上。

### 7.1 环境变量如何被消费

- `build_all.bat` Step 0d 读取（缺省回退原名）：
  `NG_OVERLAY`/`NG_GUARD`/`NG_SERVICE`/`NG_SVCNAME`（`build_all.bat:227-240`, `:234-237`），
  由 `NG_OVERLAY:.exe=` / `NG_GUARD:.exe=` 派生进程名 `NG_OVERLAY_PROC`/`NG_GUARD_PROC`（`:238-239`）。
- 生成 `ConfigBaked.cs`：`OverlayExe/GuardExe/ServiceExe/OverlayProc/GuardProc/ServiceName`
  （`:242-259`, `:252-257`）。三份 exe 各自 `csc` 时把 `ConfigBaked.cs` 一起编译
  （`:321` Overlay, `:344` Guard, `:365` Service），输出文件名也用 `!NG_OVERLAY!`/`!NG_GUARD!`/`!NG_SERVICE!`。
- 生成 `_version.cmd`（含 `NG_VERSION` 与 `NG_UNINSTALL_HASH`，`:451-454`）与 `_names.cmd`
  （仅改名时生成，`:456-469`）；安装/卸载脚本 `call` 这两个文件取名字
  （`templates/install.cmd:54-60`, `templates/uninstall.cmd:34-37`）。
- 运行期**唯一的 `NG_*` 环境变量**是 `NG_INSTALL_ROOT`（`StoragePaths.cs:29`，覆盖安装根路径）与
  `NG_ALLOW_*` 构建开关（`build_all.bat`）；`NG_OVERLAY/NG_GUARD/NG_SVCNAME` 在客户端运行期**不被读取**。

### 7.2 三进程互相寻找是否依赖名字约定

- **依赖，但约定被烘焙固化、三者同源**：
  - Service 的 `OverlayExeName()/GuardExeName()/ServiceExeName()/OverlayProcName()/GuardProcName()`
    全部从 `BakedConfig.*` 取，缺省回退原名（`WatermarkService.cs:48-73`）；服务名从
    `BakedConfig.ServiceName` 取（`:33-40`）。
  - Guard 看门狗用 `BakedConfig.OverlayExe/OverlayProc`（`WatermarkGuard.cs:812-817`）、健康探测同样
    （`:2269-2272`）；Overlay 反向看门狗用 `BakedConfig.GuardExe/GuardProc`（`WatermarkOverlay.cs:792-795`）。
  - **互相寻找 = 进程名（去 .exe）枚举 + 同目录 `Path.Combine(_appDir, exe名)` 完整路径比对**
    （`WatermarkGuard.cs:817-819`, `:828`, `:837-852`; `WatermarkService.cs:1535-1537`, `:1729-1751`）。
    改名后三者仍在同一安装目录、同名同源，故能对上；构建注释明确"编译进 ConfigBaked.cs + 写 _names.cmd，
    永远不可能对不上"（`build_all.bat:232-233`）。
  - 自愈备份清单、WER 排除清单、迁移清单也按当前烘焙名保存
    （`WatermarkService.cs:1039-1042`, `:1350-1351`, `:382-383`）。
- **残留硬编码默认名**：多处仍对默认名兜底（如 `WatermarkService.cs:1350-1351` WER、
  `WatermarkOverlay.cs:2992` 互斥体名固定 `Local\NetGuard_Watermark_Overlay`、
  `templates/uninstall.cmd:231-233` 双重 taskkill）。即改名后**互斥体名、部分日志字符串仍是默认值**，
  但功能上依赖的是烘焙名。

---

## 8. 安全设计（防杀、防卸载、自恢复、日志）

**结论**：安全模型是"纵深防御"——靠 SYSTEM 特权 + ACL + 多进程互保 + 自愈 + 签名策略 + 审计日志，而非
单点强认证。设计目标是"普通用户无法通过任务管理器/控制面板永久关闭水印"。

- **防杀**：Service 以 SYSTEM 运行且 DACL 仅 SYSTEM+BA（`templates/install.cmd:338`）；Guard/Overlay 互保 2 秒
  复活（第 1 节）；SafeBoot 注册堵安全模式绕过（`:331-334`）；HKLM Run + 开机计划任务双重自启（`:342`, `:346`）；
  WER 排除清单压崩溃弹窗（`WatermarkService.cs:1340-1367`）。
- **防卸载**：管理员权限 + 离线 MD5 密码 + SYSTEM 服务/HKLM/目录 ACL 三重闸（第 6 节）；卸载脚本 `NoModify/
  NoRepair`（`templates/install.cmd:395-396`）。
- **自恢复**：进程复活（2s）、服务崩溃（1s SCM）、安装目录 exe/config 自愈（10 分钟，
  `WatermarkService.cs:1026-1127`）、HKLM 策略缓存被删自动重写（`:226-235`）、暂存目录 ACL 自愈
  （`:521-565`）、审计目录被删重建 + `%TEMP%` 兜底（`WatermarkGuard.cs:1618-1660`）、Guard 消息泵卡死
  主动退出重拉（`:402-439`）。
- **策略完整性**：HKLM `PolicyCache` 带 `#hmac=` HMAC-SHA256 签名，Guard/Overlay 读取时验签
  （`WatermarkService.cs:225`, `:266-278`; `WatermarkGuard.cs:982-1020`, `:1232`;
  `WatermarkOverlay.cs:866-981`）；密钥由卸载密码哈希派生（同源，`WatermarkGuard.cs:985`,
  `WatermarkService.cs:306`）。
- **存证保密**：截图密文 AES+GZip 留在终端保管库，服务端只收元数据；Vault 目录 SYSTEM 属主、普通用户
  不可读/写/删（`WatermarkService.cs:449-499`）。
- **日志（可观测性）**：
  - Service：`ServiceLog.Write` 写 `<安装目录>\data\logs\service_log.txt`，ASCII 英文、>128KB 改名备份 `.1`
    轮转、加锁（`WatermarkService.cs:1795-1834`, `:1811`, `:1815`, `:1819-1829`）；拉活退避/失败/会话事件
    均落盘（`:1403-1443`, `:1319-1322`），诊断口诀见 `:1798-1799`。
  - Guard：`guard_error.log` / `guard_policy.log` / 审计分段文件（`:1249-1662`, `:1394-1425`）、
    自检上报 6 类日志（`guard_error/overlay_error/client_error/overlay_wda/service_error` + service_log，
    `:1696-1699`, `:1808-1823`）；同类事件限速 60 条/分钟、失败日志 10 分钟限流
    （`:1265-1275`, `:1427-1441`）。
  - 服务端：审计/错误/健康/离线/心跳/取证端点（第 5 节）。

---

## 9. 发现的疑点、潜在 bug 与安全风险（结论先行，按严重度排序）

> 以下均为本次静态通读发现，未做动态验证；部分涉及 Overlay/Server（跨组件），按答疑需要一并列出并标注归属。

1. **【高·策略完整性与一致性】Guard 的 HTTP 策略路径无签名且会压制 HKLM 签名策略**：`HttpPolicyLoop` 把
   `/api/policy` 的 KV 文本**未验签**直接 `ApplyPolicyKeyValueLines`（`WatermarkGuard.cs:1158-1189`,
   `:1181`），成功后 `_lastHttpPolicyAt` 置位，`PolicyWatchLoop` 在 120 秒内跳过 HKLM 验签读取
   （`:1221-1226`, `:1232`）。由于 HTTP 每 10 秒成功一次，Guard 实际长期采用**未签名**的 HTTP 策略，
   而 Overlay 读的是 **HMAC 签名**的 HKLM 策略（`WatermarkOverlay.cs:866-981`）——二者可能对同一终端跑出
   不同 `screenshot_policy`；且明文 HTTP（无 TLS）+ 硬编码公网 IP（`ConfigBaked.cs:5`）下中间人可注入
   `screenshot_policy=allow / shot_vault=off` 直接改写 Guard 行为，HKLM 的 HMAC 设计被旁路。
2. **【高·策略密钥强度】HMAC 密钥不是真秘密**：HKLM 策略签名密钥 = `SHA256(UninstallKeyHash + 固定串)`
   （`WatermarkGuard.cs:982-987`, `WatermarkService.cs:303-308`），而 `UninstallKeyHash` 以明文常量编进
   每个客户端 exe（`ConfigBaked.cs:8`）且随包 plaintext 存在 `_version.cmd`（`build_all.bat:453`）。
   能读取安装目录（普通用户 RX，`templates/install.cmd:206`）即可导出密钥伪造策略/卸载辅助判定。
3. **【中·卸载口令】`/verifyplain` 把明文卸载密码暴露在进程命令行**（`WatermarkGuard.cs:174-177`,
   `:182-197`），静默卸载瞬间任何能读 `Win32_Process.CommandLine`/任务管理器的用户可见；且口令是**无盐
   单次 MD5**（`WatermarkGuard.cs:971-977`, `:187-193`），可离线暴力破解。密码闸只防普通用户，防不住本地
   管理员（`templates/uninstall.cmd` 本地比对即可绕过）。
4. **【中·日志重排 bug】审计重排队顺序错乱**：`AuditFlushLoop` 在写盘与 `%TEMP%` 兜底都失败时，
   用"逆序入队 + 旋转"试图恢复原序（`WatermarkGuard.cs:1653-1659`, `:1657-1658`）。逆序入队后**任何旋转都
   无法还原升序**（旋转保持循环序、不逆转），当批 ≥3 条时尾部会逆序，与注释"保证重排队后仍是最旧在前"矛盾。
   影响有限（仅极端双失败路径、服务端允许重复、JSON 自带时间戳），但属确定性逻辑缺陷。
5. **【中·"2 秒复活"名不副实】拉活指数退避**：Service 连续拉起失败时 `delay = 2 << Fail` 封顶 300 秒
   （`WatermarkService.cs:1416-1417`, `:1403-1426`），首次缺口 2 秒内补拉，但**持续失败会退避到最长 5 分钟**；
   只有登录/解锁/唤醒的 `_forceRetry` 会清零（`:125-150`, `:1556-1561`）。"任一被杀 2 秒内复活"只在单次
   击杀且首次拉起成功时成立。
6. **【中·1 秒重启的适用边界】SCM `sc failure` 仅对异常终止生效**：`CanStop=true`
   （`WatermarkService.cs:41`）意味着管理员 `sc stop`/`net stop` 是干净停机，不触发 `restart/1000`
   （`templates/install.cmd:328`），此后无人重启服务直到开机（`start=auto` / `schtasks`，`:312`, `:346`）。
   另外 `WorkerLoop` 吞掉所有线程异常（`:1310-1326`），服务几乎不"崩溃"，1 秒重启实为 kill 兜底。
7. **【中·跨组件 fail-open 不一致】Overlay 反向看门狗路径校验非 fail-closed**：`pathOk` 初值 `true`、
   读 `MainModule` 抛异常时保持 `true`（`WatermarkOverlay.cs:812-822`），与 Service/Guard 的 fail-closed
   （`WatermarkService.cs:1736-1754`, `WatermarkGuard.cs:833-863`）相反；同名空壳进程/跨位数读不到路径时
   可骗过 Overlay 对 Guard 的存活判定。属 Overlay 域，建议与 Overlay 专家对齐。
8. **【中·代理不一致】Service 的 HTTP 助手未禁用系统代理**：Guard 三处均 `req.Proxy = null`
   （`WatermarkGuard.cs:925`, `:1174`, `:2345`）并注释"内网直连不走 WPAD/IE 代理"，但 Service 的
   `HttpGetString/HttpPostJson/HttpPostFile`（`WatermarkService.cs:283-300`, `:940-958`, `:961-984`）
   **均未设置** `Proxy=null`，在内网配置代理的机器上策略拉取/取证回传可能走代理被延迟或阻断。
9. **【中·服务端免认证面】Guard/Service 依赖的多个端点免认证**：`WatermarkServer.cs:3781-3792` 将
   `/api/policy`(GET)、`/api/client/errors`、`/api/clients/offline`、`/api/forensic/pending|upload|sync`、
   `/api/audit/events`(POST) 列为 public path。任何能连到 8888 的人可伪造离线状态、注入审计事件、
   触发取证取件请求；叠加第 1 条会放大策略注入风险（归属 Server 域）。
10. **【低·死值】`HKLM\UninstallKey` 只写不读**：Service 与 Overlay 各自 opportunistically 写
    `UninstallKey`（`WatermarkService.cs:105-117`, `:114`; `WatermarkOverlay.cs:2937`），但全仓 `grep` 未见
    任何客户端读取它；卸载校验实际用 exe 内哈希与 `_version.cmd` 的 `NG_UNINSTALL_HASH`。该键疑似历史遗留。
    且写入条件 `if (GetValue==null)` 永不修复被篡改/删除的值（`:114`）。
11. **【低·过时文档/死通道】TCP 8889 广播三头不一致**：Guard 注释仍写"v2.24 直连 TCP 8889 接收策略广播"
    （`WatermarkGuard.cs:1148-1151`）但源码无 TCP 客户端；Overlay 已"取消 TCP 长连"
    （`WatermarkOverlay.cs:587`）；服务端仍启动 `TcpListener(8889)` 并广播
    （`WatermarkServer.cs:65`, `:1315`, `:1392`）。易误导后续维护，建议清理注释或明确废弃。
12. **【低·健康字段空值】`BuildHealthJson` 恒输出 `"lastHeartbeatAt":""`**（`WatermarkGuard.cs:2242-2262`,
    `:2261`），自检健康上报里心跳时间字段永远为空，控制台无法据此判断心跳新鲜度。
13. **【低·跨位数误判风险】fail-closed 路径校验可能触发冗余拉起**：Service 编译为 x86
    （`build_all.bat:365`），若目标进程 MainModule 因跨位数不可读会被判"未运行"并尝试拉起
    （`WatermarkService.cs:1747-1753`, `:1769-1792`），靠 `Local\` 互斥体防双开、日志 10 分钟限流兜底，
    但仍可能产生无谓的进程启动尝试与日志噪声。

---

## 附录 A：关键锚点速查（1-based）

- Guard：`Main`:164；辅助模式:165-268；单实例互斥:277-278；后台线程:309-379；消息泵:387-439；
  键盘钩子:443-475；剪贴板:484-629；截屏工具:634-806；**Overlay 看门狗:810-895（2s:894）**；
  卸载辅助/离线通知:906-980；策略 HMAC/验签:982-1052；策略解析:1077-1145；**HTTP 策略:1158-1189**；
  策略轮询:1213-1240；审计分段队列:1249-1662；自检上报:1664-2383；健康 JSON:2242-2262。
- Service：构造/服务名:33-46；名字助手:48-73；`_wakeSignal`:79-80；卸载密钥:105-117；
  会话/电源事件:125-150；`OnStart`:152-164；`OnStop`:166-183；**策略拉取:209-239（30s）**；
  保管库 ACL:449-565；取证取件:723-791；自愈:1026-1240；**`WorkerLoop`:1310-1326**；
  WER 排除:1340-1367；`MaintenanceLoop`:1369-1389；拉活退避:1392-1459；进程快照索引:1464-1531；
  **巡检 `WorkerLoopInner`:1533-1667（2s:1665）**；会话枚举:1675-1711；路径校验:1721-1792；
  `ServiceLog`:1795-1834；`SessionHelper`/`CreateProcessAsUser`:1836-1987；`ServiceRunner.Main`:1990-1999。
- 支撑：`ConfigBaked.cs:1-14`；`StoragePaths.cs:25-50`；`build_all.bat:227-259,321,344,365,449-469`；
  `templates/install.cmd:47-60,194-206,296-399,480-560`；`templates/uninstall.cmd:19-171,191-289`；
  `WatermarkOverlay.cs:573-581,787-844,1133,1534-1575,1682,2992`；`WatermarkServer.cs:65,1315,1392,2583-2599,3068-3091,3781-3792`。
