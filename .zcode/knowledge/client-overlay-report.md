# NetGuard 客户端水印核心基线架构报告（Overlay 专家域）

> 范围：`WatermarkOverlay.cs`（3067 行，全文通读）、`ScreenVault.cs`（521 行，全文通读）、`ConfigBaked.cs`（15 行）、`StoragePaths.cs`（86 行）。辅助核实：`build_all.bat`（烘焙与编译流程）、`WatermarkGuard.cs` 局部（1148-1189 行，TCP 8889 与策略拉取归属判定）。
> 锚点格式：`文件:行号`（相对项目根目录）。校验命令与输出见文末附录。
> 生成日期：2026-11-06。基线对象：仓库 `HEAD`（git 状态 clean）。

---

## 0. 组件一句话定位

`WatermarkOverlay.exe` 是 NetGuard 三进程互保体系的**显示层**：一个覆盖整个虚拟屏幕的 `WS_EX_LAYERED` 分层置顶窗口，用 `UpdateLayeredWindow` 每秒硬件合成平铺水印 + 右上角警示标语，承担硬件级防截屏（`SetWindowDisplayAffinity` WDA_MONITOR）、心跳/策略拉取与审计队列上传。剪贴板取证加密落盘（`ScreenVault`）编译进 `WatermarkGuard.exe`，不在 Overlay 内。

---

## 1. 进程模型

### 1.1 入口
- `Program.Main`（`[STAThread]`，`WatermarkOverlay.cs:2979-3051`）：先 `SuppressSystemErrorDialogs()`（`SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX)`，定义于 `WatermarkOverlay.cs:332-341`，调用于 `:2983`），抑制 Win7/WER"程序已停止工作/未响应"弹窗；随后 `Application.Run(new WatermarkForm())`（`:3040`）。
- 单实例互斥 `Local\NetGuard_Watermark_Overlay`（按会话隔离，兼容多用户/RDS，`:2992`）。互斥被占时调 `LegitOverlayRunning()` 按**完整路径**校验已有进程是否为合法本目录实例（`MainModule.FileName` 与本 exe 全路径一致才算，`:2948-2977`）；是则退出，否则记录日志继续运行（`:2994-3004`）。
- `TryRegisterUninstallKey()`（`:2924-2941`）：把构建期固化的卸载密码 MD5 写入 `HKLM\SOFTWARE\NetGuard\UninstallKey`（无管理员权限时静默跳过，由 SYSTEM 级 Service 兜底注册）。

### 1.2 窗体构造与定时器结构（`WatermarkForm` 构造函数 `:503-665`）
| 定时器/线程 | 周期 | 职责 | 锚点 |
|---|---|---|---|
| `_refreshTimer`（WinForms Timer） | 1000ms | `EnforceTopMost()` + `EnforceScreenshotPolicy()` + `SafeRedrawLayeredWatermark()` | `:609-624` |
| `_topmostGuardTimer` | 300ms | 快速置顶巡检（对抗任务管理器/CAD/全屏播放器） | `:627-634` |
| `_heartbeatTimer` | 4500+rnd(0,1500)ms，每次 Tick 重掷 | 工作集回收入队 + `AsyncSyncWithServer()`（抖动消除 5000+ 终端惊群） | `:638-648` |
| `_uiBeatTimer` | 500ms | UI 心跳打点（供看门狗判活） | `:651-657` |
| 背景采样线程 `NetGuardBgSample` | 10s | 背景亮度采样（低优先级 BelowNormal） | `:591-604` |
| 启动抖动 | 100-1000ms 后首报心跳 | 打散开机瞬时峰值 | `:660-664` |

- `OnLoad`（`:754-768`）：武装 UI 看门狗（`:759`）→ `EnforceScreenshotPolicy()` → `EnforceTopMost()` → 首帧重绘 → `StartGuardWatchdog()`。
- `OnFormClosed`（`:770-779`）：停掉全部定时器与看门狗，避免退出阶段误判。
- 显示器/会话事件：`SystemEvents.DisplaySettingsChanged` 切回 UI 线程处理（`:527`、`:668-686`）；`PowerModeChanged.Resume` 给看门狗 30s 宽限（`:534-541`）；`SessionSwitch` 在锁屏/RDP 断开期间挂起卡死判定（`_uiSessionLocked`，`:542-565`）。

### 1.3 UI 卡死看门狗（FIX-C，`:226-289`）
- 后台线程每 250ms 检查 UI 心跳：卡死 ≥3.0s（`HangLogSeconds`，`:459`）异步写 `audit\overlay_error.log`；≥4.2s（`HangExitSeconds`，`:460`）二次确认后 `Environment.Exit(7)`（`:269-277`）——早于 Windows 5s"未响应"弹窗，由 Guard/Service 2s 内复活。
- 心跳只认 UI 线程打点（`BeatUi` 排除事件线程，`:130-141`）；睡眠唤醒/解锁有 15-30s 宽限，防止挂起误杀。

### 1.4 与 Guard/Service 的关系（三进程互保）
- **反向看门狗** `StartGuardWatchdog`（`:786-843`）：Overlay 每 2s 按构建期烧入的 Guard 名（`BakedConfig.GuardExe/GuardProc`，支持改名部署 `:791-794`）枚举进程并校验 `MainModule.FileName` 全路径，被杀则静默拉起（`:800-834`）——与 Guard 形成互为守护闭环，SYSTEM Service 再守护两者。
- **复活标记**：命令行参数含 `respawn` 时置 `_respawned=true`（`:575-583`），首个心跳携带 `tamperEvent` 上报警告（`:1148-1149`，上报后复位 `:1172`）。
- 进程分工：Overlay=显示+WDA+心跳；Guard=键盘钩子/剪贴板监控/截图存证（ScreenVault 编译进 Guard，`build_all.bat:344`）；Service=SYSTEM 级守护 + 写入 HKLM 策略缓存 + 保管库搬移。

---

## 2. 水印渲染

### 2.1 窗口样式（`CreateParams`，`:717-726`）
- `WS_EX_TOPMOST`(0x8) 置顶、`WS_EX_TRANSPARENT`(0x20) 鼠标点击完全穿透、`WS_EX_TOOLWINDOW`(0x80) 隐藏任务栏与 Alt+Tab、`WS_EX_LAYERED`(0x80000) 32 位 ARGB 分层、`WS_EX_NOACTIVATE`(0x08000000) 不抢焦点（常量 `:34-38`）。
- 窗体无边框、`ShowInTaskbar=false`、`TopMost=true`（`:514-517`）。

### 2.2 置顶与防遮挡
- `EnforceTopMost`（`:701-715`）：检测到 `FormWindowState.Minimized`（Win+D"显示桌面"）立即还原并重钉；`SetWindowPos(HWND_TOPMOST, SWP_NOMOVE|SWP_NOSIZE|SWP_NOACTIVATE|SWP_SHOWWINDOW)`。
- `WndProc` 拦截 `WM_WINDOWPOSCHANGING`：强制 `hwndInsertAfter=HWND_TOPMOST` 并清除 `flags` 中 0x4 位（防止被移除 TOPMOST 标志，`:732-744`）；`WM_ACTIVATEAPP`/`WM_DISPLAYCHANGE` 时再 `EnforceTopMost`（`:745-749`）。
- 双巡检频率：300ms 快速 + 1000ms 常规（`:609-634`）。

### 2.3 多显示器与 DPI
- 窗口覆盖 `SystemInformation.VirtualScreen` 整个虚拟屏（`UpdateVirtualScreenBounds`，`:688-699`）；显示器插拔/分辨率变更经 `SystemEvents.DisplaySettingsChanged` → `BeginInvoke` 回 UI 线程重设边界并重绘（`:668-686`）。
- DPI：构造时 `SetProcessDPIAware()`（`:329`、`:506`），防止 125%/150% 缩放导致虚拟屏像素错位。

### 2.4 水印内容与排版
- 默认模板 `{username} | {dept} | {ip} | {time}`（`:363`）；变量替换支持 `username/user/empId/empid/dept/department/ip/mac/deviceId/deviceid/host/hostname/time/timestamp`（`:2012-2026`）；`empId` 未配置时回退 `"EMP-" + (|hash|%90000+10000)`（`:2009`）；`\n` 转义支持多行（`:2030`）。
- 默认参数：透明度 22（`:366`）、字号 13（`:367`）、字体 Microsoft YaHei（`:368`）、颜色 RGB(120,130,145)（`:370-372`）、spacingX 380 / spacingY 240（`:373`、`:379`）、倾斜角 -22°（`:380`）、平铺起点 (-100, 40)（`:375-376`）、自适应强度 80（`:378`）。
- 字体回退链：偏好 → Microsoft YaHei → 微软雅黑 → SimHei → 黑体 → SimSun → 宋体 → GenericSansSerif（`ResolveFontFamily`，`:471-501`，修复 XP 无雅黑时中文变方框）。
- **右上角标语模块**（v2.9，与水印相互独立、平铺水印在标语区让位，`:382-383`）：默认开、文案"泄露必究，拍照留痕"、字号 17、暗红 RGB(178,34,34)、右边距 40/上边距 14（`:384-389`）；`badge_pos_x/y` 以千分之一屏宽/高表达位置，-1 保持旧版右上角（`:390-392`）；底纹透明度 80、文字透明度 235、底纹色 -1=按屏幕亮度自动反差（`:393-395`）。

### 2.5 平铺 / 倾斜 / 透明度 / 自适应反差
- **周期位图 + TextureBrush 一次平铺**（FIX-B B-1）：把 `spacingX × 2*spacingY` 的一个周期渲染一次（两行：行 0 偏移 0，行 1 偏移 `spacingX/2`、y 偏移 `spacingY`，`:2430-2431`），`TextureBrush(WrapMode.Tile)` 轴对齐 1:1 填充整屏（`:2082-2089`），42 块矢量绘制降为 1 次周期渲染+1 次填充；环绕副本按文字实际包围盒计算（`:2439-2468`）。
- 周期位图像素上限 `MaxPeriodPixels=4,000,000`（≈16MB，`:434`），超限回退逐块矢量绘制 `DrawWatermarkTilesByVector`（`:2531-2587`）；非自适应模式也走矢量回退（`:2345`）。≤13px 字号 3 倍超采样（`:2349-2350`）。
- 自适应墨色 `ComputeAdaptiveInk`（`:2299-2320`）：深色屏（中位亮度<128）用亮墨 (240,246,255)，浅色屏用深墨 (52,62,84)；极深屏（<64）强制强度≥92 并用更白目标色 (248,251,255)；品牌色与反差目标色按 `adaptiveStrength`（0~100，80=旧版 4:1 混合）混合。
- 单块绘制 `DrawWatermarkStamp`（`:2507-2525`）：自适应模式=深色描边(8,12,20)+浅色描边(250,252,255)+填充三层（`:2423-2427`），描边宽度 `max(1.2, fontSize/9)`，描边透明度 `max(35, opacity*60%)`（`:2360-2361`）。
- 标语区让位：矢量路径整块跳过（`:2570-2574`），周期路径用 `ClearSkippedWatermarkTiles`（SourceCopy 清透明，`:2593-2624`）+ `RepairLeftEdgeTiles`（左缘残影修复，`:2632-2718`）保证与旧实现逐像素一致。
- 平铺起点归一化 `NormalizedTileStart`（v3.0.2，`:2328-2334`）：把任意 tileOffset 归一到 `(-spacing, 0]`，两条渲染路径视觉一致。

### 2.6 核心渲染管线与刷新频率
- `RedrawLayeredWatermark`（`:1996-2214`）：构建文本 → **渲染签名短路**（`BuildRenderSignature`，`:2035-2041`、`:2248-2266`——含 `{time}` 模板时签名含秒级时间，仅秒变化才重绘）→ 复用全屏 32bpp ARGB 帧缓冲（`EnsureFrameBitmap`，`:2228-2245`，尺寸变化才重建）→ 平铺水印 + 标语 → `UpdateLayeredWindow(ULW_ALPHA, AC_SRC_OVER, SourceConstantAlpha=255)` 硬件合成（`:2167-2173`）；ULW 成功才记录签名（`:2194-2196`），失败清空签名下个 tick 重试（`:2212`）。
- `SafeRedrawLayeredWatermark`（`:1970-1980`）异常兜底：单帧失败只限流写日志（1 次/5 分钟，`:1373-1383`）保持上一帧，绝不把水印打挂。
- 有效刷新频率：1 秒一次 Tick，但签名不变时整帧短路；含 `{time}` 时实际每秒重绘一次。
- 背景亮度采样（`:1902-1964`）：一次 `StretchBlt` 把整屏缩到 128×72（HALFTONE），`LockBits` 批量读 40 个采样点取中位亮度（替代旧版逐点 `GetPixel`），只在需要自动配色/自动底色时执行（`:1891-1895`）。
- 工作集回收（v2.25）：`SetProcessWorkingSetSize` 仅在 ≥60s 间隔且工作集超过 `60MB + 帧缓冲大小` 时经线程池执行（`:114-159`、`:2202`），避免 Win7 机械盘换页卡顿。

---

## 3. 防截屏与截图拦截

**分工**：Overlay 只负责**硬件级 WDA 防捕获**；键盘钩子（PrtSc/Win+Shift+S）、剪贴板监控（微信/QQ 等第三方截图兜底）与取证加密全部在 Guard 进程（本报告仅锚定归属，详情属 Guard 专家域）。

### 3.1 Overlay：WDA_MONITOR 硬件防截屏（`EnforceScreenshotPolicy`，`:1423-1531`）
- 四级策略：`block`（叠加层受 `WDA_MONITOR` 保护，任何 GDI/DXGI 捕获输出纯黑）、`audit`（放行+水印+事件上报）、`watermark`（放行但强制自带水印）、`allow`（完全放开，仅保留显示）（注释 `:1416-1422`）。
- 调用点：`SetWindowDisplayAffinity(this.Handle, WDA_MONITOR or 0)`（`:1490`；常量 `WDA_MONITOR=1` 于 `:55`）。
- 状态机去重（FIX-B B-3）：`_wdaAppliedPolicy`（""/block/none）——只有期望态≠已应用态且退避到期才调 API；失败 30s 退避重试（`:1484-1527`）。
- **block→audit 清除失败的 10 分钟重启闸门**（FIX OVL-02）：先原地清 WDA，清不掉才允许 `Environment.Exit(0)` 换干净窗口，且必须能写入 `audit\wda_restart.marker` 闸门文件（10 分钟最多重启一次，`:1441-1482`），根除"策略口径不一致时每 3~4 秒自杀"的无限重启循环。
- **实效性上报**：WDA 失败时 `_wdaEffective=false` 写日志并随心跳上报（`:1494-1510`、`:1150-1155`），服务端可看出"block 未真正生效"。
- 每秒兜底校准（`:616-619`）：首次策略可能早于句柄创建，幂等巡检修复"切到 audit 仍黑屏"。

### 3.2 Guard：键盘钩子与剪贴板监控（归属锚定）
- 低级键盘钩子 `WH_KEYBOARD_LL`（`WatermarkGuard.cs:41`），拦截 `VK_SNAPSHOT(0x2C)` 即 PrtSc 与 Win+Shift+S（`WatermarkGuard.cs:44`、`:454-459`）。
- 不经过 PrtSc 的第三方截图（微信 Alt+A、企业微信等）经剪贴板位图兜底（`WatermarkGuard.cs:522`），并交给 `ScreenVault.CaptureClipboard` 取证（见第 4 节）。

---

## 4. ScreenVault（截图取证保险库，编译进 WatermarkGuard.exe）

### 4.1 文件格式与加密（`:20-23`、`Encrypt` `:285-316`）
- 密文格式 `.ngs`：`[0..4]` ASCII magic `"NGSV1"`（`:56`）+ `[5..20]` 16 字节随机 IV（每文件独立，`aes.GenerateIV()` `:305`）+ `[21..]` 密文。
- 加密链：PNG 编码 → **GZip 压缩**（注释称通常压至 20%~40%，`:287-296`）→ **AES-256-CBC**（`RijndaelManaged`：KeySize 256、BlockSize 128、CBC、PKCS7，`:298-306`）。明文图像绝不落盘。
- **密钥派生** `VaultKey`（`:276-283`）：`SHA256( UninstallKeyHash + "|NetGuardScreenVault|v1" )`——与策略 HMAC 同源，由构建期固化的卸载密码哈希派生；同一构建产出的 Guard.exe 即可解密（无密钥管理）。
- 解密 `DecryptFile`（`:319-359`）：校验 magic → 取 IV → AES-CBC 解密 → GZip 解压 → 返回 PNG 字节与明文 SHA256。

### 4.2 采集与落盘
- 采集入口 `CaptureClipboard`（`:145-174`）：必须运行在 STA 线程（OLE 剪贴板要求），`Clipboard.GetImage()` 最多重试 3 次（每次间隔 40ms，`:176-188`）；取图即返回，编码/加密/写盘交后台线程（block 策略下调用方随即清空剪贴板，取证与防泄密两不误）。
- 队列上限 `MaxQueued=4`（v2.25，`:63`）：每个任务持有一张整屏位图（1080p≈9MB、4K≈33MB），超出丢最旧并释放位图（`:156-169`）。
- 后台线程 `VaultLoop`（`:192-209`）：`AutoResetEvent` 15s 等待 + 循环清队列，`ProcessJob` 全包 try/catch。
- `ProcessJob`（`:211-262`）：PNG 编码 → SHA256 → **30 秒同图去重**（`:232-239`）→ `shotId = "NG_" + yyyyMMdd_HHmmss + "_" + 2 字节随机 hex`（`:242`）→ 落盘目录 `<暂存>\yyyy\MM\dd\`（`:243`、`:248-253`）。
- 上报路径 `relPath = "Vault\yyyy\MM\dd\NG_....ngs"`（确定性映射，`:247`）：文件先落暂存，SYSTEM 服务 3 秒内搬入保管库同名同结构位置，管理员按此路径取证命中。
- 随机数 `RandomBytes`（`:512-519`）：`RNGCryptoServiceProvider`（.NET 3.5 未实现 IDisposable，不用 using），失败回退 `Random`。

### 4.3 元数据上报（`:50-53`、`Notify` `:264-272`）
- `OnShotStored` 委托 → Guard 既有审计通道上报 `shotId / relPath / sizeBytes / sha256Hex / source / error`——服务端只存元数据，**绝不传输图像本身**。

### 4.4 磁盘配额与保留（`PruneIfDue`，`:433-501`）
- 默认 `MaxMb=512`（策略键 `shot_vault_max_mb`，50~10240 可调，`:45`）、`RetainDays=90`（`shot_vault_days`，0=只按容量，`:48`）。
- 触发条件：距上次 ≥5 分钟且新增 ≥100 文件（`:437`）。先删超期文件，再按容量排序删除——路径 `yyyy\MM\dd\NG_yyyyMMdd_HHmmss` 定宽，**字典序即时间序，从最旧删起**（`:464-465`）；最后清理空日期目录（`:477-498`）。
- 只清理暂存目录；保管库清理归服务端。

### 4.5 管理员导出（`:363-429`）
- `WatermarkGuard.exe /exportshot <file.ngs> <out.png>`、`/exportshots <srcDir> <outDir>`；输出改 `.png` 扩展名（v2.18），逐张打印 SHA256 供篡改比对。保管库为 SYSTEM 独占，需管理员身份运行。

---

## 5. 与服务端通信

### 5.1 通道架构（v2.26 起）
- **Overlay 无 TCP 长连**：v2.26 明确取消 TCP 长连（5000 台阻塞长连会占满服务端线程池、且服务端首包全网默认配置会冲掉定向策略，注释 `:586-588`）。全部通信为 **HTTP POST 心跳-应答拉取模型**。
- `TcpPort=8889` 仅存在于 `ConfigBaked.cs:7` 烘焙常量；grep 全仓证实客户端无 TCP 8889 连接代码——唯一引用是 `WatermarkGuard.cs:1148` 的注释与 `WatermarkServer.cs:65`（服务端 TCP 引擎）。Guard 实际走的也是 HTTP 轮询 `/api/policy`（`WatermarkGuard.cs:1158-1189`）。
- 编译产物对照：Overlay 只编入 `WatermarkOverlay.cs + ConfigBaked.cs`（`build_all.bat:321`），不使用 `StoragePaths.cs`。

### 5.2 心跳（`AsyncSyncWithServer`，`:1120-1189`）
- URL：`POST http://{ServerIp}:{ServerPort}/api/clients/heartbeat`（`:1133`）；`Timeout=2000`、`ReadWriteTimeout=3000`、`Proxy=null`（强制内网直连，防 IE 代理/WPAD）、`KeepAlive=false`（`:1137-1142`）。
- 请求体（`:1151-1155`）：`deviceId=hostname=MachineName`、`ip/mac`、`username`、`status=online`、`os/osVersion`、`agentVersion="3.0"`、`appliedRev/appliedHash`（策略达标率回报）、`screenshotPolicy`、可选 `tamperEvent`（guard-respawn）、`wdaEffective`。
- 响应：非 2xx 视为失败（`:1166-1168`）；2xx 后 `ParseServerConfigResponse` + `FlushAuditQueue`（`:1170-1171`）。

### 5.3 重连与离线行为（退避）
- 在途互斥 `_hbInFlight`（上一发未回本轮直接跳过，`:1126`）；失败指数退避 **5s→300s**（`_hbBackoffSec` 翻倍封顶 300，`:1180-1181`），成功复位（`:1174-1175`）。
- 离线不影响本地水印守护（注释 `:1179`）；策略持久层在本地 HKLM（见第 6 节），断网重启后保持最后策略。

### 5.4 注册 / 命令接收
- 无独立注册接口：心跳即注册（服务端按 deviceId/hostname 建终端记录）。
- 命令接收 = 心跳应答携带策略（拉模型）；无其他命令通道。

### 5.5 审计事件上报（`FlushAuditQueue`，`:1708-1879`）
- URL：`POST /api/audit/events`（`:1682`），Timeout 5000/ReadWriteTimeout 3000、直连（`:1683-1690`）。
- 分段机制（FIX OVL-06）：目录 `<exe>\audit\`，段文件 `audit_queue.<ticks>.<seq>.jsonl` 由 Guard 唯一写入，`audit_queue.jsonl` 视为最旧 legacy 段（`:1534-1537`）；Overlay 是唯一上传者。
- 单轮最多 3 段 / 合计 ≤512KB / ≤1000 事件（`:1719-1720`、`:1788`）；HTTP 2xx 才删段，且**删除前复核大小/mtime 未变**（`TryRemoveAuditSegmentIfUnchanged`，`:1633-1637`、`:1800-1801`），Guard 刚追加的事件绝不丢；失败停止本轮并 5s→300s 退避（`:1794-1796`）；超大段分片上传+就地回写剩余行（`:1647-1677`、`:1814-1875`）；legacy 段等文件静默 30s 再处理（`:1818-1823`）。

---

## 6. 策略应用

### 6.1 策略来源优先级（`LoadServerConfig`，`:849-881`）
1. **构建期固化参数**（`ApplyBakedConfig`，`:1085-1093`）：`ServerIp/ServerPort` 最低基线。
2. **HKLM 注册表策略缓存**（最高优先可信源）：`ApplyHklmPolicyCache`（`:971-986`）读 `HKLM\SOFTWARE\NetGuard\PolicyCache`（SYSTEM 服务写入、普通用户只读，`:931-945`）。
3. **心跳应答**：`ParseServerConfigResponse`（`:1196-1357`），变更后触发 `CheckHklmPolicyUpdate` 即时应用注册表最新副本（`:1351-1354`、`:917-928`）。
- 旧策略文件彻底退役：启动即删除遗留 `policy_cache.txt` / `server_config.txt`（`:869-878`）。

### 6.2 防篡改（HMAC-SHA256）
- 密钥：`SHA256(UninstallKeyHash + "|NetGuardPolicyCache|v2.16")`（`PolicyHmacKey`，`:886-891`），编译进 exe，员工不可见。
- 校验：策略文本末行必须 `#hmac=64位hex`（对其余全文的 HMAC，`IsPolicyTextTrusted`，`:951-965`）；无签名/验签失败一律不应用——文件被删/被改均无法绕过（HKLM 普通用户只读，`:966-969`）。
- SYSTEM 服务每 30 秒把最新服务端策略写入 HKLM，Overlay 心跳时检测值变化并验签应用（延迟 ≤ 心跳间隔+30s，注释 `:913-916`）。

### 6.3 策略键全集（`ApplyPolicyKeyValueLines`，`:991-1080`）
- 水印：`opacity(1-255)`、`font_size(8-60)`、`font_family`、`is_bold`、`template`、`dept`、`emp_id`、`color_rgb`、`spacing_x(60-2000)`、`spacing_y(40-2000)`、`angle(-90~90)`、`tile_offset_x/y(±2000)`、`adaptive_strength(0-100)`、`adaptive_color`、`watermark_enabled`。
- 标语：`badge_enabled/text/font_size/color/margin_right(0-800)/margin_top(0-400)/pos_x/pos_y(0-1000)/bg_alpha/text_alpha/bg_color`。
- 管控：`policy_rev`、`policy_hash`、`screenshot_policy`（block/audit/watermark/allow）、旧版 `anti_capture` 映射（`:1072-1076`）。
- 服务端 JSON 字段经 `MiniJson`（`:2802-2912`）稳健提取（旧 IndexOf 裸解析是"策略永远默认值"的直接根因，注释 `:1191-1194`），数字/布尔/字符串/转义全支持。
- `screenshot_policy` 变更立即 `BeginInvoke(EnforceScreenshotPolicy)`（`:1220`）。
- 注意：`watermark_enabled=false` 只关平铺水印，标语独立不受影响（`:382-383`）。

---

## 7. 本地文件布局（StoragePaths.cs）

`NgStorage`（编译进 Guard/Service，Overlay 未使用，见 5.1）。

| 成员 | 路径 | 用途 | 锚点 |
|---|---|---|---|
| `RegistryKeyPath` | `HKLM\SOFTWARE\NetGuard` | 安装根/策略/卸载密钥注册表键 | `:23` |
| `InstallRoot()` | 解析优先级：`NG_INSTALL_ROOT` 环境变量 → `HKLM\SOFTWARE\NetGuard\InstallPath`（安装器写入）→ 当前 exe 目录 | 安装根 | `:25-44` |
| `DataRoot()` | `<install>\data` | 数据根 | `:46` |
| `StagingDir()` | `<install>\data\screens` | 截图加密暂存区 | `:47` |
| `VaultDir()` | `<install>\data\Vault` | 受保护保管库（SYSTEM 独占 ACL） | `:48` |
| `LogDir()` | `<install>\data\logs` | 服务日志 | `:49` |
| `BackupDir()` | `<install>\backup` | 自愈备份 | `:50` |
| `LegacyVaultDir()` | `%ProgramData%\NetGuard\Vault` | 旧版保管库（升级迁移源） | `:52-60` |
| `LegacyStagingDir()` | `<exe 目录>\screens` | 旧版暂存 | `:62-66` |
| `LegacyServiceLog()` | `%ProgramData%\NetGuard\service_log.txt` | 旧版服务日志 | `:68-76` |

设计动机（`:1-14`）：截图/保管库/日志统一下沉到"安装目录\data"，安装器优先把安装目录放 D: 等非系统盘，随安装目录离开 C:。

**Overlay 自身实际使用的路径**（均基于 `AppDomain.CurrentDomain.BaseDirectory`，不经过 NgStorage）：
- 审计队列 `audit\audit_queue.jsonl`（`:856-860`）；日志 `audit\overlay_error.log` 等（`LogPath`，`:3053-3064`、`AppendAuditLog` `:1361-1371`）；WDA 闸门 `audit\wda_restart.marker`（`:1385-1414`）；策略变更日志 `audit\overlay_policy.log`（`:1433-1436`）。主目录收紧为"用户只读"以防 exe 被替换，audit 子目录由 install.cmd 授权 Users 可写（注释 `:853`、`:3053-3054`）。

---

## 8. 配置烘焙机制（ConfigBaked.cs）

### 8.1 字段（`ConfigBaked.cs:5-14`，AUTO-GENERATED，勿手改）
`ServerIp`（字符串，可为 IP 或主机名）、`ServerPort=8888`（HTTP）、`TcpPort=8889`（TCP 广播口，客户端当前未用）、`UninstallKeyHash`（卸载密码的 MD5）、`OverlayExe/GuardExe/ServiceExe`、`OverlayProc/GuardProc`（进程名，支持改名部署）、`ServiceName`。

### 8.2 构建时注入（build_all.bat）
- **Step 0**（`:106-198`）：交互或环境变量输入 `NG_SERVER_IP / NG_SERVER_PORT / NG_TCP_PORT / NG_UNINSTALL_PWD`（默认密码 666888，`:196-197`）。**发布凭据门禁**（FIX BLD-02，`:118-179`）：空地址一律拒绝 exit 2；回环地址（127.*/localhost/::1）默认拒绝，必须显式 `NG_ALLOW_LOOPBACK=1` 放行（仅限本机开发并打印 WARN）；IP 字符白名单（字母/数字/点/连字符/冒号/下划线，`:137-151`）。
- **Step 0b**（`:201-224`）：卸载密码写临时文件后 `certutil -hashfile ... MD5` 取哈希（首字符十六进制+整行恰 32 位双重锚定，v2.17 修复旧版 findstr 误取 "CertUtil:" 行的问题）；certutil 全失败时回退内置常量 `4785507d686d918efb022c81796ea945`。
- **Step 0d**（`:227-241`）：进程/服务改名加固（`NG_OVERLAY/NG_GUARD/NG_SERVICE/NG_SVCNAME` 环境变量），三组件与部署脚本共用同一命名源，永不不一致。
- **Step 0c**（`:242-260`）：用 `echo` 逐行生成 `ConfigBaked.cs`。
- **编译线**：Overlay=`WatermarkOverlay.cs + ConfigBaked.cs`（`:321`）；Guard=`+ ScreenVault.cs + StoragePaths.cs + ConfigBaked.cs`（`:344`）；Service=`WatermarkService.cs + StoragePaths.cs + ConfigBaked.cs`（`:365`）；服务端同样编入 ConfigBaked.cs（`:386`）。全部 `/codepage:65001 /target:... /optimize+ /platform:x86`，并生成双保险 `.config`（CLR 2.0 优先、4.0 回退 + `legacyUnhandledExceptionPolicy`，`:331-340`）。
- 另有 `_version.cmd`（含 `NG_UNINSTALL_HASH`，供 uninstall.cmd 本地校验密码，`:449-454`）与 `_names.cmd`（改名部署时生成，`:456-469`）。

---

## 9. 防御措施汇总

| 类别 | 手段 | 锚点 |
|---|---|---|
| 防关闭 | 单实例互斥 + 合法进程全路径校验（同名空壳/互斥占位无法骗过） | `:2948-3004` |
| 防关闭 | UI 卡死 4.2s 主动退出，由 Guard/Service 2s 内复活（比 Windows 5s"未响应"判定更快） | `:269-277`、`:459-460` |
| 防关闭 | WER/ThreadException/UnhandledException 全部静默写日志，全程无弹窗 | `:332-341`、`:2983`、`:3009-3034` |
| 防关闭 | 反向看门狗：Overlay 每 2s 拉起被杀的 Guard（按路径校验） | `:786-843` |
| 防遮挡 | 300ms+1000ms 双置顶巡检；WM_WINDOWPOSCHANGING 强制 HWND_TOPMOST；Win+D 最小化即还原 | `:609-634`、`:701-715`、`:732-752` |
| 防遮挡 | WS_EX_TRANSPARENT 点击穿透、WS_EX_TOOLWINDOW 隐藏任务栏/Alt+Tab、WS_EX_NOACTIVATE 不抢焦点 | `:34-38`、`:717-726` |
| 防截屏 | WDA_MONITOR（block 策略下捕获纯黑）+ 实效性心跳上报 + 10 分钟自杀闸门防重启循环 | `:1423-1531` |
| 防卸载 | 卸载密码 MD5 固化进 exe 并自注册 HKLM；uninstall.cmd 本地校验密码 | `:2924-2941`、`build_all.bat:449-454` |
| 防篡改策略 | HKLM 策略缓存 HMAC-SHA256 验签（SYSTEM 写入、用户只读），旧策略文件启动即删 | `:849-881`、`:886-965` |
| 防篡改程序 | 主目录用户只读，日志/队列下沉 audit 子目录 | `:3053-3064` |
| 防取证删除 | 保管库 SYSTEM 独占 ACL（服务搬移后用户不可读/删），暂存文件全密文 | `ScreenVault.cs:102-109` |
| 权限 | 普通用户运行；HKLM 注册卸载密钥需管理员（无权限静默跳过，由 Service 兜底） | `:2930-2940` |

---

## 10. 发现的疑点、潜在 bug 与安全风险

### 10.1 密钥体系（高危）
1. **密钥可从客户端二进制直接提取**：`VaultKey` 与 `PolicyHmacKey` 均由 `BakedConfig.UninstallKeyHash`（明文常量字符串编译进每个客户端 exe）派生（`ScreenVault.cs:276-283`、`WatermarkOverlay.cs:886-891`）。任何持有客户端 exe 的人可用字符串提取+同样的 SHA256 派生公式算出密钥，解密**全部** `.ngs` 取证文件、伪造 HKLM 策略缓存 HMAC。取证保密性完全依赖"员工拿不到自己机器上的 exe"这一假设。
2. **仓库内提交的 ConfigBaked.cs 即默认密码构建**：`ConfigBaked.cs:8` 的 `4785507d686d918efb022c81796ea945` 经本报告实测 = `MD5("666888\r\n")`（`printf '666888\r\n' | md5sum` 输出完全一致，见附录），即 build_all.bat 声明的默认密码 666888 的哈希（`build_all.bat:222`）。当前仓库烘焙值是默认卸载密码，任何拿到该构建的人可卸载/解密/伪造策略。
3. **公网服务器地址入库**：`ConfigBaked.cs:5` 烘焙 `ServerIp=20.8.254.57`（公网 IP，Azure 段），服务端真实地址与默认密码同时泄露在代码仓库中。

### 10.2 网络通道
4. **HTTP 明文、无认证、无 TLS**：心跳与审计上传均为裸 HTTP（`WatermarkOverlay.cs:1133`、`:1682`，仅 `Proxy=null`），无 token/签名。内网 MITM 可伪造心跳应答下发 `screenshot_policy=allow` 关闭防截屏（策略解析对任何 2xx 响应体生效，`:1166-1170`）。
5. **服务端 IP 变更需重新烘焙**：`ServerIp` 编译进 exe（`ConfigBaked.cs:5`），无法运行时改指向，域名支持但变更仍需重发客户端包。

### 10.3 代码级疑点
6. **empId 回退不稳定**：`Math.Abs(curUser.GetHashCode() % 90000 + 10000)`（`WatermarkOverlay.cs:2009`）——string.GetHashCode 在 CLR4+ 每进程随机化，.NET 4.x 运行时下同一用户的员工编号每次重启都可能变化（构建目标是 .NET 3.5，但 `.config` 允许 4.0 回退，`build_all.bat:334-335`）。
7. **标语矩形负尺寸风险**：`badgeRect` 若标语比屏幕还宽，`Math.Min(bx, bounds.Width - bw)` 产生负宽（`:2068`），GDI+ 圆角路径/绘制可能异常（实际仅极端配置触发）。
8. **策略应用非事务**：`ParseServerConfigResponse` 整体 try/catch 静默（`:1356`），解析中途异常会留下部分字段已应用、部分未应用的状态；`changed=true` 后的 `CheckHklmPolicyUpdate` 失败同样静默（`:1353`）。
9. **单实例绕过窗口**：互斥被占但 `LegitOverlayRunning()` 因 `MainModule` 跨会话不可读而返回 false 时，允许第二实例运行（`:2994-3004`）——防了"空壳占位导致无水印"，但可能双实例叠加变深（有意的安全/可用性权衡，注释 `:2985-2988`）。
10. **30 秒同图去重丢证据**：`ScreenVault.cs:232-239` 30 秒内同一 SHA256 的图像直接丢弃且回调空 shotId——用户 30 秒内连续两次合法截图（内容恰好相同）只留一份；`_lastSha` 全局共享、跨 source 去重。属有意设计但存在取证缺口。
11. **暂存目录不防删**：`.ngs` 落盘在 `data\screens`（用户可写），用户可删除暂存文件销毁证据（注释自认 `ScreenVault.cs:92-95`）；保护依赖 SYSTEM 服务 3 秒内搬入保管库（`:102-109`），服务未运行时窗口期证据暴露于删除。
12. **WDA 依赖单一窗口 API**：block 策略下依赖 `SetWindowDisplayAffinity`，Windows 11 22H2 起该 API 受系统限制且非 UWP 应用可能失效；代码已有 `wdaEffective` 上报兜底（`:1494-1510`），但 block 失效时仅"告警"，无替代拦截（Guard 键盘钩子仍在）。
13. **Overlay 不使用 NgStorage**：日志/审计队列全部走 exe 目录（`:856-860`、`:3053-3064`），而设计目标是"数据下沉安装目录\data"（`StoragePaths.cs:1-14`）——两套布局并存，安装到 `Program Files` 时依赖 install.cmd 对 audit 目录的 ACL 授权，权限异常时日志静默丢失（`AppendAuditLog` 全 catch 空，`:1361-1371`）。
14. **心跳 JSON 手工拼装**：`string.Format` 拼 JSON（`:1151-1155`），`JsonEsc` 只处理反斜杠/引号/CR/LF，`_screenshotPolicy` 等受限字段尚安全，但模板扩展新字段时易引入注入/格式破坏（对照 `MiniJson` 只读解析，写入侧无等价防护）。

---

## 附录：本次分析执行的校验

| 校验 | 命令 | 结果 |
|---|---|---|
| 文件定位 | `find G:/01_project/NetGuard-v2.25-opt -maxdepth 4 -name ...` | 4 个必读文件均在项目根目录 |
| 行数核对 | `wc -l *.cs` | WatermarkOverlay.cs=3067、ScreenVault.cs=521、ConfigBaked.cs=15、StoragePaths.cs=86（与任务描述一致） |
| TCP 8889 客户端归属 | `grep -n "8889\|TcpPort" *.cs` | 仅 `ConfigBaked.cs:7`、`WatermarkGuard.cs:1148`（注释）、`WatermarkServer.cs:65`；Overlay 无 TCP 连接代码 |
| 钩子归属 | `grep -n "PrintScreen\|VK_SNAPSHOT\|WH_KEYBOARD" *.cs` | 仅 `WatermarkGuard.cs:41/44/454-459`，Overlay 无键盘钩子 |
| 默认密码哈希验证 | `printf '666888\r\n' \| md5sum` | `4785507d686d918efb022c81796ea945` —— 与 `ConfigBaked.cs:8` 完全一致，证实仓库烘焙的是默认密码 |
| 对照验证 | `printf '666888' \| md5sum` | `75e266f182b4fa3625d4a4f4f779af54`（不含 CRLF 时不同，说明哈希对象是 `666888\r\n`，与批处理 `echo` 行为一致） |

**未执行**：编译（`build_all.bat`）与运行时行为验证——本任务为静态通读基线，产物未构建；`release\client` 与 `release\server` 目录为既有产物，未重新编译。
