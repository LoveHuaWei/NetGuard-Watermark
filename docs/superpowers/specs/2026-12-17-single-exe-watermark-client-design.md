# 单 exe 水印客户端设计（Windows 线架构简化）

- 日期：2026-12-17
- 决策来源：内网部署实测（Win7 RTM VM 全链路通过）后，用户裁定：三进程互锁防杀体系不再需要（内网用户无管理员权限），收敛为**一个 exe**；随后用户追问"任务管理器隐藏/写进服务"，选定 **方案 A：单文件双角色**。分支 `claude/single-exe-watermark`（自 79b9efc）。
- 前置事实：现有 Service 已具备"巡检 + relaunch"监督逻辑（`WatermarkService.cs:2674` 诊断注释），Overlay/Guard 由 install.cmd 直接 `start` 或服务 relaunch 拉起；本设计把这一机制正式化并删除 Guard。

## 1. 意图与背景

内网终端用户没有管理员权限，三进程互相看护（Service/Overlay/Guard）的防杀体系失去意义，反而带来复杂度：Guard 与 Service 功能重叠（都含 ScreenVault），安装/卸载/签名/交付清单都要维护三个 exe。目标：**一个 exe 文件、两种运行形态**——服务形态开机自启并监督，会话形态画水印；用户在任务管理器里"看得见、杀不净"（杀会话子进程→服务秒级重启；动服务→无权限），防护强度不降反升。

## 2. 目标 / 非目标 / 反目标

**目标**
- G1 单 exe 文件：服务模式 + 会话模式合一；`WatermarkService.exe`、`WatermarkOverlay.exe`、`WatermarkGuard.exe` 三件合并为一（新名 `WatermarkClient.exe`，服务名 `NetGuardWatermarkService` 不变）。
- G2 开机自启：服务（SYSTEM，`sc` type=auto），真实开机自启，不再依赖 HKLM Run 登录触发。
- G3 每登录会话一个画图子进程：服务监听 WTS 会话事件（登录/重连/注销），以登录用户 token（WTSQueryUserToken + CreateProcessAsUser）拉起会话子进程；子进程被杀/退出 → 服务巡检秒级重启；多会话（快速用户切换）每会话一个。
- G4 功能全保留：画水印（Overlay 现有绘制）、服务端策略 Watch（Service 现有轮询→policy.cache→子进程读取）、截图取证/保管库（现 Guard 的剪贴板触发+采集落 Vault，随会话子进程保留——剪贴板与桌面属用户会话，采集必须在会话侧）、`--version`/诊断口。
- G6 策略离线持久化（用户 2026-12-17 追加，钉死语义）：与服务端握手拿到策略后**持久化本地**（现有 policy.cache 机制原样保留）；此后**再次启动、中途断网、重启后暂时无法联网**等任何场景，画图所用水印策略 = **最后一次成功保存的策略**；仅当本地从未保存过任何策略时才回退内置基线。此为现有 WatchV1 缓存优先语义，重构唯一义务是**原样保留、不破坏**，并新增测试钉死"服务写缓存→（模拟）服务不可达→会话子进程仍读到上次策略"的跨模式路径。
- G5 交付形态保留：管理员单文件推送（`NetGuardClientSetup.exe /silent`，内嵌清单自动适配新文件集）、整包文件夹分发、install.cmd 静默/交互、Authenticode 签名管线。

**非目标**
- 不改银河麒麟交付线（client-dotnet/ 与 Kylin 交付物零接触）。
- 不改服务端协议与服务端。
- 不做进程隐藏/反任务管理器（正规手段不存在，rootkit 手法是产品反目标）。
- 不重写 NetGuardSetup 可视化向导（构建目录保留、标准包不含的现状不变）；其测试同步适配新文件集。

**反目标（出现即失败）**
- 子进程死亡时安装器仍报成功而不留诊断（现有诚实门语义不得削弱：外层只认本次新增日志尾的 `[RESULT] SUCCESS rc=0`）。
- 服务监督引入的静默失败（拉起失败必须有日志与后续重试）。
- 三个 exe 删掉任意一个后，旧安装残留（服务/HKLM Run/计划任务/WER 排除）清理不干净。

## 3. 约束

- .NET 3.5 csc 构建线不变（XP SP3/Win7/Win10-11 兼容矩阵不变）；构建机离线，绝不联网。
- GBK/CRLF 纪律：install/uninstall 等模板文件保持原编码行尾约定。
- 签名管线不变：sign_all.cmd 目标列表更新（净 -1 exe）；顺序保持（签内层→bundle→签外层→verify）。
- 单文件推送 bundle 的固定清单（现 11 文件）随文件集变化重定义，builder 与测试同步。
- 不动：EvidenceCrypto.cs、ScreenVault.cs 密文格式、WatchV1 协议、服务端、console、银河麒麟线。
- 卸载密码门保留（正式 uninstall.cmd 不动；`uninstall_nopwd.cmd` 为运维侧临时工具，不入交付物）。

## 4. 方案对比

- **A. 单文件双角色（选定）**：`--service` 模式（SYSTEM：开机自启、策略 Watch、取证上传、会话监督与重启）+ 默认/`--session` 模式（用户会话：画水印 + 剪贴板取证采集）。Guard exe 删除，其看护职责由服务监督吸收、取证职责随会话子进程保留。代价：入口改造 + 安装/交付清单重定义；收益：一个文件、真实开机自启、防杀强度高于旧三进程（用户杀会话子进程无效，动服务无权限）。
- B. 纯用户态单 exe（HKLM Run 登录自启、无服务）：被"写进服务"需求否决——用户可无权限杀进程且无监督兜底。
- C. 进程隐藏（任务管理器不可见）：rootkit 手法，杀软高危、产品反目标，放弃。

## 5. 架构

```
WatermarkClient.exe（单文件，双模式，由构建合并 Overlay+Service 源）
  --service（SYSTEM 服务，sc 注册，开机自启）
     ├─ 策略 Watch 轮询（现有 WatermarkService.WatchV1 逻辑原样）
     ├─ 取证保管库上传（现有 Service 侧职责原样）
     └─ 会话监督（新，吸收 Guard 的看护职责）
          ├─ WTS 会话通知（登录/注销/重连）+ 周期巡检
          ├─ 为每个活动交互会话以该用户 token 拉起  WatermarkClient.exe --session
          └─ 子进程退出（被杀/崩溃）且会话仍活动 → 重新拉起（延迟退避，日志 relaunch 记录）
  无参 / --session（用户会话，普通用户身份）
     ├─ 画水印（现有 Overlay 绘制逻辑原样：GDI 平铺、策略缓存读取、多屏）
     └─ 截图取证采集（现有 Guard 的剪贴板触发→ScreenVault 落库逻辑原样）
```

- 单实例 Mutex：会话内 `Local\NetGuard_Watermark_Client_Session_<SessionId>`（防同会话双开）；服务模式互斥由 SCM 保证。
- install.cmd：[6/7] 起改为仅 `sc start`（非静默的人机确认段不再直接 `start` Overlay/Guard——服务会在会话里拉起）；删除 HKLM Run 注册段与 `NetGuardWatermarkBoot` 计划任务段（服务 type=auto 即开机自启）；`_version.cmd`/`_names.cmd` 相应更新。
- uninstall.cmd：清理清单从三 exe 收敛为单 exe（服务名不变），其余逐行保留（密码门原样）。
- 交付：`build_all.bat` 的 csc 从 5 条减到 4 条（合并 Overlay 进 Client、删除 Guard 编译）；`build_singlefile_installer.cmd` 的固定 11 文件清单按新文件集重定义；`sign_all.cmd` 目标列表更新；`SingleFileInstaller.cs/Manifest` 与其 1071 行测试同步；SetupWizardTests/WatchV1/渲染测试随入口合并适配。
- 文档：README 与使用手册的"分发方式"节重写为单 exe 双角色口径。
- **全新子目录（用户 2026-12-17 要求）**：新客户端整体落在仓库根新子目录 `client/`——专属源码（WatermarkClient.cs 合并体）、构建脚本、测试入口、发布产物全部自包含于此；与旧线共享的基础源（WatchV1Protocol、PolicyCacheV1、IdentityV1、StoragePaths、EvidenceCrypto、ScreenVault）仍在仓库根由构建清单显式引用（不复制，防分叉）。旧三 exe 的根目录源在合并完成后删除，根目录只余服务端/共享库/console/麒麟线。用户拷贝测试/部署时以 `client/` 子目录（或其产物）为单位，不再携带全仓。

## 6. 留给实现者的开放点

- 子进程 relaunch 的退避节律与日志措辞（复用服务现有巡检节拍）。
- 多会话（快速用户切换）下每会话 Mutex 与 token 获取的细节（WTSQueryUserToken 对控制台会话）。
- Overlay 单实例 Mutex 由 `Local\NetGuard_Watermark_Overlay` 改为按会话命名后的兼容处理（旧安装残留实例并存时的行为）。
- 现 Guard 内"独立看护线程 + MessagePump 看护"哪些线程模型值得随会话子进程保留（按现有代码择要迁移，不做新增）。

## 7. 诚实边界（not_run）

- 所有真机项沿用口径：会话切换/注销重连/多会话/杀进程重启时延/XP SP3 兼容/杀软共存，以实施后在 Win7 VM 与实机的验收为准；本设计不宣称任何现场行为，仅承诺测试套件所证明的托管逻辑。
- 设计不含任何隐藏进程/反检测手段（用户在任务管理器中可见，属有意决策）。

## 8. 已裁决事项

1. 方案 A 单文件双角色——用户拍板（2026-12-17）。
2. 功能全保留（策略 Watch + 截图取证），Guard 删除——用户拍板。
3. 任务管理器隐藏不做（rootkit 手法与产品反目标冲突），以"看得见、杀不净"替代——设计裁定。
4. "开机自启"=服务 SYSTEM 自启；画图按登录会话拉起——Windows 会话模型约束，非选项。

## 9. Builder check 裁决（2026-12-17，实施者视角复核 3 问）

5. **用户模式（HKCU）安装路径删除**：部署现实是"管理员推送唯一路径 + 终端用户无管理员权限"（用户原话），HKCU-Run 用户模式安装（install.cmd:744-862）与向导的 UAC-拒绝回退（SetupWizard.cs:733-754）随之移除；安装需要提权，UAC 拒绝 → 明确失败提示而非降级安装；遇存量用户模式安装时，安装器检测并以提示引导先卸载旧用户安装（不自动迁移）。判错代价：保留双拓扑会让单 exe 监督语义出现无人监督的孤儿安装。
6. **升级矩阵**：升级目标 = 默认名管理员安装（现场部署形态）；改名构建维持"仅文件夹包支持、bundle 不支持"现状；失败回滚沿用现有备份机制恢复先前完整可用状态（文件夹级备份含旧三件套与新单 exe 两代形态），旧服务残留清理进卸载/安装迁移逻辑。判错代价：升级失败后旧水印不可恢复。
7. **console 文案性更新放行**：`console/index.html` 中指向 `WatermarkGuard.exe` 的管理员解密命令文案（:6393/:6657-6658）与三进程拓扑描述（:1417-1419）改为 `WatermarkClient.exe`/单 exe 口径——仅文案与对应前端测试，服务端行为与协议零改动（原"不改 console"约束限定为"不改服务端行为"，文案勘误属此范围外例外）。判错代价：控制台指引指向已删除的 exe。
