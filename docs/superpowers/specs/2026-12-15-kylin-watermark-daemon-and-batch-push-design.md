# 银河麒麟 V10 水印守护与批量推送设计（阶段 2 推进 + 批推交付）

- 日期：2026-12-15
- 决策来源：用户在方案选择中拍板"先补齐麒麟水印能力，再做推送包"（方案 B）；环境三答——目标机器 **ARM64（飞腾/鲲鹏）**、桌面为 **银河麒麟 V10 2303/2403 桌面版**（UKUI，设计按 X11 优先 + Wayland 探测降级，真机确认）、**有可长期用于验收的真机**。
- 前置规格：`docs/superpowers/specs/2026-11-18-kylin-client-adaptation-design.md`（阶段 0/1 已交付，本设计是其阶段 2 的落地 + 批推交付层）。
- 本文取代"只做批推封装"的旧方向：旧方向被用户否决，原因是装完仍无水印。

## 1. 意图与背景

管理员要能通过终端批量工具把麒麟客户端以 root 推送到全部门麒麟机器，装完后**水印像 Windows 一样出现**。今天 `client-dotnet/` 只有阶段 0/1 无界面核心（`--self-check`/`--version`、机器级策略/凭据存储、logind 身份、Watch v1 网络栈库），没有 X11 水印、没有常驻守护、没有防杀；批推形态也不存在（`kylin/linux-arm64/` 只有 ELF + oneshot 单元两个文件，无任何安装脚本）。可行性工作流终裁确认：批推"能做但只能装上自检核心"，缺的是 (a) 阶段 2 水印守护本体，(b) 一份已审计的 Linux 安装引擎（对应 Windows 的 `install.cmd`）。

本设计分三个里程碑：**M1 水印守护 → M2 证据与如实能力 → M3 批量推送包**。每个里程碑独立 git 合并到本地 master，并附带一份真机验收清单，由用户在其长期验收机上执行闭环。

## 2. 目标 / 非目标 / 反目标

**目标**
- G1 可见水印：麒麟 V10 2303/2403（UKUI/X11，ARM64）桌面上显示服务器策略驱动的平铺水印——置顶、override-redirect、无输入区域、**出现在系统截屏与手机实拍中**（肉眼与拍摄可读性是验收标准，与 Windows 同要求）。
- G2 常驻守护：root systemd 服务（`Type=simple`、`Restart=always`）长跑 Watch v1 循环；断网/开机冷启动沿用本地缓存策略，优先级高于内置基线，失败关闭（语义对齐 Windows 断网基线）；身份随 logind 活动会话切换（换用户→重新解析，撤销/降级/未知→固定基线）。
- G3 普通用户防杀：守护与水印进程均为 root，普通用户无权 SIGKILL；看护线程发现 overlay 消失即重建；诚实边界——root 管理员可移除（与 Windows 管理员对称），不宣称对 root 的防杀。
- G4 如实能力上报：`wdaEffective=false` 保持恒真；心跳与自检上报 `degraded` 及原因（wayland-degraded / display-server-degraded / x11-libs-missing 等）；不宣传 Linux 等效 WDA。
- G5 证据（M2）：剪贴板出现位图（监控非拦截）触发取证截图，镜像 Windows 同名策略键与保留默认；X11 全屏捕获含水印，NGSV1 密文落 root 保管库，`--export-evidence` 输出默认调用者用户可见目录（既有存储要求）；`shot_auto_sync` 上传 `/api/forensic/sync` 服务端可解（零服务端改动）；截图中必含水印（如实依赖 X11 机制），不写"防截屏"。
- G6 批推交付物（M3）：`tar.gz + install.sh`（**唯一**审计过的安装引擎）+ `NetGuardKylinClientSetup.run`（薄外层单文件体验，只做解包→逐文件哈希→调用 install.sh→透传退出码）；root 幂等安装/升级/卸载、payload.sha256 逐文件校验、确定性退出码表、安装成功门要求**新鲜**自检证据；README/使用手册并入推送命令与验收口径。

**非目标**
- 不做剪贴板拦截管控（阶段 3 独立范围；M2 至多做证据级读取监控，拦截不做）。
- 不做 rpm/deb 包（现场确认包族与内网源后可另立项目；本机 Windows 编译机无法构建/验证）。
- 不做 LoongArch/MIPS（能力自检继续显式拒绝）。
- 不改 Windows .NET 3.5 交付线：`templates/install.cmd`、`ConfigBaked.cs`、`SingleFileInstaller.cs`、既有测试与密文格式全部不动；不改服务端协议（服务端零改动是设计目标）。
- 不在交付包内携带 `device.credential`；凭据是安装后另一次 root-only 带外下发步骤（沿用既有约束），安装脚本绝不生成、嵌入或回显凭据。
- 不为"跑通"放宽 `/etc/netguard`、`/var/lib/netguard`、`~/.local/share/netguard` 的属主/权限语义或单元硬化。

**反目标（出现即失败）**
- 用 `Type=simple`/`Restart` 假装一个不存在的能力（既有 oneshot 自检单元契约保持原样）。
- 静默假绿：`systemctl enable` 返回 0 就报成功、内层脚本失败被吞、日志可被伪造、内部 manifest 冒充来源真实性。
- 让 `.run` 外层拥有第二套安装语义（违背 Windows 侧已裁决的"单引擎"原则）。
- 把 not_run 写成已验证；把"已安装"写成"水印/防杀/取证已生效"。

## 3. 约束

- 平台：Kylin V10 SP1 2303/2403、UKUI、X11-first；Wayland 或未知显示服务器一律检测→降级（degraded + 原因），不尝试画。ARM64 only；x64 发布目标可留构建参数但不在验收范围。
- 构建：本 Windows 编译机 + 离线 .NET 8 SDK/NuGet 缓存（`build_client_kylin.bat` 的发现顺序不变），绝不联网下载；产物 linux-arm64 self-contained 单文件；**linux-arm64 ELF 不得在本机执行**，仅静态核验（大小/ELF 头/内容）。共享核心可在 Windows 上以 win-x64 + fake seam 跑单测。
- 行尾与执行位：交付 shell/unit 文件必须 **LF** + 构建期显式 `chmod`/权限声明（本机 `core.autocrlf=true` 是已知陷阱；包内哈希必须以 LF 字节计算）。
- 交付布局：新产物**不得**落进 `client-dotnet/publish/`（2 文件发布契约测试固定）；进入 `kylin/` 与包根，包根 `SHA256SUMS` 条目计数与 DELIVERY_VALIDATION 保持一致。
- 环境擦除：安装/守护启动时清除继承的 `NG_INSTALL_ROOT`/`NG_INSTALL_DEST` 等重定向变量（推送代理环境可能污染机器根）。
- 凭据/存储：`/etc/netguard` root 0600 凭据、`/var/lib/netguard` 数据根、用户暂存目录语义不变；`DOTNET_BUNDLE_EXTRACT_BASE_DIR=/var/lib/netguard/bundle-extract` 继续使用。
- 进程模型：守护与 overlay 以 root 运行；连接用户会话 X display 需读活动会话的 xauth cookie（路径经 logind/会话进程环境解析）；overlay 窗口 XShape 空输入区域，不接收任何用户输入事件。
- 治理：每里程碑 ff-merge 到本地 master（沿用 backup→checkout→ff-merge→apply --3way 流程保 WIP）；无 remote 不 push；commit trailer 按当前规范；子代理分池（Sonnet 池 / fable 池）控 TPM，429 退避换池不重做已完成工作。
- 禁跑 `build_all.bat`；禁临时 PowerShell 加密脚本（杀软历史）；不削弱证据 ACL。

## 4. 方案对比

### 4.1 总路线（用户已拍板）
- ~~A 只做批推封装~~（被否决：装完无水印，不解决问题）。
- **B（选定）**：先补阶段 2 水印守护与证据，再做批推包；三个里程碑。
- C 仅出方案不动代码（被否决：有长期验收机，可以直接做）。

### 4.2 渲染栈（M1 核心，我的裁定）
- **(a) 选定：Xlib 系 P/Invoke**——`libX11.so.6` + `libXext`(XShape) + `libXrandr`(输出/几何/变更事件) + `libXrender`(ARGB 图元) + `libXft`+`libfontconfig`(字体)，DllImport 显式 so 版本，无新增托管依赖。理由：UKUI 桌面必然自带这套库（UKUI 自身构建于其上）；离线构建零新增 NuGet 原生包风险；与项目"最小依赖"风格一致。
- (b) SkiaSharp：渲染质量高，但需在离线 NuGet 缓存中携带 aarch64 原生库并打进包（体积与供应链风险，且未验证缓存可用），不选。
- (c) Cairo/Pango P/Invoke：可行但层更多（glib/gobject 生命周期），Xft 直接贴 X11 语义更薄，不选。
- 文字旋转：XRender Picture transform 矩阵实现 ±45° 平铺旋转；亮度桶（浅/深背景分档）对齐 Windows 语义；无合成器/depth-24 回退路径保留（沿用原阶段 2 规格）。

### 4.3 进程模型（M1 核心，我的裁定）
- **(a) 选定：root 系统守护连会话 display**——守护以 root 常驻，按 logind 活动会话解析 `DISPLAY`/xauth，以 root 身份开 X 连接画 overlay。普通用户杀不掉 root 进程（G3 成立）；换会话/登出/重登由守护统一管理。
- (b) 每会话用户进程：用户可杀自己的进程，G3 不成立，拒绝。
- (c) 用户级 systemd 服务：同 (b) 弱点且无系统级看护，拒绝。
- 风险如实：root 进程连用户 X display 依赖 xauth cookie 可读与 X 服务端访问控制放行；XSECURITY 收紧或会话无 xauth 时→降级上报（不画、报 degraded 原因），真机验收覆盖。

### 4.4 批推形态（M3，沿用工作流终裁）
- (a) rpm/deb：本机不可构建不可验证，仅在客户现场确认包族/内网源/Linux 构建机后另立项目。
- (b) **tar.gz + install.sh（选定，基础层）**：唯一审计安装引擎；复用 Windows 侧已裁决模式（暂存→逐文件哈希→备份逆序回滚→提交后再哈希→fresh 成功门）。
- (c) `.run` 薄外层（同时交付）：`#!/bin/sh` 头 + tar 尾，解包→`sha256sum -c`→调用 install.sh→透传退出码；无第二套安装语义。目标机只需 `/bin/sh`+coreutils+systemctl。

## 5. 架构设计

### 5.1 组件（M1）

单一二进制 `NetGuardKylinClient` 新增 `--daemon` 子命令（`--self-check`/`--version` 保持不变，`--self-check` 增加 display/守护相关能力字段）。

```
client-dotnet/
  KylinClient.X11.cs        # P/Invoke seam: IX11Screen 接口 + LinuxX11Screen 实现 + DllImport
  KylinClient.WatermarkRenderer.cs  # 纯托管平铺几何（间距/角度/透明度/描边/亮度桶），只产出绘制指令，可单测
  KylinClient.Daemon.cs     # --daemon 入口：watch 长循环 + 会话解析 + overlay 生命周期 + 看护
  KylinClient.Evidence.cs   # (M2) XShmGetImage 截图 → EvidenceCrypto → 用户目录
templates/
  netguard-watermark.service   # 新单元：Type=simple Restart=always RestartSec=5
  netguard-kylin-client.service # 既有 oneshot 自检单元：一字不动
```

- **X11 seam**：所有 Xlib 调用走 `IX11Screen` 接口，测试用 FakeX11Screen（对齐既有 fake logind/fake transport 模式）。真实实现封装：XOpenDisplay（`XAUTHORITY` 指向活动会话 cookie）、XRandR 枚举输出与变更事件、每输出一个 override-redirect ARGB 窗口、XShape 空输入区域、raise 循环、Xft 加载 fontconfig 字体、XRender transform 旋转。
- **渲染器**：纯托管几何计算（平铺间距、±45° 旋转矩阵、ARGB 透明度合成、描边、亮度分档），输入=策略视觉键（与 Windows 同白名单语义），输出=绘制指令列表。像素级 golden 是**新的 Linux golden**，不与 Windows GDI golden 比对（沿用原规格）。
- **守护循环**：Watch v1 长循环（复用既有 canonical/HMAC/APM 客户端栈，`BeginWatch` 扩展为持续模式，不引 HttpClient）；每次心跳携带活动会话身份；策略应用/撤销/降级/身份栅栏镜像 Windows 语义：缓存优先、失败关闭 SafeBaseline、换用户重解析。服务器地址从 `/etc/netguard/server.conf` 读（新文件，install.sh 写入，root 0644），缺失→守护只自检不联网并上报缺失（fail-closed）。
- **会话选择（builder 复核裁定）**：现库 `LogindSessionSource` 只按 `Active=yes && State=active` 过滤并按 sessionId **字典序**取第一个（"10"排在"7"前），无图形/座席过滤——M1 必须在 `show-session` 属性白名单加入 `Type`（连同 `Class`/`Seat`，白名单精确计数与 `Count==4` 检查同步扩展），只把 `State=active && Active=yes && Type=x11 && Class=user` 的会话收进候选；全部非图形→返回**已解析**的 NoActiveSession；存在多个并发图形会话→降级（不画、上报 `multi-graphical-session`）；属性缺失/畸形按既有 fail-closed 契约判未解析。选择函数必须是图形会话集合的**纯函数**（禁止任何字典序/枚举序抖动），因为身份围栏 IdentityGeneration 只在会话身份变化时递增，抖动会引发策略缓存重置；watch payload 只送 `Username`（SessionId=0），"水印跟活动图形会话走"完全由过滤后集合决定。测试补三用例：字典序≠数字序（"10" vs "7"）、图形优先于非图形、仅非图形活动→NoActiveSession；FakeLogindProcess 既有脚本需补新属性行（尤其 at-cap 与失败矩阵）。
- **看护**：守护内线程周期确认 overlay 窗口存活（X 连接错误即重建）；`Restart=always` 兜底进程级崩溃。
- **新单元**：`netguard-watermark.service`——root、`Type=simple`、`Restart=always`、`RestartSec=5`；硬化按需调整：`ProtectHome=read-only`（读 xauth）、`ProtectSystem=strict`、`ReadOnlyPaths=/etc/netguard`、`ReadWritePaths=/var/lib/netguard`、`UMask=0077`、`NoNewPrivileges=true`；网络开放（Watch 需要联网）。既有 oneshot 自检单元与其契约测试一字不动；新单元有自己的契约测试（不得继承"禁止 Restart"断言）。

### 5.2 证据（M2，builder 复核后修订）
- **触发（镜像 Windows 语义）**：纯事件驱动——剪贴板出现位图（轮询监控，非拦截）→ 取证截图；`screenshot_policy=allow` 不取证；无定时截图。`screenshot_policy` 的 block/audit/watermark 在 Linux 无 WDA，block 退化为"照常取证 + `wdaEffective=false` 如实上报"，绝不伪装拦截成功。
- **策略键镜像**（服务端既有键，watch KV 同名同语义，零服务端改动）：`screenshot_policy`(block/audit/watermark/allow，默认 audit)、`shot_vault`(on/off，默认 on)、`shot_vault_max_mb`(50..10240，默认 512)、`shot_vault_days`(0..3650，默认 90，0=只按容量)、`forensic_fetch`(默认 on)、`shot_auto_sync`(默认 off)；兼容键 `anti_capture`(1→block)；SafeBaseline（身份未定/吊销）固定 `screenshot_policy=block`、`shot_vault=on`、512MB、90 天。保留策略镜像：先按天数删超期，再按日期目录最旧优先删到配额。
- **密钥（builder 复核裁定）**：与 Windows 完全同源——`SHA256(UTF8(UninstallKeyHash + "|NetGuardScreenVault|v1"))`；`UninstallKeyHash = MD5(卸载密码文本 + CRLF)`（与 build_all.bat 的 BAKE_HASH **字节级一致**，含 certutil 失败回退链与默认 666888 常量）。麒麟构建新增烘焙步骤（消费 NG_UNINSTALL_PWD），烘入麒麟专用常量文件，**不动 Windows `ConfigBaked.cs`**。烘焙缺失→证据采集整体禁用并如实降级，不静默。安全属性如实继承：无盐 MD5 密码哈希、同一材料兼作卸载口令校验。
- **落盘（builder 复核裁定）**：root 守护用既有 X 连接捕获（X11 root 捕获默认含水印 override-redirect 窗口——手册如实说明这是"水印必在截屏"而非"禁止截屏"）；密文（NGSV1：PNG 明文→GZip→AES-256-CBC，随机 IV）直接落 `/var/lib/netguard/vault/yyyy/MM/dd/NG_*.ngs`（root-only，单元硬化不动、无需写 /home）。PNG 编码必须纯 BCL（System.Drawing.Common 在 .NET 8 Linux 不可用），明文即 PNG 字节，密文与 Windows golden 契约测试逐字节一致（该契约测试已在麒麟 net8 套件注册）。
- **导出与上传**：新 `--export-evidence` 子命令镜像 Windows `export_shots.cmd` 语义，输出**默认调用者用户可见目录**（对齐既有"截图默认用户目录"存储要求）；`shot_auto_sync=on` 时镜像 Windows 服务端上传——同一 `/api/forensic/sync` 端点、同一服务端解密材料（服务端已编入同一 UninstallKeyHash），零服务端改动；服务端保留继续走 `NG_EVIDENCE_DAYS`/`NG_EVIDENCE_MAX_MB`。
- **能力真话的通道（builder 复核裁定）**：`wdaEffective=false`、`degraded` 原因、截图能力状态出现在三处——`--self-check` JSON 扩展字段、守护日志、既有审计/错误上报通道（Windows 审计事件同路径，实施时以仓库现状为准，协议零改动）；控制台设备健康列**不新增字段**（服务端零改动边界内），手册明确"控制台看不到能力列"这一限制。
- **边界如实**：Windows 侧现有解密工具（WatermarkGuard.exe /exportshots）只能跑在 Windows/服务端；麒麟就地解密工具不在本设计范围。服务端 Watch v1 bundle 模式下保管库清理恒为服务端本地默认——该不对称照原样接受。

### 5.3 批推交付（M3）
- `kylin/install.sh` + `kylin/uninstall.sh`：`id -u` root 检查、`umask 077`、显式参数（`--silent`/`--dest`/`--server`）、暂存目录→逐文件 `sha256sum` 校验→备份→落位→`systemctl daemon-reload`+`enable netguard-watermark`→执行一次 `--self-check` 采集新鲜证据→成功门（tail-only 检查新鲜自检输出，不得把旧日志当成功）→失败按备份逆序回滚但**绝不删除 `/etc/netguard` 凭据与 `/var/lib/netguard` 数据**；确定性退出码表（镜像 Windows 侧风格，避免与 shell 126/127 冲突）；升级幂等（同版本重推=安全重装）。
- `NetGuardKylinClientSetup.run`：LF `#!/bin/sh` 头 + tar 尾 + 偏移；仅解包（含 payload.sha256 严格解析）→`sha256sum -c`→`sh install.sh --silent "$@"`→透传退出码。构建侧只用本机 `tar`/`sha256sum`；产物入包根 `SHA256SUMS`，计数核对。
- 布局：`/opt/netguard/client/NetGuardKylinClient` + 两个 unit；`server.conf` 由 `--server` 写入；凭据零接触（带外下发后 `--self-check` 的 `HasProvisionedCredential` 字段供管理员核验）。
- 文档：README 与使用手册新增麒麟推送章节（命令、退出码、验收口径："字节已校验 + 单元已启用 + 新鲜自检证据"；水印生效以真机验收清单通过为准）。

## 6. 里程碑与验收闭环

| 里程碑 | 交付 | 合并 | 真机验收清单要点 |
|---|---|---|---|
| M1 水印守护 | X11 seam+渲染器+守护+新单元+fake 单测 | ff-merge | 水印可见/置顶/锁屏后仍在/换用户重解析/登出清理/重启自启/多屏/离线冷启动显示缓存策略/普通用户 kill 失败/2303 与 2403 各过/手机实拍可读性 |
| M2 证据与如实能力 | 剪贴板位图触发取证+策略键镜像+导出/上传+能力真话 | ff-merge | 截图含水印/现有 Windows 工具可解密麒麟证据/导出落用户目录/auto_sync 上传服务端可解/allow 不取证/SafeBaseline 强制/能力真话三通道如实/剪贴板无拦截声明 |
| M3 批推包 | install.sh/uninstall.sh/tar.gz/.run/文档 | ff-merge | 验收机上 root 推送→安装→凭据带外→自检→守护起→水印出现；二次推送幂等；卸载保留凭据/数据；共享传输损坏被哈希拦下 |

- 每里程碑末：跑全部相关测试套件（共享核心 Windows 侧可跑；X11/守护逻辑以 fake seam 覆盖）+ `git diff --check` + 生产配方静态核验；真机项一律 not_run 直到清单回填。
- 验收闭环：清单以复选框文档交付（进 SDD 工作区或 docs），用户在长期验收机执行、回填结果；失败项→按 systematic-debugging 根因修复→重验。

## 7. 留给实现者的开放点

- Xft 字体选择与缺失时的降级（拒绝画 vs 退化字体）——按"宁可降级上报也不画错字"处理，具体由实现者定并在报告中说明。
- PNG 编码器选型（纯 BCL 手写 zlib/Deflate+CRC，或离线可用的纯托管包）——§5.2 只约束"纯 BCL/无 System.Drawing + 明文为 PNG 字节"。
- XRender transform 矩阵与亮度桶阈值的具体实现与 Linux golden 样本设计。
- UKUI 锁屏/注销时 overlay 的实际层次表现——真机验收项，代码只保证"连接丢失→清理→重连重画"。
- 2303 与 2403 的库版本差异适配（XRandR 事件版本、Xft API 稳定性）——同一 seam 下兼容写法。
- `server.conf` 的精确格式与解析（host:port 单行，解析失败 fail-closed）。
- 守护内存/CPU 预算（低性能飞腾 CPU 上重绘频率自适应）。

## 8. not_run 与诚实性边界（继承并扩展）

- 所有麒麟实机项（systemd 执行、xauth、X11 渲染、字体、锁屏、多屏、性能、kysec/SELinux、AV/EDR 首见、真实批量推送、5000 规模、长期稳定）在清单通过前一律 **not_run**；本机 Windows 编译机只能验证共享核心/fake seam/权限语义/发布与静态能力。
- 批推成功口径钉死为：字节已校验 + root 布局就位 + 单元已启用 + 本次新鲜自检证据；水印生效口径 = M1 真机清单通过（含手机实拍）；防杀口径 = 普通用户 kill 失败实测；取证口径 = M2 清单通过。在此之前任何文档/心跳/手册不得宣称生效。
- Windows 侧既有成功口径、测试与交付不受本设计影响。

## 9. 已裁决事项汇总（来自对话与工作流终裁）

1. 总路线 B（先水印后推送）——用户拍板。
2. ARM64 / X11-first / 长期验收机闭环——用户拍板。
3. 渲染栈 Xlib P/Invoke、进程模型 root 守护连会话 display、批推 B+C 双交付——本设计裁定，builder 复核后生效。
4. oneshot 单元不动 + 新水印单元独立契约——沿用既有契约测试约束。
5. 凭据带外、包内零凭据、`NG_*` 环境擦除、LF/执行位、2 文件发布契约、包根 SHA256SUMS 计数——沿用工作流终裁硬约束。
6. 证据五项裁定（触发/策略键/密钥/落盘/导出上传，§5.2）——依据 builder 复核 + 三个只读事实核查探针（`.superpowers/sdd/2026-11-21-win11-wizard-bin-signing/kylin-design-factcheck.md`），用户审批时可否决。
7. 会话过滤与身份围栏纯函数裁定（§5.1 会话选择条）——依据同上。
8. 能力真话三通道、控制台设备健康列不动（§5.2）——"服务端零改动"设计目标的直接推论，用户审批时可否决。

## 10. 实施期修订记录

- **2026-12-15（T8 fix round 1 控制器裁定）**：`--self-check` 的 `credential` 字段语法由双值（provisioned/missing）扩展为三值：HOME+UserProfile 双空的病态环境下如实报告 `unknown`（环境不可判定），自检对该场景永不抛出——oneshot 单元一字不可动且不注入 HOME，T15 安装成功门消费新鲜自检输出，诚实降级优于崩溃（设计诚实性原则）。正常路径 provisioned/missing 字节不变。
- **2026-12-15（计划对抗复审后，依本设计"实施时以仓库现状为准"条款作出）**：
  1. 能力真话通道（裁定 8/§5.2）由"三处"修订为"两通道 + 手册声明"：已核查仓库现状——client-dotnet 无任何审计/错误上报代码（仅 audit loginuid 读取，`KylinClient.Identity.cs:195`/`KylinClient.Logind.cs:163`），"既有审计通道"对麒麟客户端不存在；通道定为 `--self-check` JSON（含 `credential` 字段）+ 守护日志哨兵，手册明确"控制台设备健康列不新增字段、控制台看不到能力列"。
  2. G4 的"心跳上报 degraded 及原因"半边在零协议改动下不可达：watch 心跳载荷现状为策略 KV 文本（`KylinClient.Watch.cs:680` 起），无 degraded 字段；如实降级为"自检 + 日志 + 手册声明"，心跳侧能力状态仅通过 applied tuple（rev/hash）的新鲜度间接体现。
  3. publish 2 文件契约（裁定 5/§3）确认零改动：`netguard-watermark.service` 等一切新产物只经 `kylin/bundle/` 交付，不进 `client-dotnet/publish/`，契约测试一字不动。
- **2026-12-15（终审修复波，C1/I1 语义裁定）**：
  1. 水印旋转改为**源侧、每瓦片锚定**合成：终审认定把 `XRenderSetPictureTransform` 施于 Xft 目标画面违反 renderproto（transform 仅对 source/mask 操作数有定义语义，且"maps from destination pixel geometry back to the source pixel geometry"，已对 cgit.freedesktop.org 的 renderproto.txt 与 pixman/cairo 矩阵约定核验）。§7"transform 实现留给实现者"落实为：角度非 0 的瓦片先离屏栅格化，再以每瓦片 `translate·rotate·translate-back`（锚 = 瓦片自身 (X,Y)）的源变换合成到无变换的目标画面；depth-24 形状用同一锚定 RotatedBounds 保持一致。**语义变化**：旋转锚点由"窗口原点"（旧代码若被协议容忍时的实际行为，与 depth-24 TextBounds 一致）改为"每瓦片自身位置"，瓦片保持在计划格点附近旋转，不再整体绕屏角旋转；角度仍钳制 -45..45；0° 走原直绘路径。真机（M1-01/M1-07）仍为 not_run 验收项。
  2. I1 依 F11 裁定收口：不做 XRandR 事件监听；守护每轮重绘先经 `IX11Screen.TryReadOutputs` 重读输出并重排瓦片，Present 每次按当前 XRandR 真值重建窗口并刷新全屏尺寸缓存——输出/分辨率变化的生效延迟上限=重绘节拍（DefaultRedrawMs 或下一次 watch 响应），读不到输出时沿用 Connect 快照兜底。
