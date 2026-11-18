# 银河麒麟 V10 客户端适配设计（阶段 0/1）

- 日期：2026-11-18
- 目标平台：Kylin V10 ARM64、linux-arm64 self-contained .NET 8
- 当前范围：共享证据核心、无界面原生客户端核心、logind/systemd 与可验证发布
- 不在本阶段：X11 可见水印、完整剪贴板管控、真实 Kylin 现场验收

## 1. 现实边界

现有客户端不是可重编译的跨平台程序：WinForms、GDI+、UpdateLayeredWindow、WDA、WTS、SCM、HKLM、命名 Windows 同步对象均为 Windows 专属。System.Drawing.Common 在 .NET 6+ 仅支持 Windows，不能直接用于 Kylin。

Kylin V10 的主要目标为 X11/UKUI。Wayland 只能检测并降级，不能假定 X11 API 对全部应用有效。Windows WDA 在 Linux 不存在；本阶段及后续都必须显式 `wdaEffective=false`，不得把 kill-list、XGrabKey 或水印烧入宣传为等效 WDA。

.NET 8 没有 LoongArch64/MIPS64 官方运行时，龙芯/MIPS 麒麟不在本次交付范围。

## 2. 分阶段路线

### 阶段 0：共享协议与证据核心

从 ScreenVault 提取无 System.Drawing/WinForms 依赖的 AES-256-CBC + GZip 证据核心，Windows .NET 3.5 继续调用同一实现并保持既有密文兼容。WatchV1Protocol 的纯 BCL 协议直接链接复用。

### 阶段 1：无界面原生客户端核心

新增 `client-dotnet` .NET 8 工程和测试工程，提供：

- 平台/架构/显示服务器能力自检，LoongArch/MIPS 与未知显示服务器明确拒绝或降级。
- 机器级 root-owned 配置与证据目录、用户级暂存；支持 NG_INSTALL_ROOT 测试覆盖。
- 文件策略缓存与凭据文件（root 0600），不把 secret 写入公共包、日志或审计。
- logind 会话读取接口及 fake，保留 WTS unresolved 语义，不能把 logind sessionId 与 audit loginuid 混为 WTS LUID。
- 基于既有 Watch v1 canonical/HMAC 的客户端网络接口及 fake transport；生产 APM 复用 WatchV1Protocol，不引入 HttpClient 依赖。
- systemd unit 模板、win-x64 测试发布和 linux-arm64 self-contained 发布。

本阶段可证明协议、存储、身份映射、能力声明和发布，但不能证明可见水印或现场安全管控。

### 阶段 2：X11 水印（后续独立计划）

X11 override-redirect ARGB overlay、XShape 空输入区域、周期 raise、SkiaSharp 或自绘文字平铺、局部亮度桶与无 compositor 的 depth-24+shape 回退。需要新增 Linux golden，不能拿 Windows GDI golden 宣称像素一致。

### 阶段 3：剪贴板与限制（后续独立计划）

XFixes/INCR 剪贴板证据、XGrabKey、已知工具审计。任意截图工具不可在用户态全面禁止，控制台和心跳须显示 degraded 能力而非 block 成功。

### 阶段 4：现场验收（后续）

真实 Kylin ARM64 的 X11/compositor、字体、登录会话、systemd、权限、剪贴板 IM、低性能 CPU/内存、双屏和长时间稳定性。全部未执行前为 not_run。

## 3. 共享与不共享

可直接复用：Watch canonical/HMAC、JSON/HTTP APM、AES-GZip、策略语义与证据相对路径。

必须平台化：策略/凭据存储（/etc/netguard 或 root-owned 数据根）、文件锁/inotify、logind、systemd、显示/字体、路径权限和安装包。

禁止复用：WinForms、GDI+、WDA、WTS、SCM、HKLM、命名 mutex/event、Windows ACL 与 Windows 专用进程启动。

## 4. 验收原则

- Windows 开发机只验证共享核心、fake transport、文件权限语义、发布与静态能力，不写 Kylin 实机通过。
- 真实 X11、systemd、loginctl、/etc 权限、剪贴板、性能和字体必须 Kylin 实测并标 not_run。
- 不默认包含设备 secret，不生成测试 backdoor，不修改服务端协议。
- Windows .NET 3.5 现有全部测试必须保持通过，共享提取不能改变既有密文或安装方式。
