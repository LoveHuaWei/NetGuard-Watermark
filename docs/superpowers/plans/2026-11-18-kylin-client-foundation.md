# 银河麒麟客户端阶段 0/1 实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 建立可复用证据协议核心和可测试的 linux-arm64 无界面原生客户端基础，同时明确 X11/WDA 尚未完成的真实边界。

**Architecture:** 从 Windows ScreenVault 提取纯 BCL 证据核心，WatchV1Protocol 直接链接复用；新 client-dotnet 以接口隔离文件存储、logind、显示能力与 Watch transport，win-x64 执行同一测试集，linux-arm64 自包含发布。

**Tech Stack:** .NET 8、C#、WatchV1Protocol、AES-256-CBC/GZip、logind/systemd、linux-arm64 self-contained。

**Spec:** `docs/superpowers/specs/2026-11-18-kylin-client-adaptation-design.md`

## Global Constraints

- Windows .NET 3.5/XP 行为和密文格式不得改变；共享提取必须通过现有 Guard/Client/Rendering 回归。
- 不使用 System.Drawing、WinForms、WDA、WTS、SCM、HKLM、Windows named mutex/event 或 Windows ACL 作为 Kylin 实现。
- 默认 `wdaEffective=false`；不得把 kill-list/XGrabKey/水印烧入声称为 WDA 等效能力。
- 不内置设备 secret、默认凭据或测试 backdoor；secret 只能来自 root 0600 独立凭据文件，禁止进入公共包、日志、审计和控制台。
- .NET 8 不支持 LoongArch64/MIPS64，必须明确拒绝；Wayland/未知显示服务器必须检测并降级。
- 测试使用 fake logind/transport 和独立临时目录，不访问生产 /etc、/var/lib、真实凭据或真实屏幕。
- 每任务先 RED 后 GREEN、选择性暂存、独立复审，不 merge/push；Kylin 实机项全部 `not_run`。

## Review Focus

1. 共享证据提取改变密文或 Windows 行为 —— Task 1 的跨运行时兼容与既有 Guard 回归。
2. logind sessionId/audit loginuid 被误当 WTS LUID 或 unresolved 被当登出 —— Task 3 的身份状态测试。
3. secret/凭据文件进入公共包、日志或用户可读位置 —— Task 2/3 的权限与打包检查。
4. win-x64 测试被冒充 Kylin X11/systemd/性能通过 —— 全部任务的 not_run 和能力声明检查。
5. Linux 自包含发布缺运行时、原生资源或生成 LoongArch 可用假象 —— Task 4 的离线与 RID/能力验收。

---

### Task 1: 提取跨运行时证据核心

**Files:**
- Create: `EvidenceCrypto.cs`
- Modify: `ScreenVault.cs`
- Test: `tests/WatchV1GuardTests.cs`
- Create: `client-dotnet/NetGuardKylinClient.Tests.csproj`

**Interfaces:**
- Produces: `EvidenceCrypto.DeriveKey(string material)`、`Encrypt(byte[] plain, byte[] key, byte[] iv)`（iv=null 时生成随机 IV）、`Decrypt(byte[] blob, byte[] key, out string error)`；不得依赖 System.Drawing/WinForms。

- [ ] **Step 1: 写失败测试**

新增 `EvidenceCrypto_SharedRoundTripMatchesLegacy`：固定 PNG/GZip 样本、IV/key、密文与解压后 SHA-256 完全一致；无 System.Drawing 引用。ScreenVault 旧格式 round-trip 与 export 语义不变。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd" --filter EvidenceCrypto_`
Expected: 共享 EvidenceCrypto 不存在。

- [ ] **Step 3: 提取纯 BCL 证据核心**

把 ScreenVault 中 AES/GZip/密钥派生与密文格式原样迁移到 EvidenceCrypto.cs，ScreenVault 仅保留位图、路径和调用代码。禁止同时保留两份不同算法。测试工程链接新核心，win-x64 可编译。

- [ ] **Step 4: 运行 GREEN 与 Windows 回归**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watermark_rendering_tests.cmd"`
Expected: 全部 PASS，既有密文/导出不变。

- [ ] **Step 5: 提交**

```bash
git add EvidenceCrypto.cs ScreenVault.cs tests/WatchV1GuardTests.cs client-dotnet/NetGuardKylinClient.Tests.csproj
git commit -m "feat: extract cross platform evidence crypto"
```

### Task 2: 原生核心工程、能力自检与文件存储

**Files:**
- Create: `client-dotnet/NetGuardKylinClient.csproj`
- Create: `client-dotnet/KylinClient.Core.cs`
- Create: `client-dotnet/KylinClient.PolicyStore.cs`
- Create: `client-dotnet/KylinClient.Capabilities.cs`
- Create: `tests/KylinClientTests.cs`
- Modify: `client-dotnet/NetGuardKylinClient.Tests.csproj`

**Interfaces:**
- Consumes: Task 1 EvidenceCrypto 与既有 WatchV1Protocol 链接。
- Produces: `KylinCapabilities.Probe(...)`、`KylinPolicyStore`（root/用户数据根、文件锁、原子写、`IPosixPermissions` 抽象下的 0600 凭据文件、SafeBaseline）。

- [ ] **Step 1: 写失败测试**

`Kylin_CapabilitiesRejectLoongArchAndWayland`、`Kylin_PolicyStoreAtomicWriteAndCredentialAcl`、`Kylin_UserAndMachineRootsNeverUseSystemProfile`、`Kylin_PackageContainsNoSecret`：RID/显示服务器降级、root/用户路径分离、原子写/锁/权限抽象、缺凭据不进入 Watch、公共包无 secret。Windows 只用 fake 验证请求的 0600 语义，不宣称 POSIX ACL 实测。

- [ ] **Step 2: 运行 RED**

Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_`
Expected: 工程/接口不存在。

- [ ] **Step 3: 实现核心与文件存储**

net8 可执行核心支持 `--self-check` 与 `--version`，输出 OS/arch/displayServer/wdaEffective。文件策略缓存使用 root-owned 数据根、文件锁、临时文件+原子替换和凭据0600，`IPosixPermissions` 在 Linux 调 libc chmod，Windows 测试用 fake 验证请求语义而非实测 ACL。缺凭据走 SafeBaseline 而非伪造 v1。复用 NG_INSTALL_ROOT 覆盖测试，禁止读取生产 /etc 或 systemprofile。

- [ ] **Step 4: 运行 GREEN**

Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj`
Expected: 全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add client-dotnet tests/KylinClientTests.cs
git commit -m "feat: add native Kylin client core and policy store"
```

### Task 3: logind 身份与 Watch 接口

**Files:**
- Create: `client-dotnet/KylinClient.Identity.cs`
- Create: `client-dotnet/KylinClient.Watch.cs`
- Create: `client-dotnet/KylinClient.Logind.cs`
- Modify: `tests/KylinClientTests.cs`

**Interfaces:**
- Consumes: Task 2 文件存储、能力与凭据。
- Produces: `ILoginSessionSource`、`LogindSessionSource`、`KylinWatchClient`（fake 与生产 transport 共用 canonical/HMAC；unresolved 不 advance identityGeneration）。

- [ ] **Step 1: 写失败测试**

`Kylin_LogindUnresolvedDoesNotAdvanceGeneration`、`Kylin_LoginUidIsNotWtsLuid`、`Kylin_WatchRequiresProvisionedCredentialAndValidIdentity`、`Kylin_WatchCanonicalRequestMatchesExistingProtocol`、`Kylin_WatchRetryKeepsSingleInFlightRequest`：状态切换/登录uid映射/缺凭据SafeBaseline/既有向量/单在途。

- [ ] **Step 2: 运行 RED**

Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_`
Expected: logind/Watch 不存在。

- [ ] **Step 3: 实现身份与 Watch**

LogindSessionSource 只读 `loginctl list-sessions/show-session` 与 `/proc/*/loginuid`，超时/缺字段为 unresolved，绝不伪造登出。Watch 复用既有 canonical/HMAC 与 APM transport，使用 Task 2 凭据文件和身份，缺凭据不发送 v1；生产请求与 fake 共享协议测试，禁止默认 secret。

- [ ] **Step 4: 运行 GREEN 与现有 Watch 回归**

Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_client_tests.cmd"`
Expected: 全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add client-dotnet tests/KylinClientTests.cs
git commit -m "feat: add logind identity and watch protocol to Kylin client"
```

### Task 4: systemd、离线发布与能力文档

**Files:**
- Create: `templates/netguard-kylin-client.service`
- Create: `build_client_kylin.bat`
- Modify: `README.md`
- Modify: `使用手册.md`
- Test: `tests/KylinClientTests.cs`

**Interfaces:**
- Consumes: 前三个任务的原生核心、存储、身份与 Watch。
- Produces: win-x64 测试包、linux-arm64 self-contained 包及明确能力/限制清单。

- [ ] **Step 1: 写失败测试**

`Kylin_PackageContainsExpectedBinarySystemdAndNoSecrets`、`Kylin_BuildUsesExistingOfflineDotnetAndCache`、`Kylin_DocsDoNotClaimWdaOrX11Complete`：发布产物/RID/systemd/secret扫描/LoongArch/Wayland/WDA声明，实机项明确 not_run。

- [ ] **Step 2: 运行 RED**

Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_Package`
Expected: 构建与文档缺失。

- [ ] **Step 3: 实现发布与文档**

build_client_kylin.bat 复用 NG_DOTNET、repo-local dotnet/nuget-cache，分别发布 win-x64 和 linux-arm64，不使用联网下载。systemd 限制 NoNewPrivileges/ProtectSystem/指定可写目录，不把 secret 放入包。文档明确当前无 X11 可见水印、WDA=false、后续阶段及 not_run。

- [ ] **Step 4: 运行 GREEN 与全分支独立复审**

Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj`
Run: `cmd /c build_client_kylin.bat`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_client_tests.cmd"`
Expected: 全部 PASS、包结构与 RID 正确；再做独立 spec/quality 复审并修复 Critical/Important。

- [ ] **Step 5: 提交**

```bash
git add templates/netguard-kylin-client.service build_client_kylin.bat README.md 使用手册.md tests/KylinClientTests.cs client-dotnet
git commit -m "feat: package headless Kylin client foundation"
```

## 验收边界

- 本计划完成的是阶段 0/1 基础，不是完整 X11 水印客户端。X11 渲染、剪贴板、systemd/loginctl 实机、权限、性能、字体与 ARM64 现场稳定性全部 `not_run`。
- 未完成后续阶段与现场验收前，不宣称 Kylin 全面适配，不合并主分支、不推送。
