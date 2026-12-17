# 单 exe 水印客户端实施计划（Windows 线架构简化）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 三 exe（Service/Overlay/Guard）合并为一个双角色 `WatermarkClient.exe`：服务模式（SYSTEM 开机自启 + 策略 Watch + 取证上传 + 会话监督）+ 会话模式（画水印 + 剪贴板取证采集）；Guard 删除；功能全保留；交付于全新 `client/` 子目录。

**Architecture:** 单 exe 按参数分派模式。服务模式复用现有 `WatermarkWindowsService`（Watch/取证上传/巡检 relaunch 机制原样，监督目标从 Overlay+Guard 改为每会话一个 `--session` 子进程）；会话模式承载 Overlay 绘制 + Guard 的剪贴板取证采集链路。进程间通道不变（HKLM PolicyCache + `Global\NetGuardPolicyCacheChanged` 事件 + 审计 JSONL 段 + staging 搬运）。

**Tech Stack:** .NET 3.5 csc（现有 build_all 离线编译线）、WinForms/GDI、ServiceBase、WTS API。测试为自写 cmd+csc 运行器（tests/run_*.cmd）。

**Spec:** docs/superpowers/specs/2026-12-17-single-exe-watermark-client-design.md（含 §8/§9 全部裁决）
**事实底座:** .superpowers/sdd/2026-12-17-single-exe-watermark/facts.md（三 exe 精确结构，含行号锚；实施者必读）

## Global Constraints

- 构建机离线：.NET 3.5 csc + 本地 NuGet，绝不联网下载；不运行 build_all.bat（控制器不跑；实现者本机可用等价 csc 命令验证编译，但**不得**修改 build_all.bat 的既有契约段以外内容）。
- GBK/CRLF 纪律：templates/ 下 cmd 文件保持原编码；不引入 0x0D 到 LF 交付物。
- commit trailer `Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>`；显式 pathspec（禁 `git add -A`）；无 remote 不 push。
- 不动：服务端行为与协议（`WatermarkServer*.cs`、`server-dotnet/`）、银河麒麟线（client-dotnet/、kylin/、templates/netguard-kylin-client.service）、`EvidenceCrypto.cs`/`ScreenVault.cs` 的密文格式与 wire、`ConfigBaked.cs` 的**结构**（生成器产出格式不变；值由 build 步骤重新生成，仓库工作区当前值为用户现场值 20.8.248.2——构建验证时允许再生成，但**不得提交**该文件的值变化，保持现状 diff）。
- 测试 GREEN 判据 = 各 runner 输出 FAILURES=0 且退出码 0（各 runner 名称见各任务）。
- 诚实性：安装器成功门语义不得削弱；不宣称未验证的现场行为。
- 批注：计划行号锚引用 facts.md（`.superpowers/sdd/2026-12-17-single-exe-watermark/facts.md`），实施者动手前必读。

## Review Focus

1. **升级路径三 exe→单 exe**：现场机器是旧三 exe 安装（旧服务名/旧文件）。新 install 必须干净替换（停旧服务、杀旧进程、清旧注册）且失败可回滚 → Task 4 测试钉。
2. **离线策略持久化跨模式**：服务角色写 HKLM `PolicyCache`（写者唯一性保持）；会话子进程读 verified wire + SafeBaseline 回退——重构后"服务写→会话读"链路必须与旧 Overlay 行为逐语义一致 → Task 2/3 测试钉。
3. **杀子进程的监督时延**：用户 taskkill 会话子进程 → 服务巡检（2s 轮询+事件唤醒）+ 退避重启 → Task 2 测试钉。
4. **捆绑清单一致性**：新文件集在 build_singlefile_installer.cmd、SingleFileInstaller.ExpectedPaths、SingleFileInstallerManifest、fixtures、测试五处**必须同值**（现状是五处重复，无共享常量）→ Task 5 测试钉。
5. **Guard 工具模式丢失**：console 解密命令、export_shots.cmd、diagnose.cmd、uninstall.cmd 全都调用 WatermarkGuard.exe 的工具模式——合并后这些入口必须指向 `WatermarkClient.exe` 且行为不变 → Task 5/6 测试钉。

---

# 里程碑 M1：单 exe 合并与交付

### Task 1: client/ 子目录 + WatermarkClient.cs 双模式骨架

**Files:**
- Create: `client/WatermarkClient.cs`（新入口分派 + 服务/会话模式胶水）
- Modify: `build_all.bat`（新增 client csc 行；旧三行暂保留以维持绿基线——本任务不删除旧 exe）
- Test: `tests/WatchV1GuardTests.cs`（新增模式分派测试）

**Interfaces:**
- Produces:
```csharp
namespace NetGuard.Client
{
    public static class ClientMain
    {
        // 返回码沿用：0 成功/正常驻留退出；10 非管理员；11 UNC/路径；12 用法/缺参
        public static int Main(string[] args);
        // 分派规则（第一参数精确匹配）：
        //   "--service"            → ServiceBase.Run(现有 WatermarkWindowsService 实例)
        //   "/verifyplain <p>"     → 现 Guard 逻辑直通（本任务先桩：返回 NO）
        //   无参/其它              → 会话模式（本任务桩：写一行 stdout 后 return 0）
    }
}
```
- 本任务**不搬**业务逻辑：旧三 exe 照常构建交付（并存期），新 exe 只证明双模式骨架可编译可分派。

- [ ] **Step 1: 写失败测试** — `tests/WatchV1GuardTests.cs` 新增 `Client_EntryDispatchesToolModeAndService`：用 `build_all.bat` 同款 csc 行编译 `client/WatermarkClient.cs` + 共享源到临时 exe；反射断言 `NetGuard.Client.ClientMain.Main` 存在；以非管理员进程直接调用（若环境允许）断言不含 `--service` 时走会话/工具分派不抛。最小可断言面：`ClientMain` 类型存在 + `--service` 参数路由函数存在（反射）。(测试注册进该文件的 runner)
- [ ] **Step 2: 跑测试确认失败** — `tests/run_watch_v1_guard_tests.cmd`；Expected: FAIL（类型不存在）。
- [ ] **Step 3: 实现** — 新建 `client/WatermarkClient.cs`：`ClientMain.Main` 按 args 首参分派（`--service` → 调用现有 `WatermarkWindowsService` 的 `ServiceBase.Run` 路径；工具模式 → `Console.Error` 占位）。`build_all.bat` 在 Guard 行后新增 Client csc 行（`/target:winexe /platform:x86`，源 = `client/WatermarkClient.cs` + 现 Service/Overlay/Guard 三行全部源清单——骨架期先允许全源编译，合并逐任务收紧）。
- [ ] **Step 4: 跑测试确认通过** — runner FAILURES=0。
- [ ] **Step 5: Commit** — `git add client/WatermarkClient.cs build_all.bat tests/WatchV1GuardTests.cs && git commit -m "feat: add client/ dual-mode skeleton"`。

### Task 2: 会话模式承载画图 + 服务监督改拉 `--session`

**Files:**
- Modify: `client/WatermarkClient.cs`（会话模式调用搬移后的 `WatermarkForm` 启动序列）、`WatermarkService.cs`（supervisor 拉起参数改为 `--session`、进程探测名单改为单 exe）、`build_all.bat`
- Move: `WatermarkOverlay.cs` → `client/WatermarkOverlay.cs`（git mv；类名/命名空间不动——测试以类型与源文本引用）
- Test: `tests/WatchV1GuardTests.cs`、`tests/WatermarkRenderingTests.cs`

**Interfaces:**
- 服务监督：`[Overlay|Guard] session <sid> missing, relaunching` 系列日志与双退避结构改为**单子进程** `[Client] session <sid> missing, relaunching...`；`CreateProcessAsUser` 参数从 Overlay/Guard 路径改为 `WatermarkClient.exe`（子进程参数含 `--respawn` 判定保留）。
- 会话模式：`Main` 无参分支 = 现 `WatermarkForm.Main` 全序列（DPI、互斥体 `Local\NetGuard_Watermark_Overlay` 改名 `Local\NetGuard_Watermark_Client`、`LoadServerConfig`、WinForms Run）。
- HKLM Run / 计划任务：install 段在 Task 4 删除，本任务只改服务侧拉起（install 仍写 Run 的行为与监督并存无害）。

- [ ] **Step 1: 写失败测试** — `WatchV1GuardTests` 新增：① supervisor 源文本断言 `--session` 出现且 `WatermarkOverlay.exe` 拉起行消失；② 客户端 exe 会话模式与服务模式类型共存断言。
- [ ] **Step 2: RED** — runner FAILURES≥1。
- [ ] **Step 3: 实现** — `git mv WatermarkOverlay.cs client/`（build_all csc 行同步改路径）；`WatermarkClient.cs` 会话分支内联调用 `WatermarkForm` 启动序列（原 Main 体搬移）；supervisor 探测/拉起改为单 exe。
- [ ] **Step 4: GREEN** — 全部相关 runner FAILURES=0。
- [ ] **Step 5: Commit** — `feat: merge overlay into client session mode`。

### Task 3: 取证采集并入会话模式 + Guard 删除

**Files:**
- Move: `WatermarkGuard.cs` → 并入 `client/`（工具模式 `/readpwd /verifyplain /verifyhash /notify-offline /exportshot /exportshotv /exportshots /vaultpath /vaultpaths` + 剪贴板采集链 + watchdog 线程删除，采集/工具类保留）
- Delete: `WatermarkGuard.cs`（根目录源）、`release\client\bin\WatermarkGuard.exe` 产出
- Modify: `build_all.bat`（Guard csc 行删除；Client csc 行吸收 Guard 源清单）、`templates/export_shots.cmd`、`templates/diagnose.cmd`（TOOL 指向 `WatermarkClient.exe`）

**Interfaces:**
- 工具模式随新 exe 保留（签名/用法文本改为 `WatermarkClient.exe`）：`/readpwd /verifyplain <p> /verifyhash <md5> /notify-offline /exportshot <ngs> <png> /exportshotv <rel> <png> /exportshots [src] [out] /vaultpath /vaultpaths`——console 与 export_shots.cmd 的调用面不变（只换 exe 名）。
- 会话子进程吸收 Guard 的：键盘 hook、剪贴板 40ms 监视、ScreenVault 入队、审计 flush、策略 watch 消费、pump watchdog（现有线程模型整体搬移）。
- 服务监督的 Guard 拉起分支删除（现在只监督单子进程）。

- [ ] **Step 1: 写失败测试** — `WatchV1GuardTests`：会话子进程类型含 ScreenVault 调用断言（类型级）；`ConsolePolicyPreviewTests.js` 的 `WatermarkGuard.exe` 断言改为 `WatermarkClient.exe`（RED）。
- [ ] **Step 2: RED** — runner FAILURES≥1。
- **Step 3: 实现** — Guard 源按类搬移（剪贴板/ScreenVault 入队/工具模式/审计 flush → 会话模式；watchdog 线程删除）；`export_shots.cmd`/`diagnose.cmd` TOOL 换名。
- [ ] **Step 4: GREEN** — WatchV1GuardTests / WatchV1ClientTests / WatermarkRenderingTests / EvidenceServerTests 全 FAILURES=0。
- [ ] **Step 5: Commit** — `feat: fold guard capture into client session mode; drop guard exe`。

### Task 4: install.cmd / uninstall.cmd 手术

**Files:**
- Modify: `templates/install.cmd`（:550-633 段重构；:744-862 USER_BODY 删除；:680-718 回滚改单 exe；:865-963 provision 的双 marker→单 marker）
- Modify: `templates/uninstall.cmd`（三 exe 清理→单 exe；密码门原样）
- Modify: `WatermarkClient.cs` 侧：`WatchV1ConsumerCapability` 组件收敛（双 marker→单 marker `watch_v1_client.cap`，component="client"）
- Test: `tests/WatchV1GuardTests.cs`（三 exe 探测/结构断言改单 exe）、`tests/SetupWizardTests.cs`

**Interfaces:**
- install [2/7]-[7/7] 语义保持（备份/迁移/SUCCESS 门），仅文件集与启动段变化：
  - 删：HKLM Run 段（:595-600）、`NetGuardWatermarkBoot` schtask（:599-601）、`start "" Overlay/Guard` 段（:629-631）、`USER_BODY`（:744-862）与 `/user` 分派
  - 增/改：服务 binPath 带 `--service`；`sc create` 后旧三 exe 残留清理（taskkill 三旧名 + 删旧服务 + 旧 Run/SafeBoot/WER 清理——旧名清理逻辑来自现 uninstall :246-269 的对偶）；ARP/registry 单 exe 口径
  - provision-watch：单 marker（`watch_v1_client.cap`，component="client"）+ `WatchV1BundleEnabled=1` + 服务重启（不再需要三件整组重启的双 marker 校验——`WatchV1ConsumerCapability` 收敛为单组件，`WatermarkClient.PolicyCacheV1.cs:1472-1576`）
- 升级迁移：PREV 检测对旧三 exe 安装生效（taskkill 旧名、备份旧 bin、服务重建）。

- [ ] **Step 1: 写失败测试** — `WatchV1GuardTests`/`SetupWizardTests`：install.cmd 文本契约改为单 exe（三 exe 探测断言 → 单 exe + `--service` binPath 断言；`NetGuardWatermarkBoot`/HKLM Run 断言反转为"不得出现"）；单 marker provision 断言。
- [ ] **Step 2: RED**。
- [ ] **Step 3: 实现** — install/uninstall 手术（删段+新增段保持 GBK/CRLF 与现有风格；每段保持"标签跳转不嵌套"的既有安全约束）。
- [ ] **Step 4: GREEN** — 相关 runner FAILURES=0（SetupWizardTests 的 build_all 顺序契约同步改：[1/3] WatermarkClient / [2/3] NetGuardSetup / [3/3] WatermarkServer）。
- [ ] **Step 5: Commit** — `feat: single-exe install/uninstall topology`。

### Task 5: 推送 bundle 与签名管线重定义

**Files:**
- Modify: `build_singlefile_installer.cmd`（payload 清单）、`SingleFileInstaller.cs`/`SingleFileInstallerManifest.cs`（ExpectedPaths）、`sign_all.cmd`（目标列表）
- Test: `tests/SingleFileInstallerTests.cs`、`tests/run_singlefile_installer_tests.cmd`（fixture）、`tests/SetupWizardTests.cs`（Sign_TargetsExactlySix）

**Interfaces:**
- 新 payload 固定清单（7 文件 + manifest）：
```text
install.cmd
bin/WatermarkClient.exe
bin/WatermarkClient.exe.config
bin/_version.cmd
bin/uninstall.cmd
bin/diagnose.cmd
bin/export_shots.cmd
```
- `PayloadLayout.ExpectedPaths` 按此顺序重定义；资源名算法不变（`NetGuard.Payload.<rel path with dots>`）；manifest 条目数 = 7。
- sign_all 目标：`NetGuardSetup.exe`（保留签名，构建目录自用）、`bin\WatermarkClient.exe`、`server\WatermarkServer.exe`、`NetGuardClientSetup.exe`（bundle）；`Sign_TargetsExactlySixReleaseArtifacts` 同步。

- [ ] **Step 1: 写失败测试** — SingleFileInstallerTests：七文件清单断言（Extract/manifest/hash/4096 门全链路，fixture 改七文件）。
- [ ] **Step 2: RED**。
- [ ] **Step 3: 实现** — builder/manifest/fixture/sign_all 同步。
- [ ] **Step 4: GREEN** — `tests/run_singlefile_installer_tests.cmd` FAILURES=0。
- [ ] **Step 5: Commit** — `feat: redefine push bundle payload for single exe`。

### Task 6: console 文案 + 前端测试

**Files:**
- Modify: `console/index.html`（:1373 部署/进程表三 exe→单 exe；:1417-1419 拓扑描述；:6390-6393/:6657-6659 解密命令 `WatermarkClient.exe`）
- Test: `tests/ConsolePolicyPreviewTests.js`（对应断言改单 exe 口径）

- [ ] Step 1: RED（js 断言改新口径后跑 browser/preview 测试失败）。Step 2: 实现。Step 3: GREEN（ConsolePolicyPreviewTests FAILURES=0）。Step 4: Commit `feat: point console evidence commands at single client exe`。

### Task 7: README/使用手册分发方式节重写

**Files:**
- Modify: `README.md`（:112/:117-129 分发方式段）、`使用手册.md`（对应节）
- Test: 既有文档契约测试（如有文本钉死）同步

- [ ] 内容：单 exe 双角色口径、安装命令、`/dest`、每机成功判定（日志尾）、卸载密码提示、XP/Win7/Win10-11 兼容矩阵、不做进程隐藏的如实说明。Commit `docs: rewrite distribution sections for single-exe client`。

### Task 8: 全套绿 + 交付验证

- [ ] 全 runner FAILURES=0：run_setup_tests / run_singlefile_installer_tests / run_watch_v1_client_tests / run_watch_v1_guard_tests / run_watermark_rendering_tests / ConsolePolicyPreviewTests / EvidenceServerTests(TargetedDispatch) / KylinClientTests（回归不破坏）
- [ ] 全新构建链路：build_all.bat 全量（含 Step 0 参数注入验证）→ client/release 产物核对（单 exe + config + 4 cmd）→ bundle 构建 + `sign_all.cmd /verify` → 根 SHA256SUMS
- [ ] 交付说明：client/ 子目录自包含说明（拷贝/测试/部署单元）

## Review Focus（实施者最可能踩的）

1. **双 Main 合并**：Overlay 的 `[STAThread]` WinForms Main 与 Service 的 ServiceBase Main 不能共存于同一入口——分派后各模式内部不得丢 `[STAThread]`（WinForms 主线程）。
2. **平台 x86**：现三 exe 均 `/platform:x86`（含 MainModule.FileName 探测语义）；合并 exe 必须保持 x86，否则升级探测与 32 位注册表视图行为漂移。
3. **会话 Mutex 改名后的旧实例**：`Local\NetGuard_Watermark_Overlay` 旧名残留（升级场景旧 Overlay 还在跑）→ 新客户端的会话互斥名与旧名并存期行为必须定义（新旧互杀 or 共存降级）。
4. **Watch gate 双 marker**：`WatchV1ConsumerCapability` 收敛为单组件时，服务 gate 读取逻辑与 install provision 的"两 marker 校验"必须同步收敛——半改会造成 provision 永远失败。
5. **策略缓存写者唯一性**：合并后服务角色仍是唯一 HKLM `PolicyCache` 写者；会话子进程只读——不得在子进程引入写路径。
