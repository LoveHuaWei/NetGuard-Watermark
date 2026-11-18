# 默认用户目录截图存储改造实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 将截图采集默认迁移到实际登录用户的加密暂存目录，同时保留 SYSTEM 机器保管库、跨卷可靠迁移和现有取回/解密协议。

**Architecture:** Guard 写 `%LOCALAPPDATA%\NetGuard\Evidence\Staging`，SYSTEM 仅通过会话令牌解析真实用户目录，再用校验复制迁入 `%ALLUSERSPROFILE%\NetGuard\Vault`。用户模式无服务时直接导出暂存，管理员模式始终优先机器保管库；安装与迁移源分离，避免改盘丢证据。

**Tech Stack:** C# 3 / .NET Framework 3.5、Win32 WTS/SHGetFolderPath、SHA-256、Windows batch、Node 静态脚本断言。

**Spec:** `docs/superpowers/specs/2026-11-18-user-evidence-storage-design.md`

## Global Constraints

- 生产客户端保持 C# 3 / .NET Framework 3.5 / XP 兼容，不新增依赖，不使用 Task/async/await。
- 暂存只允许加密 `.ngs`；`shotPath=Vault\yyyy\MM\dd\...`、取回协议、HMAC 和 AES-GZip 不变。
- 机器保管库 owner=SYSTEM，仅 SYSTEM+Administrators FullControl；禁止把长期保管库放到普通用户 home 或授予 Builtin Users=Modify。
- SYSTEM 不得通过 Environment LocalApplicationData 或用户名拼路径选择暂存，必须按会话令牌解析；失败禁止回退 systemprofile。
- 未验证落盘不得删除源；同名冲突不覆盖；跨卷复制需长度+SHA-256校验；重试不得重复或丢证据。
- 测试只使用独立临时目录/测试缝，不修改真实 HKLM、release、生产数据或真实截图。
- 每任务先 RED 后 GREEN、选择性暂存、独立复审，不 merge/push；现场项一律 `not_run`。

## Review Focus

1. 管理员安装后换实际用户、B/C 快速切换及 systemprofile 误写 —— Task 2 的会话路径与隔离测试。
2. 同名冲突、跨卷、目标已存在和 ACL 失败造成证据覆盖或丢失 —— Task 3 的校验复制与重试测试。
3. 用户可控 junction/reparse point 引导 SYSTEM 到目录外 —— Task 2/3 的相对路径与链接拒绝测试。
4. 无服务用户模式无法导出，或陈旧 HKCU 标记覆盖管理员模式 —— Task 1 的模式与导出测试。
5. 安装脚本仍默认 D 盘、未记录旧根或破坏批处理括号 —— Task 4 的静态与语法防回归。

---

### Task 1: 默认路径与 Guard 导出模式

**Files:**
- Modify: `StoragePaths.cs`
- Modify: `ScreenVault.cs`
- Test: `tests/WatchV1GuardTests.cs`

**Interfaces:**
- Produces: `NgStorage.StagingDirForUser(string localAppData)`、`NgStorage.LegacyInstallStagingDir(string installRoot)`、`NgStorage.LegacyInstallVaultDir(string installRoot)`、`NgStorage.IsUserModeInstall(string hklmMode, string hkcuMode)`（纯函数，测试不读真实注册表）。
- Keeps: `NgStorage.InstallRoot/DataRoot/LogDir/BackupDir/LegacyVaultDir/LegacyStagingDir` 语义不变。

- [ ] **Step 1: 写失败测试**

新增 `Storage_DefaultsUseUserStagingAndMachineVault` 和 `Storage_UserModeVaultFallsBackToStagingWithoutService`：断言 `StagingDirForUser(temp)` 精确为 `temp\NetGuard\Evidence\Staging`，Vault 为 CommonApplicationData\NetGuard\Vault；HKLM admin 优先于 HKCU=user；无服务用户模式导出返回暂存。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd" --filter Storage_`
Expected: 新路径/模式接口不存在或仍指向 install\data\screens。

- [ ] **Step 3: 实现默认路径与模式**

`StagingDir()` 使用 LocalApplicationData + `NetGuard\Evidence\Staging`；`VaultDir()` 使用 CommonApplicationData + `NetGuard\Vault`。新增纯路径/legacy helper，IsUserModeInstall 以 HKLM admin/Installed 优先、HKCU=user 为回退且默认 admin；无参包装仅负责读取注册表，单元测试调用纯函数。`ScreenVault.VaultPath()` 用户模式返回暂存，管理员模式优先新机器 Vault 与既有 legacy 回退。

- [ ] **Step 4: 运行 GREEN 与全量 Guard 回归**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd"`
Expected: 全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add StoragePaths.cs ScreenVault.cs tests/WatchV1GuardTests.cs
git commit -m "feat: separate user evidence staging from machine vault"
```

### Task 2: 会话感知暂存收集与链接防护

**Files:**
- Modify: `WatermarkService.cs`
- Test: `tests/WatchV1GuardTests.cs`

**Interfaces:**
- Consumes: Task 1 `StagingDirForUser` 与机器 Vault。
- Produces: `GetUserStagingDir(uint sessionId)`、`EnumerateUserStagingDirs()`、`IsEvidenceRelativePath(string relativePath)`、`CopyNgsVerified(source, destination)`；WTS token 必须关闭，路径解析失败跳过会话。

- [ ] **Step 1: 写失败测试**

新增 `Storage_UserStagingResolverUsesTokenAndNeverSystemProfile`、`Storage_UserStagingDirsAreIsolatedAndDeduped`、`Storage_EvidenceRelativePathRejectsTraversalAndReparse`：令牌映射 B/C 用户、解析失败无 systemprofile 回退、大小写去重、绝对路径/`..`/非日期结构/reparse point 拒绝。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd" --filter Storage_`
Expected: 会话路径与校验接口不存在。

- [ ] **Step 3: 实现会话路径与收集枚举**

用 `SHGetFolderPath(CSIDL_LOCAL_APPDATA, hToken)` 和 WTSQueryUserToken，令牌 finally 关闭；复用现有会话枚举，按 OrdinalIgnoreCase 去重。MoveStagedShots 改为遍历各真实用户暂存，严格只接受 `yyyy\MM\dd\*.ngs` 相对路径及目录包含关系，拒绝 reparse point；服务不再创建 systemprofile 暂存或授予 Users=Modify。

- [ ] **Step 4: 运行 GREEN 与全量 Guard 回归**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd"`
Expected: 全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add WatermarkService.cs tests/WatchV1GuardTests.cs
git commit -m "feat: resolve evidence staging per interactive user"
```

### Task 3: ACL 先行的校验复制与旧数据迁移

**Files:**
- Modify: `WatermarkService.cs`
- Test: `tests/WatchV1GuardTests.cs`

**Interfaces:**
- Consumes: Task 2 用户暂存、合法相对路径与 `CopyNgsVerified`。
- Produces: `TryEnsureVaultSecured()`、`MoveNgsTree(oldRoot,newRoot,tag)` 的校验复制语义、MigrationSourcePath 成功才清除；ACL 失败保留源并重试。

- [ ] **Step 1: 写失败测试**

新增 `Storage_MoveStagedShotsCopiesVerifiedAcrossVolumesAndPreservesConflicts`、`Storage_MigrationIsIdempotentAndRetriesAfterFailure`、`Storage_AclFailureKeepsEvidenceInStaging`：跨卷/同哈希去源/异哈希双保留/临时文件清理/自迁移跳过/失败重试不重复/ACL失败不搬移。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd" --filter Storage_`
Expected: 当前 File.Move/覆盖/一次置 migrated 行为无法通过。

- [ ] **Step 3: 实现校验复制与幂等迁移**

所有暂存及旧根迁移使用目标临时文件复制、长度+SHA-256、原子改名、确认后删源；同名同哈希去源，异哈希双保留告警。Vault ACL 成功后才允许搬移。迁移当前及 PREV_INSTALL 的 data\screens/data\Vault、旧 exe\screens 与旧 ProgramData Vault；MigrationSourcePath 完整成功才清除，瞬时失败下轮重试，空目录最后清理且不递归删除旧数据根。

- [ ] **Step 4: 运行 GREEN 与全量 Guard 回归**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd"`
Expected: 全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add WatermarkService.cs tests/WatchV1GuardTests.cs
git commit -m "feat: migrate encrypted evidence with verified copies"
```

### Task 4: 安装脚本、诊断文档与全分支验收

**Files:**
- Modify: `templates/install.cmd`
- Modify: `templates/export_shots.cmd`
- Modify: `templates/diagnose.cmd`
- Modify: `templates/uninstall.cmd`
- Modify: `README.md`
- Modify: `使用手册.md`
- Test: `tests/WatchV1GuardTests.cs`

**Interfaces:**
- Consumes: 前三个任务的新路径、MigrationSourcePath 与用户模式导出。
- Produces: 不再默认 D 盘的用户安装路径、旧根迁移记录及一致的诊断/卸载说明。

- [ ] **Step 1: 写失败测试**

新增 `Install_UserModePrefersLocalAppDataAndAdminPathsRemainSecure`、`Install_PreviousRootSavedForMigrationAndNoDefaultD`、`Install_BatchParenthesesAndEvidenceDocsStayConsistent`：用户模式不得先 PickDrive user，默认 `%LOCALAPPDATA%\NetGuardWatermark`；管理员创建并加固机器 Vault、覆盖 InstallPath 前保存不同 PREV_INSTALL；诊断/卸载不再指向退役 data\screens；脚本无未转义块内 `)`。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd" --filter Install_`
Expected: 默认 D 盘优先/旧路径文案/迁移源缺失。

- [ ] **Step 3: 更新脚本与文档**

安装器取消用户模式 D/E/F 探测，默认 LocalAppData；管理员路径仅创建/加固机器 Vault，不预写用户暂存，覆盖 InstallPath 前保存不同旧根。导出/诊断/卸载区分机器 Vault 与当前用户暂存，保留明文只显式导出语义。README 与手册说明暂存删除窗口、用户模式限制和迁移规则。

- [ ] **Step 4: 运行全量回归与最终独立复审**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd"`
Run: `node tests/ConsolePolicyPreviewTests.js`
Run: `node tests/ConsoleWorkspaceBrowserTests.js`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watermark_rendering_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_client_tests.cmd"`
Expected: 全部 PASS；再做存储全分支独立 spec/quality 复审并修复全部 Critical/Important。

- [ ] **Step 5: 提交**

```bash
git add templates/install.cmd templates/export_shots.cmd templates/diagnose.cmd templates/uninstall.cmd README.md 使用手册.md tests/WatchV1GuardTests.cs
git commit -m "feat: align install and recovery paths with user storage"
```

## 验收边界

- 不执行真实生产迁移或修改真实 Vault。真实管理员 A→client B、B/C 切换、ACL、跨卷、XP/Win7、卸载残留与取回均为 `not_run`。
- 自动测试通过不等于现场通过；未现场验收前不合并主分支、不推送。
