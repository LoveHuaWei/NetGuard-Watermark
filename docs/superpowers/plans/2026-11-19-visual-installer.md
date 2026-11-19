# NetGuard 可视化安装器实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 新增可双击、可选安装目录的 NetGuardSetup.exe，同时复用现有安装/迁移/回滚和证据安全逻辑。

**Architecture:** 原生 .NET 3.5 WinForms 安装器只负责模式、目录、提升、进度和结果。目录经 NG_INSTALL_DEST 传入 install.cmd；管理员模式由 GUI 只提权一次，提升后的实例注入环境变量，避免 UAC 环境丢失和 /silent 不提权问题。

**Tech Stack:** Windows 7/XP、.NET Framework 3.5、C# 3、WinForms、cmd 批处理、现有 Guard/Rendering 测试。

**Spec:** `docs/superpowers/specs/2026-11-19-visual-installer-design.md`

## Global Constraints

- 管理员 Vault 仍为 `%ALLUSERSPROFILE%\NetGuard\Vault`，用户暂存仍为 `%LOCALAPPDATA%\NetGuard\Evidence\Staging`；不得改成 install.cmd 同级目录或降低 ACL。
- Windows 7/XP、.NET Framework 3.5、C# 3；禁止 async/await、Task、LINQ、高版本 API 和第三方依赖。
- 不复制第二套安装/迁移/回滚算法，不内嵌设备 secret，不记录完整环境变量，不增加测试 backdoor。
- 不创建或执行临时 PowerShell 脚本；install.cmd 保持 ANSI/GBK，新增内容使用 ASCII 并保留原编码。
- 不运行完整 build_all、不修改 release；产品编译验证输出到 tests/bin 或独立交付暂存目录。
- 真实双击、UAC/runas、XP/Win7、混合 DPI、真实迁移均为 `not_run`；不 merge/push。

## Review Focus

1. UAC 不继承环境且 /silent 不提权：管理员只能由 GUI 提权一次，提升后的实例注入目录。
2. 已有管理员安装时用户模式可退出 0：成功必须同时满足退出码与 `[RESULT] SUCCESS rc=0`，不得误报。
3. 路径含空格、括号、中文可用；相对/UNC/根目录/设备/换行/`!`/`^` 明确拒绝。
4. GUI 不得重复安装算法或二次回滚；日志只展示脱敏内容，按钮防重复启动。
5. install.cmd 为 ANSI/GBK：编辑不能转码，新增行保持 ASCII，括号块扫描继续通过。

---

### Task 1: install.cmd 增加目录环境通道与统一校验

**Files:**
- Modify: `templates/install.cmd`
- Test: `tests/WatchV1GuardTests.cs`

**Interfaces:**
- Produces: 显式 `/dest` 优先；未提供时读取 `NG_INSTALL_DEST`。两来源使用同一本地绝对目录校验。

- [ ] **Step 1: 写批处理静态契约 RED**

覆盖 env 读取与优先级、拒绝相对/UNC/根目录/设备/换行/`!`/`^`、允许空格/括号/中文、不得指向 Vault/Staging、无 secret 环境转储，以及 D1/D1b 括号块规则。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd" --filter Install_`
Expected: NG_INSTALL_DEST 与统一校验尚未实现。

- [ ] **Step 3: 以原编码实现最小批处理修改**

用保留 ANSI/GBK 的二进制编辑方式加入 ASCII 行。不得重写全文件、改证据路径、复制安装算法或增加仅测试用退出旁路。

- [ ] **Step 4: 运行 GREEN 与 Guard 全量**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd"`
Expected: 全部通过，现有安装/迁移/ACL 契约不变。

- [ ] **Step 5: 提交**

```bash
git add templates/install.cmd tests/WatchV1GuardTests.cs
git commit -m "feat: accept setup destination through install environment"
```

### Task 2: 安装器非 UI 核心与独立测试

**Files:**
- Create: `SetupWizard.cs`
- Create: `tests/SetupWizardTests.cs`
- Create: `tests/run_setup_tests.cmd`

**Interfaces:**
- Produces: `DestValidator.Validate(string)`、`InstallPlan`、`LogRedactor`、`InstallLauncher` 的纯 C# 3 实现；测试可检查 ProcessStartInfo 而不启动安装。

- [ ] **Step 1: 写核心 RED**

覆盖允许空格/括号/中文，拒绝相对/UNC/根目录/设备/换行/`!`/`^` 与 Vault/Staging；admin→`/silent /elevated`、user→`/silent /user`；dest 只在环境变量中，`NG_INSTALL_UI=1`；伪造 secret 日志被脱敏。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_setup_tests.cmd"`
Expected: SetupWizard 类型/入口不存在。

- [ ] **Step 3: 实现纯核心与 runner**

保持类职责小而明确，不创建窗口、不启动真实进程。ProcessStartInfo 不包含 dest 明文命令行，不复制安装算法，不读取真实注册表或生产日志。

- [ ] **Step 4: 运行 GREEN**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_setup_tests.cmd"`
Expected: 全部通过，.NET 3.5 编译零错误。

- [ ] **Step 5: 提交**

```bash
git add SetupWizard.cs tests/SetupWizardTests.cs tests/run_setup_tests.cmd
git commit -m "feat: add visual setup validation and launch planning"
```

### Task 3: 可视化界面与单次提权编排

**Files:**
- Modify: `SetupWizard.cs`
- Test: `tests/SetupWizardTests.cs`

**Interfaces:**
- Consumes: Task 2 的纯核心。
- Produces: 管理员自我 `runas` 一次、提升后 env 注入、用户模式已有 admin 安装预检、退出码+成功日志双门槛和防重复启动。

- [ ] **Step 1: 写编排 RED**

覆盖：未提权 admin 生成自身 runas 请求；提升后实例设置 NG_INSTALL_DEST 并调用 `/silent /elevated`；UAC 取消不降级为用户成功；用户模式已有 InstallMode=admin/Installed=1 被阻止；退出 0 但 ALREADY_ADMIN 不算成功；真正 `[RESULT] SUCCESS rc=0` 才完成。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_setup_tests.cmd"`
Expected: 提升与成功判定尚未实现。

- [ ] **Step 3: 实现原生 WinForms 与进程编排**

提供模式选择、路径只读框、FolderBrowserDialog、恢复默认、证据路径说明、安装/取消、脱敏进度日志和完成打开目录。按钮防重入，关闭 GUI 不杀子进程、不二次回滚。通过状态抽象 fake 测试注册表/进程，真实 UAC/UI 标 not_run。

- [ ] **Step 4: 运行 GREEN 与现有回归**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_setup_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd"`
Expected: 全部通过，无真实服务/注册表副作用。

- [ ] **Step 5: 提交**

```bash
git add SetupWizard.cs tests/SetupWizardTests.cs
git commit -m "feat: add visual setup wizard and single elevation flow"
```

### Task 4: 构建集成、文档与交付验证

**Files:**
- Modify: `build_all.bat`
- Modify: `使用手册.md`
- Test: `tests/SetupWizardTests.cs`

**Interfaces:**
- Produces: build_all 的 NetGuardSetup.exe 编译项与 GUI 使用说明；实际 csc 临时产物，不改 release。

- [ ] **Step 1: 写构建/文档 RED**

断言 build_all 包含 SetupWizard.cs 和 NetGuardSetup.exe 输出，手册包含目录选择、证据路径、`!`/`^` 限制、单次 UAC、已有管理员安装提示和 not_run 边界。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_setup_tests.cmd"`
Expected: 构建项或说明缺失。

- [ ] **Step 3: 实现构建项与文档**

将 SetupWizard 纳入现有 .NET 3.5 客户端编译段；不修改 release，不改变其他产品输出。文档明确 GUI 默认显式传目录，证据不随安装目录移动。

- [ ] **Step 4: 运行全量验证**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_setup_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watermark_rendering_tests.cmd"`
Run: `git diff --check`
Expected: 全部通过；以 build_all 相同 csc 参数输出 tests/bin/NetGuardSetup.exe 验证产品编译，完整 build_all 与真实 UI 为 not_run。

- [ ] **Step 5: 提交**

```bash
git add build_all.bat 使用手册.md tests/SetupWizardTests.cs
git commit -m "feat: integrate visual setup into client build"
```

## 完成边界

- 每任务独立 spec/quality 复审，最后做全分支复审；Critical/Important 必须关闭。
- 与办公性能任务的共享测试文件错开修改，禁止两个实施者同时编辑同一文件。
- 真实 UI/UAC/runas/XP/Win7/DPI/迁移验收后再决定是否扩大交付；未执行前均标 not_run。
