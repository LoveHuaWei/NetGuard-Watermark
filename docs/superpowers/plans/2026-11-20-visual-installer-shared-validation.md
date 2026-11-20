# 可视化安装器共享路径校验实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 用一个 .NET 3.5 C# 核心统一 GUI 与 install.cmd 的目的地、Vault/Staging、reparse 和 SUBST 校验，替换脆弱的批处理字符串实现。

**Architecture:** NetGuardSetup.exe 提供 `--validate-dest` 无界面入口和后续 GUI。校验通过环境变量接收目的地与证据根，使用 GetLongPathName、FileAttributes.ReparsePoint 和 QueryDosDevice；install.cmd 仅保留参数收集和调用。

**Tech Stack:** Windows 7/XP、.NET Framework 3.5、C# 3、WinForms、Win32 API、现有 Guard/Setup 测试。

**Spec:** `docs/superpowers/specs/2026-11-20-visual-installer-validation-design.md`

## Global Constraints

- 不修改证据路径、ACL、迁移/回滚、UAC 次数或性能优化结果；不内嵌 secret，不读取生产日志/注册表。
- Windows 7/XP、.NET 3.5、C# 3；禁止 async/await、Task、LINQ 和高版本 API。
- 不创建/执行临时 PowerShell 或安装探针；测试仅使用独立临时目录、链接和映射并清理。
- 不运行完整 build_all、不修改 release、不 merge/push；真实 XP/UAC/完整安装为 not_run。
- 每项先 RED 后 GREEN、选择性暂存、独立复审。

## Review Focus

1. 8.3/末尾点/空格/双点别名必须与 GetLongPathName 和 reparse 属性联合处理，不能只比较输入文本。
2. 目的地、Vault、Staging 任一组件为 reparse 或任一盘符为 SUBST 时均拒绝，缺失尾部只回退最近现存祖先。
3. 规范化/读取异常失败关闭，不能变成接受；早期 `echo %*` 限制不得被误称已修。
4. GUI 与批处理必须共用同一核心，install.cmd 不得保留第二套别名/工具判断。
5. ANSI/GBK、参数优先级、空 `/dest`、提权参数形状和接收端隔离日志保持。

---

### Task 1: 共享校验核心与独立测试

**Files:**
- Create: `SetupWizard.cs`
- Create: `tests/SetupWizardTests.cs`
- Create: `tests/run_setup_tests.cmd`

**Interfaces:**
- Produces: `DestValidator.Validate(string destination, string vault, string staging, out string error)` 与 `NetGuardSetup --validate-dest`；输入来自 NG_INSTALL_DEST/NG_VAULT/NG_STAG，返回 0=有效、11=拒绝、12=无法安全验证。

- [ ] **Step 1: 写核心 RED**

覆盖普通/空格/括号/中文、相对/UNC/根/设备/空值、元字符、`..`、末尾点/空格、8.3、目的地与证据根 junction、三盘 SUBST、缺失尾部和读取异常。只使用隔离临时目录与 Win32 创建/清理 API 或 cmd 内建命令，不运行 install.cmd。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_setup_tests.cmd"`
Expected: 共享类型/入口不存在。

- [ ] **Step 3: 实现统一校验**

使用 Path.GetFullPath、GetLongPathName、FileAttributes.ReparsePoint 和 QueryDosDevice，按 spec 规则比较相等/包含/祖先；任何异常失败关闭。GUI 尚未实现。

- [ ] **Step 4: 运行 GREEN**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_setup_tests.cmd"`
Expected: 全部通过且临时资源清理，真实 Vault/System32/日志不变。

- [ ] **Step 5: 提交**

```bash
git add SetupWizard.cs tests/SetupWizardTests.cs tests/run_setup_tests.cmd
git commit -m "feat: add shared install destination validator"
```

### Task 2: install.cmd 改为调用共享核心

**Files:**
- Modify: `templates/install.cmd`
- Test: `tests/WatchV1GuardTests.cs`

**Interfaces:**
- Consumes: Task 1 的 `--validate-dest` 与环境变量契约。

- [ ] **Step 1: 写批处理契约 RED**

确认共享调用在日志/管理员检测前、/dest 优先、显式空值拒绝、env-only 提权参数形状正确，旧批处理别名/reparse/SUBST 比较实现已移除，ANSI/GBK 不变。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd" --filter Install_`
Expected: 旧字符串实现仍存在或共享调用缺失。

- [ ] **Step 3: 用共享调用替换复杂校验**

保留参数遍历、显式优先级、默认可选路径、提权和 phase=dest；用 NetGuardSetup.exe --validate-dest 替代所有 Vault/Staging 别名、reparse 和 SUBST 文本判断。保持 ASCII 插入和原编码。

- [ ] **Step 4: 运行 GREEN 与 Guard 全量**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_setup_tests.cmd"`
Expected: 全部通过；真实日志不变。

- [ ] **Step 5: 提交**

```bash
git add templates/install.cmd tests/WatchV1GuardTests.cs
git commit -m "refactor: delegate install destination checks to shared validator"
```

### Task 3: 可视化界面与单次提权

**Files:**
- Modify: `SetupWizard.cs`
- Test: `tests/SetupWizardTests.cs`

- [ ] **Step 1: 写 UI/编排 RED**

覆盖管理员自我 runas 一次、提升后 env 注入、用户模式已有 admin 安装预检、UAC 取消不误报、退出码+成功日志双门槛、防重复启动和日志脱敏。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_setup_tests.cmd"`
Expected: UI/编排未实现。

- [ ] **Step 3: 实现原生 WinForms**

提供模式、FolderBrowserDialog、默认路径、真实证据路径说明、安装/取消、进度日志和完成打开目录；复用 DestValidator，不复制安装算法，关闭 GUI 不杀子进程或二次回滚。

- [ ] **Step 4: 运行 GREEN 与 Guard**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_setup_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd"`
Expected: 全部通过，真实 UAC/UI not_run。

- [ ] **Step 5: 提交**

```bash
git add SetupWizard.cs tests/SetupWizardTests.cs
git commit -m "feat: add visual setup wizard and single elevation flow"
```

### Task 4: 构建、文档与最终验证

**Files:**
- Modify: `build_all.bat`
- Modify: `使用手册.md`
- Test: `tests/SetupWizardTests.cs`

- [ ] **Step 1: 写构建/文档 RED 并实现到 GREEN**

断言 build_all 编译 NetGuardSetup.exe，手册包含目录选择、共享校验、元字符限制、单次 UAC、已有管理员安装提示和 not_run。用相同 csc 参数输出 tests/bin/NetGuardSetup.exe 验证，完整 build_all 不运行。

- [ ] **Step 2: 全量验证与提交**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_setup_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watermark_rendering_tests.cmd"`
Run: `git diff --check`

```bash
git add build_all.bat 使用手册.md tests/SetupWizardTests.cs
git commit -m "feat: integrate visual setup into client build"
```

## 完成边界

- 每任务独立 spec/quality 复审，最后全分支复审；Critical/Important 必须关闭。
- 不再恢复旧批处理别名/reparse/SUBST 字符串实现，旧提交仅作为历史教训。
- 真实 UI/UAC/runas/XP/Win7/DPI/迁移验收后再扩大交付；未执行前均标 not_run。
