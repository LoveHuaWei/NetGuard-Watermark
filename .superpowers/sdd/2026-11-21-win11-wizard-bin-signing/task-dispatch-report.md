# 项 2 增量 2（勾选式跨部门下发 · 控制台 UI + 测试 + 文档交接）完成报告

## 交付与提交

| 增量 | SHA | 内容 |
|------|-----|------|
| 增量 1（前任已提交） | `e8348ea` | `POST /api/targeted/dispatch` + `tests/TargetedDispatchTests.cs`（原子批量范围变更），未改动 |
| 增量 2（本次提交） | `e4c6453` | `console/index.html`、`tests/ConsolePolicyPreviewTests.js`、`tests/ConsoleWorkspaceBrowserTests.js`、`.superpowers/sdd/2026-11-21-win11-wizard-bin-signing/task-dispatch-docs.md` |
| 本报告 | 后续单独提交（本报告写于 `e4c6453` 之后，不含自身 SHA） | `.superpowers/sdd/2026-11-21-win11-wizard-bin-signing/task-dispatch-report.md` |

提交信息 trailer：`Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>`。用显式 pathspec 提交（`git commit -m ... -- console/index.html tests/ConsolePolicyPreviewTests.js tests/ConsoleWorkspaceBrowserTests.js .superpowers/.../task-dispatch-docs.md`），未 `git add -A`，未碰另一个智能体所有文件（README.md / sign_all.cmd / tests/SetupWizardTests.cs / 使用手册.md / SingleFileInstaller* / build_singlefile_installer.cmd / run_singlefile_installer_tests.cmd）。未 merge / push / sign / package。

## 精确插入点（相对 `e8348ea` 的基线）

`console/index.html`（全部 ES5，单文件、零外链）：
- `:483` `#policyNav` 加 `<button class="pn-btn" onclick="pnGo('card-fleet','fleet')">勾选下发</button>`（不改 `pnGo` 映射）。
- `:948` 定向卡片说明、`:975` `.tgt-hint`：补勾选入口与精确 deviceId 优先级（设计 §6 的控制台文案）。
- `:1141-1151` `#card-fleet` 内、`#grpDispatch` 之后插入 `#selDispatch` 内联选择条（`display:none`、非 `card`）：`#selCount`、`#selPolicy`、`#selSteal`（默认 checked）、`#selAssign` / `#selUnassign` / 全选筛选结果 / `#selClear`、`#selMsg`（`.save-msg` + `aria-live="polite"`）、`.tgt-hint`（≤6 秒、离线下次上报、409/steal）。
- `:1163` `.fleet-toolbar` 新 `.ft-cell` 放 `#fleetDept`（`aria-label="按部门标签筛选终端"`、`onchange="fleetFilterChanged()"`）；`#fleetGroup` 补 `aria-label`。
- `:1194` `#fleetTable` 表头首列 `#fleetSelectAll`（`aria-label="全选本页终端"`）；`:1199` 空行 `colspan="10"→"11"`；`renderFleetRows()` 及 `refreshFleet()` 失败路径的 `colspan` 同步改 11；每行首 `<td>` 复选框带 `aria-label="选择终端 ..."`，参数走 `jsArgEsc`、文本走 `esc`，第一个 `button` 仍是「详情」。
- `:5085` `fleetState` 加 `dept:"all", checked:{}`（会话内、deviceId 键）；`:5199` `fleetFilterChanged()` 读 `fleetDept`；`:5215` `fleetFiltered()` 加 `(c.department||"") !== fleetState.dept`，放在既有 status/pol/group/q 组合链里（设计 §3.2 的顺序无关，全部 AND 组合）。
- `:5342` `refreshFleet()` 成功/失败路径调 `renderDeptSelect()`；`:5590` 新 `renderDeptSelect()`（`fleetState.cache` distinct 部门值、保留当前选择、部门消失回落 "all"）；`:5329` 失败路径也调 `renderSelectionBar()`。
- `:5721-5879` 新 JS（放在 `groupDispatch*` 之后）：`selectionDeviceIds` / `fleetDeviceChecked` / `fleetSelectAll`（迭代 `fleetFiltered()` **全量**，跨 100 行分页）/ `fleetSelectAllChanged` / `selectionClear` / `renderSelectionBar`（人数、陈旧勾选标记、按钮 disabled、表头 indeterminate）/ `renderSelectionPolicySelect`（由 `syncPolSelects():6003` 调用，从 `state.savedPolicies` 填）/ `selectionScopeTokens`（`split(/[,;\n\r| ]+/)` + lowercase + dedupe 等价 `ParseScope`）/ `selectionConflictCount` / `selectionSavedPolicyName` / `selectionDispatch` / `selectionAssign` / `selectionUnassign`。
- `:5836` 起 `selectionDispatch(mode)`：`confirm()` 列出台数 / 策略名 / 冲突台数 → `api("POST","/api/targeted/dispatch",{policyId,deviceIds,mode,steal},cb)`；409 `error==="conflict"` 时把 `conflicts[].deviceId → ruleId` 显示到 `#selMsg` 并**保留勾选集**；成功清空 `fleetState.checked`、`setMsg("selMsg","✔ ...",true)`、`renderFleetRows()`、`loadTargeted()`、`refreshFleet()`。`unassign` 用相同精确 ids，`policyId:""`、`steal:false`。`ids.length>1000` 前置拒绝（与服务端 `MaxSelectionDevices` 一致）。

`tests/ConsolePolicyPreviewTests.js`：`fakeServer()` 加 `dispatchResponse` 与 `POST /api/targeted/dispatch` 显式分支 + `lastDispatchPost()`；`:4146-4303` 加 `selectionPolicy` / `selectionClient` / `selectionConsole` 夹具与 4 个 `Fleet_*` 用例；`:5255` `TESTS` 注册 4 项（73 项总数）。

`tests/ConsoleWorkspaceBrowserTests.js`：`responseFor()` allowlist 加 `POST /api/targeted/dispatch` 返回（避开 `ZeroUnknownApis`）；`:675` 加 CDP 用例 `FleetCheckboxSelectionDispatchesExactDeviceId`（勾选 → 应用 → 断言 body 恰为 `{policyId,deviceIds:[FIXTURE_DEVICE],mode:"assign",steal:true}`），`LabelsLiveRegionsCardsAndCollapsibleTitlesAreKeyboardAccessible` 自动覆盖新控件。

文档交接稿 `task-dispatch-docs.md`：README §八 `> 分组定义存 ...`（当前 `:379`）与 `---`/`## 九`（`:383`）之间插【A】；README `:376` 与 使用手册 `:211` 的优先级行按【C】订正（补 `dept:`、区分分组/部门标签/精确选人）；使用手册 §六 `:213` 与 `---`/`## 七`（`:217`）之间插【B】（管理员步骤、离线/已卸载下次上报才生效、`/api/clients/{id}/sync` 不是推送）；使用手册 `:223` 页签速览补「勾选式跨部门下发」。不修改 `README.md` / `使用手册.md` 本身。

## RED → GREEN 证据

1. 起点（前任 WIP）：`node tests/ConsolePolicyPreviewTests.js` → `CONSOLE_TESTS=72 FAILURES=1`，`FAIL Fleet_DepartmentFilterCombinesAndSelectAllUsesFullFilteredSet: combined filters excluded the matching device`。
   诊断（临时 in-memory 导出 `fleetState` / `fleetFiltered()`，未改产品代码）：实现按 §3.2 正确组合 dept/group/status/pol/q；测试夹具把 `PC-000` 设为 `status:"offline"` + `lastHeartbeatTimestamp:0`，却又把 `fleetStatus` 设为 `online`，于是 `fleetFiltered()` 的 `st = live ? c.status : "offline"` 必然排除它，唯一满足四个筛选的是 `PC-001`。**是测试夹具/期望自相矛盾，不是产品 bug**；没有弱化断言。修法：夹具让 `PC-000` 在线、`PC-001` 归 HR 部门（其余 7 台各由 dept/group/status/pol 之一排除），并新增 `筛出 <b>1</b> 台` 断言钉住精确筛选结果；保留 `PC-000` 存在、其余 7 台全不出现、select-all 恰发 `["PC-000"]` 的原断言。结果 `CONSOLE_TESTS=73 FAILURES=0`。
2. 复审中发现的真实缺陷：成功后 `fleetState.checked={}` → `renderFleetRows()` → `renderSelectionBar()` 把面板 `display` 置 `none`，`setMsg("selMsg","✔ ...")` 的 6 秒提示用户看不见。修法 `renderSelectionBar()` 在 `ids.length===0` 但 `#selMsg` 非空时仍显示面板；加断言 `selDispatch.style.display === "block"`。
   - RED（临时把该行改回 `ids.length ? "block" : "none"` 后跑 `--filter`）：`FAIL ... 'none' !== 'block'`，`CONSOLE_TESTS=0 FAILURES=1`。
   - GREEN（恢复修复）：`PASS Fleet_CheckboxDispatchCrossDeptPersistsAcrossRefreshAndPaging`，`CONSOLE_TESTS=1 FAILURES=0`；随后全套 73 绿。
3. 增量 1 的 C# 端点用例（本次复跑）：`TARGETED_DISPATCH_TESTS=5 FAILURES=0`（`--suite TargetedDispatch`；该宿主默认 `Main` 仍转发 `EvidenceServerTests`，所以 EVIDENCE 套件不变）。

## 全套件逐行输出（最终工作树，`e4c6453` 提交后复跑）

命令形式：`MSYS2_ARG_CONV_EXCL='*' cmd.exe /c 'tests\run_setup_tests.cmd'`（其余三个 cmd 套件同形）、`node tests/ConsolePolicyPreviewTests.js`、`"C:/Users/songbinghao/AppData/Local/Microsoft/dotnet/dotnet.exe" run --project server-dotnet/NetGuardServer.Tests.csproj`。

```
SETUP_WIZARD_TESTS=105 FAILURES=0 LEFTOVER_DRIVES=0 LEFTOVER_ROOTS=0     RC=0
WATCH_V1_GUARD_TESTS=78 FAILURES=0                                        RC=0
WATCH_V1_CLIENT_TESTS=73 FAILURES=0                                       RC=0
RENDERING_TESTS=74 FAILURES=0                                            RC=0
CONSOLE_TESTS=73 FAILURES=0                                              RC=0
EVIDENCE_TESTS=108 FAILURES=0                                            RC=0
```

额外套件（非六套，但本功能的 C# 与真实 Chrome 验证）：

```
TARGETED_DISPATCH_TESTS=5 FAILURES=0                                      RC=0   (dotnet run ... -- --suite TargetedDispatch)
BROWSER_TESTS=12 FAILURES=0 UNCAUGHT=0 EXTERNAL=0 UNKNOWN_API=0           RC=0   (node tests/ConsoleWorkspaceBrowserTests.js)
BROWSER_ORIGIN=http://172.16.91.29:55031 REAL_HTML=console/index.html ISOLATED_TOKEN=true DEFAULT_CREDENTIALS=false
```

`git diff --check`（全工作树，含另一智能体未提交的修改）→ 无输出，`RC=0`。`git diff --check -- console/index.html tests/ConsolePolicyPreviewTests.js tests/ConsoleWorkspaceBrowserTests.js` 同样 `RC=0`。

## 设计约束复核

- 无新增首屏 GET：`assertInitialWorkspaceRequests` 与 Chrome `ZeroUnknownApis...` 全绿；新代码只在按钮点击后发 POST，筛选/渲染不请求。
- 无新 tab/card/dialog：`class="card"` 计数仍 21；`#selDispatch` 是内联面板，沿用 `border:1px solid #c9d8f5;background:#f4f8ff;display:none`。
- ES5：`console/index.html` 新增行无 `=>` / 反引号 / `const` / `let` / `fetch` / grid / flex / gap / CSS vars / 外链；`Workspace_LegacyFallbackAndAccessibility` 绿。
- 无障碍：新 input/select 全部显式 `aria-label`（`fleetDept`、`selPolicy`、`selSteal`、`fleetSelectAll`、行复选框），`#selMsg` 是 `.save-msg` 且 `aria-live="polite"`；Chrome 无障碍用例绿。
- 选择态：会话内 `fleetState.checked`（deviceId 键），跨 100 行分页、10s tick/`refreshFleet` 缓存整体替换、部门筛选切换不丢；陈旧 id 计数显示；表头全选走 `fleetFiltered()` 全量（101 台用例钉住第 101 台）。
- 写路径：`confirm()` 台数/策略名/冲突数 → 单个原子端点；409 保留勾选；`unassign` 精确 ids；成功 `loadTargeted()` + `refreshFleet()`。

## 关注点 / 未做事项

- 共享 worktree：另一智能体在同一目录实现单文件安装器，期间它提交了 `f920260`（安装器验证文档），且 `README.md` / `sign_all.cmd` / `tests/SetupWizardTests.cs` / `使用手册.md` 等仍有其未提交修改。`run_setup_tests.cmd` 会读这些文件，本次实测精确输出 `SETUP_WIZARD_TESTS=105 FAILURES=0 LEFTOVER_DRIVES=0 LEFTOVER_ROOTS=0`（RC=0）；我没有编辑它们。若对方之后继续改，合并前需重跑六套。
- 依台账约束未跑 `build_all.bat`、未改 `build_all.bat` / `install.cmd`、未签名/组包；`console/index.html` → `release/server/index.html` 的 "Console v3.0" 门禁复制和 `WatermarkServer.exe` / Kylin net8 重发布仍需在交付阶段执行（设计 §7）。
- 文档只写交接稿 `task-dispatch-docs.md`，README/使用手册的粘贴由另一智能体执行；订正后的优先级行为与 `ResolveTargetedPolicy` 一致，但**本文档不修改** `README.md` 既有的旧优先级行，需由文档负责人粘贴【C】。
- 能力边界已在交接稿如实写明：legacy 心跳/`/api/policy` 免认证且身份自报 → 精确选人不是安全边界；无推送、离线终端下次上报生效、`/api/clients/{id}/sync` 只是状态回显；无命名选人集/整批撤销；回滚与 `groupHasTargeted` 子串假阳性的既有局限；一次批量 bump 全局 rev 会让默认终端短暂「滞后」。
- 未做 `tests/server_smoke.sh` / `tests/ng_watch_load.py` 实机负载（设计 §5 标为"有余力"），本轮以六套 + C# 端点用例 + 真实 Chrome CDP 为验收证据。
