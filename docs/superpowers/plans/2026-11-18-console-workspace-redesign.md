# NetGuard B 版七工作区控制台实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在不改变现有业务接口和安全语义的前提下，将控制台迁移为经批准的 B 版七工作区，并统一视觉、预览和跨模块排障体验。

**Architecture:** 保留 `console/index.html` 单文件和现有 DOM/API，通过 DOM 搬迁而非克隆组成七工作区。扩展 `switchTab` 和现有轮询路由，逐区迁移并逐区测试，最后增加黑白蓝可读性预览、旧浏览器回退和真实 Chrome 验收。

**Tech Stack:** HTML、原生 CSS、JavaScript ES5、Node.js VM 测试、真实 Chrome CDP（仅测试，不新增运行依赖）。

**Spec:** `docs/superpowers/specs/2026-11-18-console-workspace-redesign-design.md`

## Global Constraints

- 仅修改 `console/index.html`、`tests/ConsolePolicyPreviewTests.js`，以及 Task 9 新建 `tests/ConsoleWorkspaceBrowserTests.js`；其它文件需要变更时必须先回到计划补充。
- 保持所有现有卡片、输入、表格 body、弹层和业务函数 ID 唯一；采用 DOM 搬迁，禁止复制卡片造成重复 ID。
- 保持 `dispatchPolicy`、`savePolicyOnly`、`reloadFromServer`、徽标、截图、存证、定向、分组下发的字段集合、请求路径和确认语义不变。
- Watch 继续只读；不把设备名、用户名、IP、证据标识、搜索词或 secret 写入 URL、日志或原型数据。
- 生产代码只用 ES5 和旧浏览器可回退 CSS；禁止依赖 CSS 变量、grid、flex gap、oklch、mask、backdrop-filter、ES6+、框架、在线字体或外链资源。
- 原型中的 35% 和模拟数字不是生产默认；概览只显示现有接口或已加载数据明确支持的值。
- 黑白蓝预览不读取真实屏幕像素、不模拟或保证手机实拍；双显示器确定性预览必须保留。
- 每任务先写失败测试再实现，选择性暂存，不 merge/push；每个提交尾行必须是 `Co-Authored-By: Kimi <noreply@anthropic.com>`；每任务后独立 spec/quality 复审，最终做全分支复审。
- Win7、奇安信旧内核、生产 ACL、混合 DPI 和手机实拍未实际执行前一律标记 `not_run`。

## Review Focus

1. DOM 搬迁造成重复/丢失 ID、隐藏卡片或重复初始化 —— Task 1 的 `Workspace_InventoryHasUniqueCardsAndSingletons`，其余任务的归属测试。
2. 轮询仍指向旧页签导致数据停更或隐藏页重复请求 —— Task 1、5、6 的可见性轮询测试。
3. 统一按钮把脏编辑器值带入徽标、截图、存证或定向请求 —— Task 2、3、6 的解耦测试。
4. B 版美化引入旧内核不支持的布局或无可用回退 —— Task 9 的 `Workspace_LegacyFallbackAndAccessibility`。
5. 预览/概览使用模拟值冒充真实数据，或暗示手机实拍保证 —— Task 1 的真实数据来源测试与 Task 8 的零 mutation/免责声明测试。

---

### Task 1: 七工作区骨架、概览与管理员设置

**Files:**
- Modify: `console/index.html`
- Test: `tests/ConsolePolicyPreviewTests.js`

**Interfaces:**
- Consumes: 现有 `switchTab(name)`、`loadSummary()`、`refreshFleet()`、`refreshAdmins()`、`pnGo(cardId, tabName)`。
- Produces: `WORKSPACE_NAV` 路由表、`workspaceForTab(name)`、`restoreTabFromHash()`、`tab-overview`、`tab-settings`；`switchTab` 新增 `overview/settings`，并接受现有 `logs` 子路由。

- [ ] **Step 1: 写失败测试**

新增：

- `Workspace_InventoryHasUniqueCardsAndSingletons`：21 张业务卡片归属唯一，所有 ID 唯一，`bootGate/banner/previewZoomMask/loginMask` 全局单例唯一。
- `Workspace_ShellRoutesOverviewAndSettings`：七个一级导航；`overview` 调用现有 summary/fleet 数据源，`settings` 保留管理员和 FAQ；`audit/logs` 均高亮“审计与日志”；概览激活时定时 `tick` 仍刷新 fleet，隐藏页面暂停。
- `Workspace_HashRestoreNeverIncludesSensitiveFilters`：hash 只恢复路由标识，拒绝设备、用户、IP、查询词和证据标识。

- [ ] **Step 2: 运行 RED**

Run: `node tests/ConsolePolicyPreviewTests.js --filter Workspace_`
Expected: 新测试因七工作区路由、概览/设置 pane 和唯一归属缺失而 FAIL；既有测试保持 PASS。

- [ ] **Step 3: 实现骨架与两个工作区**

- 用左侧七项替代原顶部一级页签，保留现有 pane ID 并新增 `tab-overview`、`tab-settings`。
- 将终端指标和当前截图摘要移入概览；将 `card-admins`、`card-faq` 移入设置；其它卡片暂留原 pane，按目标导航可访问。
- `workspaceForTab(name)` 返回唯一一级工作区；`switchTab` 负责 pane、导航和现有刷新，`overview` 调 `loadSummary/refreshFleet`，`settings` 调 `refreshAdmins`；定时 `tick` 在概览激活且页面可见时同样刷新 fleet，隐藏页面保持暂停。
- `restoreTabFromHash()` 只接受 `overview/policy/fleet/audit/logs/capture/deploy/settings`，不包含任何筛选值。
- 概览只读，不显示伪造指标或业务下发按钮；设置保留原账户操作和顶栏登录逻辑。

- [ ] **Step 4: 运行 GREEN 与既有回归**

Run: `node tests/ConsolePolicyPreviewTests.js --filter Workspace_`
Expected: 新增测试全部 PASS。
Run: `node tests/ConsolePolicyPreviewTests.js`
Expected: 全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add console/index.html tests/ConsolePolicyPreviewTests.js
git commit -m "feat: add workspace shell overview and settings"
```

### Task 2: 策略编辑、独立标语与双屏预览

**Files:**
- Modify: `console/index.html`
- Test: `tests/ConsolePolicyPreviewTests.js`

**Interfaces:**
- Consumes: Task 1 路由；现有 `pnGo`、`dispatchPolicy`、`dispatchBadgePolicy`、`renderPreview`。
- Produces: `switchPolicyView(view)`，本任务支持 `style`、`badge`；容器 `policy-style`、`policy-badge`，Task 3 扩展 `saved/history`。

- [ ] **Step 1: 写失败测试**

- `Policy_EditorAndBadgeViewsKeepIndependentDispatch`：切换两个视图不丢 ID；平铺与徽标请求字段保持独立，脏平铺值不进入徽标 POST。
- `Policy_DualMonitorPreviewRemainsAvailable`：DISPLAY1/2、样本来源、负原点、枚举交换和放大预览仍可调用。

- [ ] **Step 2: 运行 RED**

Run: `node tests/ConsolePolicyPreviewTests.js --filter Policy_EditorAndBadgeViewsKeepIndependentDispatch`
Expected: 因策略内部视图和独立导航尚未建立而 FAIL。

- [ ] **Step 3: 实现策略内部视图**

将 `card-basic/card-tile/card-preview` 归入 `policy-style`，`badgeCard` 归入 `policy-badge`。`switchPolicyView` 只改变策略内部显示和 ARIA，不触发任何 POST；已保存/定向/历史在 Task 3 前仍可通过原锚点访问。保持高级排版折叠、双屏预览和独立徽标按钮。

- [ ] **Step 4: 运行 GREEN 与全量回归**

Run: `node tests/ConsolePolicyPreviewTests.js --filter Policy_`
Expected: 相关测试全部 PASS。
Run: `node tests/ConsolePolicyPreviewTests.js`
Expected: 全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add console/index.html tests/ConsolePolicyPreviewTests.js
git commit -m "feat: organize policy editor and badge workspaces"
```

### Task 3: 策略库、定向、有效策略与历史

**Files:**
- Modify: `console/index.html`
- Test: `tests/ConsolePolicyPreviewTests.js`

**Interfaces:**
- Consumes: Task 2 `switchPolicyView(view)`。
- Produces: `policy-saved`、`policy-history`；统一动作组仍直接调用 `dispatchPolicy/savePolicyOnly/reloadFromServer`。

- [ ] **Step 1: 写失败测试**

- `Policy_LibraryTargetedHistoryUseExistingRoutes`：策略库、定向、有效策略和历史归属正确，载入/解除/回滚请求路径不变。
- `Policy_UnifiedActionsDoNotLeakDirtyFields`：统一主按钮、仅保存、撤销修改及徽标/截图/存证操作各自只提交原字段集合。

- [ ] **Step 2: 运行 RED**

Run: `node tests/ConsolePolicyPreviewTests.js --filter Policy_UnifiedActionsDoNotLeakDirtyFields`
Expected: 因统一动作组及库/历史内部视图未完成而 FAIL。

- [ ] **Step 3: 实现策略闭环**

扩展 `switchPolicyView` 到 `saved/history`；将 `card-saved/card-targeted/card-effprev` 归入 saved，`card-history` 归入 history。上收唯一平铺动作组，保留原函数和确认。终端/分组跨链可预填有效策略或定向清单，但不自动下发。

- [ ] **Step 4: 运行 GREEN 与全量回归**

Run: `node tests/ConsolePolicyPreviewTests.js`
Expected: 全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add console/index.html tests/ConsolePolicyPreviewTests.js
git commit -m "feat: unify policy library targeting and history"
```

### Task 4: 终端、分组与详情跨链

**Files:**
- Modify: `console/index.html`
- Test: `tests/ConsolePolicyPreviewTests.js`

**Interfaces:**
- Consumes: `fleetState.cache`、`groupState`、`refreshFleet/refreshGroups`。
- Produces: `openFleetDetail(deviceId)`、`saveDept(deviceId, dept)`、`syncGroupEditorFromRaw(raw)`、`serializeGroupEditor()`；`editDept` 保留兼容入口，`saveGroups` 仍 POST `/api/groups`。

- [ ] **Step 1: 写失败测试**

- `Fleet_DetailInlineDeptUsesExistingEndpoint`：详情来自 `fleetState.cache`；内联保存 trim/截断 32 字并 POST `/api/clients/<encodeURIComponent(deviceId)>/dept`，不依赖 `window.prompt`。
- `Fleet_GroupEditorRoundTripPreservesOrderAndScope`：分组表格与 raw 文本双向映射保持顺序、颜色、备注和匹配优先级。
- `Fleet_CrossLinksDoNotDispatchUnsavedPolicy`：有效策略、审计和分组转定向只导航/预填，不产生 mutation。

- [ ] **Step 2: 运行 RED**

Run: `node tests/ConsolePolicyPreviewTests.js --filter Fleet_`
Expected: 因详情、内联保存和分组序列化接口缺失而 FAIL。

- [ ] **Step 3: 实现终端详情与分组编辑**

`openFleetDetail` 按 deviceId 查找当前缓存并填充唯一详情面板；`saveDept` 提取原 `editDept` 请求逻辑；`syncGroupEditorFromRaw/serializeGroupEditor` 保持 `名称|类型|匹配|颜色|备注` 原格式和顺序，`saveGroups` 使用同一请求体。保留 CSV、筛选、分页、健康点和分组下发。

- [ ] **Step 4: 运行 GREEN 与全量回归**

Run: `node tests/ConsolePolicyPreviewTests.js`
Expected: 全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add console/index.html tests/ConsolePolicyPreviewTests.js
git commit -m "feat: connect fleet details groups and policy views"
```

### Task 5: 审计、客户端错误与服务端日志合并

**Files:**
- Modify: `console/index.html`
- Test: `tests/ConsolePolicyPreviewTests.js`

**Interfaces:**
- Consumes: `refreshAudit`、`refreshClientErrors`、`refreshLogs`、Task 1 导航。
- Produces: `auditViewState = { current: "events" }`、`switchAuditView(view)`，view 仅 `events/client/logs`；更新 `logsTabActive()`。

- [ ] **Step 1: 写失败测试**

- `Audit_ParentAndSubviewsShareOneNavigationEntry`：三个子视图切换无重复卡片，logs 仍使用 `tab-logs`，父项始终高亮。
- `Audit_PollingRunsOnlyForVisibleSubview`：events/client/logs 只执行各自可见刷新；隐藏子视图和 `document.hidden` 均暂停，logs 手动打开仍立即刷新。

- [ ] **Step 2: 运行 RED**

Run: `node tests/ConsolePolicyPreviewTests.js --filter Audit_`
Expected: 因子视图状态和可见性轮询未实现而 FAIL。

- [ ] **Step 3: 实现审计子路由与轮询**

将 `clientErrCard` 纳入 client 子视图，保留 `card-logs` 于 `tab-logs`。`switchAuditView` 统一处理路由、显示和立即刷新；`logsTabActive` 同时检查 logs 子状态和实际 pane。保留实时/历史、列筛选、排序、分页、复制、每页条数和自动刷新。

- [ ] **Step 4: 运行 GREEN 与全量回归**

Run: `node tests/ConsolePolicyPreviewTests.js`
Expected: 全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add console/index.html tests/ConsolePolicyPreviewTests.js
git commit -m "feat: merge audit client errors and server logs"
```

### Task 6: 截图、存证与证据跨链

**Files:**
- Modify: `console/index.html`
- Test: `tests/ConsolePolicyPreviewTests.js`

**Interfaces:**
- Consumes: Task 5 `switchAuditView`、现有 `refreshShotStats/refreshEvidenceIndex`、截图/存证下发函数。
- Produces: capture 可见时存证统计刷新；`showShotsOnly()` 先 `switchAuditView("events")` 再筛选 `shot_archived`。

- [ ] **Step 1: 写失败测试**

- `Capture_VaultPollingAndEvidenceLinksSurviveMove`：capture 激活才刷新 `refreshShotStats`，审计不再重复刷新；存证统计唯一；跨链先显示事件表再筛选。
- `Capture_IndependentDispatchDoesNotIncludeWatermarkEdits`：四模式、覆盖定向复选框、vault 字段及两个 POST 请求体完全保持，平铺/徽标脏值不得进入。

- [ ] **Step 2: 运行 RED**

Run: `node tests/ConsolePolicyPreviewTests.js --filter Capture_`
Expected: 因统计迁移和 capture 可见性轮询未完成而 FAIL。

- [ ] **Step 3: 实现截图与存证工作区**

将 `shotBanner` 单一实例迁入 capture，保留四模式、覆盖定向复选框、存证参数、既有证据行取回/轮询/解密/预览/复制命令。更新 `switchTab/tick/auditTick`，capture 可见刷新统计，审计只保留自身事件与证据索引刷新。

- [ ] **Step 4: 运行 GREEN 与全量回归**

Run: `node tests/ConsolePolicyPreviewTests.js`
Expected: 全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add console/index.html tests/ConsolePolicyPreviewTests.js
git commit -m "feat: integrate capture vault and evidence workflows"
```

### Task 7: 部署、Watch 与防护模型整合

**Files:**
- Modify: `console/index.html`
- Test: `tests/ConsolePolicyPreviewTests.js`

**Interfaces:**
- Consumes: Task 1 已迁出的管理员/FAQ、现有 `refreshWatchStatus()`。
- Produces: 部署时间线、只读 Watch 状态区和防护矩阵；不新增业务函数。

- [ ] **Step 1: 写失败测试**

`Deploy_WatchReadonlyAndAdminActionsRemainSeparated`：部署只含部署/Watch/防护；管理员只在 settings；Watch 打开和定时刷新只有 GET `/api/watch/status`，FAQ 链接使用新工作区。

- [ ] **Step 2: 运行 RED**

Run: `node tests/ConsolePolicyPreviewTests.js --filter Deploy_`
Expected: 因工作区归属和导航链接未整理而 FAIL。

- [ ] **Step 3: 实现部署工作区**

将部署步骤改为编号时间线，Watch 改为只读状态块并保留立即刷新，防护与合规警示置底。不得增加 Watch 编辑、下发或身份修改控件。

- [ ] **Step 4: 运行 GREEN 与全量回归**

Run: `node tests/ConsolePolicyPreviewTests.js`
Expected: 全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add console/index.html tests/ConsolePolicyPreviewTests.js
git commit -m "feat: clarify deployment watch and protection views"
```

### Task 8: 黑白蓝可读性与放大预览联动

**Files:**
- Modify: `console/index.html`
- Test: `tests/ConsolePolicyPreviewTests.js`

**Interfaces:**
- Consumes: 现有 `mixPreviewInk`、`buildDualPreviewEffectiveFlat`、`renderZoomPreview`、`onStyleChange`。
- Produces: `buildReadabilityPreviewModel(flat)`、`renderReadabilityPreview()`；场景固定 black=20、white=220、blue=96 亮度样本。

- [ ] **Step 1: 写失败测试**

- `ReadabilityPreview_UsesCandidateStyleWithoutMutation`：三个场景使用当前候选透明度、混色和描边；不产生任何请求、不读屏幕像素，包含“不保证手机实拍”说明。
- `ZoomPreview_ReRendersWhileOpacityChanges`：放大层打开时改变透明度会增加重绘，关闭时不做无谓重绘；双屏签名和既有 golden 操作不变。

- [ ] **Step 2: 运行 RED**

Run: `node tests/ConsolePolicyPreviewTests.js --filter ReadabilityPreview_`
Expected: 因三场景模型/渲染器不存在而 FAIL。

- [ ] **Step 3: 实现两类互补预览**

`buildReadabilityPreviewModel` 使用 black/white/blue 固定场景与当前 flat；`renderReadabilityPreview` 复用现有混色/描边/透明度逻辑。`onStyleChange` 同步新预览，并仅在 `previewZoomMask` 打开时调用 `renderZoomPreview`。不引入摄像头、屏幕读取或“实拍保证”文案。

- [ ] **Step 4: 运行 GREEN 与全量回归**

Run: `node tests/ConsolePolicyPreviewTests.js`
Expected: 全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add console/index.html tests/ConsolePolicyPreviewTests.js
git commit -m "feat: add linked black white blue readability previews"
```

### Task 9: 旧内核视觉回退、可访问性与真实浏览器验收

**Files:**
- Modify: `console/index.html`
- Test: `tests/ConsolePolicyPreviewTests.js`
- Create: `tests/ConsoleWorkspaceBrowserTests.js`

**Interfaces:**
- Consumes: 前八任务全部工作区。
- Produces: 统一视觉/响应式/键盘和焦点行为；真实 Chrome + 隔离内存 API 验收脚本，不连接生产服务。

- [ ] **Step 1: 写失败测试**

- `Workspace_LegacyFallbackAndAccessibility`：无 CSS 变量/grid/flex gap/oklch/mask/backdrop-filter/ES6+ 依赖；启动层有纯色回退；label-for、tab/ARIA、aria-live、dialog 和焦点恢复存在。
- `Workspace_ViewportAndKeyboardInteractions`：viewport 为 `width=device-width, initial-scale=1`；窄屏回退不依赖 sticky；Enter/Space 可操作卡片，ESC 关闭并恢复焦点。
- `Workspace_LoadingEmptyAndErrorStatesNeverInventData`：加载、空数据、离线和部分接口失败均有明确状态与重试，不用模拟数字填充，不把失败显示为健康。

在 `tests/ConsoleWorkspaceBrowserTests.js` 新建真实 Chrome + 隔离内存 API 验收脚本及断言，覆盖七工作区、内部页签、详情/弹层、解耦 POST、黑白蓝/双屏预览、窄屏和无未捕获异常。

- [ ] **Step 2: 运行 RED**

Run: `node tests/ConsolePolicyPreviewTests.js --filter Workspace_LegacyFallbackAndAccessibility`
Expected: 因兼容回退和语义/键盘支持不足而 FAIL。
Run: `node tests/ConsoleWorkspaceBrowserTests.js`
Expected: 因正式七工作区、兼容回退或交互断言尚未满足而 FAIL；记录具体失败断言，不得把脚本缺失或环境错误写成产品通过。

- [ ] **Step 3: 实现视觉回退与浏览器验收**

统一浅色 B 版色值、间距、表格、按钮和状态；用 inline-block/float/table-cell 替代不兼容写法，viewport 改 `width=device-width, initial-scale=1`。补 label、ARIA、键盘和 dialog 焦点管理。为各工作区统一加载、空数据、离线和部分失败状态，接口失败不得伪造数字或健康状态。浏览器脚本使用真实 `console/index.html`、隔离内存 API 和实际绑定地址 `172.16.91.29`，不使用默认凭据或生产数据。

- [ ] **Step 4: 运行 GREEN 与最终回归**

Run: `node tests/ConsolePolicyPreviewTests.js`
Expected: 全部 PASS。
Run: `node tests/ConsoleWorkspaceBrowserTests.js`
Expected: 七工作区及全部断言 PASS、零未捕获异常、零外部资源请求。
Run: `cmd /c tests\run_watermark_rendering_tests.cmd`
Run: `cmd /c tests\run_watch_v1_client_tests.cmd`
Run: `cmd /c tests\run_watch_v1_guard_tests.cmd`
Expected: 各套件全部 PASS，证明控制台改造未影响既有客户端契约。

- [ ] **Step 5: 提交**

```bash
git add console/index.html tests/ConsolePolicyPreviewTests.js tests/ConsoleWorkspaceBrowserTests.js
git commit -m "feat: finish accessible legacy compatible workspace UI"
```

## 最终验收边界

- 完成九任务后执行全分支独立 spec/quality 复审，修复全部 Critical/Important 后再考虑交付。
- 真实 Chrome 夹具只证明前端行为，不证明生产 ACL、真实 Watch/证据或旧浏览器现场通过。
- Win7、奇安信旧内核、混合 DPI 和手机实拍必须另行实测并记录；未执行即为 `not_run`。
- 未完成现场门槛前，不宣称全部验收通过，不合并到主分支，不推送。
