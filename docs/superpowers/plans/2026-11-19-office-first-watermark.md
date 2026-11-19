# 可调办公优先水印采样与重绘优化实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 新增默认 6000ms、范围 2000–60000ms 的可调 smart 采样参数，并保证多屏同一轮反色变化最多触发一次真实全帧。

**Architecture:** 通过现有策略链路传播独立的 `adaptiveIntervalMs`/`adaptive_interval_ms`，不复用内容刷新参数。客户端分别保存 smart 配置与实际采样间隔，采样 worker 增加轮级事件，窗体只由该事件请求反色重绘。

**Tech Stack:** Windows 7/XP、.NET Framework 3.5、C# 3、WinForms、GDI+、UpdateLayeredWindow、Watch v1、现有 JS 控制台测试。

**Spec:** `docs/superpowers/specs/2026-11-19-office-first-watermark-design.md`

## Global Constraints

- 不隐藏水印、不削弱 WDA、不改变透明度、DPI、负原点、local/global、格桶迟滞或最后可信帧语义。
- `adaptiveIntervalMs` 默认 6000、范围 2000–60000；fast=2000、eco=10000；不得复用 `watermarkRefreshMs`。
- 不引入动态退避、全局键鼠钩子、async/await、Task、LINQ、高版本 API 或第三方依赖。
- 不新增抓屏，不记录像素、水印正文、用户、部门或设备 secret。
- 不创建或执行临时 PowerShell/解密脚本；只使用已审计源码测试和编译工具。
- 每项先 RED 后 GREEN、选择性暂存、独立复审，不 merge/push；真实办公与手机实拍均标 `not_run`。

## Review Focus

1. 旧 durable 状态：只允许“缺少 scope/perf/interval”与“已有 scope/perf、仅缺 interval”两类，分别验证旧哈希，其他缺失 fail closed。
2. smart 配置与档位切换：smart→fast/eco→smart 必须恢复最后配置，不能从实际 fast/eco 间隔反推 smart 值。
3. 非法/缺键：服务端与 SafeBaseline 默认 6000，客户端非法输入保留现值，旧二进制忽略未知键。
4. 双屏同轮变化：逐屏兼容事件可各一次，但轮级事件和真实呈现必须各一次；拒绝/无变化轮为零。
5. 解耦与渲染：独立按钮不得携带未保存字段；奇分辨率、负原点、透明度、period 失败和 WDA 竞态不得变化。

---

### Task 1: 新增可调采样策略字段与控制台输入

**Files:**
- Modify: `WatermarkServer.cs`
- Modify: `WatermarkServer.PolicyV1.cs`
- Modify: `WatermarkClient.PolicyCacheV1.cs`
- Modify: `console/index.html`
- Test: `tests/WatchV1ServerTests.cs`
- Test: `tests/WatchV1ClientTests.cs`
- Test: `tests/ConsolePolicyPreviewTests.js`

**Interfaces:**
- Produces: 顶层 JSON `adaptiveIntervalMs`、KV `adaptive_interval_ms`，默认 6000、范围 2000–60000；flat/KV/effective/targeted/SafeBaseline 全链路传播。
- Produces: 控制台 `#f_adaptiveIntervalMs`，smart 可编辑、fast/eco 禁用但保留值，摘要显示实际 smart 配置。

- [ ] **Step 1: 写策略、迁移与控制台失败测试**

新增/扩展测试证明：5000 在 flat/KV/effective/targeted 中一致；缺省 6000，1999/60001/非数字不进入有效策略；SafeBaseline 包含 `adaptive_interval_ms=6000`；旧二进制忽略该键。

新增 `PolicyV1_AdaptiveIntervalRecoveryMatchesOnlyKnownLegacyShapes`：更老状态缺少 scope/perf/interval 时只豁免缺失字段；上一版已有 scope/perf、仅缺 interval 时只豁免 interval；两者都验证旧哈希、原子 catch-up、第二次重启零增长。缺 scope 或 perf 的半升级、普通损坏和未知字段必须 fail closed，不能用统一三字段跳过伪造旧哈希。

扩展 `Console_AdaptiveScopePerfControlsRoundTripAndStayDecoupled`：默认 6000、smart 输入 5000 后保存/回填/effective/targeted/摘要一致；fast/eco 输入禁用且恢复 smart 后仍为 5000；徽标、截图、保管库等独立 POST 不包含该字段。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_server_tests.cmd" --filter AdaptiveInterval`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_client_tests.cmd" --filter SafeBaseline`
Run: `node tests/ConsolePolicyPreviewTests.js --filter Console_AdaptiveScopePerfControlsRoundTripAndStayDecoupled`
Expected: 新字段、精确迁移或输入尚不存在，相关断言失败。

- [ ] **Step 3: 实现服务端与 SafeBaseline 传播**

在默认策略、BuildPolicyKvText、BuildFlatConfigFromPolicy、BuildEffectiveFlat、DefaultFlatValue 和定向覆盖中传播该整数，定向使用与 `watermarkRefreshMs` 相同的稀疏继承语义。不得改变 adaptiveScope/adaptivePerf 的枚举校验。

按两种已知旧形态分别构造恢复豁免集合：老形态只豁免其实际缺失字段，上一版只豁免 interval。严格保持旧哈希验证、原子 catch-up 和其他损坏 fail closed。SafeBaseline 追加 6000。

- [ ] **Step 4: 实现控制台输入与解耦**

新增数值输入 min=2000、max=60000、step=1000，完成 fill/build/save/targeted/summary 往返；fast/eco 禁用但保留 smart 值。更新所有“其他模块不得携带 adaptive 字段”的集合与断言，不复制设备 secret 或额外策略字段。

- [ ] **Step 5: 运行 GREEN 与兼容回归**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_server_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_client_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd"`
Run: `node tests/ConsolePolicyPreviewTests.js`
Run: `git diff --check`
Expected: 全部零失败，旧客户端忽略未知键和两类精确迁移均通过。

- [ ] **Step 6: 提交**

```bash
git add WatermarkServer.cs WatermarkServer.PolicyV1.cs WatermarkClient.PolicyCacheV1.cs console/index.html tests/WatchV1ServerTests.cs tests/WatchV1ClientTests.cs tests/ConsolePolicyPreviewTests.js
git commit -m "feat: make smart watermark sampling interval configurable"
```

### Task 2: 在客户端应用可调 smart 间隔

**Files:**
- Modify: `WatermarkOverlay.cs`
- Test: `tests/WatermarkRenderingTests.cs`
- Test: `tests/WatchV1GuardTests.cs`

**Interfaces:**
- Consumes: Task 1 的 `adaptiveIntervalMs`/`adaptive_interval_ms`。
- Produces: `_adaptiveSmartIntervalMs=6000`（配置）与 `_adaptiveSamplingIntervalMs=6000`（实际）分离；`SmartWatermarkClientPolicy.AdaptiveIntervalMs`；`ApplyAdaptiveSettings(string perf, int smartIntervalMs)`。

- [ ] **Step 1: 修改客户端测试形成 RED**

将默认 smart 断言改为 6000，并新增：smart=5000 生效；smart→fast 实际 2000、切回 smart 恢复 5000；smart→eco 实际 10000、切回恢复 5000；1999/60001/非数字保留现值；缺键保持现值；SafeBaseline 重置为 6000；perf-only 与 interval-only JSON 心跳不增加重绘，`watermarkRefreshMs` 不变。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watermark_rendering_tests.cmd" --filter Client_Adaptive`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd" --filter Overlay_AdaptiveScopePerfResetBySafeBaseline`
Expected: 可调状态/恢复/默认重置尚不存在，相关断言失败。

- [ ] **Step 3: 实现独立配置与统一应用**

为 `SmartWatermarkClientPolicy` 添加 `AdaptiveIntervalMs`，从 `_adaptiveSmartIntervalMs` 播种；KV 映射 `adaptive_interval_ms` 到 `adaptiveIntervalMs`，仅接受 2000–60000 整数。

用 `ApplyAdaptiveSettings` 统一设置 perf、最后 smart 配置和实际间隔：smart 取最后配置，fast/eco 取固定映射，格确认档沿用现有映射。KV/JSON 在完整状态解析后统一应用，避免字段顺序导致 smart 值丢失；perf/interval-only 不请求额外 Policy 重绘。

- [ ] **Step 4: 运行 GREEN 与 Rendering 全量**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watermark_rendering_tests.cmd" --filter Client_Adaptive`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd" --filter Overlay_AdaptiveScopePerfResetBySafeBaseline`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watermark_rendering_tests.cmd"`
Expected: 全部通过，legacy golden、格桶迟滞和渲染像素不变。

- [ ] **Step 5: 提交**

```bash
git add WatermarkOverlay.cs tests/WatermarkRenderingTests.cs tests/WatchV1GuardTests.cs
git commit -m "perf: apply configurable smart sampling on clients"
```

### Task 3: 用轮级事件消除多屏重复全帧

**Files:**
- Modify: `WatermarkOverlay.cs:704-807,2219-2282`
- Test: `tests/WatermarkRenderingTests.cs`

**Interfaces:**
- Consumes: Task 2 的采样配置；既有 `MonitorSamplingWorker`、`MonitorKey`、`SampleCommitted`、`BucketChanged` 和 `RequestImmediateRedraw(RenderDirtyReason.BucketChanged)`。
- Produces: `internal event Action<MonitorKey> RoundBucketChanged`，整轮最多一次并携带最后变化屏 key；`internal void WatermarkForm.AttachMonitorSamplingWorker(MonitorSamplingWorker worker)`，生产构造与真实窗体回归共用同一绑定方法。

- [ ] **Step 1: 写轮级与真实窗体失败测试**

加强 `Compose_LocalWorkerGridCommitsCoalesceIntoOneRedrawSignal`：订阅 `RoundBucketChanged`，首轮与第二轮双屏变化各只增加一次轮级信号，第三轮无变化不增加；保留逐屏 `BucketChanged` 兼容计数，拒绝采样不产生轮级信号。

新增 `Compose_TwoMonitorSamplingRoundPresentsSingleFrame`：用同一 fake sampler/worker 与 `CreateComposeForm` 创建双屏窗体，通过 `AttachMonitorSamplingWorker` 绑定并取得真实 Handle。先建立 uniform 缓存和初始帧，再让双屏同一 `RunOnce` 变为复杂网格；断言逐屏变化为 2、轮级变化为 1，该轮 FrameClearCount、UlwCallCount、PresentedSequence 与 compose 计数都只增加 1。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watermark_rendering_tests.cmd" --filter Compose_`
Expected: 因 `RoundBucketChanged` 或 `AttachMonitorSamplingWorker` 尚不存在而编译失败；不得用模拟事件代替生产接口制造假 RED。

- [ ] **Step 3: 实现轮级提交与生产绑定**

`RunOnce` 保留逐屏验证、缓存更新、`SampleCommitted` 和兼容 `BucketChanged`，仅记录是否及最后哪个屏变化；循环结束后若有变化，触发一次 `RoundBucketChanged`，事件仍在 `_runSync` 内并隔离订阅者异常。

把窗体 `SampleCommitted`/重绘绑定提取到 `AttachMonitorSamplingWorker`，同步 `_monitorSamplingWorker` 与 `_monitorBucketCache=worker.Cache`。生产构造调用该方法；窗体重绘只订阅 `RoundBucketChanged`，不再由逐屏 `BucketChanged` 直接请求重绘。

- [ ] **Step 4: 运行聚焦 GREEN**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watermark_rendering_tests.cmd" --filter Compose_`
Expected: 双屏轮级事件和真实窗体均只产生一帧，其余 Compose 用例全部通过。

- [ ] **Step 5: 运行完整回归**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watermark_rendering_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_client_tests.cmd"`
Run: `node tests/ConsolePolicyPreviewTests.js`
Run: `git diff --check`
Expected: 全部零失败，legacy golden 和真实帧计数保持。

- [ ] **Step 6: 提交**

```bash
git add WatermarkOverlay.cs tests/WatermarkRenderingTests.cs
git commit -m "perf: coalesce sampling rounds into one watermark frame"
```

## 完成边界

- 三个任务及各自 spec/quality 复审通过后，再做全分支独立复审；Critical/Important 必须关闭。
- 真实闲置/拖拽/Word 滚动、混合 DPI、手机实拍和低端 Win7 对照均为 `not_run`，不得仅凭自动化宣称卡顿已解决。
- 本计划不修改安装器、Kylin 包、badge 采样、局部 ULW 或 release 产物；后续交付包在可视化安装器完成后统一更新。
