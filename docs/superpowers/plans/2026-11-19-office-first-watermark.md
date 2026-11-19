# 办公优先水印采样与重绘优化实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 将默认 smart 采样降为固定 6000ms，并保证多屏同一轮反色变化最多触发一次真实全帧。

**Architecture:** 保留现有逐屏采样、缓存、信任验证和渲染算法。采样 worker 增加轮级事件，窗体只由该事件请求反色重绘；逐屏 `SampleCommitted`/`BucketChanged` 兼容事件继续保留，fast/smart/eco 的确认规则不变。

**Tech Stack:** Windows 7/XP、.NET Framework 3.5、C# 3、WinForms、GDI+、UpdateLayeredWindow、现有 JS 控制台测试。

**Spec:** `docs/superpowers/specs/2026-11-19-office-first-watermark-design.md`

## Global Constraints

- 不隐藏水印、不削弱 WDA、不改变透明度、DPI、负原点、local/global、格桶迟滞或最后可信帧语义。
- fast=2000ms、smart=6000ms、eco=10000ms；不改变 `watermarkRefreshMs` 或内容刷新职责。
- 不引入动态退避、全局键鼠钩子、async/await、Task、LINQ、高版本 API 或第三方依赖。
- 不新增抓屏，不记录像素、水印正文、用户、部门或设备 secret。
- 不创建或执行临时 PowerShell/解密脚本；只使用已审计源码测试和编译工具。
- 每项先 RED 后 GREEN、选择性暂存、独立复审，不 merge/push；真实办公与手机实拍均标 `not_run`。

## Review Focus

1. 双屏同一轮都变化：兼容逐屏事件可各一次，但轮级事件和真实呈现必须各一次。
2. 网格不变、采样被拒绝或拓扑/WDA 失效：不得产生轮级重绘，保留 last-known-good。
3. 单屏与分钟时间格式：不得因新轮次路径增加空载帧。
4. 运行中切换 fast/smart/eco：只改采样间隔与确认档，不重启 worker、不改变内容刷新。
5. 奇分辨率、负原点、混合 DPI、period 失败和透明度：现有逐像素 golden 与失败回退不得变化。

---

### Task 1: 将 smart 采样间隔调整为 6000ms

**Files:**
- Modify: `WatermarkOverlay.cs:1894-1900,2376-2385,3003-3010`
- Modify: `console/index.html:5763`
- Test: `tests/WatermarkRenderingTests.cs`
- Test: `tests/ConsolePolicyPreviewTests.js`

**Interfaces:**
- Consumes: 既有 `WatermarkForm.AdaptiveSamplingIntervalMs(string perf)` 和 `_adaptiveSamplingIntervalMs`。
- Produces: fast/smart/eco 映射 2000/6000/10000；控制台摘要显示“智能 (6000ms)”。

- [ ] **Step 1: 修改测试形成 RED**

将 smart 的启动默认值与映射断言改为 6000，fast/eco 断言保持不变；在 `Console_AdaptiveScopePerfControlsRoundTripAndStayDecoupled` 增加摘要包含“智能 (6000ms)”且不包含“智能 (4000ms)”的断言。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watermark_rendering_tests.cmd" --filter Client_Adaptive`
Run: `node tests/ConsolePolicyPreviewTests.js --filter Console_AdaptiveScopePerfControlsRoundTripAndStayDecoupled`
Expected: smart 仍为 4000，相关断言失败。

- [ ] **Step 3: 修改采样映射、启动默认值与摘要**

仅把 smart 返回/初始值 4000 改为 6000，并同步相邻注释与控制台摘要；不得改 fast/eco、确认档、内容刷新或其他策略字段。

- [ ] **Step 4: 运行 GREEN 与控制台全量**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watermark_rendering_tests.cmd" --filter Client_Adaptive`
Run: `node tests/ConsolePolicyPreviewTests.js`
Expected: 相关 Rendering 用例通过，Console 68/68 或后续新增计数全部通过。

- [ ] **Step 5: 提交**

```bash
git add WatermarkOverlay.cs console/index.html tests/WatermarkRenderingTests.cs tests/ConsolePolicyPreviewTests.js
git commit -m "perf: use six second smart watermark sampling"
```

### Task 2: 用轮级事件消除多屏重复全帧

**Files:**
- Modify: `WatermarkOverlay.cs:704-807,2219-2282`
- Test: `tests/WatermarkRenderingTests.cs`

**Interfaces:**
- Consumes: Task 1 的采样间隔；既有 `MonitorSamplingWorker`、`MonitorKey`、`SampleCommitted`、`BucketChanged` 和 `RequestImmediateRedraw(RenderDirtyReason.BucketChanged)`。
- Produces: `internal event Action<MonitorKey> RoundBucketChanged`，整轮最多一次并携带最后一个变化屏 key；`internal void WatermarkForm.AttachMonitorSamplingWorker(MonitorSamplingWorker worker)`，生产构造与真实窗体回归共用同一绑定方法。

- [ ] **Step 1: 写轮级与真实窗体失败测试**

加强 `Compose_LocalWorkerGridCommitsCoalesceIntoOneRedrawSignal`：订阅新 `RoundBucketChanged`，首轮双屏变化与第二轮双屏复杂网格变化各只增加一次轮级信号，第三轮无变化不增加；保留逐屏 `BucketChanged` 兼容计数。

新增 `Compose_TwoMonitorSamplingRoundPresentsSingleFrame`：用同一 fake sampler/worker 与 `CreateComposeForm` 创建双屏窗体，通过 `AttachMonitorSamplingWorker` 绑定并取得真实 Handle。先建立 uniform 缓存和初始帧，再让双屏在同一 `RunOnce` 中变为复杂网格；断言逐屏变化为 2、轮级变化为 1，且该轮 `FrameClearCount`、`UlwCallCount`、`PresentedSequence` 与 compose 计数都只增加 1。另覆盖无变化/拒绝采样不产生轮级信号。

- [ ] **Step 2: 运行 RED**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watermark_rendering_tests.cmd" --filter Compose_`
Expected: 因 `RoundBucketChanged` 或 `AttachMonitorSamplingWorker` 尚不存在而编译失败；不得用模拟事件代替生产接口制造假 RED。

- [ ] **Step 3: 实现轮级提交与生产绑定**

在 `RunOnce` 内保留现有逐屏验证、缓存更新、`SampleCommitted` 和兼容 `BucketChanged`，仅记录是否及最后哪个屏发生变化；循环结束后若有变化，触发一次 `RoundBucketChanged`。事件仍在 `_runSync` 内并以既有 try/catch 隔离订阅者异常。

把窗体现有 `SampleCommitted`/重绘绑定提取到 `AttachMonitorSamplingWorker`，同步 `_monitorSamplingWorker` 与 `_monitorBucketCache=worker.Cache`。生产构造调用该方法；窗体重绘只订阅 `RoundBucketChanged`，不再由逐屏 `BucketChanged` 直接请求重绘。

- [ ] **Step 4: 运行聚焦 GREEN**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watermark_rendering_tests.cmd" --filter Compose_`
Expected: 双屏轮级事件和真实窗体均只产生一帧，其余 Compose 用例全部通过。

- [ ] **Step 5: 运行完整回归**

Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watermark_rendering_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_guard_tests.cmd"`
Run: `MSYS_NO_PATHCONV=1 cmd /c "tests\run_watch_v1_client_tests.cmd"`
Run: `node tests/ConsolePolicyPreviewTests.js`
Run: `git diff --check`
Expected: Rendering、Guard、Watch client、Console 全部零失败，legacy golden 和真实帧计数保持。

- [ ] **Step 6: 提交**

```bash
git add WatermarkOverlay.cs tests/WatermarkRenderingTests.cs
git commit -m "perf: coalesce sampling rounds into one watermark frame"
```

## 完成边界

- 两个任务及各自 spec/quality 复审通过后，再做全分支独立复审；Critical/Important 必须关闭。
- 真实闲置/拖拽/Word 滚动、混合 DPI、手机实拍和低端 Win7 对照均为 `not_run`，不得仅凭自动化宣称卡顿已解决。
- 本计划不修改安装器、Kylin 包、badge 采样、局部 ULW 或 release 产物；后续交付包在可视化安装器完成后统一更新。
