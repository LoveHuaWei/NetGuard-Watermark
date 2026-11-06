# 右上角威慑标语：鼠标悬停暂时隐藏

## Context

终端屏幕右上角的红色威慑标语（"泄露必究，拍照留痕"+底纹）会遮挡用户实际要点选的右上角搜索框。需求：**鼠标移入标语底纹区域时暂时隐藏标语，移开后恢复**。你已选择落地方式：**新增策略键 `badge_hide_on_hover`，默认全网开启**，控制台可开关、支持定向策略。

关键现状（已探查核实，行号基于当前源码）：
- 标语整份内联绘制在 `RedrawLayeredWatermark()`（WatermarkOverlay.cs:1996），badgeRect 局部变量（:2054-2072），**不缓存**；底纹 :2118-2124，文字 :2125-2138；窗口覆盖整个虚拟屏（多屏只画一份，在虚拟屏右上角）
- Overlay 窗口是鼠标穿透的（WS_EX_TRANSPARENT），收不到鼠标消息，**全项目目前无任何光标 API** → 必须轮询 `GetCursorPos`（Win2000+ API，XP 可用，符合工程 P/Invoke 惯例 ：95-356，`POINT` 结构已有）
- 重绘签名短路在 :2035-2041（`BuildRenderSignature` :2248-2266，badge 字段已在签名内）；无现成 ForceRedraw，翻转时需 `_lastRenderSig=""; SafeRedrawLayeredWatermark()`（复位惯例 :2159/2212/2236）
- Guard 对未知策略键静默忽略（WatermarkGuard.cs:1077-1145）→ **Guard 零改动**

## 改动清单

### 1. WatermarkOverlay.cs（客户端，派 ng-client-expert / deepseek）

- **新字段**（badge 字段区 :383-396 附近）：`_badgeHideOnHover`（默认 `true`）、`volatile bool _badgeHoverHidden`、`Rectangle _badgeRectCache = Rectangle.Empty`
- **P/Invoke**：`[DllImport("user32.dll")] GetCursorPos`（加入 :95-356 区域，复用现有 `POINT`）
- **RedrawLayeredWatermark**：
  - badgeRect 算出后（~:2068）写入 `_badgeRectCache`；badge 关闭/文字为空时把缓存置 Empty、`_badgeHoverHidden` 置 false
  - 跳过绘制：:2102 `if (!badgeRect.IsEmpty && !_badgeHoverHidden)`（同时跳过底纹与文字）
  - 平铺铺回：:2090-2091 传给 `ClearSkippedWatermarkTiles`/`RepairLeftEdgeTiles` 的 rect 改为 `_badgeHoverHidden ? Rectangle.Empty : badgeRect`（Empty 早退安全，:2595）——隐藏期间该角平铺水印照常铺，视野自然
- **悬停轮询**：新加 ~200ms WinForms Timer（完全仿 `_uiBeatTimer` 模式 :652-658，OnFormClosed 统一 Stop :775-778）。tick：`GetCursorPos` → 减 `SystemInformation.VirtualScreen.X/Y` 转位图本地坐标（与 badgeRect 同坐标系；已 SetProcessDPIAware 无需 DPI 换算）→ `_badgeRectCache.Contains(pt)`；**进出翻转时** `_lastRenderSig=""; SafeRedrawLayeredWatermark()`；`_badgeHideOnHover=false` 或缓存 Empty 时强制 hover=false
- **签名**：`_badgeHideOnHover` 与 `_badgeHoverHidden` 加入 `BuildRenderSignature` badge 段（:2259-2264）双保险
- **策略解析**：`ApplyPolicyKeyValueLines` badge 块（:1032-1059）加 `badge_hide_on_hover`（布尔解析仿 :1033 惯例）；`ParseServerConfigResponse` badge 段（:1301-1349）加 `badgeHideOnHover` JSON 字段

### 2. WatermarkServer.cs（服务端，派 ng-server-expert / kimi）

- 默认策略 JSON（:378-413，badge 区 :396-406）：加 `"badgeHideOnHover": true`
- `BuildFlatConfigFromPolicy`（:4891）：解析（:5008-5060 三级回退）+ flat JSON 输出（:5097-5107）
- `BuildPolicyKvText`（:3700-3755）：badge 区加 `badge_hide_on_hover=1/0`（跟随 `badge_enabled` 的 1/0 布尔惯例 :3732-3733）
- `FlatBoolFields`（:5137-5139）：加入 `badgeHideOnHover`，使定向/分组策略可按终端覆盖

### 3. console/index.html（控制台，派 ng-server-expert / kimi）

- badgeCard（:445-508）新增开关框（id 沿用 `b_*` 惯例），标签"鼠标悬停时暂时隐藏"
- `fillFormFromFlat` 回显（:1439-1455）、`buildBadgeFields` 收集 `obj.badgeHideOnHover`（:1540-1551）；`dispatchBadgePolicy`/下发链路自动携带，预览不模拟悬停（保持最小改动）

### 4. 文档（我自己改）

- 使用手册.md §3.2 表加一行：`鼠标悬停暂时隐藏 badge_hide_on_hover | on/off | on`
- CHANGELOG-v3.0.md 新增 v3.0.6 条目（版本号维持 3.0，按本仓库补丁批次惯例）

## 执行方式（专家团队）

deepseek 改 Overlay、kimi 改 Server+控制台，两个文件不相交**可并行**；我负责 review diff、文档、构建与验证、汇总。改码风格照本工程 C# 3.0 / .NET 3.5 惯例（无 LINQ，新 API 调用点 try/catch）。

## 已知取舍（如实说明）

- 悬停期间截图：该角拍不到标语（平铺水印仍在）——需要威慑语必现的终端/分组可把该键定向关闭
- 新 Overlay + 旧服务端（无此键）：字段默认 true → 行为即为悬停隐藏；旧 Overlay + 新服务端：新键被静默忽略，无副作用

## 验证

1. **编译**：`build_all.bat`（.NET 3.5 线）四组件全过、VERSION.txt 清单齐全。本地验证构建用 `NG_ALLOW_LOOPBACK=1 + NG_SERVER_IP=127.0.0.1`（**该产物严禁分发**）；正式分发需按现场 IP 重跑并重装终端
2. **策略往返**：干净数据目录起服务端 → 默认 `watermark_config.json` 含 `badgeHideOnHover:true`；`GET /api/policy` KV 含 `badge_hide_on_hover=1`；控制台/`POST /api/policies` 切 off → KV 与 flat JSON 跟随；定向策略差异覆盖含该键
3. **控制台**：标语卡片出现新开关、回显与保存下发正确
4. **真机体验**（你在场短跑 Overlay）：鼠标移入底纹 ≤~200ms 标语消失、平铺铺回该角；移开 ≤~200ms 恢复；控制台关掉该键后不再隐藏
5. 兼容性由通读结论保证（Guard 忽略未知键），不额外改 Guard