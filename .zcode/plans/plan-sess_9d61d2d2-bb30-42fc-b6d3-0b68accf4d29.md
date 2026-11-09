# 水印增强批：多屏标语 + 时间格式可调 + 公司名/多行模板

## Context

三个需求：① 双屏/三屏时红色标语只在最右屏显示一份，要求**每个显示器各显示一份**；② 水印 `{time}` 目前固定到秒，要求**可调且默认到分钟**；③ 模板要求**更自由的多行排版**——公司名（可能 1~2 行）在前、姓名/IP/时间在后。

探查确认的关键现状（行号为当前源码）：渲染层对多行模板**已自适应**（`OVL:2087` 按字面量 `\n` 或真换行 Split，周期位图按 `lines.Length` 自适应、4M 像素上限与行数无关）；`displayText` 是渲染签名首项（`OVL:2321`）→ 时间格式无秒时**每分钟才真重绘**（签名短路 `OVL:2093-2098`），自动省 CPU；多屏标语需把三个让位函数与悬停链路从单 rect 改 rect 列表（外层按屏循环调用会互毁——`RepairLeftEdgeTiles` 会把其他屏让位区补画回去）；`Screen.AllScreens` .NET 3.5/XP 可用、与 `VirtualScreen` 同坐标系；**KV/HKLM 通道无法承载真换行**（`KvPut SRV:3781` 剥换行），多行必须字面量化 `\n`。

## 落地决定（按你的需求取值）

- 新键 `badge_per_monitor`（**默认 on**：每屏显示）；`time_format`（**默认 `yyyy-MM-dd HH:mm`**，可调回秒）；新键 `company` + 模板变量 `{company}`（默认空，控制台填公司名，模板里 `{company}` 引用，改公司名不用重发模板）
- 控制台模板输入框改**多行文本框**（textarea，支持真实回车），多行经 JSON 通道无损、经 KV 通道字面量化后无损

## 改动清单

### 1. WatermarkOverlay.cs（派 deepseek / ng-client-expert）

**多屏标语**：
- 字段区（:404 旁）：`_badgePerMonitor`（默认 true）；`_badgeRectCache`（:406）由 `Rectangle` 改 `List<Rectangle>`
- badgeRect 计算段（:2112-2142）：`_badgePerMonitor` 时按 `Screen.AllScreens` 每屏计算（屏 rect 减 `VirtualScreen.X/Y` 转位图本地坐标；`_badgePosX/Y` 比例换算与屏幕内钳制改用**单屏宽高**；`_badgePosX<0` 锚定该屏右缘）；关闭时保持现有虚拟屏单份逻辑
- badge 绘制块（:2172-2212）：循环每 rect 画底纹+文字
- 三个让位函数（`ClearSkippedWatermarkTiles` :2664 / `RepairLeftEdgeTiles` :2703 / `DrawWatermarkTilesByVector` :2602）：`badgeRect` 参数改 rect 列表，三处 `IntersectsWith`（:2641-2644/:2683/:2758-2761）改"任一命中"，Empty 早退（:2666）改列表空判定
- 悬停链路：tick 早退（:677）与 `Contains`（:694-698）改列表任一命中；缓存填充/清空（:2132-2140）改重建列表
- 渲染签名 badge 段（:2335 旁）追加 `_badgePerMonitor`

**时间格式**：字段 `_timeFormat` 默认 `yyyy-MM-dd HH:mm`；`OVL:2065` 改 `DateTime.Now.ToString(_timeFormat)` 并 try/catch（FormatException 回退默认格式）；KV `time_format`（:1061 旁，过滤换行与 `{}`、长度 ≤32）+ JSON `timeFormat`（:1336 旁）

**公司名**：字段 `_company` 默认空；展开链 `OVL:2074` 旁加 `ReplaceVariable(displayText, "company", _company)`；KV `company`（:1062 旁）+ JSON `company`（:1339 旁）

### 2. WatermarkServer.cs（派 kimi / ng-server-expert）

三个新键贯通（样板：`badgeHideOnHover` 全链）：
- `badgePerMonitor`：默认 JSON（:397 旁 true）、KV 1/0（:3751 旁）、flat 读（:5032 旁）/写（:5121 旁）、`FlatBoolFields`（:5161）、**`FlatBoolValue` 缺省 true 特例（:5164-5169 同 badgeHideOnHover）**——旧策略缺键必须按 true，否则历史回滚/定向差异会把它当 false
- `timeFormat`：默认 JSON `yyyy-MM-dd HH:mm`（:379 旁）、KV `time_format`（:3724 旁）、flat 读/写 + `FlatStringFields`；值钳制（去换行、去 `{}`、≤32）
- `company`：默认 JSON 空、KV `company`（:3725 旁）、flat 读/写 + `FlatStringFields`；长度上限 64
- **多行模板 KV 字面量化**：`BuildPolicyKvText` :3724 的 template 值在 `KvPut` 前 `.Replace("\r","").Replace("\n","\\n")`——真换行转字面量 `\n`，保住 HKLM 断网容灾通道（JSON 通道本就无损）；服务端 flat 读取 template 加 ≤256 字符钳制（防滥用）

### 3. console/index.html（派 kimi）

- badgeCard 加"每个显示器各显示一份"开关（`b_per_monitor`，样式仿 `b_hover_hide` :458-462）
- 策略中心：时间格式下拉（预设：日期+到分钟【默认】/完整到秒/仅时间到秒/仅时分/自定义）+ 自定义格式输入框；公司名称输入框 + 变量提示补 `{company}`；`f_template`（:347）input 改 textarea
- `expandTemplate`（:1601-1604 时间串按所选格式生成；规则表 :1610 旁加 `company`）；`renderPreview` 已支持多行（:1674）
- 回显/收集/载入链路逐处携带三新键：`fillFormFromFlat`（:1427/:1449 旁）、`buildPolicyObject`（:1739 旁）、`buildBadgeFields`（:1551 旁）、`applySavedPolicy`（:1875/:1894 旁）、有效策略预览行（:2439 旁）

### 4. 文档 + git（我）

- 使用手册 §3.1 加 `time_format`/`company` 参数行与多行模板说明、变量表加 `{company}`；§3.2 加 `badge_per_monitor` 行
- CHANGELOG-v3.0.md 新增 v3.0.8 条目（含验证记录）
- **git 提交**（你的既定要求）：fb3174d 之上本批独立提交，可回溯

## 执行方式

deepseek 改 Overlay、kimi 改 Server+控制台（文件不相交，并行），我 review diff + 双线构建 + 验证 + 文档 + 提交。

## 验证

1. 双运行时编译 0 error（.NET 3.5 csc + .NET 8）
2. 干净数据目录起服务端，策略往返实测：三新键默认值 → 切换/下发 → KV/flat/定向覆盖正确；**多行模板端到端**：textarea 输入 3 行（`{company}`/姓名/IP+时间）→ 保存 → flat JSON 保留换行、KV 文本为字面量 `\n`、心跳响应与 `/api/effective` 均正确
3. 回归：悬停隐藏、单屏行为、`badge_hide_on_hover` 链路不破
4. **现场验收项（本机无法替代）**：双屏/三屏每屏标语各一份（含悬停）；`time_format` 到分钟显示与每分钟重绘的 CPU 降频；多行模板真机渲染（含公司名多行）
5. `build_all.bat`（生产参数 20.8.254.57/666888）+ `build_server_linux.bat` 双交付物重建，git 提交

## 已知取舍（如实说明）

- 旧终端（不升级 exe）收到新键会被忽略，三项新能力都需**升级终端**后生效；`badge_per_monitor` 默认开——升级后多屏终端每屏都出现标语（正是需求）
- `time_format` 默认从到秒改为到分钟：升级后所有终端水印时间不再显示秒（你的诉求；控制台可切回"完整到秒"）
- 悬停隐藏现在命中**任一屏**的标语即隐藏该屏标语（多屏下逐屏独立判定）