# v3.0.9：富文本水印（逐行字号/加粗/对齐）+ 标语悬停移对角 + 公司名烘焙

## Context

三个诉求：① `{company}` “没反应”——根因已定位：链路无损（已端到端验证），但 Overlay 独立运行/服务端未配置时 `_company` 恒为空串（全文件仅 `OVL:1076`/`OVL:1363-1364` 两处赋值且要求非空值），`{company}` 展开成空；② 要 Word 式富文本：公司行大字号占两行、其余行对齐、字号可调；③ 标语悬停时除“隐藏”外增加“移到对角”行为。

探查确认的关键事实：渲染管线单一全局字号 `lineSpacing=_fontSize*1.45`（OVL:2133），所有路径 y=`li*lineSpacing`；周期位图 pw/ph 与行高无关（OVL:2477-2478）、`gp.AddString` 按调用收 emSize（逐行字号无需多 Font）；让位高度 3 处 `lineSpacing*lines.Length`（OVL:2709/2753/2836）；内容盒随大字号行自动变大（高度门 OVL:2556 更易回退矢量=既有保护，显示效果一致）；`[size=26]` 等标记在 KV（KvPut 只滤换行）与 JSON（只转义 \ " \r \n \t）通道零转义风险；displayText 入整帧签名（OVL:2387）与周期签名（OVL:2408）→ 标记变化自动重绘+周期重建。悬停移对角的防振荡关键：`_badgeRectCache` 必须存**源位置**做判定锚，绘制/让位用镜像位置，否则光标离开源位置后 200ms 振荡。

## 设计决定（按推荐值，均可在控制台调整）

- **公司名烘焙**：`build_all.bat` 新增 `NG_COMPANY`（交互输入/环境变量，默认空）→ 生成进 `ConfigBaked.cs` 的 `Company` 字段 → Overlay `_company` 默认取烘焙值；服务端策略非空仍可覆盖（与现状一致）
- **行首标记语法**：每行行首可写 `[size=8~60]`、`[b]`、`[left]`/`[center]`/`[right]`，可组合、无闭合标签，如 `[size=26][b][center]公司`；默认 = 全局字号/全局加粗/左对齐。目标排版：`[size=26]公司` 一行 + `姓名 max` 一行 + `{ip} {time}` 一行 → 公司行大字号视觉占两行、其余对齐
- **`badge_hover_action`**（新键，字符串，默认 `hide`）：`hide`=现状隐藏；`move`=悬停时移到对角（比例镜像 1000-PosX/1000-PosY；`_badgePosX<0` 默认右上 margin 分支镜像为左下 margin），让位跟随到新位置、源角铺回，鼠标离开源位置回位；`none`=不做处理

## 改动清单

### 0. build_all.bat + ConfigBaked.cs（我，先做——deepseek 编译依赖）

`build_all.bat` Step 0 新增 `NG_COMPANY` 输入（环境变量优先、默认空、≤64 字），Step 0c 生成 `public static readonly string Company = "…";` 进 ConfigBaked.cs；当前仓库 ConfigBaked.cs 同步补该字段（保持生成物与源一致）。

### 1. WatermarkOverlay.cs（派 deepseek）

- **company 默认值**：`_company`（OVL:372）初始值改取 `BakedConfig.Company`（非空时）
- **逐行样式解析**：`OVL:2130` 切分后解析每行行首标记（strip 标记得 `{text,size,bold,align}[]`）；`lineHeight[i]=size*1.45`、累计偏移 `offset[]`、总高 `totalH`；标记非法值（size 越界钳到 8~60）回退默认
- **渲染路径逐行适配**：周期位图 AddString（OVL:2528 用各行 emSize+offset，**行内 x 按对齐偏移**）、非自适应分支（OVL:2533-2541）、DrawWatermarkStamp DrawString（OVL:2660）、矢量回退（OVL:2691）、左缘修复（OVL:2803）；**对齐 = 行块内**（块宽=各行 max 宽，left=0 / center=(W-w)/2 / right=W-w）；让位 3 处高度（OVL:2709/2753/2836）改 `totalH`
- **Font 管理**：矢量回退（OVL:2678-2680）与左缘修复（OVL:2785-2787）逐行字号后每次重绘建 N 个 Font——按 (size,bold) 去重缓存（通常 2 档），照文件现有 dispose 惯例
- **badge_hover_action**：字段默认 `"hide"`；`hide` 现状；`move`：悬停翻转时用镜像比例重算 rects 绘制+让位，`_badgeRectCache` 仍存**源位置**（判定锚，防振荡）；`none`：悬停无动作；KV `badge_hover_action`（OVL:1085 旁）+ JSON `badgeHoverAction`（OVL:1388 旁）解析（值白名单外回退 hide）；渲染签名（OVL:2401 旁）追加

### 2. WatermarkServer.cs + console/index.html（派 kimi）

- `badgeHoverAction` 键全链（样板 badgeHideOnHover）：默认 JSON `"hide"`、KV `badge_hover_action=`（值白名单 hide/move/none，非法按 hide）、flat 读/写 + FlatStringFields（:5185-5189）
- console：badge 卡片新增“悬停时”下拉（隐藏/移到对角/不做处理，默认隐藏，样式仿 b_hover_hide :480-488 旁）；回显 `fillFormFromFlat`/收集 `buildBadgeFields`/载入 `applySavedPolicy`/有效预览行逐处携带；模板提示文案（:353 旁）补行首标记语法说明与示例；**renderPreview 富文本**（:1758/1773-1778）：JS 镜像解析器（strip 行首标记 → 逐行 font/textAlign/x 偏移/行高数组，`ctx.font` 移入行循环）
- **不放模板行编辑器**（提示文案+所见即所得预览已够用；Word 完整选区样式超出本批范围）

### 3. 文档 + git（我）

使用手册 §3.1：模板行补行首标记语法（[size]/[b]/[left|center|right]）+ 三行示例（公司大字号占两行）；company 行补“编译期烘焙默认值（NG_COMPANY）+ 策略覆盖”；§3.2 悬停隐藏行改为“悬停时行为（隐藏/移到对角/不做处理）”；CHANGELOG v3.0.9；git 提交（41db92a 之上独立提交）。

## 验证

1. `build_all.bat`：先 `NG_COMPANY=测试公司` 测试构建（验证烘焙链），再按生产参数（20.8.254.57/666888/NG_COMPANY=现场公司名）重建；双线编译 0 error
2. 干净数据目录端到端：模板 `"[size=26]公司\n姓名 max\n{ip} {time}"` 下发 → KV 字面量 `\n` 单行 + flat JSON 转义换行 + `/api/effective` 正确；`badge_hover_action=move` 下发 → KV/定向覆盖；company 策略覆盖烘焙值往返
3. 回归：悬停隐藏（hide 模式不变）、多屏每屏、time_format、P1 闸门
4. **现场验收项**：双屏对角移动效果、富文本真机渲染（公司行大字号占两行+其余对齐）、预览与真机一致性

## 已知取舍

- 模板 256 字符钳制含标记字符（多行+多标记注意预算，控制台提示说明）
- 大字号行会抬高内容盒 → 周期位图更易回退矢量路径（既有保护；需与 spacingY 匹配，否则矢量路径性能略低但显示一致）
- `badge_hover_action=move` 时悬停中截图会拍到**对角位置**的标语（原角无标语平铺水印）——需要标语必现的场景选 hide 或 none
- 烘焙默认公司名对**已装老版终端**无效（需重装升级；旧 exe 无该字段）