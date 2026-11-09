# v3.0.11：真·邮件式所见即所得编辑器（contentEditable+表格）+ HTML 子集渲染引擎 + 删除 company

## Context

你要的是截图里那种邮件写信编辑器（已用 kimi 模型读取截图）：工具栏约 33 控件（撤销/重做、字体、字号、B/I/U/S、颜色、高亮、对齐、列表、缩进、行距、插入表格…），正文直接编辑，示例是一个 2×3 表格（第一列纵向合并放 {公司名}，右侧 {姓名}|{ip} 与 {mac}|{时间} 两行、浅灰细边框）——变量像填充项一样插进去，终端渲染时展开。textarea+标记方案废弃；company 功能整体删除（已确认）。

探查确认：控制台无 contentEditable/execCommand/Range 先例（零起步）；渲染管线 run 化后的接入点全部定位（ParseWmLines 2643/布局 2774-2822/字体缓存 2612 两维键/三路径 DrawWatermarkStamp 3085/3204/3330）；HTML 的 <>"= 经 KV/JSON 通道安全；template 512 钳制在 SRV:4943；company 全链 22 处已列清单。

## 设计决定

- 控制台换 contentEditable 编辑器（execCommand 工具栏，IE9+/Chromium 即奇安信可用；老 IE 降级显示只读 textarea）
- 模板格式升级为 HTML 子集存 template 键：table/tr/td(rowspan,colspan)、p/div(align,line-height,缩进)、b/i/u/s/strike、span(font-size,color,font-family,背景色)、br；序列化紧凑无空白无换行（KV 单行通道安全）
- template 钳制 512→4000（表格 HTML 吃预算）
- 旧模板兼容：无 '<' 的模板走旧标记管线（客户端零变化）；控制台载入旧模板时自动转 HTML（[b]→<b>、[size=N]→span、[color=]→span、[left/center/right]→div align、\n→<br>）
- 客户端加 HTML 子集解析+布局引擎：段落/表格（rowspan/colspan 网格、列宽=内容自适应、8px 内边距、1px 墨色细边框）→ 现有 run 管线；run 加斜体/下划线/删除线/字体族/背景色（高亮）
- 放大预览改 DOM 原生渲染：HTML 模板浏览器直接渲染（保真度 100%），克隆平铺到模拟桌面 + 标语；小预览同理
- 不做：图片/链接/表情/AI 等邮件附加功能；无自动换行（长行溢出按现状）

## 改动清单

### 1. console/index.html（kimi）

- 替换 357-389（textarea+标记工具栏）为 contentEditable 编辑器 #templateEditor（白底编辑区）+ 邮件式工具栏（分组）：撤销/重做 | 清除格式 | 字体下拉 | 字号下拉（px 8~60）| B I U S | 颜色（取色器+色板，复用 rgbToHex/hexToRgb）| 高亮（背景色）| 对齐 | 列表 | 缩进（块左移，序列化进块 style）| 行距下拉（块 line-height）| 插入表格（行×列网格选择器；插入后工具钮：加行/删行/加列/删列/纵向合并）| 插入变量下拉（{username}/{dept}/{ip}/{mac}/{time}/{hostname}/{empId}）
- 序列化 serializeTemplateEditor()：DOM→紧凑 HTML 子集（白名单标签+属性，其余剥属性保文本；文本转义；标签间空白/换行全部剥除）；buildPolicyObject contentPattern 用它（JS 侧 4000 钳制）
- 加载 loadTemplateEditor(html)：白名单 sanitize 后 innerHTML；旧文本模板（无 '<' 或含 '[size=' 标记）自动转 HTML
- 粘贴拦截：paste → 纯文本插入
- 预览：renderPreview/放大预览改 DOM 渲染（expandTemplate 展开变量样例值→HTML→克隆块按 spacingX/Y 平铺 + 标语 DOM 模拟；替换 canvas 水印绘制部分；遮罩开关保留）
- contentEditable feature-detect：不支持则显示只读 textarea + 提示
- 删除 company 全部触点（:353-355/:379/:423/:1572/:1776/:2302/:2441/:3014）
- 保留：esc()、expandTemplate（删 company 规则）、行距键链路

### 2. WatermarkOverlay.cs（deepseek）

- HTML 子集解析器（新函数）：displayText 含 '<' 时走 HTML 路径——标签汤扫描→节点树（白名单同上；style 解析 font-size(px)/color/font-family/line-height/背景色；align/text-align；td rowspan/colspan；实体解码 &lt;&gt;&amp;&quot;&nbsp;）；未知标签 unwrap 保文本；嵌套 span 样式继承
- 布局引擎（新函数）：块序列→段落（对齐/行距/缩进）+ 表格（rowspan/colspan 网格化、列宽=各列最大内容宽、单元格 8px 内边距、垂直顶对齐、边框矩形收集）→ 产出 WmLine[]（每行 runs+LineOff）+ List<RectangleF> borders + totalH；接入 :2222（HTML 时新引擎，否则旧 ParseWmLines 原样）
- run/字体扩展：WmRun 加 Italic/Underline/Strike/FontFamily/背景色；WmFontCache 键扩 (family,size,bold,italic,underline)；下划线 FontStyle.Underline 原生，删除线手绘中线，高亮=run 背景矩形填充
- 边框绘制：borders 随管线走三条路径（DrawWatermarkStamp 内按组墨色 1px pen 画矩形）；内容盒/周期门自动覆盖（表格块高会自然回退矢量路径）
- company 删除（:375/:1088/:1177-1190/:1447-1448/:2208 + BakedConfig.Company 引用）
- 兼容：无 '<' 模板走旧管线（零变化）；旧标记解析保留

### 3. WatermarkServer.cs（kimi）

- template 钳制 512→4000（:4943）
- company 删除（:383/:3741/:4945+:4965-4970/:5171/:5219）
- KV 字面量化照旧（HTML 无换行；序列化器保证不含字面反斜杠+n）

### 4. build_all.bat + ConfigBaked.cs（我）

- 删 NG_COMPANY/CFG_COMPANY/CFG_COMPANY_CS 段（:198-212）与 Step 0c Company 生成行（:266）；ConfigBaked.cs 随构建重生成（无 Company 字段）

### 5. 文档 + git（我）

- 使用手册 §3.1：模板行改邮件式编辑器操作说明（工具栏/表格/变量），删公司名行；CHANGELOG v3.0.11（含重大变更说明：HTML 模板对旧终端不兼容，需全网升级后再用编辑器改模板）；git 提交

## 执行方式

deepseek（Overlay HTML 引擎+company 删除）与 kimi（console 编辑器+Server+company 删除）并行；我 review + 构建 + 端到端 + 文档 + 提交。

## 验证

1. 双运行时编译 0 error；node --check + Acorn ES5
2. 端到端：截图同款模板（2×3 表格 rowspan=2 + 变量）序列化→下发→KV 单行/flat/effective 往返完整；4000 钳制；旧文本模板回归（走旧管线）+控制台自动转换；company 全删后 KV 无 company 键、编译过、控制台无输入框
3. mock：HTML 序列化/反序列化往返、旧标记→HTML 转换、C#/JS 对同一模板的布局一致性（行数/run 数/对齐/边框数对照）
4. 真机验收：编辑器操作（插表/合并/工具栏）、放大预览与终端渲染一致性、截图布局复刻

## 已知取舍

- 模板格式为重大变更：旧终端（未升级）收到 HTML 模板会显示标签原文——控制台保存 HTML 模板时弹确认提示需全网终端升级到本版
- 编辑器要求 IE9+/Chromium（奇安信可用）；IE8 降级只读
- 表格列宽=内容自适应（不做拖拽调宽）；无自动换行；图片/链接/表情不做
- rowspan 用下拉设纵向合并数（不做跨列拖选）
- company 删除后旧策略里的 company 键被两端静默忽略（无副作用）