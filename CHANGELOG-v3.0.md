# NetGuard v3.0 — 首启弹窗修复 + 小字号清晰度 + 版本号统一 + 三智能体审查修复批

版本主号升为 3.0（原 v2.29.x 系列的 `CHANGELOG-v2.29.md` 已随 v3.0.3 工程清理移除）。

版本主号升为 3.0（原 v2.29.x 系列的 `CHANGELOG-v2.29.md` 已随 v3.0.3 工程清理移除）。

## v3.0.15（2026-11-10）：发布前全面审计整改（P0×1 + P1×14 + P2×15）+ 描边开关 + 每屏独立悬停

用户要求"从头过一遍代码，不要再有 BUG"——两审计智能体全文通读三个主文件（Overlay 4995 行 + Server 7013 行 + console 4871 行），三方语义逐条对照；发现全部修复并经 64 项服务端断言 + 18 组 jsdom + 副本数值推演验证。

- **每屏独立悬停**（用户需求）：`_badgeHoverHidden` 单布尔 → 按屏状态列表——鼠标在 2 号屏标语上只动 2 号屏，1 号屏照常显示；双屏 9 场景推演表全过，单屏退化与旧行为一致，防振荡语义保留（判定锚=源位置）。
- **文字描边开关 `wm_outline`**（默认关，用户需求"字体发粗/中空"）：根因=自适应三遍绘制中描边透明度下限 35 比低透明度填充（22）还显眼+1.4px 描边箍粗笔画。默认关=单遍纯填充（细而干净）；开=与旧行为逐位一致；内容盒 pad 同步收窄；标语模块描边不受影响。
- **Overlay 修复**（deepseek 审计发现）：**P0** rowspan 超出实际行数 → rowH 越界 → **整屏水印冻结**（控制台删行后留 rowspan 即触发）——effSpan 钳制；**P1** 超采样 TextureBrush 锚点被缩 1/scale（默认字号必现，让位清除与图案错位 66.7px，b46919a 同族残留）——矩阵换序 M=S×T；P2：color_rgb 0~255 钳制（越界=同款冻结路径）、td 底色只读自身 style（div 底色不再染红整表）、高亮矩形并入内容盒、亮度三档分桶、实体码 >0xFFFF 钳 U+FFFD、容器/行内递归 128 深度上限（超限降级纯文本）、死分支注释。
- **Server 修复**（kimi 审计发现）：**策略库覆盖**（存 B 丢 A——SaveUiPolicies 改按 id upsert，三条保存路径统一）；**审计 POST 无 JSON 闸门**（畸形输入污染整个审计查询页 + `C:\` 尾路径丢事件——完整数组/对象校验 + 400 拒收 + 反斜杠奇偶转义判定）；**会话生命周期**（退出登录不失效——新增 /api/logout + 删号/改密撤销全部会话 + 操作人改服务端会话来源）；**Cookie 收权**（下载直链 Cookie 被放大为全 API 凭证——SameSite=Strict + 管理写操作仅收 X-Admin-Token）；**取证上传绑定**（sha256 可省略/路径不绑任务——必填必匹配 + 路径规范化比对 + 任务一次性消费）；**身份解析统一**（host: 匹配实际用 deviceId——EndpointIdentity 五元组三路径共用，hostname 用真 hostname）；**有效策略缺省值表**（旧 flat 缺键 0/false 兜底 → 升级后水印可能突然消失——DefaultFlatValue 全键缺省表）；空 badge_bg_color 始终下发（KV 客户端可清自定义底纹）；悬停键派生（action → 旧客户端布尔，无 action 不注入）；policy/update、groups JSON 闸门；policyId JsonEscape；visibleWatermark.enabled 嵌套正确读取；TCP 首连注入策略元数据。
- **console 修复**：表格行列操作改**逻辑网格**（删行缩 rowspan/删列缩 colspan/合并保留内容——不再产出越界表格）；旧标记载入转换器与终端解析逐条对齐（非法值**保留原文**不静默篡改）；已保存策略**完整回填**（35 控件逐键一致）；模块按钮只发本模块字段（改 A 没保存点"保存标语"不再连带下发 A）；预览 RGB 0 值正确（`0,0,0` 不再变 `120,130,0`）；行内空格保留；4000 截断改文本节点边界（不截标签中间）；replace 字面量替换；内联 onclick 单引号转义（存储 XSS）；剪贴板失败兜底。
- **三方语义对照表**（审计产出）：模板样式键 × 控制台序列化/Overlay 解析/通道缺省逐行对齐；策略键 console→flat→KV→effective 全链值域核对。
- **未修（记录为已知边界）**：P2 若干（空段落行距/IE9 布局降级/日志滚动窗口口径/File.Replace 兜底/badge 文本 32 vs 64 值域/预览近似度/CSV 公式注入提示/错误计数口径/取证 SafeName 跨端差异/TCP 客户端首连——**部分需要产品决策，用户拍板后另开批次**）。
- **验证**：.NET 3.5 双文件编译 0 error；.NET 8 0 error；node --check + Acorn ES5；服务端 64 项断言（多策略存取/会话/取证绑定/身份匹配/缺省表全过）；jsdom 18 组；Overlay 副本数值推演（P0 双用例/P1 矩阵）；**verify.bat 真机视觉验证由用户执行**（描边细字/单元格居中/表格/平铺锚点）。

## v3.0.14（2026-11-10）：修复标语悬停双开关冗余（用户实测 bug）

**现象**：控制台有两个下拉框都控制悬停——v3.0.6"鼠标悬停时隐藏"（badge_hide_on_hover 总开关）与 v3.0.9"悬停时"（badge_hover_action）。用户把"悬停时"设为"移到对角"后**没反应**：总开关关闭时 hover tick 早退分支把 move 一起关死了。

- **渲染端**（Overlay）：新增 `EffectiveHoverAction()` 单一裁决者——新策略（曾下发 badge_hover_action 键）由 action 独裁（hide/move/none），`_badgeHideOnHover` 完全忽略；旧策略（无 action 键）按 hide_on_hover 回退（false→none、true/缺省→hide）。hover tick 早退删除 `_badgeHideOnHover` 门控；布局三处（badgeMoveActive/让位集合/绘制条件）改用 Effective；`_badgeHoverActionSeen` 粘性标记入渲染签名。8 组合兼容矩阵全推演：修复前被压制的 #1（总开关关+action=hide）与 #3（**用户实测 bug**：总开关关+action=move）恢复生效，其余 6 组合与旧行为逐位一致。
- **控制台**：删除 `b_hover_hide` 控件（HTML/回显/收集/载入/有效预览全部触点）；`b_hover_action` 成为唯一控件（label"鼠标悬停时"，选项 隐藏/移到对角/不响应，默认隐藏）；新策略**不再发送 badgeHideOnHover**；回显/载入/有效预览统一走 `resolveBadgeHoverAction()` 回退（与渲染端 EffectiveHoverAction 语义逐条对齐：action 优先 → 无 action 且旧键 false→不响应 → 其余→隐藏）。
- 服务端零改动：badge_hide_on_hover 键保留在 flat/KV 链路（旧客户端兼容），新策略不再产生该键。
- jsdom 两批全过（控件删除/回退 4 场景/回归）；.NET 3.5 编译 0 error。

## v3.0.13（2026-11-10）：单元格水平/垂直对齐 + 横向合并 + 字体标签澄清

- **单元格垂直对齐**（渲染端）：td `vertical-align`（top/middle/bottom，center→middle，缺省 top 旧行为不变）——middle=内容块整格垂直居中（**跨行格在整个合并区域居中**）、bottom=底-8px；`ParseHtmlVertAlign` 白名单 + `HtmlCell.VertAlign` + 定位三分支；副本 dump 三模板（top 逐位兼容/middle/bottom）数值与公式精确吻合。
- **单元格水平对齐修复**：渲染端 td text-align 本就支持，但**序列化白名单此前只放行背景色**（对齐样式存不下来）——白名单新增 td `text-align`（left/center/right）与 `vertical-align`（top/middle/bottom）；编辑器对齐按钮在单元格内**同时写当前 td 的 text-align**。
- **垂直对齐控件**：表格属性组新增"垂直对齐"下拉（顶部/居中/底部，作用于当前 td，读回同步，缺省显示顶部）；**新插入表格默认 vertical-align:middle**（新表即得居中美观，旧模板不受影响）。
- **横向合并**：表格操作组新增"横向合并"按钮（设当前 td colspan 并删右侧相邻格，与纵向合并对称；边界 toast 提示）。
- **字体标签澄清**（用户反馈"与编辑器重复"）：全局 `f_fontSize`/`f_fontFamily` 改名"**默认字号/默认字体**"+hint（"作用于未设置样式的文字与平铺缩放基准；行内样式在编辑器工具栏设置"）——不删除（渲染端周期超采样阈值/标语依赖全局值）。
- jsdom 全套（9 项：默认居中/对齐写入/回退/合并/白名单/回归）+ node --check + Acorn ES5 通过；.NET 3.5 编译 0 error。

## v3.0.11.2（2026-11-10）：修复 HTML 表格渲染严重错乱（三个叠加 bug）

真机取证（视觉模型像素级分析屏幕截图）+ 副本布局 dump 程序交叉定位，三个叠加 bug 全部修复并实证：

1. **解析器闭合标签"复制爆炸"**（根因）：每个 `</td>/</tr>/</table>/</div>` 都把闭合节点本身剔除、子内容上提且**不摘除原引用** → 树逐层复制爆炸（div 收到 13 个孩子）→ `LayoutHtmlTable` 收集到 7 行 10 格"楼梯网格"（应 2 行 3 列 5 格）→ 单列横带堆叠、边框矩形错乱。修复：正常闭合只弹栈节点保留在树中；标签汤恢复场景才把未闭合中间节点子内容并入匹配节点（修正 Parent 并摘除空壳）。
2. **div/p 包裹的表格被段落化**：块级循环的 `else if (n.Children.Count > 0)` 分支把 div 整体交 `LayoutHtmlParagraph` → 表格摊平成纯文字（网格/边框全丢）。修复：新增 `LayoutHtmlContainer` 递归容器布局——div/p 子块按类型路由（行内段→段落、table→表格、嵌套容器→递归），两遍布局（先量块宽再按容器 text-align 平移文字行/边框/底色），块间 6px 垂直堆叠。
3. **周期环绕副本平移落在超采样后的设备坐标**：`pg` 已带 `ScaleTransform(3)` 时 `TranslateTransform(shiftX, shiftY)`（默认 Prepend）使平移落在 ×3 位图坐标 → 屏幕有效偏移只有 1/scale（间距 380 变 126.7px，与现场实测 ~115px 吻合）、副本重叠、左侧密集右侧空白。修复：`MatrixOrder.Append`（世界坐标平移）。**实证**：默认字号 13（scale=3）下修复后平铺节距恢复 380×240（真机截图测量 PASS）。

**验证链**：副本 dump 程序（%TEMP%\wmhtmltest，真实 GDI+ MeasureString）修复前/后对照——修复前 `rows=7 nCols=3 cells=10` 楼梯网格 + 2632px 巨行 + 边框单列堆叠（数字与真机取证逐项吻合）；修复后 `rows=2 nCols=3 cells=5`、跨行格 `[0,0 128.87x69.70]` 跨两行高、文字全部落格、div 右对齐沿祖先链生效、三子块混合容器垂直堆叠+右缘对齐；周期几何 scale=3/scale=1 副本偏移全部与计划一致。.NET 3.5 csc 编译 0 error。**真机视觉验证**：本地服务端（烘焙 127.0.0.1 测试链路）+ 真实终端渲染 + 屏幕截图 → 视觉模型逐项验收：平铺节距 380×240 PASS、覆盖均匀 PASS、角度 -22° 统一 PASS；表格结构经用户确认符合预期。

## v3.0.12（2026-11-09）：表格属性可调（边框粗度/颜色/单元格背景）

需求：v3.0.11 的表格边框固定 1px 墨色，用户要求表格属性可调（线框粗度等）。

- **控制台**：工具栏表格操作组新增——**边框粗度**下拉（无边框 0px / 细 1px【默认】/ 中 2px / 粗 3px）、**边框颜色**（取色器 + 黑/深灰/深红/深蓝色板 + "跟随墨色"清除钮）、**单元格背景色**（取色器 + 4 色板 + "清除背景"钮，作用于当前 td）；光标进入表格/单元格时控件自动读回当前值，不在表格内时禁用（并入既有 updateTemplateTableTools）；新插表格不再带单元格内联边框样式（统一由编辑器 CSS 继承，属性立即生效）；序列化白名单放行 `table:border-width/border-color` 与 `td:background-color` 三个键（值归一：粗度整数 px 0~3、颜色小写 #rrggbb；**显式 0px 必须保留**=无边框，缺省=1px 墨色），加载 sanitize 同步放行；旧浏览器随工具栏整体降级隐藏。
- **客户端渲染**（Overlay）：`WmBorder`（Rect+Width 0~4+颜色，缺省 1px 组墨色）按 (粗度,颜色) 分桶描线（缺省表与 v3.0.11 **逐位一致**单桶单 pen）；width=0 不画（矩形仍进内容盒 Union 保几何）；自定义颜色走 MixInk；`WmCellBg` 单元格背景整格填充为**最先绘制层**（alpha=全局 fill alpha×30%，与高亮同策略）；绘制层序：单元格背景 → 高亮 → 文字 → 删除线 → 边框；顺带移除 DrawWatermarkStamp 的 v3.0.11 死参数。
- 属性全在 template HTML 内随既有链路透传，**服务端零改动**。
- 兼容：无属性表格=v3.0.11 行为零变化；旧标记管线不受影响（cellBgs null 空转）。

### 验证（2026-11-09）
- 双端语义逐条对照通过（0px 保留/缺省 1px 墨色/颜色缺省跟随墨色/td 背景缺省无）；Overlay .NET 3.5 csc 0 error；console node --check + Acorn ES5 通过；jsdom 全套（插表/设值/读回/清除/往返一致/白名单剥除/降级）ALL PASS。
- 端到端实测（干净数据目录，烘焙 172.16.91.29）：全属性表格模板（2px 红边框 + 单元格背景 + rowspan）下发 → KV 单行**属性全保留**；**0px 无边框往返保留**（不被当缺省丢弃）；纯文本模板与 P1 闸门（{bad→400、空 offline→400）回归通过。
- **现场验收项**：编辑器属性面板操作手感（设值/读回/清除）、终端边框粗细与颜色渲染、单元格背景显示、放大预览一致性。

## v3.0.11（2026-11-09）：邮件式所见即所得编辑器（插表格）+ HTML 子集渲染引擎 + 删除 company

需求：模板编辑要像邮件写信（截图规格）——工具栏（字体/字号/B/I/U/S/颜色/高亮/对齐/列表/缩进/行距）**直接在编辑器里排版、可插入表格**，变量（{mac}/{time} 等）像填充项一样插入、终端渲染时展开；不再用文本框写标记。company 功能整体删除（用户确认）。

- **控制台 contentEditable 编辑器**（:381-452 工具栏 + :121-149 样式）：撤销/重做、清除格式、字体下拉（execCommand fontName）、字号下拉 8~60px（Range 包裹 span，不用 execCommand fontSize 的 1~7 档）、**B/I/U/S**、颜色+高亮（取色器+7 色板）、对齐、有序/无序列表、缩进（块 margin-left）、块行距（块 line-height，与平铺 line_spacing 键分离）、**插入表格**（行×列网格选择器 2~10×1~6 默认 2×3；插入后加/删行、加/删列、**纵向合并**——设当前 td rowspan 并删下行同列 td；光标不在表格时操作钮禁用）、插入变量下拉（{username}/{dept}/{ip}/{mac}/{time}/{hostname}/{empId}）。粘贴拦截为纯文本；`defaultParagraphSeparator=div`；contentEditable 不支持（老 IE）降级为只读 textarea。
- **序列化/加载**（:2268-2482）：DOM→紧凑 HTML 子集（白名单：div(text-align/line-height/margin-left)、table/tr/td(rowspan/colspan，边框不入库存)、b/i/u/s、span(font-size/color/font-family/background-color)、br；ul/ol→`• `/`1. ` 文本前缀；font 标签归一为 span；标签间空白剥除；文本转义；JS 侧 4000 截断）；旧文本模板自动转换（[b]/[size=N]/[color=]/行首对齐/\n→HTML）；4500 字截断验证。**富文本下发前弹确认**："旧终端会显示标签原文，请确认全网已升级 v3.0.11"（:2999-3003）。
- **预览 DOM 化**：小预览/放大预览水印部分改为 DOM 渲染（序列化→展开变量样例→克隆块按 spacingX/Y 平铺 + rotate/opacity，全局字号/颜色/行距继承、span 样式优先；:2682-2795/:2835-2892/:4703）；旧浏览器降级路径保留 canvas（parseLineMarks/buildWatermarkLayout/drawWatermarkBlock 保留）。
- **客户端 HTML 子集引擎**（Overlay +1061 行）：`ParseHtmlTree` 标签汤解析（白名单 unwrap、实体解码含 &#NN;、闭合失配恢复不丢文本）→ 块布局（段落对齐/行距/缩进 + **表格 rowspan/colspan 网格化**、列宽=内容自适应+8px 内边距、单元格顶对齐、1px 墨色细边框收集为 BorderGp 独立描线不填充）→ 现有 run 管线（WmRun 加 Italic/Underline/Strike/FontFamily/背景色；字体缓存键扩 (family,size,bold,italic,underline)；下划线 FontStyle 原生、删除线手绘、高亮=文字下方背景矩形）。绘制顺序：高亮背景→文字三段→删除线→边框（DrawWatermarkStamp :4079）。边框并入内容盒（:3971-3976）。2×3 rowspan 布局经独立副本程序推演验证（网格放置/列宽/行高/边框坐标）。
- **兼容**：模板不含 `<` 走 v3.0.10 标记管线（零变化）；`WmLine.Abs` 标志让 HTML 行跳过重算，后续管线零改动。
- **company 整体删除**：Overlay（字段/KV/JSON/烘焙默认/变量展开）、Server（默认 JSON/KV/flat 读写/FlatStringFields）、控制台（表单项/变量选项/帮助/收集/回显/预览行）、build_all.bat（NG_COMPANY 烘焙段）、ConfigBaked.cs（Company 字段）——旧策略中的 company 键被两端静默忽略。
- **template 钳制 512→4000**（Server :4941；表格 HTML 吃预算）。
- 不做：图片/链接/表情（水印不需要）；无自动换行（行=`<br>`/块边界）。

### 重大变更（如实说明）
- **模板格式升级为 HTML 子集**：旧终端（<v3.0.11）收到富文本/表格模板会**显示标签原文**——控制台保存时弹确认提醒；混合版本期请全网升级终端后再用编辑器改模板。
- 编辑器要求 IE9+/Chromium（奇安信可用）；IE8 降级为只读 textarea+canvas 预览。
- 表格列宽=内容自适应（不做拖拽调宽）；td 内嵌套表格不画嵌套边框；行内 font-family 缺失回退全局字体。

### 验证（2026-11-09）
- 双运行时编译 0 error（Overlay .NET 3.5 csc + 独立副本程序验证表格网格算法；Server .NET 3.5+.NET 8）；console node --check + Acorn ES5 通过；jsdom 全套编辑器测试（插表/纵向合并/序列化往返/旧模板转换/粘贴拦截/降级）ALL PASS。
- 端到端实测（干净数据目录，烘焙 172.16.91.29 构建）：**截图同款 2×3 rowspan 表格模板**下发 → KV 单行完整 HTML（rowspan 保留）、flat 转义、effective 正确；4500 字模板→落库恰 4000；company 全删回归（默认 KV 无 company 键、POST 携带 company 被忽略、两文件 grep 零残留）；lineSpacing=1.6 跨模板更新保持；P1 闸门（{bad→400、空 offline→400）通过；纯文本模板照常。
- **现场验收项**：编辑器操作体验（插表/合并/工具栏手感）、放大预览与终端渲染一致性（DOM 预览 vs GDI+ 终端）、截图布局复刻（2×3 合并单元格 + 细边框）。

## v3.0.10（2026-11-09）：邮件式富文本工具栏 + 行内片段样式（含颜色）+ 放大预览

需求：水印要像邮件编辑器——**工具栏（字号/加粗/颜色/段落对齐/行距）选中文字直接调样式**，不手写标记；目标排版 `{company} | {username} | {dept} \n {ip} {time}` 中 `{company}` 片段行内变大加粗；另要清晰的放大预览。

- **渲染器 run 化**（Overlay）：模板支持**行内配对标记** `[size=N]…[/size]`、`[b]…[/b]`、`[color=R,G,B]…[/color]`——同一行内不同片段不同字号/加粗/颜色（`WmRun` 结构，栈式解析：未闭合到行尾自动收束、v3.0.9 行首标记向后兼容、未知标记按文本、`[size=非法]` 整体静默忽略）；行高=行内最大字号×行距；逐 run MeasureString 得行宽与行内 x 前进；**run 级颜色**：提取 `MixInk(r,g,b)`（自适应混合公式参数化），指定色 run 用指定色+全局透明度，未指定 run 保持自适应墨色；三处渲染路径按颜色分组绘制（brush/pen 组数=去重颜色数，penWidth 改按块内最大字号）。
- **行距键 `line_spacing`**（浮点 1.0~2.5，默认 1.45）：全链路贯通（默认 JSON/KV InvariantCulture/flat 三级回退/FlatNumberFields/BuildEffectiveFlat 保留小数不取整）；控制台顺带统一（此前预览硬编码 1.5 与客户端 1.45 不同步）；**渲染签名与周期签名均追加**（行距不在 displayText 里，不进签名改行距不会重绘）。
- **邮件式工具栏**（控制台，ES5+老内核兼容，不用 contentEditable）：模板框上方工具栏——**B**（加粗 toggle）、**A+/A-**（字号步进 ±2 钳 8~60，已有包裹则调整）、**取色器+7 色色板**（选区包 `[color=R,G,B]`）、**左/中/右**（行首对齐标记插入/替换）、**清除格式**（剥已知标记）、**插入变量下拉**——全部作用于 textarea 选区（selectionStart/End，IE8 createTextRange 兜底路径），改完恢复选区并实时刷新预览；空选区 toast 提示。
- **预览升级**：小预览 run 化（逐 run font/fillStyle/fillText 顺序绘制，行高=max 字号×行距，配对标记 JS 解析器与 Overlay **逐条语义镜像**——含 `[size=非法]` 忽略/`[color=非三段整数]` 按文本/顺序边界）；**放大全屏预览**（新增）：fixed 遮罩+1280×640 canvas 模拟桌面（浅色桌面+业务窗口+任务栏），按当前表单值平铺渲染水印（角度/透明度/间距/自适应色近似/行距/run 样式）+右上角标语模拟，点击遮罩/ESC/关闭按钮关闭。
- **template 钳制 256→512**（服务端 flat 读取处）：配对标记吃预算，256 会切断标记。
- 修复一处实施间不一致：Overlay `[size=非法]` 解析失败未消费标记（会渲染成文本）——改为整体消费静默忽略，与控制台 JS 一致。

### 已知取舍
- 工具栏是"选区包标记"而非 contentEditable 真·所见即所得编辑（**Win7 旧内核兼容是硬约束**，IE8/9 的 contentEditable 行为不可靠）——**实时预览承担所见即所得**。
- 模板标记在 textarea 里可见但无需手写；512 字含标记。指定色 run 不做亮度自适应（用指定色+全局透明度）。
- v3.0.9 行首标记模板完全兼容；"[样式标记][对齐标记]"顺序的旧写法（对齐在样式后）不再 strip 对齐——对齐只认行首。

### 验证（2026-11-09）
- 双运行时编译 0 error（Overlay .NET 3.5+4.0 双检、Server .NET 3.5+.NET 8）；控制台 node --check + Acorn ES5 通过。
- 端到端实测（干净数据目录）：默认 KV `line_spacing=1.45`；`lineSpacing=1.8` 全网往返、`2.0` 定向覆盖（**浮点不取整**，BuildEffectiveFlat 专项修复验证）；配对标记模板 `[size=26][b]{company}[/b][/size] | {username} | {dept}\n{ip} | {time}` → KV 单行字面量 `\n` 配对标记完整、flat 转义、effective 正确；600 字模板 → 落库恰 512；回归（v3.0.9 行首标记、`{bad}`→400、空 offline→400、time_format/company/badge 三键）全部通过。
- mock 测试：解析器 20 组语义用例（与 Overlay 逐条一致）、工具栏选区 wrap/toggle/替换/插入、canvas 逐 run 绘制与 x 前进、放大预览开关与 ESC 关闭——全部通过。
- **现场验收项**：工具栏操作体验、放大预览与真机显示一致性、`{company}` 大字号行内混排+颜色真机效果。

## v3.0.9（2026-11-09）：富文本水印（逐行字号/加粗/对齐）+ 标语悬停移对角 + 公司名烘焙

三个需求：水印要 Word 式富文本（公司行大字号占两行、其余对齐）；标语悬停除隐藏外加"移到对角"行为；`{company}` 离线终端无值。

- **富文本逐行样式**：模板每行行首可写标记（可组合、无闭合）：`[size=8~60]`（该行字号，钳制）、`[b]`（加粗）、`[left]/[center]/[right]`（行块内对齐）。示例 `[size=26][b]公司` + `姓名 max` + `{ip} {time}` → 公司行大字号视觉占两行、其余对齐。实现：新增 `WmLine`/`ParseWmLines`/`ComputeLineOffsets`（行高=size*1.45）/`ComputeAlignOffsets`（块宽=各行 max 宽，left=0/center=(W-w)/2/right=W-w，加在旋转前块坐标系）/`BuildWmPath`；周期位图、单块绘制、矢量回退、左缘修复四条渲染路径全部逐行适配；让位高度 3 处改总行高；`WmFontCache` 按 (size,bold) 去重缓存 Font（D=去重组合数，周期稳态 D+2 个/秒与旧版持平）。标记经 KV/JSON 通道零转义风险；displayText 入双签名 → 标记变化自动重绘+周期重建。**未知标记按普通文本**（不吞字）。控制台 `parseLineMarks` JS 镜像解析 + 预览逐行渲染所见即所得。
- **标语悬停行为 `badge_hover_action`**（默认 `hide`，白名单外回退 hide）：`hide`=现状隐藏；`move`=悬停时移到**对角**（比例镜像 1000-PosX/1000-PosY；默认右上 margin 分支镜像为左下 margin），水印在原角铺回、对角让位，鼠标离开回位；`none`=不做处理。**防振荡设计**：`_badgeRectCache` 永远存源位置做悬停判定锚，镜像位置只用于绘制与让位。`_badgeHideOnHover` 仍是悬停总开关。
- **公司名烘焙 `NG_COMPANY`**：`build_all.bat` Step 0 新增公司名输入（环境变量/交互，默认空）→ ConfigBaked.cs `Company` 字段 → 终端离线也有公司名，服务端策略非空仍可覆盖。**修复构建编码缺陷**：cmd echo 按 CP936 写 ConfigBaked.cs 而 csc 按 UTF-8 读，中文公司名会烘焙成乱码——公司名现转 **`\uXXXX` 纯 ASCII 转义**写入（任何构建机代码页安全，实测 exe 内 UTF-16 字符串正确）。
- 服务端 `badgeHoverAction` 键全链贯通（默认 JSON/KV 值白名单/flat 三级回退/FlatStringFields）；控制台：标语卡片"悬停时"下拉、模板标记语法提示、富文本预览。

### 已知取舍
- 模板 256 字符钳制含标记字符；大字号行抬高内容盒 → 周期位图更易回退矢量路径（既有保护，显示一致）。
- `move` 悬停中截图会拍到**对角**的标语（原角平铺水印）——需标语必现场景选 hide/none。
- 烘焙公司名对旧版终端无效（需重装升级）；策略下发公司名与烘焙值"非空覆盖、空不清除"。

### 验证（2026-11-09）
- 双运行时编译 0 error（.NET 3.5 csc 四组件 / .NET 8 dotnet build）；控制台 node --check + Acorn ES5 检查通过；`NG_COMPANY=烘焙测试公司` 测试构建实测 exe 内含正确 UTF-16 公司名（编码修复验证），生产参数（20.8.254.57/666888）重建后烘焙值恢复空、`ConfigBaked.cs` 与策略可覆盖语义一致。
- 干净数据目录端到端实测：默认 KV `badge_hover_action=hide`；`move` 切换 → KV=move；非法值 `jump` → 回退 hide；定向覆盖往返（targetScope 一台，全局模板更新后定向仍保持差异并继承）；**富文本模板** `[size=26][b]公司\n姓名 max\n{ip} {time}` 下发 → KV 单行字面量 `\n` 且标记原样保留、flat JSON 转义换行、`/api/effective` 三行正确；`company=端到端公司`、`timeFormat=HH:mm` 随行下发正确；回归：畸形 JSON 400 / 空 offline 400 / `badge_hide_on_hover`/`badge_per_monitor`/`time_format` 不受影响。
- Overlay 静态审计边界：未知标记按文本、`_badgeHideOnHover=false` 关停所有悬停行为、镜像 margin 哨兵 -2 仅内部使用（策略值 0~1000 无冲突）。
- **现场验收项（本机无法替代）**：双屏/三屏对角移动与逐屏判定；富文本真机渲染（公司行大字号占两行+对齐+预览一致性）；悬停隐藏模式回归。

## v3.0.8（2026-11-09）：多屏标语 + 时间格式可调 + 公司名/多行模板

三个水印增强需求：

- **多屏标语（`badge_per_monitor`，默认开）**：双屏/三屏时右上角威慑标语**每个显示器各显示一份**（此前仅虚拟屏右上角=最右屏一份）。Overlay 按 `Screen.AllScreens` 逐屏计算标语区域（位图本地坐标=屏 Bounds 减虚拟屏原点，比例定位/钳制用单屏宽高，`_badgePosX<0` 锚定该屏右缘）；三个让位函数（`ClearSkippedWatermarkTiles`/`RepairLeftEdgeTiles`/`DrawWatermarkTilesByVector`）与悬停检测由单 rect 改 **rect 列表**（"与任一屏标语相交即让位/悬停"——外层按屏循环调用会互毁，Repair 会把其他屏让位区补画回去）；悬停隐藏对每份独立判定。关闭时保持旧版虚拟屏单份行为。
- **时间格式可调（`time_format`，默认 `yyyy-MM-dd HH:mm`）**：`{time}` 变量的时间格式改为策略键下发，控制台提供预设下拉（日期+到分钟【默认】/完整到秒/仅时间到秒/仅时分/自定义 .NET 格式串）。**无秒格式下 displayText 每分钟才变化，渲染签名自动把重绘降为每分钟一次（更省 CPU）**。非法/空格式回退秒级默认（try/catch FormatException）；值过滤换行与花括号（防二次展开），≤32 字符。**默认值从到秒改为到分钟**——升级后全网水印时间不再显示秒，需要秒级时在控制台切回。
- **公司名 + 多行模板（`company` 键 + `{company}` 变量）**：新增公司名策略键（≤64 字），模板里 `{company}` 引用——改公司名只改一处不必重发模板。控制台模板输入框改**多行文本框**（真实回车换行）；渲染层本就按 `\n`（字面量或真换行）逐行排版且周期位图按行数自适应，多行无上限。**多行传输修复**：`BuildPolicyKvText` 的 template 值先把真实换行转**字面量 `\n`** 再进 KV（此前 `KvPut` 剥换行会把多行压扁，破坏 HKLM 断网容灾通道）；JSON 通道本就无损。template 增长钳制 256 字符。
- 服务端三键全链路贯通（默认 JSON/KV/flat 三级回退/`FlatStringFields`/`FlatBoolFields`）；`FlatBoolValue` 对 `badgePerMonitor` 同样加缺省 true 特例（旧历史 flat 缺键不能当 false）。控制台：标语卡片新增"每个显示器各显示一份"开关、策略中心新增公司名称/时间格式控件、有效策略预览加三行；预览 `expandTemplate` 按所选格式生成时间并展开 `{company}`。
- Guard 零改动（未知键忽略）。

### 已知取舍
- 三项新能力均需**升级终端**（旧 exe 忽略新键）；升级后多屏终端每屏出现标语（正是需求）、时间默认变到分钟（控制台可切回）。

### 验证（2026-11-09）
- 双运行时编译 0 error（.NET 3.5 csc 四组件 / .NET 8 `dotnet build`）；控制台 node --check + jsc ES5 检查 exit 0；`NG_SERVER_IP=20.8.254.57` 生产参数构建，`ConfigBaked.cs` 与上版逐字节一致。
- 干净数据目录端到端实测：默认 KV `badge_per_monitor=1`/`time_format=yyyy-MM-dd HH:mm`/`company`（空不输出）；**多行模板**（`{company}`+姓名+IP+时间 三行）POST → flat JSON 保留转义换行、**KV 文本为单行字面量 `\n`**、`/api/effective` 正确；定向覆盖 `targetScope=PC-MULTI-01`（company/timeFormat 差异覆盖、template 多行继承）往返正确；P1 闸门回归（畸形 JSON 400 / 空 offline 400）与 `badge_hide_on_hover` 回归通过。
- 双方实施自测（Overlay csc 0 error；Server/控制台含 Unicode 转义载荷端到端、定向 A/B 幂等 upsert、钳制实测 256/32/64）全部通过。
- **现场验收项（本机单屏无法替代）**：双屏/三屏每屏标语各一份（含悬停逐屏判定）；`time_format` 到分钟后的水印显示与每分钟重绘的 CPU 降频；多行模板真机渲染效果（公司名多行排版）。

## v3.0.7（2026-11-06）：服务端输入校验修复（规模验证发现的 P1-1/P1-2）

v3.0.6 完整性与规模验证（见其验证节）发现的两个服务端 P1，本批修复并实测回归通过：

- **P1-1 畸形策略 JSON 会改状态并回非法 JSON**：`POST /api/policies` 此前不验证 body 语法——`{bad` 会被拼进响应（非法 JSON）、policyRev 自增、template 被重置、垃圾写入 `watermark_policy_ui.json`。修复：新增 `IsValidJsonObject` 严格语法闸门（`WatermarkServer.cs:5453` 起，递归下降校验：object/array/string 全转义含 `\uXXXX`/number 语法/true/false/null，拒绝尾随垃圾、尾随逗号、非法控制字符、嵌套>128；要求顶层为 object），在 `/api/policies` 处理入口统一拦截（`:2674`，覆盖 saveOnly/定向/全网三个分支）：非法输入 400 `{"success":false,"error":"invalid json"}`，**零状态变化**。
- **P1-2 空卸载通知按来源 IP 误标终端**：`POST /api/clients/offline` 空 body 会落入来源 IP 兜底，把同出口 IP 的终端标成 uninstalled（空 hostname 绕过了 v3.0.5 的 hostname 一致性校验）。修复：入口增加身份门槛（`:2467-2489`）——body 为空或 hostname/deviceId 均缺失时 400 `{"ok":false,"error":"hostname required"}`；v3.0.5 语义（正确 hostname 标记、错误不标、仅 IP 命中但 hostname 不一致宁可不标）不变。
- **验证（2026-11-06）**：畸形输入 16 例（`{bad`/空/顶层标量/数组/尾随逗号/尾随垃圾/坏转义/坏 `\u`/前导零/残缺指数等）全部 400 且 `watermark_config.json`/`policy_state.json`/`watermark_policy_ui.json`/`watermark_policy_history.jsonl` 字节级不变；合法路径回归（全网/定向/saveOnly/嵌套对象/转义/小数指数）全部通过；offline 四例语义实测符合；`badge_hide_on_hover` 回归通过；双运行时（.NET 3.5 csc / .NET 8）编译 0 error。
- 其余存量问题未随本批修复：P1-3（非管理员证据下载连接重置——仅 Windows 非管理员部署，麒麟 chmod 路径不受影响）与 P2×3，记录见 v3.0.6 验证节。

## v3.0.6（2026-11-06）：右上角标语鼠标悬停暂时隐藏

**需求**：右上角威慑标语会遮挡用户实际要点选的控件（如浏览器右上角搜索框）。新增策略键 `badge_hide_on_hover`（JSON `badgeHideOnHover`，**默认全网开启**）：鼠标移入标语底纹区域 → 标语（底纹+文字）暂时隐藏、平铺水印铺回该角；移开 → 恢复显示。控制台「右上角标语」卡片可开关，支持定向/分组差异覆盖。

### 实现要点
- **Overlay（WatermarkOverlay.cs）**：窗口 WS_EX_TRANSPARENT 收不到鼠标消息，新增 `_badgeHoverTimer`（200ms，UI 线程）轮询 `GetCursorPos`（Win2000+ API，XP 兼容，P/Invoke 仿现有惯例、调用点 try/catch）；绝对屏幕坐标减虚拟屏偏移换算位图本地坐标（已 SetProcessDPIAware，无 DPI 换算）；进出翻转时清 `_lastRenderSig` 立即重绘，响应 ≤约 200ms。badgeRect 由局部变量改为 `_badgeRectCache` 缓存；隐藏期间让位矩形传 Empty（周期位图与矢量回退两条路径一致处理，平铺铺回该角）；`_badgeHideOnHover`/`_badgeHoverHidden` 入渲染签名双保险。策略解析走 KV（1/0）与心跳 JSON 双通道。
- **服务端（WatermarkServer.cs）**：默认策略 JSON、`BuildFlatConfigFromPolicy` 三级回退投影、`BuildPolicyKvText`（跟随 badge_enabled 的 1/0 惯例）、`FlatBoolFields`（定向差异覆盖）全部贯通；新增 `FlatBoolValue` 适配——旧全局/历史 flat 缺该键时按 **true**（默认开启语义），不落通用 bool 缺省 false。
- **控制台（console/index.html）**：标语卡片新增「鼠标悬停时暂时隐藏」开关（b_hover_hide）；回显（缺键按开显示）、收集、已保存策略载入、有效策略预览行全部携带；`buildPolicyObject` 统一 `buildBadgeFields` 后各下发链路自动携带。ES5 纯度保持（jsc exit 0）。
- **Guard 零改动**（对未知策略键静默忽略）。

### 已知边界（如实记录）
- 悬停期间截图：该角拍不到标语（平铺水印仍在）；需要威慑语必现的终端可按终端/分组定向关闭该键。
- 新 Overlay + 旧服务端（无此键）：字段默认 true，行为即为悬停隐藏；旧 Overlay + 新服务端：新键被静默忽略，无副作用。

### 验证（2026-11-06）
- 四组件 .NET 3.5 csc 编译 0 error（`NG_SERVER_IP=20.8.254.57` + 默认卸载密码构建；`ConfigBaked.cs` 与上版逐字节一致，`release\VERSION.txt` 清单 6 条 SHA256 齐全，控制台版本门禁 v3.0 通过）。
- 干净数据目录起服务端实测：默认 `watermark_config.json` 含 `badgeHideOnHover:true`、`GET /api/policy` KV 含 `badge_hide_on_hover=1`；管理员登录 → POST 切 off → KV=0 → 恢复 on → KV=1；定向策略 `targetScope=PC-TEST-HOVER` 差异覆盖：`/api/effective?deviceId=PC-TEST-HOVER` 返回 targeted/false，其他终端保持全局 true。
- Overlay 悬停体验（移入 ≤约 200ms 隐藏/移开恢复）本机编译验证通过、未接管桌面实测，需 XP/Win7/Win11 真机验收（与本仓库历次交付口径一致）。

### 规模与完整性验证（2026-11-06，同日追加；压测工具随仓库 `tests/ng_load.py`）

- **5000 台规模压测**（win-x64 20 核验证机，.NET 3.5 与 .NET 8 win-x64 双线；麒麟实际为 .NET 8 linux-arm64，本机数字为同运行时代理值）：
  - burst 复现基准（.NET 3.5，5000 终端 × 8 轮 @200 并发）：40,000 心跳 **0 错误**，约 **10,000 rps**（v2.29 Mono/WSL 基线记录为 1652~1957 rps）；
  - 稳态混合流 2000 rps × 180s（心跳 55.6% / 策略拉取 44.4%，对应 5000 台实际构成）：.NET 3.5 353,900 请求 **0 错误** P50=7.6/P95=15.4/P99=22.3ms；.NET 8 351,300 请求 **0 错误** P50=7.3/P95=14.5/P99=19.2ms；出口约 1.65 MB/s；
  - `KeepAlive=false` 连接风暴 120s：服务端全程健康（RSS 恒定 106MB，成功请求 P50=12.5ms）；报错为压测机**单 IP 临时端口耗尽**（16k 上限），非服务端问题；
  - 内存：注册 5000 终端后 .NET 8 Private 仅 71.2MB（.NET 3.5 约 242.8MB，含未回收堆），无逐轮递增。5000 台稳态需求推算 ≈1950 req/s、出口 ≈13~25 Mbps——**两条运行时线均有 ≥5 倍余量**。
- **服务端功能 E2E 矩阵**（33 项：认证/封禁/全局与定向策略/差异继承/回滚/终端三键注册/卸载通知语义/审计分页/客户端自检/日志筛选/异常输入/TCP 8889/重启持久化/数据布局）：`badge_hide_on_hover` 全链路回归 **PASS**；发现**存量问题**（非本功能引入）：**P1×3**——① 管理端畸形策略 JSON 会改状态并回非法 JSON（`/api/policies` 未先验证 JSON）；② 空卸载通知按来源 IP 误标终端 uninstalled（空 body 绕过 v3.0.5 的 hostname 一致性校验）；③ 非管理员下证据下载连接重置且列表掩报为"空"（仅影响 Windows 非管理员部署，麒麟 chmod 路径不受影响）；P2×3——errorCount24h 按批次计数、心跳字段无长度/严格 UTF-8 校验、坏 JSON/空 body 各端点语义不一致。修复建议与复现命令见测试记录，建议 ① ② 于 5000 台部署前修复（均为小改动）。

## v3.0.5（2026-11-05）：最终版批次——UX 打磨 + 从零全量 E2E + 交付终审

**本批次流程**：从零双线重建（客户端真 .NET 3.5 / 麒麟 linux-arm64 自包含）→ 干净数据目录起测试服务端 → 三个智能体并行（控制台 UX 实施 / 全功能 E2E / 交付一致性终审）→ 汇总修复 → 终版回归。

### 控制台 UX（智能体 A 实施，浏览器实测通过）
- **可折叠卡片**：全控制台 20 张卡片标题点击折叠/展开（▾ 指示符），状态记 localStorage（默认全展开）；标题行内按钮/输入框不触发折叠。
- **策略中心快捷导航**：页签顶部 8 个跳转按钮（基础设置/平铺水印/右上角标语/截图管控/存证与取回/已保存策略/定向策略/终端分组），跨页签自动切换 + 滚动定位 + 目标卡高亮 300ms；折叠中的目标卡自动展开。
- **运行日志分页**：与审计页同款（每页 50/100/200 可选，记 localStorage，筛选变化回第一页，自动刷新停留当前页）。
- 空态文案统一；修正过期文件名引用。ES5 纯度自查（jsc 编译 exit 0）、括号配平、UTF-8 无 BOM、"Console v3.0" 闸门完好。

### 从零全量 E2E（智能体 B，13 项矩阵）
- 12 项完整通过：认证/全局策略 KV 三键/心跳注册/部门标签持久化/dept: 定向命中（-777 差异值正确下发）/分组/审计批量上报与分页（245 条 stats 正确）/错误上报/取证边界（无任务 403、路径穿越 403）/运行日志/5MB 与畸形输入防御（413/静默忽略）/落盘核对。
- **并发压测：5000 次心跳 100% 成功、0 失败、20 轮无衰减，压后服务完全健康**。
- 修复 E2E 发现：
  - **P1 卸载通知匹配语义**：旧实现 IP 命中即标记、hostname 不校验——NAT 共享出口的多终端会标错机器。现在 hostname 精确匹配优先，IP 兜底时校验 hostname 一致性（不一致宁可不标），响应回显 `{"ok":bool,"matched":"deviceId|hostname"}`（Guard 不解析响应体，兼容安全；实测错误名拒绝、正确名命中）。
  - **P2 /api/forensic/upload 缺 data 字段**：200+空 error → 400 `missing data field`。
  - P2 文档化：登录接口字段（user/password）与封禁策略（5 次/5 分钟）写入使用手册 7.1。

### 交付一致性终审（智能体 C，七项全过）
- 4 个二进制 UTF-16/ASCII 双模式字节级搜索：版本串全部 v3.0、无 2.25/2.28/2.29 残留（Linux 单文件 3 处命中均为证书 OID/时间戳/编译机路径元数据，非版本串）。
- templates ↔ release 12 组副本逐哈希一致；release\client 恰 11 文件、release\server 6+5 文件、zip 5 条目；VERSION.txt 6 条 SHA256 重算全部一致。
- bash tests/server_smoke.sh 四项全 PASS。
- 三份文档修正 22 处不实表述（Setup.exe 残留指引、_names.cmd、v2.29 zip 名、C:\ProgramData 旧路径、目录结构表、127.0.0.1 构建说明等）。
- 配置键矩阵终审：35 键三端消费无"发了没人吃/要了没人发"。

### 已知边界（如实记录，不阻塞发布）
1. NAT/中继共享出口 IP 的终端卸载通知：hostname 匹配不到时宁可不标记（v3.0.5 语义），Server 端 60s 心跳超时是兜底。
2. Linux 单文件内嵌 1 处编译机绝对路径元数据（G:\...v2.25-opt 目录名），不显示给用户、不影响功能。
3. 控制台历史特性标注（如 v2.21 分组、v2.26 差异覆盖）保留为功能史说明。
4. audit 历史视图排序依赖客户端上报 time 字段（终端时钟漂移影响展示顺序；服务端 recvTime 记录准确）。
5. 当前 release 烘焙地址 20.8.254.57（VERSION.txt 记录）；发往其他现场前必须重跑 build_all.bat。

## v3.0.4（2026-11-05）：build_server_linux.bat 重写（双击友好）

**现场问题**：用户运行 build_server_linux.bat "没有反应"。该脚本此前不在三智能体审查范围（只查了版本字符串），端到端行为漏审——诚实记录。

**根因（两处叠加）**：
1. 全脚本无 `pause`——双击运行时无论成功（约 1 分钟后）还是失败（秒退）窗口都会自动关闭，失败时"一闪而过"看似没反应；
2. SDK 探测只查 `%LOCALAPPDATA%` 一个位置——**以管理员身份运行时 LOCALAPPDATA 指向管理员配置文件目录**，找不到用户级安装的 .NET SDK → 报错秒退。

**重写内容**：
- SDK 五级探测：LOCALAPPDATA → ProgramFiles → **遍历所有用户配置文件目录** → PATH；每级失败都 pause 显示原因；
- 全部退出路径（成功/5 种失败）均 `pause`，双击场景不再闪退；
- 自动产出最终交付物 `release\NetGuard-server-linux-arm64-v3.0.zip`（此前 zip 需手动 PowerShell 打包）；
- 5 步进度显示（SDK → linux-arm64 发布 → win-x64 发布 → 组装 → 打包），每步有输出；
- 修复"括号块内 echo 含 `^^^(` 转义导致整个 if 块解析报错（此时不应有 .）"的 cmd 解析坑（探针法定位）。

**验证**：从零冷启动（bin/obj/publish 已清空）端到端通过，zip 内容 5 文件齐全（NetGuardServer/start_server.sh/netguard-server.service/index.html/login.html）。

## v3.0.3（2026-11-05）：卸载密码验证加固 + 工程清理

**现场问题**：用户报告"以管理员运行 uninstall.cmd，输入正确的 666888 仍提示密码错误"。

**根因**：早期分发的客户端是 CLR4 编译（编译机当时缺 .NET 3.5），在没装 .NET 4.x 的 Win7 上 **Guard.exe 本身起不来** → uninstall.cmd 的全部密码验证环节（/readpwd、/verifyhash）输出为空 → 无论输入什么都判"密码错误"。与"装完没效果 / 0xc06d007e 弹窗"同根同源（v3.0.1 已改为 .NET 3.5 编译根治新装机）。当前 v3.0.x 构建实测三条验证链路（/verifyhash、/verifyplain、/readpwd）全部正常。

**加固（防再犯）**：
1. `_version.cmd` 追加烘焙 `NG_UNINSTALL_HASH`（与 Guard.exe 内烘焙哈希同源，构建时从 BAKE_HASH 注入）；
2. uninstall.cmd 增加本地降级验证：Guard.exe 不可运行（输出既非 OK 也非 NO）时，直接比对用户输入哈希与 `_version.cmd` 里的构建期哈希——**即使 Guard.exe 完全缺失/损坏，正确密码也能完成卸载，错误密码仍被拒绝**（沙箱双场景实测通过）。

**工程清理**（用户已备份）：
- 删除旧 CHANGELOG-v2.28/v2.29、`skip` 构建残留、`.dsh-project-memory`、`setup/` + `build_setup.bat`（单文件安装包方案已废弃）、`server-dotnet` 的 bin/obj/publish 中间产物（312MB，build_server_linux.bat 可再生）；
- README 目录结构表同步更新。

## v3.0.2（2026-11-05）：三智能体并行代码审查 → 修复批

3 个审查智能体（服务端+控制台 / 客户端双进程 / 服务+脚本+跨组件）全文精读全部源码，产出 2 P0 + 8 P1 + 若干 P2 与死代码清单。全部修复：

### P0（两处）
1. **Overlay 超采样被 ResetTransform 清除**（默认字号即触发）：周期位图 3 倍超采样后，环绕副本循环里的 `pg.ResetTransform()` 把缩放矩阵一起清掉，第 2 个副本起全部画成 1x 错位小块贴满全屏。修复：循环前快照基准矩阵（`pg.Transform`），每次迭代恢复。
2. **Service 策略缓存内存去重卡死**：`_lastPulledKv` 与内存比较，HKLM 注册表被外部删除后内容未变就永不重写 → 终端静默回落默认策略。修复：去重依据改为注册表现值。

### P1（八处）
1. 定向策略链路丢失三键（tileOffsetX/Y/adaptiveStrength）：FlatNumberFields 清单补齐，定向终端现在能收到新参数（实测 /api/effective 返回 -500/300/100）。
2. Overlay 心跳 agentVersion "2.29"→"3.0"（二进制验证通过）。
3. install.cmd 注册表 Version/ARP DisplayVersion 硬编码 "2.28"：改为运行时读取构建生成的 `_version.cmd`（与 version.txt 同源）。
4. ProcessHttpRequest 外层 catch 不关闭响应 → 连接悬挂：补 `context.Response.Abort()`。
5. 管理员用户名未校验字符集可写坏 admins.json（含 `"` 即损坏 → 下次启动退化为公开默认口令）：add/change_pw 拒绝 `"` `\` 换行。
6. login.html 使用 CSS 变量/grid/mask → Win7 旧内核白底白字不可登录：全面重写为字面色值 + float 布局（ES5 JS 不变）。
7. BuildRenderSignature 缺 badgePosX/Y → 无 {time} 模板下标语位置变更永不重绘：补入签名。
8. 发布包残留 watermark_clients.json.bak（含内网 IP/用户名）：清场段补删 *.bak。

### P2（修复项）
- HTTP 自检单次探测无重试 → 失败后隔 2s 复测；EnsureWerExclusion 幂等标志改成功后置位；EnsureStagingWritable 改 10 分钟周期自愈；Guard 消息泵看门狗补睡眠唤醒宽限（>60s 视为唤醒重置，防误杀 exit 73）；审计重排队保持正序；Guard 两处 HTTP 补 Proxy=null；矢量回退路径平铺起点归一化（大正值偏移不再整屏漏铺）；AbsolutePath.ToLower → ToLowerInvariant；KV 头 v2.16→v3.0；控制台 FAQ 旧保管库路径更正。

### 死代码清除（约 400 行）
- Overlay：TcpPolicyListener(28行)、ApplyPolicyKeyValueFile(93行,与Lines版逐行重复)、_policyTamper 死分支、_policyCachePath、_rng、server_ip/port 解析臂。
- Guard：TcpPolicyLoop(27行)、ApplyTcpPolicyLine(20行)、JsonValueOf(23行)、_tcpRng。
- Service：PromotePolicyCache 死链、MigrateLegacyPolicyFile、IsPolicyTextTrustedSv、_lastPromotedText、_legacyMigrated、_lastPulledKv 改仅诊断。
- Server：RollActiveLogFile(无调用)、/api/forensics/logs 空端点、emp_id 死键。
- ScreenVault：PruneIfDue 死参数 force。

### 卸载对称性
- uninstall.cmd 补 WER Excluded Applications 4 值清理（install 写/uninstall 漏删的唯一硬残留）。
- MigrateLegacyDataOnce 备份迁移清单改用 BakedConfig 名称（改名部署兼容）。

### 验证
- .NET 3.5 编译线全组件通过；net8 双线通过；麒麟 zip 重打（28MB）。
- 冒烟实测：/api/version v3.0；KV 头 v3.0 + 三键默认值；定向策略 DEPT-X 命中 source=targeted 且三键差异值 -500/300/100 正确传递；登录页旧 CSS 变量清零、显示 v3.0；Overlay 二进制 agentVersion=3.0；install.cmd _version.cmd=3.0；uninstall WER 4 值；start_server.cmd/diagnose v3.0。

> **v3.0 补充（2026-11-04）：按使用方要求彻底移除 InstallAsAdmin.exe 提权安装助手**（含构建接入、NgElevate 源码、凭据烘焙脚本与产物）——安装方式回归标准流程：右键"以管理员身份运行" install.cmd（交互）或 SCCM/域推送 `install.cmd /silent`。CHANGELOG-v2.29.md 中 2.9 节的描述仅作历史记录，该功能已不存在。

> **v3.0.1（2026-11-04）：编译机已启用 .NET Framework 3.5，客户端产物改为真 3.5 编译**（此前为 NG_ALLOW_CLR4 回退产物）。这同时是"管理员运行 install.cmd 装完无效果 / 0xc06d007e 弹窗"的根治：Win7 自带 3.5，不再依赖 .NET 4.x。清单 `release\VERSION.txt` 标注 `Compiler: .NET 3.5 csc` 即为正式分发版；如需面向"仅装 4.x"的机器，用 `set NG_ALLOW_CLR4=1` 重编 CLR4 变体。

## 1. 修复：首次开机偶发 0xc06d007e 错误弹窗（WatermarkOverlay / WatermarkGuard）
- **根因**：0xc06d007e = "延迟加载的 DLL 未找到"，发生在 **CLR 启动早期（Main 之前）**——典型于 .NET 刚安装/系统首次开机后的窗口期，随机、之后自愈、无法复现。因早于 Main，进程内 SetErrorMode 压不住系统错误弹窗；且进程本身会被看门狗 2 秒内拉起恢复正常，**唯一问题就是那个吓人的弹窗**。
- **修复**：安装时把 Overlay/Guard 写入 Windows 错误报告（WER）"排除应用程序"清单（`HKLM\...\Windows Error Reporting\Excluded Applications`），弹窗不再出现，自愈机制不受影响；SYSTEM 服务每次启动幂等自愈该注册表项（覆盖升级后未重跑安装脚本的机器）。
- 若某台机器**每次开机都**弹（而非偶发），那台机器的 .NET 安装已损坏：修复 .NET 4.x 或 `sfc /scannow`。

## 2. 修复：小字号（≤13px）水印发糊
- 周期位图渲染引入 **3 倍超采样**：≤13px 字号的平铺水印先按 3 倍尺寸渲染、合成时缩回，边缘清晰度显著提升（"10 号字体发糊"的现场反馈）；周期位图总像素仍受 4M 像素上限约束，超限自动回退 1 倍（与旧渲染一致）；>13px 字号渲染路径不变。

## 3. 版本号统一 v3.0
- 全链路：version.txt / 构建脚本与控制台版本闸门 / 控制台页脚 / 登录页（原显示 v2.25-opt）/ 服务端启动日志与 /api/version / 客户端 agentVersion / install·uninstall·diagnose·export_shots 脚本标题 / .NET 8 工程版本，全部 v3.0。
- 原历史变更记录文件（CHANGELOG-v2.29.md）已随 v3.0.3 工程清理移除。

## 4. 验证
- 双编译线构建通过；服务端 /api/version 报告 v3.0；控制台版本闸门（Console v3.0）通过；心跳 agentVersion=3.0。
