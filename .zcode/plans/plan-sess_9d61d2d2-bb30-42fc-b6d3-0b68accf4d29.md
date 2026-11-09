# v3.0.10：邮件式富文本工具栏 + 行内片段样式（含颜色）+ 放大预览

## Context

你要的是邮件编辑器那种体验：**工具栏（字号/加粗/颜色/段落对齐/行距）选中文字直接调样式，不手写任何标记**，外加清晰的放大预览。目标排版：`{company} | {username} | {dept} \n {ip} {time}`，其中 `{company}` 片段在行内单独变大加粗。当前 v3.0.9 只有“行首标记”且只作用于整行，没有颜色与行距控制。

探查确认的关键事实：控制台承诺 Win7 旧内核全兼容（console/index.html:10-13 无 CSS 变量/grid/flex gap、ES5、IE8 attachEvent 兜底 :3608-3614）——contentEditable 富文本编辑器在 IE8/9 有专有行为风险大；渲染器 run 化的改动清单已全部定位（WmLine:2553/ParseWmLines:2599/ComputeLineOffsets:2644 行距硬编码 1.45/ComputeAlignOffsets:2655/BuildWmPath:2676/自适应墨色 ComputeAdaptiveInk:2514 三处调用点 :2711/:2883/:3004/DrawWatermarkStamp:2854/矢量:2878/左缘修复:2991）；配对标记经 KV/JSON 通道零转义风险；服务端 template 256 钳制（:4935）会切断配对标记。

## 设计决定

- **编辑器 = textarea + 邮件式工具栏**（不用 contentEditable——老内核风险大）：选中文字 → 点工具栏按钮 → 自动包/调标记，用户不碰标记语法。工具栏：**B**（加粗）、**A+/A-**（字号步进 ±2，钳 8~60）、**颜色**（预设色板 + 自定义取色，复用 rgbToHex/hexToRgb 与色板模式 ：1579-1595）、**对齐**（左/中/右，作用于光标所在行行首）、**清除格式**（选区剥标记）、**插入变量**下拉（{company}/{username}/{dept}/{ip}/{time}/{hostname} 插到光标处）
- 序列化 = 行内配对标记 `[size=26]…[/size]`、`[b]…[/b]`、`[color=178,34,34]…[/color]`（工具栏自动生成，用户无感）；行首 `[left]/[center]/[right]` 行级保留；**v3.0.9 行首标记向后兼容**（无闭合=作用于行尾，等价语义）
- **行距** = 新全局键 `line_spacing`（浮点 1.0~2.5，默认 1.45，控制台顺带统一——当前预览硬编码 1.5 与客户端 1.45 本就不同步）
- **渲染器 run 化**：每行多 run 顺序绘制（x 前进），run 级 size/bold/**color**（color=-1 走现有自适应墨色，指定色走 MixInk 混合——自适应反差能力保留）；行高 = 行内最大字号 × 行距
- **放大预览**：复用 loginMask 模态样板（:3617 fixed 遮罩+居中卡片）——大 canvas（1280×640）模拟桌面：平铺水印（含全部 run 样式+角度+透明度+行距）+ 右上角标语模拟，点击/ESC 关闭；现有小预览保留
- 服务端 template 钳制 256→**512**（配对标记吃预算；探查确认截断风险）

## 改动清单

### 1. WatermarkOverlay.cs（派 deepseek）

- **新结构**：`WmRun {Text,Size,Bold,R/G/B(-1=默认自适应),X(行内前进量)}`；WmLine 持 `Run[]`+Align+LineOff/LineHeight/W
- **ParseWmLines 重写**（:2599）：配对标记栈式解析（`[size=N]…[/size]`/`[b]…[/b]`/`[color=R,G,B]…[/color]`，未闭合到行尾）；行首 `[left/center/right]` 行级；v3.0.9 行首标记（无闭合）兼容=作用于行尾；未知标记按文本；size 钳 8~60、color 钳 0~255
- **ComputeLineOffsets**（:2644）：行高 = 行内最大 run 字号 × `_lineSpacing`（新字段，默认 1.45f）
- **ComputeAlignOffsets**（:2655）：逐 run MeasureString 累加得行宽与 run.X
- **BuildWmPath**（:2676）：双层循环逐 run AddString（emSize per run，PointF(l.X+run.X, l.LineOff)）
- **颜色**：提取 `MixInk(r,g,b)`（ComputeAdaptiveInk :2514 的混合公式参数化）；run.Color=-1 → 现行为；否则按 run 色混合；三处墨色调用点（:2711/:2883/:3004）与画刷（:2769-2773/:2902-2906/:3015-3020）改按 run 分组；**penWidth 改按块内最大字号**
- **DrawWatermarkStamp**（:2854）：自适应分支按颜色分组 gp 三段绘制；非自适应分支逐 run DrawString（逐 run brush）
- **line_spacing 键**：字段 :370 旁 + KV `line_spacing`（:1081 旁，double.TryParse InvariantCulture 钳 1.0~2.5）+ JSON `lineSpacing`（:1424 旁）+ **签名追加 `_lineSpacing`**（行距不影响 displayText，必须进签名否则改行距不重绘）

### 2. WatermarkServer.cs（派 kimi）

- `lineSpacing` 键全链：默认 JSON（:382 旁 1.45）+ flat 读（:4938-4944 后 PolicyNum 样板，钳 1.0~2.5）+ flat 写（:5149 后 InvariantCulture）+ **FlatNumberFields**（:5202-5208）+ KV `line_spacing=`（:3732 后，浮点输出 InvariantCulture）
- template 钳制 256→512（:4935）

### 3. console/index.html（派 kimi）

- **工具栏**（f_template 上方，form-item.wide :350 内）：B / A+ / A- / 取色（type=color 照 :417 + 色板照 :1579-1595）/ 对齐三钮 / 清除格式 / 插入变量下拉——全部作用于 textarea 选区（selectionStart/End，wrap 或调整选区内标记；对空选区提示先选中文字）；hint 文案改为“选中文字后用上方工具栏调样式，无需手写标记”
- **renderPreview run 化**（:1809-1844）：parseLineMarks 重写为配对标记解析（与 OVL 语义一致：栈式、行首对齐、v3.0.9 兼容、未知按文本）→ 逐 run ctx.font/fillStyle/fillText 顺序绘制；行高 = max(size)×lineSpacing（消费行距键 :1814）；变量展开为样例值（现有 expandTemplate 不变）
- **放大预览**：预览说明旁加“放大全屏预览”按钮 → loginMask 样式（:3617）fixed 遮罩层 + 1280×640 canvas：按当前表单值平铺渲染（含角度/透明度/自适应色近似/run 样式/行距）+ 右上角标语模拟（badge 样式按表单值）；点击遮罩或 ESC 关闭；保持 ES5 + 无 CSS 变量/grid
- **lineSpacing 收集/回显**：行距下拉（1.0~2.5 步进 0.05 默认 1.45，照 :357-363 模式）：收集 :1884 旁、回显 :1500/:2022 旁；模板长度提示 256→512 同步（:351）

### 4. 文档 + git（我）

使用手册 §3.1：模板行改“工具栏编辑方式”说明 + 行距参数行 + 512 上限；CHANGELOG v3.0.10；git 提交（9e55cec 之上）。

## 执行方式

deepseek 改 Overlay、kimi 改 Server+控制台（并行，文件不相交），我 review + 双线构建 + 端到端 + 文档 + 提交。

## 验证

1. 双运行时编译 0 error；控制台 node --check + Acorn ES5 检查
2. 端到端（干净数据目录）：配对标记模板 `[size=26][b]公司[/size][/b] | {username} | {dept}\n{ip} | {time}` 下发 → KV 单行字面量 `\n` 且配对标记完整 → flat/effective 正确；line_spacing=1.8 往返 + 定向覆盖；回归（v3.0.9 行首标记模板、无标记模板、P1 闸门、悬停键）
3. 控制台 mock canvas 测：run 解析/顺序绘制/颜色/对齐/行距；工具栏 wrap 选区行为（mock DOM 测）
4. **真机验收项**：工具栏操作流程体验、放大预览与真机一致性、{company} 大字号行内混排效果

## 已知取舍

- 工具栏是“选区包标记”而非 contentEditable 真·所见即所得编辑——**实时预览承担所见即所得**（Win7 旧内核兼容是硬约束）；体验后如仍要真编辑器，下批再评估
- 模板标记对用户可见（textarea 里）但不需要手写；512 字符含标记
- run 级颜色与自适应反差：指定色 run 用指定色+全局透明度（不做亮度自适应），未指定 run 保持现有自适应
- 大字号 run 抬高所在行高（其余行不变）——与“公司行占两行高”预期一致