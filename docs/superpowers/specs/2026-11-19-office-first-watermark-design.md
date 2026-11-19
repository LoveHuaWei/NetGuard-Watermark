# 水印办公优先性能优化设计

- 日期：2026-11-19
- 目标：拖拽文件、Word 滚动和连续桌面变化时，水印不能明显影响办公；优化不得隐藏水印或削弱 WDA。
- 技术约束：Windows 7 / XP、.NET Framework 3.5、C# 3、单虚拟 Form/frame、每接受帧最多一次 ULW。

## 1. 当前事实与未证明事项

默认 `adaptive_scope=local`、`adaptive_perf=smart`。采样线程按 4000ms 休眠并逐屏执行 128×72 `StretchBlt` 和网格统计；明显格桶变化立即提交。每个屏幕变化都会调用 `RequestImmediateRedraw`，UI 只合并尚未处理的 Invoke，不能阻止一轮多屏之间发生多次全帧。

接受帧包含全虚拟屏 Clear、局部 Region/填充、全尺寸 `GetHbitmap` 和一次全帧 ULW。BelowNormal 线程优先级不能消除 GDI/DWM 读回与 UI 合成尖峰。

默认时间格式为 `yyyy-MM-dd HH:mm`，所以默认不是每秒重绘；只有策略配置秒级时间格式时才会按秒改变内容。尚未取得用户现场的分段计时，不能预先断言局部反色就是唯一根因。

## 2. 原则

- 水印始终可见，继续使用最后可信的颜色和帧；只延后采样、反色与重绘，不隐藏水印、不绕过 WDA、不降低截图审计。
- 不安装全局键鼠钩子，不读取文档内容，不记录屏幕像素。允许记录操作耗时、帧尺寸、计数和 dirty reason。
- 优先减少重复工作，而不是降低文字质量、透明度或分辨率。保持现有 golden、DPI、负原点、透明度和 local/global 语义。
- 先做可测量的小改动；现场未对比前不得宣称卡顿已解决。

## 3. 分段诊断

在现有诊断中增加速率受限的耗时字段：

- 每屏 `StretchBlt`、`LockBits+网格`、整轮采样。
- UI 的 Clear、period 构建、Region+fill、`GetHbitmap`、ULW。
- 每次调用的 dirty reason、拓扑尺寸、FrameClearCount、PeriodBuildCount、UlwCallCount 和 PresentedSequence。

不新增抓屏，不记录像素、水印正文、用户、部门或设备 secret。诊断使用既有日志限流，避免日志本身制造卡顿。

现场验收时分别记录闲置、文件拖拽、Word 滚动各 30 秒的 local/smart、global/smart、local/eco 对照；自动化性能测试不能冒充这些实测。

## 4. 每轮最多一次反色重绘

`MonitorSamplingWorker.RunOnce` 继续逐屏采样、验证和提交缓存，但在整轮所有显示器完成后，最多发送一次“本轮桶变化”通知。`SampleCommitted` 保留逐屏状态更新语义，重绘改由轮次完成事件驱动。

要求：

- 同一轮一个或多个屏变化都只产生一次重绘请求。
- 拓扑/affinity/session 验证仍在每屏提交前执行；失败屏保留 last-known-good。
- 不改变 fast/smart/eco 的采样间隔和格桶确认规则，不改变采样次数。
- 新增双屏同时从 fallback 改变的真实消息调度回归，证明不是仅 pending Invoke 的表面合并。

## 5. 连续变化自动降频

在默认 smart 档增加连续变化退避，不引入全局输入检测：

- 连续两轮产生已提交网格签名变化时，判定为持续交互/动画，后续采样暂按 eco 的 10000ms 间隔执行。
- 连续两轮无可提交网格签名变化后，恢复策略原始档位。
- fast 与 eco 的显式语义保持不变；smart 的首轮明显变化仍可快速生效。
- 退避期间保留最后可信颜色，内容、拓扑、策略和 ULW 失败恢复不被退避阻塞。

该机制针对 Word 滚动等无法可靠用鼠标键状态识别的场景，避免全局钩子和“按住鼠标就绕过反色”的新旁路。它不保证识别每一种交互，只限制持续变化时的重复开销。

## 6. 回退与后续边界

首轮实现只做第 4、5 节及诊断，不引入局部 ULW 子矩形、不降低 GDI+ 文字质量、不修改 Region 分桶、DPI、WDA 或透明度算法。

若现场仍明显卡顿，优先把默认档调整为 eco，并评估进一步的呈现节流；不能把禁用局部反色或隐藏水印作为默认答案。局部 ULW 和不同采样器属于后续独立设计。

## 7. 测试与验收

- 双屏同时变化只产生一次轮次通知/重绘；单屏行为不变。
- smart 连续两轮变化进入退避，两轮稳定恢复；fast/eco 不漂移，采样失败不误判稳定。
- 退避期间水印最后帧保持，Policy/Topology/Hover/ContentTick 不被错误阻塞。
- 现有四份 legacy golden、复杂网格逐像素参考、负原点、奇分辨率、period 失败、透明度和 WDA 竞态全部通过。
- Guard、Rendering、Watch client、Console 全量回归及独立 spec/quality 复审通过。
- 真实办公对比记录采样/帧/ULW 次数、分阶段耗时和 UI 看门狗 stall；未执行前全部标 `not_run`。
