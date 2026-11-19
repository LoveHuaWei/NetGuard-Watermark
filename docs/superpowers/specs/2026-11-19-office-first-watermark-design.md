# 水印办公优先性能优化设计（简化修订版）

- 日期：2026-11-19
- 目标：拖拽文件、Word 滚动和连续桌面变化时减少水印开销；优化不得隐藏水印或削弱 WDA。
- 技术约束：Windows 7 / XP、.NET Framework 3.5、C# 3、单虚拟 Form/frame、每接受帧最多一次 ULW。
- 修订原因：否决上一版“连续变化自动退避”状态机，改用固定 6 秒与整轮合并，避免复杂规则和过长错误配色窗口。

## 1. 当前事实

默认 `adaptive_scope=local`、`adaptive_perf=smart`。采样线程按 4000ms 休眠并逐屏执行 128×72 `StretchBlt` 和网格统计；明显格桶变化立即提交。

每个屏幕变化都会调用 `RequestImmediateRedraw`。UI 只合并尚未处理的 Invoke，不能阻止一轮多屏之间发生多次全帧 Clear、Region/填充、全尺寸 `GetHbitmap` 和 ULW。BelowNormal 只能降低 CPU 调度优先级，不能消除 GDI/DWM 读回与 UI 合成尖峰。

默认时间格式为 `yyyy-MM-dd HH:mm`，默认不是每秒重绘；只有配置秒级时间格式时才会按秒改变内容。局部反色不是唯一可能的卡顿来源，整帧合成和逐屏重复提交必须一起处理。

## 2. 简化方案总览

只做两项行为修改和必要诊断：

1. **smart 固定为 6000ms**：fast 保持 2000ms，eco 保持 10000ms，不改变三档的格桶确认规则。
2. **每轮最多一次反色重绘**：整轮所有显示器处理完成后，若本轮有已提交变化，只发一次轮级重绘通知。

不增加动态退避、隐藏档位、全局键鼠钩子或新的输入检测。水印始终显示最后可信的颜色和帧，WDA、透明度、截图审计、DPI 和 local/global 语义不变。

## 3. smart 固定 6000ms

- `AdaptiveSamplingIntervalMs("smart")` 和启动默认值均改为 6000；fast/eco 不变。
- 明显变化仍在下一次可信采样时提交，通常约 6 秒加单轮耗时可见。
- 临界变化仍需连续两轮确认，通常约 12 秒加单轮耗时，继续防止边界闪烁。
- 策略切换不重启采样线程，不改变 `watermarkRefreshMs`、内容刷新、Topology、Policy、Hover 或 ULW 重试。
- 控制台“智能”档位说明同步显示 6000ms；需要更快可选 fast，需要更省可选 eco。

固定间隔把默认采样频率降低约三分之一，没有“进入/退出退避”的阈值、恢复延迟或策略状态歧义。

## 4. 每轮最多一次反色重绘

`MonitorSamplingWorker.RunOnce` 继续逐屏采样、验证、更新缓存并发送逐屏 `SampleCommitted`。循环内只记录本轮是否有已提交桶变化，整轮结束后最多发送一次新的轮级通知，窗体由该通知请求一次 `BucketChanged` 重绘。

要求：

- 同一轮一个或多个屏变化都只产生一次重绘请求。
- 逐屏拓扑/affinity/session 验证不变，失败屏保留 last-known-good。
- 单屏 legacy `_bgLuminance`、逐屏缓存和测试计数保持兼容。
- Topology/Policy/Startup/Hover/UlwRetry/ContentTick 不经过该轮级事件，行为不变。
- 帧签名短路、period 缓存、局部 Region 合成和每接受帧一次 ULW 保持。

这项修改消除的是结构性重复：不再依赖 UI 是否碰巧在两屏之间排空 Invoke。

## 5. 为什么否决动态退避

上一版在连续变化时把采样推迟到 10000ms，稳定后还需等待两轮恢复，会让最需要配色的拖拽/动画阶段出现 10–20 秒以上的不适配窗口。白底 Word 滚动又可能始终处于同一亮度桶，根本不触发该退避，复杂状态机未必命中真实卡顿场景。

固定 6000ms 与整轮合并更直接：最坏多屏重复全帧降为每轮一次，轮频再降约三分之一，且行为容易解释和测试。

## 6. 诊断与降级

首轮复用现有 FrameClearCount、PeriodBuildCount、UlwCallCount、PresentedSequence、slow-redraw 和 UI stall 诊断，只补充必要的轮次计数与耗时。不得新增抓屏，不记录像素、水印正文、用户、部门或 secret。

若真实办公仍明显卡顿，按现场数据选择：

1. 将策略改为 eco（10000ms）；
2. 后续独立评估 badge 采样复用，减少每轮额外的整屏读回；
3. 后续独立设计局部 ULW 子矩形，避免全尺寸帧上传。

不得通过隐藏水印、降低透明度、绕过 WDA 或恢复复杂退避来换取流畅度。

## 7. 测试与验收

- fast/smart/eco 间隔分别为 2000/6000/10000，启动默认值与策略映射一致。
- 双屏同一轮同时变化只产生一次轮级通知和一次真实重绘；无变化、被拒绝采样不触发轮级重绘。
- 单屏行为、现有采样次数、格桶迟滞和 last-known-good 不变。
- 四份 legacy golden、复杂网格逐像素参考、负原点、奇分辨率、period 失败、透明度和 WDA 竞态全部通过。
- Guard、Rendering、Watch client、Console 全量回归及独立 spec/quality 复审通过。
- 真实闲置/文件拖拽/Word 滚动各 30 秒，对比 local/smart、global/smart、local/eco 的帧/ULW 次数、耗时和 UI stall；肉眼与手机实拍可读性仍需验收。
- 所有真实现场项目未执行前均为 `not_run`，不得仅凭自动化测试宣称卡顿已解决。
