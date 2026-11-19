# 水印办公优先性能优化设计（可调采样修订版）

- 日期：2026-11-19
- 目标：拖拽文件、Word 滚动和连续桌面变化时减少水印开销；优化不得隐藏水印或削弱 WDA。
- 技术约束：Windows 7 / XP、.NET Framework 3.5、C# 3、单虚拟 Form/frame、每接受帧最多一次 ULW。
- 修订原因：否决动态退避；smart 不固定写死，改为默认 6000ms 的可调超参数，并合并多屏同轮重绘。

## 1. 当前事实

默认 `adaptive_scope=local`、`adaptive_perf=smart`。采样线程按 4000ms 休眠并逐屏执行 128×72 `StretchBlt` 和网格统计；明显格桶变化立即提交。

每个屏幕变化都会调用 `RequestImmediateRedraw`。UI 只合并尚未处理的 Invoke，不能阻止一轮多屏之间发生多次全帧 Clear、Region/填充、全尺寸 `GetHbitmap` 和 ULW。BelowNormal 只能降低 CPU 调度优先级，不能消除 GDI/DWM 读回与 UI 合成尖峰。

默认时间格式为 `yyyy-MM-dd HH:mm`，默认不是每秒重绘；只有配置秒级时间格式时才会按秒改变内容。局部反色不是唯一可能的卡顿来源，整帧合成和逐屏重复提交必须一起处理。

## 2. 简化方案总览

只做两类行为修改和必要诊断：

1. **smart 采样间隔可配置**：默认 6000ms，允许 2000–60000ms；fast 固定 2000ms，eco 固定 10000ms。
2. **每轮最多一次反色重绘**：整轮所有显示器处理完成后，若本轮有已提交变化，只发一次轮级重绘通知。

不增加动态退避、隐藏档位、全局键鼠钩子或新的输入检测。水印始终显示最后可信的颜色和帧，WDA、透明度、截图审计、DPI 和 local/global 语义不变。

## 3. 可调 smart 采样间隔

新增独立策略字段，不复用 `watermarkRefreshMs`：

- JSON：`adaptiveIntervalMs`，整数，默认 6000，范围 2000–60000。
- KV：`adaptive_interval_ms=6000`，范围相同。
- smart 使用配置值；fast/eco 使用各自固定值，但保留最后一次 smart 配置，切回 smart 时恢复。
- 明显变化通常在配置间隔加单轮耗时后生效；临界变化仍需两轮确认。
- 缺键时服务端与 SafeBaseline 使用 6000；客户端收到非法值保留当前有效配置。切换档位或间隔不重启 worker，不触发额外内容重绘。
- 控制台增加“智能采样间隔(ms)”数值输入，smart 时可编辑，fast/eco 时禁用并保留值；摘要显示实际 smart 配置。
- 徽标、截图、保管库等独立按钮不得携带未保存的 adaptiveIntervalMs。

旧二进制忽略未知键。Watch v1 持久化恢复只允许两种已知旧形态：缺少 scope/perf/interval 的更老状态，以及已有 scope/perf 但缺少 interval 的上一版状态；分别只豁免实际缺失字段并验证旧哈希。半升级、普通损坏、未知字段和第二次重启异常增长均 fail closed。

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

可调间隔与整轮合并更直接：最坏多屏重复全帧降为每轮一次，采样频率由管理员根据办公终端性能选择，且行为容易解释和测试。

## 6. 诊断与降级

首轮复用现有 FrameClearCount、PeriodBuildCount、UlwCallCount、PresentedSequence、slow-redraw 和 UI stall 诊断，只补充必要的轮次计数与耗时。不得新增抓屏，不记录像素、水印正文、用户、部门或 secret。

若真实办公仍明显卡顿，按现场数据选择：

1. 将 smart 间隔调大到 10000ms 或直接使用 eco；
2. 后续独立评估 badge 采样复用，减少每轮额外的整屏读回；
3. 后续独立设计局部 ULW 子矩形，避免全尺寸帧上传。

不得通过隐藏水印、降低透明度、绕过 WDA 或恢复复杂退避来换取流畅度。

## 7. 测试与验收

- 默认 6000；5000 等合法值完整经过 flat/KV/effective/targeted/SafeBaseline/Console；1999、60001、非数字按各层规则拒绝或保留现值。
- smart→fast→smart 与 smart→eco→smart 恢复最后 smart 配置；切换不增加内容重绘。
- 两类已知旧 durable 状态均能验证旧哈希并原子 catch-up，其他缺失/损坏 fail closed，第二次重启零增长。
- 双屏同一轮同时变化只产生一次轮级通知和一次真实重绘；无变化、被拒绝采样不触发轮级重绘。
- 单屏行为、现有采样次数、格桶迟滞和 last-known-good 不变。
- 四份 legacy golden、复杂网格逐像素参考、负原点、奇分辨率、period 失败、透明度和 WDA 竞态全部通过。
- Server、Guard、Rendering、Watch client、Console 全量回归及独立 spec/quality 复审通过。
- 真实闲置/文件拖拽/Word 滚动各 30 秒，对比不同间隔的帧/ULW 次数、耗时和 UI stall；肉眼与手机实拍可读性仍需验收。
- 所有真实现场项目未执行前均为 `not_run`，不得仅凭自动化测试宣称卡顿已解决。
