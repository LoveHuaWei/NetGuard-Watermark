# NetGuard 服务端 5000 终端规模评估报告

> 2026-12-19。基于源码静态分析（WatermarkServer*.cs / WatchV1*.cs / client\*.cs / ScreenVault.cs /
> EvidenceCrypto.cs / StoragePaths.cs / netguard-server.service），行号引用见正文。结论均给出依据；
> 标注 ⚠ 的条目建议在部署前用 `tests/ng_watch_load.py`（已有 5000 cold-start 与 limit429 模式）实测复核。

## 1. 总览结论

| 维度 | 结论 | 风险 |
|---|---|---|
| 水印渲染（终端） | 常态 CPU 占用低（智能档默认 6s 重绘），最差档 1s 全窗重绘 | 低 |
| 策略轮询（终端） | Watch v1 长轮询：稳态每终端 ~28-30s 一次 204 短响应 | 低 |
| 策略轮询（服务端） | 5000 终端 v1 长轮询 ≈ **170 QPS**，IOCP 异步模型可承载 | 低 |
| legacy 心跳（服务端） | 5000 终端 ≈ **950 QPS**（U[4.5,6]s 心跳）——最大负载点 | ⚠ 中 |
| 截图取证（终端） | 事件驱动（非定时截屏）；本地 512MB 配额 + 90 天保留双封顶 | 低 |
| 证据上传（服务端） | 每终端 15 分钟 tick 最多 1 张；服务端**存证 20GB/90 天配额对 5000 终端严重不足** | ⚠⚠ 高 |
| 磁盘 | 服务端策略/设备状态可忽略；**存证是唯一磁盘大头** | ⚠⚠ 高 |
| CPU（服务端） | 心跳 JSON 解析 + HMAC 认证是主要 CPU 源；watch 204 路径轻 | 低-中 |

## 2. 终端侧开销明细

### 2.1 水印渲染（client\WatermarkOverlay.cs）

- 内容刷新定时器默认 1000ms（`_watermarkRefreshMs`，WatermarkOverlay.cs:2157），实际重绘由
  RenderDutyScheduler 决定（:1399-1476）；策略键 `watermark_refresh_ms` 可调 1000~60000ms。
- **智能档（adaptive）默认 6000ms**（:1119-1123）——推荐 5000 终端统一推智能档。
- 固定开销定时器：Z 序守卫 300ms（:2501-2508）、鼠标悬停轮询 200ms（GetCursorPos，:2540-2542，
  因穿透窗口收不到消息）、UI beat 500ms、ULW 重试 1000ms。均为轻量 API 调用。
- 主要 CPU 点：每次重绘的全窗 32 位 ARGB 位图重建 + UpdateLayeredWindow（:1627）。
  1080p 全窗位图 ≈ 8MB 内存操作/次；智能档 6s 一次对现代 CPU 占用 <1%。
- 4K 分辨率终端位图 ≈ 33MB/次，1s 档会可感知——**4K 机器务必用智能档或 ≥6000ms 档**。

### 2.2 策略轮询（WatermarkService.WatchV1.cs）

- Watch v1：GET/POST /api/policy/watch 长轮询，timeout 25~30s（默认 28000，:853；
  WatchV1Protocol.cs:2712-2714）。服务器无变化时挂住到 204，有变化立即 200 返回完整快照。
- 失败指数退避 1/2/4/8/16/30s ±20% jitter 封顶 30s（:872-877、2320-2334）——离线不打爆网络。
- 稳态流量：每终端 ~2KB 请求 / ~100B（204）响应 → 单终端 ≈ 90B/s 上行。
- legacy 30s KV 轮询在 Watch bundle 门禁通过后**被彻底禁用**（WatermarkService.cs:225）。
- 本地消费：Guard/Overlay 每 2s WaitOne 读注册表缓存（PolicyCacheV1.cs:1211），纯本地。

### 2.3 截图取证（ScreenVault.cs / EvidenceCrypto.cs / WatermarkService.cs）

- **触发是事件驱动**：PrtSc / Win+Shift+S 热键 + 剪贴板位图监听（WatermarkGuard.cs:587-676）。
  **没有定时截屏**——不敲截图键就零开销。
- 内存队列上限 4 张整屏位图（1080p≈9MB、4K≈33MB，ScreenVault.cs:59-61），超限丢最旧。
- 单文件链路：PNG 编码 → SHA256 → GZip → AES-256-CBC（EvidenceCrypto.cs:33-49）。
  整屏 1080p 成品 ≈ 0.5~3MB；AES + GZip 在现代 CPU 上毫秒级。
- 本地保留双封顶：`shot_vault_max_mb` 默认 512MB（50~10240 可调）+ `shot_vault_days` 默认 90 天；
  Guard 每 ≥5 分钟清理暂存（ScreenVault.cs:770-800），Service 同样清理 Vault（:1248-1305）。
  **终端磁盘占用有硬上限，不会无限增长。**
- 上传：AutoShotSyncTick 每 15 分钟一 tick、每 tick 最多 1 张（WatermarkService.cs:1442-1503）；
  成功后仅写 .sent 标记（**本地文件保留**）；失败 15~60 分钟退避。

### 2.4 日志增长

- service_log 128KB 轮转保一代（WatermarkService.cs:2552-2590）；Guard 审计 512KB×20 段封顶
  （WatermarkGuard.cs:1597-1598）；错误日志有 10 分钟限流。长期运行受控。

## 3. 服务端侧估算（5000 终端在线）

### 3.1 请求量

| 通道 | 周期 | 5000 终端 QPS | 服务端成本 |
|---|---|---|---|
| legacy 心跳 /api/clients/heartbeat | U[4.5,6]s | **≈950** | body≤256KB JSON 解析 + HMAC(v1) + 身份匹配；响应预生成字节（:1857-1870），解析结果 10s 缓存 |
| Watch v1 长轮询 /api/policy/watch | 28~30s/次 | ≈170（绝大多数为 204 挂住-超时-重挂） | 挂住请求占 pending 槽（上限 6000，WatchV1Registry.cs:37-42）——5000 < 6000，**刚好够用** |
| 截图上传 /api/forensic/sync | 15min/tick，≤1 张 | 峰值 ≈5.5 传/s × 0.5~3MB | 并发闸 Semaphore(2)——**上传串行化，积压时会排队拉长** |
| 控制台 | 人操作 | 忽略 | watch 状态页 30s 拉一次 |

- ⚠ **心跳 950 QPS 是最大稳态负载**。若 5000 终端全部跑 legacy 心跳（未升级到 v1 长轮询），单台
  服务器 JSON 解析 + HMAC 每秒 950 次在现代 CPU 上可承受（每次解析 <1ms），但峰值毛刺需要实测。
- ✅ **推荐：尽快把全部终端升级到 v1 长轮询**——负载降为 ~170 QPS 且大部分是挂住的空闲连接；
  同时 v1 是认证通道（legacy 免认证）。
- 服务端并发模型：IOCP 异步 HttpListener + ThreadPool（:2397、2533-2547），文件头声明设计目标
  5000+ 并发；publisher 上限 200000 设备（PolicyV1.cs:1144）。

### 3.2 磁盘

- 策略/设备状态/清单：MB 级，忽略。
- ⚠⚠ **证据存证配额是唯一磁盘大头**：服务端默认 20480MB（20GB）/ 90 天（netguard-server.service
  文件 42-45 行环境开关）。按每张 1~3MB 算，20GB ≈ 7000~40000 张——5000 终端只要每台每天传 1 张，
  数月内即触顶。触顶后按保留期裁剪（旧证据被删），不会崩服务器，但会**丢历史证据**。
- **建议**：按取证策略重估——若全员开启自动上传，需将 NG_EVIDENCE_* 配额提升到 TB 级或部署
  独立存储卷；或调低 `shot_auto_sync` 频率/只对重点部门开启自动上传。

### 3.3 CPU

- 心跳路径：950 QPS × (JSON parse + dict 查找 + HMAC) ≈ 单核 20~40% —— 可接受，但建议部署后
  观察进程 CPU；v1 化后此开销降 80%。
- 截图上传：AES/GZip 在服务端不做（上传已是密文），服务端只做 sha256 校验 —— 轻。

## 4. 与本次升级（组织架构 + 麒麟迁移）的交叉影响

- 组织归组判定在 watch/心跳解析路径上增加一次"用户名→组→策略"查找：内存字典 O(1)，
  对 950 QPS 心跳的额外开销可忽略（实现须保证字典化，不做线性扫描）。
- `serverEndpoint` 迁移是**一次性事件**：策略下发后各终端在下一个轮询周期切换，切换瞬间无流量尖峰
  （长轮询连接断开重连到新服务器，逐步收敛）。
- 迁移窗口建议：新旧服务器并行运行一段时间，旧服务器策略只含 serverEndpoint、新服务器承载真实策略；
  全部终端切换完成后下线旧服务器。

## 5. 建议（按优先级）

1. **终端全量升级到 v1 长轮询**（含修复版交付）——心跳负载降 80%，且获得认证通道。
2. **重估服务端证据配额**：20GB/90 天 → 按 5000 终端取证策略实算（建议 ≥500GB 独立卷，或收紧
   自动上传范围）。
3. 智能档渲染（adaptive）作为默认策略推送，4K 终端避免 1s 档。
4. 用 tests/ng_watch_load.py 在目标麒麟服务器上跑 5000 cold-start 模式复核（service 文件已提示
   LimitNOFILE 需实测）。
5. 上传并发闸 Semaphore(2) 在 5000 规模下偏保守，若取证时效要求高可调大（已留代码位置）。

## 6. 数据来源索引

- 轮询/退避/长轮询：WatermarkService.WatchV1.cs:853、872-877、2320-2334、2653-2671；WatchV1Protocol.cs:2712-2714
- 渲染定时器/重绘：WatermarkOverlay.cs:1119-1123、1399-1476、2157、2501-2508、2540-2542
- 截图链路：WatermarkGuard.cs:587-676；ScreenVault.cs:59-61、282-301、598-602、770-800
- 上传/配额：WatermarkService.cs:1368、1384、1442-1503；netguard-server.service:42-45
- 服务端并发/上限：WatermarkServer.cs:2397、2533-2547、4568；WatchV1Registry.cs:37-42；PolicyV1.cs:1144
- 压测：tests/ng_watch_load.py
