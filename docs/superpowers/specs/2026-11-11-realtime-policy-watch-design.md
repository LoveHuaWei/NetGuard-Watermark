# NetGuard 近实时策略 Watch 架构设计

- **文档状态**：协议修订稿；仅设计，未批准编码，未记录实施或容量完成结论
- **修订日期**：2026-11-12
- **适用组件**：`WatermarkServer.cs`、`WatermarkService.cs`、`WatermarkGuard.cs`、`WatermarkOverlay.cs`、银河麒麟 V10 服务端
- **已批准方向**：采用**异步 HTTP long-poll（长轮询）**；每台设备最多一个 SYSTEM Service Watch；Guard/Overlay 消费签名 HKLM 与本机事件；健康降级采用 2～5 秒版本轮询；保留旧客户端兼容。方向批准不等于实施批准。
- **协议边界**：`watchVersion=1` 同时标识 Watch、认证 version、认证 full-policy、认证 heartbeat 与 rebind 协议。本文规定其完整语义；任何不兼容修改都必须升级版本。

## TL;DR

将新客户端的策略下发收敛为“**单设备单 Service Watch、单一 revision 发布序列、单本地签名缓存**”。服务端以设备凭证认证每个请求，以 `identityGeneration` 防止旧身份重绑定，以每次 HTTP 请求全新的 `requestId` 隔离迟到响应；身份或匹配输入实际变化必须分配新的全局 `policyGeneration`，即使业务内容相同也返回更高 `effectiveRev`。Watch 不可用时，健康的版本轮询每 2～5 秒执行一次，并通过同一认证合约获取完整策略；所有失败均有有界退避。用户切换时 HKLM 先写成旧进程也能读取的安全基线，不能保留上一用户 KV。5000-wait、5000-device 全降级、持久化防重放和明确 fd 水位均在全量发布前验收。

## 1. 背景与问题

现有 Service、Guard、Overlay 分别通过 `/api/policy`、独立 Guard 拉取和 Overlay 心跳应用策略；旧 TCP 仅保留兼容通道。多写路径会竞争用户定向结果，5000 台的 4.5～6 秒心跳和额外拉取也放大请求量。定向删除、部门标签和身份匹配输入尚未统一进入 revision 发布，单纯比较旧 rev 会漏掉回落与重绑定。

现有 FNV-1a 64 位指纹和多 JSON 状态不能直接充当 Watch 的 SHA-256 effectiveHash 与持久化高水位。新协议必须同时解决身份重绑定、请求关联、字节级认证、安全降级、原子恢复和滚动迁移，不能只增加一个挂起接口。

## 2. 目标与非目标

### 2.1 目标

1. 正常内网中策略近实时收敛；5000 个 pending waiter 不对应 5000 个阻塞线程。
2. 同一设备的 KV、JSON、policyId、effectiveRev、effectiveHash 来自同一不可变快照。
3. 所有有效内容、身份绑定及匹配输入的实际变化都进入统一发布序列；无操作变化不制造 revision。
4. 每设备最多一个 pending Watch，每个 HTTP context 有界且只有一个终局；迟到响应不能改写新状态。
5. Watch、version、认证 full-policy、heartbeat、rebind 使用可互操作的签名、防重放和时间恢复规则。
6. 用户/session 变化时，新旧本地消费者都不会继续应用上一用户的 KV。
7. 新旧服务端与客户端可滚动迁移；旧协议兼容不被误述为新架构的安全或单缓存保证。

### 2.2 非目标

- 不承诺零延迟、互联网公网推送或网络分区期间的即时吊销。
- 不重写控制台、审计存储、截图取证或业务策略字段解析器。
- 不用 Watch 取代健康心跳和独立审计上传。
- 不把 HMAC 当作 TLS 机密性，也不要求每台终端渲染每个中间 revision。
- 不在混合旧 Guard/Overlay 的设备上宣称 identity-pending、单缓存或即时收敛保证。

## 3. 方案对比与推荐

| 方案 | 核心思路 | 最大代价 | 适用条件 |
|---|---|---|---|
| **异步 HTTP long-poll，推荐** | 请求携带已应用 tuple；变化立即响应，无变化挂起 25～30 秒 | 需要严格认证、有界 pending 和竞态处理 | 当前 HTTP 主通道与 5000 台目标 |
| 非阻塞 TCP | 长连注册后按设备发送帧 | 需另建认证帧、路由、背压和定向协议 | 将来确有双向命令需求时独立评审 |
| 2～5 秒版本轮询 | 查询 tuple，变化后认证获取完整快照 | 健康时 5000 台产生 1000～2500 请求/秒 | Watch 不可用时的有界临时降级 |
| 保持现状 | Service/Guard 拉取及 Overlay 心跳策略 | 多通道竞争、请求放大、漏身份变化 | 仅用于 legacy 迁移兼容 |

推荐 long-poll 是因为它保留 HTTP 部署兼容并以少量常驻连接换取近实时性。若企业代理使版本轮询长期成为主路径，应重新评估独立非阻塞 TCP，而不是扩大旧阻塞 TCP 模型。

## 4. 总体架构与不变量

### 4.1 服务端组件

1. **Effective Policy Projector**：以不可变全局策略、定向策略、部门标签、资产绑定和已认证活动身份生成 `EffectivePolicySnapshot`。
2. **Mutation Publisher**：统一分配 `policyGeneration`，持久化定义、设备绑定、快照映射和兼容投影，再原子替换内存 generation 并唤醒受影响 waiter。
3. **Watch Registry**：保存有界 pending context、每设备索引、deadline 和唯一完成权；快照字节按引用共享，不按 waiter 深拷贝。
4. **Replay/Credential Store**：持久化设备 key 状态、nonce 窗口、认证时间高水位和身份绑定； admission 必须先完成 replay 持久化。

### 4.2 正常数据流

1. Service 验证本地缓存，解析活动 device/user/session/logon 身份，建立一个带新 requestId 的 Watch。
2. 服务端验证 HMAC、时间、nonce、RemoteEndPoint、身份 generation 和 credential 状态。若身份绑定实际变化，先执行一次 rebind mutation 并获得新 revision。
3. 当前快照 tuple 与请求已应用 tuple 不同则立即 200；相同且身份已稳定才登记 pending。
4. mutation 发布后只唤醒 tuple 或身份绑定实际变化的设备；等待期间可跨过中间 revision。
5. Service 只接受与当前 in-flight requestId、nonce、clientWatchId、identityGeneration 完全匹配且签名有效的响应。200 还需重算 effectiveHash 并执行防回滚。
6. Service 将完整 KV 与元数据作为一个本地 HMAC 签名值原子写入 HKLM，再触发本机命名事件。Guard/Overlay 重新读取并验签，不信任事件内容或次数。
7. 新 Service 以认证心跳上报当前 cache 的 applied tuple 和身份状态；旧 Overlay 心跳不能覆盖 Watch-capable 设备的认证状态。

### 4.3 核心不变量

- 同一 deviceId 同时最多一个 pending Watch；Guard/Overlay 永远不创建 Watch。
- `effectiveRev` 是 64 位全局 generation 中的设备生效点，稳定设备只看到不降的 revision。
- 身份变化不能只改变本地 `identityHash`；服务端必须产生新 revision 并返回 200，不能用 204 清除 identity-pending。
- `requestId` 唯一标识一次 HTTP 尝试；`clientWatchId` 只标识一个 Service 进程，二者不得混用。
- legacy revision/FNV 与 Watch revision/SHA-256 是不同命名空间，绝不直接比较或直接迁移字段值。

## 5. 身份、revision 与发布算法

### 5.1 身份与请求标识

| 标识 | 生命周期与用途 |
|---|---|
| `deviceId` | 配发的稳定设备身份，必须属于 keyId；不因登录用户改变 |
| `hostname` | 规范化资产主机名；变更走认证 re-registration 或管理端资产 mutation |
| `username/sessionId/logonId` | 当前活动控制台身份；无活动用户分别为空、`0`、`0`。logonId 区分相同 sessionId 被复用后的新登录 |
| `RemoteEndPoint` | 仅取 socket 对端 IP；它是策略匹配输入，不信任自报 IP 或代理头 |
| `identityGeneration` | Service 为设备持久化的 64 位高水位；首次配发从 1 开始，规范化身份、本地 endpoint 实际变化或有效 `endpoint_rebind_required` 证实对端变化时加一并持久化，进程重启但身份不变时不增加 |
| `clientWatchId` | 每次 Service 进程启动生成的 128 位随机 ID；本进程所有认证请求复用 |
| `requestSeq` | 从 1 开始的进程内 64 位序号，每次 HTTP 尝试加一；用于同一 clientWatchId 的 Watch 替换排序 |
| `requestId` | 每次 HTTP 尝试独立生成的 128 位随机 ID；Watch、version、full-policy、heartbeat、rebind 均必填 |
| `nonce` | 每次 HTTP 尝试独立生成的 128 位随机防重放值；不能沿用 requestId |

服务端保存每个设备已接受绑定及其 `identityGeneration`，按以下规则处理策略请求：

1. generation 低于已保存值：返回签名 409 `stale_identity`，不改绑定、不注册 pending。
2. generation 相同、规范化声明身份和 RemoteEndPoint 均相同：幂等继续；进程更换 clientWatchId 不改变 revision。
3. generation 相同、声明身份相同但 RemoteEndPoint 不同：若新对端仍落入**既有精确 IP 或管理员配置的受限 endpoint/CIDR**（仅以 socket RemoteEndPoint 判定，自报 IP 与代理头无效），返回签名 409 `endpoint_rebind_required`（固定错误 body；客户端本地进入 identity-pending 并递增 generation 后重试），不改绑定；固定绑定不匹配则返回 403 `endpoint_forbidden`。
4. generation 相同但声明身份不同：返回签名 409 `identity_conflict`，禁止旧请求把设备切回另一身份。
5. generation 更高：仅允许动态 user/session/logon 或**既有 endpoint 规则内**（既有精确 IP 或管理员受限 CIDR，同样仅按 socket 对端判定）的变化；执行第 5.3 节 rebind mutation。固定资产绑定扩张（对端超出规则）必须先走 re-registration 的一次性批准。
6. 本地重装导致 generation 或高水位丢失时，只能通过安全 provisioning 或带单次登记批准的认证 re-registration 重建基线，不能由普通 Watch 重置服务端高水位。

管理员受限 endpoint/CIDR（Task 14 final fix wave 落地）：`POST /api/watch/endpoint-rules`（管理员会话专用）为单设备持久化一组受限规则（固定 IP 或 IPv4 CIDR a.b.c.d/len，每设备 ≤16 条，持久化于数据树 `watch-endpoint-rules`）；只有管理员会话能设置，普通认证 Watch/heartbeat/rebind 永远不能扩大；未配置的设备保持保守回退（一切对端变化 403，仅一次性批准可扩张）；新对端在既有精确 IP 或受限规则内且其他身份字段合法时，普通认证路径直接 rebind 且**不消耗一次性批准**（DHCP/NAT 换地址无需逐次审批）；规则匹配仅用观察到的 socket 对端，自报 CIDR 或 X-Forwarded-For 一律无效。

本地发现 endpoint 变化，或收到与当前请求匹配且签名有效的 `endpoint_rebind_required` 后，Service 先进入 identity-pending、递增并持久化 identityGeneration，再以签名 body 中的 remoteEndpointIp 重试。因此 NAT 对端变化也由客户端 generation fencing，迟到的旧 IP 请求不能来回切换绑定。

### 5.2 effective tuple 与 canonical content

- `policyGeneration`：服务端持久化的全局单调 64 位 mutation 高水位，每次实际 mutation 分配一次，重启不增加。
- `effectiveRev`：设备当前内容或身份绑定最后一次实际变化时的 `policyGeneration`。无关设备保留原值。
- `policyId`：全局默认 `pol-default-01` 或命中的定向 ID。
- `effectiveHash`：`SHA-256(NGPOL1 canonical content)`，格式为 `sha256:<64 lowercase hex>`；包含 policyId 与完整有效业务字段，排除 revision、legacy FNV、更新时间、命中统计、本地 HMAC 和无关资产字段。

canonical content 采用第 6.2 节相同的“字段名 + UTF-8 字节长度 + 值”编码：

1. 从完成全局继承后的 flat model 开始，键按 UTF-8 字节序排序；每个键只出现一次。
2. 字符串先 NFC；布尔为 `true/false`；整数为无正号、无前导零的十进制；空值为 `null`。v1 拒绝 NaN、Infinity、非整数浮点及未声明的嵌套值，发布失败而不是猜测格式。唯一例外是投影器中**显式声明的 decimal 字段**（当前仅 `lineSpacing`）：它以 invariant `"0.##"` 字符串进入 NGPOL1（type s），与 `BuildEffectiveFlat`/`BuildPolicyKvText` 的同一格式化输出一致，`1.45` 与 `1.450` 等格式差异投影为同一字符串与同一 hash；flat/KV 投影仍保留 legacy 数字/文本形态。新增 decimal 字段必须在投影器中显式声明（加入 decimal 字段表），未声明的非整数浮点继续发布失败。理由：默认 `lineSpacing=1.45`，字面拒绝会使默认策略不可发布，取整或排除会破坏有效策略语义。
3. 以 `NGPOL1\n` 开始；每项依次输出 `key=<键字节长度>:<键>\n`、`type=1:<s/b/i/n>\n`、`value=<值字节长度>:<值>\n`，最后输出 `policyId=<字节长度>:<ID>\n`。类型 n 的值固定为 `null`，revision 不参与 hash。
4. KV、flat JSON 和 legacy 兼容投影均从该 flat model 生成。仅格式化、进程重启或 KV/JSON 表示差异不能改变 hash。

身份或 scope 重绑定即使产生相同 policyId/hash，也必须得到更高 effectiveRev。历史回滚则作为新 mutation 得到更高 rev，合法地产生与历史相同的 hash。

### 5.3 统一 mutation 与 rebind 算法

每次实际变更按所属 device stripe 顺序执行：

1. 校验管理员权限或设备认证，计算变更前后匹配输入、受影响设备旧新集合并集及完整快照。
2. 分配 `R = policyGeneration + 1`。动态身份 rebind、认证 re-registration、hostname/IP/部门等匹配输入变化也分配 R；相同内容不是跳过 R 的理由。
3. 将 R、定义、设备身份绑定/identityGeneration、每设备 effective tuple、legacy 兼容投影、hash 算法版本和 checksum 原子持久化。
4. 原子替换内存 generation 和投影索引；清理旧解析缓存。
5. 唤醒 tuple 变化的 waiter。identity rebind、资产绑定变化和吊销必须先取消旧身份 pending，再允许新身份 admission。取消发给 pending 的 409/403 必须以 **pending 自身的 request/path/correlation** 构建签名（与吊销的 `device_revoked` 同构）：pending 的客户端以其自身 requestId/nonce/clientWatchId 验签，携带 rebind 请求关联值的取消响应会让 pending 自身验签失败（Task 14 final fix wave 修复）。
6. 写管理历史与指标。持久化任一步失败都不发布内存状态、不唤醒客户端，管理请求失败。

| 变更路径 | 发布规则 |
|---|---|
| 全网 update、非 saveOnly 全局保存、继承重算 | 一个操作只分配一个 R；通知所有 tuple 实际变化设备 |
| 定向 upsert、scope 改窄、两种定向删除、批量截图覆盖 | 分配 R；旧命中与新命中并集内设备重新投影，删除回落也唤醒 |
| 全局/定向历史回滚 | 分配更高 R；允许恢复历史内容 hash |
| 部门标签设置、修改、清除 | 分配 R；覆盖变更前后 scope |
| 更高 identityGeneration 的 user/session/logon/合法 IP 变化 | 分配 R；即使 tuple 的业务内容相同也立即 200 |
| 认证 re-registration、管理端 hostname/IP/CIDR/资产绑定修改 | 分配 R；取消旧 pending；不允许 Watch 自动扩大固定绑定 |
| 凭证吊销 | 分配 R 并持久化 tombstone，立即拒绝策略 admission 和取消 pending，不返回新策略内容 |
| 纯 key 轮换且身份/绑定不变 | 不分配策略 R；按双 key 有效期处理 |
| saveOnly、删除不存在 ID、完全相同的重写、展示字段/命中计数变化 | 不分配 R、不唤醒 |

吊销先在 registry 标记 `revoking` 以停止新 200 写回，再持久化 tombstone。仍处于 Pending 的 context 以签名 403 `device_revoked` 完成；尚未写出 headers 的 Completing context 由原唯一完成者中止并关闭，吊销线程不得二次 close。已经完整写出的响应按吊销前排程处理，客户端收到有效 revoked 响应后立即写安全基线。该规则不声称能撤回网络中已收到的字节。

### 5.4 持久化与崩溃恢复

1. 新一代状态先写临时文件并 flush，再写包含 R、各文件 hash/checksum 的 manifest 临时文件并 flush，原子替换 manifest，最后 flush 目录；启动只接受完整 manifest 代际。
2. 进程重启本身不增加 R。设备映射与 canonical 定义一致时恢复原 effectiveRev/hash；已提交 R 无法完整恢复时拒绝 Watch、version、认证 full-policy 和发布，不能以旧内容冒充 R。
3. 不得用当前时间、随机 salt 或启动次数重算 effectiveHash，不得回写较低 generation、设备 effectiveRev、legacy rev 或认证时间高水位。
4. pending 不持久化；重启后全部关闭。replay nonce 日志与认证高水位必须持久化，见第 11.2 节。
5. 软件回退只切换协议路径，不回降服务端或客户端 revision。

### 5.5 客户端防回滚

Service 在 HKLM 元数据中独立保存 `watchHighWaterRev`，identity-pending 不清零：

- 大于高水位：签名、request correlation、schema、identity 和内容 hash 全部合法后接受，包括“高 rev + 合法历史 hash”的回滚。
- 等于高水位：只有相同 identity、policyId、effectiveHash 且本地为 ready 时才幂等忽略；identity-pending 不能以同 rev 变成 ready，同 rev 不同 tuple 一律拒绝。
- 小于高水位：拒绝且不覆盖 HKLM。
- 首次 Watch 迁移或重装且确实没有 Watch 高水位时，按第 10.1 节 rebaseline；legacy rev/FNV 均不参与上述比较。
- 200 的 effectiveHash 必须与 canonical flat model 重算值相同。高 rev 携带与当前签名内容不匹配的旧 hash 必须拒绝。

## 6. 策略与设备端点的字节级 HMAC 合约

### 6.1 端点与共同字段

| 端点 | 方法与语义 |
|---|---|
| `/api/policy/watch` | GET；当前 tuple 相同则长轮询，不同则返回完整有效快照 |
| `/api/policy/version` | GET；不挂起，只返回当前有效 tuple、身份和 serverTimeUtc |
| `/api/policy` | GET；带 `watchVersion=1` 时必须设备认证并返回与 Watch 相同的完整有效快照，绝不返回 legacy FNV 冒充 effectiveHash |
| `/api/clients/heartbeat` | POST；带 `watchVersion=1` 时必须设备认证，上报 applied/identity/capability，不返回业务策略 |
| `/api/devices/rebind` | POST；带 `watchVersion=1` 时认证重建资产/endpoint 绑定，成功响应为完整有效快照 |

所有 v1 请求共同携带：`watchVersion=1`、deviceId、hostname、username、sessionId、logonId、identityGeneration、policyId、effectiveRev、effectiveHash、clientWatchId、requestId、requestSeq。GET 放在 query；POST 放在 JSON 顶层，签名同时覆盖完整 body。空 username、空首次 policyId/effectiveHash 也必须显式表示。`effectiveRev` 是非负 64 位十进制整数，JSON 解析不得经过 double。heartbeat 不重复发送 effectiveRev/effectiveHash 两个 JSON 名称：canonical 中的 policyId、effectiveRev、effectiveHash 分别从其 `policyId`、`appliedRev`、`appliedHash` 物化，其他端点按同名字段物化。

认证 header 固定为 `X-NetGuard-Key-Id`、`X-NetGuard-Timestamp`、`X-NetGuard-Nonce`、`X-NetGuard-Signature`。GET body 必须为空；POST body 上限 64 KiB，Watch URI 最大 4096 字节，策略响应最大 4 MiB。未知或重复字段、错误版本、错误 Content-Type 均返回签名 400；新增可选字段必须升级协议版本。

Watch 的 `timeoutMs` 可省略，省略的签名值和实际值均为 `28000`。客户端发送前将合法值限定在 25000～30000；服务端收到显式越界值返回签名 400 `timeout_out_of_range`，不再隐式钳制。version、full-policy、heartbeat、rebind 不传输 timeoutMs，但 canonical request 固定物化为 `0`，因此所有端点都有确定的签名字段集合。

### 6.2 canonicalRequest 算法

1. path 使用上表固定 ASCII 路径，不做大小写或斜杠猜测。query 只 percent-decode 一次并严格按 UTF-8 解码；`+` 表示字面加号，非法编码、重复键和未知键拒绝。
2. 所有字符串做 Unicode NFC。hostname、username 使用既定 invariant case-fold；deviceId、policyId、hash、随机 ID 保持大小写敏感。sessionId、identityGeneration、requestSeq、effectiveRev 使用无正号、无前导零十进制；requestId、clientWatchId、nonce 为 32 位小写 hex。
3. 从 domain `NGREQ1\n` 开始，按下表顺序逐字段输出 ASCII 字段名、`=`、值的 UTF-8 字节长度十进制、`:`、原始 UTF-8 值、`\n`。字段名不转义，长度使值中的换行、等号、冒号和多字节字符均无歧义。
4. 字段顺序固定为：`method`、`path`、`watchVersion`、`deviceId`、`hostname`、`username`、`sessionId`、`logonId`、`identityGeneration`、`policyId`、`effectiveRev`、`effectiveHash`、`timeoutMs`、`clientWatchId`、`requestId`、`requestSeq`、`keyId`、`timestamp`、`nonce`、`bodySha256`。
5. `timestamp` 是 `YYYY-MM-DDTHH:mm:ss.sssZ`；`bodySha256` 是实际 body 的 64 位小写 SHA-256 hex，GET 使用空 body 的固定 hash。非 Watch 的 timeoutMs 固定为 `0`。
6. 请求签名为 `Base64(HMAC-SHA256(deviceSecret, canonicalRequestBytes))`。服务端重新物化相同默认值后验签并 constant-time 比较；签名与 nonce 不进入访问日志。

### 6.3 200、204 与错误响应认证

所有由新服务端返回的 200、204、可恢复 4xx、429、500、503 使用独立 domain `NGRSP1\n` 和相同长度编码，顺序固定为：

`status`、`path`、`requestId`、`nonce`、`clientWatchId`、`identityGeneration`、`serverTimeUtc`、`policyId`、`effectiveRev`、`effectiveHash`、`errorCode`、`retryAfterMs`、`bodySha256`。

- 2xx 的 errorCode 为空，无重试时 retryAfterMs 为 0；错误响应的 policyId/effectiveHash 为空、effectiveRev 为 0。204 body 为空，bodySha256 为空 body hash。
- 响应签名覆盖上述字节并放在 `X-NetGuard-Signature`；同时回显 `X-NetGuard-Request-Id`、`X-NetGuard-Nonce`、`X-NetGuard-Client-Watch-Id`、`X-NetGuard-Identity-Generation`、`X-NetGuard-Server-Time`。
- 200 body 中的 requestId、tuple、identity、serverTimeUtc 必须与 canonical 响应和 headers 一致；body hash 覆盖线上实际字节，不要求 JSON 格式化方式一致。
- 错误 body 为紧凑 JSON，至少含 watchVersion、requestId、errorCode、serverTimeUtc、retryAfterMs。`Retry-After` 若存在，必须与签名 retryAfterMs 换算值一致；429 的 retryAfterMs 为 1000～60000 的整千毫秒，header 使用对应秒数。
- 响应的 status 为三位十进制，serverTimeUtc 与请求 timestamp 同格式，effectiveRev/retryAfterMs/identityGeneration 为无前导零十进制，随机 ID/hash 使用请求侧相同规范，errorCode 只能取错误表中的小写 ASCII 值。
- 只有 keyId 能解析到设备保留密钥时才能生成设备 HMAC 错误。unknown-key 401 或旧服务端 404 可以无签名，但只能按不可信网络失败处理，不能提供时间、revision、身份或凭据变更指令。
- 已建立 Watch 信任后，unsigned 404/401 不得触发降级；只有首次迁移且设备配置 `allowLegacy=true` 时才能按第 10 节进入 legacy。

### 6.4 签名错误与恢复动作

| 状态/errorCode | 语义 | 当前 requestId 仍匹配时的动作 |
|---|---|---|
| 400 `bad_request` / `timeout_out_of_range` | 客户端或 schema 错误 | 修正配置前不 tight retry；按共享失败退避，持续失败告警 |
| 401 `clock_skew` | 已识别设备的时间超出窗口 | 仅按第 11.3 节已签名样本校正；使用新 nonce/requestId |
| 401 `signature_invalid` / `nonce_replay` | 认证或 replay admission 失败 | 重读本地凭证，生成新请求；连续三次进入降级并退避 |
| 401 unknown key，通常无签名 | 无法认证 | 不采用其时间；有界重试并请求安全 reprovisioning |
| 404 `route_unavailable`，旧服务端可无签名 | 路由不可用或旧服务端 | 已建立 v1 时按有界失败处理；仅首次 allowLegacy 可进入 Legacy，无签名响应不提供时间 |
| 403 `device_revoked` | 吊销 tombstone | 写 revoked 安全基线，停止策略请求，等待重新配发 |
| 403 `identity_forbidden` / `endpoint_forbidden` | 身份或绑定不允许 | 取消该身份请求，重新解析；需 rebind 时走登记流程 |
| 409 `stale_identity` / `identity_conflict` | 旧身份或同 generation 冲突 | 不修改服务端绑定；丢弃旧回调并重新读取本机状态 |
| 409 `endpoint_rebind_required` | 签名确认的 socket 对端变化 | 以 body 中 remoteEndpointIp 进入 identity-pending、递增 generation 后重试；固定绑定不匹配时不得用此路径扩张 |
| 409 `watch_replaced` | 同 owner 的更新 requestSeq 已替换本请求 | 只有实际存在的更新本地请求拥有后续状态；禁止由旧 409 再建请求 |
| 409 `watch_owned` / `stale_request` | 其他进程仍拥有 pending，或 requestSeq 过旧 | 不替换对方，进入单实例仲裁和共享退避；禁止双方交替 409 |
| 413 `too_large` | URI/body/策略过大 | 告警，不自动放大请求 |
| 429 `overloaded` / `replacement_rate` | 容量或替换限速 | 遵守签名 Retry-After，最终等待含抖动不超过 60 秒 |
| 500/503 `unavailable` / `maintenance` | 投影、存储或服务不可用 | 共享指数退避并进入版本降级，保留可信策略 |

任何不匹配当前 requestId 的完成只记录 stale-drop 指标，不改变定时器、owner、identity 或 fallback 状态。因此迟到的 409 不能制造 replacement/409 循环。

## 7. Watch 合约与异步 pending 模型

### 7.1 200 Changed

200 是完整快照而非差异补丁，包含：

- watchVersion、四个请求关联值、serverTimeUtc、policyId、effectiveRev、effectiveHash、完整 identity（含 logonId 和服务端观察到的 remoteEndpointIp）；
- 完整 `kv` 与 `flat`，两者由同一 canonical model 生成；
- `flat.effectivePolicyId/effectiveRev/effectiveHash` 与顶层一致，KV 中 `effective_policy_id/effective_rev/effective_hash` 与其一一对应；
- 为旧消费者保留的 `flat.policyRev/policyHash` 和 `kv.policy_rev/policy_hash` 仍是独立 legacy int32/FNV 命名空间，不能参与 Watch 防回滚；
- 可选 heartbeatIntervalMs 仅在第 12 节对应开关开启时出现并受响应签名保护。

任一生成步骤失败、KV/flat 不等价、正文超过 4 MiB 或 hash 不匹配都不得返回 200。Service 验签后仍需重算 effectiveHash，再按第 5.5 节写入。

### 7.2 204 Unchanged

只有“当前服务端身份绑定与请求相同、请求代表 ready 已应用 tuple、当前 tuple 与请求完全相同”三个条件同时成立，deadline 到期才返回 204。204 携带当前 tuple、serverTimeUtc、全部关联值和签名，body 为空。

identity-pending 的请求 tuple 为 `policyId="" effectiveRev=0 effectiveHash=""`，不是 ready tuple；服务端不得对其返回 204。客户端在 pending 状态收到 204 也按协议错误处理，绝不用它清除 pending。正常 ready 的 204 不写 HKLM、不增加 cacheSeq，200～1000 ms 随机错位后建立下一 Watch。

### 7.3 Pending context 与竞态

context 保存 device key、认证身份及 generation、clientWatchId、requestSeq、requestId/nonce、观察 tuple、注册 generation、deadline、RemoteEndPoint、异步 response 和完成状态。所有 deadline 使用单调时钟；wall clock 只用于签名和观测。

状态严格为 `Pending -> Completing -> Completed`：

1. update、timeout、replacement、rebind/revoke、client cancellation、shutdown、write failure 通过原子 compare-exchange 竞争唯一完成权。
2. 获胜者从索引移除 context、选择最终响应并启动一次异步 write/close；失败者不得再次设置 status、写 body、close 或释放资源。
3. 写开始后的新 mutation 留给下一请求。写完成或失败只落账一次 Completed；回调异常不能重新打开状态。
4. exactly-once 指每个 HTTP context 只有一个终局，不声称网络客户端恰好收到一次。

注册和发布在同一 device stripe 顺序化：认证及身份 fencing → 读取 immutable generation → 比较 tuple → 注册 → 同 stripe 再确认 generation。发布器更新后扫描该 stripe，故比较与注册之间的更新会被第二次检查或发布扫描看到。

禁止 Thread.Sleep、同步 WaitOne、阻塞 GetResponse、每 waiter 专用线程或阻塞 task。.NET Framework 3.5 使用 APM，.NET 8 使用等价异步 I/O；一个固定小集合的 deadline scheduler 服务全部 waiter，并暴露 scheduler lag。

### 7.4 单设备 owner、替换与限制

| 项目 | v1 规则 |
|---|---|
| 同 clientWatchId 且已有 pending | requestSeq 更大才原子替换，旧请求收签名 409 `watch_replaced`；较小/相等收 `stale_request`，不替换 |
| 不同 clientWatchId 且已有 pending | 仅更高 identityGeneration 的合法 rebind 可替换旧身份；否则新请求收 `watch_owned`，旧 pending 保留到完成或 deadline |
| 进程崩溃/重启 | 新 clientWatchId 最多等待旧 context 的 35 秒边界；不得与旧进程交替抢占 |
| 单设备 pending | 1 |
| 全局 pending | 6000；第 6001 个不同设备返回 429，不踢其他设备 |
| 异常替换频率 | 每设备每分钟最多 12 次尚有 pending 时的替换；正常 200/204 后重建不计入 |
| pending 生命周期 | 最长 30 秒，异步写超时 5 秒；shutdown 立即停止 admission 并有界关闭 |
| response | 5 秒异步写超时；URI 4096 字节、请求 body 0、响应最大 4 MiB |

不设置“每源 IP 一个 Watch”，因为 NAT 后可有多个真实设备。源 IP 用于绑定和认证失败限速，设备数由 deviceId/keyId 和全局上限约束。无可靠断开回调的运行时允许 aborted response 保留到替换或 deadline，但不得超过 35 秒。

## 8. Windows Service 状态机与本机分发

### 8.1 网络状态机

Service 任意时刻最多一个策略网络操作在途，Watch、version、full-policy、rebind 共用该互斥；heartbeat 和 audit 各自独立单在途。

| 状态 | 进入与退出 |
|---|---|
| `Starting` | 读取可信 cache 和本地高水位，生成 clientWatchId，解析身份；有可用 Watch 信任则立即 Watch，否则按 allowLegacy 规则进入 Legacy |
| `Watching` | 一个 Watch 在途。有效 200 写 cache 后立即下一请求；有效 204 错位 200～1000 ms；身份事件先进入 IdentityPending |
| `IdentityPending` | 取消本地旧请求，递增并持久化 identityGeneration，写安全基线；以空已应用 tuple 和新 requestId 请求 Watch/降级，直到匹配新身份的有效 200 |
| `VersionFallback` | Watch 连续三次网络/5xx/认证失败、一次 429、连续两次无效响应或维护模式进入；健康时按第 8.2 节轮询 |
| `Legacy` | 仅旧服务端或允许的旧设备混合模式使用既有 30 秒 Service 拉取；不声称 v1 响应认证、防重放或 identity-pending 保证 |
| `Revoked` | 收到有效 device_revoked 后写安全基线并停止网络策略请求，只能由安全重新配发退出 |
| `Stopped` | 服务停止时 abort，本地完成回调全部失效，不再重连 |

HTTP 总超时为 `timeoutMs + 7000 ms`。网络、timeout、5xx、无效签名/无效响应及降级失败使用共享序列 1、2、4、8、16、30 秒，每次加 ±20% 抖动并最终钳到 30 秒；有效 200/204/version/full-policy 响应清零失败序列。旧回调不能修改该序列。

### 8.2 有界版本降级与恢复

1. **健康版本轮询**：上一个 version 请求完成后等待均匀随机 2000～5000 ms；一个 version 或 full-policy 在途时不得再发另一个。
2. version 有效响应 tuple 相同只更新健康指标；不同则立即通过同一 v1 认证 `/api/policy` 获取完整快照，不依赖 Watch 换取。identityGeneration 更高时 version 自身也先完成 rebind mutation，因此相同业务内容也会表现为新 rev。
3. version/full-policy 的网络、5xx、认证或无效响应失败立即切换到第 8.1 节共享指数退避，不能继续每 2～5 秒请求。429 使用签名 Retry-After，加 0～20% 抖动后最终钳到 60 秒。
4. 降级期间每 60～90 秒带抖动探测一次 Watch，且不得与其他策略请求并发。进入探测后保持 Watch，连续三个有效 200/204 才退出降级；任何失败立即返回共享退避和版本状态。
5. 持续凭证故障在第十次失败后标记 NeedsProvisioning 并告警；原 ready 设备保留最后可信的同身份策略，原 identity-pending 设备保持 SafeBaseline，未签名错误不得改写状态。自动请求仍不超过每 30 秒一次，秘密只能来自本地安全配发或带外流程；只有有效 `device_revoked` 才能进入 Revoked。
6. 5000 台健康版本轮询的设计负载为 1000～2500 version 请求/秒；持续故障时退避到每设备约 30 秒一次，而不是形成 1000～2500 失败请求/秒。

### 8.3 签名 HKLM wire schema

继续使用单值 `HKLM\SOFTWARE\NetGuard\PolicyCache`，完整 UTF-8 文本以 LF 行结束，最后为 `#hmac=<64 hex>`，本地 HMAC 覆盖此前全部字节。元数据固定为：

- `watch_version=1`；
- `watch_state=ready|identity-pending|revoked`；
- `watch_policy_id`、`watch_effective_rev`、`watch_effective_hash`；
- `watch_identity_hash`、`watch_identity_generation`；
- `watch_username`、`watch_session_id`（Task 14 硬门槛）：明文、本地 HMAC 覆盖，固定位于 `watch_identity_generation` 之后、`watch_cache_seq` 之前；供消费者在本机比较当前用户/会话，writer 的 ready/identity-pending/revoked 三态都必须携带；旧 Guard/Overlay 解析器忽略所有 `watch_` 行，新 reader 严格顺序验签；
- `watch_cache_seq`、`watch_high_water_rev`；
- `watch_source=watch|version-poll|rebind|legacy|safe-baseline`。

`watch_identity_hash` 覆盖规范化 device/hostname/user/session/logon 和响应中的 remoteEndpointIp。`cacheSeq` 为本机单调 64 位序号，仅在 ready tuple、状态或身份实际变化时递增；204 和重复写不增加。本地 HMAC 密钥与网络设备密钥分离，ACL 保持 SYSTEM/Administrators 写、普通用户只读。

**ready** 时，业务 KV 是完整有效快照，legacy `policy_rev/policy_hash` 保留给旧消费者，`watch_effective_*` 才是新消费者的有效 tuple。

**identity-pending/revoked** 时，不能保留上一用户 KV。Service 写入固定内置 SafeBaseline 的完整 legacy 兼容 KV：水印强制开启、`screenshot_policy=block`、审计和 shot vault 保持开启，其余字段为固定安全默认值；`policy_id=pol-local-safe-baseline`、`policy_rev=0`、`policy_hash` 为空。元数据保留真实 `watch_high_water_rev`、新 identityHash/generation 和对应 watch_state，但 `watch_effective_rev=0`、hash 为空。这样旧 Guard/Overlay 即使忽略所有 `watch_` 行，也只会应用安全基线，不会继承上一用户内容。

新 Guard/Overlay 必须验证本地 HMAC、watch_state、identityHash、cacheSeq 和防回滚，并按 HMAC 覆盖的明文 `watch_username`/`watch_session_id` 与本机规范化的 Environment.UserName/SessionId 比较（Task 14 硬门槛）；pending/revoked、字段缺失或身份不匹配时一律使用同一 SafeBaseline——Service 停机也绝不能让 B 会话应用 A 的 ready KV。`watch_identity_hash` 仍覆盖完整身份/endpoint，消费者不需要重建 remoteEndpointIp。非活动 session 不修改 HKLM，也不得消费活动用户专属内容。

### 8.4 本机事件与 session 变化

- `Global\NetGuardPolicyCacheChanged` 只作本机提示。SYSTEM Service 创建并设置 DACL：SYSTEM/Administrators 可写，交互用户仅等待/读取同步权限；每次真实 HKLM 写入后由 Service set/reset，消费者不得 reset。
- Guard/Overlay 使用轻量注册等待，唤醒后重新读取完整值、验签和比较 cacheSeq；Overlay 封送 UI 线程立即重绘，Guard 立即执行截图策略。两者保留 2 秒本地轮询兜底，不产生网络请求。
- 登录、注销、切换用户、RDP connect/disconnect、解锁和控制台 session 事件都触发重新解析。只有规范化 device/user/session/logon/endpoint 实际变化或有效 `endpoint_rebind_required` 证实对端变化才递增 identityGeneration；相同身份解锁不制造 revision。
- 实际变化顺序固定为：本地 generation 加一并使旧 requestId 失效 → 写 identity-pending 安全 KV 并增加 cacheSeq/触发事件 → 新身份 Watch 或 version → 服务端新 R 的 200 → ready。旧身份的 200、204、409 均不能越过该顺序。
- 无活动用户使用空 username、sessionId/logonId 为 0，只应用设备/IP 可确定的策略；SYSTEM 不得冒充登录用户。

## 9. 心跳、在线判定与独立审计

### 9.1 新心跳契约与 session fencing

完整新客户端 bundle 由 **Service** 发送每设备一个认证心跳；Guard/Overlay 不再以心跳应用或竞争策略。新服务端一旦观察到设备的有效 `policyWatchV1` 能力，就把该设备 unsigned/legacy heartbeat 隔离在兼容命名空间，不能改变其 applied tuple、活动身份、在线阈值或协商能力。

认证 heartbeat JSON 字段语义固定为：

| 字段 | 规则 |
|---|---|
| `appliedRev` / `appliedHash` | Watch 模式分别等于 ready cache 的 `watch_effective_rev/watch_effective_hash`，服务端按十进制 int64 精确解析；pending/revoked 为 0/空 |
| `policyId` | ready cache 的 effective policyId；pending/revoked 为空 |
| `policyProtocol` | `watch-v1` 或 `legacy`，决定 appliedHash 是 SHA-256 还是旧 FNV，禁止混用 |
| `identityGeneration/sessionId/logonId/identityHash` | 与当前 ready 或 pending cache 一致 |
| `cacheSeq` / `identityState` | 当前本机序号及 `ready/identity-pending/revoked` |
| `agentCapabilities` | 至少包含 `policyWatchV1`；只有认证 heartbeat 或签名 Watch 能声明/修改 |
| `heartbeatIntervalMs` | 客户端实际采用的已协商基础周期 |

服务端只接受 identityGeneration 和身份等于当前认证绑定、cacheSeq 大于该身份最后报告的 ready 报告来更新 applied tuple。旧 generation、旧 cacheSeq、非活动或 pending 报告只更新对应诊断状态，不降低设备 applied 高水位，不被计为 converged。设备 online 可由当前设备的有效签名 heartbeat 维持，但 online 与 policy-converged 是两个独立状态。

applied 的定义是“指定身份的签名 HKLM cacheSeq 已由 Service 提交”；事件到实际 redraw 另由本地指标和兼容性测试观测，不把 durable cache 写成功冒充每个显示器的像素已绘制。

### 9.2 周期协商与阶段开关

新服务端配置 `heartbeatV1Enabled`，默认关闭。关闭时，认证 heartbeat 和 Watch 200 **必须省略** heartbeatIntervalMs；Watch 可用不隐含着可以改成 60 秒。开启后也**不全局追加**（Task 12 复审门槛，Task 14 落地）：心跳协商按**设备 canary 批次**（管理员路由 `/api/watch/heartbeat/devices`，持久化于 `watch-heartbeat-v1.json`）决定，默认（空批次）对全部设备继续省略，pre-Task-12 客户端永远收不到未知字段；设备上报的 `heartbeatIntervalMs` 在入库/在线窗口计算前钳到 15000～120000 ms，越界修正记录低基数计数。

| 收到的签名字段 | 客户端行为 |
|---|---|
| 从未协商且字段缺失 | 保持 legacy 4500～6000 ms 随机周期 |
| 开关开启且值合法 | 采用配置值，默认 60000 ms，允许 15000～120000 ms |
| 曾协商后字段缺失 | 保留最后有效周期，不自动回到 legacy |
| 非法类型、NaN、0、负数 | 保持最后有效值；若从未协商则保持 legacy，并记录协议错误 |
| 数值越界 | 钳到 15000 或 120000，并记录签名配置修正 |

旧客户端忽略该字段并继续 4.5～6 秒。每轮间隔独立为 `I * U[0.9,1.1]`，默认 54～66 秒；一个心跳在途时不得再发第二个，上一轮完成后调度下一轮。组件 ready 后 2 秒内发启动首跳，故障退避独立计算。

在线阈值统一为 `onlineTimeoutMs = max(60000, 3.3 * I)`：I=15/60/120 秒分别为 60/198/396 秒，legacy 也为 60 秒。fleet list、summary 和统计共用同一 per-device helper；显式 offline/uninstalled 立即生效，24 小时回收不变。

### 9.3 审计上传解耦

审计上传拥有独立 queue signal、scheduler、单在途和退避：队列非空最多 5 秒触发一次，达到批量阈值可立即触发；失败按 5～300 秒指数退避。心跳成功不隐式 flush，心跳失败不冻结审计。审计与心跳可并行，各自失败不阻塞 Watch，指标分别记录延迟、失败和最老队列年龄。

## 10. 迁移与新旧兼容

### 10.1 一次性 revision/hash rebaseline

**服务端迁移**在首次开启 v1 admission 前执行：

1. 停止该迁移窗口的策略写入，验证 legacy 全局/定向定义、legacy revision 高水位及 JSON 完整性。
2. 令 `R = max(既有 Watch 高水位, legacy 全局 rev, 所有 legacy 定向 rev) + 1`，以 64 位保存。为所有已登记设备生成 effectiveRev=R 的 canonical SHA-256 快照和 legacy 兼容投影。
3. 将新 manifest、设备映射、R、canonical 算法版本、兼容 int32 rev/FNV 和 replay/credential 状态按第 5.4 节原子提交；失败则保持 v1 admission 关闭和旧路径可用。
4. legacy int32 rev 单独做 checked increment：同一 mutation 最多递增一次；旧客户端可见的全局/定向定义或匹配输入变化、以及影响旧客户端有效内容的动态 rebind 都递增，纯进程重启、saveOnly 和纯 key 轮换不递增。每台旧设备的兼容 effectiveRev 取最后一次 legacy-visible 变化的值，FNV 由同一有效内容重算。接近耗尽是旧客户端升级门槛，不能回绕或把 64 位 effectiveRev 截断给旧客户端。

**客户端迁移**按以下顺序：

1. 旧 HKLM 通过本地 HMAC 后只能标记 `watch_source=legacy`；其 legacy rev/FNV 不写入 Watch 高水位，也不作为 v1 effectiveHash。
2. 首次 v1 请求使用空已应用 tuple 和 `watchHighWaterRev=0`，所以即使迁移 R 恰好等于旧 legacy rev，也必然走首次 200，而不是“同 rev 不同算法”拒绝。
3. 第一个有效 200 重算 SHA-256、建立 Watch 高水位并原子写 ready cache，此后才使用完整 tuple 请求。迁移前的 legacy 内容只用于同身份离线连续展示；身份变化仍先写 SafeBaseline。
4. 本地重装没有 Watch 高水位时同样 rebaseline，但服务端 identityGeneration 不丢失时仍需按第 5.1 节安全 re-registration，不能静默降低身份 fencing。

### 10.2 兼容矩阵

| 服务端 | 客户端 | 行为与保证边界 |
|---|---|---|
| 新 | 完整新 bundle | Watch 主路径、认证 version/full-policy 降级、Service 认证心跳、HKLM/event 单缓存 |
| 新 | 全旧客户端 | 旧 `/api/policy` KV、旧心跳 flat JSON、legacy rev/FNV 和最多 200 条旧 TCP 保留；旧 Guard 拉取与旧 Overlay 心跳策略仍按旧行为运行 |
| 旧 | 完整新 bundle | 能力缺失或 allowLegacy 下的首次 404 锁 Legacy；Service 30 秒拉取并写本地 HMAC，新 Guard/Overlay 消费 HKLM，缺失签名字段时保持 legacy 心跳 |
| 旧 | 全旧客户端 | 完全保持现有协议，不要求新认证头 |

兼容不等于旧通道已经退役。新服务端 + 全旧客户端仍有旧 Guard `/api/policy` 和旧 Overlay heartbeat 策略竞争，单缓存、identity-pending 和新防回滚保证要等该设备三个组件一起升级后才生效。rollout 必须以设备 bundle 为最小单元，不能先刷新 Service 而长期保留旧 Guard/Overlay。

局部混合时遵循以下规则：新 Service + 旧 Guard/Overlay 仅保证 API 可读和 pending SafeBaseline KV 可读，不保证旧进程不会从自己的网络通道重新应用策略；旧 Service + 新 Guard/Overlay 可依靠 2 秒 HKLM 轮询和 legacy heartbeat 维持兼容，但没有新 rebind/pending 保证。所有局部混合都必须在 fleet 清零前退出目标终态验收。旧 TCP 和 legacy 字段只有在全 fleet 不再含旧消费者后才能另行评审移除。

能力发现 `/api/version.features` 可声明 `policyWatchV1`、`policyVersionV1`、`effectiveHashSha256`。首次 allowLegacy 设备可把无签名 404 当旧服务端；一旦已验证 v1，无签名 404、401 或伪造能力缺失都不能造成降级。

**Task 14 落地规则**：

- **bundle-consumer 协议版本**：capability marker 携带 `policyWatchV1 2 guard/overlay`（协议 2 = 明文身份 wire 消费者）。Service bundle 门控（`WatchV1BundleEnabled` + 双 marker）只在**两个 marker 都明确声明协议 2** 时通过；协议 1 marker（Task 13 消费者）保持 Legacy，绝不冻结在启动快照上。启用顺序固定为：先升级三组件 → 新 Guard/Overlay 首次启动发布协议 2 marker → 管理员确认双 marker → 设置 `WatchV1BundleEnabled=1`（`install.cmd /provision-watch`）→ **整组重启 Service/Guard/Overlay** → 验证明文身份消费后才允许写入 v1 wire。降级（`install.cmd /downgrade-watch`）先清开关、再删除/失效双 marker（陈旧 marker 不得让重新开启通过门控）、最后整组重启回 Legacy 旧通道；revision/high-water 不回降。
- **每设备 provisioning**：设备 secret（≥256 bit hex）只经管理员路由 `/api/watch/devices` 或 `install.cmd /provision-watch` 的环境变量带外配发，绝不进 ConfigBaked/公共安装包。客户端凭证只写专用子键 `HKLM\SOFTWARE\NetGuard\WatchV1Credentials`（regini ACL `[1 17]` = Administrators+SYSTEM 全权，普通用户无任何访问位，不可读），精确值名 `WatchDeviceId/WatchKeyId/WatchDeviceSecret`；根键 `HKLM\SOFTWARE\NetGuard` 不硬化（普通用户仍读 PolicyCache），根键只保留非密 `WatchV1Identity` 身份记录。缺子键/缺值/部分值一律 NeedsProvisioning。
- **durable 一次性登记批准**：`/api/watch/rebind` 的批准台账持久化于数据树，TTL 以与 replay admission 相同的持久化可信时钟口径（max(wall clock、台账持久化时间高水位、设备持久化认证时间高水位)）签发与判定，重启不复活过窗批准、wall clock 回退不可复活；每设备至多 8 条未消耗批准，第 9 条**可观测拒绝**（不静默驱逐）；消耗采用**先 mutation 后原子 commit**（或失败路径显式归还并计数），不得静默烧批准。**预留持久化（fix round 1）**：`TryReserve` 把 reserved 状态持久化入批准记录，重启读到 reserved-未 commit 的记录视为**崩溃烧毁**——计入可观测 CommitMisses、持久化为已消耗、不得再次预留，fresh nonce/更高 identityGeneration 也不得对同一批准二次 mutation；正常 `Release` 持久化清除 reserved，跨重启保持可重试；`Commit` 原子落 consumed 并同时清除 reserved。台账不可用（加载失败）时全部 rebind fail-closed 且在 `/api/watch/status` 可见。
- **运维视图**：`/api/watch/status` 仅管理员会话可读（公共路由白名单不含它，设备 HMAC 亦不可读全网状态），返回低基数只读状态（默认策略 effective tuple、Watch pending/scheduler lag、发布代数、replay 可用性、心跳计数与周期钳制修正、identity-pending/未收敛/完整 bundle 设备计数、审批台账计数、进程资源参考值），无 deviceId/username 标签。没有 legacy ClientInfo 的 v1-only 设备经**只读合并视图**出现在 list/summary/groups：v1 tuple 走明确的 `watch*` 命名空间字段，绝不改写 legacy `appliedRev/appliedHash/policySynced`，legacy 子集计数不得冒充 fleet 完整计数。

## 11. 安全设计

### 11.1 凭证与 endpoint 约束

- 每设备独立至少 256 bit secret 和 keyId，存于 SYSTEM/Administrators 可读的 HKLM 或等效机器密钥容器；Guard/Overlay 无需读取网络 secret。
- 服务端保存 deviceId、keyId、secret 引用、状态、固定 IP 或受限 CIDR、绑定 identityGeneration 和 durable replay state；secret 不进入控制台、KV、审计或日志。
- 首次配发和重装通过安全 provisioning/登记完成，不使用管理员 token 作为长期设备凭证。轮换采用双 keyId 短暂重叠和明确旧 key 到期；吊销后密钥以 signing-only tombstone 保留，只用于签名 `device_revoked`，不得再授权策略。管理员路由 `/api/watch/devices`（≥256 bit secret hex）与 `/api/watch/rebind-approval` 完成配发与一次性批准签发；本地重装丢失 generation 只能经更高 identityGeneration 的批准登记恢复，普通 Watch 不得重置服务端高水位。**当前实现中已吊销设备的回程是"新 deviceId + 批准门控首注册"**：`/api/watch/devices` 以全新 deviceId 重新配发，绑定与 generation 由批准门控的首注册重建；unrevoke/purge 流程**未实现**，本设计不把已吊销 deviceId 的复活或 tombstone purge 写成已存在的能力，如需 purge 另立任务并重新评审。
- 策略匹配可使用签名 device/hostname/user 与 socket RemoteEndPoint；不信任自报 IP、X-Forwarded-For 或 Host。固定 IP 精确匹配，DHCP/NAT 设备落入管理员配置的受限 CIDR。
- hostname、固定 endpoint 或 CIDR 扩张走 `/api/devices/rebind`：除设备 HMAC、较高 identityGeneration 和完整 body hash 外，还需现有安全登记流程的一次性批准。普通 Watch 不能扩大绑定。
- `X-Admin-Token` 或管理员 Cookie 不能替代设备 HMAC；设备 HMAC 也不能调用管理 mutation。设备响应只含本设备有效策略。

### 11.2 防重放持久化

1. timestamp 与认证服务端 UTC 偏差允许 ±120 秒；nonce cache 保留窗口至少覆盖该偏差、最大 35 秒请求生命周期和重连余量，v1 固定保留最近 300 秒。
2. 每设备保存已接受 nonce、requestId、最高认证时间和 credential generation。重复 nonce 或重复 requestId 拒绝；失败请求不能推进高水位或占用 pending。
3. replay admission 采用分 shard append-ahead 日志，批量 flush 最长 20 ms，只有对应批次持久化后才允许请求进入业务处理。崩溃后重放日志并校验 checksum，再原子压缩 300 秒窗口外记录。
4. 服务端保存认证时间高水位；wall clock 回退时不得签发更小的高水位。无法恢复完整 replay 状态时停止 v1 admission，而不是清空后接受旧请求。
5. 5000-device 全版本降级压测必须覆盖该持久化路径，不能用内存 nonce set 替代。

### 11.3 可信时间恢复

客户端只从**签名有效且 requestId/nonce 与当前请求匹配**的 200、204 或 `clock_skew` 401 采用 serverTimeUtc。无签名 401/404、签名错误、迟到响应和 unknown-key 响应永远不是时间来源。

需要校正时，客户端收集连续三个有效时间样本，至少间隔 1 秒且全部在 15 秒内完成；样本对应的 serverTime 增量必须与本地单调时钟增量相差不超过 5 秒，随后采用三个 offset 的中位数。采样失败使用共享退避，不能无限接受攻击者时间。采用后持久化最后认证 serverTime 与 offset；后续样本若使认证时间回退超过 5 秒，拒绝该样本并触发重新采样，仍不一致则停止时间更新并请求运维校时。身份或 key 轮换不能重置该高水位。

### 11.4 本地信任与 XP TLS

网络设备 HMAC 和本地 HKLM HMAC 使用不同密钥与 domain。命名事件不是安全边界，伪造事件只能促使消费者重新验签。策略中不得放网络 secret、管理员 token 或敏感凭证。

XP 支持必须由独立 TLS 实测验收：受信证书链、主机名、协议/密码套件、过期与错误证书拒绝、代理/时间偏移和 revocation 不可达行为。禁止全信任证书回调。未通过前 XP 只能部署于明确批准的隔离内网，不能声称传输已加密。

## 12. 分阶段 rollout 与回退门槛

| 阶段 | 范围与强制门槛 | 退出/回退 |
|---|---|---|
| 0. 基线 | 记录请求率、延迟、线程/内存/fd、旧组件比例和 legacy rev 余量；5000 个独立设备身份可模拟 | 基线缺失不得进入容量验收 |
| 1. 服务端加法 | revision/hash/replay 迁移、watch/version/full-policy、认证 heartbeat/rebind；v1 admission 与 heartbeatV1Enabled 均关闭；旧 API 回归通过 | 迁移失败保持 v1 关闭，绝不回降已提交 R |
| 2. 发布前协议与目标容量验收 | 第 14 节全部契约/竞态/安全测试通过；目标麒麟完成 5000-wait、5000 全版本降级、restart/cancel/auth、fd 与 durable replay 全矩阵 | 任一第 15 节容量或安全门槛失败即阻止生产 canary |
| 3. 50 台完整 bundle canary | Service/Guard/Overlay 同机升级，完整 provisioning、身份切换、pending 安全基线、24 小时稳定；heartbeatV1Enabled 仍关闭 | 按设备切 Legacy；已发布 rev 不回滚 |
| 4. 分批扩展 | 5% → 25% → 50%，每批至少观察一个高峰并复核版本降级演练、pending、429、线程、内存、fd 和最终一致 | 暂停下一批，按设备关闭 Watch 并进入有界版本降级 |
| 5. 心跳稳态 | 仅对当前批次开启 heartbeatV1Enabled，签名下发默认 60000 ms；验证独立审计与 online flap | 对该批签名恢复 15000 ms，不恢复 Guard/Overlay 多 Watch |
| 6. 全量 | 所有第 15 节门槛通过，50% 高峰观察完成，旧局部混合有明确退出记录后方可 100% | 软件回退只切协议路径，revision/high-water 不回降 |

阶段 2 的目标 5000 容量证据是全量前置条件，而不是全量后的补测。heartbeat 字段在阶段 5 前被强制省略，避免 Watch canary 提前把心跳改成 60 秒。

## 13. 可观测性

指标使用低基数标签，不以 deviceId/username 做 metrics label；设备明细进入受限日志。

- Watch：pending、最老年龄、scheduler lag、admitted/rejected、changed/unchanged/replaced/cancel/shutdown/write_error、409/429/5xx、request duration、notification latency、response bytes。
- 身份与发布：policy_generation、mutation type/result、持久化失败、publish lag、受影响设备数、identity rebind、stale identity/request 丢弃、identity-pending 时长、同 rev 不同 hash、低 rev 拒绝。
- 降级与安全：版本轮询设备数/实际请求率、full-policy 次数、共享 backoff 分布、Watch 探测/恢复、replay flush 延迟、replay 拒绝、时间样本接受/拒绝、凭证轮换/吊销。
- 本机：HKLM 验签失败、cacheSeq 应用失败、event 到 redraw 延迟、2 秒兜底命中、SafeBaseline 应用次数。
- 资源：线程数、ThreadPool 峰值、GC/private bytes、异步 I/O 错误、open fd、fd 峰值、socket state、CPU。
- 心跳/审计：协商 interval、jitter、启动首跳、online/offline flap、applied/expected tuple 不一致、audit queue 深度/最老年龄及两类请求的独立失败样本。

## 14. 测试设计与固定协议向量

### 14.1 canonical/HMAC 固定向量

以下向量只验证编码与 HMAC，不表示 effectiveHash 对应的业务快照。设备 secret 为 hex `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`；显示 HMAC 为小写 hex，线上 header 对相同 32 字节做 Base64。共同值为：deviceId=`PC-001`、hostname=`pc-001`、username 空、sessionId/logonId 为 0、identityGeneration=7、policyId=`pol-default-01`、effectiveRev=41、effectiveHash=`sha256:` 后 64 个 `a`、clientWatchId=`000102030405060708090a0b0c0d0e0f`、requestId=`101112131415161718191a1b1c1d1e1f`、requestSeq=9、keyId=`key-001`、timestamp=`2026-11-12T00:00:00.000Z`、nonce=`202122232425262728292a2b2c2d2e2f`。

GET Watch 省略 timeoutMs 时，canonicalRequest 必须逐字节等于：

```text
NGREQ1\n
method=3:GET\n
path=17:/api/policy/watch\n
watchVersion=1:1\n
deviceId=6:PC-001\n
hostname=6:pc-001\n
username=0:\n
sessionId=1:0\n
logonId=1:0\n
identityGeneration=1:7\n
policyId=14:pol-default-01\n
effectiveRev=2:41\n
effectiveHash=71:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n
timeoutMs=5:28000\n
clientWatchId=32:000102030405060708090a0b0c0d0e0f\n
requestId=32:101112131415161718191a1b1c1d1e1f\n
requestSeq=1:9\n
keyId=7:key-001\n
timestamp=24:2026-11-12T00:00:00.000Z\n
nonce=32:202122232425262728292a2b2c2d2e2f\n
bodySha256=64:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n
```

代码块中的 `\n` 表示一个 LF 字节，不是反斜杠和 n 两个线上字节。其请求 HMAC 为 `6359cf7a342869a359c0f66bb376eab94b7985a5adc03112d14c23b2b198b4a3`。显式 `timeoutMs=28000` 必须得到相同 canonical bytes；25000/30000 为边界，显式 24999/30001 返回签名 400。

仅将 path 改为 `/api/policy/version`、timeoutMs 物化为 `0`，请求 HMAC 为 `c3dd5393280a5aedd6d3d31b7e8466ca1500a6e834f17973ece013a13f6d53f8`；仅将 path 改为 `/api/policy`、timeoutMs 为 `0`，请求 HMAC 为 `2b81e92a03b5ffe3e343bb910753870bc0c5ddfe698446a29f2b77ffddfa58af`。另测值内含 `=`、`:`、LF、NFC 等价 Unicode 和多字节字符，验证长度按 UTF-8 字节而非字符数。

204 向量沿用上述关联值，serverTimeUtc=`2026-11-12T00:00:28.000Z`，status=204，tuple 与请求相同，errorCode 空、retryAfterMs=0、bodySha256 为空 body hash；响应 HMAC 为 `b3f3a5164efdc94a65fbadf71708793951fa9ea44576200f90da38ae04576e03`。

签名 401 向量 body 精确为：

```json
{"watchVersion":1,"requestId":"101112131415161718191a1b1c1d1e1f","errorCode":"clock_skew","serverTimeUtc":"2026-11-12T00:00:03.000Z","retryAfterMs":1000}
```

其 body SHA-256 为 `6591bbe731909ed7cc03fd573f36662ad518e3036a1e328dcc1f9d2e519720f9`。响应 canonical 使用 status=401、同一 Watch path/关联值、serverTimeUtc=`2026-11-12T00:00:03.000Z`、空 policyId/hash、effectiveRev=0、errorCode=`clock_skew`、retryAfterMs=1000，响应 HMAC 为 `50c728b2b1c9dbefae9040e157926e08c2197c3bf8de16dbe6ec55ec8ab57202`。无签名或篡改该 body/status/header 后不得采用时间或 Retry-After。

### 14.2 身份、revision 与 mutation 矩阵

1. 用户 A → B 且二者 policyId/hash 完全相同：服务端分配新 R，立即 200，新 identityGeneration 的 pending 被清除；不得持续 204。
2. IP/hostname/部门/scope 实际变化但业务内容不变：CIDR 内 socket IP 变化先返回签名 `endpoint_rebind_required`，客户端递增 generation 后获得新 R；hostname/部门/scope 按各自 mutation 获得新 R。未受影响设备不醒，相同输入重写不增加；迟到的旧 IP 请求不得切回旧绑定。
3. 同用户注销再登录且 sessionId 被复用：logonId 不同仍分配 R；旧身份低 generation 请求返回 stale_identity，不能切回旧绑定。
4. 同 rev 不同 tuple 拒绝；更高 rev 且内容重算等于历史 hash 的回滚接受；更高 rev 但声明 hash 与签名内容不匹配拒绝。
5. 全网更新、saveOnly、定向 upsert/两种删除、继承重算、截图覆盖、全局/定向回滚、部门设置/清除均验证 Watch、legacy 投影、持久化和最终 applied tuple。
6. 认证 re-registration、管理端资产/IP/CIDR 修改、纯 key 轮换、吊销分别验证 revision、pending 取消和 admission；吊销开始后不得启动新的 200 写回。
7. 首次 legacy R 与迁移 effectiveRev 数值相同：客户端仍以空 Watch 基线接受 SHA-256 200；重启和重装不错误比较 FNV/SHA-256。
8. manifest 在临时文件、manifest 替换和目录 flush 各点故障：只能恢复完整旧代或完整新代，半代际拒绝服务。

### 14.3 API、关联与并发测试

1. tuple 不同立即 200，KV/flat/顶层 effective tuple 等价；25000/28000/30000 无变化均 204，显式越界 400，identity-pending 永不以 204 变 ready。
2. 更新与 timeout、replacement、shutdown、write failure 各竞争 10000 次：每 context 一个终局、一次 close、一个完成原因。
3. 在比较 tuple 后注册前、注册后扫描前注入更新，均不漏醒；5000 pending 不占用每 waiter 一个线程。
4. 同 owner 旧 requestSeq 不替换新 pending；不同 owner 同 generation 返回 watch_owned；更高 identityGeneration 可取消旧身份；迟到 200/204/409 均只记 stale-drop。
5. 人为让两个 Service 实例交替发请求：不得形成无界 replacement/409，最终一个 owner 运行，另一个单实例退出或有界退避。
6. 第 6001 个不同设备 pending 返回 429；同设备第 13 次/分钟异常 replacement 限速，正常 200/204 后重建不占替换额度。
7. abort 在无断开回调运行时最迟 35 秒清理；服务端停止时全部 pending 有界关闭；重复完成回调不 double-free。
8. 大 URI/body、重复/未知字段、非法 UTF-8、非法 hash/rev、错误 Content-Type、重复 nonce/requestId、错误签名和超窗均安全拒绝。

### 14.4 降级、时间、本地与兼容测试

1. Watch 连续失败后进入版本降级；健康 version 间隔全部位于 2～5 秒，tuple 变化由认证 `/api/policy` 取得完整快照并重算 hash。
2. version 与 full-policy 分别持续网络/5xx/认证失败：共享退避为 1～30 秒有界，429 最终不超过 60 秒；不得继续 2～5 秒失败风暴。
3. Watch 恢复需连续三个有效 200/204；中途失败回到版本状态。已建立 v1 后 unsigned 404/401 不降级，首次 allowLegacy 才允许旧路径。
4. 签名 clock_skew 三个合格样本可校时；无签名 401、旧 requestId、错误 body hash、时间回退样本均不能改 offset。
5. A→B、A→空用户、同用户新 logon、RDP 切换时，pending 的 legacy KV 只含 SafeBaseline；旧 Guard/Overlay 解析结果不含 A 的水印或截图设置。
6. 事件丢失由 2 秒轮询补偿，伪造事件不能改策略；非活动 session 不消费活动用户内容，204 不增加 cacheSeq。
7. 认证 heartbeat 的 appliedRev/appliedHash 精确映射 effective tuple；旧 generation/cacheSeq、pending 和 unsigned legacy heartbeat 不覆盖 Watch-capable 设备 converged 状态。
8. heartbeatV1Enabled 关闭时 Watch/heartbeat 均无 interval 字段，客户端保持 legacy；开启后才采用 54～66 秒，缺失后续字段保留已协商值，list/summary 超时一致。
9. 四种新旧组合和局部混合按第 10.2 节验证；不得把“旧进程仍走旧通道”误记为单缓存通过。心跳故障时审计可上传，审计故障时心跳不叠加。

### 14.5 麒麟 V10 5000-device 压测

目标环境必须为银河麒麟 V10、目标 CPU 架构、同一 .NET 8 发布模式、实际 systemd 限制和生产等效网络。5000 个设备使用独立 keyId/nonce 和真实 HTTP，不以内存对象替代。

1. **Watch 稳态**：5000 个 28 秒 Watch 持续 2 小时，叠加协商心跳和独立审计；记录 204 重连和资源曲线。
2. **5000 pending**：pending=5000，额外设备 429；验证线程、内存、fd、scheduler lag 和固定调度线程集合。
3. **正常 204 同步边界**：所有 waiter 同 deadline，验证 200～1000 ms 错位，无整批 worker 阻塞。
4. **故障重连风暴**：分别 kill server、网络分区、同时 abort 5000 请求。故障期使用 1～30 秒网络退避而非 204 的 200～1000 ms；60 秒恢复门槛从服务端/网络健康且 admission 恢复时开始，至 5000 个有效 Watch 重建结束。
5. **更新与身份风暴**：每秒 1 次全局更新持续 60 秒并叠加每秒 50 次定向更新，再执行 100 次无间隔 burst；穿插 1000 次同内容身份 rebind。允许跳中间 rev，最终 tuple 必须正确。
6. **删除/部门风暴**：连续删除和恢复 100 条定向策略并批量改变 5000 设备部门，旧命中者无滞留。
7. **cancel/timeout/auth 混合**：20% abort、10% timeout、5% 非法签名/replay/endpoint 错误，合法设备仍收敛。
8. **全版本降级**：Watch 明确关闭、version/full-policy/认证健康，5000 设备运行 2 小时；实测 1000～2500 version 请求/秒，每 30 秒一次全局 mutation 触发 5000 认证 full-policy，使用真实 durable replay flush。
9. **降级故障与恢复**：version 与 full-policy 分别中断，验证有界失败请求率；Watch 恢复后在 240 秒内全部完成三次有效响应并退出降级。
10. **持久化重启**：分别在 Watch 稳态、更新风暴和全版本降级中重启，检查 R/hash、nonce 高水位、5000 重连及最终一致；重启后重放重启前请求必须失败。

证据包含前后 thread dump/计数、ThreadPool 峰值、GC/private bytes、pending 对象、open fd 峰值、socket state、CPU、延迟直方图、replay flush 延迟和完整错误日志。`LimitNOFILE=65536` 只是上限配置，不能代替实测。

本节矩阵与第 15 节门槛由 `tests/ng_watch_load.py` 提供可复现执行（Task 15）：纯标准库真实 HTTP，每台设备独立 keyId/secret 与新鲜 nonce/requestId，NGREQ1/NGRSP1 签名与 durable replay 全程校验；模式覆盖 watch 稳态、version-fallback 全版本降级、sync204 同 deadline 边界、fault（abort/网络故障/server kill 重启/跨重启重放）、更新-身份-删除-部门风暴、6001st pending 上限（`--devices 6001`）与 5000 首次认证注册冷启动（`--server-cmd` + 全新 data root）。报告 JSON 固定携带 preflight 未满足项、阈值判定、资源采样（pending/scheduler lag/线程/ThreadPool/GC/内存/fd 或平台等价/最终 applied tuple）与 not_run 清单：非目标硬件运行一律标 observed_only/not_run，绝不写成容量通过；目标麒麟运行以 `--target-hardware` 执行同一脚本并把阈值判定为真实 pass/fail。

## 15. 验收标准

全部满足才可声明设计落地：

1. 5000 个真实认证 HTTP waiter 在目标麒麟稳态 2 小时，无崩溃、未处理异常或每 waiter 一线程，pending 不超过 6000。
2. 正常内网变更响应 p95 ≤ 1 秒、p99 ≤ 2 秒；deadline 响应 p99 不超过请求 timeout + 500 ms。
3. 所有竞态零 double-write、double-close、pending 泄漏；迟到响应和重复替换不造成状态回退或 409 循环。
4. 更新风暴结束 5 秒内至少 99.9% 在线设备收到最终 tuple，30 秒内全部在线设备收敛；中间 rev 可合并，最终 rev 不丢。
5. 同内容身份 rebind 也返回更高 rev；定向删除、部门、回滚、session/logon 切换、re-registration 和吊销全部通过，无旧用户 KV 串用或同 rev 异常覆盖。
6. 5000 相对 500-wait 的线程增量不超过 32，Watch 常驻调度线程为固定小集合，ThreadPool 无持续饥饿。
7. 两轮 2 小时压测完成 GC 后 Watch 内存无持续增长；5000 pending 相对空载 private bytes 增量 ≤ 512 MiB。
8. 在 `LimitNOFILE=65536` 的目标环境，5000-wait 及全版本降级场景的进程 open fd 峰值均 **≤ 32768**，故障重连峰值也不得越线；静默 10 分钟后 fd 回落到该场景稳态基线的 ±5%。该固定 50% 硬上限是验收水位，不以配置值代替测量。
9. 5000 故障重连在健康恢复后 60 秒内重建；429 遵守有界 Retry-After + jitter，无同步重连或失败 tight loop。
10. 5000 全版本降级持续 2 小时达到 1000～2500 version 请求/秒且认证 full-policy、最终一致和 durable replay 均通过；version/full-policy 持续故障时每设备退避上限 30 秒，429 上限 60 秒；Watch 健康后 240 秒内全部退出降级。
11. 所有请求/响应 canonical 固定向量、认证、防重放、RemoteEndPoint、no-admin-token、签名错误和时间恢复测试通过；重启不能复活旧 nonce/requestId。
12. 新默认心跳只有在 heartbeatV1Enabled 开启后为 60000 ms ±10%；在线超时、启动首跳、heartbeat fencing 和独立审计符合第 9 节。
13. 新旧组合及局部混合按保证边界通过回归；旧 API、legacy rev/FNV 和扩展 SafeBaseline KV 均可由对应旧消费者读取。
14. 运维可仅凭指标定位 pending 泄漏、429、revision 发布慢、最终不一致、降级失败、replay 持久化慢、心跳误判和审计积压。
15. 阶段 2 已生成目标容量报告，阶段 6 前所有前置门槛均有通过记录；XP 若启用 HTTPS 另有第 11.4 节独立报告。

## 16. 主要风险与对策

| 风险 | 早期信号 | 对策与兜底 |
|---|---|---|
| long-poll 错实现为阻塞 worker | 线程随 pending 线性增长 | 异步 I/O、固定 scheduler、500/5000 线程门槛，失败停止 rollout |
| 同内容身份变化被 204 吞掉 | pending 长期存在、identity/hash 不符 | rebind 分配新 R、空 pending tuple、200 才清 ready、身份矩阵 |
| 旧 409/响应引发生替换循环 | stale-drop 和 409 比率升高 | 每请求 requestId、requestSeq 排序、owner fencing、409 不直接重连 |
| 降级在故障时放大请求 | version/full-policy 失败仍每 2～5 秒 | 共享 1～30 秒退避、429 上限 60 秒、5000 全降级实测 |
| revision/hash 或 replay 重启不一致 | 同 rev 不同 hash、旧 nonce 重启后可用 | 原子 manifest、append-ahead replay、高水位和崩溃注入门槛 |
| 旧消费者继承上一用户策略 | pending 中仍出现旧 KV | 完整 SafeBaseline KV、旧解析器测试、设备 bundle 升级 |
| 把兼容误述为单缓存 | 旧 Guard/Overlay 仍独立应用网络策略 | 明确保证边界、局部混合退出记录、全旧通道暂不移除 |
| 60 秒心跳提前生效或误判离线 | canary 周期突变、online flap | heartbeatV1Enabled 强制省略字段、统一 3.3I 口径、签名恢复 15 秒 |
| HMAC 被误当成 TLS 或管理员授权 | 明文敏感内容、XP 忽略证书 | 独立密钥/domain、最小权限、XP TLS 独立验收 |

## 17. 预期改动面（仅设计，不在本次实施）

| 模块 | 预期职责变化 |
|---|---|
| `WatermarkServer.cs` | v1 watch/version/full-policy/heartbeat/rebind、设备认证与 durable replay、有界异步 registry、统一 revision publisher、canonical hash、动态在线 timeout、legacy 兼容投影 |
| `WatermarkService.cs` | 单 Watch、请求关联与身份 fencing、有界版本降级、时间恢复、响应验签/hash 重算、防回滚、认证心跳、SafeBaseline HKLM 和本机事件 |
| `WatermarkGuard.cs` | 新 bundle 中退出独立 HTTP 策略拉取，消费签名 cache/event，校验 identity/cacheSeq/state |
| `WatermarkOverlay.cs` | 新 bundle 中不再以心跳应用策略；event 驱动重绘、协商由 Service 负责、审计独立，非活动 session 使用 SafeBaseline |
| 协议测试套件 | 固定 canonical/HMAC 向量、mutation/rebind、竞态、安全、迁移、全降级、心跳 fencing 和兼容测试 |
| `templates/netguard-server.service` | 仅按实测调整资源/环境配置；不得以 LimitNOFILE 代替压测 |
| 控制台/运维视图 | 展示 effective tuple、Watch/降级/identity-pending、动态 online timeout、replay 与最终一致指标 |

本次交付仅修改本架构文档，不包含上述产品代码改动。

## 18. 评审决策点与签署

以下均为实施前必须按阶段签署的既定设计基线；若修改，必须同步协议版本、固定向量、兼容矩阵和验收用例。

| 决策 | 本文基线 | 负责方 | 决策时点 |
|---|---|---|---|
| pending/owner 与超时 | 单设备 1、全局 6000、25～30 秒、写 5 秒、requestId/requestSeq/owner fencing | 服务端 + 运维 | 阶段 1 合并前 |
| 身份与 revision | 所有实际身份/匹配输入变化分配新 R；同内容 rebind 也 200；64 位高水位 | 服务端 + Windows 客户端 | 阶段 1 合并前 |
| canonical 与兼容 hash | 固定 NGREQ1/NGRSP1/NGPOL1 编码和向量；Watch SHA-256 与 legacy FNV 分命名空间 | 服务端 + Windows 客户端 + 安全 | 阶段 1 合并前 |
| provisioning/replay/吊销 | 独立设备密钥、固定 IP/CIDR、原子 durable replay、吊销取消 pending | 安全 + 运维 | 阶段 2 前 |
| 身份安全基线 | pending/revoked 写完整 legacy 可读 SafeBaseline，不保留旧用户 KV | Windows 客户端 + 安全 | canary 前 |
| 降级与容量 | 健康 version 2～5 秒、失败 1～30 秒、429 最多 60 秒、fd 峰值 ≤32768、5000 全降级前置验收 | 运维 + 测试 | 阶段 2 放行前 |
| 心跳与审计 | heartbeatV1Enabled 分阶段开启，默认 60000 ms、15～120 秒、±10% 抖动、独立审计 | Windows 客户端 + 运维 | 阶段 5 前 |
| XP 部署边界 | HMAC 不替代 TLS，独立通过前仅限批准隔离内网 | 安全 + 发布负责人 | XP 客户端发布前 |

本文仍是评审材料；实施批准必须显式记录实际签署结论和日期，不以文档修订、单元测试或配置上限替代相应阶段证据。
