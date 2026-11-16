# NetGuard Realtime Policy Watch Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在不破坏旧客户端的前提下，为 5000 台 NetGuard 终端实现单设备单 Service Watch、认证完整策略降级、统一 revision/hash、签名 HKLM 分发和可验证的异步 HTTP long-poll。

**Architecture:** 服务端以不可变有效策略快照、统一 mutation publisher、durable credential/replay store 和有界异步 registry 发布 v1 协议；Windows Service 独占网络策略通道，Guard/Overlay 只消费签名 HKLM 与本机事件。v1 admission、heartbeatV1Enabled 和完整 bundle 模式默认关闭，按兼容矩阵分阶段启用；legacy rev/FNV 与 v1 int64/SHA-256 永远分命名空间。

**Tech Stack:** Windows .NET Framework 3.5 / C# 3、Win32 APM `HttpWebRequest`、WTS/session API、HKLM HMAC；服务端共享 C# 3 源码与 .NET 8 `HttpListener`；自制 console 测试 runner、Node 控制台测试、Python 真实 HTTP 压测、银河麒麟 V10 ARM64。

**Spec:** `docs/superpowers/specs/2026-11-11-realtime-policy-watch-design.md`

## Global Constraints

- 客户端及共享源码必须由 .NET Framework 3.5 编译器以 C# 3 编译；禁止 `HttpClient`、Task/async/await、`System.Text.Json`、动态类型、元组及 .NET 3.5 之后的 API。
- 每台设备最多一个 Service 策略网络操作在途；Guard/Overlay 永不创建 Watch。正常 Watch 为 25～30 秒，默认/省略 `timeoutMs` 均为 `28000`，显式值只接受 25000～30000。
- 每设备最多一个 pending，全局 pending 为 6000；第 6001 个不同设备返回签名 429。异步写超时 5 秒，无断开回调时最迟 35 秒清理。
- canonical domain 固定为 `NGREQ1\n`、`NGRSP1\n`、`NGPOL1\n`；UTF-8 字节长度、NFC、字段顺序和 spec 第 14.1 节固定向量不得改动。
- `requestId` 与 `nonce` 每次 HTTP 尝试重新生成；`clientWatchId` 每 Service 进程一个，`requestSeq` 进程内递增。迟到 200/204/409 只能记录 stale-drop。
- 身份或匹配输入实际变化必须分配新 64 位 `policyGeneration`；同内容 rebind 也返回新 rev 的 200，identity-pending 不得用 204 清除。
- legacy int32 rev/FNV 与 v1 int64 rev/SHA-256 不直接比较、不互相填充、不回绕；任何回退不得降低 revision/high-water。
- 时间认证窗口为 ±120 秒，nonce/requestId 持久化保留 300 秒；replay admission 必须先持久化，批量 flush 最长 20 ms。
- 健康 version 轮询完成后的等待为均匀随机 2000～5000 ms；网络/5xx/认证/无效响应失败使用 1、2、4、8、16、30 秒共享退避，429 最终不超过 60 秒。
- identity-pending/revoked 的 HKLM 必须写完整 legacy 可读 SafeBaseline，不能保留上一用户 KV；本地缓存文本固定 LF，最后一行 `#hmac=<64 hex>`。
- `heartbeatV1Enabled` 默认关闭；关闭时 heartbeat 与 Watch 200 必须省略 `heartbeatIntervalMs`。新心跳默认 60000 ms、允许 15000～120000 ms、±10% 抖动。
- 不削弱 WDA，不把 HMAC 当 TLS，不在策略、日志、审计或公共 `ConfigBaked.cs` 中写入设备 secret、管理员 token 或屏幕像素。
- 保留旧 API、旧心跳和局部混合兼容路径；只有完整新 bundle 才能启用单缓存/identity-pending 保证，fleet 清零前不得删除 legacy 通道。
- 所有任务先写失败测试并保存 RED 证据，再最小实现至 GREEN；不得用 fake registry/内存 nonce 结果冒充真实 HTTP、durable replay 或目标麒麟容量证据。
- 每个任务只选择性暂存本任务文件，审查 cached diff 后提交；禁止 `git add .`、`git add -A`、交互式 `git add -p`，不得混入既有基线 hunk、release 产物或无关文档。
- 不合并、不推送、不创建 PR；不改变当前分支。提交信息末尾添加 `Co-Authored-By: Kimi <noreply@anthropic.com>`。

## Review Focus

- 编码后重复键、非法 UTF-8、NFC 等价键或值可能让签名解释不一致：Task 1 必须用原始 query/body 测试在业务处理前拒绝重复/未知键，并验证长度按 UTF-8 字节计算。
- 崩溃可能发生在 replay append、批次 flush、manifest 替换和目录 flush 之间：Tasks 2、4 必须注入每个故障点，只能恢复完整旧代或新代，不能接纳旧 nonce。
- 吊销可能与 200 写回、replacement、timeout 同时发生：Tasks 5、6、11 必须验证唯一完成权，吊销开始后不得启动新的 200 写回。
- 同一用户重新登录可能复用 sessionId 且策略内容完全相同：Tasks 7、8、10 必须以不同 logonId 验证本地 SafeBaseline、新 generation 和新 rev 200 的完整顺序。
- wall clock 回退不能延长/提前 pending deadline 或降低认证高水位：Tasks 2、5、9 必须分别测试单调调度、时间样本和高水位持久化。

## Pre-execution Gate

当前 `WatermarkGuard.cs`、`WatermarkOverlay.cs`、`WatermarkServer.cs`、`templates/netguard-server.service`、`tests/EvidenceServerTests.cs` 有既有未提交修改，`docs/` 也未跟踪。它们包含证据保留、渲染和本计划所依赖的设计基线。

**Task 1 不得开始，直到用户明确选择以下一种方式：**

1. 审查后将基线作为独立提交落地；或
2. 将完整基线安全隔离到另一个可构建、可测试的工作区。

不得擅自还原、覆盖或顺带提交基线。基线处置后先记录 R 43/43、S 25/25（runner 的 Pass 计数，当前 24 个 Run 入口）、N 17/17、四个 .NET 3.5 编译和 legacy smoke 的新运行结果，再进入 Task 1。设备 provisioning 也必须在 Task 14 前确定独立秘密配发流程，禁止把每设备 secret 烘焙进公共安装包。

## Command Contract

Windows 测试命令在 `cmd.exe` 中执行。`SERVER_TEST <suite>` 表示以下组合命令，编译失败时不得继续运行旧 DLL；`<isolated-root>` 必须是新建的空临时目录：

```bat
"%LOCALAPPDATA%\Microsoft\dotnet\dotnet.exe" build server-dotnet/NetGuardServer.Tests.csproj -c Release && "%LOCALAPPDATA%\Microsoft\dotnet\dotnet.exe" server-dotnet/bin/Release/net8.0/EvidenceServerTests.dll "<isolated-root>" --suite <suite>
```

`CLIENT_TEST <suite>` 表示 `tests\run_watch_v1_client_tests.cmd --suite <suite>`，`GUARD_TEST <suite>` 表示 `tests\run_watch_v1_guard_tests.cmd --suite <suite>`。`All` 是 server/client/guard runner 的保留 suite 名，表示执行全部测试，不得注册同名普通 suite。`RENDER_TEST` 表示 `tests\run_watermark_rendering_tests.cmd`，`CONSOLE_TEST` 表示 `node tests/ConsolePolicyPreviewTests.js`。Task 1 必须为 server/client runner 实现 Command Contract 的过滤参数：第一个非选项参数是数据根目录，`--suite` 后必须跟 suite 名，未知 suite 或零匹配测试输出错误并以退出码 2 结束；不得把 `--suite` 当目录创建。Windows 本地 Python 使用 `py`，Kylin 使用 `python3`。若工具不存在，命令必须明确失败，不能静默改用其他运行时。

## File Map

- Create `WatchV1Protocol.cs`：共享 C# 3 canonical、HMAC、严格 JSON/token、tuple 与响应模型。
- Create `WatermarkServer.WatchV1Store.cs`：设备凭证、持久化 replay、时间高水位、吊销状态。
- Create `WatermarkServer.PolicyV1.cs`：不可变 effective snapshot、NGPOL1、统一 publisher、manifest 与迁移。
- Create `WatermarkServer.WatchV1Registry.cs`：device stripe、owner、pending 状态机、deadline scheduler、唯一完成权。
- Create `WatermarkClient.IdentityV1.cs`：活动用户/session/logon/endpoint、identityGeneration 持久化。
- Create `WatermarkClient.PolicyCacheV1.cs`：HKLM wire、SafeBaseline、防回滚、cacheSeq、本机事件。
- Create `WatermarkService.WatchV1.cs`：APM transport、关联/时间恢复、Watch 状态机、认证心跳。
- Create `tests/WatchV1ServerTests.cs` 与 `tests/WatchV1ClientTests.cs`：协议、服务端和 Service deterministic suites。
- Create `tests/WatchV1GuardTests.cs`、`tests/run_watch_v1_client_tests.cmd`、`tests/run_watch_v1_guard_tests.cmd`：.NET 3.5 客户端测试入口。
- Create `tests/ng_watch_load.py`：独立设备凭证的真实 HTTP Watch/fallback/风暴压测。
- Modify `WatermarkServer.cs`、`WatermarkService.cs`、`WatermarkGuard.cs`、`WatermarkOverlay.cs`：只接入上述功能，不做无关重构。
- Modify 两个 `server-dotnet/*.csproj`、`build_all.bat`、既有测试 runner：显式加入新源文件。
- Modify `templates/netguard-server.service`、`install.cmd`、`console/index.html`：有界停止、独立 provisioning、只读运维状态。

---

### Task 1: Shared Watch v1 Protocol and Fixed Vectors

**Files:**
- Create: `WatchV1Protocol.cs`
- Create: `tests/WatchV1ServerTests.cs`
- Create: `tests/WatchV1ClientTests.cs`
- Create: `tests/run_watch_v1_client_tests.cmd`
- Modify: `tests/EvidenceServerTests.cs`, `server-dotnet/NetGuardServer.Tests.csproj`, `server-dotnet/NetGuardServer.csproj`, `build_all.bat`

**Interfaces:**
- Consumes: spec 第 5.2、6、14.1 节的字段、默认值和固定向量。
- Produces: `WatchV1Request`, `WatchV1Response`, `WatchV1Policy`, `WatchV1Tuple`, `WatchV1StrictJson`, `WatchV1Canonical.RequestBytes/ResponseBytes/PolicyBytes`, `WatchV1Crypto.HmacBase64/FixedTimeEquals`；后续任务只使用这些类型。

- [ ] **Step 1: 添加 suite runner 并注册两个运行时的失败向量测试**

先在 server/client runner 实现 Command Contract 的 `--suite` 过滤与 `Runner_UnknownSuiteFails` 自检，证明未知 suite 和零匹配测试均以退出码 2 结束，再注册 `Protocol_WatchDefaultAndExplicitTimeoutHaveSameBytes`、`Protocol_VersionAndFullPolicyVectorsMatch`、`Protocol_Response204AndClockSkewVectorsMatch`、`Protocol_Utf8LengthNfcAndInteger64AreExact`、`Protocol_DuplicateUnknownAndInvalidUtf8AreRejected`。断言 spec 的三个请求 HMAC、204/401 HMAC 和 401 body SHA-256 逐字节相等；`2147483648`、`Int64.MaxValue` 不经过 double。

```csharp
AssertHex("6359cf7a342869a359c0f66bb376eab94b7985a5adc03112d14c23b2b198b4a3", RequestHmac(WatchDefault()));
AssertHex("50c728b2b1c9dbefae9040e157926e08c2197c3bf8de16dbe6ec55ec8ab57202", ResponseHmac(ClockSkew()));
Expect(WatchV1StrictJson.Int64("2147483648") == 2147483648L);
```

- [ ] **Step 2: 运行 RED**

Run: `SERVER_TEST WatchV1Protocol` 与 `CLIENT_TEST Protocol`。
Expected: 因 `WatchV1Protocol` 类型/向量实现不存在而编译失败或向量断言失败；记录输出，不把编译失败当成 GREEN。

- [ ] **Step 3: 实现共享协议层**

实现固定字段顺序、原始 UTF-8 字节长度、NFC、十进制 int64、空 body SHA-256、响应 domain、严格重复/未知字段拒绝和手写 constant-time 比较。query 只 percent-decode 一次，`+` 是字面加号；JSON 数字不得经 double。把新源文件加入两个 csproj、.NET 3.5 编译和测试 runner。

- [ ] **Step 4: 运行双运行时 GREEN 与现有回归**

Run: `SERVER_TEST WatchV1Protocol`、`CLIENT_TEST Protocol`、`SERVER_TEST All`、`CLIENT_TEST All`、`RENDER_TEST`。
Expected: 五组向量一致，新 suite `FAILURES=0`，既有 R/S 测试无回归。

- [ ] **Step 5: 提交协议基线**

选择性暂存本任务文件，运行 `git diff --cached --check`，提交 `feat: add authenticated Watch v1 protocol primitives` 及规定 attribution。

---

### Task 2: Durable Device Credentials, Replay Admission, and Revocation

**Files:**
- Create: `WatermarkServer.WatchV1Store.cs`
- Modify: `tests/WatchV1ServerTests.cs`, `server-dotnet/*.csproj`, `build_all.bat`

**Interfaces:**
- Consumes: Task 1 `WatchV1Request`、canonical/HMAC。
- Produces: `IWatchV1Clock`, `IWatchV1Durability`, `WatchV1CredentialStore.TryAdmit(...)`, `Revoke(...)`, `Rotate(...)`, `ReadSigningKey(...)`, `WatchV1Admission`, `WatchV1SignedError`。

- [ ] **Step 1: 写持久化与故障注入失败测试**

加入 `Replay_RestartRejectsNonceAndRequestId`、`Replay_AdmissionWaitsForBatchFlush`、`Replay_CorruptLogFailsClosed`、`Replay_CloneTimestampDoesNotLowerHighWater`、`Credential_RotationOverlapAndRevokedTombstone`。使用独立临时目录和 fake clock，覆盖 ±120 秒、300 秒保留、20 ms flush 边界及 append 前后崩溃。

```csharp
Expect(store.TryAdmit(request, remoteIp, body).Accepted);
RestartStore();
Expect(store.TryAdmit(request, remoteIp, body).ErrorCode == "nonce_replay");
InjectFlushFailure();
Expect(!store.TryAdmit(nextRequest, remoteIp, body).Accepted);
```

- [ ] **Step 2: 运行 RED**

Run: `SERVER_TEST WatchV1Store`。
Expected: 新测试因 store 不存在或重启后接受 replay 而失败。

- [ ] **Step 3: 实现分 shard append-ahead store**

持久化设备 key、状态、nonce/requestId、认证时间高水位和 credential generation；批次 flush 后才进入业务处理。实现双 key 轮换、signing-only revoked tombstone、checksum/压缩与 fail-closed 恢复；失败请求不得推进高水位或占用 pending。通过 `IWatchV1Durability` 隔离 .NET 8 文件/目录 flush 与 .NET 3.5 编译兼容实现；目标平台不能提供所需 durability 时必须关闭 v1 admission，不能静默跳过 flush。

- [ ] **Step 4: 运行 GREEN 与并发回归**

Run: `SERVER_TEST WatchV1Store`；该 suite 包含 100 个并发设备各自重复 nonce 的竞争测试。
Expected: 每设备每个 nonce 最多一次 admission，重启无复活，`FAILURES=0`。

- [ ] **Step 5: 提交**

提交 `feat: persist Watch device authentication and replay state`，仅含本任务文件。

---

### Task 3: Immutable Effective Policy Snapshots

**Files:**
- Create: `WatermarkServer.PolicyV1.cs`
- Modify: `WatermarkServer.cs`, `tests/WatchV1ServerTests.cs`, 两个 csproj, `build_all.bat`

**Interfaces:**
- Consumes: 现有 `BuildEffectiveFlat`、`BuildPolicyKvText`、定向匹配模型和 Task 1 canonical。
- Produces: `EffectivePolicyV1Snapshot`, `EffectivePolicyV1Projector.Project(...)`, `WatchV1IdentityBinding`, `WatchV1PolicyModel`；快照包含 `PolicyId/EffectiveRev/EffectiveHash/FlatJson/Kv/Identity`。

- [ ] **Step 1: 写快照一致性与 hash 稳定性失败测试**

加入 `Snapshot_FlatKvAndTopLevelTupleMatch`、`Snapshot_FormatAndRestartDoNotChangeHash`、`Snapshot_IdentityRebindWithSameContentChangesRevision`、`Snapshot_LegacyFnvNeverBecomesSha256`、`Snapshot_UnsupportedNumberOrOversizeFailsPublish`。

```csharp
Expect(snapshot.EffectiveHash == Sha256(NGPOL1(snapshot.Model)));
Expect(snapshot.FlatEffectiveRev == snapshot.EffectiveRev.ToString(InvariantCulture));
Expect(snapshot.KvEffectiveHash == snapshot.EffectiveHash);
Expect(snapshot.LegacyPolicyHash != snapshot.EffectiveHash);
```

- [ ] **Step 2: 运行 RED**

Run: `SERVER_TEST WatchV1Snapshot`。
Expected: 缺少不可变快照/NGPOL1 投影而失败。

- [ ] **Step 3: 实现 projector 与兼容投影**

从继承后的 flat model 生成 NGPOL1、SHA-256、flat/KV/顶层 tuple 和独立 legacy int32/FNV。排除 revision、命中统计和无关资产字段；非整数浮点、NaN、Infinity、嵌套未知值或超过 4 MiB 的响应发布失败。显式声明的 decimal 字段（当前仅 `lineSpacing`）以 invariant `"0.##"` 字符串进入 NGPOL1 type s，flat/KV 保留 legacy 数字/文本投影；新增 decimal 字段必须在投影器中显式声明，未声明的非整数浮点继续发布失败——默认 `lineSpacing=1.45`，字面拒绝会使默认策略不可发布，取整或排除会破坏有效策略语义。模型字段对外只读（`Snapshot_ModelFieldsCannotMutateCanonicalBytes`：Add/Remove/索引写/Clear 必须抛异常或无法影响内部模型，CanonicalBytes/EffectiveHash 保持不变），不得向调用方返回可变字典。

- [ ] **Step 4: 运行 GREEN 与旧策略回归**

Run: `SERVER_TEST WatchV1Snapshot` 与 `SERVER_TEST All`。
Expected: KV/flat 等价、格式/重启 hash 稳定、旧 API 字段保持原语义。

- [ ] **Step 5: 提交**

提交 `feat: project immutable effective Watch policies`。

---

### Task 4: Unified Mutation Publisher, Manifest, and Rebaseline

**Files:**
- Modify: `WatermarkServer.PolicyV1.cs`, `WatermarkServer.cs`, `tests/WatchV1ServerTests.cs`

**Interfaces:**
- Consumes: Task 3 projector、现有全局/定向/部门/回滚/截图覆盖写路径。
- Produces: `WatchV1Mutation`, `WatchV1PublishResult`, `WatchV1Publisher.Publish/Rebind/MigrateFromLegacy/Recover`, `PolicyGeneration` 与每设备 effectiveRev 映射。

- [ ] **Step 1: 写 mutation/rebaseline/崩溃失败测试**

加入 `Publisher_AllMutationRoutesAdvanceExactlyOnce`、`Publisher_NoOpAndSaveOnlyDoNotAdvance`、`Publisher_DeleteDepartmentAndRollbackWakeOldAndNewScopes`、`Publisher_MigrationStartsAboveEveryLegacyRevision`、`Publisher_CrashRestoresOnlyCompleteGeneration`。

```csharp
Expect(migratedGeneration == Math.Max(watchHighWater, Math.Max(globalLegacyRev, maxTargetedRev)) + 1);
Expect(noOp.Generation == before.Generation);
Expect(sameContentRebind.EffectiveRev > previous.EffectiveRev);
```

- [ ] **Step 2: 运行 RED**

Run: `SERVER_TEST WatchV1Publisher`。
Expected: 至少删除、部门、同内容 rebind 或 manifest 故障测试失败。

- [ ] **Step 3: 接入统一 publisher**

按 device stripe 计算受影响旧新集合并集，分配一个 R，原子持久化定义、绑定、快照、legacy 投影、checksum 和 manifest，再替换内存并发布通知。迁移停止写窗口，legacy visible mutation 单独 checked increment；持久化失败不得发布半代际。投影/发布失败（严格解析、NGPOL1 投影、4 MiB 上限、持久化各失败点）必须记录低基数可观测日志（失败原因与设备诊断维度），不得静默吞掉；日志不得包含设备 secret、策略明文或敏感正文。

- [ ] **Step 4: 运行 GREEN 与故障矩阵**

Run: `SERVER_TEST WatchV1Publisher`；该 suite 对每个临时文件、manifest replace、目录 flush 故障点重复重启恢复。
Expected: 只能恢复完整旧代或新代；半代际拒绝 v1 admission，旧路径保持可用。

- [ ] **Step 5: 提交**

提交 `feat: unify Watch policy revisions and durable migration`。

---

### Task 5: Bounded Async Watch Registry and Owner Fencing

**Files:**
- Create: `WatermarkServer.WatchV1Registry.cs`
- Modify: `WatermarkServer.PolicyV1.cs`, `tests/WatchV1ServerTests.cs`, 两个 csproj, `build_all.bat`

**Interfaces:**
- Consumes: Task 2 admission、Task 4 publisher 通知。
- Produces: `IWatchV1ResponseWriter`, `WatchV1PendingContext`, `WatchV1Registry.TryRegister/Publish/CancelDevice/Shutdown/AdvanceClock`, `WatchV1RegistryMetrics`。

- [ ] **Step 1: 写状态机、owner 与竞态失败测试**

加入 `Registry_UpdateTimeoutReplacementShutdownCompeteExactlyOnce`、`Registry_StaleRequestAndForeignOwnerCannotReplace`、`Registry_SameOwnerNewerSequenceReplacesOnce`、`Registry_13thAbnormalReplacementWithinMinuteGets429`、`Registry_6001stDeviceGets429`、`Registry_RevocationCannotStartNew200Write`、`Registry_WallClockJumpDoesNotChangeDeadline`。对 update/timeout/replacement/shutdown/write-failure 各竞争 10000 次。

```csharp
Expect(context.TerminalCount == 1);
Expect(writer.CloseCount == 1);
Expect(stale409.ChangedNewerRequestState == false);
Expect(registry.PendingCount <= 6000);
```

- [ ] **Step 2: 运行 RED**

Run: `SERVER_TEST WatchV1Registry`。
Expected: registry 缺失或出现 double completion/owner 竞争失败。

- [ ] **Step 3: 实现 registry 与固定 scheduler**

用 `Pending -> Completing -> Completed` 原子竞争唯一完成权；注册与发布在同一 device stripe 顺序化并二次检查 generation。使用固定小集合单调 deadline scheduler，禁止 Thread.Sleep、阻塞 WaitOne、每 waiter Task/线程；实现 6000 上限、12 次/分钟异常替换和 35 秒清理边界。Task 4 评审裁定（fix round 1）：observer 回调在 publisher 锁内执行，observer 不得阻塞、不得反序取锁（不得在回调内再请求任何 server 锁），也不得在回调内发起新的 Publish/Rebind；publisher 的 `ObserverFaults` 计数变化必须产生低基数可观测日志（原因类型维度，不得含 secret/策略明文），不得静默清零。

- [ ] **Step 4: 运行 GREEN 与资源上限检查**

Run: `SERVER_TEST WatchV1Registry`；该 suite 包含 fake 500/5000 pending 预检。
Expected: 所有 context 一个终局/一次 close，旧 409 不改变新请求，线程不随 waiter 线性增长；明确这只是 fake 资源预检。

- [ ] **Step 5: 提交**

提交 `feat: add bounded asynchronous Watch registry`。

---

### Task 6: Authenticated Watch, Version, and Full-Policy HTTP

**Files:**
- Modify: `WatermarkServer.cs`, `WatermarkServer.WatchV1Registry.cs`, `tests/WatchV1ServerTests.cs`, `tests/server_smoke.sh`
- Modify (fix round 1, controller-authorized): `WatermarkServer.PolicyV1.cs`（仅只读 `LookupBinding`）与本计划文档；`server_smoke.sh` 实际无需改动。

**Interfaces:**
- Consumes: Tasks 1～5 全部服务端接口。
- Produces: `/api/policy/watch`、`/api/policy/version`、带 `watchVersion=1` 的 `/api/policy`；`HttpListener` v1 异步 response adapter 和有界 shutdown。
- Produces (fix round 1): `WatchV1Publisher.LookupBinding(deviceId)` 只读 binding 投影（identityGeneration fence 冷启动分类）。

- [ ] **Step 1: 写真实 HTTP 失败测试**

加入 `Http_ChangedReturnsSignedComplete200`、`Http_ReadyTimeoutReturnsSigned204`、`Http_IdentityPendingNeverReturns204`、`Http_TimeoutValidationAndUnsignedErrorsAreSafe`、`Http_AdminTokenCannotReplaceDeviceHmac`、`Http_RebindPrecedesWatchRegistrationAndUsesSocketIp`、`Http_WriterAbortAndLateCallbackAreSafe`、`Http_CancelShutdownAndLateMutationHaveOneTerminal`、`Http_LegacyRoutesRemainUnchanged`、`Http_ResponseBodyOver4MiBIsNotReturned`、`Http_KvFlatAndTopLevelTupleAreEquivalent`。使用独立端口和真实 socket，不以直接调用 handler 代替。`Http_ResponseBodyOver4MiBIsNotReturned` 按线上完整响应 body（KV+flat+envelope 合计）判定：超过 4 MiB 不得返回 200，写出前按错误表返回签名错误；`Http_KvFlatAndTopLevelTupleAreEquivalent` 验证 200 body 中 KV/flat/顶层 effective tuple 任一不等价时不得返回 200。`Http_WriterAbortAndLateCallbackAreSafe` 必须覆盖 BeginWrite 后 Abort、Dispose 后迟到回调及 revocation writer 永不回调的 35 秒强制关闭。

Fix round 1 追加两个回归（先 RED 后 GREEN）：
- `Http_ProductionDefaultConfigStartsAndRecovers`：用字面生产默认配置（缺 `wmOutlineColorRgb` 等新字段）经真实 `BuildWatchDefinitions` 验证首次 `MigrateFromLegacy` 与重启 `Recover` 都成功且 generation 不增，断言 legacy 投影字节不变（raw 配置、legacy KV 文本、`_policyRev`/`_policyHash`）；修复点在定义构建处用既有 `BuildEffectiveFlat("{}", _currentConfigJson)` 标准化 GlobalFlat，不改 projector、不改 legacy 路径。修复后真机 smoke 的 v1 探针必须从 unknown 503 变为无 seed 的 unsigned 401 `unknown_key`。
- `Http_RestartAcceptsHigherGenerationFromDurableBinding`：真实 durable roots 重启后，fence 冷启动按只读 `LookupBinding` 分类：更高 generation 合法身份 rebind 并返回更高 rev 的 200（不再是永久 403 `identity_forbidden`）；同 generation 同身份幂等、低 generation `stale_identity`、同 generation 不同身份 `identity_conflict`、同 generation 不同 socket endpoint 仍 fail-closed `endpoint_forbidden`；不降低高水位、不扩张固定资产/CIDR。

- [ ] **Step 2: 运行 RED**

Run: `SERVER_TEST WatchV1Http`。
Expected: 新端点 404 或 pending 被现有统一 Close 提前截断。

- [ ] **Step 3: 接入异步路由与响应认证**

在管理员鉴权之外独立执行设备 HMAC；严格解析原始 query，GET body 必须为 0。显式 `timeoutMs` 只接受 25000～30000，省略物化为 28000，不能依赖 registry 较宽的内部范围。认证 rebind 必须先于 Watch 注册，身份比较使用 socket RemoteEndPoint，禁止自报 IP。v1 pending 不进入旧 QueueUserWorkItem 同步 Close 路径；200/204/4xx/429/500/503 按 NGRSP1 签名，unknown key 401 只能按不可信网络失败处理。HTTP writer 必须有 5 秒异步写超时，容忍 BeginWrite 后 Abort 和 Dispose 后迟到回调，不得崩溃或 double-close。启动时将 `ObserverFaultSink` 接入非阻塞、低基数的 `NgWarn`，不得留在 Console.Error。停止时先关 admission，再有界 drain。4 MiB 上限必须按线上完整响应 body（KV+flat+envelope 合计 UTF-8 字节）在写出前判定，不得只分别限制 flat 与 KV 两个内容投影；任何 KV/flat/顶层 effective tuple 不等价不得返回 200。

- [ ] **Step 4: 运行 GREEN 与 legacy smoke**

Run: `SERVER_TEST WatchV1Http` 与 `SERVER_TEST All`。随后执行 `"%LOCALAPPDATA%\Microsoft\dotnet\dotnet.exe" build server-dotnet/NetGuardServer.csproj -c Release`，以新建空目录设置 `NG_DATA_ROOT`，用 `"%LOCALAPPDATA%\Microsoft\dotnet\dotnet.exe" server-dotnet/bin/Release/net8.0/NetGuardServer.dll` 启动并记录该测试进程 PID。启动前确认 8888/8889 均无 LISTENING；等待 `/api/version` 可用后，确认该 PID 仍在运行且拥有 TCP 8889 监听，再运行 `bash tests/server_smoke.sh http://127.0.0.1:8888`。Windows 的 HTTP.sys 可能将 8888 显示为系统 PID 4，不得要求 netstat 将 8888 直接归属 dotnet；以启动前无监听、HTTP 响应和 TCP 8889 归属共同确认测试实例。端口被其他进程占用、PID 退出或 TCP 8889 归属不符即判定本次 smoke 无效，结束时只停止该 PID。
Expected: 200/204/错误签名和 cancel/shutdown 全部通过，旧 smoke 四项不回归。

- [ ] **Step 5: 提交**

提交 `feat: serve authenticated asynchronous Watch policies`。

---

### Task 7: Client Identity, Session, and Logon Fencing

**Files:**
- Create: `WatermarkClient.IdentityV1.cs`
- Create: `WatermarkService.WatchV1.cs`
- Modify: `WatermarkService.cs`, `tests/WatchV1ClientTests.cs`, `tests/run_watch_v1_client_tests.cmd`, `build_all.bat`

**Interfaces:**
- Consumes: 现有 `ActiveConsoleUserName`、WTS token/session 入口。
- Produces: `IWatchV1IdentitySource`, `WatchV1Identity`, `WatchV1IdentityTracker.ReadCurrent/Advance/Persist`, `WatchV1CredentialProvider`；Service 可取得 device/user/session/logon 与持久化 generation。

- [ ] **Step 1: 写身份迁移失败测试**

加入 `Identity_SameUserNewLogonAdvancesGeneration`、`Identity_UnlockSameIdentityDoesNotAdvance`、`Identity_LogoutUsesEmptyUserAndZeroSession`、`Identity_RestartPreservesGeneration`、`Identity_ReinstallCannotLowerServerFence`。以 fake identity source 覆盖 A→B、A→空、同 sessionId 不同 logonId、RDP connect/disconnect。

```csharp
Expect(afterRelogon.LogonId != before.LogonId);
Expect(afterRelogon.IdentityGeneration == before.IdentityGeneration + 1);
Expect(afterUnlock.IdentityGeneration == afterRelogon.IdentityGeneration);
```

- [ ] **Step 2: 运行 RED**

Run: `CLIENT_TEST Identity`。
Expected: 当前身份缺少 logonId/generation 或 unlock 错增 generation。

- [ ] **Step 3: 实现 SYSTEM 身份解析与持久化**

通过 WTS 用户 token 和 `GetTokenInformation(TokenStatistics)` 获取 logonId，不使用 SYSTEM 的 `WindowsIdentity.GetCurrent()` 冒充用户。规范化身份实际变化才递增并持久化 64 位 generation；重装/高水位丢失只能进入安全 re-registration。

- [ ] **Step 4: 运行 GREEN 与 .NET 3.5 编译**

Run: `CLIENT_TEST Identity`、`CLIENT_TEST All` 和 `build_all.bat` 的 Service 编译路径。
Expected: 所有身份矩阵通过，无高版本 API。

- [ ] **Step 5: 提交**

提交 `feat: fence Watch policies by console identity`。

---

### Task 8: Signed HKLM, SafeBaseline, and Local Change Event

**Files:**
- Create: `WatermarkClient.PolicyCacheV1.cs`
- Modify: `WatermarkService.cs`, `tests/WatchV1ClientTests.cs`, `build_all.bat`

**Interfaces:**
- Consumes: Task 1 tuple、Task 7 identity。
- Produces: `IWatchV1PolicyCacheStore`, `WatchV1CacheWriter.WriteReady/WriteIdentityPending/WriteRevoked`, `WatchV1CacheReader.ReadVerified`, `WatchV1PolicyEvent`。

- [ ] **Step 1: 写 wire、回滚和旧消费者失败测试**

加入 `Cache_ReadyRoundTripsLfAndTuple`、`Cache_FirstV1EmptyTupleRebaselinesLegacyRevision`、`Cache_IdentityPendingContainsNoPreviousUserKv`、`Cache_RevokedUsesSafeBaseline`、`Cache_EqualLowerAndMismatchedRevisionRules`、`Cache_TamperedHmacIsIgnored`、`Cache_EventLossRecoveredByTwoSecondPoll`。测试 `wm_outline_color_rgb=` 和 Unicode 字体的旧 KV 解析兼容性；rebaseline 用例必须让 legacy rev 与迁移 R 数值相同，仍接受首个 SHA-256 200。

```csharp
Expect(!pendingKv.Contains(previousUserSecretSetting));
Expect(pendingKv.Contains("screenshot_policy=block\n"));
Expect(pendingKv.Contains("policy_rev=0\n"));
Expect(!pendingWire.Contains("\r"));
Expect(LastLineMatches(pendingWire, "^#hmac=[0-9a-f]{64}$"));
Expect(VerifyHmacAndLf(pendingWire));
```

- [ ] **Step 2: 运行 RED**

Run: `CLIENT_TEST PolicyCache`。
Expected: 现有 CRLF/增量 KV/缺少 SafeBaseline 或高水位规则导致失败。

- [ ] **Step 3: 实现原子缓存和本机事件**

完整 UTF-8 文本固定 LF，本地 HMAC 独立于网络 secret；原子写 ready/pending/revoked、cacheSeq 和 watchHighWaterRev。创建 `Global\NetGuardPolicyCacheChanged` 受限 DACL，消费者只等待并重新验签，204/重复写不增加 cacheSeq。

- [ ] **Step 4: 运行 GREEN 与 ACL/旧解析器回归**

Run: `CLIENT_TEST PolicyCache`、`CLIENT_TEST All`、`RENDER_TEST`；真实 SYSTEM/普通用户 ACL 检查标为现场步骤，不用测试绕过生产 ACL。
Expected: pending/revoked 不泄漏上一用户字段，篡改失败关闭，旧字段保持可读。

- [ ] **Step 5: 提交**

提交 `feat: distribute Watch policies through signed local cache`。

---

### Task 9: .NET 3.5 APM Transport, Correlation, and Trusted Time

**Files:**
- Modify: `WatermarkService.WatchV1.cs`, `WatchV1Protocol.cs`, `tests/WatchV1ClientTests.cs`, `tests/run_watch_v1_client_tests.cmd`

**Interfaces:**
- Consumes: Tasks 1、7、8 协议、身份和 cache。
- Produces: `IWatchV1Transport`, `WatchV1ApmTransport`, `IWatchV1MonotonicClock`, `WatchV1Correlation`, `WatchV1TimeRecovery`, `WatchV1ResponseValidator`。

- [ ] **Step 1: 写脚本化 APM 与签名时间失败测试**

加入 `Transport_Late200204409CannotChangeCurrentRequest`、`Transport_NonceAndRequestIdAreFreshPerAttempt`、`Transport_OnlyCurrentSignedClockSkewCanSupplyTime`、`Transport_ThreeSamplesUseMedianAndRejectRollback`、`Transport_AbortInvalidatesCallbacks`。脚本化完成顺序覆盖旧 409 在新 200 后到达、wall clock 回退和错误 body hash。

```csharp
Complete(oldRequest, Signed409("watch_replaced"));
Complete(newRequest, Signed200(finalTuple));
Expect(!oldCompletion.IsCurrent);
Expect(newCompletion.IsCurrent);
Expect(activeRequestId == newRequest.Id);
```

- [ ] **Step 2: 运行 RED**

Run: `CLIENT_TEST Transport`。
Expected: 阻塞 GetResponse、关联缺失或不可信时间被采用。

- [ ] **Step 3: 实现 APM transport 与响应验证**

使用 BeginGetRequestStream/BeginGetResponse/End/Abort，HTTP 总超时为 `timeoutMs + 7000 ms`。验证 requestId/nonce/clientWatchId/identityGeneration、签名、body hash、schema 和 effectiveHash；只从当前请求的签名 200/204/clock_skew 采信时间，三个样本至少间隔 1 秒且 15 秒内完成，取 offset 中位数并持久化高水位。

- [ ] **Step 4: 运行 GREEN 与回调风暴**

Run: `CLIENT_TEST Transport`；该 suite 重复 10000 次乱序完成/abort。
Expected: 只有当前 requestId 能改变状态，无回调死锁、时间回退或重复网络操作。

- [ ] **Step 5: 提交**

提交 `feat: add correlated asynchronous Watch client transport`。

---

### Task 10: Service Watch Supervisor and Bounded Version Fallback

**Files:**
- Modify: `WatermarkService.WatchV1.cs`, `WatermarkService.cs`, `tests/WatchV1ClientTests.cs`

**Interfaces:**
- Consumes: Tasks 7～9 身份、缓存、transport。
- Produces: `WatchV1Supervisor` 及 `Starting/Watching/IdentityPending/VersionFallback/Legacy/Revoked/Stopped`，`Start/Stop/OnIdentityChanged/OnCompletion`。

- [ ] **Step 1: 写状态机与调度失败测试**

加入 `Supervisor_SinglePolicyOperationInFlight`、`Supervisor_IdentityPendingWritesBaselineBeforeRequest`、`Supervisor_204ReconnectJitterIs200To1000Ms`、`Supervisor_HealthyVersionPollsWithin2To5Seconds`、`Supervisor_FailuresShareBoundedBackoff`、`Supervisor_429HonorsSignedRetryAfter`、`Supervisor_TenthCredentialFailureMarksNeedsProvisioning`、`Supervisor_WatchRecoveryRequiresThreeValidResponses`、`Supervisor_Unsigned404CannotDowngradeEstablishedV1`。手推单调时钟和固定随机序列。

```csharp
Expect(identityWriteSequence.Before(firstNewIdentityRequest));
Expect(healthyDelay >= 2000 && healthyDelay <= 5000);
Expect(failureDelays.SequenceEqual(new[] { 1000, 2000, 4000, 8000, 16000, 30000, 30000 }));
```

- [ ] **Step 2: 运行 RED**

Run: `CLIENT_TEST Supervisor`。
Expected: 当前 30 秒同步拉取无法满足 Watch/降级/身份顺序。

- [ ] **Step 3: 实现独立 supervisor**

从 MaintenanceLoop 移出 v1 策略等待，任意时刻最多一个策略操作。实现三次失败进降级、健康 version→认证 full-policy、429/共享退避、60～90 秒 Watch 探测和连续三次有效响应恢复；legacy 只在首次 allowLegacy 或明确旧模式进入，有效 revoked 后停止请求。

Task 9 transport 完成契约（fix round 1 明确，supervisor 不得按 IsCurrent 字面丢弃）：Kind==Timeout 与 Kind==Aborted 是 supervisor 必须处理的终局（共享退避、下一 attempt、停机记账），与 IsCurrent 无关——总超时 timer 与显式 Abort 都会先把 attempt 标记为 aborted，其完成天然携带 IsCurrent==false 但不是 stale-drop；只有 ValidResponse/InvalidResponse/Unsigned/NetworkFailure 且 IsCurrent==false 才是 stale-drop（记录指标、不改变任何状态）。字面丢弃一切非当前完成会让 supervisor 在自己的超时上停摆。Begin 不得在同一 transport 上并发调用自身，supervisor 负责策略尝试串行；完成回调内重入 Begin 合法（回调不持 transport 锁）。

- [ ] **Step 4: 运行 GREEN 与长时间 deterministic 测试**

Run: `CLIENT_TEST Supervisor` 与 `CLIENT_TEST All`；supervisor suite 模拟 24 小时时钟及 1000 次身份/网络事件。
Expected: 无并发策略请求、无 tight loop、无旧回调改写，pending 始终保持 SafeBaseline。

- [ ] **Step 5: 提交**

提交 `feat: supervise Watch and authenticated policy fallback`。

---

### Task 11: Authenticated Heartbeat, Rebind, and Revocation Integration

**Files:**
- Modify: `WatermarkServer.cs`, `WatermarkServer.WatchV1Store.cs`, `WatermarkService.WatchV1.cs`, `tests/WatchV1ServerTests.cs`, `tests/WatchV1ClientTests.cs`
- Fix round 1 authorization (review 96f764c): additionally modify `WatchV1Protocol.cs` (the POST body factory + the shared `WatchV1ProcessIdentity`, C1/I2) and `WatermarkServer.WatchV1Registry.cs` (the per-device revoking flag, I3). Recorded here so the reviewer can verify no other file left its task's scope.

**Interfaces:**
- Consumes: Tasks 2、4、6、9、10。
- Produces: `/api/clients/heartbeat` v1、`/api/devices/rebind`、`WatchV1HeartbeatReporter`、`WatchV1RebindApproval`、server applied/converged 诊断。

- [ ] **Step 1: 写 heartbeat fencing 与 rebind 失败测试**

加入 `Heartbeat_AppliedFieldsMapExactlyToEffectiveTuple`、`Heartbeat_InitialReadyHeartbeatWithin2Seconds`、`Heartbeat_OlderGenerationCacheSeqOrUnsignedCannotOverwrite`、`Heartbeat_PendingIsOnlineButNotConverged`、`Rebind_RequiresHigherGenerationAndOneTimeApproval`、`Rebind_UsesSocketRemoteEndpointNotSelfReportedIp`、`Revoke_CancelsPendingAndStopsClientPolicyRequests`。

- [ ] **Step 2: 运行 RED**

Run: `SERVER_TEST WatchV1Heartbeat` 与 `CLIENT_TEST Heartbeat`。
Expected: unsigned heartbeat 仍可覆盖或 rebind 缺少审批/endpoint fencing。

- [ ] **Step 3: 实现认证心跳与受控 rebind**

Service 每设备单心跳，上报 appliedRev/appliedHash/cacheSeq/identityState/capabilities；服务端按 identityGeneration/cacheSeq fencing，Watch-capable 设备的 legacy heartbeat 隔离。rebind 需要设备 HMAC、较高 generation、完整 body hash 和一次性登记批准；固定资产/CIDR 扩张不能由普通 Watch 完成。

- [ ] **Step 4: 运行 GREEN 与吊销竞态**

Run: `SERVER_TEST WatchV1Heartbeat`、`CLIENT_TEST Heartbeat`、`SERVER_TEST WatchV1Registry`，叠加吊销/write/replacement 竞争。
Expected: online 与 converged 分离，旧报告不降低 applied 高水位，吊销后无新 200 写回。

- [ ] **Step 5: 提交**

提交 `feat: authenticate Watch heartbeat and device rebinding`。

---

### Task 12: Independent Audit Scheduling and Heartbeat Rollout Gate

**Files:**
- Modify: `WatermarkOverlay.cs`, `WatermarkServer.cs`, `WatermarkService.WatchV1.cs`, `WatchV1Protocol.cs`, `templates/netguard-server.service`, `tests/WatermarkRenderingTests.cs`, `tests/WatchV1ServerTests.cs`, `tests/WatchV1ClientTests.cs`

**Interfaces:**
- Consumes: Task 11 Service heartbeat 与现有 Overlay audit queue。
- Produces: 独立 audit queue signal/scheduler/backoff、`heartbeatV1Enabled` 签名协商、统一 `OnlineTimeoutMs(intervalMs)`。

- [ ] **Step 1: 写解耦与开关失败测试**

加入 `Audit_HeartbeatFailureDoesNotFreezeUpload`、`Audit_UploadFailureDoesNotBlockHeartbeat`、`Heartbeat_FieldOmittedUntilFeatureEnabled`、`Heartbeat_EnabledUsesSignedMetadataAckWithInterval`、`Heartbeat_MissingAfterNegotiationRetainsInterval`、`Heartbeat_OnlineTimeoutIsConsistentForListAndSummary`。

```csharp
Expect(auditFlushCount > 0);
Expect(heartbeatFailureCount > 0);
SetHeartbeatV1Enabled(false);
Expect(!watch200.Contains("heartbeatIntervalMs"));
Expect(OnlineTimeoutMs(60000) == 198000);
```

- [ ] **Step 2: 运行 RED**

Run: `RENDER_TEST`、`SERVER_TEST WatchV1Heartbeat`、`CLIENT_TEST Heartbeat`。
Expected: 心跳失败阻止 audit flush 或字段提前出现。

- [ ] **Step 3: 实现独立审计与分阶段心跳**

审计队列非空最多 5 秒触发，批量阈值可立即触发，失败 5～300 秒独立退避；心跳成功不再隐式 flush。开关关闭时认证 heartbeat 继续签名 204 空响应且 Watch 200 省略 `heartbeatIntervalMs`；开关开启且配置合法时，Watch 200 可携带该可选字段，认证 heartbeat 使用仅含协议元数据的签名 200 ack 携带 `heartbeatIntervalMs`，不得返回业务策略。客户端按 heartbeat 路径专用 schema 验证 ack，默认 60000 ms、允许 15000～120000 ms、±10% 抖动；非法/缺失值按 spec 保留旧值，曾协商后字段缺失不回到 legacy。list/summary/fleet 共用 online timeout helper。

- [ ] **Step 4: 运行 GREEN 与旧心跳回归**

Run: `SERVER_TEST All`、`CLIENT_TEST All`、`RENDER_TEST`，并按 Task 6 的隔离启动步骤运行 legacy heartbeat smoke。
Expected: 开关关闭时旧 4.5～6 秒行为不变，审计/心跳故障互不冻结。

- [ ] **Step 5: 提交**

提交 `feat: decouple audit uploads and gate Watch heartbeat intervals`。

---

### Task 13: Guard/Overlay Local Consumers and Full-Bundle Mode

**Files:**
- Create: `tests/WatchV1GuardTests.cs`
- Create: `tests/run_watch_v1_guard_tests.cmd`
- Modify: `WatermarkGuard.cs`, `WatermarkOverlay.cs`, `WatermarkService.cs`, `WatermarkClient.PolicyCacheV1.cs`, `tests/WatermarkRenderingTests.cs`, `build_all.bat`

**Interfaces:**
- Consumes: Task 8 verified cache/event、Task 10 supervisor 模式。
- Produces: `WatchV1BundleMode`（默认 Legacy）、Guard/Overlay 本地 cacheSeq/identity/state 应用入口；Watch 模式下 Guard 不启动 HTTP policy loop，Overlay 不以心跳应用策略。

- [ ] **Step 1: 写消费者和模式失败测试**

为 guard runner 实现与 Command Contract 相同的 suite 过滤和零匹配退出码 2，再加入 `Guard_WatchModeNeverStartsIndependentPolicyHttp`、`Guard_LocalEventAppliesLatestVerifiedCache`、`Overlay_HeartbeatCannotOverwriteWatchCache`、`Overlay_NonActiveSessionUsesSafeBaseline`、`Bundle_PartialOrUserModeKeepsLegacyChannels`、`Bundle_CacheEventLossRecoversWithinTwoSeconds`、`Bundle_SharesOneProcessIdentityAcrossPolicyHeartbeatAndAudit`。

- [ ] **Step 2: 运行 RED**

Run: `GUARD_TEST Bundle` 与 `RENDER_TEST`。
Expected: Guard 120 秒 HTTP 优先权或 Overlay 心跳策略覆盖本地 cache。

- [ ] **Step 3: 接入完整 bundle 门控**

只有 Service/Guard/Overlay 版本与 capability 同时满足才启用 Watch 模式；新路径默认休眠。Watch 模式下 Guard/Overlay 重新读取完整 cache、验签并比较 cacheSeq，Overlay 封送 UI 线程重绘，Guard 立即执行截图策略；局部混合和无 Service 用户模式保留旧通道。

Task 11 fix round 1 追加门槛（进程身份，评审 N1）——生产 bundle 接线时必须创建**恰好一份** `WatchV1ProcessIdentity` 并把它穿过 supervisor、heartbeat reporter 与后续 audit 的**生产 transport 工厂**（`WatermarkService.cs` 的 `WatchV1ServiceTransportFactory` 等）：整个 Service 进程一个 clientWatchId、一条全局递增 requestSeq（`requestId/nonce` 仍每次独立），supervisor 与 heartbeat 各自保持独立单在途、互不 abort——否则服务端单设备 owner fencing 会把独立心跳当成外来的第二个 owner 409 掉。`Bundle_SharesOneProcessIdentityAcrossPolicyHeartbeatAndAudit` 必须驱动**生产工厂**（真实构造路径）断言三个通道共享同一 `clientWatchId`、requestSeq 全局唯一递增、任一通道 Begin/abort 不影响其他通道的在途请求——不得只断言测试 fixture 的 `Fx.Process` 共享。

- [ ] **Step 4: 运行 GREEN 与渲染回归**

Run: `GUARD_TEST All`、`CLIENT_TEST All`、`RENDER_TEST`、四个 .NET 3.5 产品编译。
Expected: Watch 模式无独立策略 HTTP，legacy 模式行为不变，R 43 项及新增测试全部通过。

- [ ] **Step 5: 提交**

提交 `feat: consume Watch policy through local signed cache`。

---

### Task 14: Provisioning, Mixed-Version Rollout, and Operations Views

**Files:**
- Modify: `install.cmd`, `WatermarkService.WatchV1.cs`, `WatermarkServer.cs`, `WatermarkServer.WatchV1Store.cs`, `WatchV1Protocol.cs`, `WatermarkClient.PolicyCacheV1.cs`, `WatermarkGuard.cs`, `WatermarkOverlay.cs`, `console/index.html`, `templates/netguard-server.service`, `tests/WatchV1ServerTests.cs`, `tests/WatchV1ClientTests.cs`, `tests/WatchV1GuardTests.cs`, `tests/ConsolePolicyPreviewTests.js`, `tests/server_smoke.sh`, `docs/superpowers/specs/2026-11-11-realtime-policy-watch-design.md`
  （Task 13 复审追加：实际 wire 元数据/消费校验归 Task 14——`WatermarkClient.PolicyCacheV1.cs` 的签名缓存 wire 行、`WatermarkGuard.cs`/`WatermarkOverlay.cs` 的消费者身份比较、spec 8.3 的明文身份字段与 spec 文档本身；`tests/WatchV1GuardTests.cs` 承载 Bundle 套件新测试）

**Interfaces:**
- Consumes: Tasks 1～13 全部功能开关、tuple 和指标。
- Produces: 独立设备 provisioning/re-registration、`allowLegacy`、v1 admission 默认关闭、`/api/version.features`（声明 `policyWatchV1/policyVersionV1/effectiveHashSha256`）、管理员专用 `/api/watch/status` 和低基数运维指标；控制台只读展示 effective tuple/Watch/fallback/identity-pending/replay 状态。

- [ ] **Step 1: 写兼容矩阵与 provisioning 失败测试**

加入 `Rollout_FourServerClientCombinationsMatchGuarantees`、`Rollout_PartialBundleDoesNotClaimSingleCache`、`Rollout_VersionFeaturesDeclareExactV1Capabilities`、`Rollout_Unsigned404OnlyFallsBackDuringInitialAllowLegacy`、`Rollout_HeartbeatFieldIsPerDeviceNotGlobal`、`Rollout_V1OnlyDeviceAppearsInListSummaryAndGroups`、`Rollout_RequiresIdentityWireCapableConsumersBeforeEnable`、`Heartbeat_Pending204DoesNotRequireAppliedTuple`、`Heartbeat_ReportedIntervalIsClampedBeforeOnlineTimeout`、`Provisioning_DoesNotEmbedDeviceSecretInPublicPackage`、`Provisioning_CredentialsStayInHardenedSubkeyNotRootKey`、`Provisioning_ReRegistrationRestoresLostGenerationSafely`、`Console_DisplaysEffectiveTupleWithoutDispatchingPolicyChanges`。Task 13 复审追加（`tests/WatchV1GuardTests.cs` Bundle 套件与 `tests/WatchV1ClientTests.cs`）：`Bundle_IdentityMismatchUsesSafeBaseline`、`Rollout_EnableRestartsWholeBundle`、`Rollout_DowngradeInvalidatesConsumerMarkers`。`Provisioning_CredentialsStayInHardenedSubkeyNotRootKey` 必须锁定：设备凭证只读自专用子键 `HKLM\SOFTWARE\NetGuard\WatchV1Credentials`（`WatchV1CredentialProvider.CredentialSubKeyName`），值名精确为 `WatchDeviceId`/`WatchKeyId`/`WatchDeviceSecret`，缺子键/缺值/部分值一律 TryRead 返回 null（NeedsProvisioning），且不得写根键 `HKLM\SOFTWARE\NetGuard` 下任何凭证值；根键的 `WatchV1Identity` 身份记录不受影响。

- [ ] **Step 2: 运行 RED**

Run: `SERVER_TEST WatchV1Rollout`、`CLIENT_TEST Rollout`、`CONSOLE_TEST`。
Expected: 缺少安全配发、混合模式误用或控制台尚无只读状态。

- [ ] **Step 3: 实现配发和分阶段开关**

设备 secret 至少 256 bit。Task 14 必须创建专用子键 `HKLM\SOFTWARE\NetGuard\WatchV1Credentials` 并把该子键 ACL 设为仅 SYSTEM/Administrators 可读写（普通用户不可读——不得硬化根键 `HKLM\SOFTWARE\NetGuard`，Guard/Overlay 普通用户仍需读取 PolicyCache），向该子键写入精确值名 `WatchDeviceId`/`WatchKeyId`/`WatchDeviceSecret`（hex REG_SZ ≥ 32 字节）；`WatchV1CredentialProvider`（Task 7）只从该子键只读这些精确值名，永不创建/写入默认 secret。非 secret 的 `WatchV1Identity` 身份记录仍存根键。公共 ConfigBaked/安装包不含设备 secret。实现 `/api/version.features` 的精确能力声明、re-registration 审批、每设备 Legacy 回退且 revision 不回降；已建立 v1 信任后，无签名 404/401 或伪造能力缺失不得降级。`/api/watch/status` 只接受管理员认证，设备 HMAC 不得读取全网状态。补齐 pending/oldest age/scheduler lag、publish/fallback/replay/heartbeat/audit 和资源指标，metrics label 不含 deviceId/username。控制台只读展示 tuple/状态，按钮不得触发未保存策略 mutation。systemd 停止时限覆盖停止 admission＋有界关闭，不把 LimitNOFILE 当容量证据。Task 13 复审追加（C1/I2 硬门槛）：签名缓存 writer 的 ready/identity-pending/revoked 三态都必须携带 HMAC 覆盖的明文 `watch_username`/`watch_session_id`（固定位于 `watch_identity_generation` 之后、`watch_cache_seq` 之前；spec 8.3）；消费者按本机规范化的 Environment.UserName+SessionId 与之比较，字段缺失或不匹配一律 SafeBaseline，绝不能因 Service 停机让 B 会话应用 A 的 ready KV；旧 Guard/Overlay 解析器忽略 `watch_` 行保持兼容，新 reader 串行格式严格顺序验签。启用 WatchV1BundleEnabled 必须整组重启 Service/Guard/Overlay（避免新旧双通道并存）；降级必须使 capability markers 失效并回到 Legacy（旧通道完整保留）。

Task 11 fix round 1 追加门槛（`/api/devices/rebind` 一次性登记批准）——Task 14 必须把内存审批台账（`WatchV1RebindApprovals`）换成 durable ledger 并处理三类毛刺，未完成前不得声明 re-registration 安全：1) **TTL 时钟**——批准的 `ExpiresAtUnixMs` 必须用与 Task 2 replay admission 相同的持久化可信时钟口径签发与判定，服务器重启后过窗批准必须已经过期，不得依赖进程内 wall clock 差；2) **上限驱逐**——当前内存台账每设备至多 8 条未消耗批准且 `RemoveAt(0)` 静默驱逐最旧者，durable 版本必须改为可观测的拒绝或显式管理员驱逐记录，静默驱逐不得继续；3) **mutate 失败烧批准**——一次性 `TryConsume` 在消耗（标记 consumed）之后、rebind mutation（发布器 R 分配）之前失败时，批准已被烧掉但绑定未变：durable 版本必须把消耗与 mutation 提交绑定为同一原子边界（先 mutation 后原子消耗），或对失败路径显式归还/告警，不得静默烧批准。另外重启后整个 ledger 消失当前是 fail-closed（所有 rebind 被拒直至重新签发）——durable 化时这是可接受的保守方向，但 Task 14 必须在文档与运维视图中把它说清楚。

Task 12 复审追加的 provisioned-fleet 上线硬门槛（全部必须在配发/canary 前通过，不能仅作备注）：1) **204 分路径**——`tuple_204` 的 applied-tuple 相等规则只适用于 `/api/policy/watch`，`/api/clients/heartbeat` 的签名 204 是 ack，pending 或 applied 落后于 current 时也必须可验证通过，不得刷协议错误或 30 秒拍频；2) **按设备协商**——`heartbeatV1Enabled` 不得用服务器全局开关向 pre-Task-12 客户端的 Watch/full-policy 200 追加未知字段，必须以 per-device capability/批准决定哪些设备收到 `heartbeatIntervalMs`，支持分批 canary，默认对全部设备省略；3) **上报间隔钳制**——入库/在线窗口计算前把 `heartbeatIntervalMs` 钳到 15000～120000 ms（非法值回默认并记录），恶意 provisioned 客户端不能获得任意长 online 窗口；4) **v1-only 行合并**——没有 legacy ClientInfo 的设备必须出现在 list/summary/groups，以只读合并视图或明确的 v1 命名空间写入实现，但 v1 绝不能改写 legacy `appliedRev/appliedHash/policySynced`，且不得以只含 legacy 子集的计数冒充 fleet 完整计数。上述四项均需真实测试，provisioned fleet 在开关关状态上线前不得跳过。

Task 13 复审追加的上线硬门槛（C1/I2，任何真实 fleet 写入 `WatchV1BundleEnabled` 前全部必须落地，不能只写备注）：1) **明文身份元数据**——签名缓存 wire 增加 HMAC 覆盖的明文 `watch_username`/`watch_session_id`（spec 8.3，位于 identity_generation 之后、cacheSeq 之前），writer 三态都携带；消费者用本机规范化 Environment.UserName+SessionId 比较，缺失或不匹配一律 SafeBaseline，Service 停机也不能让 B 会话应用 A 的 ready KV；`watch_identity_hash` 仍覆盖完整身份/endpoint，消费者不重建 remoteEndpointIp；2) **整组重启**——启用必须整组重启 Service/Guard/Overlay，避免新旧双通道并存（启用后运行中的旧 Guard/Overlay 保持 Legacy 至下次进程启动）；3) **降级使 markers 失效**——降级必须删除/失效 capability markers 并确认三组件回到 Legacy 旧通道。三项均需真实测试（`Bundle_IdentityMismatchUsesSafeBaseline`、`Rollout_EnableRestartsWholeBundle`、`Rollout_DowngradeInvalidatesConsumerMarkers`）。

Task 13 复审追加的 wire 能力门槛：`WatchV1ConsumerCapability.BundleProtocol` 必须随明文身份 wire 升级而提升（新格式为 2），Service gate 只有在 Guard 与 Overlay 的 markers 都明确支持该格式后才可通过；不得让 Task-13 旧消费者在严格 reader 无法解析新 wire 时冻结于启动快照。启用顺序必须是先升级三组件、确认 protocol-2 markers、整组重启并验证身份消费，再允许写入 v1 wire；旧 protocol-1 markers 保持 Legacy。新增 `Rollout_RequiresIdentityWireCapableConsumersBeforeEnable` 真实测试覆盖旧 marker 拒绝与新 marker 接受。

- [ ] **Step 4: 运行 GREEN、控制台和旧二进制验证**

Run: `SERVER_TEST All`、`CLIENT_TEST All`、`GUARD_TEST All`、`RENDER_TEST`、`CONSOLE_TEST`，按 Task 6 的隔离启动步骤运行 legacy smoke；用 hash 标识的归档旧 Guard/Overlay 做扩展 HKLM/new-server 兼容实测。
Expected: 四种新旧组合符合保证边界，旧二进制不崩溃并忽略新键，控制台无无关 dispatch。

- [ ] **Step 5: 提交**

提交 `feat: add safe Watch provisioning and rollout controls`。

---

### Task 15: End-to-End Fault Matrix and Target-Hardware Acceptance

**Files:**
- Create: `tests/ng_watch_load.py`
- Modify: `tests/server_smoke.sh`, `docs/superpowers/specs/2026-11-11-realtime-policy-watch-design.md`, `docs/superpowers/plans/2026-11-12-realtime-policy-watch.md`

**Interfaces:**
- Consumes: 全部 v1 端点、独立 provisioning、真实 durable replay 和部署产物。
- Produces: 可重复真实 HTTP 压测、故障/重启矩阵、目标麒麟容量报告和现场签署记录；本地 fake 结果只作预检。

- [x] **Step 1: 写压测输入校验与小型真实 HTTP 预检**

加入 `Load_UsesIndependentDeviceCredentialsAndFreshNonces`、`Load_ReconnectTimingStartsAfterAdmissionRecovers`、`Load_FallbackTriggersAuthenticatedFullPolicy`、`Load_ReportsThreadsMemoryFdAndFinalTuple`。先在本地以 50～500 设备验证脚本和指标完整性，不声称 5000 容量通过。

- [x] **Step 2: 运行预检 RED**

Run: `py tests/ng_watch_load.py --mode watch --devices 50 --duration 60 --output <isolated-report>`（Windows 本地预检）；Kylin 使用同一脚本的 `python3` 调用。
Expected: 当前服务端未启用 v1 或报告缺少 final tuple/资源字段，预检失败并明确指出未满足项；连接失败不得写成容量通过。

- [x] **Step 3: 实现真实 HTTP 压测与故障矩阵**

支持 watch/version-fallback、5000 pending、6001st、同步 204、abort/network/server kill、更新/身份/删除/部门风暴、持久化重启和全版本降级。采集 pending、scheduler lag、线程/ThreadPool、GC/private bytes、fd/socket、CPU、延迟、replay flush 和最终 applied tuple；不得采集屏幕像素或 secret。

- [ ] **Step 4: 执行目标麒麟发布前验收**

在 Kylin V10 ARM64、相同 self-contained .NET 8 发布模式和生产等效网络执行：两轮各 2 小时 5000 Watch、2 小时 5000 全版本降级、restart/cancel/auth 风暴及 durable replay，`LimitNOFILE=65536` 只作为测试环境上限。门槛：p95≤1 秒/p99≤2 秒；204 p99≤timeout+500 ms；99.9% 5 秒/全部 30 秒收敛；健康恢复后 60 秒重连；500→5000 线程增量≤32；private bytes 增量≤512 MiB 且跨轮无增长；fd 峰值≤32768；6001st 429；全版本降级实测 1000～2500 version 请求/秒；240 秒内退出降级；零 double-write、double-close 和 pending 泄漏。记录真实输出，任何失败阻止 canary。

Task 4 评审裁定（fix round 1）追加的必测场景——5000 台首次认证注册冷启动：空发布器状态（无既有 manifest 绑定）上 5000 台设备依序完成首次认证 re-registration，实测 publisher 总状态写入字节数、每设备发布 fsync 次数与单次 fsync 时延分布、`_configLock` 最长持有时间、全部设备 effective tuple 收敛时间与最终 generation 数。既有 2 小时稳态压测不能替代或覆盖该场景。任何一项超限（写入量/时延/锁持有不可接受或收敛不完整）即触发 publisher 首注册批处理/增量状态文件设计返工，返工落地并复测通过前禁止 canary。

- [ ] **Step 5: 执行 Windows/部署现场矩阵并记录结论**

完成 Win7 无 .NET 4、XP SP3+.NET 3.5 SP1、SYSTEM HKLM ACL、普通用户写拒绝、旧二进制、RDP/session、吊销和 XP TLS 独立验证。XP WDA-block 不得误报支持；只有实际通过的矩阵才在 spec/plan 标记完成。Task 14 凭证子键现场验证：普通用户读取 `HKLM\SOFTWARE\NetGuard\WatchV1Credentials\WatchDeviceSecret` 必须失败（该子键 ACL 仅 SYSTEM/Administrators 可读写、普通用户不可读），SYSTEM/Administrators 可读写；根键 `WatchV1Identity` 身份记录普通用户保持只读，Guard/Overlay 对根键 PolicyCache 的普通用户读取不受影响。

Task 14 fix round 1 追加的现场硬门槛（不得以 fake/源码扫描替代；未实测不得勾选）：

- **实机各执行一次 `install.cmd /provision-watch` 与 `/downgrade-watch`**：目标 Windows 现场按脚本流程完整跑通一次配发（secret 校验 → 子键创建 + regini ACL 硬化 → secret 写入 → 双 protocol-2 marker 确认 → 置 `WatchV1BundleEnabled` → 整组重启）与一次降级（清开关 → 删除双 marker → 整组重启回 Legacy），记录退出码、`/api/watch/status` 与三组件通道证据；regini 失败与非法 secret 必须以退出码 13 fail-closed（不写 secret、不置开关、不重启）。
- **管理员受限 endpoint/CIDR 现场验证（Task 14 final fix wave）**：通过 `POST /api/watch/endpoint-rules` 为一台实机配置受限 CIDR（管理员会话），实测该设备 DHCP/NAT 换到 CIDR 内地址后 Watch/heartbeat 直接 rebind 且不消耗一次性批准；换到 CIDR 外地址仍 403 并走一次性批准；规则持久化跨服务重启保持。
- **旧 server + 完整新 bundle 的生产回退路径**：当前生产 `AllowLegacyInitial=false`（Task 14 维持默认关闭），服务端回滚到 pre-Watch 版本前必须先执行 `/downgrade-watch`；若未来开放受控 allowLegacy 首次迁移，必须另有独立管理员开关与验收流程，不得只存在于测试 fixture。
- **旧二进制实机兼容运行**：Task 14 已用 hash 标识归档旧 Guard/Overlay（sha1 8bb76529…/a0fbc6bb…），但受本任务禁止写 HKLM 约束未做 protocol-2 wire 的物理运行；本步在受控机器写入 protocol-2 wire 实测旧二进制忽略新 `watch_username`/`watch_session_id` 行、验签并只应用业务 KV，不崩溃。

- [x] **Step 6: 全量回归与提交验收证据**

Run: `SERVER_TEST All`、`CLIENT_TEST All`、`GUARD_TEST All`、`RENDER_TEST`、`CONSOLE_TEST`、四个 .NET 3.5 编译、按 Task 6 隔离启动的 legacy smoke 和 `build_server_linux.bat` 发布构建。只提交可公开的测试脚本、命令、环境描述和脱敏结论；大型原始日志/照片/报告留在受控证据位置并记录路径，不提交屏幕像素或 secret。提交 `test: validate Watch rollout and target capacity`；未实际执行的门槛保持未勾选。

---

## Execution Notes

- 任务按 1→15 顺序执行；Tasks 1～6 是服务端主链，Tasks 7～10 是客户端主链，后续任务依赖两条链的接口，不能并行修改同一文件。
- 每个任务完成后必须由未参与实现的 reviewer 同时检查 spec compliance 与 code quality；Critical/Important 未关闭不得进入下一任务。
- Tasks 1～14 的 GREEN 只代表实现/集成证据，不代表 Task 15 的目标容量、物理兼容或现场安全验收。
- canary 必须按阶段 3 的 50 台完整 bundle 执行；5%→25%→50%→100% 的扩展、heartbeatV1Enabled 和旧通道退役均需单独批准，不属于本计划自动执行范围。
- Task 7 交接（fix round 1 冻结的客户端身份契约，Task 10 supervisor 必须遵守）：`IWatchV1IdentitySource.Read()` 返回 null 表示 unresolved（瞬时 WTS 故障：枚举失败，或活动会话的 token/名称/statistics 不可读，或负 logonId）；tracker 遇 unresolved 保持上次持久化身份/generation，不 advance 不 persist，无持久化基线时只返回 NeedsProvisioning（generation 0、不落盘），不得伪造 logout。合法 empty/0/0 只能来自枚举成功且确定无活动会话。活动会话选择是确定性的：console-active 优先，否则最小 active sessionId（`WatchV1SessionSelection`）。`Advance()` 无基线按 ReadCurrent 首次基线处理（generation 1、provisioned=false）：Task 10 不得对未配发设备调用 Advance 并把 generation 1 当作 fencing 权威发送；NeedsProvisioning（身份基线缺失或凭证缺失）一律 no-watch。设备凭证只读自 `HKLM\SOFTWARE\NetGuard\WatchV1Credentials` 子键（Task 14 创建并硬化 ACL，见 Task 14 Step 1/3 要求；Task 15 现场验证普通用户读 secret 失败）。
