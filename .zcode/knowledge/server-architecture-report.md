# NetGuard 服务端基线架构报告

> 适用组件：`WatermarkServer.cs` 单文件服务端、Web 控制台、Linux .NET 8 发布与部署冒烟脚本。
>
> 基线方式：本次完整通读了 `WatermarkServer.cs` 全部 6765 行，并通读控制台、工程文件、发布脚本和冒烟脚本。所有结论均为源码静态结论；**本次没有启动服务端、没有执行 `tests/server_smoke.sh`、没有执行 `dotnet publish`，因此不对运行时行为、性能数值或构建通过状态作已验证声明。**

## 0. 组件定位与总览

**结论：这是一个单进程、双端口、无数据库的内存态管理中心。** HTTP 8888 是当前主通道，承载控制台、终端心跳、策略拉取、审计/错误上报和截图取证；TCP 8889 只保留给旧客户端接收全网策略，当前终端以心跳拉取为主（`WatermarkServer.cs:64-79`、`WatermarkServer.cs:2463-2520`、`WatermarkServer.cs:2871-2904`）。

- 同一份 C# 源码面向离线 .NET Framework 3.5 与 .NET 8/Mono；工程通过链接编译 `../WatermarkServer.cs` 和 `../ConfigBaked.cs`，不引入第三方库（`WatermarkServer.cs:1-18`、`server-dotnet/NetGuardServer.csproj:13-33`）。
- 核心运行状态——终端表、管理员会话、定向策略命中缓存、审计热缓冲、待取件任务——都在内存；JSON/JSONL 文件承担配置、历史与审计持久化（`WatermarkServer.cs:67-103`、`WatermarkServer.cs:5564-5592`）。
- 数据根目录优先取 `NG_DATA_ROOT`，否则取程序目录；运行日志是例外，单独由 `NG_LOG_DIR` 或程序目录 `logs` 等回退位置决定（`WatermarkServer.cs:105-131`、`WatermarkServer.cs:492-529`）。
- 默认监听地址是明文 HTTP，不是 HTTPS；TCP 也没有 TLS/认证帧。部署必须把这视为“受控内网协议”，不能把内网等同于已加密或已认证（`WatermarkServer.cs:1310-1318`、`WatermarkServer.cs:2198-2207`）。

---

## 1. 进程模型与线程结构

### 1.1 启动与常驻模型

**结论：主线程只负责初始化和永久休眠，实际工作由两个专用监听线程、两个专用日志写线程、ThreadPool 请求 workers 和一个 5 秒定时器共同完成。** 进程还有命名互斥体防止同机重复启动，但互斥体创建失败时会放行（`WatermarkServer.cs:149-170`）。

| 执行体 | 模型与职责 | 锚点 |
|---|---|---|
| Main 主线程 | 初始化配置、分组、定向策略、部门标签、审计存储和保留期清理；启动其他线程后每秒休眠循环 | `WatermarkServer.cs:133-223` |
| HTTP 启动线程 | 后台专用线程运行 `StartHttpServerAsync`，绑定 8888 并做网卡可达性探测 | `WatermarkServer.cs:204-208`、`WatermarkServer.cs:2183-2272` |
| HTTP accept | `BeginGetContext` 异步接收；每次回调先安排下一次 accept，再把请求交给 `ThreadPool.QueueUserWorkItem` | `WatermarkServer.cs:2403-2421` |
| HTTP 请求处理 | ThreadPool 内同步解析、读 body、写响应；不是端到端 async I/O，慢 body、失败登录延时及大文件读取会占 worker | `WatermarkServer.cs:2424-2459`、`WatermarkServer.cs:2731-2740` |
| TCP 监听线程 | 后台专用线程在 `IPAddress.Any:8889` 阻塞 accept，backlog 500 | `WatermarkServer.cs:1310-1340` |
| TCP 连接处理 | 每条旧客户端连接占用一个 ThreadPool worker 阻塞读；最多 200 条，接收超时 15 秒、发送超时 2 秒 | `WatermarkServer.cs:70-75`、`WatermarkServer.cs:1322-1339`、`WatermarkServer.cs:1348-1389` |
| 5 秒 Timer | 清理登录失败记录、按 6 小时节流执行保留清理、每 5 分钟回收 24 小时无心跳终端、按 dirty 标志批量写终端快照 | `WatermarkServer.cs:192-194`、`WatermarkServer.cs:6635-6698` |
| 服务端日志线程 | 唯一 `NgServerLogWriter`，队列最多 20000 行，批量写每日日志；满时丢最旧 | `WatermarkServer.cs:435-461`、`WatermarkServer.cs:593-634`、`WatermarkServer.cs:731-748`、`WatermarkServer.cs:953-1008` |
| 审计写线程 | 唯一后台 writer，约 200ms/批、每批最多 2000 行或约 64KB；内存队列最多 50000 行 | `WatermarkServer.cs:5566-5586`、`WatermarkServer.cs:5635-5643`、`WatermarkServer.cs:5680-5751` |

### 1.2 HTTP 绑定与降级

绑定顺序为 `http://+ :8888/` → `http://* :8888/` → 最多四块网卡的显式 IPv4 → `localhost/127.0.0.1`。最后一种情况意味着远程终端不可用，代码会发 WARN/ERROR 并逐网卡用 `/api/version` 自检；这不是 HTTPS 回退，而只是监听地址回退（`WatermarkServer.cs:2183-2271`、`WatermarkServer.cs:2314-2401`）。

### 1.3 并发边界

- 当前心跳热路径使用内存配置字节、10 秒定向/分组解析缓存和终端快照缓存；终端全量快照 TTL 为 2 秒，并可缓存 gzip（`WatermarkServer.cs:1692-1784`、`WatermarkServer.cs:1786-1885`）。
- 取证解密/上传由一个二许可信号量限制为两个并发；请求体仍有完整读入内存和 Base64/解压开销（`WatermarkServer.cs:5781`、`WatermarkServer.cs:3096-3106`、`WatermarkServer.cs:3208-3217`）。
- 普通 HTTP 请求没有应用层全局并发上限或每 IP 请求速率限制；仅登录有按源 IP 的失败封禁（`WatermarkServer.cs:1612-1660`、`WatermarkServer.cs:2403-2421`）。

---

## 2. HTTP API 完整路由表

**认证口径：**“公开”表示命中 `IsPublicEndpoint`，不要求管理员 token；“管理”表示必须提供有效的 `X-Admin-Token`，或有效的 `ng_admin` HttpOnly Cookie。统一鉴权发生在路由分发之前（`WatermarkServer.cs:2444-2461`、`WatermarkServer.cs:3590-3619`、`WatermarkServer.cs:3777-3794`）。路径在匹配前会转小写，因此路径匹配不区分大小写（`WatermarkServer.cs:2444`）。

| 方法 | 路径 | 认证 | 功能与关键行为 | 路由锚点 |
|---|---|---|---|---|
| GET / POST | `/api/clients/offline` | 公开 | 卸载通知；按 hostname 优先、源 IP 兜底，把终端置为 `uninstalled` 并立即使其失活 | `WatermarkServer.cs:2466-2487`、`WatermarkServer.cs:3894-3942` |
| GET / POST | `/api/clients/heartbeat` | 公开 | 隐式注册/心跳；body 上限 256KB，返回该终端命中的定向或全网扁平 JSON 策略 | `WatermarkServer.cs:2489-2520` |
| GET | `/api/effective` | 管理 | 按 deviceId/username/IP 预览有效策略、命中来源、rev/hash | `WatermarkServer.cs:2525-2557` |
| GET | `/api/policy/history` | 管理 | 返回当前历史文件最后最多 200 条策略变更摘要 | `WatermarkServer.cs:2559-2565`、`WatermarkServer.cs:5310-5343` |
| POST | `/api/policy/rollback` | 管理 | 按当前历史文件 1 基行号回滚全网或定向策略 | `WatermarkServer.cs:2566-2582`、`WatermarkServer.cs:5345-5381` |
| GET | `/api/policy` | 公开 | 终端拉取 KV 文本；可按 deviceId/username 和调用源 IP 命中定向策略 | `WatermarkServer.cs:2583-2600`、`WatermarkServer.cs:3700-3752` |
| POST | `/api/policy/update` | 管理 | 投影并更新全网策略、rev 自增、写历史、TCP 广播；body 上限 4MB | `WatermarkServer.cs:2602-2623` |
| 任意方法（控制台使用 GET） | `/api/policy/get` | 管理 | 返回带 policyRev/policyHash 元数据的全网扁平 JSON；路由本身未限制 HTTP 方法 | `WatermarkServer.cs:2624-2632` |
| GET | `/api/policies` | 管理 | 返回控制台保存的策略原件数组 | `WatermarkServer.cs:2633-2641` |
| DELETE | `/api/policies/{id}` | 管理 | 删除控制台原件，并同步删除同 id 定向策略 | `WatermarkServer.cs:2642-2653` |
| POST | `/api/policies` | 管理 | 保存原件并全网或定向下发；`?saveOnly=1` 只保存原件、不生效；body 上限 4MB | `WatermarkServer.cs:2654-2713` |
| POST | `/api/login` | 公开 | 管理员登录，成功返回 token 并写 HttpOnly Cookie；失败限速/延时 | `WatermarkServer.cs:2715-2753` |
| GET | `/api/admin/list` | 管理 | 列出管理员用户名，不返回盐和哈希 | `WatermarkServer.cs:2754-2766` |
| POST | `/api/admin/save` | 管理 | `add` / `del` / `change_pw` 管理本地账户 | `WatermarkServer.cs:2767-2793`、`WatermarkServer.cs:3640-3694` |
| GET | `/api/version` | 公开 | 返回 build=v3.0、特性列表与服务器时间 | `WatermarkServer.cs:2794-2802` |
| GET | `/api/targeted` | 管理 | 定向策略清单、范围数、rev、命中次数、截图模式 | `WatermarkServer.cs:2803-2810` |
| DELETE | `/api/targeted/{id}` | 管理 | 只解除定向条目，保留控制台原件 | `WatermarkServer.cs:2811-2821` |
| GET | `/api/groups` | 管理 | 返回分组定义原文、各组在线/总数/滞后统计及未分组桶 | `WatermarkServer.cs:2824-2830`、`WatermarkServer.cs:4457-4502` |
| POST | `/api/groups` | 管理 | 保存竖线行式分组定义；body 上限 1MB | `WatermarkServer.cs:2831-2843` |
| GET | `/api/clients` | 管理 | 终端全量/限量快照，`limit` 最大 5000，支持 gzip | `WatermarkServer.cs:2844-2870` |
| POST | `/api/clients/{id}/sync` | 管理 | 只返回 rev 与提示；不会实际 TCP 推送或排队命令 | `WatermarkServer.cs:2871-2904` |
| POST | `/api/clients/{id}/dept` | 管理 | 设置/清除终端部门标签，供 `dept:` 定向匹配 | `WatermarkServer.cs:2905-2949` |
| DELETE | `/api/clients/{id}` | 管理 | 按注册键、deviceId 或 `cli-real-{deviceId}` 删除终端 | `WatermarkServer.cs:2950-2960`、`WatermarkServer.cs:6700-6731` |
| GET | `/api/summary` | 管理 | 返回当前策略 rev/hash/截图模式和终端、在线、策略达标统计 | `WatermarkServer.cs:2961-2997` |
| GET | `/api/shots/fetch?device=&path=` | 管理 | 创建/覆盖某终端的取件任务，记录操作者；任务有效期 10 分钟 | `WatermarkServer.cs:3000-3023` |
| GET | `/api/shots/evidence` | 管理 | 扫描服务端已解密 PNG 和 sidecar，按 device/IP/category 过滤 | `WatermarkServer.cs:3025-3035`、`WatermarkServer.cs:6101-6150` |
| GET | `/api/shots/evidence/file?id=` | 管理 | 以内联 `image/png` 返回原图，带禁缓存与 nosniff | `WatermarkServer.cs:3036-3066` |
| GET | `/api/forensic/pending?device=` | 公开 | 终端轮询待取件路径；不消费任务，过期才删除 | `WatermarkServer.cs:3067-3094` |
| POST | `/api/forensic/upload` | 公开 | 按需取件回传：JSON Base64 .ngs，校验任务、SHA-256、解密并原子落 PNG | `WatermarkServer.cs:3095-3207` |
| POST | `/api/forensic/sync?device=&path=&sha256=` | 公开 | 自动同步：`application/octet-stream` .ngs，要求设备已在注册表，校验密文 SHA-256 | `WatermarkServer.cs:3208-3266` |
| POST | `/api/audit/events` | 公开 | 批量上报审计；body 上限 4MB，单批只保留最后 5000 个对象 | `WatermarkServer.cs:3267-3287` |
| GET | `/api/audit/events` | 管理 | 实时读内存，或按日期/终端/类型/关键字/offset 扫历史文件尾部 | `WatermarkServer.cs:3288-3320` |
| POST | `/api/client/errors` | 公开 | 客户端 health + 最多 100 条错误上报；body 上限 256KB | `WatermarkServer.cs:3324-3340`、`WatermarkServer.cs:2125-2177` |
| GET | `/api/client/errors` | 管理 | 读取进程内最近错误和今日/总数/设备数统计 | `WatermarkServer.cs:3341-3354` |
| GET | `/api/shots` | 管理 | 只查 `shot_archived`；实时模式返回缓冲及计数/密文字节汇总，历史模式走文件查询 | `WatermarkServer.cs:3355-3385` |
| GET | `/api/logs` | 管理 | 查询服务端运行日志，支持 limit/level/category/q/date/scope=ops | `WatermarkServer.cs:3386-3420` |

补充边界：

- 任意路径的 `OPTIONS` 都直接返回 200；响应虽声明允许的方法/头，但没有 `Access-Control-Allow-Origin: *`（`WatermarkServer.cs:2432-2442`）。
- 非 API 路径进入静态资源服务；控制台 HTML/JS/CSS 和图片字体是公开静态资源，真正的数据保护依赖 API token 与前端跳登录页（`WatermarkServer.cs:3421-3428`、`WatermarkServer.cs:3813-3880`、`console/index.html:3418-3429`）。
- 没有服务端 logout/revoke 路由；控制台“退出登录”只清浏览器 localStorage 并跳转（`console/index.html:1197`）。

---

## 3. TCP 8889 协议及其与 HTTP 的关系

**结论：8889 不是带命令字的二进制 RPC 协议，而是仅服务端向旧客户端发送的“UTF-8 JSON + `\n`”行协议。** 代码中没有帧长、消息类型、命令字、请求 ID、握手认证或 ACK；客户端发来的字节只是在 4096 字节缓冲区里读出后丢弃（`WatermarkServer.cs:1348-1378`）。

### 3.1 帧格式

```text
<UTF-8 编码的一个扁平策略 JSON 对象>\n
```

- 建连后立即发送 `_currentConfigJson + "\n"`；这是**不带** `policyRev/policyHash/policyUpdatedAt` 注入元数据的原始全局配置（`WatermarkServer.cs:1366-1372`）。
- 后续全网更新调用 `BroadcastPolicyToTcpClients(InjectPolicyMeta(flat))`，发送带策略元数据的全局 JSON（`WatermarkServer.cs:1392-1440`、`WatermarkServer.cs:2609-2615`）。
- 定向策略明确只通过 HTTP 心跳下发，不能经 TCP 广播给全体旧客户端（`WatermarkServer.cs:4089-4097`）。

### 3.2 生命周期与背压

- 监听所有网卡，backlog 500；最多 200 条长连接，超出立即关闭（`WatermarkServer.cs:1310-1339`）。
- 广播在一个 ThreadPool worker 内对连接快照逐条同步写入；单连接发送超时 2 秒，因此最坏情况下会串行等待多个慢连接，并非无阻塞广播（`WatermarkServer.cs:1392-1425`）。
- 断线连接从注册表移除并关闭；读循环结束也会移除并减少连接计数（`WatermarkServer.cs:1381-1389`、`WatermarkServer.cs:1427-1438`）。

### 3.3 与 HTTP 8888 的分工

| 通道 | 当前职责 |
|---|---|
| HTTP 8888 | 注册/心跳、全网和定向策略拉取、审计与错误上报、自动截图同步、取件任务轮询与回传、控制台和全部管理操作（`WatermarkServer.cs:2463-3425`）。 |
| TCP 8889 | 仅旧客户端的全网策略即时通知；新客户端不依赖它，`/api/clients/{id}/sync` 也明确说明终端每 4.5～6 秒心跳自动取新策略（`WatermarkServer.cs:70-74`、`WatermarkServer.cs:2871-2904`）。 |

---

## 4. 认证、密码与会话

### 4.1 账户和密码存储

**结论：账户存 `admins.json` JSON 数组，每项为 `user/salt/hash`；hash 是单次 `SHA256(UTF8(salt + ":" + password))`，不是 PBKDF2、bcrypt 或 Argon2。** 盐为 8 字节随机数并以 16 个十六进制字符保存（`WatermarkServer.cs:3454-3487`、`WatermarkServer.cs:3499-3508`、`WatermarkServer.cs:3541-3559`）。

- 首次运行创建 `admin / Admin@8888` 并记录醒目告警；新增和修改密码只要求至少 6 位（`WatermarkServer.cs:3489-3528`、`WatermarkServer.cs:3644-3677`）。
- 如果账户文件已存在但解析为空/损坏，会保留原文件，同时在内存启用同一默认紧急管理员；这意味着损坏不会导致拒绝服务，但会形成已知口令入口（`WatermarkServer.cs:3529-3538`）。
- 用户名校验拒绝引号、反斜杠和换行，避免直接拼接 JSON 时破坏账户文件（`WatermarkServer.cs:3661-3675`）。

### 4.2 登录、token 与 Cookie

- 登录成功 token 由两个 GUID 的部分拼接为 48 个十六进制字符；会话只存内存，初始有效期 12 小时（`WatermarkServer.cs:3563-3587`）。
- 每次有效管理请求都会把到期时间顺延 12 小时，属于滑动会话；重启后所有会话失效（`WatermarkServer.cs:3605-3619`）。
- 浏览器同时得到 `ng_admin=<token>; Path=/; HttpOnly` Cookie，并把 token/user 写入 localStorage；XHR 主要使用 `X-Admin-Token`，下载直链可依赖 Cookie（`WatermarkServer.cs:2742-2751`、`WatermarkServer.cs:3590-3603`、`console/login.html:179-208`、`console/index.html:1141-1146`）。
- Cookie 没有 `Secure` 或显式 `SameSite` 属性；也没有 CSP 来降低 localStorage token 被脚本读取后的影响（`WatermarkServer.cs:2746-2748`、`WatermarkServer.cs:2432-2436`）。

### 4.3 防暴力破解

- 同一 `RemoteEndPoint` 源 IP 在 5 分钟窗口内失败达到 5 次后封禁 5 分钟，返回 429；成功登录清除该 IP 的失败记录（`WatermarkServer.cs:1612-1660`、`WatermarkServer.cs:2715-2745`）。
- 每次普通失败还在请求 worker 上 `Sleep(600ms)`；过期失败记录由 5 秒定时器清理（`WatermarkServer.cs:2731-2736`、`WatermarkServer.cs:6635-6640`）。
- 这是按源 IP 的内存态限制，不是按账户限制；NAT 后用户共享封禁状态，分散源 IP 又可绕过单 IP 阈值（`WatermarkServer.cs:2444-2446`、`WatermarkServer.cs:1619-1659`）。

### 4.4 管理员操作

所有管理员等价，没有角色/只读权限。删除账户要求至少保留一个，并试图禁止删除当前账户；改密/新增/删除后只保存账户文件，没有撤销既有会话（`WatermarkServer.cs:3639-3694`）。删除当前账户的保护存在实现缺陷，详见第 13 节 R4。

---

## 5. 权限加固、传输与响应头

### 5.1 截图原图目录 ACL/chmod

**结论：`evidence/` 是少数做了显式文件系统加固的数据目录，而且权限失败会拒绝证据读写，而不是降级公开。** `EvidencePath()` 在权限未成功收紧时抛出 `UnauthorizedAccessException`（`WatermarkServer.cs:5791-5798`）。

| 平台 | 目录与文件处理 | 锚点 |
|---|---|---|
| Windows | 禁止继承并清显式规则，只授予 LocalSystem 和 BuiltinAdministrators FullControl；目录/已有文件属主设为 Administrators；已有文件也逐个收紧 ACL | `WatermarkServer.cs:5800-5850` |
| Unix/macOS | 对目录执行 `chmod 0700`，对已有非临时文件执行 `chmod 0600`；任一 chmod 失败即拒绝证据读写 | `WatermarkServer.cs:5851-5878` |
| 临时文件 | 首次权限处理时清已有 `.tmp`；原子写每个唯一临时文件也在 finally 中尝试删除 | `WatermarkServer.cs:5845-5848`、`WatermarkServer.cs:5861-5867`、`WatermarkServer.cs:5918-5959` |

注意：权限只在首次成功时设置并用 `_evidencePermissionsApplied` 短路；新建 PNG/sidecar 没有逐个再次 chmod，Unix 下主要依赖 0700 父目录隔离和进程 umask（`WatermarkServer.cs:5800-5805`、`WatermarkServer.cs:5918-5996`）。

### 5.2 静态资源隔离

- 只允许 html/css/js/图片/字体白名单扩展，明确不开放 `.json/.jsonl/.txt/.log/.exe/.ngs/.bak`；`evidence/` 与 `logs/` 被显式拒绝（`WatermarkServer.cs:3796-3807`、`WatermarkServer.cs:3825-3831`）。
- 只允许程序 `BaseDirectory` 下的规范路径，拒绝 rooted path 和越出根目录路径；未知资源 404（`WatermarkServer.cs:3813-3847`）。

### 5.3 安全响应头与 TLS 现状

| 范围 | 已有处理 | 缺口 |
|---|---|---|
| 证据 PNG | `Cache-Control: no-store, no-cache, must-revalidate`、`Pragma: no-cache`、`X-Content-Type-Options: nosniff`，inline 展示 | 仅该接口显式带 nosniff（`WatermarkServer.cs:3042-3056`）。 |
| 静态 HTML/JS/CSS 等 | no-store/no-cache、Pragma、Expires=-1，防止旧控制台缓存 | 没有统一 nosniff、CSP、X-Frame-Options、Referrer-Policy（`WatermarkServer.cs:3843-3877`）。 |
| 一般 JSON API | 设置 Content-Type 和长度，管理失败返回 401 | 没有统一 no-store/nosniff；敏感 JSON 是否缓存主要依赖浏览器默认行为（`WatermarkServer.cs:2424-2459`）。 |
| 传输 | 仅 `http://` listener 和原始 TCP | **没有 HTTPS/TLS，也没有客户端证书或终端身份认证**（`WatermarkServer.cs:2198-2207`、`WatermarkServer.cs:1310-1318`）。 |

### 5.4 输入与资源上限

已有 body 上限：心跳 256KB、登录/卸载/回滚 64KB、策略 4MB、分组 1MB、客户端错误 256KB、按需取证 JSON 12MB、自动同步密文 8MB；解密后的 GZip 输出上限 32MB，取证并发为 2（`WatermarkServer.cs:1472-1512`、`WatermarkServer.cs:2491-2493`、`WatermarkServer.cs:3102-3140`、`WatermarkServer.cs:3213-3247`、`WatermarkServer.cs:6081-6095`）。这些限制降低内存放大，但不替代身份认证和全局限速。

---

## 6. 终端模型：注册、心跳、离线与持久化

### 6.1 注册与身份键

**结论：没有独立 register API，第一次心跳即隐式注册。** 服务端解析 `deviceId/hostname/ip/mac/username/empId(或 emp_id)/department(或 dept)/os/osVersion/agentVersion/status/appliedRev/appliedHash/screenshotPolicy/tamperEvent` 等字段；body 里的 IP 为空时才使用 HTTP 源 IP（`WatermarkServer.cs:2489-2506`、`WatermarkServer.cs:3944-3967`）。

注册表键选择顺序是：

```text
mac（非空） > deviceId（非空） > 最终 IP
```

见 `WatermarkServer.cs:3969`。`Dictionary<string, ClientInfo>` 默认字符串比较，而部分按 ID 查找又使用大小写不敏感比较，身份规范化依赖客户端稳定上报（`WatermarkServer.cs:77-79`、`WatermarkServer.cs:3988-3998`）。

### 6.2 `ClientInfo` 数据结构

| 类别 | 字段 |
|---|---|
| 身份资产 | DeviceId、Hostname、Ip、Mac、Username、EmpId、Department、Os、OsVersion、AgentVersion |
| 运行状态 | Status、LastHeartbeat、FirstSeen、TamperCount、Group |
| 策略状态 | PolicyId、ExpectedRev、AppliedRev、AppliedHash、ScreenshotPolicy |
| 健康/错误（仅内存） | LastHealthJson、HealthUpdatedAt、LastErrorAt、ErrorCount24h |

完整定义见 `WatermarkServer.cs:22-56`。健康对象由服务端按白名单重建，只保留 `overlayRunning/guardWorkingSetMB/overlayWorkingSetMB/uptimeMin/screenshotPolicy/lastHeartbeatAt`，避免原始 health JSON 污染终端列表（`WatermarkServer.cs:2064-2093`）。

### 6.3 心跳与状态更新

- 每次心跳更新 LastHeartbeat、资产字段、分组、ExpectedRev/AppliedRev 等；`tamperEvent=true` 会增加 TamperCount 并置 `tampered`（`WatermarkServer.cs:3988-4050`）。
- 状态只接受 `online/warning/tampered/offline`，其他值归为 online；卸载接口可置 `uninstalled`（`WatermarkServer.cs:4027-4035`、`WatermarkServer.cs:3924-3931`）。
- 只有新增或结构性字段变化才标记 dirty/提升注册表版本；单纯 LastHeartbeat 更新不写盘，避免高频磁盘放大（`WatermarkServer.cs:4000-4006`、`WatermarkServer.cs:4051-4067`）。
- 心跳后立即按本次 body 身份解析定向策略并返回 JSON；另一公开接口 `/api/policy` 返回 KV 文本（`WatermarkServer.cs:2506-2520`、`WatermarkServer.cs:2583-2600`）。

### 6.4 在线、离线和回收

- 列表和统计在读取时以 `DateTime.Now - LastHeartbeat < 60s` 判定 live；非 live 显示 offline，除非已标为 uninstalled（`WatermarkServer.cs:6516-6518`、`WatermarkServer.cs:6586-6594`）。
- 每 5 分钟扫描一次，移除 24 小时无心跳的注册项；卸载项同样会被这一规则最终回收（`WatermarkServer.cs:6641-6680`）。
- 策略达标只看 `AppliedRev >= ExpectedRev`（ExpectedRev 为 0 时按达标）；AppliedHash 虽采集保存，实际比较没有使用 hash（`WatermarkServer.cs:4514-4519`、`WatermarkServer.cs:6548-6557`）。

### 6.5 终端快照格式与恢复语义

`watermark_clients.json` 写的是完整 `{success,data,serverTimestamp,metrics}` 信封，不是单纯数组；每台终端含身份、状态、分组、rev、health、心跳时间和 tamperCount 等（`WatermarkServer.cs:6497-6617`、`WatermarkServer.cs:6685-6694`）。

**它只写不读，不是重启恢复数据库。** 启动流程没有加载该文件，注释也明确“重启靠心跳重建”；因此重启后控制台先看到空终端表，等终端下一次心跳逐步恢复（`WatermarkServer.cs:177-193`、`WatermarkServer.cs:4262-4266`）。此外，持续正常心跳本身不标 dirty，所以磁盘快照中的 LastHeartbeat 可能停留在最近一次结构性变化附近，不应当作实时心跳数据源（`WatermarkServer.cs:4000-4006`、`WatermarkServer.cs:6685-6694`）。

---

## 7. 策略模型与下发时机

### 7.1 `watermark_config.json` 字段结构

**结论：磁盘保存“扁平策略对象”；终端 JSON 响应是在其末尾注入 `policyRev/policyHash/policyUpdatedAt` 的投影。** 配置文件本身保持不含版本元数据（`WatermarkServer.cs:225-272`、`WatermarkServer.cs:321-338`）。

完整字段按职责分组如下（默认值及初始结构见 `WatermarkServer.cs:376-412`，投影输出见 `WatermarkServer.cs:5078-5115`）：

| 类别 | 字段与含义 |
|---|---|
| 基本内容 | `template` 水印模板；`dept` 默认部门 |
| 平铺样式 | `opacity` 1～255；`fontSize`；`fontFamily`；`isBold`；`colorRgb`；`spacingX/spacingY`；`angle`；`tileOffsetX/tileOffsetY`；`adaptiveStrength`；`adaptiveColor`；`watermarkEnabled` |
| 截图 | `antiCapture` 兼容布尔；`screenshotPolicy` = block / audit / watermark / allow |
| 右上标语 | `badgeEnabled`、`badgeText`、`badgeFontSize`、`badgeColorRgb`、`badgeMarginRight`、`badgeMarginTop`、`badgePosX`、`badgePosY`、`badgeBgAlpha`、`badgeTextAlpha`、`badgeBgColorRgb` |
| 终端存证 | `shot_vault`、`shot_vault_max_mb`、`shot_vault_days`、`forensic_fetch`、`shot_auto_sync` |
| 时间 | `updatedAt` 配置投影时间 |
| 仅响应注入 | `policyRev` 全局单调版本；`policyHash` FNV-1a 64 位指纹；`policyUpdatedAt` 版本更新时间（`WatermarkServer.cs:308-319`、`WatermarkServer.cs:321-338`）。 |

`policyHash` 是用于一致性比对的非密码学指纹，不是签名或防篡改 MAC（`WatermarkServer.cs:308-319`）。

### 7.2 控制台原件与扁平投影

- 控制台 POST 的对象含 `visibleWatermark.contentPattern` 等嵌套字段，`BuildFlatConfigFromPolicy` 将其规范成上述 flat，做数值范围钳制和旧布尔兼容（`console/index.html:1715-1756`、`WatermarkServer.cs:4891-5116`）。
- 控制台原件另存 `watermark_policy_ui.json`；`saveOnly=1` 只写该原件，不改 rev、不写历史、不广播、不影响终端（`WatermarkServer.cs:2659-2668`、`WatermarkServer.cs:4773-4812`）。
- `/api/policy` 把 flat + 元数据转换成 `key=value` 行，包括 `font_size/font_family/color_rgb/spacing_x/.../shot_auto_sync/policy_rev/policy_hash`，供 SYSTEM 服务写 HKLM 缓存（`WatermarkServer.cs:3696-3752`）。

### 7.3 全局、分组和定向覆盖

**实际持久化只有“全网默认 + 定向策略”两层；分组是分类定义，控制台可把分组一键转换成 `ip:`/`host:` 定向范围，并不存在第三个独立策略继承层。** 分组定义及 UI 转换见 `WatermarkServer.cs:4242-4260`、`console/index.html:2186-2250`。

定向策略 `TargetedPolicy` 保存 `Id/Name/Scope/ScopeArr/FlatJson(差异)/FlatBytes/KvBytes/Rev/Hash/UpdatedAt/Hits`（`WatermarkServer.cs:4099-4117`）。匹配优先级为：

1. 精确 deviceId；
2. 精确 username；
3. 精确 IP；
4. 管理员部门标签 `dept:...`；
5. `ip:` 前缀；
6. `host:` 前缀。

同一精确层级按策略定义顺序，IP/host 前缀取最长匹配（`WatermarkServer.cs:4133-4231`）。分组自身则先匹配 IP 前缀，再匹配 host 前缀，返回首个命中组（`WatermarkServer.cs:4423-4455`）。

### 7.4 差异覆盖与版本

- 定向保存时只记录与当前全局不同的字段；有效策略 = 当前全局 + 差异字段，因此全局变化可被定向策略未覆盖字段自动继承（`WatermarkServer.cs:4670-4720`、`WatermarkServer.cs:5118-5221`）。
- 全局更新会重算所有定向有效策略，并把这些定向条目的 rev 提升到新全局 rev；有效 JSON/KV 缓存同步重建（`WatermarkServer.cs:5232-5264`）。
- 定向 upsert 也自增全局 `_policyRev`，即使全网 flat 没变；因此该 rev 是“策略体系版本”，不是只表示默认文件变化（`WatermarkServer.cs:4670-4693`）。
- 可选 `applyScreenshotToTargeted` 只把全网截图模式/antiCapture 覆盖到所有定向策略，其他字段保留（`WatermarkServer.cs:2698-2702`、`WatermarkServer.cs:5383-5416`）。

### 7.5 下发时机与历史

| 操作 | 生效与传播 |
|---|---|
| 心跳或 `/api/policy` 拉取 | 当次返回最新有效策略，是新终端和定向终端的可靠收敛路径（`WatermarkServer.cs:2489-2520`、`WatermarkServer.cs:2583-2600`）。 |
| 全网更新 | rev 自增、原子写配置/状态、写历史、重算定向、向旧 TCP 客户端广播（`WatermarkServer.cs:230-263`、`WatermarkServer.cs:2602-2623`）。 |
| 定向更新 | rev 自增并保存 `watermark_policies.json`，不 TCP 广播，等目标下一次心跳（`WatermarkServer.cs:2673-2689`、`WatermarkServer.cs:4670-4720`）。 |
| `/sync` 按钮 | 不主动推送，只返回“等下一心跳”的状态说明（`WatermarkServer.cs:2871-2904`）。 |
| 历史 | 每次全网/定向更新追加 JSONL，超过 5MB 轮成 `.1`；回滚生成新版本（`WatermarkServer.cs:5266-5305`、`WatermarkServer.cs:5345-5381`）。 |

---

## 8. 截图证据链

### 8.1 两端存储职责必须区分

**结论：终端 Vault 才按 `年\月\日` 保存 `.ngs`；服务端 `NG_DATA_ROOT/evidence` 保存的是取回后解密的 PNG，采用扁平文件名，不按年月日建目录。** 控制台对终端 Vault 的说明见 `console/index.html:650-651`、`console/index.html:1002`；服务端仅从 `shotPath` 取 basename 生成 shotId，再把 PNG 平铺写入 evidence（`WatermarkServer.cs:6028-6032`、`WatermarkServer.cs:3163-3164`、`WatermarkServer.cs:3248-3253`）。

终端侧说明中的归档形态为：

```text
<安装目录>\data\Vault\年\月\日\NG_xxx.ngs
```

该目录和本地导出行为属于客户端实现；本报告仅从服务端代码和控制台契约确认服务端如何使用其相对路径，未在本次任务中通读客户端 Vault 实现（`console/index.html:1002`、`console/index.html:2964-2980`）。

### 8.2 `.ngs` 格式、密钥与 IV

服务端解密器定义的格式是：

```text
偏移 0..4   : ASCII "NGSV1"（5 字节）
偏移 5..20  : IV（16 字节）
偏移 21..end: AES-256-CBC + PKCS7 密文
解密明文    : GZip(PNG)
```

密钥为 `SHA256(UTF8(BakedConfig.UninstallKeyHash + "|NetGuardScreenVault|v1"))`，IV 直接取密文头中的 16 字节；随后 AES-CBC 解密、GZip 解压，解压输出最多 32MB（`WatermarkServer.cs:6047-6099`）。`UninstallKeyHash` 是构建时烘焙参数，服务端和同一构建客户端共用该派生秘密，不是每设备独立密钥（`ConfigBaked.cs:1-8`）。

该格式没有独立认证标签/HMAC 字段；上传时的 SHA-256 是随请求另外提供的密文或 PNG 哈希，不是 .ngs 内嵌的密码学认证标签（`WatermarkServer.cs:6047-6079`、`WatermarkServer.cs:3144-3153`）。

### 8.3 元数据、shotId 与索引

- 终端先通过 `shot_archived` 审计事件上报元数据。控制台读取的字段包括 `shotId/shotPath/shotBytes/shotSha256`，以及通用的 `deviceId/username/type/detail/policy/time`；服务端只透传并追加 `recvTime/recvTs`（`console/index.html:2737-2767`、`WatermarkServer.cs:6151-6221`）。
- 服务端 `EvidenceShotId(path)` 将反斜杠换成 `/`，再取“不含扩展名的文件名”，所以年月日目录不会进入 evidence 文件名（`WatermarkServer.cs:6028-6032`）。
- PNG 文件名为 `<SafeName(device)>__<SafeName(shotId)>.png`；`SafeName` 仅保留字母数字、`-_ .`，其他字符替换为下划线（`WatermarkServer.cs:3251-3252`、`WatermarkServer.cs:6034-6045`）。
- 自动同步额外写 `<png>.meta.json`，字段为 `id/device/ip/category/bytes/sha256/time`；这里的 sha256 是已校验的**上传密文** SHA-256（`WatermarkServer.cs:3243-3258`、`WatermarkServer.cs:5986-5996`）。
- 没有独立数据库索引。`/api/shots/evidence` 每次扫描 evidence 顶层 `*.png`，按文件写入时间倒序，再读取可选 sidecar 并过滤（`WatermarkServer.cs:6101-6150`）。
- 按需取件成功路径没有调用 `AppendEvidenceIndex`，所以通常没有 sidecar；其 device 只能由文件名前缀推断，IP/category 在清单中为空（`WatermarkServer.cs:3163-3187`）。

### 8.4 按需取证流程

1. 管理员对某条 `shot_archived` 点击“一键解密”，控制台调用 `GET /api/shots/fetch?device=...&path=<原始 shotPath>`（`console/index.html:2876-2890`）。
2. 服务端在 `_pendingFetch[device]` 写入单条任务，包含 Path/Created/RequestedBy；同设备新任务会覆盖旧任务（`WatermarkServer.cs:3000-3017`、`WatermarkServer.cs:5777-5781`）。
3. 客户端公开轮询 `/api/forensic/pending?device=...`，得到保留原相对语义的 `/` 分隔路径；任务 10 分钟过期，单纯读取不会消费（`WatermarkServer.cs:3067-3094`）。
4. 客户端 POST `/api/forensic/upload`，JSON 字段为 `deviceId/path/sha256/data(Base64 .ngs)`。服务端要求该设备有未过期任务，body 最大 12MB、密文最大 8MB（`WatermarkServer.cs:3095-3140`）。
5. 服务端解密，并接受“解密 PNG 的 SHA-256”或“原始 .ngs 的 SHA-256”之一；随后原子写 PNG、执行 2GB 配额清理、删除该设备任务（`WatermarkServer.cs:3142-3178`）。
6. 成功时追加 `shot_fetched` 审计，username 记录任务 RequestedBy；控制台轮询 evidence 后用 `/api/shots/evidence/file` 预览（`WatermarkServer.cs:3178-3187`、`console/index.html:2894-2945`）。

### 8.5 自动同步流程

- 客户端以 `application/octet-stream` POST `/api/forensic/sync?device=&path=&sha256=`，body 直接是 .ngs，最大 8MB（`WatermarkServer.cs:3208-3217`）。
- 服务端要求 device 已存在于注册表，校验 body SHA-256 等于 query sha256，再解密和原子落盘；最后写 sidecar 并返回 `{success:true,id:<filename>}`（`WatermarkServer.cs:3218-3262`）。
- 自动同步默认策略为 off，由 `shot_auto_sync` 开启；本地存证和按需取回不依赖自动同步开启（`WatermarkServer.cs:406-410`、`console/index.html:687-715`）。

### 8.6 幂等、冲突与临时文件

**结论：PNG 提交采用“同 ID 同完整内容幂等，同 ID 不同/不完整内容拒绝”的明确语义。** `WriteEvidencePngAtomically` 先写同目录唯一 Guid `.tmp`，flush 后在提交锁内 `File.Move` 到目标（`WatermarkServer.cs:5914-5959`）。

- 目标已存在：逐字节比较长度和完整内容；完全一致直接成功，差异或截断返回冲突错误，不覆盖、不索引（`WatermarkServer.cs:5924-5944`、`WatermarkServer.cs:5962-5984`）。
- 自动同步把该错误映射为 HTTP 409；按需上传则返回 HTTP 200 + `{success:false,error:...}`，两条 API 的错误传输约定不同（`WatermarkServer.cs:3198-3204`、`WatermarkServer.cs:3253-3255`）。
- 临时文件在 finally 中清理；首次 EvidencePath 权限处理还会清历史 `.tmp`（`WatermarkServer.cs:5845-5848`、`WatermarkServer.cs:5861-5867`、`WatermarkServer.cs:5956-5959`）。
- 服务端 evidence 只按 PNG 总字节 2GB 从旧到新清理，并同步删除 sidecar；没有服务端按天保留策略。终端 `.ngs` 的 90 天/容量策略是另一套本地策略（`WatermarkServer.cs:1575-1610`、`WatermarkServer.cs:3166-3169`）。

### 8.7 预览与导出接口边界

- 服务端预览/下载：`GET /api/shots/evidence/file?id=...`，需要管理 token 或 Cookie，禁缓存（`WatermarkServer.cs:3036-3066`）。
- 控制台“复制命令”和“取证导出方法”只生成/说明客户端本地 `WatermarkGuard.exe /exportshotv` 或 `/exportshots` 命令；没有服务端 ZIP/批量导出 API（`console/index.html:2737-2767`、`console/index.html:2964-2983`）。

---

## 9. 审计日志与运行日志

### 9.1 审计 JSONL 写入模型

**结论：审计是“内存实时环形缓冲 + 单后台 writer 追加每日 JSONL + 有筛选时扫历史文件尾部”的三层结构，不是数据库。** 当日文件为 `watermark_audit_yyyyMMdd.jsonl`（`WatermarkServer.cs:5564-5592`）。

- `_auditRecent` 最多 20000 行；`_shotRecent` 最多 5000 行；写队列最多 50000 行，满时丢最旧并计数（`WatermarkServer.cs:5571-5586`、`WatermarkServer.cs:5645-5678`）。
- 启动只从当天文件尾部最多 5MB 预热内存，不恢复全部历史计数（`WatermarkServer.cs:5594-5634`）。
- writer 每批最多 2000 行/约 64KB，追加后 flush；写失败会把本批重新入队，空间不足则计为丢弃（`WatermarkServer.cs:5694-5751`）。
- 无筛选实时查询只读内存；带日期、device、非 all 类型、关键字或 offset 的查询，从对应日文件尾部最多 32MB 扫描，响应 `stats.truncated` 表示更早内容未扫（`WatermarkServer.cs:3288-3315`、`WatermarkServer.cs:6295-6381`）。
- 保留任务启动及每 6 小时执行：审计文件保留 30 天、历史总量目标 2GB，活动当天文件不参与删除（`WatermarkServer.cs:1887-1950`）。

### 9.2 通用字段与事件类型

服务端对普通事件不做严格 schema 校验：接收数组或单对象，原对象保留并在末尾追加：

```json
{
  "recvTime": "yyyy-MM-dd HH:mm:ss",
  "recvTs": 1730000000000
}
```

见 `WatermarkServer.cs:6151-6221`。控制台实际识别的事件类型为（`console/index.html:821-832`、`console/index.html:2485-2497`）：

| 类型 | 含义 | 常见/契约字段 |
|---|---|---|
| `screenshot_blocked` | 截图已拦截 | deviceId、username、type、detail、time、policy |
| `screenshot_attempt` | 截图行为 | 同上 |
| `clipboard_image_wiped` | 剪贴板图片清理 | 同上 |
| `capture_tool_terminated` | 取证工具被阻断 | 同上 |
| `capture_tool_detected` | 检测到取证工具 | 同上 |
| `overlay_respawned` | Overlay 被复活 | 同上 |
| `shot_archived` | 本地加密存证完成 | 通用字段 + shotId、shotPath、shotBytes、shotSha256 |
| `shot_archive_failed` | 存证失败 | 通用字段 |
| `client_error` | 客户端自检/错误 | deviceId、hostname、username、type、source、level、detail、time、recvTime、recvTs |
| `shot_fetched` | 管理员取件并解密成功 | deviceId、username=RequestedBy、type、detail、time + 服务端接收元数据 |

`client_error` 的服务端重建逻辑见 `WatermarkServer.cs:2125-2173`；`shot_fetched` 构造见 `WatermarkServer.cs:3178-3187`。其他终端事件以客户端上报原文为准，服务端并未限制 type 枚举。

### 9.3 存证统计语义

实时 `/api/shots` 的 `stats.count/totalBytes` 来自进程内累计 `_shotEventCount/_shotTotalBytes`；环形缓冲淘汰旧行不会扣减，但重启后仅从当天尾部最多 5MB 重新预热。因此它不是跨重启、跨全部历史文件的严格“全库总张数/总字节”（`WatermarkServer.cs:5594-5630`、`WatermarkServer.cs:5645-5662`、`WatermarkServer.cs:6434-6477`）。历史筛选模式会基于实际扫描行重新计算 count/totalBytes（`WatermarkServer.cs:6297-6380`）。

### 9.4 服务端运行日志与审计的区别

运行日志不是 JSONL，而是 `yyyy-MM-dd HH:mm:ss.fff [LEVEL][CATEGORY] message | k=v` 文本，每日 `server_yyyyMMdd.log`，保留 90 天；类别包括 STARTUP/HTTP/AUTH/ADMIN/POLICY/HEARTBEAT/AUDIT/EVIDENCE/CLIENT/MAINT/TCP/SECURITY，敏感 key 尝试脱敏（`WatermarkServer.cs:419-490`、`WatermarkServer.cs:720-775`、`WatermarkServer.cs:1010-1097`）。`/api/logs` 从尾部最多读取 32MB，而代码注释中“8MB”属于过时描述，应以常量为准（`WatermarkServer.cs:457-461`、`WatermarkServer.cs:1224-1304`）。

---

## 10. 控制台功能面

### 10.1 登录与会话前端

`login.html` 只有用户名/密码表单和显示密码按钮，POST `/api/login` 成功后把 token/user/at 写 localStorage 再跳 `/`；401 显示凭据错误，网络错误/超时分别有提示（`console/login.html:92-112`、`console/login.html:172-208`）。主控制台启动时只检查 localStorage 是否有 token，没有就先跳登录页；真正有效性仍由每个管理 API 校验（`console/index.html:3418-3429`）。

### 10.2 六个页签与 API 对照

页签定义见 `console/index.html:304-312`。

| 页签 | 主要功能 | 调用的 API（锚点） |
|---|---|---|
| 策略中心 | 水印模板、字体/颜色/透明度/间距/旋转/平移、自适应；独立右上标语与预览；保存/下发/仅保存；已保存策略载入删除；定向下发与解除；有效策略预览；历史回滚 | `/api/policy/get`、`/api/policies[?saveOnly=1]`、`/api/policies/{id}`、`/api/targeted`、`/api/targeted/{id}`、`/api/effective`、`/api/policy/history`、`/api/policy/rollback`（`console/index.html:1572-1580`、`console/index.html:1766-1784`、`console/index.html:1818-1903`、`console/index.html:2292-2483`）。 |
| 截图管控 | block/audit/watermark/allow 四模式；是否覆盖所有定向；Vault 开关、容量、天数、按需取回、自动同步 | 复用 `POST /api/policies`；`GET /api/summary` 回显当前模式（`console/index.html:612-716`、`console/index.html:1915-1935`）。 |
| 终端管理 | 指标卡、5 秒文案所对应的终端刷新、搜索/分组/状态/策略筛选、本地分页、CSV 导出；部门标签；分组定义和分组转定向 | `/api/clients`、`/api/groups`、`/api/clients/{id}/dept`；分组下发复用 `/api/policies`（`console/index.html:1937-2290`）。注意当前公共轮询代码是 10 秒，而非卡片文案的 5 秒（`console/index.html:3368-3388`）。 |
| 审计日志 | 实时/历史事件、类型/策略/时间/列筛选、排序分页；存证统计、一键解密、预览原图、复制本地导出命令；客户端错误健康卡 | `/api/audit/events`、`/api/shots`、`/api/shots/fetch`、`/api/shots/evidence`、`/api/shots/evidence/file`、`/api/client/errors`（`console/index.html:2485-3058`）。 |
| 部署与安全 | Windows 部署说明、三进程防护说明、合规提示、管理员新增/删除/改密、FAQ | `/api/admin/list`、`/api/admin/save`（`console/index.html:916-1008`、`console/index.html:1210-1254`）。 |
| 运行日志 | 级别/类别/日期/关键字/重点操作筛选、分页、展开复制、自动刷新 | `/api/logs`（`console/index.html:1011-1084`、`console/index.html:3070-3366`）。 |

全局还轮询 `/api/summary` 和 `/api/version` 展示服务状态、策略 rev/hash 与 build（`console/index.html:1790-1816`）。

### 10.3 浏览器定时器

- 主 tick 每秒更新倒计时，每 10 秒刷新 summary，并按当前页签刷新 fleet/groups 或 targeted；页面隐藏暂停（`console/index.html:3368-3390`）。
- 审计每 15 秒、客户端错误每 30 秒、运行日志每 10 秒，均只在对应页签和页面可见时工作；证据清单自身有 60 秒节流（`console/index.html:2922-2946`、`console/index.html:3392-3405`、`console/index.html:3430-3436`）。
- 首屏先 summary+policy，再错峰加载 policies/fleet/targeted/admins/history/audit，避免同时突发（`console/index.html:3407-3417`）。

---

## 11. 数据文件布局、构建与冒烟覆盖

### 11.1 `NG_DATA_ROOT` 解析

`NG_DATA_ROOT` 非空时取其全路径，否则取 `AppDomain.CurrentDomain.BaseDirectory`；会尝试创建目录并缓存（`WatermarkServer.cs:111-131`）。下表均相对于该根目录：

| 文件/目录 | 格式与内容 | 生命周期/读取语义 | 锚点 |
|---|---|---|---|
| `admins.json` | JSON 数组 `[{user,salt,hash}]` | 启动读取；首次创建，账户变更时原子写 | `WatermarkServer.cs:3489-3559` |
| `watermark_config.json` | 全网 flat JSON，不含 policyRev 注入字段 | 启动读取；损坏改名 `.bad` 后回退默认；全网更新原子写 | `WatermarkServer.cs:340-417`、`WatermarkServer.cs:225-263` |
| `policy_state.json` | `{policyRev,policyHash,screenshotPolicy,policyUpdatedAt,savedAt}` | 启动随配置加载，rev 变更时写 | `WatermarkServer.cs:274-305` |
| `watermark_policy_ui.json` | 控制台策略原件 JSON 数组；单对象提交会包装成数组 | 启动读取，保存原件时覆盖 | `WatermarkServer.cs:4773-4812` |
| `watermark_policies.json` | 定向策略数组，各含 id/name/scope/rev/hash/updatedAt/flat 差异对象 | 启动读取并基于当前全局重算有效策略；upsert/delete 时写 | `WatermarkServer.cs:4607-4668` |
| `watermark_groups.json` | **虽叫 .json，实际是竖线行文本**：`名称|类型|匹配|颜色|备注`，支持空行和 `#` 注释 | 启动逐行读取，保存分组时覆盖 | `WatermarkServer.cs:4242-4260`、`WatermarkServer.cs:4347-4421` |
| `watermark_dept_tags.json` | `[{deviceId,dept}]` | 启动读取；管理员设置/清除标签时写 | `WatermarkServer.cs:4262-4345` |
| `watermark_policy_history.jsonl` | 每行 `{time,admin,action,id,name,scope,rev,hash,flat}` | 追加；超过 5MB 先轮成 `.1`；历史/回滚读取当前文件 | `WatermarkServer.cs:5266-5381` |
| `watermark_clients.json` | `{success,data,serverTimestamp,metrics}` 全量终端快照 | dirty 时由 5 秒定时器写；只写不读 | `WatermarkServer.cs:6497-6617`、`WatermarkServer.cs:6685-6694` |
| `watermark_audit_yyyyMMdd.jsonl` | 每行一个终端/服务端审计对象 | 当日追加；启动尾部预热；保留 30 天/历史总量约 2GB | `WatermarkServer.cs:5588-5592`、`WatermarkServer.cs:1887-1950` |
| `watermark_client_errors_yyyyMMdd.jsonl` | 保留清理器识别的 legacy 文件族 | **当前代码没有独立写入该文件族的路径**；client_error 与审计共用当日 audit 文件 | `WatermarkServer.cs:1895-1897`、`WatermarkServer.cs:2160-2170` |
| `evidence/` | 服务端解密后的扁平 PNG、可选 `.png.meta.json`、写入中的 Guid `.tmp` | 首次访问收紧权限；2GB 按最旧 PNG 清理；不存 .ngs、不按年月日分目录 | `WatermarkServer.cs:5782-5894`、`WatermarkServer.cs:5914-6045` |
| `evidence/<device>__<shotId>.png.meta.json` | `{id,device,ip,category,bytes,sha256,time}` | 自动同步时创建；清单读取；PNG 被配额删除时一并删除 | `WatermarkServer.cs:5986-5996`、`WatermarkServer.cs:6128-6144`、`WatermarkServer.cs:1600-1604` |

派生/异常文件：

- 通用原子写使用 `<target>.tmp` 和 `<target>.bak`； Replace 成功时 bak 是上一版本，异常时 tmp 可能遗留（`WatermarkServer.cs:1536-1557`）。
- 配置启动校验失败会尝试生成 `watermark_config.json.bad`（`WatermarkServer.cs:354-372`）。
- 策略历史滚动文件为 `watermark_policy_history.jsonl.1`（`WatermarkServer.cs:5293-5304`）。

### 11.2 不在 `NG_DATA_ROOT` 内的关键数据

- **运行日志：** `NG_LOG_DIR` 优先，否则依次尝试程序目录 `logs/`、ProgramData/NetGuard/logs、临时目录/NetGuard/logs；文件为 `server_yyyyMMdd.log`，保留 90 天（`WatermarkServer.cs:492-529`、`WatermarkServer.cs:1010-1097`）。即使设置了 NG_DATA_ROOT，也不会自动把运行日志迁到该根目录。
- **终端 .ngs Vault：** 在终端本地受保护目录，按年月日归档，不在服务器 NG_DATA_ROOT（`console/index.html:1002`）。
- **静态控制台：** 从程序 BaseDirectory 提供 `index.html/login.html`，不是从 NG_DATA_ROOT 提供（`WatermarkServer.cs:3813-3877`）。

### 11.3 .NET 8 Linux ARM64 构建配置

- csproj 设置 `net8.0`、可执行程序、程序集名 NetGuardServer、版本 3.0.0、关闭默认编译项和 ImplicitUsings/Nullable，并显式编译两份共享源码（`server-dotnet/NetGuardServer.csproj:13-33`）。
- **csproj 本身没有写 RuntimeIdentifier、SelfContained 或 PublishSingleFile；这些由发布命令传入。** `build_server_linux.bat` 使用 `-r linux-arm64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:PublishTrimmed=false`，另发布 win-x64 自包含用于本机冒烟（`build_server_linux.bat:53-75`）。
- 发布包复制可执行文件、start_server.sh、systemd unit、index/login 页面并打 ZIP（`build_server_linux.bat:78-113`）。本次未运行该构建。

### 11.4 部署冒烟脚本覆盖点

`tests/server_smoke.sh` 声明为只读检查，不注册假终端、不改数据（`tests/server_smoke.sh:1-4`）。它只覆盖四点：

1. `GET /api/version` 可访问、success=true 且 build 与 `version.txt` 一致（`tests/server_smoke.sh:6-17`）。
2. 公开 `GET /api/policy` 返回含 `template=` 的 KV（`tests/server_smoke.sh:19-22`）。
3. `GET /login.html` 可访问且 title 含 NetGuard（`tests/server_smoke.sh:24-27`）。
4. 能建立 TCP 8889 连接（`tests/server_smoke.sh:29-30`）。

它不验证登录/鉴权、心跳注册、策略更新、审计、证据上传/幂等、目录 ACL、HTTPS 或真实 TCP JSON 帧；本次仅阅读，**未执行此脚本**。

---

## 12. 与客户端 Overlay/Service 的完整交互协议

**结论：Overlay/Guard/Service 的服务端接入没有独立“注册命令”，而是首次心跳隐式注册；后续通过心跳/拉取收敛策略，通过审计 API 上报事件，通过 forensic API 完成取件或自动同步。** 服务端没有通用远程 shell/任意命令下发接口。

### 12.1 注册 → 心跳 → 策略

```text
客户端 Overlay/Guard/Service
  │ POST /api/clients/heartbeat  (公开，JSON；也兼容 GET query)
  │  deviceId/hostname/mac/ip/username/.../appliedRev/appliedHash/screenshotPolicy
  ├──────────────────────────────────────────────────────────────► 服务端
  │  1. mac > deviceId > IP 选择注册键，首次创建 ClientInfo
  │  2. 更新 LastHeartbeat、资产、健康/策略应用状态
  │  3. 按 deviceId > username > IP > dept > ip前缀 > host前缀解析有效策略
  │◄───────────────────────────────────────────────────────────────┤
  │  200 application/json：有效 flat + policyRev/policyHash/policyUpdatedAt
  │
  │ 或 GET /api/policy?deviceId=&username=  (公开)
  │◄──────────────────────── text/plain key=value ─────────────────┤
```

锚点：`WatermarkServer.cs:2489-2520`、`WatermarkServer.cs:2583-2600`、`WatermarkServer.cs:3944-4078`、`WatermarkServer.cs:4133-4231`。旧客户端还可建立 TCP 8889 长连接，先收原始全局 JSON，再在全网更新时收带版本元数据 JSON；定向策略不走该通道（`WatermarkServer.cs:1366-1378`、`WatermarkServer.cs:1392-1440`、`WatermarkServer.cs:4091-4097`）。

### 12.2 截图/防篡改事件上报

```text
POST /api/audit/events        公开，JSON 数组或单对象，≤4MB
  → 最多保留最后 5000 条，追加 recvTime/recvTs
  → 内存实时缓冲 + 审计写队列 → watermark_audit_yyyyMMdd.jsonl

POST /api/client/errors       公开，≤256KB
  → health 白名单重建；errors 最多 100 条
  → client_error 进入审计文件和独立进程内错误缓冲
```

见 `WatermarkServer.cs:2125-2177`、`WatermarkServer.cs:3267-3287`。截图本地存证成功时上报的是 shotId、相对 shotPath、密文 shotBytes、shotSha256 等元数据，不是默认把 PNG 明文上报（`console/index.html:650-651`、`console/index.html:2737-2767`）。

### 12.3 截图上报/取证的两种路径

- **自动同步：** `POST /api/forensic/sync` 直接上传 .ngs octet-stream，要求 device 已在心跳注册表且 query sha256 等于密文 SHA-256；服务端解密、落 PNG、写 sidecar（`WatermarkServer.cs:3208-3262`）。
- **按需取回：** 管理端 `/api/shots/fetch` 创建任务 → 客户端 `/api/forensic/pending` 拉任务 → 客户端 `/api/forensic/upload` 回 Base64 .ngs → 服务端解密 → 管理端 `/api/shots/evidence[/file]` 查询/预览（`WatermarkServer.cs:3000-3207`）。

### 12.4 命令下发模型

| “命令” | 实际机制 |
|---|---|
| 策略更新 | 当前客户端下一心跳拉取；旧 TCP 客户端收全网 JSON；不是可靠命令队列，没有 ACK，只有下一次心跳自报 AppliedRev（`WatermarkServer.cs:2602-2623`、`WatermarkServer.cs:2871-2904`）。 |
| 单端“重新下发” | `/sync` 仅返回状态文案，不执行写 socket、不入队（`WatermarkServer.cs:2871-2904`）。 |
| 一键解密取件 | 每设备一条 10 分钟内存任务，客户端主动轮询；成功回传后删除（`WatermarkServer.cs:3000-3023`、`WatermarkServer.cs:3067-3094`、`WatermarkServer.cs:3170-3178`）。 |
| 卸载状态 | 客户端卸载前调用公开 `/api/clients/offline`；不是服务端向客户端发卸载命令（`WatermarkServer.cs:2466-2487`）。 |
| 任意远程命令 | **未发现。** TCP 不解析命令字，HTTP 没有通用命令队列或 shell 路由（`WatermarkServer.cs:1348-1378`、`WatermarkServer.cs:2463-3425`）。 |

---

## 13. 疑点、潜在 bug 与安全风险

以下按优先级归纳；它们是基于源码的风险判断，本次未做渗透或运行时复现。

### R1（高）全链路明文，凭据、策略、审计和截图原图都可被内网窃听/篡改

HTTP listener 只配置 `http://`，TCP 也是裸 socket；登录密码、admin token、Cookie、审计事件和 PNG 下载没有传输加密或服务器认证（`WatermarkServer.cs:2198-2207`、`WatermarkServer.cs:2746-2750`、`WatermarkServer.cs:3036-3056`）。建议由受控内网反向代理提供 HTTPS 并限制源地址，或原生支持 TLS；8889 若必须保留，应单独隔离旧网段。

### R2（高）默认凭据过弱，账户文件损坏时还会启用已知紧急口令

首次默认 `admin/Admin@8888`，密码最低仅 6 位；更严重的是 admins.json 存在但解析失败时也在内存启用该默认账户（`WatermarkServer.cs:3489-3538`、`WatermarkServer.cs:3644-3669`）。建议首次启动强制改密、损坏时 fail-closed 或要求带外恢复，不要自动开放已知口令。

### R3（高）终端接口无身份认证，注册、卸载、审计和达标状态都可伪造

- 心跳公开，任何人可声明 mac/deviceId/username/appliedRev 并创建或覆盖注册状态（`WatermarkServer.cs:2489-2506`、`WatermarkServer.cs:3944-4050`）。
- 卸载通知公开，hostname 精确匹配分支不要求源 IP 与终端记录一致，知道 hostname 即可把终端标为 uninstalled（`WatermarkServer.cs:3894-3931`）。
- 审计和客户端错误公开且不要求设备已注册，可注入伪事件、挤占队列（`WatermarkServer.cs:3267-3287`、`WatermarkServer.cs:3324-3340`）。
- 策略达标只比较客户端自报 rev，保存的 AppliedHash 不参与判断，因此“达标”不是服务端验证的完整性证明（`WatermarkServer.cs:4035-4050`、`WatermarkServer.cs:6548-6557`）。

建议引入每设备注册密钥/mTLS、签名心跳和事件、卸载请求认证，并用 rev + hash 双重校验。

### R4（高）“不能删除当前账户”的保护取信可伪造 Header，且改密/删号不撤销会话

`/api/admin/save` 把 `X-Admin-User` 请求头当作 operatorUser，而 token 对应的实际用户在 `CurrentAdminUser()`；调用方可缺失或伪造该头，使 `user == operatorUser` 检查失效（`WatermarkServer.cs:2767-2774`、`WatermarkServer.cs:3621-3637`、`WatermarkServer.cs:3679-3689`）。此外改密和删除只修改 admins.json，不清理 `_sessions`（`WatermarkServer.cs:3640-3694`）。建议操作者一律从会话获取，并在改密/删号时撤销目标全部 token。

### R5（高）密码哈希是单次 SHA-256，且 token 同时暴露于 localStorage 和无 SameSite/Secure 的 Cookie

密码只需一次快速 SHA-256，离线爆破成本低；注释称“无论是否命中都计算一次哈希”，实际未知用户会提前返回，也不是恒定时间比较（`WatermarkServer.cs:3454-3462`、`WatermarkServer.cs:3563-3577`）。token 写 localStorage，Cookie 仅 HttpOnly，没有 Secure/SameSite（`console/login.html:189-193`、`WatermarkServer.cs:2746-2748`）。建议迁移 PBKDF2/Argon2id、统一安全 Cookie 或严格 CSP，并增加 CSRF 防护。

### R6（高）自动截图同步只检查“注册表里有 device”，而注册本身可公开伪造

`/api/forensic/sync` 免认证，注册检查只是遍历内存心跳表；攻击者可先公开心跳注册 device，再提交密文（`WatermarkServer.cs:3218-3244`、`WatermarkServer.cs:3777-3793`）。这会造成证据污染、存储/解密资源消耗；结合全局烘焙派生密钥，终端二进制泄露后伪造有效密文更容易（`ConfigBaked.cs:3-8`、`WatermarkServer.cs:6065-6078`）。建议使用设备签名、服务端挑战和不可重放上传凭证。

### R7（高）`.ngs` 只有 AES-CBC，没有内嵌认证标签；PNG 内容也未验证魔数

格式只有 magic + IV + CBC 密文，SHA-256 是外部参数且由上传者提供，不能替代带密钥的 AEAD/MAC（`WatermarkServer.cs:6047-6079`、`WatermarkServer.cs:3144-3153`）。GZip 解压成功后直接作为 PNG 保存，没有检查 PNG signature/IHDR（`WatermarkServer.cs:6081-6095`、`WatermarkServer.cs:3251-3258`）。建议新版使用 AES-GCM 或 Encrypt-then-MAC，并校验 PNG 结构和真实明文哈希。

### R8（中高）按需上传只校验“该设备有任务”，没有校验回传 path 与任务 path 相同

服务端从 `_pendingFetch` 检查 device 和有效期，却没有比较 `uPath == ft.Path`；因此同一任务窗口内可回传另一 shotPath 并在成功后消费任务（`WatermarkServer.cs:3107-3124`、`WatermarkServer.cs:3154-3178`）。公开的 `/api/forensic/pending` 还会向任何调用者暴露任务路径（`WatermarkServer.cs:3067-3094`）。建议任务使用随机一次性 ID，绑定 device+path+expires+nonce，并限制 pending 只能由已认证终端读取。

### R9（中）旧 TCP 建连首包缺少策略 rev/hash，且全网回滚不广播

建连首包直接发送 `_currentConfigJson`，没有 `InjectPolicyMeta`；正常全网更新则发送注入后的 JSON，首包和更新包契约不一致（`WatermarkServer.cs:1366-1372`、`WatermarkServer.cs:2609-2615`）。另外 `RollbackPolicy(global)` 只 UpdateConfigCache/写历史，没有调用 BroadcastPolicyToTcpClients，旧 TCP 客户端不会立即收到回滚（`WatermarkServer.cs:5360-5364`）。建议统一首包投影并在全局回滚后复用同一广播函数。

### R10（中）`/api/policy/update` 宣称兼容历史 flat，但 flat `template` 会被默认模板覆盖

投影器读取的是 `contentPattern`，`PolicyVal` 也只回退 currentFlat 的同名字段；flat 里的 `template` 不会被读回，导致缺少 contentPattern 时使用内置默认模板（`WatermarkServer.cs:2610-2613`、`WatermarkServer.cs:4874-4899`）。建议显式兼容 `template ↔ contentPattern`，并为 flat POST 加契约测试。

### R11（中）按需取证与自动同步的元数据路径不一致

自动同步会写 `.meta.json`，按需取件成功只写 PNG 和 shot_fetched 审计，不写 sidecar；后者清单中的 device/ip/category 元数据不全，IP/category 过滤会漏掉这些证据（`WatermarkServer.cs:3163-3187`、`WatermarkServer.cs:3256-3258`、`WatermarkServer.cs:5986-5996`、`WatermarkServer.cs:6128-6144`）。建议两条路径复用同一证据提交函数。

### R12（中）审计接受成功不代表持久化成功，高压下可静默丢证据

写队列满时丢最旧，请求仍已返回 success；写失败重排入队，空间不足也丢弃（`WatermarkServer.cs:5665-5678`、`WatermarkServer.cs:5738-5749`、`WatermarkServer.cs:3283-3286`）。进程退出没有类似 server log 的审计队列退出 flush hook（`WatermarkServer.cs:618-626`、`WatermarkServer.cs:5680-5691`）。建议暴露 durable=false/队列指标、关键事件同步确认、退出时有限 flush，并评估不可抵赖存储。

### R13（中）终端快照不是恢复源，且文件内心跳可能长期陈旧

重启不读 watermark_clients.json；正常 LastHeartbeat 更新又不标 dirty，所以运维若把该文件当实时终端清单会得到过期时间（`WatermarkServer.cs:4000-4006`、`WatermarkServer.cs:4262-4266`、`WatermarkServer.cs:6685-6694`）。建议在文档和字段命名上明确“诊断快照”，或定期写心跳/启动恢复，避免误用。

### R14（中）截图统计不是全库累计，重启后数字可能大幅倒退

实时 shot 统计只从当天尾部最多 5MB 预热并累计当前进程事件，旧文件不会计入；控制台却显示“截图存证 N 张/合计大小”（`WatermarkServer.cs:5594-5630`、`WatermarkServer.cs:6434-6477`、`console/index.html:2948-2955`）。建议改名为“当前缓冲/本次进程统计”，或建立持久索引。

### R15（中）只有 evidence 做文件权限收紧，管理员、配置和审计文件没有同等级 ACL/chmod

权限强化函数只用于 EvidencePath；admins.json、策略、终端快照和审计 JSONL 均通过普通文件 API 写入，Linux 下依赖进程 umask和父目录权限（`WatermarkServer.cs:3541-3559`、`WatermarkServer.cs:5588-5592`、`WatermarkServer.cs:5791-5894`）。建议对 NG_DATA_ROOT 统一 0700、敏感文件 0600，并在启动时验证属主/权限。

### R16（中）安全响应头覆盖不完整，Cookie 认证的 GET 状态变更存在 CSRF 面

通用 API 没有 no-store/nosniff/CSP/frame 防护；`/api/shots/fetch` 用 GET 创建任务，且浏览器可凭 Cookie 鉴权，跨站导航可能触发管理操作（`WatermarkServer.cs:2432-2459`、`WatermarkServer.cs:2746-2748`、`WatermarkServer.cs:3000-3023`）。建议状态变更全部 POST + CSRF token/SameSite=Strict，并统一安全响应头。

### R17（中低）原子写回退在不支持 File.Replace 的文件系统上可能永远写不更新，且错误被吞

目标存在时 File.Replace 失败后直接 `File.Move(tmp, path)`；.NET 的 Move 通常不覆盖已存在目标，于是再次失败并留下 tmp，函数却返回且吞异常（`WatermarkServer.cs:1536-1557`）。这可能影响 admins/config/policy 等所有通用原子写。建议采用可移植的 replace 策略、保留错误日志和写后验证，不应让调用者误以为保存成功。

### R18（中低）失败登录的 600ms Sleep 与无全局请求限速会放大 ThreadPool 占用

每个失败登录都在 worker 上同步 Sleep，HTTP body/响应也同步处理；按 IP 的五次限制不能阻止大量不同源 IP 同时消耗 worker（`WatermarkServer.cs:2403-2421`、`WatermarkServer.cs:2715-2736`）。建议用异步延迟/全局限速/反向代理连接约束替代阻塞等待。

### R19（低）若干注释和实际行为不一致，维护时容易误判

- `/api/logs` 注释写“最多 8MB”，常量实际为 32MB（`WatermarkServer.cs:457-461`、`WatermarkServer.cs:1224-1249`）。
- 终端卡片写“每 5 秒自动刷新”，主公共轮询实际为 10 秒（`console/index.html:727-730`、`console/index.html:3368-3388`）。
- Unix 权限清理中 `.tmp` 在删除后 `continue`，后面的第二个 `.tmp` 判断不可达，虽不影响清理结果，但属于冗余死代码（`WatermarkServer.cs:5861-5872`）。

---

## 14. 后续开发的最小契约清单

为避免后续修改破坏现有客户端，建议团队至少把以下契约冻结并补测试：

1. 心跳公开 JSON/KV 两种响应格式、全部 flat 字段和 rev/hash 注入位置（`WatermarkServer.cs:2489-2600`、`WatermarkServer.cs:5078-5115`）。
2. TCP 首包/广播包统一为带版本的换行 JSON，并明确旧客户端兼容期（`WatermarkServer.cs:1366-1378`）。
3. `shot_archived` 的 shotId/shotPath/shotBytes/shotSha256 与 evidence 文件名映射（`console/index.html:2737-2767`、`WatermarkServer.cs:6028-6045`）。
4. 同步/按需上传的 SHA-256 口径、幂等与 409/200+success=false 差异（`WatermarkServer.cs:3095-3265`、`WatermarkServer.cs:5914-5984`）。
5. NG_DATA_ROOT 文件格式，特别是 watermark_groups.json 实为行文本、watermark_clients.json 只写不读（`WatermarkServer.cs:4242-4260`、`WatermarkServer.cs:4262-4266`）。
6. 管理 token 头与 Cookie 双通道、12 小时滑动会话，以及所有公开端点白名单（`WatermarkServer.cs:3590-3619`、`WatermarkServer.cs:3777-3794`）。
7. 将冒烟扩展到登录鉴权、心跳、策略生效、审计持久化、证据幂等/冲突、权限检查；当前四点脚本不足以作为完整回归（`tests/server_smoke.sh:13-30`）。
