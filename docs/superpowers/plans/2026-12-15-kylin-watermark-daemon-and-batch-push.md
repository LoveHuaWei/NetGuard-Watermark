# 银河麒麟水印守护与批量推送 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在麒麟 V10（ARM64、UKUI/X11）上交付策略驱动的 X11 可见水印 root 守护、事件驱动取证，以及可由管理员终端批量推送的安装物（install.sh + .run 单文件）。

**Architecture:** 单一二进制 `NetGuardKylinClient` 新增 `--daemon` 子命令：root systemd 服务（新单元 `netguard-watermark.service`）长跑 Watch v1 循环，按 logind 活动图形会话解析身份，经 `IX11Screen` seam（P/Invoke libX11/XShape/XRandR/Xft/XGetImage）在会话 display 上画 override-redirect 平铺水印并周期 Raise；剪贴板位图事件触发"捕获→PNG→NGSV1→vault→上传"取证链（与 Windows 同源密钥/密文/上传端点）；M3 交付 LF 规范的 install.sh/uninstall.sh（唯一安装引擎）与薄外层 `.run`。所有 X11/logind/剪贴板/捕获边界都走 fake seam，Windows 编译机上全量可测。

**Tech Stack:** .NET 8 (net8.0, self-contained, RID 由构建脚本注入)、纯 BCL、P/Invoke (libX11.so.6/libXext.so.6/libXrandr.so.2/libXrender.so.1/libXft.so.2/libfontconfig.so.1/libc)、POSIX bash install 脚本、自写测试 harness（无第三方测试框架）。

**Spec:** `docs/superpowers/specs/2026-12-15-kylin-watermark-daemon-and-batch-push-design.md`（已批准 + §10 实施期修订记录；本计划从其 §5/§6 论证）。接口事实存档：`.superpowers/sdd/2026-11-21-win11-wizard-bin-signing/kylin-plan-facts.md`（逐字签名与 file:line 锚点，任务引用 `W:`=KylinClient.Watch.cs、`PS:`=KylinClient.PolicyStore.cs、`CORE:`=KylinClient.Core.cs、`TEST:`=tests/KylinClientTests.cs、`PROTO:`=WatchV1Protocol.cs、`BUILD:`=build_client_kylin.bat）；对抗复审档案：同目录 `kylin-plan-review.md`。

## Global Constraints

- 目标平台：银河麒麟 V10 SP1 2303/2403、UKUI、X11-first；Wayland/未知显示服务器一律检测→降级上报，不画；ARM64 only。
- 离线构建：.NET 8 SDK/NuGet 缓存，绝不联网下载；`build_client_kylin.bat` 契约钉死——恰好 2 个 restore + 2 个 publish（TEST:2457-2458）、纯 ASCII（:2700-2702）、禁 `release\`/下载词（:2741-2751）、必须保留既有要素清单（:2707-2776）。
- `client-dotnet/publish/<rid>` **恰好 2 文件契约不变**（TEST:2597-2606，两个 RID 共用同一循环断言）——本计划任何任务都不得向 publish 目录添加文件或修改该契约；水印单元等一切新产物只经 `kylin/bundle/` 交付。
- `templates/netguard-kylin-client.service`（oneshot 自检单元）**一字不动**；其契约测试（TEST:2321-2357）不变。新水印单元有独立契约测试。
- LF 纪律：新增仓库根 `.gitattributes` 恰两行 `*.service text eol=lf`、`*.sh text eol=lf`（工作区检出即 LF，不触碰 `templates/install.cmd` 的 GBK/CRLF 纪律）；交付物字节无 0x0D；`templates/install.cmd` 不在本计划触碰范围。
- 新增生产源文件必须同时加进 `client-dotnet/NetGuardKylinClient.csproj:17-26` 与 `NetGuardKylinClient.Tests.csproj:17-26` 的 `<Compile Include>` 清单（两工程 `EnableDefaultCompileItems=false`）；新测试加进 `RegisteredTests()`（TEST:2918-2959）+ `private static void Kylin_Xxx()`。
- 测试命令：全套 `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj`；子集 `-- --filter <子串>`；GREEN 判据 = `NET8_KYLIN_CLIENT_TESTS=<n> FAILURES=0` 且退出码 0。无 SDK 环境下不可达 GREEN 的步骤必须如实标注 pending-build，不得记 GREEN。
- 不动 Windows 交付线：`templates/install.cmd`、`ConfigBaked.cs`、`SingleFileInstaller.cs`、.NET 3.5 测试套件、Windows `WatchV1SafeBaseline.KvText` 全部不改；麒麟 `KylinPolicyStore.SafeBaseline` 4 行逐字文本不变（PS:67-71，TEST:20-24 钉死）。
- 服务端协议零改动：watch 走既有 `/api/policy/watch`（TimeoutMs=28000，PROTO:2713-2717）；取证上传走既有 `/api/forensic/sync`（octet-stream ≤8MB、device/path/sha256 query、body=密文原字节、成功判定 `\"success\":true`）。
- `wdaEffective` 恒 false（Cap:28）；不宣称 WDA 等效；所有麒麟实机项 not_run 直至真机清单通过。
- 文档契约：`Kylin_DocsDoNotClaimWdaOrX11Complete`（TEST:2792-2820）的 17 条必含语句必须在两份文档中存活（含 `无 X11 可见水印`、`wdaEffective=false`、`not_run`、`只证明`、`oneshot`），改写只允许阶段限定形式保子串命中。
- 环境擦除：擦除 `NG_INSTALL_ROOT`/`NG_INSTALL_DEST`/`NG_INSTALL_UI` 只发生在 `KylinWatermarkDaemon.CreateDefaultStore()` 与 Core `--daemon` 生产装配路径（幂等；构造器/Run 不重复擦），install.sh 启动即擦（镜像 SingleFileInstaller.cs:191-194）。除擦除测试外，所有守护测试经构造器注入 IsolatedInstall 根下自建的 store 与 fakes，禁止走 CreateDefaultStore()。
- 证据密钥材料逐字节对齐 Windows：`MD5(密码 ASCII + CRLF)` 为 UninstallKeyHash（实测 MD5("666888\r\n")=4785507d686d918efb022c81796ea945）；material = `UninstallKeyHash + "|NetGuardScreenVault|v1"`；key = `EvidenceCrypto.DeriveKey(material)`。
- commit trailer `Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>`；显式 pathspec `git add`（禁 `git add -A`）；无 remote 不 push。
- 每个里程碑末尾的"里程碑合并"步骤由控制器执行（沿用 backup→checkout→ff-merge→apply --3way 流程），不是实现者任务；合并后立即交付该里程碑的真机验收清单（git 跟踪文件 `docs/superpowers/plans/2026-12-15-kylin-acceptance-checklists.md`，复选框+命令+预期输出+not_run 标注）。

## Review Focus

1. **多活动/非图形会话**（SSH、greeter、字典序"10"<"7"）：水印与身份只跟"活动图形会话"（State=active && Active=yes && Type=x11 && Class=user）走，非图形会话不得抖动身份围栏 → Task 5 测试钉。
2. **X 会话中途重启/注销/重登**：守护必须清理旧连接与旧 overlay、重连重画并周期 Raise，不留僵尸窗口、不沿用旧身份 → Task 7 生命周期+Raise 测试钉。
3. **断网冷启动**：有凭据时缓存 policy.cache 优先并立即绘制（模板可区分缓存与基线）；缓存缺失/损坏 fail-closed 到 SafeBaseline → 编译内置默认视觉仍可见；无凭据恒 BaselineDefaults（PS:136 LoadPolicy 无凭证恒回基线——测试必须先 SaveCredential 才能验证缓存路径）→ Task 7 测试钉。
4. **推送代理继承 NG_INSTALL_ROOT/NG_INSTALL_DEST**：CreateDefaultStore 与 install.sh 必须擦除，否则机器根被重定向 → Task 7/15 测试钉。
5. **`screenshot_policy=allow` 必须零取证文件**（显式 screenshot_policy 优先于 anti_capture，镜像 Guard 的 !explicitShot）；SafeBaseline 强制下无论缓存如何都是 block+shot_vault=on+512MB+90 天 → Task 10/11 测试钉。

---

# 里程碑 M1：X11 水印守护

### Task 1: X11 seam 接口与 Fake

**Files:**
- Create: `client-dotnet/KylinClient.X11.cs`
- Modify: `client-dotnet/NetGuardKylinClient.csproj`（Compile 清单 +1 行）、`client-dotnet/NetGuardKylinClient.Tests.csproj`（+1 行）
- Test: `tests/KylinClientTests.cs`（新增 `Kylin_X11_*` 测试 + RegisteredTests 注册）

**Interfaces:**
- Produces（后续任务逐字引用）:
```csharp
public sealed class KylinRect { public int X; public int Y; public int Width; public int Height; }
public sealed class KylinX11Output { public string Name; public int X; public int Y; public int Width; public int Height; }
public sealed class KylinX11Session
{
    public bool Connected;            // false 时 FailureReason 非空
    public string FailureReason;      // "" 当 Connected；如 "xauth-unreadable"、"display-open-failed"、"font-missing"
    public IReadOnlyList<KylinX11Output> Outputs;
}
public sealed class KylinCaptureFrame { public int Width; public int Height; public int Stride; public byte[] Bgra; }
public sealed class KylinDrawCommand
{
    public int X; public int Y; public int AngleDegrees;   // -45..45
    public string Text; public string FontFamily;          // FontFamily 空 → 实现端默认链
    public int FontSize; public bool Bold;
    public int R; public int G; public int B; public int Alpha;   // 0..255
    public int OutlineWidth; public int OutlineAlpha; public int OutlineR; public int OutlineG; public int OutlineB;
}
public sealed class KylinVisualFrame { public IReadOnlyList<KylinDrawCommand> Commands; }
public interface IX11Screen : IDisposable
{
    KylinX11Session Connect(string displayName, string xauthorityPath);
    void Present(KylinVisualFrame frame);   // 每输出一个 override-redirect 窗口；先清后画
    void Raise();                           // 置顶 tick（守护周期调用）
    int SampleLuminance(KylinRect rect);    // 0..255；未连接时抛 InvalidOperationException
    KylinCaptureFrame CaptureFullScreen();  // root 窗口 BGRA 全屏帧（含水印 override-redirect 窗口）；未连接时抛
    bool IsConnected { get; }
}
public interface IX11ScreenFactory { IX11Screen Create(); }
```
- `FakeX11Screen`（测试用）：记录每次 Present 的 frame、Connect 参数、Raise 次数；`SampleLuminance` 由脚本队列驱动；`CaptureFullScreen` 返回脚本注入的 `KylinCaptureFrame`。

- [ ] **Step 1: 写失败测试** — `Kylin_X11FakeRecordsFramesAndConnectArgs`：Connect 记录 displayName/xauthorityPath；两次 Present 的命令序列可回读；SampleLuminance 出队脚本值；CaptureFullScreen 返回注入帧；Dispose 后 IsConnected=false。断言用既有 `Expect(...)`（TEST:154-157）。
- [ ] **Step 2: 跑测试确认失败** — Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_X11Fake`；Expected: FAIL（类型不存在）。
- [ ] **Step 3: 实现** — 上述类型逐字放入 `KylinClient.X11.cs`；`FakeX11Screen` 放 `tests/KylinClientTests.cs`；两个 csproj 各加 `<Compile Include>`；`RegisteredTests()` 注册。
- [ ] **Step 4: 跑测试确认通过** — 同 Step 2 命令；Expected: `FAILURES=0`。
- [ ] **Step 5: Commit** — `git add client-dotnet/KylinClient.X11.cs client-dotnet/NetGuardKylinClient.csproj client-dotnet/NetGuardKylinClient.Tests.csproj tests/KylinClientTests.cs && git commit -m "feat: add kylin x11 screen seam and fake"`

### Task 2: KV 行解析、视觉策略解析（白名单 + 内置基线默认）

**Files:**
- Create: `client-dotnet/KylinClient.VisualSpec.cs`
- Modify: 两个 csproj（+1 行）
- Test: `tests/KylinClientTests.cs`

**Interfaces:**
- Produces:
```csharp
public sealed class KylinVisualSpec
{
    public string Template; public string Dept; public string TimeFormat; public string FontFamily;
    public int Opacity; public int FontSize; public bool Bold;
    public int ColorR; public int ColorG; public int ColorB;
    public int SpacingX; public int SpacingY; public int Angle; public int TileOffsetX; public int TileOffsetY;
    public double LineSpacing;
    public bool Outline; public int OutlineWidth; public int OutlineAlpha; public int OutlineR; public int OutlineG; public int OutlineB;
    public bool AdaptiveColor; public int AdaptiveStrength;   // 阶段 2 仅解析存档，不参与两档规则（裁定，见 F40）
    public static KylinVisualSpec BaselineDefaults();
    // kv == null → false；否则恒 true（缺失键取默认；badge_font_size 等无落点键解析后丢弃）。
    public static bool TryFromKv(System.Collections.Generic.IDictionary<string, string> kv, out KylinVisualSpec spec);
    // 扁平 "key=value\n" 文本 → 字典：Ordinal；首个 '=' 切分；无 '=' 的行丢弃；重复键后值覆盖前值；key 两侧 Trim；空 text → 空字典（true）。
    public static bool TryParseKvLines(string text, out System.Collections.Generic.IDictionary<string, string> kv);
}
```
- 解析键与钳制逐字对齐 Windows `WatchV1StyleSnapshot`（锚点 WatermarkClient.PolicyCacheV1.cs:278-306）：`opacity`(1..255, <8 提到 8)、`font_size`/`badge_font_size`(8..60，badge_font_size 解析后**丢弃**——Spec 无 badge 字段，裁定记录)、`is_bold`/`wm_outline`(仅 "0"/"1")、`color_rgb`/`wm_outline_color_rgb`(r,g,b 各 0..255)、`spacing_x`(60..800)、`spacing_y`(40..600)、`angle`(-45..45)、`tile_offset_x`/`tile_offset_y`(-2000..2000)、`wm_outline_width`(0..8)、`wm_outline_alpha`(0..255)、`line_spacing`(double 1.0..2.5, InvariantCulture)。非法值丢弃该键（"invalid last drops it" 语义）；另读取展示键 `template`/`dept`/`time_format`/`font_family`/`adaptive_color`(0/1)/`adaptive_strength`(0..100)。
- `BaselineDefaults()` 逐值镜像 Windows `WatchV1SafeBaseline.KvText` 视觉字段（kylin-plan-facts.md §5.1 逐字）：template=`{username} | {dept} | {ip} | {time}`、dept=`核心业务研发部`、time_format=`yyyy-MM-dd HH:mm`、line_spacing=1.45、opacity=22、font_size=13、is_bold=0、color_rgb=120,120,120、spacing_x=380、spacing_y=240、angle=-22、tile_offset_x=-100、tile_offset_y=40、wm_outline=0/0/0/空、adaptive_color=1、adaptive_strength=80、font_family=""（空→实现端默认链）。**不读 Windows 注册表，不复用 Windows 类型**。

- [ ] **Step 1: 写失败测试** — `Kylin_KvLinesParseDuplicatesLastWins`：重复键后值胜、无 '=' 行丢弃、空文本空字典；`Kylin_VisualSpecParsesWhitelistedKeysWithClamps`：全 15 键合法值解析正确（badge_font_size 断言"接受且不影响任何字段"）；`opacity=3`→8；`spacing_x=900`→丢弃（保持默认）；`angle=90`→丢弃；`line_spacing=3.0`→丢弃；`color_rgb=1,2`→丢弃；`wm_outline=2`→丢弃；未知键/`watch_` 前缀行忽略；`TryFromKv(null)`→false。`Kylin_VisualSpecBaselineDefaultsMirrorWindowsSafeBaseline`：逐字段断言上表值。
- [ ] **Step 2: 跑测试确认失败** — Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_`；Expected: FAIL。
- [ ] **Step 3: 实现** — 字典与解析用 `StringComparer.Ordinal`；`BaselineDefaults()` 返回上表常量。
- [ ] **Step 4: 跑测试确认通过** — 同 Step 2；Expected: `FAILURES=0`。
- [ ] **Step 5: Commit** — `git add client-dotnet/KylinClient.VisualSpec.cs client-dotnet/NetGuardKylinClient.csproj client-dotnet/NetGuardKylinClient.Tests.csproj tests/KylinClientTests.cs && git commit -m "feat: add kylin kv parsing and visual spec with baseline defaults"`

### Task 3: 平铺几何规划器（纯托管 + 指令序列 golden）

**Files:**
- Create: `client-dotnet/KylinClient.TilePlanner.cs`
- Modify: 两个 csproj（+1 行）
- Test: `tests/KylinClientTests.cs`

**Interfaces:**
- Consumes: Task 1 `KylinVisualFrame`/`KylinRect`、Task 2 `KylinVisualSpec`。
- Produces:
```csharp
public sealed class KylinPageIdentity { public string Username; public string Dept; public string Ip; }
public static class KylinTilePlanner
{
    // 几何规则（钉死）：网格自 (TileOffsetX, TileOffsetY) 起、步距 (SpacingX, SpacingY)，
    //   覆盖数 = ceil((W - |offset 归约|)/SpacingX) 类推——实现为：k 从 0 起，x = TileOffsetX + k*SpacingX，
    //   x 首次 >= Width 后停止；TileOffsetX 允许负值（首列可越界，由窗口裁剪），Y 同规则。
    // adaptive_color=1 时按 sampleLuminance(rect) 分两档：<128 用白字（Outline 依 spec），>=128 用 spec.ColorRGB；
    //   adaptive_strength 仅存档不消费（阶段 2 裁定）。
    // 占位符替换：{username}/{dept}/{ip}/{time}，time 用 now.ToString(spec.TimeFormat, InvariantCulture)；
    //   空占位符值替换为 "-"；未知占位符原样保留。FontFamily = spec.FontFamily 原样传入命令。
    public static KylinVisualFrame Plan(KylinVisualSpec spec, KylinX11Output output,
        KylinPageIdentity page, System.DateTime now, System.Func<KylinRect, int> sampleLuminance);
}
```

- [ ] **Step 1: 写失败测试** — `Kylin_TilePlannerCoversOutputOnGrid`：800x600、spacing 380x240、offset(-100,40) → 覆盖计数 ≥ ⌈(800+100)/380⌉×⌈(600-40)/240⌉、首行 y==40、相邻列 x 步距==380（**不断言全部坐标界内**——offset 允许越界，F18 裁定）；`Kylin_TilePlannerSubstitutesPlaceholders`：template 含四占位符 → 命令 Text 逐字断言（time 用固定 now）；`Kylin_TilePlannerAdaptiveColorBuckets`：FakeX11Screen 脚本亮度 60/200 → 两档颜色逐字断言；`Kylin_TilePlannerEmptyIdentityUsesDash`：Username=null → `{username}`→"-"；`Kylin_TilePlannerGoldenBaselineCommandSequence`：BaselineDefaults+固定 output/now → 指令序列快照（命令数/每条坐标/Text/颜色/FontFamily 逐字断言，作为 Linux golden 的编译机替身，F13）。
- [ ] **Step 2: 跑测试确认失败** — Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_TilePlanner`；Expected: FAIL。
- [ ] **Step 3: 实现** — 纯几何，无 P/Invoke；Alpha = spec.Opacity。
- [ ] **Step 4: 跑测试确认通过** — 同 Step 2；Expected: `FAILURES=0`。
- [ ] **Step 5: Commit** — `git add client-dotnet/KylinClient.TilePlanner.cs client-dotnet/NetGuardKylinClient.csproj client-dotnet/NetGuardKylinClient.Tests.csproj tests/KylinClientTests.cs && git commit -m "feat: add kylin tile planner with placeholders, buckets and golden"`

### Task 4: Linux X11 实现（P/Invoke）与工厂选择

**Files:**
- Create: `client-dotnet/KylinClient.X11Native.cs`
- Modify: 两个 csproj（+1 行）
- Test: `tests/KylinClientTests.cs`

**Interfaces:**
- Consumes: Task 1 全部类型（含 CaptureFullScreen）。
- Produces:
```csharp
public sealed class KylinX11ScreenFactory : IX11ScreenFactory
{
    // 非 Linux 返回 null（调用方降级）；Linux 返回 KylinX11Screen 实例。
    public IX11Screen Create();
}
internal sealed class KylinX11Screen : IX11Screen
{
    // DllImport("libX11.so.6") XOpenDisplay/XCloseDisplay/XDefaultScreenOfDisplay/XRootWindowOfScreen/
    //   XCreateSimpleWindow(override_redirect=True)/XMapWindow/XRaiseWindow/XSync/XGetImage/XDestroyImage/XFlush;
    // DllImport("libXext.so.6") XShapeCombineRectangles(ShapeInput, 空矩形=无输入区域);
    // DllImport("libXrandr.so.2") XRRGetScreenResourcesCurrent/XRRGetOutputInfo/XRRGetCrtcInfo/XRRFree*;
    //   【裁定】不用 XRandR 事件监听——输出/分辨率变化由守护轮询+Present 时重建兜底（延迟上限=重绘节拍，F11 留痕）；
    //   depth-24/无合成器回退按 X11 惯例实现并在实现报告中说明（设计 §7 开放点）。
    // DllImport("libXrender.so.1") XRenderSetPictureTransform(旋转矩阵);
    // DllImport("libXft.so.2") XftDrawCreate/XftDrawStringUtf8/XftColorAllocValue/XftDrawDestroy + XftFontOpenName;
    // DllImport("libfontconfig.so.1") FcInit/FcConfigGetCurrent/FcMatch(字体链: 命令 FontFamily → "Noto Sans CJK SC" → "sans-serif");
    //   【裁定】全部回退均加载失败 → Connect/Present 失败 → FailureReason="font-missing" → 守护降级上报不画
    //   （设计 §7"宁可降级上报也不画错字"）。
    // CaptureFullScreen: XGetImage(root, 0,0, screenW, screenH, ZPixmap) → BGRA 行序 KylinCaptureFrame。
    // 全部 P/Invoke 私有，崩溃面=连接失败→FailureReason，绝不抛出未捕获异常到守护。
    // 每次 Present：对每个 output 确保窗口存在（分辨率变化时重建），XShape 空输入区域，绘制 tile，XSync。
}
```
- Windows/测试机上该文件只参与编译（DllImport 运行时才解析）；生产装配不得在非 Linux 上构造它。

- [ ] **Step 1: 写失败测试** — `Kylin_X11FactoryIsNullOffLinux`：在当前（Windows）测试环境断言 `new KylinX11ScreenFactory().Create() == null`，失败消息注明该断言在 Linux 上必须反转（真机验收项）。（F38 的恒真注入测试不设——fake 注入正确性由 Task 7 守护测试覆盖。）
- [ ] **Step 2: 跑测试确认失败** — Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_X11Factory`；Expected: FAIL。
- [ ] **Step 3: 实现** — `RuntimeInformation.IsOSPlatform(OSPlatform.Linux)` 门控；P/Invoke 逐条按上注释；实现者按 X11 惯例写窗口/绘制/XShape/捕获细节。
- [ ] **Step 4: 跑测试确认通过** — 同 Step 2；Expected: `FAILURES=0`。
- [ ] **Step 5: linux-arm64 编译核验** — 若 `client-dotnet/obj` 尚无 linux-arm64 资产，先执行离线 restore（镜像 BUILD:80）：`dotnet restore client-dotnet/NetGuardKylinClient.csproj -r linux-arm64 --source client-dotnet/publish/.offline-source`；再 `dotnet build client-dotnet/NetGuardKylinClient.csproj -c Release -r linux-arm64 --no-restore -p:PublishSingleFile=false`（仅证明编译，不执行）；Expected: rc=0。SDK 不可用时如实标注 pending-build。
- [ ] **Step 6: Commit** — `git add client-dotnet/KylinClient.X11Native.cs client-dotnet/NetGuardKylinClient.csproj client-dotnet/NetGuardKylinClient.Tests.csproj tests/KylinClientTests.cs && git commit -m "feat: add kylin native x11 screen implementation behind factory"`

### Task 5: logind 图形会话过滤与页面解析 seam

**Files:**
- Modify: `client-dotnet/KylinClient.Logind.cs`、`client-dotnet/KylinClient.Identity.cs`（如 KylinLoginSession 字段在彼处）
- Test: `tests/KylinClientTests.cs`

**Interfaces:**
- Consumes: 既有 `ILoginSessionSource`/`ILogindProcessRunner`/`LogindProcessResult`/`KylinLoginSession`/`KylinLoginSession.NoActiveSession`（Logind.cs:20-51）。
- Produces:
```csharp
// KylinLoginSession 增加四个属性（既有字段与既有测试辅助 LoginSession 不破坏；新字段默认 ""）：
//   public string SessionType;     // "x11" / "wayland" / ""
//   public string Seat;            // 如 "seat0"
//   public string Display;         // 如 ":0"（x11 图形会话）
//   public string NoActiveReason;  // ""=正常；"multi-graphical-session"=并发多图形会话降级；
//                                  // "wayland-session"=仅存在活动 wayland 会话降级（F31/F19 载体字段，逐字名）
// show-session 属性白名单由 4 键扩为 8 键（键名数组与精确计数同步，Logind.cs:304,307）：
//   Name, State, Active, Leader, Type, Class, Seat, Display
// 过滤与选择（ReadActiveSession 内，集合纯函数，绝不字典序）：
//   候选 = State=active && Active=yes && Type=x11 && Class=user
//   恰 1 个 → 它
//   >1 个 → HasActiveSession=false 的会话实例，NoActiveReason="multi-graphical-session"，绝不按字典序挑
//   0 个 → 已解析的 NoActiveSession（不是未解析）；但若存在 State=active && Active=yes && Type=wayland
//          的会话 → NoActiveReason="wayland-session"（否则 ""）；loginctl 读数失败（null）语义不变。
public sealed class KylinLoginPage
{
    public bool Resolved; public string Display; public string XauthorityPath; public string FailureReason;
}
public interface ILoginPageResolver
{
    // 生产实现：读 /proc/<LeaderPid>/environ 的 DISPLAY 与 XAUTHORITY（root 可读）；
    //   缺 XAUTHORITY 时回退 homeProvider(Uid) + "/.Xauthority"；任何失败 → Resolved=false + FailureReason。
    KylinLoginPage Resolve(KylinLoginSession session);
}
// 生产 resolver 构造：KylinLoginPageResolver(Func<int, byte[]> environReader, Func<uint, string> homeProvider)
//   —— 两个 seam 均可注入；生产默认 environReader 读真 /proc，homeProvider 用 libc getpwuid（F21）。
```
- 身份围栏语义不变：选择函数是图形候选集合的**纯函数**；`LoginSessionId`（会话 id 字符串）进围栏（ID:35-43 SameFenceIdentity 比较 LoginSessionId），SSH 会话永不出现在候选 → 围栏不抖。

- [ ] **Step 1: 写失败测试**（钉 Review Focus 1）：
  - `Kylin_LogindPrefersGraphicalOverLexicographic`：脚本 {id "10"(tty 活动), id "7"(Type=x11,Class=user,Display=:0 活动)} → 选中 "7"（旧字典序实现选 "10"——一条测试同时钉 Type 过滤与非字典序，F20/F44）。
  - `Kylin_LogindOnlyNonGraphicalReturnsParsedNoActiveSession`：仅 tty/ssh 活动会话 → HasActiveSession=false、NoActiveReason=""、解析成功（区别于未解析 null）。
  - `Kylin_LogindTwoGraphicalSessionsDegraded`：两个 x11 活动会话 → HasActiveSession=false + NoActiveReason=="multi-graphical-session"（逐字）。
  - `Kylin_LogindWaylandOnlyDegraded`：仅活动 wayland 会话 → NoActiveReason=="wayland-session"（F31）。
  - `Kylin_LoginPageResolverReadsProcEnvironFallbackXauthority`：environReader+homeProvider 双 seam 覆盖三支路（environ 有 XAUTHORITY / 缺 XAUTHORITY 回退 home / 两路全失败 → Resolved=false+FailureReason）（F21）。
  - 既有失败矩阵（TEST:997-1021）、at-cap 脚本、**`Kylin_LoginUidIsNotWtsLuid` 的 show-session fake 输入（TEST:1076）**与命令前缀断言（TEST:1083-1086 `loginctl show-session 7 ` StartsWith，--property 追加在会话 id 之后）全部同步补 4 个新属性行（F42）；所有脚本行数满足 8 键精确计数。
- [ ] **Step 2: 跑测试确认失败** — Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_Logind`；Expected: FAIL（新属性缺行 → 白名单计数失败）。
- [ ] **Step 3: 实现** — 白名单扩为 8、过滤/选择按 Produces、`NoActiveReason` 载体、resolver 双 seam；getpwuid 生产实现在非 Linux 上保持异常路径（Windows 不触达）。
- [ ] **Step 4: 跑测试确认通过** — 同 Step 2；Expected: `FAILURES=0`（全套无回归）。
- [ ] **Step 5: Commit** — `git add client-dotnet/KylinClient.Logind.cs client-dotnet/KylinClient.Identity.cs tests/KylinClientTests.cs && git commit -m "feat: restrict kylin session selection to the active graphical session"`

### Task 6: server.conf 端点源

**Files:**
- Create: `client-dotnet/KylinClient.ServerEndpoint.cs`
- Modify: 两个 csproj（+1 行）
- Test: `tests/KylinClientTests.cs`

**Interfaces:**
- Consumes: `KylinPolicyStore.MachineConfigRoot`（PS:106）。
- Produces:
```csharp
public interface IServerEndpointSource { string TryRead(); }   // "host:port" 或 null（fail-closed）
public sealed class KylinServerEndpointFileSource : IServerEndpointSource
{
    // 读 MachineConfigRoot/server.conf：单行 Trim；必须恰一次冒号、host 非空且无 scheme/空格/斜杠、
    // port 1..65535 十进制；任何违规/缺失/IOException → null。文件缺失是"未配置"不是错误。
    // 【裁定 F24】http 前缀转换归守护装配：urlBase = "http://" + hostPort（本阶段不支持 https，手册注明）。
    public KylinServerEndpointFileSource(KylinPolicyStore store);
}
public static class KylinEndpointUrl { public static string ToUrlBase(string hostPort);   // null→null；否则 "http://"+hostPort }
```

- [ ] **Step 1: 写失败测试** — `Kylin_ServerEndpointParsesHostPortOnly`：`20.8.254.1:8888`→OK；`http://x:80`/`x :80`/`x:0`/`x:70000`/`x`/空行/两行 → null；`IsolatedInstall` 下缺文件 → null。注意 `IsolatedInstall` 已设 `NG_INSTALL_ROOT`（TEST:133-136），MachineConfigRoot 随之入临时根。`Kylin_EndpointToUrlPrefixesHttp`：`"20.8.254.1:8888"`→`"http://20.8.254.1:8888"`；null→null。
- [ ] **Step 2: 跑测试确认失败** — Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_ServerEndpoint`（再 `-- --filter Kylin_EndpointToUrl`）；Expected: FAIL。
- [ ] **Step 3: 实现**。
- [ ] **Step 4: 跑测试确认通过** — 同 Step 2；Expected: `FAILURES=0`。
- [ ] **Step 5: Commit** — `git add client-dotnet/KylinClient.ServerEndpoint.cs client-dotnet/NetGuardKylinClient.csproj client-dotnet/NetGuardKylinClient.Tests.csproj tests/KylinClientTests.cs && git commit -m "feat: add kylin server.conf endpoint source with http prefix helper"`

### Task 7: 守护主循环与 --daemon CLI

**Files:**
- Create: `client-dotnet/KylinClient.Daemon.cs`
- Modify: `client-dotnet/KylinClient.Core.cs`（Main/Run 加 `--daemon` 分支 + Usage 行）、两个 csproj（+1 行）
- Test: `tests/KylinClientTests.cs`

**Interfaces:**
- Consumes: Task 1-6 全部 Produces + 既有 `KylinWatchClient.BeginWatch(Action<WatchV1AttemptCompletion>)`（W:424）、`KylinIdentityTracker.ReadCurrent(deviceId, hostname, provisioned)`（ID:216）、`KylinPolicyStore.LoadPolicy()/HasProvisionedCredential`（PS:114,134）、`KylinCredentialProvider.TryRead()`（W:55）、`SaveWatchTestCredential`（TEST:513-518）。
- Produces:
```csharp
public sealed class KylinWatermarkDaemon
{
    // 节拍常量为 internal static 可写字段（测试注入小节拍，F23）：
    internal static int SessionPollMs = 5000;      // 会话轮询
    internal static int DefaultRedrawMs = 60000;   // 重绘下限
    internal static int ReconnectBackoffMinMs = 5000;
    internal static int ReconnectBackoffMaxMs = 300000;
    // 语义（钉死，F23）：
    //  ① 首拍立即执行完整 1-6 步并 Present（重绘门自首拍后计时）；
    //  ② 会话变化/消失当拍立即重绘/关屏；
    //  ③ ReadActiveSession 返回 null（loginctl 未解析）按"无会话"处理并退避，不发降级哨兵（不是降级，是暂不可知）；
    //  ④ watch 完成后立即再 BeginWatch（长轮询 28s），但重试同样受退避字段约束（避免 NetworkFailure 忙循环）。
    // 循环（每拍）：
    //   1) sessions.ReadActiveSession()：null → 退避继续；HasActiveSession=false →
    //      NoActiveReason=="multi-graphical-session"/"wayland-session" → 关闭屏幕 + 哨兵
    //      `NG-KYLIN daemon degraded <NoActiveReason>`；NoActiveReason=="" → 静默关闭屏幕继续轮询。
    //   2) pages.Resolve(session) 失败 → 哨兵 reason=xauth-unreadable，继续。
    //   3) 屏未连接 → screens factory Connect(display, xauth)。失败 → 哨兵 reason=<FailureReason> + 退避。
    //      连接后每次 Present 前/看护 tick 调 screen.Raise()（F9 置顶）。
    //   4) 身份：无凭据 → 画 BaselineDefaults（PS:136 LoadPolicy 无凭证恒回基线）；
    //      有 → identities.ReadCurrent(cred.DeviceId, hostname, true) → 未解析同基线路径。
    //      【裁定 F22】身份读取每拍恰一次：守护先 ReadActiveSession，再把它交给身份链（测试脚本按每拍 2 次读取编排，
    //      与既有 TEST:1090-1094 事实一致）。
    //   5) 策略：LoadPolicy() 文本 == KylinPolicyStore.SafeBaseline → BaselineDefaults；
    //      否则 KylinVisualSpec.TryParseKvLines → TryFromKv（恒 true）→ KylinTilePlanner.Plan → screen.Present。
    //      断网/NetworkFailure/Timeout 不改缓存（缓存策略继续显示）。
    //   6) watch：HasProvisionedCredential 且 endpoint!=null → urlBase=KylinEndpointUrl.ToUrlBase(endpoint) →
    //      BeginWatch(onCompleted)；完成回调内重新 LoadPolicy→重绘；endpoint==null → 不进 watch，
    //      哨兵 `NG-KYLIN daemon degraded endpoint-missing`。
    // 看护：内部线程每 2s 校验 screen.IsConnected + screen.Raise()；丢 → 清理旧会话状态并重连（F9）。
    // CancellationToken → 清理窗口、释放、返回 0。
    public KylinWatermarkDaemon(KylinPolicyStore store, IServerEndpointSource endpoint,
        IKylinWatchTransportFactory transports, ILoginSessionSource sessions, ILoginPageResolver pages,
        IX11ScreenFactory screens, System.Func<string> hostnameProvider, System.Func<System.DateTime> clock,
        System.Action<string> log);
    public int Run(System.Threading.CancellationToken cancellation);
    // 工厂：先擦 NG_INSTALL_ROOT/NG_INSTALL_DEST/NG_INSTALL_UI（幂等）再构造 store（先擦后构造顺序被测试钉住）。
    // 【F52】生产 store 构造依赖 HOME（PS:265-269 空则抛）——单元模板已加 Environment=HOME=/root（Task 8）。
    public static KylinPolicyStore CreateDefaultStore();
}
```
- CLI（Core.Run，CORE:15-17 处加分支）：
```csharp
// args==["--daemon"] → 生产装配（CreateDefaultStore、KylinServerEndpointFileSource、KylinApmTransportFactory、
//   LogindSessionSource、生产 KylinLoginPageResolver(environReader 默认读 /proc, homeProvider=getpwuid)、
//   KylinX11ScreenFactory、hostname=Environment.MachineName）→ new KylinWatermarkDaemon(...).Run(token)。
// Usage 行（CORE:41）改为 "Usage: NetGuardKylinClient --self-check | --version | --daemon"
```

- [ ] **Step 1: 写失败测试**（钉 Review Focus 2/3/4；除 Scrub 外全部经构造器注入 IsolatedInstall 根下自建 store 与 fakes，F48）：
  - `Kylin_DaemonScrubHappensBeforeDefaultStoreConstruction`：设 `NG_INSTALL_ROOT=<tmp>` → `CreateDefaultStore()` → 断言环境变量已空 **且** 返回 store 的 MachineConfigRoot 不在 `<tmp>` 之下；该 store 不触发任何写路径。
  - `Kylin_DaemonOfflineColdStartDrawsCachedPolicy`：**先 `SaveWatchTestCredential(store)`**（否则 PS:136 无凭证恒回基线，缓存路径不可达，F47）→ 预写 policy.cache=CanonicalPolicyText()（TEST:529-535）→ fake 全链（FakeLoginSessionSource[图形会话]、FakeX11Screen、ScriptedWatchTransportFactory 全 NetworkFailure）→ Run → 断言 frame 命令 Text **恰为用户名且不含 " | " 分隔**（缓存模板 `{username}` 与基线模板可区分，F47）。
  - `Kylin_DaemonCorruptCacheFallsClosedToBaselineDefaults`：policy.cache="garbage" → frame 颜色/间距/模板 == BaselineDefaults。
  - `Kylin_DaemonNoCredentialStillDrawsBaseline`：无 device.credential → 仍出 frame（BaselineDefaults，模板含 " | "）。
  - `Kylin_DaemonSessionSwitchRedrawsWithNewIdentity`：FakeLoginSessionSource 队列 [alice, alice, bob, bob]（每拍 2 次读取：守护 1 次 + tracker 内部 1 次，F22）→ 两次 frame，第二次围栏递增（MemoryIdentityStore.SaveCount==2）。
  - `Kylin_DaemonSessionGoneClosesScreen`：队列 [会话, 会话, NoActiveSession] → FakeX11Screen Dispose 被调且 IsConnected=false。
  - `Kylin_DaemonEndpointMissingSkipsWatchLogsSentinel`：endpoint null → CreateCount==0，log 含 `endpoint-missing`。
  - `Kylin_DaemonRaisesPeriodically`：Run 两拍 → FakeX11Screen RaiseCount ≥ 2（F9）。
  - 测试推进机制（F23 钉死）：节拍字段置 1-5ms，后台线程 `Run(token)` + 轮询 fake 断言 + `token.Cancel()` 收尾；断言带超时上限，不得真实睡眠 5s/60s。
- [ ] **Step 2: 跑测试确认失败** — Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_Daemon`；Expected: FAIL。
- [ ] **Step 3: 实现** — Daemon 类逐字按 Produces；Core 加 `--daemon` 分支与 Usage 更新。
- [ ] **Step 4: 跑测试确认通过** — `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj`（全套）；Expected: `FAILURES=0`。
- [ ] **Step 5: Commit** — `git add client-dotnet/KylinClient.Daemon.cs client-dotnet/KylinClient.Core.cs client-dotnet/NetGuardKylinClient.csproj client-dotnet/NetGuardKylinClient.Tests.csproj tests/KylinClientTests.cs && git commit -m "feat: add kylin watermark daemon loop and --daemon cli"`

### Task 8: netguard-watermark.service 单元 + 自检 JSON 扩展 + M1 验收清单

**Files:**
- Create: `templates/netguard-watermark.service`、`.gitattributes`（恰两行：`*.service text eol=lf`、`*.sh text eol=lf`）、`client-dotnet/KylinClient.Baked.cs`、`docs/superpowers/plans/2026-12-15-kylin-acceptance-checklists.md`（M1 章节）
- Modify: `client-dotnet/KylinClient.Core.cs`（self-check JSON 扩展）、两个 csproj（+1 行 Baked.cs）
- Test: `tests/KylinClientTests.cs`

**Interfaces:**
- 新单元逐字内容（LF；仓库字节即交付字节；**BUILD 与 publish 目录零改动**——2 文件契约不变，水印单元只经 M3 bundle 交付，F0）：
```
[Unit]
Description=NetGuard Kylin watermark daemon (phase 2)
# Real long-running root daemon: draws the policy-driven X11 overlay for the
# active graphical session and keeps the Watch v1 loop alive. Intentionally
# Type=simple with Restart=always. The phase 0/1 oneshot self-check unit
# (netguard-kylin-client.service) stays untouched.

[Service]
Type=simple
ExecStart=/opt/netguard/client/NetGuardKylinClient --daemon
Restart=always
RestartSec=5
# The daemon's policy store resolves the per-user root from HOME (a missing
# HOME throws); system services do not get one injected - pin it to root's.
Environment=HOME=/root
NoNewPrivileges=true
ProtectSystem=strict
# read-only /home so the daemon can read the session user's Xauthority cookie.
ProtectHome=read-only
# No PrivateTmp: the daemon must reach the session X11 socket /tmp/.X11-unix.
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictRealtime=true
ReadOnlyPaths=/etc/netguard
ReadWritePaths=/var/lib/netguard
Environment=DOTNET_BUNDLE_EXTRACT_BASE_DIR=/var/lib/netguard/bundle-extract
UMask=0077
SyslogIdentifier=netguard-watermark

[Install]
WantedBy=multi-user.target
```
- `client-dotnet/KylinClient.Baked.cs` 逐字内容（与 Task 9 BUILD 生成形状**逐字节一致**，F25/F54——含 AUTO-GENERATED 头）：
```
// AUTO-GENERATED by build_client_kylin.bat bake step - do not edit by hand.
// Baked deployment parameters compiled into the Kylin client.
internal static class KylinBakedConfig
{
    public const string UninstallKeyHash = "4785507d686d918efb022c81796ea945";
}
```
- self-check JSON 从 7 字段扩为 **11 字段**（顺序尾追加）：`OS, arch, displayServer, wdaEffective, supported, degraded, reason, x11Libraries, evidenceKey, credential, daemon`；取值：`x11Libraries` = 非 Linux `"n/a-linux-only"`（Linux 真机探测为真机验收项）；`evidenceKey` = `KylinBakedConfig.UninstallKeyHash` 非空 → `"baked"`，否则 `"missing"`（常量入库使 missing 不可达；防御性保留，F7 裁定 (b)）；`credential` = `new KylinPolicyStore(...).HasProvisionedCredential` → `"provisioned"`/`"missing"`（F3——这是凭据带外下发的核验字段，与 evidenceKey 无关）；`daemon` = `"available"`。

- [ ] **Step 1: 写失败测试**：
  - `Kylin_WatermarkUnitContract`（镜像 TEST:2321-2357 结构）：`Type=simple`、`Restart=always`、`RestartSec=5`、`ExecStart=/opt/netguard/client/NetGuardKylinClient --daemon`、`Environment=HOME=/root`、`NoNewPrivileges=true`、`ProtectSystem=strict`、`ProtectHome=read-only`、`ReadOnlyPaths=/etc/netguard`、`ReadWritePaths=/var/lib/netguard`、`Environment=DOTNET_BUNDLE_EXTRACT_BASE_DIR=/var/lib/netguard/bundle-extract`、`SyslogIdentifier=netguard-watermark`、`WantedBy=multi-user.target` 各恰好一次；**不含 PrivateTmp**；模板字节无 0x0D（复用 TEST:2574-2576 模式；新模板直接以 LF 字节写入，F39——不依赖 git 重检出）。
  - `Kylin_SelfCheckOutputsCapabilityTruth`（TEST:2202-2205）**与** `Kylin_PackageContainsExpectedBinarySystemdAndNoSecrets` win-x64 冒烟（TEST:2657-2660）的字段断言都从 7 改为 11（同一份逐字新清单，F45）；`credential` 字段在 IsolatedInstall 下为 "missing"；`--version` 断言不变；linux-arm64 静态 ELF 分支与 2 文件包契约**一字不动**（F0——BUILD 不拷新 unit）。
  - `Kylin_BakedConstantIsDefaultHash`：常量 == 4785507d686d918efb022c81796ea945。
  - M1 验收清单文件存在且含全部 M1 要点（水印可见/置顶/锁屏后仍在/换用户重解析/登出清理/重启自启/多屏/离线冷启动显示缓存策略/普通用户 kill 失败/2303 与 2403 各过/手机实拍可读性/**systemd 下守护不因 HOME 缺失退出**/root xauth 连接放行——最大实机假设排第一位）（F4）。
- [ ] **Step 2: 跑测试确认失败** — Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_`；Expected: 新测试 FAIL。
- [ ] **Step 3: 实现** — 新单元模板、`.gitattributes`、Baked.cs、Core self-check 追加 4 字段（既有模板 `templates/netguard-kylin-client.service` 删工作区副本后 `git checkout --` 重检出为 LF；新文件直接 LF 写入）。
- [ ] **Step 4: 跑测试确认通过** — 全套；Expected: `FAILURES=0`（SDK 不可用时包冒烟类断言如实标注 pending-build，F57）。
- [ ] **Step 5: Commit** — `git add .gitattributes templates/netguard-watermark.service client-dotnet/KylinClient.Baked.cs client-dotnet/KylinClient.Core.cs client-dotnet/NetGuardKylinClient.csproj client-dotnet/NetGuardKylinClient.Tests.csproj tests/KylinClientTests.cs docs/superpowers/plans/2026-12-15-kylin-acceptance-checklists.md && git commit -m "feat: add kylin watermark systemd unit, self-check extension and M1 checklist"`

**里程碑合并 M1（控制器执行）**：全套测试 GREEN → ff-merge 到本地 master；确认 M1 真机验收清单已随 Task 8 交付（not_run 项如实标注）。

---

# 里程碑 M2：取证与如实能力

### Task 9: 烘焙步骤与证据密钥（字节级对齐 Windows）

**Files:**
- Modify: `build_client_kylin.bat`（[1/5] 与 [2/5] 之间插烘焙段）、`client-dotnet/KylinClient.Baked.cs`（Task 8 已建；由 BUILD 重生成）
- Create: `client-dotnet/KylinClient.EvidenceKey.cs`
- Modify: 两个 csproj（+1 行 EvidenceKey.cs）（F26）
- Test: `tests/KylinClientTests.cs`

**Interfaces:**
- Consumes: `EvidenceCrypto.DeriveKey`（EvidenceCrypto.cs:25-30，csproj 已链接）。
- Produces:
```csharp
public static class KylinEvidenceKeys
{
    // material 逐字 = KylinBakedConfig.UninstallKeyHash + "|NetGuardScreenVault|v1"（ScreenVault.cs:601 对齐）
    public static string VaultKeyMaterial();
    public static byte[] VaultKey();   // EvidenceCrypto.DeriveKey(VaultKeyMaterial())
}
```
- BUILD 烘焙段（镜像 build_all.bat:194-224 逐字节语义；纯 ASCII；不新增 restore/publish、无禁词；插在 :66 与 :78 之间，先于第一次 publish）：`NG_UNINSTALL_PWD` 环境变量 → 交互输入（默认 666888）→ `> "%TEMP%\ng_kylin_pwd.txt" echo !CFG_UPWD!` → `certutil -hashfile ... MD5` + findstr 锚定 `^[0-9a-f]...............................$` → 失败回退 666888 重算 → 再失败用常量 `4785507d686d918efb022c81796ea945` → 生成 `client-dotnet/KylinClient.baked.cs`（echo 逐字段；生成字节 == Task 8 提交的 KylinClient.Baked.cs 逐字节，含 AUTO-GENERATED 头两行——默认密码 666888 路径下 `git diff --exit-code` 必须干净，F25/F54）。

- [ ] **Step 1: 写失败测试** — `Kylin_EvidenceKeyMaterialMatchesWindowsDomain`：断言 `KylinEvidenceKeys.VaultKeyMaterial() == "4785507d686d918efb022c81796ea945|NetGuardScreenVault|v1"`（Windows `ScreenVault.VaultKey()` material 拼接串逐字一致；EvidenceCrypto 字节兼容由既有 golden 契约测试钉）+ `VaultKey()` 32 字节 + Encrypt→Decrypt 往返。`Kylin_BakedConstantIsDefaultHash`（Task 8 已建，回归）。`Kylin_BuildScriptBakesKylinBakedSource`：读 BUILD 文本断言含 `ng_kylin_pwd.txt`、`certutil -hashfile`、`4785507d686d918efb022c81796ea945`、`KylinClient.Baked.cs`、`AUTO-GENERATED`，且 ASCII/禁词/2+2 契约（TEST:2446-2503）仍过。
- [ ] **Step 2: 跑测试确认失败** — Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_`；Expected: FAIL。
- [ ] **Step 3: 实现** — EvidenceKey 类 + BUILD 烘焙段。
- [ ] **Step 4: 跑测试确认通过 + 烘焙字节一致性** — 全套 `FAILURES=0`；SDK 可用时执行 `set NG_UNINSTALL_PWD=666888 && cmd.exe /c build_client_kylin.bat`（或至少单独执行烘焙段）后断言 `git diff --exit-code client-dotnet/KylinClient.Baked.cs` 干净（F25/F54；非默认密码构建产生的差异按"烘焙物差异如实说明"处理，不提交）。
- [ ] **Step 5: Commit** — `git add build_client_kylin.bat client-dotnet/KylinClient.EvidenceKey.cs client-dotnet/NetGuardKylinClient.csproj client-dotnet/NetGuardKylinClient.Tests.csproj tests/KylinClientTests.cs && git commit -m "feat: bake kylin uninstall hash and derive windows-compatible evidence key"`

### Task 10: 证据策略解析（镜像键名/默认/SafeBaseline 强制/优先级）

**Files:**
- Create: `client-dotnet/KylinClient.EvidencePolicy.cs`
- Modify: 两个 csproj（+1 行）
- Test: `tests/KylinClientTests.cs`

**Interfaces:**
- Consumes: Task 2 `KylinVisualSpec.TryParseKvLines`。
- Produces:
```csharp
public sealed class KylinEvidencePolicy
{
    public string ScreenshotPolicy;   // block/audit/watermark/allow；非法→缺省 audit
    public bool VaultOn;              // shot_vault off|0|false|no 关闭；默认 on
    public int VaultMaxMb;            // 50..10240；默认 512
    public int VaultDays;             // 0..3650；默认 90（0=只按容量）
    public bool ForensicFetchOn;      // off|0|false 关闭；默认 on
    public bool AutoSyncOn;           // on|1|true 开启；默认 off
    public static KylinEvidencePolicy FromKv(System.Collections.Generic.IDictionary<string, string> kv);
    public static KylinEvidencePolicy SafeBaselineForced();  // block + on + 512 + 90（身份未定/吊销/基线时用）
}
```
- 键名/默认/钳制与 Windows 三处解析逐字一致（WatermarkGuard.cs:1305-1346 / WatermarkOverlay.cs:3368-3379 / WatermarkService.cs:1889-1909）。**优先级（F27）**：`anti_capture` 仅在未出现合法 `screenshot_policy` 时生效（镜像 Guard 的 `!explicitShot`）；`anti_capture=1`→block、`0`→audit（Guard 语义）。**block/audit/watermark 在麒麟都照常取证**（无 WDA，不伪装拦截），唯一不取证的是 `allow`。

- [ ] **Step 1: 写失败测试** — `Kylin_EvidencePolicyMirrorsWindowsKeysAndDefaults`：空 KV → audit/on/512/90/on/off；各键合法/越界/非法值矩阵；`anti_capture=1`→block、`anti_capture=0`→audit；`screenshot_policy=allow`+`anti_capture=1`→**allow**（优先级组合用例，F27）。`Kylin_EvidencePolicySafeBaselineForced`：逐字段断言 block/on/512/90。`Kylin_DaemonBaselineUsesSafeBaselineForcedPolicy`：Daemon（Task 7）画 BaselineDefaults 时取证策略 == SafeBaselineForced()。
- [ ] **Step 2: 跑测试确认失败** — Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_EvidencePolicy`；Expected: FAIL。
- [ ] **Step 3: 实现** + Daemon 挂接（LoadPolicy → TryParseKvLines → FromKv；SafeBaseline 文本/解析路径 → SafeBaselineForced）。
- [ ] **Step 4: 跑测试确认通过** — 同 Step 2；Expected: `FAILURES=0`。
- [ ] **Step 5: Commit** — `git add client-dotnet/KylinClient.EvidencePolicy.cs client-dotnet/KylinClient.Daemon.cs client-dotnet/NetGuardKylinClient.csproj client-dotnet/NetGuardKylinClient.Tests.csproj tests/KylinClientTests.cs && git commit -m "feat: mirror windows evidence policy keys on kylin with precedence and baseline forcing"`

### Task 11: 剪贴板监控 seam 与取证触发状态机

**Files:**
- Modify: `client-dotnet/KylinClient.X11.cs`（加 `IX11Clipboard`、`ICaptureEngine`、`KylinCaptureSha` helper）、`client-dotnet/KylinClient.X11Native.cs`（剪贴板 TARGETS 轮询实现骨架）
- Test: `tests/KylinClientTests.cs`

**Interfaces:**
- Produces:
```csharp
public interface IX11Clipboard
{
    // 生产实现：将 CLIPBOARD selection 的 TARGETS 取到本窗口（XConvertSelection + 事件循环），
    // 返回是否含图像类 target（image/png / image/jpeg 等）。任何 X 错误 → false。
    bool TryHasImageTarget();
}
public interface ICaptureEngine
{
    // 生产实现 = KylinX11Capture：复用守护既有 X 连接 CaptureFullScreen() → KylinPng.Encode。
    // 返回已编码 PNG 字节（不是原始 BGRA——编码归引擎，F29/F53）；失败/未连接 → null。
    byte[] CapturePng();
}
public static class KylinCaptureSha { public static string Sha256Hex(byte[] png); }
public sealed class KylinCaptureTrigger
{
    // 纯状态机（语义与 ScreenVault.cs:555 逐字对齐，F28）：
    //   触发 = policy != allow && hasImage && !(sha == _lastSha && 距上次已捕获 < 30s)
    //   即：仅"同 sha 且 <30s"抑制；不同 sha 立即触发；allow 永不触发。
    // 内存队列上限 4，超限丢最旧（镜像 ScreenVault.cs:61）。
    public KylinCaptureTrigger(string screenshotPolicy);
    public bool ShouldCapture(bool hasImage, string imageSha, System.DateTime now);
    public bool TryDequeue(out string imageSha);
}
```
- 生产调用序（F8 钉死，Daemon 在 Task 12 接线）：每轮询拍 → policy gate（allow → 零动作；evidenceKey=="missing" → 哨兵 `evidence-key-missing` 且整体禁用，F7 防御分支）→ `TryHasImageTarget()` → 30s 节流预检（同 sha 且 <30s → 本拍结束，不捕获）→ `CapturePng()` → `Sha256Hex` → `ShouldCapture` 终判 → 入队。

- [ ] **Step 1: 写失败测试** — `Kylin_CaptureTriggerAllowNeverFires`（Review Focus 5）；`Kylin_CaptureTriggerSameShaSuppressedWithinThirtySeconds`：同 sha 30s 内 false、31s 后 true；`Kylin_CaptureTriggerDifferentShaCapturesImmediately`：不同 sha 立即 true（F28 语义）；`Kylin_CaptureTriggerQueueCapsAtFour`：入 5 个 → 队列剩 4 且最旧被丢；`Kylin_CaptureShaMatchesManagedSha256`：已知向量 vs `System.Security.Cryptography.SHA256` 直算一致（防手写实现漂移）。
- [ ] **Step 2: 跑测试确认失败** — Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_Capture`；Expected: FAIL。
- [ ] **Step 3: 实现** — 接口/状态机/Sha helper + X11Native 剪贴板骨架；Daemon 挂接留待 Task 12。
- [ ] **Step 4: 跑测试确认通过** — 同 Step 2；Expected: `FAILURES=0`。
- [ ] **Step 5: Commit** — `git add client-dotnet/KylinClient.X11.cs client-dotnet/KylinClient.X11Native.cs tests/KylinClientTests.cs && git commit -m "feat: add kylin clipboard seam, capture engine contract and trigger state machine"`

### Task 12: 捕获实现、纯 BCL PNG 编码、NGSV1 保管库与守护管线

**Files:**
- Create: `client-dotnet/KylinClient.EvidenceVault.cs`（含 `KylinX11Capture` 生产实现）
- Modify: `client-dotnet/KylinClient.Daemon.cs`（触发→捕获→编码→落盘管线）、`client-dotnet/KylinClient.X11Native.cs`（CaptureFullScreen 实现）、两个 csproj（+1 行）（F1/F29/F53）
- Test: `tests/KylinClientTests.cs`

**Interfaces:**
- Consumes: Task 1 `IX11Screen.CaptureFullScreen()`/`KylinCaptureFrame`、Task 9 `KylinEvidenceKeys.VaultKey()`、`EvidenceCrypto.Encrypt(byte[] plain, byte[] key, byte[] iv)`（EvidenceCrypto.cs:32-64；iv=null 随机 IV）、Task 10 `KylinEvidencePolicy`、Task 11 全部、`KylinPolicyStore.MachineDataRoot`、`IPosixPermissions`（PS:10-13）。
- Produces:
```csharp
public static class KylinPng
{
    // 纯 BCL PNG 编码（无 System.Drawing）：签名+IHDR(width,height,8bit,colorType=2)+
    // IDAT(zlib: 2 字节头 + DeflateStream + adler32)+IEND；每行前 filter byte 0。输入 BGRA 行序、stride=w*4。
    public static byte[] Encode(int width, int height, byte[] bgra, int stride);
}
public sealed class KylinX11Capture : ICaptureEngine
{
    // 构造持 IX11Screen；CapturePng() = screen.CaptureFullScreen() → null 检查 → KylinPng.Encode(w,h,bgra,stride)。
    public KylinX11Capture(IX11Screen screen);
    public byte[] CapturePng();
}
public sealed class KylinEvidenceVault
{
    // 落盘 = MachineDataRoot/vault/yyyy/MM/dd/NG_yyyyMMdd_HHmmss_xxxx.ngs（xxxx=2 随机字节小写 hex，
    //   日期定宽 InvariantCulture）；内容 = EvidenceCrypto.Encrypt(png, key, null)；文件 0600（IPosixPermissions）。
    //   【裁定 F55】相对路径统一小写 "vault\" 前缀 + 反斜杠（服务端 EvidenceShotId 只取文件名，
    //   前缀/分隔符不影响；与 Windows "Vault\" 大小写差异如实记录，不宣称逐字镜像）。
    // Prune(policy)：先按天数（VaultDays>0 且文件写入时间超期）删，再按 yyyy/MM/dd 目录序从旧到新删至 ≤VaultMaxMb（F30）。
    //   守护在每次 Store 后与每 5 分钟周期调用（镜像 Windows vault 清理节拍）。
    public KylinEvidenceVault(KylinPolicyStore store, IPosixPermissions permissions, System.Func<System.DateTime> clock, System.Func<byte[]> randomTwoBytes);
    public string Store(byte[] png, byte[] key, System.DateTime now);
    public void Prune(KylinEvidencePolicy policy);
}
// 守护管线（本任务接线，F1/F29/F53 逐条）：
//   每轮询拍：Task 11 生产调用序通过后 → engine.CapturePng() → KylinCaptureSha.Sha256Hex(png) →
//   trigger.ShouldCapture → true → vault.Store(png, KylinEvidenceKeys.VaultKey(), now) → trigger.TryDequeue。
//   Daemon 构造器追加可选参数 ICaptureEngine capture = null、KylinEvidenceVault vault = null、
//   IX11Clipboard clipboard = null（null = M1 形态，取证整体静默跳过——生产装配 Task 12 起非 null）。
```

- [ ] **Step 1: 写失败测试** — `Kylin_PngEncodeRoundTripsPixelsThroughDeflate`：2x2 已知 BGRA → Encode → 前 8 字节 PNG 签名 `89 50 4E 47 0D 0A 1A 0A`、IHDR 宽高、剥 2 字节 zlib 头后 `DeflateStream` 解 IDAT 得 filter+像素逐字节、手动 adler32 一致。`Kylin_VaultWritesNgsEnvelopeAtDatePath`：Store → 文件存在于 `vault/2026/01/02/NG_20260102_030405_abcd.ngs` 形态路径（注入 clock/random）+ 前 5 字节 "NGSV1" + `EvidenceCrypto.Decrypt` 回读 PNG 相等 + FakePosixPermissions 记录 0600。`Kylin_VaultPruneByDaysThenQuota`：注入时钟造 4 天文件 → days=2 先删超期；容量 1MB 场景最旧日期目录先删。`Kylin_DaemonCapturePipelineWritesVaultEntry`：FakeX11Screen 注入已知 KylinCaptureFrame、FakeClipboard 脚本 [false,true,...]、注入 KylinX11Capture+FakeVault → Run 数拍 → vault 出现 .ngs 且解密回读 == 编码 PNG、队列 sha 与之对应（管线端到端，F53）。
- [ ] **Step 2: 跑测试确认失败** — Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_`；Expected: FAIL。
- [ ] **Step 3: 实现** — PNG 编码器（CRC32 表 + DeflateStream + 手写 adler32）、KylinX11Capture、Vault、守护管线。
- [ ] **Step 4: 跑测试确认通过** — 同 Step 2；Expected: `FAILURES=0`。
- [ ] **Step 5: Commit** — `git add client-dotnet/KylinClient.EvidenceVault.cs client-dotnet/KylinClient.Daemon.cs client-dotnet/KylinClient.X11Native.cs client-dotnet/NetGuardKylinClient.csproj client-dotnet/NetGuardKylinClient.Tests.csproj tests/KylinClientTests.cs && git commit -m "feat: wire kylin capture-to-vault evidence pipeline with bcl png encoder"`

### Task 13: --export-evidence 与 auto_sync 上传

**Files:**
- Modify: `client-dotnet/KylinClient.Core.cs`（新 CLI 分支）、`client-dotnet/KylinClient.Daemon.cs`（auto_sync 周期挂接）
- Create: `client-dotnet/KylinClient.ForensicSync.cs`
- Modify: 两个 csproj（+1 行）（F26）
- Test: `tests/KylinClientTests.cs`

**Interfaces:**
- Consumes: `EvidenceCrypto.Decrypt(byte[] blob, byte[] key, out string error)`（EvidenceCrypto.cs:66-106）、Task 9/12。
- Produces:
```csharp
public sealed class KylinForensicUploader
{
    // 镜像 WatermarkService.cs:1445-1505（AutoShotSyncTick）语义：
    //  扫描 vault 根（含子目录 *.ngs），跳过已有 <file>.sent 与 >8MB（密文字节上限，Server :3569 同值）；
    //  sha256 = 对【密文文件】计算小写 hex；POST <urlBase>/api/forensic/sync
    //    ?device=<credential deviceId>&path=<rel 反斜杠 "vault\yyyy\MM\dd\NG_...ngs">&sha256=<cipher-sha>
    //  body=密文原字节，ContentType=application/octet-stream，超时 30000ms；
    //  响应含 "success":true → 写 .sent（UTC ISO）；节流常量逐字镜像：首拍 300..3600s 抖动、
    //  之后 15min、成功 900..2700s、失败 900..3600s、每轮最多 1 张。
    // 传输 seam：构造器接受 Func<string, byte[], string> postOctet(url, body)（生产 = HttpWebRequest，
    //  SYSLIB0014 已在 NoWarn）；urlBase null → 整个同步关闭（fail-closed）。
    //  device 参数 = credential.DeviceId（注册表匹配键），非 Environment.MachineName（F 裁定）。
    public KylinForensicUploader(KylinPolicyStore store, KylinCredential credential, string urlBase,
        System.Func<string, byte[], string> postOctet, System.Func<System.DateTime> clock);
    public void SyncTick();
}
// Core 新分支（CORE:19 区附近）：
//   --export-evidence [outDir]：遍历 MachineDataRoot/vault/**/*.ngs → EvidenceCrypto.Decrypt(key) →
//   输出 <outDir>/yyyy/MM/dd/<同名>.png（保持日期结构）；outDir 缺省 = <home>/Desktop/NetGuard取证_yyyyMMdd
//   （镜像 export_shots.cmd:165 默认与 WatermarkGuard.cs:394-398；home 解析同 PS:258-263）。
//   退出码：0=有输出；21=保管库缺/无 .ngs；22=全部解密失败。--version/--self-check/--daemon 不变。
```

- [ ] **Step 1: 写失败测试** — `Kylin_ForensicSyncUploadsCiphertextShaAndMarksSent`：Task 12 Vault 造 2 个 .ngs（一个 >8MB 假体）→ recorder postOctet 校验 url 含 `device=PC-001`、`path=vault\2026\01\02\NG_...ngs`（反斜杠）、`sha256=`==密文流 SHA256、body 逐字节==密文、ContentType octet-stream → 返回 `{"success":true,"id":"x"}` → .sent 文件出现、>8MB 未上传；`Kylin_ForensicSyncFailsClosedWithoutEndpoint`：urlBase null → SyncTick 无操作；`Kylin_ExportEvidenceDecryptsToDateStructure`：Store 2 个 → export 临时 outDir → 2 个 .png 逐字节==明文 PNG + 结构保持；`Kylin_ExportEvidenceExitCodes`：空保管库→21、坏密文→22。
- [ ] **Step 2: 跑测试确认失败** — Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_`；Expected: FAIL。
- [ ] **Step 3: 实现** — Uploader（HttpWebRequest 生产实现放同文件 `KylinHttpOctetPost`，internal seam 可注入）+ Core 分支 + Daemon 挂 `SyncTick`（`shot_auto_sync=on` 才跑，策略取自 Task 10）。
- [ ] **Step 4: 跑测试确认通过** — 同 Step 2；Expected: `FAILURES=0`。
- [ ] **Step 5: Commit** — `git add client-dotnet/KylinClient.ForensicSync.cs client-dotnet/KylinClient.Core.cs client-dotnet/KylinClient.Daemon.cs client-dotnet/NetGuardKylinClient.csproj client-dotnet/NetGuardKylinClient.Tests.csproj tests/KylinClientTests.cs && git commit -m "feat: add kylin evidence export and forensic sync upload"`

### Task 14: 能力真话落地 + M2 验收清单

**Files:**
- Modify: `client-dotnet/KylinClient.Daemon.cs`（结构化降级日志哨兵）、`client-dotnet/KylinClient.X11Native.cs`（x11Libraries 探测：Linux 下探测 6 库加载，任一缺失 → "missing:<name>"；字体链全败 → 哨兵 reason `font-missing`）
- Modify: `docs/superpowers/plans/2026-12-15-kylin-acceptance-checklists.md`（追加 M2 章节）
- Test: `tests/KylinClientTests.cs`

**Interfaces:**
- Produces: 日志哨兵行格式（grep 锚）：`NG-KYLIN daemon degraded <reason>`（reason ∈ endpoint-missing / multi-graphical-session / wayland-session / xauth-unreadable / display-open-failed / x11-libs-missing / font-missing / evidence-key-missing）与 `NG-KYLIN daemon active user=<username> policy=<policy_id> rev=<rev>`（policy_id/rev 取自 KV 的 effective_policy_id/effective_rev，W:691-693 同名键）。`wdaEffective=false` 恒真。
- **【裁定 F2/F6，与已批准设计的"实施时以仓库现状为准"条款对齐】**：能力真话通道最终为 **两通道 + 手册声明**——`--self-check` JSON（11 字段）与守护日志哨兵。已核查仓库现状：client-dotnet 无任何审计/错误上报代码（仅 audit loginuid 读取，Identity.cs:195/Logind.cs:163）；watch 心跳载荷现状无 degraded 字段（W:680 起 KV 为策略文本），零协议改动下心跳通道不可达。两处裁定已记入设计 §10 实施期修订记录；手册（Task 17）明确"控制台设备健康列不新增字段、控制台看不到能力列"。
- [ ] **Step 1: 写失败测试** — `Kylin_DaemonEmitsDegradedSentinels`：各降级注入 → log 哨兵逐字断言（含 wayland-session / font-missing / evidence-key-missing）；`Kylin_DaemonEmitsActiveSentinelWithPolicyRev`：正常路径 → active 哨兵含 policy_id/rev。
- [ ] **Step 2: 跑测试确认失败** — Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj -- --filter Kylin_Daemon`；Expected: FAIL。
- [ ] **Step 3: 实现** + M2 清单章节（截图含水印/现有 Windows 工具可解密麒麟证据/导出落用户目录/auto_sync 上传服务端可解/allow 零文件/SafeBaseline 强制/能力真话通道如实/剪贴板无拦截声明）。
- [ ] **Step 4: 跑测试确认通过** — 全套；Expected: `FAILURES=0`。
- [ ] **Step 5: Commit** — `git add client-dotnet/KylinClient.Daemon.cs client-dotnet/KylinClient.X11Native.cs tests/KylinClientTests.cs docs/superpowers/plans/2026-12-15-kylin-acceptance-checklists.md && git commit -m "feat: emit kylin daemon capability sentinels and M2 checklist"`

**里程碑合并 M2（控制器执行）**：全套 GREEN → ff-merge → 确认 M2 验收清单已交付。

---

# 里程碑 M3：批量推送交付

### Task 15: install.sh / uninstall.sh（唯一安装引擎）

**Files:**
- Create: `templates/kylin-install.sh`、`templates/kylin-uninstall.sh`
- Create: `tests/run_kylin_push_tests.sh`（bash 测试 runner）
- Test: `tests/run_kylin_push_tests.sh`（新套件，Git Bash 与麒麟都可跑）

**Interfaces:**
- install.sh 契约（实现者按此写，正文自由但行为逐条可测）：
  - `set -eu`；`umask 077`；`LANG/LC_ALL=C.UTF-8`（镜像 start_server.sh:13-18）。
  - 参数：`--silent`（必须，缺省交互确认）、`--dest <dir>`（**必须等于默认值 `/opt/netguard/client`**，非默认 → exit 1 用法错误——单元 ExecStart 硬编码该路径，F59；测试重定向经 NG_KYLIN_TEST_INSTALL_ROOT）、`--server host:port`（写 `<机器根>/etc/netguard/server.conf` root 0644——机器根=生产 `/`，测试经 NG_KYLIN_TEST_INSTALL_ROOT 相对该根重定向，**不得**引用已擦除的 NG_INSTALL_ROOT 记法，F37/F58）。
  - 启动即 `unset NG_INSTALL_ROOT NG_INSTALL_DEST NG_INSTALL_UI`（Review Focus 4；测试专用变量 `NG_KYLIN_TEST_INSTALL_ROOT` 重定整体根——**生产路径绝不读它**）。
  - 步骤：root 门（`id -u`=0，非 0 → exit 10）→ 暂存目录（同盘 mktemp -d）→ 逐文件 `sha256sum -c payload.sha256`（失败 → 清暂存 exit 11）→ 备份既有 `<dest>` 整体（mv）→ 落位（`install -m 0755` 二进制、`install -m 0644` 两个 unit → `/etc/systemd/system/`）→ `systemctl daemon-reload && systemctl enable --now netguard-watermark.service netguard-kylin-client.service`（失败 → 回滚备份逆序 + exit 13）→ **成功门**：运行 `<dest>/NetGuardKylinClient --self-check` 捕获输出，必须含 11 字段 JSON 与 `"supported":true`（fail-closed：无新鲜证据 → 回滚 + exit 14）→ 成功 echo `[RESULT] SUCCESS rc=0`。
  - systemctl seam：`NG_KYLIN_SYSTEMCTL_STUB` 非空时以该路径代替 systemctl（测试专用；生产 unset）。
  - uninstall.sh：root 门 → disable 两个 unit → 删 unit 文件与 `<dest>`（**绝不碰 /etc/netguard/device.credential、/etc/netguard/server.conf、/var/lib/netguard**）→ exit 0/10/13。
  - 退出码表（钉死，避开 126/127）：0 成功；1 用法；10 非 root；11 哈希/manifest 失败；12 备份/落位失败；13 systemd 失败（含回滚完成）；14 成功门失败（含回滚完成）；15 手动取消。
- push 测试 runner 契约：bash；输出行 `KYLIN_PUSH_TESTS=<passed> FAILURES=<failed>`；exit 0/1；每个用例独立 mktemp 根 + trap 清理；stub systemctl 记录调用；stub 客户端打印合法 11 字段 self-check JSON。

- [ ] **Step 1: 写失败测试（bash）** — `push_root_gate_rejects_non_root`（PATH 里 `id` stub 返回 1000 → exit 10）；`push_verify_fails_exit_11`（payload.sha256 与文件不符）；`push_happy_path_enables_and_gates`（哈希过 → stub systemctl 收到 daemon-reload+enable --now → stub 客户端 JSON → exit 0 + `[RESULT] SUCCESS rc=0`）；`push_success_gate_rolls_back_exit_14`（stub 客户端打印垃圾 → 旧文件恢复 + exit 14）；`push_uninstall_keeps_credential_and_data`（预置 device.credential/server.conf/policy.cache → uninstall → 三者原样 + unit 与 dest 消失）；`push_scripts_are_lf`（两脚本字节无 0x0D——.gitattributes 已保 LF，测试兜底）；`push_server_conf_written_0644`；`push_non_default_dest_rejected`（F59 → exit 1）。
- [ ] **Step 2: 跑测试确认失败** — Run: `bash tests/run_kylin_push_tests.sh`；Expected: FAIL（脚本不存在）。
- [ ] **Step 3: 实现** 两脚本按契约。
- [ ] **Step 4: 跑测试确认通过** — Run: `bash tests/run_kylin_push_tests.sh`；Expected: `FAILURES=0`。
- [ ] **Step 5: Commit** — `git add templates/kylin-install.sh templates/kylin-uninstall.sh tests/run_kylin_push_tests.sh && git commit -m "feat: add kylin install and uninstall scripts with fresh self-check success gate"`

### Task 16: .run 薄外层与 tar.gz 组包器

**Files:**
- Create: `build_kylin_bundle.sh`（bash；Git Bash 与 Linux 均可跑）、`templates/kylin-run-header.sh`（外层头模板，F36/F56 新建）
- Test: `tests/run_kylin_push_tests.sh`（追加用例）

**Interfaces:**
- 组包器契约：可选参数 `build_kylin_bundle.sh [publishDir] [templatesDir] [outDir]`（缺省仓库路径；测试在 mktemp 沙箱复制目录结构后以参数注入假 payload，**绝不写真实 client-dotnet/publish**，F33）。输入 = publishDir 的 `{NetGuardKylinClient,netguard-kylin-client.service}` + templatesDir 的 `{netguard-watermark.service,kylin-install.sh,kylin-uninstall.sh,kylin-run-header.sh}`；输出 = outDir 下恰 **4 文件**（F32）：`NetGuardKylinClientSetup.run`、`kylin-client-payload.tar.gz`、`payload.sha256`、`SHA256SUMS`；组包前对所有打包内 shell/unit 模板 `tr -d '\r'` 归一 LF；tar 内 `.sh` 显式 `chmod 0755`、unit/二进制 0644/0755（F12）；payload.sha256 覆盖 tar 内全部文件**除自身**；产物 SHA256 写入 SHA256SUMS 并打印。
- `.run` 外层（**顺序钉死 F14/F50：解 tar 在校验之前**；offset 算法逐字；header 必须 ASCII、末行为 marker 且带结尾 LF——否则 awk 偏移错 1）：
```sh
#!/bin/sh
# NetGuard Kylin single-file push wrapper. Payload tar.gz starts after the
# __NG_PAYLOAD__ marker line. Order: cut payload -> extract tar -> verify
# manifest (payload.sha256 lives INSIDE the tar) -> run install.sh, pass rc.
set -eu
unset NG_INSTALL_ROOT NG_INSTALL_DEST NG_INSTALL_UI
MARKER_LINE=__NG_PAYLOAD__
OFFSET=$(awk -v m="$MARKER_LINE" 'BEGIN{off=0} {off+=length($0)+1; if ($0==m){print off+1; exit}}' "$0")
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
tail -c "+$OFFSET" "$0" > "$WORK/payload.tar.gz"
tar -xzf "$WORK/payload.tar.gz" -C "$WORK"
( cd "$WORK" && sha256sum -c payload.sha256 >/dev/null 2>&1 || { echo "payload sha256 mismatch"; exit 11; } )
sh "$WORK/kylin-install.sh" --silent "$@"
rc=$?
exit $rc
```
  组包：`cat header payload.tar.gz > out.run`（header 末行为 marker）。wrapper 无第二套安装语义；始终 `--silent`。

- [ ] **Step 1: 写失败测试（追加 bash 用例）** — `run_wrapper_single_file_extracts_and_installs`：组包器跑在沙箱假 payload（stub 客户端 + 假二进制占位）上 → `sh NetGuardKylinClientSetup.run --silent --server 1.2.3.4:8888` → exit 0 + stub systemctl 调用记录 + server.conf 内容；`run_wrapper_passthrough_exit_11`（tar 内 manifest 与文件不符）→ exit 11 原样透传；`run_bundle_outputs_outside_publish`：断言真实 `client-dotnet/publish/linux-arm64` 未被测试触碰（仍为构建产物原样）、沙箱 outDir 恰 4 文件 + SHA256SUMS 与产物重算一致；`run_bundle_shell_files_lf_and_modes`：tar 内全部 .sh 字节无 0x0D 且 mode 0755、unit 0644（F12）。
- [ ] **Step 2: 跑测试确认失败** — Run: `bash tests/run_kylin_push_tests.sh`；Expected: FAIL。
- [ ] **Step 3: 实现** 组包器与 header。
- [ ] **Step 4: 跑测试确认通过** — 同 Step 2；Expected: `FAILURES=0`。
- [ ] **Step 5: Commit** — `git add build_kylin_bundle.sh templates/kylin-run-header.sh tests/run_kylin_push_tests.sh && git commit -m "feat: build kylin single-file run wrapper and tar payload with sha256 manifest"`

### Task 17: 文档与交付一致性

**Files:**
- Modify: `README.md`（§十八 增补阶段 2 能力与批推章节）、`使用手册.md`（麒麟推送章节）
- Test: 无新代码测试；验证 = 全套 C# 测试（文档契约兜底）+ grep 步骤

**Interfaces:**
- 必含口径（**四条全钉，F5**，设计 §8 逐字）：① 批推成功口径 = "字节已校验 + root 布局就位 + 单元已启用 + 本次新鲜自检证据"；② 水印生效口径 = M1 真机清单通过（**含手机实拍**）；③ 防杀口径 = 普通用户 kill 失败实测；④ 取证口径 = M2 清单通过。在此之前任何文档不得宣称生效。
- 凭据带外核验（F3）：下发 `device.credential` 后核验 `--self-check` 的 **`credential=="provisioned"`**（不是 evidenceKey——后者是编译期常量，恒真，不能核验凭据）。
- 文档契约（F51）：`Kylin_DocsDoNotClaimWdaOrX11Complete`（TEST:2792-2820）17 条必含语句必须存活；"无 X11 可见水印"改写为阶段限定形式（如"阶段 0/1 核心无 X11 可见水印；阶段 2 新增水印守护，生效以真机验收为准"）保持子串命中；新增章节不得出现"已生效/防截屏/WDA 等效"。
- 能力真话限制声明（F2）：手册明确"控制台设备健康列不新增字段、控制台看不到能力列；心跳无 degraded 字段（协议零改动）"。
- 推送命令示例：`sha256sum -c SHA256SUMS` → `scp kylin/bundle/NetGuardKylinClientSetup.run` → `ssh root@<host> 'sh NetGuardKylinClientSetup.run --silent --server <ip>:8888'` → `--self-check` 核验 `credential`。

- [ ] **Step 1: 写文档**（两文件增补，保持既有风格与编号；先读 TEST:2792-2811 的 17 条语句清单再动笔）。
- [ ] **Step 2: 验证** — Run: `dotnet run --project client-dotnet/NetGuardKylinClient.Tests.csproj`（文档契约测试兜底，`FAILURES=0`）+ `bash tests/run_kylin_push_tests.sh`（`FAILURES=0`）+ `git diff --check` 干净。
- [ ] **Step 3: Commit** — `git add README.md 使用手册.md && git commit -m "docs: document kylin watermark daemon batch push and acceptance gates"`

### Task 18: M3 验收清单与里程碑合并

**Files:**
- Modify: `docs/superpowers/plans/2026-12-15-kylin-acceptance-checklists.md`（追加 M3 章节）

**Interfaces:**
- M3 章节逐条钉设计 §6 M3 行全部要点（F4）：root 推送→安装→凭据带外→自检→守护起→水印出现；二次推送幂等；卸载保留凭据/数据；共享传输损坏被哈希拦下；每项含命令与预期输出，未执行项标 not_run。

- [ ] **Step 1: 追加 M3 章节**。
- [ ] **Step 2: 验证** — 全套 C# + bash push 测试 GREEN；`git diff --check` 干净。
- [ ] **Step 3: Commit** — `git add docs/superpowers/plans/2026-12-15-kylin-acceptance-checklists.md && git commit -m "docs: add kylin M3 field acceptance checklist"`

**里程碑合并 M3（控制器执行）**：全套 GREEN → ff-merge 到本地 master。

---

## Self-Review 记录（两轮）

**第一轮（写计划时自审）**：规格覆盖/步骤单义/类型一致性/Review Focus/比例五项；后经对抗复审推翻其中"无缺口"结论。

**第二轮（对抗复审 60 条发现：3 blocker / 43 must-fix / 14 nit，全部处置）**：
- 3 blocker 全修：F0/F41（publish 2→3 文件违反设计 §3——Task 8 改回"publish 与 BUILD 零改动"，水印单元只经 bundle 交付，契约测试一字不动）；F1/F53（取证链捕获与守护接线归属——Task 12 明确 KylinX11Capture/KylinPng/守护管线端到端测试）；F14/F50（.run 校验顺序——解 tar 先于 sha256sum -c，算法体已修正）。
- 用户指出的三条：能力真话第三通道（F2——仓库现状核查后裁定为两通道+手册声明，记入设计 §10）；Task 17 凭据核验字段（F3——新增 `credential` 字段，11 字段清单）；验收清单落盘（F4——git 跟踪清单文件按里程碑分段交付，M1 章节随 Task 8、M2 随 Task 14、M3 随 Task 18）。
- must-fix 全部采纳（F6-F34、F35、F42-F55）：要点含 systemd HOME（F52 单元加 `Environment=HOME=/root`）、守护双读编排（F22）、节拍测试机制（F23）、http 前缀归属（F24）、烘焙字节一致性（F25/F54）、csproj pathspec 补全（F26/F9 的 pathspec 复查）、anti_capture 优先级（F27）、触发语义对齐 ScreenVault.cs:555（F28）、Prune 签名（F30）、wayland 哨兵载体（F19/F31/F43）、字典序测试反写（F20/F44）、getpwuid 双 seam（F21）、server.conf 记法（F37/F58）、bundle 4 文件与参数化输入（F32/F33）、linux-arm64 restore 前置（F34）、offline 测试补 SaveCredential（F47）、擦除归属（F48）、badge_font_size/font_family/FontFamily 承载（F15/F16）、KV 行解析器归属（F17）、tile 越界裁定（F18）、--dest 拒绝非默认（F59）。
- nit 全部处置（F10-F13、F36-F40、F55-F57 等）：字体缺失降级、XRandR 轮询裁定留痕、tar 内执行位、指令序列 golden、Create/Modify 修正、恒真测试删除、adaptive_strength 裁定、vault 路径差异声明、无 SDK 回退如实标注。
- **规格覆盖修正**：设计 §5.1"像素级 Linux golden"由 Task 3 指令序列 golden 兜底（真机像素 golden 并入验收清单）；§7 开放点逐条认领（字体 T4、depth24 T4 留痕、锁屏/2303-2403 验收清单、PNG 已裁 T12、性能 T11 留痕）。
