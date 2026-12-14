// ============================================================================
// NetGuard v2.20 截图管控守护 + 进程看门狗 + 取证保险库 (WatermarkGuard.cs)
// 编译: csc /target:winexe /r:System.dll /r:System.Drawing.dll
//       /r:System.Windows.Forms.dll /out:WatermarkGuard.exe
//       WatermarkGuard.cs ScreenVault.cs ConfigBaked.cs
//
// 职责:
//   1. 进程看门狗: 监视 WatermarkOverlay.exe, 被终止后带 --respawn 参数复活
//      (overlay 首个心跳上报 tamperEvent, 服务端控制台标记防篡改告警)
//   2. 截图管控四级策略 (实时读取 HKLM 策略缓存, 与服务端策略同步):
//        block     完全禁止截图: 低级键盘钩子拦截 PrtSc / Win+Shift+S,
//                  剪贴板位图数据即时清空, 专用截屏取证工具进程阻断
//        audit     允许截图但每次截图行为上报服务端审计日志
//        watermark 允许截图, 水印强制随图走 (企业 DLP 默认; 由 overlay 保障)
//        allow     不做任何干预
//   3. v2.18 截图取证保险库 (ScreenVault): 任何截图/位图写入剪贴板时,
//      先将图像加密留痕 (AES+GZip, 按年月日目录), 再执行 block 清空;
//      服务端仅收到 shotId/路径/sha256 元数据, 图像本体留在本机密文。
//   4. 运行于用户会话 (由 SYSTEM 服务 CreateProcessAsUser 拉起),
//      键盘钩子 / 剪贴板 / 进程操作才会作用于真实交互桌面
//
// 防护模型 (三角互护):
//   Service(SYSTEM) 监视 Guard + Overlay | Guard 复活 Overlay | Overlay 心跳回报
//   普通用户终止 Guard/Overlay 后 2 秒内自动复活, 无法通过任务管理器永久关闭
// ============================================================================

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace NetGuard.Guard
{
    static class GuardProgram
    {
        // ── 低级键盘钩子 ──
        private delegate IntPtr LowLevelKeyboardProc(int nCode, IntPtr wParam, IntPtr lParam);
        private const int WH_KEYBOARD_LL = 13;
        private const int WM_KEYDOWN = 0x0100;
        private const int WM_SYSKEYDOWN = 0x0104;
        private const int VK_SNAPSHOT = 0x2C;   // PrintScreen
        private const int VK_SHIFT = 0x10;
        private const int VK_LWIN = 0x5B;
        private const int VK_RWIN = 0x5C;
        private static IntPtr _hookId = IntPtr.Zero;
        private static long _messagePumpBeatTicks = DateTime.UtcNow.Ticks;
        private static int _messagePumpLastMessage = 0;
        // v2.16i: 低级键盘钩子的委托实例必须由静态字段全程保活!
        // SetWindowsHookEx 返回后系统长期持有裸函数指针, CLR 不自动保活;
        // 委托一旦被 GC 回收, 任意按键触发回调即跳野指针 -> native 崩溃,
        // Win7 弹 "WatermarkGuard.exe 已停止工作", 且 guard_error.log 无记录
        // (native AV 不走 AppDomain.UnhandledException)。
        private static readonly LowLevelKeyboardProc _hookProc = HookCallback;

        // ── 剪贴板 ──
        private const uint CF_BITMAP = 2;
        private const uint CF_DIB = 8;
        private const uint CF_DIBV5 = 17;
        private static uint _pngFormat = 0;
        private static uint _lastClipboardSeq = 0;

        // ── 策略状态 ──
        private static volatile string _screenshotPolicy = "audit";
        private static volatile int _policyRev = 0;
        // v2.26: 最近一次 HTTP 策略拉取成功时刻。成功过就优先用 HTTP 的有效策略,
        //        HKLM 仅作为服务端不可达时的兜底, 避免机器级默认策略覆盖用户定向策略。
        private static DateTime _lastHttpPolicyAt = DateTime.MinValue;
        private static string _appDir = "";
        private static string _serverIp = "127.0.0.1";
        private static int _serverPort = 8888;
        private static string _bakedServerIp = "127.0.0.1";
        private static int _bakedServerPort = 8888;
        private static bool _serverEndpointOverrideActive = false;
        internal static string ServerEndpointFilePathOverride = null;
        internal static Func<string, string> HttpPolicyGetOverride = null;

        // ── v3.5 Task 13 (Watch v1): 本地签名缓存消费状态 ──
        // full-bundle 门控 (spec 10.2), 默认 Legacy: 只有本地存在【验签通过的 v1 wire】
        // (只有 Service 侧自己的 bundle 门控通过后才可能写出) 才进入 Watch 模式 ——
        // 此时 Service 独占策略网络与认证心跳, Guard 只消费签名 HKLM 与本机事件,
        // 绝不启动独立 HTTP 策略拉取 (旧通道整条退役), 也没有 120 秒 HTTP 新鲜优先权。
        private static WatchV1BundleMode _watchBundleMode = WatchV1BundleMode.Legacy;
        private static WatchV1CacheReader _watchCacheReader;
        private static IWatchV1PolicyCacheStore _watchCacheReaderStore;   // 缓存 reader 绑定的持久层实例
        private static long _watchAppliedCacheSeq = -1;   // 最近一次已应用的 v1 cacheSeq
        private static bool _watchAppliedIdentityMatch = false;   // Task 14: 最近一次应用时本机会话身份是否匹配 wire
        private static string _lastWatchLegacyText = null;  // Watch 模式下最近一次消费的 legacy wire 文本
        private static volatile bool _httpPolicyLoopStop = false;   // 测试停止栓; 生产永不置位
        private static int _httpPolicyLoopStarts = 0;

        /// <summary>Task 13: 当前 bundle 模式 (启动时解析一次; 运行期通道决策不再翻转)。</summary>
        internal static WatchV1BundleMode WatchBundleMode
        {
            get { return _watchBundleMode; }
        }

        /// <summary>Task 13: 策略缓存持久层测试缝 (null = 生产 HKLM 单值)。测试永不写 HKLM。</summary>
        internal static IWatchV1PolicyCacheStore WatchCacheStoreOverride = null;

        /// <summary>Offline visual style test seam (null = the signed HKLM PolicyStyle value).</summary>
        internal static Func<string> StyleSnapshotTextOverride = null;

        /// <summary>HKLM PolicyCache text test seam (null = the real read-only HKLM value). Tests never touch real HKLM.</summary>
        internal static Func<string> HklmPolicyTextOverride = null;

        /// <summary>Task 13: 本机提示事件名测试缝 (null = Global\NetGuardPolicyCacheChanged)。</summary>
        internal static string WatchEventNameOverride = null;

        /// <summary>Task 13: HTTP 策略拉取 URL 测试缝 (null = 生产烘焙服务端)。测试只指向保留测试网段。</summary>
        internal static string HttpPolicyUrlOverride = null;

        /// <summary>Task 13: 独立 HTTP 策略拉取线程的累计启动次数 (低基数健康指标/测试观测点)。</summary>
        internal static int HttpPolicyLoopStarts
        {
            get { return _httpPolicyLoopStarts; }
        }

        /// <summary>
        /// Task 13: 签名缓存验签读取器。本地 HMAC 密钥与 v2.16 旧路径同源派生
        /// (PolicyHmacKey), 与网络设备密钥严格分离 (spec 11.4)。缓存 reader 绑定
        /// 当前持久层: 生产 (无测试缝) 只建一次; 测试缝切换持久层时按存储实例重建。
        /// </summary>
        private static WatchV1CacheReader WatchCacheReader()
        {
            IWatchV1PolicyCacheStore store = WatchCacheStoreOverride != null
                ? WatchCacheStoreOverride
                : (_watchCacheReaderStore != null ? _watchCacheReaderStore : new WatchV1RegistryPolicyCacheStore());
            if (_watchCacheReader == null || !object.ReferenceEquals(_watchCacheReaderStore, store))
            {
                _watchCacheReader = new WatchV1CacheReader(store, PolicyHmacKey());
                _watchCacheReaderStore = store;
            }
            return _watchCacheReader;
        }

        /// <summary>
        /// Task 13 (spec 10.2): 启动时解析一次 full-bundle 门控。Watch 模式唯一条件是
        /// 本地存在验签通过的 v1 wire —— 只有 Service 侧 bundle 门控 (受控启用开关 +
        /// Guard/Overlay 双 capability marker) 通过后它才会写出 v1 wire。其余一切
        /// (旧服务端的 legacy wire、无服务的用户模式、缺失/篡改值) 一律 Legacy,
        /// 保留全部旧通道。
        /// </summary>
        internal static void ResolveWatchBundleMode()
        {
            _watchBundleMode = WatchV1BundleGate.ResolveConsumerMode(WatchCacheReader());
        }

        /// <summary>
        /// Task 13: 读取策略缓存 wire (测试缝优先, 生产为 HKLM 单值)。
        /// </summary>
        private static string ReadPolicyCacheWire()
        {
            if (WatchCacheStoreOverride != null)
            {
                try
                {
                    string wire = WatchCacheStoreOverride.Load();
                    return wire == null ? "" : wire;
                }
                catch { return ""; }
            }
            return ReadHklmPolicyText();
        }

        /// <summary>Task 13: 本机提示事件名 (生产为 Global\NetGuardPolicyCacheChanged)。internal: 测试事件名一致。</summary>
        internal static string WatchEventName()
        {
            return string.IsNullOrEmpty(WatchEventNameOverride)
                ? WatchV1PolicyEvent.ProductionName
                : WatchEventNameOverride;
        }

        /// <summary>
        /// Task 13: 发布本 Guard 的 Watch 消费者 capability marker (供 Service 侧
        /// bundle 门控读取; 旧版 Guard 永远不写, 部分混合永远留在 Legacy)。
        /// 幂等尽力而为: 写失败只是 Service 侧门控暂时不通过, 保守方向。
        /// </summary>
        private static void PublishWatchConsumerCapability()
        {
            try
            {
                string dir = Path.Combine(_appDir, "audit");
                WatchV1ConsumerCapability.WriteMarker(dir, WatchV1ConsumerCapability.GuardComponent);
            }
            catch { }
        }

        #region Win32 API

        [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        private static extern IntPtr SetWindowsHookEx(int idHook, LowLevelKeyboardProc lpfn, IntPtr hMod, uint dwThreadId);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool UnhookWindowsHookEx(IntPtr hhk);

        [DllImport("user32.dll")]
        private static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);

        [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        private static extern IntPtr GetModuleHandle(string lpModuleName);

        [DllImport("user32.dll")]
        private static extern short GetAsyncKeyState(int vKey);

        [DllImport("user32.dll")]
        private static extern uint GetClipboardSequenceNumber();

        [DllImport("user32.dll")]
        private static extern bool IsClipboardFormatAvailable(uint format);

        [DllImport("user32.dll", CharSet = CharSet.Ansi)]
        private static extern uint RegisterClipboardFormat(string lpszFormat);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool OpenClipboard(IntPtr hWndNewOwner);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool EmptyClipboard();

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool CloseClipboard();

        // v2.8: 剪贴板属主溯源 (audit 策略下图片写入事件的来源进程识别)
        [DllImport("user32.dll")]
        private static extern IntPtr GetClipboardOwner();

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll")]
        private static extern int GetMessage(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

        [DllImport("user32.dll")]
        private static extern bool TranslateMessage(ref MSG lpMsg);

        [DllImport("user32.dll")]
        private static extern IntPtr DispatchMessage(ref MSG lpMsg);

        // v2.7c: 主线程心跳定时器 —— 每 2 秒向本线程消息队列投递 WM_TIMER,
        // 保证消息泵周期性处理消息, 任务管理器/系统的 hung 检测 (5 秒阈值)
        // 永远不成立, 从机制上杜绝 "WatermarkGuard 未响应" 弹窗
        [DllImport("user32.dll")]
        private static extern IntPtr SetTimer(IntPtr hWnd, UIntPtr nIDEvent, uint uElapse, IntPtr lpTimerFunc);

        // v2.7c: 抑制系统级错误弹窗 (Win7 "XX.exe 已停止工作" WerFault UI),
        // 任何崩溃静默退出, 由 Overlay 反向看门狗 2 秒内复活, 用户无感
        [DllImport("kernel32.dll")]
        private static extern uint SetErrorMode(uint uMode);
        private const uint SEM_FAILCRITICALERRORS = 0x0001;
        private const uint SEM_NOGPFAULTERRORBOX = 0x0002;

        [StructLayout(LayoutKind.Sequential)]
        private struct KBDLLHOOKSTRUCT
        {
            public uint vkCode;
            public uint scanCode;
            public uint flags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MSG
        {
            public IntPtr hwnd;
            public uint message;
            // v2.26: x64 下 WPARAM/LPARAM 是 8 字节, 且 message 后有 4 字节 padding。
            //        旧写法 uint wParam/lParam 会让结构只有 32 字节, GetMessage 实际
            //        写 48 字节 -> 每次消息越界 16 字节, 是 Win7 x64 随机崩溃的根因之一。
            public UIntPtr wParam;
            public UIntPtr lParam;
            public uint time;
            public int ptX;
            public int ptY;
        }

        #endregion

        static void Main(string[] args)
        {
            ApplyBakedConfig(); // baked first; a validated persisted migration wins on startup
            // v2.16: /readpwd 掩码读密码辅助模式 (uninstall.cmd 调用):
            // 输入回显为星号, 仅向 stdout 输出 MD5(密码+CRLF) —— 与 certutil/build 全链格式一致
            try
            {
                if (args != null && Array.IndexOf(args, "/readpwd") >= 0)
                {
                    ReadPwdAndExit();
                    return;
                }
                // v2.20: /verifyplain <明文密码> —— 内部算 MD5 后与烘焙哈希比对, 输出 OK/NO。
                // 供【静默卸载】使用: XP 无 certutil -hashfile, 这条路径不依赖 certutil。
                // 注意: 明文会出现在本进程命令行里 (仅卸载瞬间, 由管理员/后台发起)。
                if (Array.IndexOf(args, "/verifyplain") >= 0)
                {
                    string expect0 = null;
                    try { expect0 = BakedConfig.UninstallKeyHash; } catch { }
                    string plain = "";
                    int pi2 = Array.IndexOf(args, "/verifyplain");
                    if (pi2 + 1 < args.Length && args[pi2 + 1] != null) plain = args[pi2 + 1];
                    string got0 = "";
                    try
                    {
                        byte[] d0 = Encoding.UTF8.GetBytes(plain + "\r\n");
                        System.Security.Cryptography.MD5 m0 = System.Security.Cryptography.MD5.Create();
                        byte[] c0 = m0.ComputeHash(d0);
                        m0.Clear();
                        StringBuilder s0 = new StringBuilder(c0.Length * 2);
                        foreach (byte b0 in c0) s0.Append(b0.ToString("x2"));
                        got0 = s0.ToString();
                    }
                    catch { }
                    Console.WriteLine(!string.IsNullOrEmpty(expect0) && got0 == expect0.Trim().ToLowerInvariant() ? "OK" : "NO");
                    return;
                }
                // v2.16k: /verifyhash <md5> —— uninstall.cmd 调用, 与烘焙的卸载密码哈希比对
                if (Array.IndexOf(args, "/verifyhash") >= 0)
                {
                    string expect = null;
                    try { expect = BakedConfig.UninstallKeyHash; } catch { }
                    string got = "";
                    int vi = Array.IndexOf(args, "/verifyhash");
                    if (vi + 1 < args.Length && args[vi + 1] != null) got = args[vi + 1].Trim().ToLowerInvariant();
                    Console.WriteLine(!string.IsNullOrEmpty(expect) && got == expect.Trim().ToLowerInvariant() ? "OK" : "NO");
                    return;
                }
                // v2.16k: /notify-offline —— 卸载前通知管理端立即标记"已卸载"
                if (Array.IndexOf(args, "/notify-offline") >= 0)
                {
                    NotifyOfflineAndExit();
                    return;
                }
                // v2.18: /exportshot <file.ngs> <out.png> —— 管理员解密单个取证文件
                if (Array.IndexOf(args, "/exportshot") >= 0)
                {
                    int xi = Array.IndexOf(args, "/exportshot");
                    if (xi >= 0 && xi + 2 < args.Length)
                        Environment.ExitCode = ScreenVault.ExportShot(args[xi + 1], args[xi + 2]);
                    else
                    {
                        Console.WriteLine("usage: WatermarkGuard.exe /exportshot <file.ngs> <out.png>");
                        Environment.ExitCode = 2;
                    }
                    return;
                }
                // v2.19: /vaultpath —— 打印受保护保管库路径 (供 export_shots.cmd 使用,
                // 避免 bat 与 .NET 的 CommonApplicationData 路径在 XP 上不一致)
                if (Array.IndexOf(args, "/vaultpath") >= 0)
                {
                    Console.WriteLine(ScreenVault.VaultPath());
                    return;
                }
                // 终审(多根轮): /vaultpaths —— 列出全部有效证据根 (用户模式 staging 优先 +
                // 旧根; 供 export_shots.cmd 跨根单查)。管理员模式即单一机器根。
                if (Array.IndexOf(args, "/vaultpaths") >= 0)
                {
                    string[] roots = ScreenVault.VaultPaths();
                    for (int i = 0; i < roots.Length; i++) Console.WriteLine(roots[i]);
                    return;
                }
                // v2.19: /exportshotv <保管库相对路径> <out.png> —— 控制台"复制解密命令"
                // 用: 自动拼接保管库根, 管理员在任意目录执行即可命中, 无需先 cd 到保管库
                if (Array.IndexOf(args, "/exportshotv") >= 0)
                {
                    int xi = Array.IndexOf(args, "/exportshotv");
                    if (xi + 2 < args.Length)
                    {
                        // 终审(多根轮): 相对路径在全部有效根中逐根定位实际文件 (用户模式
                        // staging 优先 —— 暂存已存在且合并被阻塞时旧独有文件仍可命中);
                        // 管理员模式保持单一机器根拼路径语义。
                        string src = ScreenVault.ResolveEvidencePath(args[xi + 1]);
                        Environment.ExitCode = ScreenVault.ExportShot(src, args[xi + 2]);
                    }
                    else
                    {
                        Console.WriteLine("usage: WatermarkGuard.exe /exportshotv <vault-relative .ngs> <out.png>");
                        Environment.ExitCode = 2;
                    }
                    return;
                }
                // v2.18: /exportshots [srcDir] [outDir] —— 批量解密整个目录树。
                // v2.19: 省略参数时默认取保管库 → 桌面 NetGuard取证_日期 (管理员一行搞定)
                if (Array.IndexOf(args, "/exportshots") >= 0)
                {
                    int xi = Array.IndexOf(args, "/exportshots");
                    // 终审(多根轮): 无显式 srcDir 时聚合全部有效根合并导出 (用户模式
                    // staging 优先 + 旧根 —— 暂存已存在且合并被永久阻塞时旧独有文件
                    // 仍可导出); 显式 srcDir 保持 ExportShots 单根语义。
                    string src = (xi + 1 < args.Length && !string.IsNullOrEmpty(args[xi + 1]))
                        ? args[xi + 1] : null;
                    string dst = (xi + 2 < args.Length && !string.IsNullOrEmpty(args[xi + 2]))
                        ? args[xi + 2]
                        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                                       "NetGuard取证_" + DateTime.Now.ToString("yyyyMMdd"));
                    Environment.ExitCode = src == null ? ScreenVault.ExportShotsAllRoots(dst) : ScreenVault.ExportShots(src, dst);
                    return;
                }
            }
            catch { }
            _appDir = AppDomain.CurrentDomain.BaseDirectory;
            bool createdNew = false;
            Mutex singleInstance = null;
            try
            {
                // 同一会话防重复运行 (Local\ 命名空间随会话隔离, 支持终端服务器多用户)
                singleInstance = new Mutex(true, "Local\\NetGuard_Watermark_Guard", out createdNew);
                if (!createdNew) return;
            }
            catch { }
            try { GC.KeepAlive(singleInstance); } catch { }

            // v2.7c: 抑制系统级错误弹窗 (Win7 "已停止工作" WerFault UI / 硬盘错误弹窗),
            // 进程崩溃时静默退出, 由 Overlay 反向看门狗 2 秒内复活, 全程用户无感
            try { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX); } catch { }

            // v2.7c: 兜底未处理异常 —— 记录日志便于诊断, 不弹任何系统对话框
            try
            {
                AppDomain.CurrentDomain.UnhandledException += new UnhandledExceptionEventHandler(delegate(object s, UnhandledExceptionEventArgs e)
                {
                    try
                    {
                        // v2.16j: 追加线程号与存活状态 —— 同一秒不同线程的异常可区分,
                        // 配合 ExceptionObject.ToString() 自带的堆栈即可精确定位
                        int ngTid = System.Threading.Thread.CurrentThread.ManagedThreadId;
                        File.AppendAllText(AuditPath("guard_error.log"),
                            "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] unhandled (thread " + ngTid + "): " +
                            (e.ExceptionObject == null ? "null" : e.ExceptionObject.ToString()) + "\r\n", Encoding.UTF8);
                    }
                    catch { }
                });
            }
            catch { }

            // v3.5 Task 13 (Watch v1): 先解析 full-bundle 门控再装载策略 —— Watch 模式下
            // 只消费本地签名缓存 (验签 v1 wire / SafeBaseline), 绝不发网络请求; Legacy
            // 保持 v2.16 行为不变。随后发布本进程的 capability marker。
            ResolveWatchBundleMode();
            LoadPolicy();
            PublishWatchConsumerCapability();

            // v2.7c: 审计事件后台落盘线程 (钩子回调只入队, 本线程批量写盘 —— Win7 未响应根因修复)
            Thread auditFlush = new Thread(AuditFlushLoop);
            auditFlush.IsBackground = true;
            auditFlush.Start();

            // 策略文件监视 (2s 轮询, 服务端策略变更经 overlay 落盘后秒级生效)
            Thread policyWatcher = new Thread(PolicyWatchLoop);
            policyWatcher.IsBackground = true;
            policyWatcher.Start();

            // overlay 看门狗: 被杀复活 (服务重启场景由 SYSTEM 服务负责首次拉起)
            Thread watchdog = new Thread(WatchdogLoop);
            watchdog.IsBackground = true;
            watchdog.Start();

            // v2.26: 改为按 deviceId/username 拉取"该终端自己的有效策略"。
            //   TCP 长连在 5000 台规模下会占满服务端线程池, 且只发全网默认配置,
            //   会把定向策略冲掉; 这里改用 HTTP 拉取, 与 Overlay 心跳同源。
            // v3.5 Task 13 (Watch v1): Watch 模式绝不启动本线程 —— Service 独占策略网络
            // (spec 10.2), Guard 只消费签名 HKLM 与本机事件。
            StartHttpPolicyLoop();

            // 剪贴板位图防护 (仅 block 策略清空数据; 其余策略绝不碰用户剪贴板)
            // v2.18: 置为 STA —— ScreenVault 经 Clipboard.GetImage() 取证留痕,
            // OLE 剪贴板 API 要求调用线程为单线程单元
            Thread clipboardGuard = new Thread(ClipboardGuardLoop);
            try { clipboardGuard.SetApartmentState(ApartmentState.STA); } catch { }
            clipboardGuard.IsBackground = true;
            clipboardGuard.Start();

            // v2.18: 截图取证保险库后台线程 (PNG→GZip→AES 落盘 + 配额滚动清理)
            ScreenVault.OnShotStored = new ScreenVault.ShotStoredHandler(OnShotStored);
            ScreenVault.Start();

            // 专用截屏工具阻断 (block) / 审计发现 (audit)
            Thread toolGuard = new Thread(CaptureToolGuardLoop);
            toolGuard.IsBackground = true;
            toolGuard.Start();

            // FIX-B 2.1: 客户端自检/错误日志上报线程 (集成在 Guard 内, 不新增进程)
            //   BelowNormal + 60 秒周期 + 异常全包, 与钩子/看门狗/剪贴板线程互相独立。
            Thread selfCheck = new Thread(SelfCheckReportLoop);
            selfCheck.IsBackground = true;
            try { selfCheck.Priority = ThreadPriority.BelowNormal; } catch { }
            try { selfCheck.Name = "NetGuardSelfCheck"; } catch { }
            selfCheck.Start();

            try
            {
                _pngFormat = RegisterClipboardFormat("PNG");
            }
            catch { _pngFormat = 0; }

            // 主线程: 安装低级键盘钩子 + 消息泵 (钩子回调要求永久消息循环)
            try
            {
                _hookId = SetWindowsHookEx(WH_KEYBOARD_LL, _hookProc, GetModuleHandle(null), 0); // v2.16i: 用保活字段
            }
            catch { }

            // v2.7c: 主线程心跳定时器 —— 每 2 秒产生一条 WM_TIMER, 消息泵周期性醒来,
            // 系统与任务管理器的 hung 检测 (5 秒无消息处理) 永不成立, 彻底杜绝
            // "WatermarkGuard 未响应" 弹窗 (即使钩子空闲/系统事件稀少)
            try { SetTimer(IntPtr.Zero, (UIntPtr)1, 2000, IntPtr.Zero); } catch { }

            // Independent watchdog can still detect a pump blocked inside a native hook callback.
            Thread pumpWatchdog = new Thread(MessagePumpWatchdogLoop);
            pumpWatchdog.IsBackground = true;
            try { pumpWatchdog.Name = "NetGuardMessagePumpWatchdog"; } catch { }
            // Do not count one-time Guard initialization against the 4.5s stall budget.
            Interlocked.Exchange(ref _messagePumpBeatTicks, DateTime.UtcNow.Ticks);
            pumpWatchdog.Start();

            MSG msg;
            // v2.16j: 异常兜底移入循环体 —— 旧写法 try 在 while 外, 任何一次
            // Translate/Dispatch 异常都会退出泵, 截图拦截等防护随之静默失效
            // (水印由 Overlay 独立保障, 故现场只剩水印看似正常)。现在单次
            // 异常就地吞掉, 消息泵与键盘钩子全程存活; GetMessage 返回 <=0
            // (WM_QUIT/错误) 才正常退出。
            while (true)
            {
                try
                {
                    int gm = GetMessage(out msg, IntPtr.Zero, 0, 0);
                    if (gm <= 0) break;
                    Interlocked.Exchange(ref _messagePumpLastMessage, unchecked((int)msg.message));
                    TranslateMessage(ref msg);
                    DispatchMessage(ref msg);
                    Interlocked.Exchange(ref _messagePumpBeatTicks, DateTime.UtcNow.Ticks);
                }
                catch { } // 单次消息处理异常吞掉, 泵继续
            }
        }

        private static void MessagePumpWatchdogLoop()
        {
            while (true)
            {
                try
                {
                    Thread.Sleep(500);
                    long beat = Interlocked.Read(ref _messagePumpBeatTicks);
                    long stalledTicks = DateTime.UtcNow.Ticks - beat;
                    // v3.0.2: 睡眠/休眠唤醒宽限 —— DateTime.UtcNow 在睡眠期间照走, 唤醒后
                    // 首个检查读到睡眠前的 beat 会得到 >4.5s 的假停滞并误杀 (exit 73)。
                    // 停滞 >60s 只可能是睡眠恢复 (真泵死 4.5s 就该退出), 重置基准再观察。
                    if (stalledTicks > TimeSpan.FromSeconds(60).Ticks)
                    {
                        Interlocked.Exchange(ref _messagePumpBeatTicks, DateTime.UtcNow.Ticks);
                        continue;
                    }
                    if (stalledTicks > TimeSpan.FromMilliseconds(4500).Ticks)
                    {
                        int lastMessage = Interlocked.CompareExchange(ref _messagePumpLastMessage, 0, 0);
                        try
                        {
                            File.AppendAllText(AuditPath("guard_error.log"),
                                "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] [Hang] messagePumpStall=" +
                                TimeSpan.FromTicks(stalledTicks).TotalMilliseconds.ToString("0") +
                                "ms lastMessage=0x" + lastMessage.ToString("X4") +
                                " policy=" + _screenshotPolicy + " os=" + Environment.OSVersion.VersionString +
                                "\r\n", Encoding.UTF8);
                        }
                        catch { }
                        // Let the existing SYSTEM service observe a clean process exit and relaunch
                        // Guard. The diagnostic above records the message active when the pump stalled.
                        Environment.Exit(73);
                    }
                }
                catch { }
            }
        }

        // ════════════════════ 键盘钩子: 截图热键拦截/审计 ════════════════════

        private static IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam)
        {
            try
            {
                if (nCode >= 0)
                {
                    int msg = (int)wParam;
                    if (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN)
                    {
                        KBDLLHOOKSTRUCT info = (KBDLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(KBDLLHOOKSTRUCT));
                        bool isPrintScreen = (info.vkCode == VK_SNAPSHOT);
                        bool isWinShiftS = (info.vkCode == 0x53) && IsKeyDown(VK_LWIN) && IsKeyDown(VK_SHIFT);
                        if (isPrintScreen || isWinShiftS)
                        {
                            string policy = _screenshotPolicy;
                            string what = isPrintScreen ? "PrintScreen" : "Win+Shift+S";
                            if (policy == "block")
                            {
                                AuditEvent("screenshot_blocked", what + " intercepted by block policy");
                                return (IntPtr)1; // 直接吞掉按键, 系统无感知
                            }
                            if (policy == "audit")
                            {
                                AuditEvent("screenshot_attempt", what + " key press audited");
                            }
                            // watermark / allow: 放行 (水印由 overlay 全屏置顶保障随图走)
                        }
                    }
                }
            }
            catch { }
            return CallNextHookEx(_hookId, nCode, wParam, lParam);
        }

        private static bool IsKeyDown(int vk)
        {
            return (GetAsyncKeyState(vk) & 0x8000) != 0;
        }

        // ════════════════════ 剪贴板位图防护 ════════════════════

        private static void ClipboardGuardLoop()
        {
            while (true)
            {
                try
                {
                    uint seq = GetClipboardSequenceNumber();
                    if (seq != _lastClipboardSeq)
                    {
                        _lastClipboardSeq = seq;
                        if (ClipboardHasImage())
                        {
                            string owner = GetClipboardOwnerProcessName();
                            if (_screenshotPolicy == "block")
                            {
                                // v2.18: 先取证后清空 —— GetImage() 把位图取入内存(毫秒级),
                                // 紧接着清空剪贴板; PNG/加密/落盘由 ScreenVault 后台线程完成,
                                // 不拖慢清空动作。取证文件 = 试图截走的真实内容。
                                try { ScreenVault.CaptureClipboard(owner); } catch { }
                                // FIX C12 (GV-03): 清空结果必须校验, 失败要如实上报, 不能谎报 "wiped"
                                string wipeReason = "";
                                bool wiped = ClearClipboardData(out wipeReason);
                                if (wiped)
                                {
                                    AuditEvent("clipboard_image_wiped", "Clipboard bitmap data wiped (block policy)" +
                                        (owner.Length > 0 ? ", source=" + owner : ""));
                                }
                                else
                                {
                                    AuditEvent("clipboard_wipe_failed", "Clipboard bitmap data NOT wiped" +
                                        (wipeReason.Length > 0 ? ", reason=" + wipeReason : "") +
                                        (owner.Length > 0 ? ", source=" + owner : ""));
                                }
                            }
                            else if (_screenshotPolicy == "audit" || _screenshotPolicy == "watermark")
                            {
                                // v2.8 audit/watermark 策略: 图片写入剪贴板即审计上报。
                                // 兜住"不经过 PrintScreen 键的截图"—— 微信 Alt+A、企业微信、
                                // 钉钉等 IM 内置截图完成后都会把位图写入剪贴板, 此处按来源
                                // 进程记录; 用户手动复制图片文件以外的位图也会记录 (宁多勿漏)。
                                // v2.18: 同步加密留痕 (截图含水印时, 水印一并存入取证文件)。
                                try { ScreenVault.CaptureClipboard(owner); } catch { }
                                AuditEvent("screenshot_attempt",
                                    "Clipboard image written" + (owner.Length > 0 ? " (source=" + owner + ")" : " (source unknown)"));
                            }
                        }
                    }
                }
                catch { }
                Thread.Sleep(40);
            }
        }

        // 剪贴板当前属主进程名 (取不到返回空串, 绝不抛异常)
        private static string GetClipboardOwnerProcessName()
        {
            try
            {
                if (!OpenClipboard(IntPtr.Zero)) return "";
                try
                {
                    IntPtr hwnd = GetClipboardOwner();
                    if (hwnd == IntPtr.Zero) return "";
                    uint pid;
                    GetWindowThreadProcessId(hwnd, out pid);
                    if (pid <= 0) return "";
                    using (System.Diagnostics.Process p = System.Diagnostics.Process.GetProcessById((int)pid))
                    {
                        return p == null ? "" : (p.ProcessName + ".exe");
                    }
                }
                finally
                {
                    CloseClipboard();
                }
            }
            catch { return ""; }
        }

        private static bool ClipboardHasImage()
        {
            try
            {
                if (IsClipboardFormatAvailable(CF_DIB) || IsClipboardFormatAvailable(CF_DIBV5) || IsClipboardFormatAvailable(CF_BITMAP))
                {
                    return true;
                }
                if (_pngFormat != 0 && IsClipboardFormatAvailable(_pngFormat))
                {
                    return true;
                }
            }
            catch { }
            return false;
        }

        // FIX C12 (GV-03): 清空剪贴板位图并校验结果。返回 true 表示已确认清空;
        // 返回 false 时 reason 给出失败原因 (供 audit 事件记录), 由下次 seq 变化再重试。
        private static bool ClearClipboardData(out string reason)
        {
            reason = "";
            // 注意: 不能按"当前无 CF_DIB 就提前返回" —— 剪贴板可能只有注册格式 PNG,
            //       仍必须 EmptyClipboard 一次(会清掉全部格式), 否则 Win10/11 会漏清。
            for (int retry = 0; retry < 5; retry++)
            {
                if (OpenClipboard(IntPtr.Zero))
                {
                    try
                    {
                        EmptyClipboard();
                    }
                    catch (Exception ex)
                    {
                        reason = "EmptyClipboard failed: " + ex.Message;
                    }
                    finally
                    {
                        try { CloseClipboard(); } catch { }
                    }
                    // FIX C12: 清空后按 CF_DIB/CF_DIBV5/CF_BITMAP 校验, 不被 PNG 注册格式误判
                    if (!ClipboardHasBitmapData())
                    {
                        reason = "";
                        return true;
                    }
                    reason = "bitmap still available after EmptyClipboard";
                }
                else
                {
                    reason = "OpenClipboard failed (retry " + (retry + 1).ToString() + "/5)";
                }
                try { Thread.Sleep(50); } catch { }
            }
            return !ClipboardHasBitmapData();
        }

        private static bool ClipboardHasBitmapData()
        {
            try
            {
                return IsClipboardFormatAvailable(CF_DIB) ||
                       IsClipboardFormatAvailable(CF_DIBV5) ||
                       IsClipboardFormatAvailable(CF_BITMAP);
            }
            catch { return false; }
        }

        // ════════════════════ 专用截屏工具管控 ════════════════════

        // 仅针对"专职截图工具"; QQ/微信等 IM 内置截图由 WDA 黑屏层兜底, 不误杀整个 IM
        private static readonly string[] CaptureToolNames = new string[]
        {
            // Windows / 第三方截图工具
            "SnippingTool", "ScreenSketch", "Snipaste", "PicPick", "FastStoneCapture",
            "HyperSnap", "SnagIt", "GreenShot", "ShareX", "ScreenToGif", "SnapHTML", "FSCapture",
            "FastCapture",
            // v2.8 国产 IM 内置截图宿主进程:
            //   PrScrn            —— 微信 3.x 截图功能的实际宿主进程 (Alt+A)
            //   WeChatScreenShot  —— 微信 4.x 截图进程
            //   QQScLauncher      —— QQ 截图启动器
            //   ScreenCapture     —— TIM / QQ 通用截图进程
            // 注: 企业微信/钉钉截图由主进程内嵌处理, 无法按进程阻断,
            //     由剪贴板图片写入审计兜底 (见 ClipboardGuardLoop audit 分支)
            "PrScrn", "WeChatScreenShot", "WechatScreenShot", "QQScLauncher", "ScreenCapture"
        };

        // FIX-B B-4 (GV-05): 18 个工具名的快速查找集 (大小写不敏感), 供单次进程快照过滤
        private static readonly HashSet<string> _captureToolNameSet = BuildCaptureToolNameSet();

        private static HashSet<string> BuildCaptureToolNameSet()
        {
            HashSet<string> set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < CaptureToolNames.Length; i++) set.Add(CaptureToolNames[i]);
            return set;
        }

        // FIX C12 (GV-01): 维护"当前命中的工具名"状态, 只在出现/消失沿上报, 杜绝每 2 秒风暴。
        //  - 出现: 一条 capture_tool_detected (含策略名)
        //  - 消失: 一条 capture_tool_terminated (reason=exited)
        //  - block 下仍终止进程, 但同一进程名 10 分钟内不重复终止/上报
        private static readonly object _toolStateLock = new object();
        private static readonly HashSet<string> _toolsPresent = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, DateTime> _toolKilledAt = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        // FIX C12: 同一工具名的同类事件 10 分钟内最多上报一次, 防止工具闪退/重启造成事件风暴
        private static readonly Dictionary<string, DateTime> _toolReportAt = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private const int CaptureToolKillIntervalMinutes = 10;

        private static void ReportToolEvent(string toolName, string type, string detail)
        {
            try
            {
                string key = toolName + "|" + type;
                DateTime last;
                if (_toolReportAt.TryGetValue(key, out last) &&
                    (DateTime.Now - last).TotalMinutes < CaptureToolKillIntervalMinutes) return;
                _toolReportAt[key] = DateTime.Now;
                AuditEvent(type, detail);
            }
            catch { }
        }

        private static void CaptureToolGuardLoop()
        {
            while (true)
            {
                try
                {
                    string policy = _screenshotPolicy;
                    if (policy == "block" || policy == "audit")
                    {
                        // FIX-B B-4 (GV-05): 每 2 秒只做一次全量进程快照, 在内存里按 ProcessName
                        // 过滤 18 个目标名 (大小写不敏感), 替代原 18 次 Process.GetProcessesByName。
                        // 2 秒频率/出现消失沿/Process.Dispose 全部保持不变。
                        HashSet<string> current = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        Dictionary<string, List<Process>> hitProcs =
                            new Dictionary<string, List<Process>>(StringComparer.OrdinalIgnoreCase);
                        Process[] snapshot = null;
                        try { snapshot = Process.GetProcesses(); } catch { }
                        if (snapshot != null)
                        {
                            for (int i = 0; i < snapshot.Length; i++)
                            {
                                Process p = snapshot[i];
                                if (p == null) continue;
                                bool keep = false;
                                try
                                {
                                    string procName = p.ProcessName;   // 进程已退出时可能抛异常, 忽略
                                    if (!string.IsNullOrEmpty(procName) && _captureToolNameSet.Contains(procName))
                                    {
                                        current.Add(procName);
                                        List<Process> list;
                                        if (!hitProcs.TryGetValue(procName, out list))
                                        {
                                            list = new List<Process>();
                                            hitProcs[procName] = list;
                                        }
                                        list.Add(p);
                                        keep = true;   // 命中进程留到 Kill/统计后再 Dispose
                                    }
                                }
                                catch { }
                                if (!keep)
                                {
                                    try { p.Dispose(); } catch { }
                                }
                            }
                        }
                        if (snapshot != null)
                        {
                            try
                            {
                                foreach (KeyValuePair<string, List<Process>> kv in hitProcs)
                                {
                                    string toolName = kv.Key;
                                    List<Process> procs = kv.Value;
                                    if (policy == "block")
                                    {
                                        DateTime lastKill;
                                        bool killedRecently = _toolKilledAt.TryGetValue(toolName, out lastKill) &&
                                            (DateTime.Now - lastKill).TotalMinutes < CaptureToolKillIntervalMinutes;
                                        if (!killedRecently)
                                        {
                                            for (int j = 0; j < procs.Count; j++)
                                            {
                                                try { procs[j].Kill(); } catch { }
                                            }
                                            _toolKilledAt[toolName] = DateTime.Now; // FIX C12: 10 分钟内不重复终止
                                        }
                                    }
                                }
                            }
                            finally
                            {
                                // FIX-B B-4 硬要求: 快照里命中的 Process 必须全部 Dispose
                                foreach (KeyValuePair<string, List<Process>> kv in hitProcs)
                                {
                                    for (int j = 0; j < kv.Value.Count; j++)
                                    {
                                        try { kv.Value[j].Dispose(); } catch { }
                                    }
                                }
                            }
                            lock (_toolStateLock)
                            {
                                // 出现沿: 新命中的工具各上报一次
                                foreach (string name in current)
                                {
                                    if (!_toolsPresent.Contains(name))
                                    {
                                        _toolsPresent.Add(name);
                                        ReportToolEvent(name, "capture_tool_detected", name + ".exe detected (" + policy + " policy)");
                                    }
                                }
                                // 消失沿: 上一轮还在、本轮不在的工具各上报一次 (先收集再修改)
                                List<string> gone = new List<string>();
                                foreach (string name in _toolsPresent)
                                {
                                    if (!current.Contains(name)) gone.Add(name);
                                }
                                for (int i = 0; i < gone.Count; i++)
                                {
                                    _toolsPresent.Remove(gone[i]);
                                    ReportToolEvent(gone[i], "capture_tool_terminated", gone[i] + ".exe terminated (reason=exited)");
                                }
                            }
                        }
                        // FIX-B B-4: 快照失败时不做出现/消失沿判定, 避免把全部工具误报为"消失"
                    }
                    else
                    {
                        // 非 block/audit 策略: 清空状态, 避免策略切换后出现假的"消失"沿
                        lock (_toolStateLock)
                        {
                            _toolsPresent.Clear();
                            _toolKilledAt.Clear();
                        }
                    }
                }
                catch { }
                Thread.Sleep(2000);
            }
        }

        // ════════════════════ Overlay 看门狗 ════════════════════

        private static void WatchdogLoop()
        {
            // v2.20: 名字从构建期烧入的配置取, 支持改名部署 (缺省回退原名)
            string overlayName = "WatermarkOverlay.exe";
            string overlayProc = "WatermarkOverlay";
            try { if (!string.IsNullOrEmpty(BakedConfig.OverlayExe)) overlayName = BakedConfig.OverlayExe; } catch { }
            try { if (!string.IsNullOrEmpty(BakedConfig.OverlayProc)) overlayProc = BakedConfig.OverlayProc; } catch { }
            string overlayPath = Path.Combine(_appDir, overlayName);
            bool seenOnce = false;
            while (true)
            {
                try
                {
                    if (File.Exists(overlayPath))
                    {
                        bool overlayRunning = false;
                        try
                        {
                            Process[] procs = Process.GetProcessesByName(overlayProc);
                            if (procs != null && procs.Length > 0)
                            {
                                // v2.18: 校验可执行文件完整路径 —— 旧实现只看进程名, 用户放一个
                                // 同名的空壳 WatermarkOverlay.exe 即可骗过看门狗。
                                // FIX C2 (SVC-01): 改为 fail-closed —— pathOk 初值 false,
                                // 只有 MainModule 完整路径可读且相等才算运行; 任何异常/读不到
                                // 都视为"未运行"并拉起 (Overlay 单实例互斥会阻止双开)。
                                // 路径不可读日志按 1 次/10 分钟限流, 不得每 2 秒刷屏。
                                string want = null;
                                try { want = Path.GetFullPath(overlayPath); } catch { }
                                if (want == null)
                                    LogThrottled("watchdog_want_path", "watchdog: overlay path unresolvable, fail-closed");
                                for (int i = 0; i < procs.Length; i++)
                                {
                                    try
                                    {
                                        bool pathOk = false;
                                        if (want != null)
                                        {
                                            try
                                            {
                                                string actual = procs[i].MainModule == null ? null : procs[i].MainModule.FileName;
                                                if (!string.IsNullOrEmpty(actual))
                                                    pathOk = string.Equals(Path.GetFullPath(actual), want, StringComparison.OrdinalIgnoreCase);
                                                else
                                                    LogThrottled("watchdog_module_" + overlayProc,
                                                        "watchdog: MainModule path unreadable (" + overlayProc + "), fail-closed");
                                            }
                                            catch
                                            {
                                                LogThrottled("watchdog_module_" + overlayProc,
                                                    "watchdog: MainModule path unreadable (" + overlayProc + "), fail-closed");
                                            }
                                        }
                                        if (pathOk) { overlayRunning = true; seenOnce = true; break; }
                                    }
                                    catch { }
                                    finally
                                    {
                                        try { procs[i].Dispose(); } catch { }
                                    }
                                }
                            }
                        }
                        catch { }

                        if (!overlayRunning && seenOnce)
                        {
                            // 仅在"曾经见过 → 消失"时复活, 避免与 SYSTEM 服务首次拉起竞争造成双图层;
                            // --respawn 参数驱动 overlay 向服务端上报 tamperEvent 防篡改告警
                            try
                            {
                                Process.Start(new ProcessStartInfo(overlayPath, "--respawn")
                                {
                                    UseShellExecute = false,
                                    WindowStyle = ProcessWindowStyle.Hidden
                                });
                                AuditEvent("overlay_respawned", "Watchdog relaunched WatermarkOverlay (tamper suspected)");
                            }
                            catch { }
                        }
                    }
                }
                catch { }
                Thread.Sleep(2000); // v2.17: 3s -> 2s, 复活空窗缩短, 与 SYSTEM 服务 2s 巡检对齐
            }
        }

        // ════════════════════ 策略装载与监视 ════════════════════

        /// <summary>
        /// v2.15 策略签名密钥: 由构建期固化的卸载密码 MD5 派生 (与 Overlay 同源)。
        /// </summary>
        /// <summary>
        /// v2.16 卸载密码掩码输入: Console.ReadKey(true) 不回显, 手动打印星号到 stderr
        /// (for /f 只捕获 stdout, 星号不污染管道)。输出与 certutil 相同的 MD5 十六进制小写。
        /// </summary>
        private static void NotifyOfflineAndExit()
        {
            // v2.16k: 向烘焙的 Server 发 POST /api/clients/offline, 让管理控制台
            // 立即把本终端标记为"已卸载"。失败不阻断卸载 (Server 端 60s 心跳
            // 超时是兜底), 只输出 FAIL 便于排查。
            try
            {
                string hname = ""; try { hname = Environment.MachineName; } catch { }
                string uname = ""; try { uname = Environment.UserName; } catch { }
                string url = CurrentServerUrlBase() + "/api/clients/offline";
                string body = "{\"hostname\":\"" + hname + "\",\"username\":\"" + uname + "\"}";
                System.Net.HttpWebRequest req = (System.Net.HttpWebRequest)System.Net.WebRequest.Create(url);
                req.Method = "POST";
                req.ContentType = "application/json";
                req.Timeout = 4000;
                req.ReadWriteTimeout = 4000;
                req.Proxy = null; // v3.0.2: 内网直连, 不走 WPAD/IE 代理
                byte[] data = System.Text.Encoding.UTF8.GetBytes(body);
                req.ContentLength = data.Length;
                using (System.IO.Stream st = req.GetRequestStream()) { st.Write(data, 0, data.Length); }
                using (System.Net.HttpWebResponse resp = (System.Net.HttpWebResponse)req.GetResponse()) { }
                Console.WriteLine("NOTIFIED");
                Environment.Exit(0);
            }
            catch (System.Net.WebException wex)
            {
                if (wex.Response == null) RevertServerEndpointToBaked();
                Console.WriteLine("FAIL");
                Environment.Exit(1);
            }
            catch
            {
                Console.WriteLine("FAIL");
                Environment.Exit(1);
            }
        }

        private static void ReadPwdAndExit()
        {
            try
            {
                Console.Error.Write("Enter uninstall password: ");
                StringBuilder pwd = new StringBuilder();
                while (true)
                {
                    ConsoleKeyInfo k;
                    try { k = Console.ReadKey(true); }
                    catch { string line = Console.ReadLine(); if (line != null) pwd.Append(line); break; }
                    if (k.Key == ConsoleKey.Enter || k.KeyChar == '\r' || k.KeyChar == '\n') break;
                    if (k.Key == ConsoleKey.Backspace)
                    {
                        if (pwd.Length > 0)
                        {
                            pwd.Length--;
                            Console.Error.Write("\b \b");
                        }
                        continue;
                    }
                    int c = (int)k.KeyChar;
                    if (c >= 32 && c <= 126)
                    {
                        pwd.Append(k.KeyChar);
                        Console.Error.Write("*");
                    }
                }
                Console.Error.WriteLine();
                // v2.17: 空输入时输出 EMPTY 标记 (而非空串的 MD5) —— 让 uninstall.cmd
                // 的 32 位十六进制校验失败并自动降级到明文输入路径, 不至于死循环报"密码错误"
                if (pwd.Length == 0) { Console.Out.WriteLine("EMPTY"); return; }
                byte[] data = Encoding.UTF8.GetBytes(pwd.ToString() + "\r\n");
                System.Security.Cryptography.MD5 md5 = System.Security.Cryptography.MD5.Create();
                byte[] code = md5.ComputeHash(data);
                md5.Clear();
                StringBuilder sb = new StringBuilder(code.Length * 2);
                foreach (byte b in code) sb.Append(b.ToString("x2"));
                Console.Out.WriteLine(sb.ToString());
            }
            catch { }
        }

        private static byte[] PolicyHmacKey()
        {
            string material = (BakedConfig.UninstallKeyHash == null ? "" : BakedConfig.UninstallKeyHash) + "|NetGuardPolicyCache|v2.16";
            using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
                return sha.ComputeHash(Encoding.UTF8.GetBytes(material));
        }

        private static string PolicyHmacHex(string content)
        {
            try
            {
                System.Security.Cryptography.HMACSHA256 h = new System.Security.Cryptography.HMACSHA256(PolicyHmacKey());
                byte[] code = h.ComputeHash(Encoding.UTF8.GetBytes(content == null ? "" : content));
                h.Clear();
                StringBuilder sb = new StringBuilder(code.Length * 2);
                foreach (byte b in code) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
            catch { return ""; }
        }

        /// <summary>
        /// v2.15 校验策略文本末行 #hmac= (HMAC-SHA256)。无签名/不匹配 => false。
        /// </summary>
        private static bool IsPolicyTextTrusted(string text)
        {
            try
            {
                if (string.IsNullOrEmpty(text)) return false;
                int idx = text.LastIndexOf("#hmac=", StringComparison.Ordinal);
                if (idx < 0) return false;
                string mac = text.Substring(idx + 6).Trim();
                if (mac.Length != 64) return false;
                string calc = PolicyHmacHex(text.Substring(0, idx));
                return calc.Length == 64 && calc == mac;
            }
            catch { return false; }
        }

        private static string _lastAppliedStyleBaselineKv = null;

        private static string CurrentStyleEndpoint()
        {
            return (_serverIp ?? "") + ":" + _serverPort.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        private static string ComposeStyleIfBaseline(string kv)
        {
            if (StyleSnapshotTextOverride != null)
            {
                string raw;
                try { raw = StyleSnapshotTextOverride(); } catch { return kv; }
                return WatchV1StyleSnapshot.ComposeIfBaseline(kv, raw, CurrentStyleEndpoint());
            }
            return WatchV1StyleSnapshot.ComposeIfBaseline(kv, CurrentStyleEndpoint());
        }

        /// <summary>
        /// True only for the exact frozen SafeBaseline KV (bare, or the trusted legacy
        /// form with its single trailing #hmac= line). Mirrors the shared composer's
        /// IsExactBaseline so a real trusted KV is never mistaken for a baseline.
        /// </summary>
        private static bool IsExactBaselinePolicyText(string text)
        {
            if (string.IsNullOrEmpty(text)) return false;
            string normalized = text.Replace("\r\n", "\n");
            if (normalized.IndexOf('\r') >= 0) return false;
            if (string.Equals(normalized, WatchV1SafeBaseline.KvText, StringComparison.Ordinal)) return true;
            int hmac = normalized.LastIndexOf(WatchV1PolicyCacheWire.HmacLinePrefix, StringComparison.Ordinal);
            return hmac > 0
                && normalized.Substring(0, hmac) == WatchV1SafeBaseline.KvText
                && normalized.IndexOf(WatchV1PolicyCacheWire.HmacLinePrefix, StringComparison.Ordinal) == hmac
                && normalized[normalized.Length - 1] != '\n';
        }

        private static void ApplyVerifiedPolicyText(string text)
        {
            string composed = ComposeStyleIfBaseline(text);
            // The style dedupe fence describes ONLY the last applied composed SafeBaseline.
            // A real HMAC-trusted KV (legacy-wire fallback, HKLM poll/HTTP or startup) must
            // invalidate it; otherwise the next pending/revoked/identity-mismatched wire
            // with an unchanged cacheSeq would skip the SafeBaseline reset and leave the
            // previous policy (including its identity/rev) applied and reported.
            // No cacheSeq/rev/identity fence is touched here.
            _lastAppliedStyleBaselineKv = IsExactBaselinePolicyText(text) ? composed : null;
            ApplyPolicyKeyValueLines(composed.Replace("\r\n", "\n").Split('\n'));
        }

        /// <summary>
        /// v2.16 从 HKLM\SOFTWARE\NetGuard\PolicyCache (SYSTEM 服务每 30 秒更新的唯一持久层)
        /// 直接装载策略 —— 客户端目录不再存在任何策略文件, 普通用户对 HKLM 只读。
        /// </summary>
        private static void ApplyHklmPolicyCache()
        {
            try
            {
                string text = HklmPolicyTextOverride == null ? ReadHklmPolicyText() : HklmPolicyTextOverride();
                if (text.Length == 0 || !IsPolicyTextTrusted(text)) return;
                ApplyVerifiedPolicyText(text);
            }
            catch { }
        }

        /// <summary>
        /// v2.16 读取 HKLM\SOFTWARE\NetGuard\PolicyCache (普通用户只能读)。
        /// </summary>
        private static string ReadHklmPolicyText()
        {
            try
            {
                using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey("SOFTWARE\\NetGuard"))
                {
                    if (k == null) return "";
                    object v = k.GetValue("PolicyCache");
                    return v == null ? "" : v.ToString();
                }
            }
            catch { return ""; }
        }

        private static void LoadPolicy()
        {
            // v2.14b: 方法体全包 try —— Main 线程裸调用, 任何异常逃逸都会终止进程
            // 并在 Win7 弹出 "WatermarkGuard.exe 已停止工作" WER 对话框
            try
            {
                // v3.5 Task 13: Watch 模式只装载本地签名缓存 (验签快照 / SafeBaseline),
                // 零网络请求; Legacy 模式保持 v2.16 行为 (HKLM 唯一持久层) 不变。
                if (_watchBundleMode == WatchV1BundleMode.Watch)
                {
                    ApplyWatchPolicyInitial();
                    return;
                }
                // v2.16: 策略文件退役 —— 唯一持久层为 HKLM 注册表 (SYSTEM 服务维护)
                ApplyHklmPolicyCache();
            }
            catch (Exception ex)
            {
                try
                {
                    File.AppendAllText(AuditPath("guard_error.log"),
                        "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] LoadPolicy: " + ex.ToString() + "\r\n", Encoding.UTF8);
                }
                catch { }
            }
        }

        /// <summary>
        /// v3.5 Task 13: Watch 模式启动装载 —— 一次验签快照消费。ready 应用业务 KV 并
        /// 记下 cacheSeq (后续 tick 只消费新 wire); pending/revoked 应用固定 SafeBaseline;
        /// 验签失败/无 v1 wire 保持默认策略, 由消费循环每 2 秒重试 (零网络请求)。
        /// </summary>
        private static void ApplyWatchPolicyInitial()
        {
            WatchV1CacheSnapshot snapshot = WatchCacheReader().ReadVerified();
            if (snapshot != null)
            {
                bool identityMatches = WatchV1ConsumerIdentity.MatchesLocalIdentity(snapshot);
                ApplyWatchSnapshot(snapshot, identityMatches);
                _watchAppliedCacheSeq = snapshot.CacheSeq;
                _watchAppliedIdentityMatch = identityMatches;
            }
        }

        /// <summary>
        /// v2.16 策略行解析核心 (注册表与遗留文件共用)。
        /// </summary>
        private static void ApplyPolicyKeyValueLines(string[] lines)
        {
            if (lines == null) return;
            try
            {
                string oldShot = _screenshotPolicy;
                bool explicitShot = false;
                for (int i = 0; i < lines.Length; i++)
                {
                    string trimmed = lines[i].Trim();
                    if (trimmed.Length < 3 || trimmed.StartsWith("#") || trimmed.StartsWith(";")) continue;
                    int eq = trimmed.IndexOf('=');
                    if (eq <= 0) continue;
                    string key = trimmed.Substring(0, eq).Trim().ToLower();
                    string val = trimmed.Substring(eq + 1).Trim();
                    if (key == "screenshot_policy" && val.Length > 0)
                    {
                        string v = val.ToLower();
                        if (v == "block" || v == "audit" || v == "watermark" || v == "allow")
                        {
                            if (!explicitShot)
                            {
                                _screenshotPolicy = v;
                                explicitShot = true;
                            }
                        }
                    }
                    else if (key == "anti_capture" && !explicitShot)
                    {
                        // 旧版本兼容: anti_capture=1 等价于 block
                        _screenshotPolicy = (val == "1" || val.ToLower() == "true") ? "block" : "audit";
                    }
                    else if (key == "server_endpoint")
                    {
                        ApplyServerEndpointPolicy(val);
                    }
                    else if (key == "policy_rev")
                    {
                        int rev;
                        if (int.TryParse(val, out rev) && rev >= 0) _policyRev = rev;
                    }
                    // v2.18: 截图取证保险库开关与磁盘配额 (服务端策略下发)
                    else if (key == "shot_vault")
                    {
                        string v = val.ToLower();
                        ScreenVault.Enabled = !(v == "off" || v == "0" || v == "false" || v == "no");
                    }
                    else if (key == "shot_vault_max_mb")
                    {
                        int mb;
                        if (int.TryParse(val, out mb) && mb >= 50 && mb <= 10240) ScreenVault.MaxMb = mb;
                    }
                    else if (key == "shot_vault_days")
                    {
                        // v2.21 存证保留天数 (0 = 不按时间删, 只按容量配额)
                        int d;
                        if (int.TryParse(val, out d) && d >= 0 && d <= 3650) ScreenVault.RetainDays = d;
                    }
                }
                if (oldShot != _screenshotPolicy)
                {
                    try
                    {
                        string dir = Path.Combine(_appDir, "audit");
                        Directory.CreateDirectory(dir);
                        File.AppendAllText(Path.Combine(dir, "guard_policy.log"),
                            "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] screenshot_policy=" + _screenshotPolicy + "\r\n", Encoding.UTF8);
                    }
                    catch { }
                }
            }
            catch { }
        }

        /// <summary>
        /// v2.24 直连服务端 TCP 8889 接收策略广播 (与 Overlay 同一通道)。
        /// 用户模式安装下 HKLM 无人写入, 这是 Guard 获得"截图管控策略"的唯一途径;
        /// 管理员模式下 HKLM 已给出策略, 这里只是重复确认, 无副作用。
        /// 只解析 screenshot_policy / policy_rev 两个字段, 不落盘、不签名。
        /// </summary>
        /// <summary>
        /// v2.26 Guard 自己的策略拉取: /api/policy 带 deviceId/username,
        /// 服务端按"精确计算机名 > 用户名 > IP > ip: > host:"解析有效策略。
        /// 用户模式下也能拿到定向的 screenshot_policy / shot_vault 设置。
        /// v3.5 Task 13 (spec 10.2): Watch 模式下本通道整条退役 (HttpPolicyLoopShouldRun
        /// == false), 只有 Legacy 模式保留旧行为; 线程由 StartHttpPolicyLoop 统一启动。
        /// </summary>
        private static string ServerEndpointFilePath()
        {
            if (!string.IsNullOrEmpty(ServerEndpointFilePathOverride)) return ServerEndpointFilePathOverride;
            return Path.Combine(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "NetGuard"), "server_endpoint.txt");
        }

        private static string CurrentServerUrlBase()
        {
            return "http://" + _serverIp + ":" + _serverPort.ToString();
        }

        private static void ApplyServerEndpointPolicy(string value)
        {
            if (string.IsNullOrEmpty(value)) return;
            string host;
            int port;
            if (!ServerEndpointOverride.TryParse(value, ServerEndpointOverride.ResolveBakedDefaultPort(), out host, out port)) return;
            if (_serverIp == host && _serverPort == port) return;
            _serverIp = host;
            _serverPort = port;
            _serverEndpointOverrideActive = true;
            ServerEndpointOverride.SaveOverride(ServerEndpointFilePath(), host, port);
        }

        private static bool RevertServerEndpointToBaked()
        {
            if (!_serverEndpointOverrideActive) return false;
            _serverIp = _bakedServerIp;
            _serverPort = _bakedServerPort;
            _serverEndpointOverrideActive = false;
            ServerEndpointOverride.ClearOverride(ServerEndpointFilePath());
            return true;
        }

        private static void ApplyBakedConfig()
        {
            string host = "127.0.0.1";
            int port = 8888;
            string candidate = "127.0.0.1:8888";
            try { candidate = (BakedConfig.ServerIp == null ? "127.0.0.1" : BakedConfig.ServerIp.Trim()) + ":" + BakedConfig.ServerPort; }
            catch { }
            if (!ServerEndpointOverride.TryParse(candidate, ServerEndpointOverride.ResolveBakedDefaultPort(), out host, out port))
            {
                host = "127.0.0.1";
                port = 8888;
            }
            _bakedServerIp = host;
            _bakedServerPort = port;
            _serverIp = host;
            _serverPort = port;
            _serverEndpointOverrideActive = false;
            string persisted = ServerEndpointOverride.LoadOverride(ServerEndpointFilePath());
            if (ServerEndpointOverride.TryParse(persisted, ServerEndpointOverride.ResolveBakedDefaultPort(), out host, out port))
            {
                _serverIp = host;
                _serverPort = port;
                _serverEndpointOverrideActive = true;
            }
        }

        private static string GetPolicyText(string url)
        {
            System.Net.HttpWebRequest req = (System.Net.HttpWebRequest)System.Net.WebRequest.Create(url);
            req.Method = "GET";
            req.Timeout = 5000;
            req.ReadWriteTimeout = 5000;
            req.KeepAlive = false;
            req.Proxy = null;
            using (System.Net.HttpWebResponse resp = (System.Net.HttpWebResponse)req.GetResponse())
            using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                return sr.ReadToEnd();
        }

        internal static bool RunHttpPolicyRound()
        {
            try
            {
                string url = CurrentServerUrlBase() + "/api/policy?deviceId=" +
                    Uri.EscapeDataString(Environment.MachineName) +
                    "&username=" + Uri.EscapeDataString(Environment.UserName);
                if (!string.IsNullOrEmpty(HttpPolicyUrlOverride)) url = HttpPolicyUrlOverride;
                string kv = HttpPolicyGetOverride == null ? GetPolicyText(url) : HttpPolicyGetOverride(url);
                if (string.IsNullOrEmpty(kv) || kv.IndexOf("=") < 0) return false;
                ApplyVerifiedPolicyText(kv);
                _lastHttpPolicyAt = DateTime.Now;
                return true;
            }
            catch (System.Net.WebException wex)
            {
                if (wex.Response == null) RevertServerEndpointToBaked();
                return false;
            }
            catch { return false; }
        }

        private static void HttpPolicyLoop()
        {
            while (!_httpPolicyLoopStop)
            {
                RunHttpPolicyRound();
                try { Thread.Sleep(10000); } catch { Thread.Sleep(10000); }
            }
        }

        /// <summary>
        /// v3.5 Task 13 (spec 10.2): 独立 HTTP 策略拉取通道的启动决策。Watch 模式返回
        /// false —— Service 独占策略网络, Guard 绝不自行拉取, 也不存在"HTTP 策略新鲜
        /// 120 秒优先于本地缓存"的语义; Legacy 模式保留 v2.26 旧行为。
        /// </summary>
        internal static bool HttpPolicyLoopShouldRun()
        {
            return _watchBundleMode != WatchV1BundleMode.Watch;
        }

        /// <summary>
        /// v3.5 Task 13: Main 的唯一 HTTP 策略拉取启动入口。Watch 模式不创建线程、
        /// 不发任何请求 (返回 false, HttpPolicyLoopStarts 不变); Legacy 模式启动后台
        /// 线程并计数。测试通过该入口断言两种模式的通道决策。
        /// </summary>
        internal static bool StartHttpPolicyLoop()
        {
            if (!HttpPolicyLoopShouldRun()) return false;
            Thread httpPolicy = new Thread(HttpPolicyLoop);
            httpPolicy.IsBackground = true;
            httpPolicy.Start();
            _httpPolicyLoopStarts++;
            return true;
        }

        // v2.25 工作集回收: Guard 的基线约 30MB (.NET + WinForms/Drawing 程序集),
        // 长时间运行后 GC 回收的页面仍留在工作集, 任务管理器显示偏高。定期归还给系统。
        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetProcessWorkingSetSize(IntPtr hProcess, IntPtr min, IntPtr max);
        private static DateTime _lastTrimG = DateTime.MinValue;

        private static void TrimWorkingSetIfLarge(long thresholdMb)
        {
            try
            {
                if ((DateTime.Now - _lastTrimG).TotalSeconds < 60) return;
                long ws;
                using (Process p = Process.GetCurrentProcess()) ws = p.WorkingSet64 / (1024 * 1024);
                if (ws < thresholdMb) return;
                SetProcessWorkingSetSize(GetCurrentProcess(), (IntPtr)(-1), (IntPtr)(-1));
                _lastTrimG = DateTime.Now;
            }
            catch { }
        }

        private static void PolicyWatchLoop()
        {
            // v3.5 Task 13 (Watch v1): Watch 模式走本地签名缓存消费循环 (事件提示 + 2 秒轮询,
            // spec 8.4), 绝不发网络请求; Legacy 模式保持 v2.16/v2.26 行为逐字节不变。
            if (_watchBundleMode == WatchV1BundleMode.Watch)
            {
                WatchCachePollLoop();
                return;
            }
            string lastText = null; // v2.16: HKLM 策略文本变化检测
            while (true)
            {
                try
                {
                    // v2.26: HTTP 有效策略新鲜时, 不让机器级 HKLM 覆盖用户/部门定向策略
                    if ((DateTime.Now - _lastHttpPolicyAt).TotalSeconds < 120)
                    {
                        TrimWorkingSetIfLarge(30);
                        Thread.Sleep(2000);
                        continue;
                    }
                    // v2.16: 注册表轮询 —— SYSTEM 服务每 30 秒更新 HKLM 策略, 此处 2 秒内感知
                    string text = ReadHklmPolicyText();
                    if (!string.IsNullOrEmpty(text) && text != lastText)
                    {
                        lastText = text;
                        if (IsPolicyTextTrusted(text))
                            ApplyVerifiedPolicyText(text);
                    }
                }
                catch { }
                TrimWorkingSetIfLarge(30);   // v2.25: 每 60 秒且占用偏高时归还工作集
                Thread.Sleep(2000);
            }
        }

        /// <summary>
        /// v3.5 Task 13 (spec 8.4): Watch 模式的本地签名缓存消费循环。等待本机提示事件
        /// (Global\NetGuardPolicyCacheChanged, 只读 SYNCHRONIZE 打开, 消费者绝不 reset),
        /// WaitOne 超时即 2 秒轮询兜底 —— 事件只是提示, 丢失事件由固定 2 秒轮询补齐,
        /// 绝不用网络请求补齐; 唤醒后重新读取完整缓存、验签并比较 cacheSeq (spec 8.4)。
        /// 事件尚不存在 (Service 未启动) 时每次循环重试打开, 期间靠 2 秒轮询工作。
        /// </summary>
        private static void WatchCachePollLoop()
        {
            WatchV1PolicyEvent hintEvent = null;
            while (true)
            {
                try
                {
                    if (hintEvent == null)
                    {
                        hintEvent = WatchV1PolicyEvent.TryOpenConsumerEvent(WatchEventName());
                    }
                    if (hintEvent != null)
                    {
                        hintEvent.WaitOne(WatchV1PolicyEvent.ConsumerPollIntervalMs);   // 提示等待, 2 秒超时兜底
                    }
                    else
                    {
                        Thread.Sleep(WatchV1PolicyEvent.ConsumerPollIntervalMs);
                    }
                    RunWatchPolicyTick();
                }
                catch { }
                TrimWorkingSetIfLarge(30);
            }
        }

        /// <summary>
        /// v3.5 Task 13 (spec 8.3/8.4): Watch 模式的一次本地消费。重新读取完整缓存并验签
        /// (绝不信任事件内容), 比较 cacheSeq; ready 应用 wire 的业务 KV,
        /// identity-pending/revoked 应用同一固定 SafeBaseline (上一用户内容绝不残留);
        /// 任何验签失败一律失败关闭 (保持最后已应用策略)。本地没有 v1 wire 时 (Service 侧
        /// 回滚到旧版), 沿用旧验签逻辑消费 legacy wire —— 依旧零网络请求。
        /// Task 14 (spec 8.3): 快照的明文 watch_username/watch_session_id 与本机规范化
        /// Environment.UserName+会话比较, 缺失或不匹配一律同一固定 SafeBaseline —— Service
        /// 停机也绝不能让 B 会话应用 A 的 ready KV; 匹配态翻转回来时同一 cacheSeq 重新消费。
        /// 返回 true 表示应用了新的本地缓存内容。internal: guard 测试逐 tick 驱动。
        /// </summary>
        internal static bool RunWatchPolicyTick()
        {
            if (_watchBundleMode != WatchV1BundleMode.Watch) return false;
            try
            {
                WatchV1CacheSnapshot snapshot = WatchCacheReader().ReadVerified();
                if (snapshot != null)
                {
                    bool identityMatches = WatchV1ConsumerIdentity.MatchesLocalIdentity(snapshot);
                    if (snapshot.CacheSeq == _watchAppliedCacheSeq
                        && identityMatches == _watchAppliedIdentityMatch)
                    {
                        if (snapshot.State == WatchV1CacheState.Ready && identityMatches)
                            return false;
                        string recomposed = ComposeStyleIfBaseline(WatchV1SafeBaseline.KvText);
                        if (recomposed == _lastAppliedStyleBaselineKv) return false;
                        ApplyPolicyKeyValueLines(recomposed.Replace("\r\n", "\n").Split('\n'));
                        _lastAppliedStyleBaselineKv = recomposed;
                        return true;
                    }
                    ApplyWatchSnapshot(snapshot, identityMatches);
                    _watchAppliedCacheSeq = snapshot.CacheSeq;
                    _watchAppliedIdentityMatch = identityMatches;
                    return true;
                }
                // 没有 v1 wire: 旧服务端的 legacy wire (或空) —— 旧验签消费路径, 依旧零网络
                string text = ReadPolicyCacheWire();
                if (string.IsNullOrEmpty(text) || text == _lastWatchLegacyText) return false;
                _lastWatchLegacyText = text;
                if (!IsPolicyTextTrusted(text)) return false;
                ApplyVerifiedPolicyText(text);
                return true;
            }
            catch
            {
                return false;   // 消费失败保持最后已应用策略 (失败关闭)
            }
        }

        /// <summary>
        /// v3.5 Task 13 (spec 8.3): 应用一条验签通过的快照。ready 且身份匹配应用完整业务 KV
        /// (截屏管控策略立即生效 —— 截屏钩子/剪贴板守护循环每轮读取 _screenshotPolicy);
        /// identity-pending/revoked 或身份不匹配应用同一固定 SafeBaseline —— wire 的 KV 块
        /// 本身即逐字节等于 SafeBaseline (Task 8 冻结契约), 这里仍显式从常量取, 永不信任
        /// pending/revoked 状态或他人会话下的 wire 业务内容。
        /// </summary>
        private static void ApplyWatchSnapshot(WatchV1CacheSnapshot snapshot, bool identityMatches)
        {
            bool ready = snapshot.State == WatchV1CacheState.Ready && identityMatches;
            string kv = ready ? snapshot.Kv : ComposeStyleIfBaseline(WatchV1SafeBaseline.KvText);
            _lastAppliedStyleBaselineKv = ready ? null : kv;
            ApplyPolicyKeyValueLines(kv.Replace("\r\n", "\n").Split('\n'));
        }

        // ════════════════════ 审计事件队列 (overlay 心跳后批量上传服务端) ════════════════════

        // v2.7c 修复 Win7 "未响应": 钩子回调线程只入队 (微秒级, 零磁盘 IO), 由
        // AuditFlushLoop 后台线程批量落盘。根因: Win7 低级键盘钩子回调超过
        // LowLevelHooksTimeout (默认 300ms) 即被系统判挂起 → 弹 "未响应"/静默摘钩,
        // 而 audit_queue.jsonl 与 Overlay 上传线程并发读写, File.AppendAllText
        // 一旦被占用即阻塞秒级 —— 原实现直接在钩子回调里写盘, 命中率极高。
        private static readonly object _auditLock = new object();
        private static Queue<string> _auditQueue = new Queue<string>();
        private static AutoResetEvent _auditSignal = new AutoResetEvent(false);

        // FIX C1 (GV-01): 审计分段文件协议 audit_queue.<ticks>.<seq>.jsonl
        //   单段 512KB, 最多 20 段 (约 10MB); 启动清理 >7 天/超量最旧段;
        //   旧文件 audit_queue.jsonl 视为最旧段, Guard 不再追加 (留给 Overlay 上传)。
        private const int AuditSegmentMaxBytes = 512 * 1024;
        private const int AuditMaxSegments = 20;
        private const int AuditSegmentMaxAgeDays = 7;
        private static readonly UTF8Encoding _auditUtf8NoBom = new UTF8Encoding(false); // UTF-8 无 BOM
        private static string _auditSegPath = "";
        private static long _auditSegBytes = 0;
        private static long _auditLastSegTicks = 0;
        private static int _auditLastSegSeq = 0;

        // FIX C12 (GV-01): 同类事件限速, 默认 60 条/分钟/type; 超出丢弃并每分钟最多补一条汇总。
        private const int AuditRatePerTypePerMinute = 60;
        private static readonly object _rateLock = new object();
        private static readonly Dictionary<string, int> _rateCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        private static DateTime _rateWindowStart = DateTime.MinValue;
        private static int _rateDropped = 0;
        private static DateTime _rateSummaryAt = DateTime.MinValue;

        // FIX C12 (GV-02): 高频失败日志限流 (同 key 10 分钟最多一条), 避免日志自身放大 IO
        private static readonly object _throttleLogLock = new object();
        private static readonly Dictionary<string, DateTime> _throttleLogAt = new Dictionary<string, DateTime>(StringComparer.Ordinal);

        private static bool IsAuditRateExempt(string type)
        {
            // capture_tool_* 走 C12 出现/消失沿, 本身已极少, 不受 type 限速影响
            return type == "capture_tool_detected" || type == "capture_tool_terminated";
        }

        // FIX C12: 统一入队入口 (AuditEvent 限速后 / OnShotStored 直入共用)
        private static void EnqueueAuditJson(string json)
        {
            try
            {
                lock (_auditLock)
                {
                    _auditQueue.Enqueue(json);
                    if (_auditQueue.Count > 2000) _auditQueue.Dequeue(); // 队列上限保护, 极端场景丢旧保新
                }
                try { _auditSignal.Set(); } catch { }
            }
            catch { }
        }

        private static string BuildAuditJson(string type, string detail)
        {
            return "{\"deviceId\":\"" + JsonEsc(Environment.MachineName) +
                   "\",\"username\":\"" + JsonEsc(Environment.UserName) +
                   "\",\"type\":\"" + JsonEsc(type) +
                   "\",\"detail\":\"" + JsonEsc(detail) +
                   "\",\"policy\":\"" + JsonEsc(_screenshotPolicy) +
                   "\",\"policyRev\":" + _policyRev +
                   ",\"time\":\"" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") +
                   "\",\"ts\":" + ToUnixMs(DateTime.Now) + "}";
        }

        private static void AuditEvent(string type, string detail)
        {
            try
            {
                string t = type == null ? "" : type;
                if (!IsAuditRateExempt(t))
                {
                    bool allow = true;
                    int dropped = 0;
                    bool summaryDue = false;
                    lock (_rateLock)
                    {
                        DateTime now = DateTime.Now;
                        if ((now - _rateWindowStart).TotalSeconds >= 60)
                        {
                            _rateCounts.Clear();      // 每分钟重置各 type 计数窗口
                            _rateWindowStart = now;
                        }
                        int count = 0;
                        _rateCounts.TryGetValue(t, out count);
                        if (count < AuditRatePerTypePerMinute)
                        {
                            _rateCounts[t] = count + 1;
                        }
                        else
                        {
                            allow = false;
                            _rateDropped++;
                        }
                        // 每分钟最多补一条汇总 (含本窗口丢弃数)
                        if (_rateDropped > 0 && (now - _rateSummaryAt).TotalSeconds >= 60)
                        {
                            dropped = _rateDropped;
                            _rateDropped = 0;
                            _rateSummaryAt = now;
                            summaryDue = true;
                        }
                    }
                    if (summaryDue)
                    {
                        EnqueueAuditJson(BuildAuditJson("audit_rate_limited",
                            "audit events rate-limited, dropped=" + dropped.ToString() + " in last window"));
                    }
                    if (!allow) return;
                }
                EnqueueAuditJson(BuildAuditJson(t, detail));
            }
            catch { }
        }

        // v2.18: ScreenVault 存证结果回调 —— 服务端只收元数据 (shotId/路径/
        // 字节数/sha256), 图像本体留在终端密文文件里, 溯源时按 shotId 取证解密。
        private static void OnShotStored(string shotId, string relPath, long sizeBytes,
                                         string sha256Hex, string source, Exception error)
        {
            try
            {
                if (error != null)
                {
                    AuditEvent("shot_archive_failed", "Vault encrypt/write failed: " + error.Message);
                    return;
                }
                if (string.IsNullOrEmpty(shotId)) return; // 30 秒内同图去重, 不重复上报
                // detail 里带上 shotId/路径/sha256, 控制台详情列与搜索框可直接按 ID 溯源
                string detail = "Screenshot encrypted to local vault shotId=" + shotId +
                                " path=" + relPath + " size=" + sizeBytes + "B sha256=" + sha256Hex +
                                (source.Length > 0 ? " source=" + source : "");
                string json = "{\"deviceId\":\"" + JsonEsc(Environment.MachineName) +
                              "\",\"username\":\"" + JsonEsc(Environment.UserName) +
                              "\",\"type\":\"shot_archived\"" +
                              ",\"detail\":\"" + JsonEsc(detail) +
                              "\",\"policy\":\"" + JsonEsc(_screenshotPolicy) +
                              "\",\"policyRev\":" + _policyRev +
                              ",\"time\":\"" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") +
                              "\",\"ts\":" + ToUnixMs(DateTime.Now) +
                              ",\"shotId\":\"" + JsonEsc(shotId) +
                              "\",\"shotPath\":\"" + JsonEsc(relPath) +
                              "\",\"shotBytes\":" + sizeBytes +
                              ",\"shotSha256\":\"" + JsonEsc(sha256Hex) + "\"}";
                EnqueueAuditJson(json);
            }
            catch { }
        }

        private static string AuditPath(string name)
        {
            // v2.16k: 审计文件写入 audit 子目录 (install.cmd 已 icacls 授权
            // Users 可写), 主目录保持管理员只读防止 exe 被替换; 创建失败时
            // 退回 _appDir 由调用处 catch 兜底。
            try
            {
                string dir = Path.Combine(_appDir, "audit");
                if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
                return Path.Combine(dir, name);
            }
            catch { return Path.Combine(_appDir, name); }
        }

        // FIX C12 (GV-02): 审计目录路径 —— 每次写盘前重算, 目录被普通用户删除后可重建
        private static string AuditDirPath()
        {
            string dir = Path.Combine(_appDir, "audit");
            if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
            return dir;
        }

        // FIX C1: 审计分段运维日志 (丢弃最旧段/兜底写入) 落 guard_error.log, 现场可据此判断审计链路状态
        private static void AuditLogLine(string line)
        {
            try
            {
                File.AppendAllText(AuditPath("guard_error.log"),
                    "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] " + line + "\r\n", Encoding.UTF8);
            }
            catch { }
        }

        // FIX C12: 高频失败日志限流, 同一 key 10 分钟最多一条
        private static void LogThrottled(string key, string line)
        {
            try
            {
                lock (_throttleLogLock)
                {
                    DateTime last;
                    if (_throttleLogAt.TryGetValue(key, out last) && (DateTime.Now - last).TotalMinutes < 10) return;
                    _throttleLogAt[key] = DateTime.Now;
                }
                AuditLogLine(line);
            }
            catch { }
        }

        // FIX C1: 文件名必须严格为 audit_queue.<ticks>.<seq>.jsonl; 旧 audit_queue.jsonl 不算段
        private static bool IsAuditSegmentName(string fileName)
        {
            try
            {
                if (string.IsNullOrEmpty(fileName)) return false;
                if (!fileName.StartsWith("audit_queue.", StringComparison.OrdinalIgnoreCase)) return false;
                if (!fileName.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase)) return false;
                int start = "audit_queue.".Length;
                int len = fileName.Length - start - ".jsonl".Length;
                if (len <= 0) return false;
                string[] parts = fileName.Substring(start, len).Split('.');
                if (parts.Length != 2) return false;
                long ticks;
                int seq;
                if (!long.TryParse(parts[0], out ticks) || ticks <= 0) return false;
                if (!int.TryParse(parts[1], out seq) || seq <= 0) return false;
                return true;
            }
            catch { return false; }
        }

        // FIX C1: ticks 定宽, 文件名序即时间序 (段枚举结果不含 legacy 文件)
        private static string[] GetAuditSegmentsSorted()
        {
            try
            {
                string[] files = Directory.GetFiles(AuditDirPath(), "audit_queue.*.jsonl");
                List<string> list = new List<string>();
                for (int i = 0; i < files.Length; i++)
                {
                    if (IsAuditSegmentName(Path.GetFileName(files[i]))) list.Add(files[i]);
                }
                list.Sort(StringComparer.OrdinalIgnoreCase);
                return list.ToArray();
            }
            catch { return new string[0]; }
        }

        // FIX C1: 启动清理 —— 删除 >7 天或总量 >10MB 的最旧段, 每删一段写一条运维日志
        private static void CleanupAuditSegmentsAtStartup()
        {
            try
            {
                string[] segs = GetAuditSegmentsSorted();
                if (segs.Length == 0) return;
                DateTime cutoff = DateTime.Now.AddDays(-AuditSegmentMaxAgeDays);
                List<string> keep = new List<string>();
                long total = 0;
                for (int i = 0; i < segs.Length; i++)
                {
                    long len = 0;
                    DateTime wt = DateTime.MinValue;
                    try { FileInfo fi = new FileInfo(segs[i]); len = fi.Length; wt = fi.LastWriteTime; } catch { }
                    if (wt != DateTime.MinValue && wt < cutoff)
                    {
                        try { File.Delete(segs[i]); } catch { }
                        AuditLogLine("[Audit] dropped oldest segment (expired)");
                        continue;
                    }
                    keep.Add(segs[i]);
                    total += len;
                }
                long maxTotal = (long)AuditMaxSegments * AuditSegmentMaxBytes;
                while (keep.Count > 0 && (keep.Count > AuditMaxSegments || total > maxTotal))
                {
                    try { total -= new FileInfo(keep[0]).Length; } catch { }
                    try { File.Delete(keep[0]); } catch { }
                    keep.RemoveAt(0);
                    AuditLogLine("[Audit] dropped oldest segment");
                }
            }
            catch { }
        }

        // FIX C1: 运行期段数上限 (约 10MB), 超限删最旧
        private static void EnforceAuditSegmentLimit()
        {
            try
            {
                string[] segs = GetAuditSegmentsSorted();
                for (int i = 0; i < segs.Length - AuditMaxSegments; i++)
                {
                    try { File.Delete(segs[i]); } catch { }
                    AuditLogLine("[Audit] dropped oldest segment");
                }
            }
            catch { }
        }

        // FIX C1: 新开一段 (ticks 取当前时钟; 同一 ticks 内 seq 递增, 从 001 起)
        private static void OpenAuditSegment()
        {
            long ticks = DateTime.Now.Ticks;
            int seq = 1;
            if (ticks == _auditLastSegTicks) seq = _auditLastSegSeq + 1;
            string name = "audit_queue." + ticks.ToString() + "." + seq.ToString("000") + ".jsonl";
            _auditSegPath = Path.Combine(AuditDirPath(), name);
            _auditSegBytes = 0;
            _auditLastSegTicks = ticks;
            _auditLastSegSeq = seq;
            EnforceAuditSegmentLimit();
        }

        private static void EnsureAuditSegment(long addBytes)
        {
            if (_auditSegPath.Length == 0 || _auditSegBytes + addBytes > AuditSegmentMaxBytes)
                OpenAuditSegment();
        }

        private static void AppendAuditChunk(string text, long bytes)
        {
            EnsureAuditSegment(bytes);
            File.AppendAllText(_auditSegPath, text, _auditUtf8NoBom);  // UTF-8 无 BOM
            _auditSegBytes += bytes;
        }

        // FIX C1: 单段最多 512KB, 超限切段; 每行以 \r\n 结尾
        private static void WriteAuditBatch(string[] batch)
        {
            StringBuilder buf = new StringBuilder();
            long bufBytes = 0;
            for (int i = 0; i < batch.Length; i++)
            {
                string line = batch[i] == null ? "" : batch[i];
                long lineBytes = _auditUtf8NoBom.GetByteCount(line) + 2;   // + \r\n
                if (bufBytes > 0 && _auditSegBytes + bufBytes + lineBytes > AuditSegmentMaxBytes)
                {
                    AppendAuditChunk(buf.ToString(), bufBytes);
                    buf.Length = 0;
                    bufBytes = 0;
                }
                buf.Append(line);
                buf.Append("\r\n");
                bufBytes += lineBytes;
                if (_auditSegBytes + bufBytes >= AuditSegmentMaxBytes)
                {
                    AppendAuditChunk(buf.ToString(), bufBytes);
                    buf.Length = 0;
                    bufBytes = 0;
                }
            }
            if (bufBytes > 0) AppendAuditChunk(buf.ToString(), bufBytes);
        }

        // v2.7c: 独立审计落盘线程 —— 批量取出整段事件后按 C1 分段写入;
        // FIX C1/C12: 路径每次重算 + 目录被删重建一次 + 仍失败写 %TEMP% 兜底 (限流日志);
        //             两边都失败才把事件放回队列稍后重试, 不丢事件。
        private static void AuditFlushLoop()
        {
            try { CleanupAuditSegmentsAtStartup(); } catch { }
            while (true)
            {
                string[] batch = null;
                try
                {
                    try { _auditSignal.WaitOne(3000); } catch { }
                    lock (_auditLock)
                    {
                        if (_auditQueue.Count > 0)
                        {
                            batch = _auditQueue.ToArray();
                            _auditQueue.Clear();
                        }
                    }
                }
                catch (Exception ex)
                {
                    LogThrottled("audit-dequeue", "audit-dequeue: " + ex.Message);
                }
                if (batch == null) continue;

                bool written = false;
                try
                {
                    AuditDirPath();                 // FIX C12: 每次写盘前重算并尝试建目录
                    WriteAuditBatch(batch);
                    written = true;
                }
                catch
                {
                    // 目录被删/权限异常: 强制重建后重试一次 (极端情况下可能重复写入部分事件, 服务端允许重复)
                    try
                    {
                        try { Directory.CreateDirectory(Path.Combine(_appDir, "audit")); } catch { }
                        _auditSegPath = "";         // 重新开段
                        _auditSegBytes = 0;
                        WriteAuditBatch(batch);
                        written = true;
                        LogThrottled("audit-dir-repaired", "audit write failed once, audit dir recreated and retried");
                    }
                    catch { }
                }
                if (written) continue;

                // FIX C12: 仍失败 -> %TEMP% 兜底追加, 保证审计事件不静默丢失
                bool fallback = false;
                try
                {
                    File.AppendAllText(Path.Combine(Path.GetTempPath(), "NetGuard_audit_fallback.jsonl"),
                        string.Join("\r\n", batch) + "\r\n", _auditUtf8NoBom);
                    fallback = true;
                }
                catch { }
                if (fallback)
                {
                    LogThrottled("audit-fallback", "audit write failed, events appended to %TEMP%\\NetGuard_audit_fallback.jsonl");
                    continue;
                }
                try { System.Threading.Thread.Sleep(800); } catch { } // 文件被 Overlay/杀软占用: 稍候重试
                lock (_auditLock)
                {
                    // v3.0.2: 逆序遍历 + Enqueue 会让最旧事件最后出队 (时间戳倒序落盘)。
                    // 先逆序收集, 再按原顺序入队, 保证重排队后仍是最旧在前。
                    for (int i = batch.Length - 1; i >= 0; i--) _auditQueue.Enqueue(batch[i]);
                    for (int i = 0; i < batch.Length - 1; i++) _auditQueue.Enqueue(_auditQueue.Dequeue());
                }
                LogThrottled("audit-requeue", "audit write and %TEMP% fallback both failed, events requeued");
            }
        }

        // ════════════════════ FIX-B 2.1: 客户端自检 / 错误日志上报 ════════════════════
        // 集成在 Guard 进程内 (不新增进程): 每 60 秒增量 tail 6 类日志 -> 去重/限长 ->
        // 本地队列 (200 条/256KB) -> POST /api/client/errors (body ≤256KB/≤100 条) + 健康信息。
        // 线程 BelowNormal 且全部异常就地吞掉, 不阻塞钩子/看门狗/剪贴板线程。

        private const string ClientErrorReportPath = "/api/client/errors";
        private const int SelfCheckIntervalMs = 60 * 1000;
        private const int HealthReportIntervalMinutes = 5;
        private const int ErrorTailMaxBytesPerFile = 64 * 1024;
        private const int ErrorTailMaxLinesPerFile = 30;
        private const int ErrorMessageMaxChars = 1000;
        private const int ErrorDedupeMaxEntries = 2000;
        private const int ErrorDedupeHours = 24;
        private const int ErrorQueueMaxItems = 200;
        private const int ErrorQueueMaxBytes = 256 * 1024;
        private const int ErrorUploadMaxItems = 100;
        private const int ErrorUploadMaxBodyBytes = 256 * 1024;
        private const int ReportBackoffMinSec = 30;
        private const int ReportBackoffMaxSec = 600;
        private const string AgentVersionText = "3.0";

        private static readonly DateTime _guardStartedAt = DateTime.Now;
        // 去重: MD5(source|level|message 前200字符) -> 最近上报时刻, 24 小时内不重复; 上限 2000, 超限清一半
        private static readonly Dictionary<string, DateTime> _errorDedupe = new Dictionary<string, DateTime>(StringComparer.Ordinal);
        // 本地待发队列 (内存镜像 + 落盘 error_report_queue.jsonl, 上限 200 条/256KB)
        private static readonly List<string> _reportQueue = new List<string>();
        private static bool _reportQueueLoaded = false;
        private static int _reportBackoffSec = ReportBackoffMinSec;
        private static DateTime _nextReportAttemptAt = DateTime.MinValue;
        private static DateTime _lastHealthSentAt = DateTime.MinValue;

        // 5 个 audit 目录下的日志 (第 6 类 %ProgramData%\NetGuard\service_log.txt 单独处理)
        private static readonly string[] SelfCheckAuditLogNames = new string[]
        {
            "guard_error.log", "overlay_error.log", "client_error.log", "overlay_wda.log", "service_error.log"
        };

        private static void SelfCheckReportLoop()
        {
            while (true)
            {
                try { RunSelfCheckCycle(); }
                catch (Exception ex) { LogReportLine("selfcheck cycle exception: " + ex.Message); }
                try { Thread.Sleep(SelfCheckIntervalMs); } catch { Thread.Sleep(SelfCheckIntervalMs); }
            }
        }

        private static void RunSelfCheckCycle()
        {
            EnsureReportQueueLoaded();

            List<string> newItems = new List<string>();
            try { CollectSelfCheckErrors(newItems); }
            catch (Exception ex) { LogReportLine("collect failed: " + ex.Message); }

            if (newItems.Count > 0)
            {
                for (int i = 0; i < newItems.Count; i++) _reportQueue.Add(newItems[i]);
                EnforceReportQueueLimits();
                SaveReportQueue();
            }

            DateTime now = DateTime.Now;
            bool healthDue = (now - _lastHealthSentAt).TotalMinutes >= HealthReportIntervalMinutes;
            if (now < _nextReportAttemptAt) return;                 // 失败退避中: 只采集入队, 不发
            if (_reportQueue.Count == 0 && !healthDue) return;      // 无错误且健康未到期: 不发

            // 单批 ≤100 条; 预留 envelope/health 空间后按 UTF-8 字节数装箱
            List<string> batch = new List<string>();
            long batchBytes = 0;
            long bodyBudget = ErrorUploadMaxBodyBytes - 8 * 1024;
            for (int i = 0; i < _reportQueue.Count; i++)
            {
                if (batch.Count >= ErrorUploadMaxItems) break;
                string item = _reportQueue[i];
                long itemBytes = _auditUtf8NoBom.GetByteCount(item) + 1;
                if (batchBytes + itemBytes > bodyBudget) break;
                batch.Add(item);
                batchBytes += itemBytes;
            }

            string body = null;
            while (true)
            {
                body = BuildClientErrorBody(batch);
                if (body != null) break;
                if (batch.Count == 0) break;
                batch.RemoveAt(batch.Count - 1);   // body 超限则逐条回退, 保证 <256KB
            }
            if (string.IsNullOrEmpty(body)) return;

            string err;
            int httpCode;
            bool ok = TryPostClientErrors(body, out httpCode, out err);
            if (ok)
            {
                if (batch.Count > 0)
                {
                    _reportQueue.RemoveRange(0, batch.Count);
                    SaveReportQueue();
                }
                _lastHealthSentAt = now;         // 健康信息每次上报都带, 成功即刷新到期时间
                _reportBackoffSec = ReportBackoffMinSec;
                _nextReportAttemptAt = DateTime.MinValue;
            }
            else
            {
                // 失败: 保留队列, 指数退避 30s→600s; 日志带 [Report] 标记, 采集时过滤避免递归上报
                int waitSec = _reportBackoffSec;
                _nextReportAttemptAt = now.AddSeconds(waitSec);
                if (_reportBackoffSec < ReportBackoffMaxSec)
                    _reportBackoffSec = Math.Min(_reportBackoffSec * 2, ReportBackoffMaxSec);
                LogReportLine("POST " + ClientErrorReportPath + " failed (http=" + httpCode.ToString() +
                    "): " + (err == null ? "" : err) + ", retry in " + waitSec.ToString() + "s");
            }
        }

        // FIX-B 2.1: reporter 自身日志统一带 [Report] 前缀; 采集 guard_error.log 时过滤该标记, 防止递归上报
        private static void LogReportLine(string message)
        {
            try
            {
                string msg = message == null ? "" : message;
                string key = "report:" + (msg.Length > 40 ? msg.Substring(0, 40) : msg);
                LogThrottled(key, "[Report] " + msg);
            }
            catch { }
        }

        private static void CollectSelfCheckErrors(List<string> newItems)
        {
            Dictionary<string, long> offsets;
            Dictionary<string, long> writeTicks;
            LoadReportState(out offsets, out writeTicks);
            bool stateChanged = false;

            for (int i = 0; i < SelfCheckAuditLogNames.Length; i++)
            {
                string key = SelfCheckAuditLogNames[i];
                string path = "";
                try { path = AuditPath(key); } catch { continue; }
                CollectOneLogFile(key, path, false, offsets, writeTicks, newItems, ref stateChanged);
            }

            // 第 6 类: SYSTEM 服务日志, 只采集含错误关键字的行 (读取失败静默跳过)
            // v2.28: 服务日志已随安装目录下沉到 <安装目录>\data\logs; 旧 C: 路径仅作升级兼容。
            try
            {
                string svcLog = "";
                try { svcLog = Path.Combine(NgStorage.LogDir(), "service_log.txt"); } catch { }
                if (string.IsNullOrEmpty(svcLog) || !File.Exists(svcLog))
                {
                    string baseDir = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                    if (!string.IsNullOrEmpty(baseDir))
                        svcLog = Path.Combine(Path.Combine(baseDir, "NetGuard"), "service_log.txt");
                }
                CollectOneLogFile("service_log.txt", svcLog, true,
                    offsets, writeTicks, newItems, ref stateChanged);
            }
            catch { }

            if (stateChanged) SaveReportState(offsets, writeTicks);
        }

        private static void CollectOneLogFile(string key, string path, bool onlyErrorKeywords,
            Dictionary<string, long> offsets, Dictionary<string, long> writeTicks,
            List<string> newItems, ref bool stateChanged)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
                FileInfo fi = new FileInfo(path);
                long length = fi.Length;
                long lastWrite = fi.LastWriteTime.Ticks;
                long prevOffset = 0;
                long prevTicks = 0;
                offsets.TryGetValue(key, out prevOffset);
                writeTicks.TryGetValue(key, out prevTicks);
                bool hasState = (prevOffset > 0 || prevTicks > 0);
                long offset = prevOffset;
                if (!hasState)
                {
                    // FIX-B 2.1 (Lead 集成调整): 首次采集 (无状态文件, 例如升级首启/审计目录被清)
                    // 直接从文件尾部开始, 跳过历史内容 —— 5000 台升级日若回放各自历史错误,
                    // 会形成一次数十 MB 的上报洪峰并冲掉控制台最近错误视图。升级后新产生的
                    // 错误仍会被精确增量采集。
                    offset = length;
                }
                if (offset < 0 || length < offset || (prevTicks > 0 && lastWrite < prevTicks))
                    offset = 0;                                  // 文件变短 / 轮转 / 时间回退: 从头读

                if (length > offset)
                {
                    int toRead = (int)Math.Min(length - offset, (long)ErrorTailMaxBytesPerFile);
                    byte[] buf = new byte[toRead];
                    int n = 0;
                    using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    {
                        fs.Seek(offset, SeekOrigin.Begin);
                        while (n < toRead)
                        {
                            int r = fs.Read(buf, n, toRead - n);
                            if (r <= 0) break;
                            n += r;
                        }
                    }
                    if (n > 0)
                    {
                        // 首次从尾部开始时可能落在半行中间: 跳过第一条残行, 避免上报碎片
                        int startPos = 0;
                        if (!hasState && offset > 0)
                        {
                            int firstNl = -1;
                            for (int k = 0; k < n; k++)
                            {
                                if (buf[k] == (byte)'\n') { firstNl = k; break; }
                            }
                            startPos = firstNl >= 0 ? firstNl + 1 : n;
                        }
                        if (startPos < n)
                        {
                            int lastNlByte = -1;
                            for (int k = n - 1; k >= startPos; k--)
                            {
                                if (buf[k] == (byte)'\n') { lastNlByte = k; break; }
                            }
                            string completeText = null;
                            long consumedBytes = 0;
                            if (lastNlByte >= startPos)
                            {
                                completeText = Encoding.UTF8.GetString(buf, startPos, lastNlByte - startPos);
                                consumedBytes = lastNlByte + 1;
                            }
                            else if ((length - offset) <= ErrorTailMaxBytesPerFile)
                            {
                                completeText = Encoding.UTF8.GetString(buf, startPos, n - startPos); // 已到文件尾且无换行
                                consumedBytes = n;
                            }
                            // else: 64KB 内无换行, 保留给下一轮 (不丢日志)
                            if (completeText != null)
                            {
                                string[] lines = completeText.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
                                List<string> picked = new List<string>();
                                for (int i = 0; i < lines.Length; i++)
                                {
                                    string line = lines[i] == null ? "" : lines[i].Trim();
                                    if (line.Length == 0) continue;
                                    if (onlyErrorKeywords && !LineHasErrorKeyword(line)) continue;
                                    if (key == "guard_error.log" &&
                                        line.IndexOf("[Report]", StringComparison.OrdinalIgnoreCase) >= 0) continue; // 自身报错不采集
                                    picked.Add(line);
                                }
                                if (picked.Count > ErrorTailMaxLinesPerFile)
                                    picked.RemoveRange(0, picked.Count - ErrorTailMaxLinesPerFile);
                                for (int i = 0; i < picked.Count; i++)
                                {
                                    string item = BuildClientErrorItem(key, picked[i]);
                                    if (item != null) newItems.Add(item);
                                }
                                offset += consumedBytes;
                            }
                        }
                    }
                }
                offsets[key] = offset;
                writeTicks[key] = lastWrite;
                if (offset != prevOffset || lastWrite != prevTicks) stateChanged = true;
            }
            catch { }
        }

        private static bool LineHasErrorKeyword(string line)
        {
            try
            {
                if (string.IsNullOrEmpty(line)) return false;
                if (IsSuccessfulFetchUploadLog(line)) return false;
                string u = line.ToUpperInvariant();
                if (u.IndexOf("FAIL") >= 0) return true;
                if (u.IndexOf("ERROR") >= 0) return true;
                if (u.IndexOf("EXCEPTION") >= 0) return true;
                if (u.IndexOf("CRITICAL") >= 0) return true;
                if (line.IndexOf("异常") >= 0) return true;
                if (line.IndexOf("失败") >= 0) return true;
                return false;
            }
            catch { return false; }
        }

        private static string ClassifyErrorLevel(string line)
        {
            try
            {
                if (IsSuccessfulFetchUploadLog(line)) return "INFO";
                string u = line == null ? "" : line.ToUpperInvariant();
                if (u.IndexOf("ERROR") >= 0 || u.IndexOf("EXCEPTION") >= 0 || u.IndexOf("FATAL") >= 0 ||
                    u.IndexOf("CRITICAL") >= 0 || u.IndexOf("FAIL") >= 0 ||
                    (line != null && (line.IndexOf("异常") >= 0 || line.IndexOf("失败") >= 0)))
                    return "ERROR";
                if (u.IndexOf("WARN") >= 0 || (line != null && line.IndexOf("警告") >= 0)) return "WARN";
                return "INFO";
            }
            catch { return "INFO"; }
        }

        private static bool IsSuccessfulFetchUploadLog(string line)
        {
            if (string.IsNullOrEmpty(line) || line.IndexOf("[Fetch] uploaded ", StringComparison.OrdinalIgnoreCase) < 0)
                return false;
            int said = line.IndexOf("server said:", StringComparison.OrdinalIgnoreCase);
            if (said < 0) return false;
            string response = line.Substring(said + "server said:".Length);
            return response.IndexOf("\"success\":true", StringComparison.OrdinalIgnoreCase) >= 0 &&
                   response.IndexOf("\"success\":false", StringComparison.OrdinalIgnoreCase) < 0;
        }

        // FIX-B 2.1: 日志文本清洗 —— 控制字符(含 \t/0x00)替换为空格, 避免破坏上报 JSON
        private static string SanitizeLogText(string text)
        {
            try
            {
                if (string.IsNullOrEmpty(text)) return "";
                StringBuilder sb = new StringBuilder(text.Length);
                for (int i = 0; i < text.Length; i++)
                {
                    char c = text[i];
                    if (c < 32 || c == 127) sb.Append(' ');
                    else sb.Append(c);
                }
                return sb.ToString().Trim();
            }
            catch { return ""; }
        }

        private static string BuildClientErrorItem(string source, string message)
        {
            try
            {
                string msg = message == null ? "" : message;
                if (msg.Length > ErrorMessageMaxChars) msg = msg.Substring(0, ErrorMessageMaxChars);
                msg = SanitizeLogText(msg);     // 去掉日志里可能出现的控制字符, 保证 JSON 合法
                string level = ClassifyErrorLevel(msg);
                string hash = ComputeErrorHash(source, level, msg);
                if (IsErrorDuplicate(hash)) return null;
                RememberError(hash);
                DateTime now = DateTime.Now;
                return "{\"source\":\"" + JsonEsc(source) +
                       "\",\"level\":\"" + JsonEsc(level) +
                       "\",\"message\":\"" + JsonEsc(msg) +
                       "\",\"time\":\"" + now.ToString("yyyy-MM-dd HH:mm:ss") +
                       "\",\"ts\":" + ToUnixMs(now) + "}";
            }
            catch { return null; }
        }

        // FIX-B 2.1: 去重键 = MD5(source|level|message 前200字符)
        private static string ComputeErrorHash(string source, string level, string message)
        {
            try
            {
                string head = message == null ? "" : message;
                if (head.Length > 200) head = head.Substring(0, 200);
                byte[] data = Encoding.UTF8.GetBytes((source == null ? "" : source) + "|" +
                                                     (level == null ? "" : level) + "|" + head);
                byte[] code;
                using (System.Security.Cryptography.MD5 md5 = System.Security.Cryptography.MD5.Create())
                    code = md5.ComputeHash(data);
                StringBuilder sb = new StringBuilder(code.Length * 2);
                for (int i = 0; i < code.Length; i++) sb.Append(code[i].ToString("x2"));
                return sb.ToString();
            }
            catch { return ""; }
        }

        private static bool IsErrorDuplicate(string hash)
        {
            try
            {
                if (string.IsNullOrEmpty(hash)) return false;
                DateTime seenAt;
                if (_errorDedupe.TryGetValue(hash, out seenAt))
                {
                    if ((DateTime.Now - seenAt).TotalHours < ErrorDedupeHours) return true;
                    _errorDedupe.Remove(hash);
                }
                return false;
            }
            catch { return false; }
        }

        private static void RememberError(string hash)
        {
            try
            {
                if (string.IsNullOrEmpty(hash)) return;
                _errorDedupe[hash] = DateTime.Now;
                if (_errorDedupe.Count > ErrorDedupeMaxEntries)
                {
                    // 超限清一半: 按最近上报时刻删最旧的
                    List<string> keys = new List<string>(_errorDedupe.Keys);
                    keys.Sort(delegate(string a, string b)
                    {
                        return _errorDedupe[a].CompareTo(_errorDedupe[b]);
                    });
                    int remove = keys.Count / 2;
                    for (int i = 0; i < remove; i++) _errorDedupe.Remove(keys[i]);
                }
            }
            catch { }
        }

        private static string ReportQueuePath()
        {
            try { return AuditPath("error_report_queue.jsonl"); }
            catch { return Path.Combine(_appDir, "error_report_queue.jsonl"); }
        }

        private static string ReportStatePath()
        {
            try { return AuditPath("error_report_state.txt"); }
            catch { return Path.Combine(_appDir, "error_report_state.txt"); }
        }

        private static void EnsureReportQueueLoaded()
        {
            if (_reportQueueLoaded) return;
            _reportQueueLoaded = true;
            try
            {
                string path = ReportQueuePath();
                if (!File.Exists(path)) return;
                byte[] buf = null;
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    long len = fs.Length;
                    int take = (int)Math.Min(len, (long)(ErrorQueueMaxBytes * 2));
                    if (take <= 0) return;
                    fs.Seek(len - take, SeekOrigin.Begin);
                    buf = new byte[take];
                    int n = 0;
                    while (n < take)
                    {
                        int r = fs.Read(buf, n, take - n);
                        if (r <= 0) break;
                        n += r;
                    }
                    if (n < take)
                    {
                        byte[] small = new byte[n];
                        Array.Copy(buf, small, n);
                        buf = small;
                    }
                }
                string text = Encoding.UTF8.GetString(buf);
                string[] lines = text.Replace("\r\n", "\n").Split('\n');
                for (int i = 0; i < lines.Length; i++)
                {
                    string line = lines[i] == null ? "" : lines[i].Trim();
                    if (line.Length < 2) continue;
                    if (line[0] != '{' || line[line.Length - 1] != '}') continue; // 丢弃被截断的残行
                    _reportQueue.Add(line);
                }
                EnforceReportQueueLimits();
            }
            catch { }
        }

        private static void EnforceReportQueueLimits()
        {
            try
            {
                while (_reportQueue.Count > ErrorQueueMaxItems) _reportQueue.RemoveAt(0);
                long total = 0;
                for (int i = 0; i < _reportQueue.Count; i++)
                    total += _auditUtf8NoBom.GetByteCount(_reportQueue[i]) + 2;
                while (_reportQueue.Count > 0 && total > ErrorQueueMaxBytes)
                {
                    total -= _auditUtf8NoBom.GetByteCount(_reportQueue[0]) + 2;
                    _reportQueue.RemoveAt(0);
                }
            }
            catch { }
        }

        private static void SaveReportQueue()
        {
            try
            {
                string path = ReportQueuePath();
                if (_reportQueue.Count == 0)
                {
                    try { if (File.Exists(path)) File.Delete(path); } catch { }
                    return;
                }
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < _reportQueue.Count; i++)
                {
                    sb.Append(_reportQueue[i]);
                    sb.Append("\r\n");
                }
                File.WriteAllText(path, sb.ToString(), _auditUtf8NoBom);
            }
            catch { }
        }

        private static void LoadReportState(out Dictionary<string, long> offsets,
                                           out Dictionary<string, long> writeTicks)
        {
            offsets = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            writeTicks = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            try
            {
                string path = ReportStatePath();
                if (!File.Exists(path)) return;
                string[] lines = File.ReadAllLines(path, Encoding.UTF8);
                for (int i = 0; i < lines.Length; i++)
                {
                    string l = lines[i] == null ? "" : lines[i].Trim();
                    if (l.Length == 0) continue;
                    string[] parts = l.Split('|');
                    if (parts.Length != 3) continue;
                    long off;
                    long ticks;
                    if (!long.TryParse(parts[1], out off) || off < 0) continue;
                    if (!long.TryParse(parts[2], out ticks) || ticks < 0) continue;
                    offsets[parts[0]] = off;
                    writeTicks[parts[0]] = ticks;
                }
            }
            catch { }
        }

        private static void SaveReportState(Dictionary<string, long> offsets,
                                            Dictionary<string, long> writeTicks)
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                foreach (KeyValuePair<string, long> kv in offsets)
                {
                    long ticks = 0;
                    writeTicks.TryGetValue(kv.Key, out ticks);
                    sb.Append(kv.Key);
                    sb.Append('|');
                    sb.Append(kv.Value.ToString());
                    sb.Append('|');
                    sb.Append(ticks.ToString());
                    sb.Append("\r\n");
                }
                File.WriteAllText(ReportStatePath(), sb.ToString(), _auditUtf8NoBom);
            }
            catch { }
        }

        private static string BuildClientErrorBody(List<string> batch)
        {
            try
            {
                StringBuilder errs = new StringBuilder();
                for (int i = 0; i < batch.Count; i++)
                {
                    if (i > 0) errs.Append(',');
                    errs.Append(batch[i]);
                }
                string body = "{\"deviceId\":\"" + JsonEsc(Environment.MachineName) +
                              "\",\"hostname\":\"" + JsonEsc(Environment.MachineName) +
                              "\",\"username\":\"" + JsonEsc(Environment.UserName) +
                              "\",\"agentVersion\":\"" + AgentVersionText + "\"" +
                              ",\"os\":\"" + JsonEsc(Environment.OSVersion.VersionString) +
                              "\",\"installMode\":\"" + JsonEsc(ReadInstallMode()) +
                              "\",\"health\":" + BuildHealthJson() +
                              ",\"errors\":[" + errs.ToString() + "]}";
                if (_auditUtf8NoBom.GetByteCount(body) > ErrorUploadMaxBodyBytes) return null;
                return body;
            }
            catch { return null; }
        }

        private static string BuildHealthJson()
        {
            bool overlayRunning = false;
            int overlayWsMb = 0;
            try { CheckOverlayHealth(out overlayRunning, out overlayWsMb); } catch { }
            int guardWsMb = 0;
            try
            {
                using (Process cur = Process.GetCurrentProcess())
                    guardWsMb = (int)(cur.WorkingSet64 / (1024 * 1024));
            }
            catch { }
            int uptimeMin = 0;
            try { uptimeMin = (int)(DateTime.Now - _guardStartedAt).TotalMinutes; } catch { }
            return "{\"overlayRunning\":" + (overlayRunning ? "true" : "false") +
                   ",\"guardWorkingSetMB\":" + guardWsMb.ToString() +
                   ",\"overlayWorkingSetMB\":" + overlayWsMb.ToString() +
                   ",\"uptimeMin\":" + uptimeMin.ToString() +
                   ",\"screenshotPolicy\":\"" + JsonEsc(_screenshotPolicy) + "\"" +
                   ",\"lastHeartbeatAt\":\"\"}";
        }

        // FIX-B 2.1: overlay 存活按"名称+完整路径"校验, 路径不可读一律按 false (健康信息不阻塞上报)
        private static void CheckOverlayHealth(out bool running, out int workingSetMb)
        {
            running = false;
            workingSetMb = 0;
            string overlayName = "WatermarkOverlay.exe";
            string overlayProc = "WatermarkOverlay";
            try { if (!string.IsNullOrEmpty(BakedConfig.OverlayExe)) overlayName = BakedConfig.OverlayExe; } catch { }
            try { if (!string.IsNullOrEmpty(BakedConfig.OverlayProc)) overlayProc = BakedConfig.OverlayProc; } catch { }
            string want = null;
            try { want = Path.GetFullPath(Path.Combine(_appDir, overlayName)); } catch { }
            if (want == null) return;
            Process[] procs = null;
            try { procs = Process.GetProcessesByName(overlayProc); } catch { }
            if (procs == null) return;
            int hit = -1;
            for (int i = 0; i < procs.Length; i++)
            {
                try
                {
                    string actual = procs[i].MainModule == null ? null : procs[i].MainModule.FileName;
                    if (!string.IsNullOrEmpty(actual) &&
                        string.Equals(Path.GetFullPath(actual), want, StringComparison.OrdinalIgnoreCase))
                    {
                        running = true;
                        hit = i;
                        try { workingSetMb = (int)(procs[i].WorkingSet64 / (1024 * 1024)); } catch { }
                        break;
                    }
                }
                catch { }
            }
            for (int i = 0; i < procs.Length; i++)
            {
                try { procs[i].Dispose(); } catch { }   // 包含未命中与 hit 进程, 全部释放
            }
            if (hit < 0) workingSetMb = 0;
        }

        private static string ReadInstallMode()
        {
            try
            {
                using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey("SOFTWARE\\NetGuard"))
                {
                    if (k != null)
                    {
                        object v = k.GetValue("InstallMode");
                        if (v != null && v.ToString().Length > 0) return v.ToString();
                    }
                }
            }
            catch { }
            try
            {
                using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey("SOFTWARE\\NetGuard"))
                {
                    if (k != null)
                    {
                        object v = k.GetValue("InstallMode");
                        if (v != null && v.ToString().Length > 0) return v.ToString();
                    }
                }
            }
            catch { }
            return "unknown";
        }

        private static bool TryPostClientErrors(string body, out int httpCode, out string error)
        {
            httpCode = 0;
            error = "";
            try
            {
                string url = CurrentServerUrlBase() + ClientErrorReportPath;
                System.Net.HttpWebRequest req = (System.Net.HttpWebRequest)System.Net.WebRequest.Create(url);
                req.Method = "POST";
                req.Proxy = null;                       // 纯内网离线: 禁用系统代理/自动发现, 防额外阻塞
                req.ContentType = "application/json; charset=utf-8";
                req.Timeout = 5000;
                req.ReadWriteTimeout = 5000;
                req.KeepAlive = false;
                byte[] data = Encoding.UTF8.GetBytes(body);
                req.ContentLength = data.Length;
                using (Stream st = req.GetRequestStream()) { st.Write(data, 0, data.Length); }
                using (System.Net.HttpWebResponse resp = (System.Net.HttpWebResponse)req.GetResponse())
                {
                    httpCode = (int)resp.StatusCode;
                    using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                    {
                        sr.ReadToEnd();
                    }
                }
                return httpCode >= 200 && httpCode < 300;
            }
            catch (System.Net.WebException wex)
            {
                if (wex.Response == null) RevertServerEndpointToBaked();
                try
                {
                    if (wex.Response != null)
                    {
                        System.Net.HttpWebResponse r = (System.Net.HttpWebResponse)wex.Response;
                        httpCode = (int)r.StatusCode;
                        r.Close();
                    }
                }
                catch { }
                error = wex.Message;
                return false;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private static string JsonEsc(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            return value.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "").Replace("\n", "\\n");
        }

        private static long ToUnixMs(DateTime time)
        {
            return (long)(time.ToUniversalTime() - new DateTime(1970, 1, 1)).TotalMilliseconds;
        }
    }
}
