// ============================================================================
// NetGuard High-Concurrency Standalone Dual-Engine Server (WatermarkServer.cs)
// Architected for 5000+ Concurrent Enterprise Endpoints
// Features:
//   1. Zero-Disk-IO In-Memory Cached Heartbeat Pipeline (15,000+ QPS capability)
//   2. Windows IOCP Async HttpListener (Non-blocking ThreadPool Dispatch)
//   3. Non-blocking Asynchronous Batch Client Snapshot Persistence (5s Throttle)
//   4. TCP Fast-Fail Broadcast Engine with Timeout Guards (No blocking hangs)
//   5. 100% Compatible with offline .NET Framework 3.5 / 4.0 / 4.8 csc.exe compiler
// ============================================================================

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace NetGuard.Server
{
    public class ClientInfo
    {
        public string DeviceId { get; set; }
        public string Hostname { get; set; }
        public string Ip { get; set; }
        public string Mac { get; set; }
        public string Username { get; set; }
        public string Status { get; set; }
        public DateTime LastHeartbeat { get; set; }
        // Extended asset fields so the Web Console fleet table can render full rows
        public string EmpId { get; set; }
        public string Department { get; set; }
        public string Os { get; set; }
        public string OsVersion { get; set; }
        public string AgentVersion { get; set; }
        public string PolicyId { get; set; }
        public int TamperCount { get; set; }
        public DateTime FirstSeen { get; set; }
        // v2.7: 终端已应用的策略版本号与截图管控策略 (用于控制台展示"策略达标率")
        // v2.8: 该终端**应得**的策略版本 (默认=全网 _policyRev; 命中定向策略=定向策略 rev),
        //       policySynced 与达标率均按 ExpectedRev 判定, 支持全网/定向混合策略体系
        public int ExpectedRev { get; set; }
        public int AppliedRev { get; set; }
        public string AppliedHash { get; set; }
        public string ScreenshotPolicy { get; set; }
        // v2.21 分组: 按 IP 段/计算机名前缀自动归类 (信息中心 / 保密部门 ...),
        // 便于 5000+ 终端分类查看与按组批量下发策略
        public string Group { get; set; }
        // FIX-B 2.2: 客户端自检/错误上报 —— health 原始 JSON 对象、最近错误时间、24h 错误计数
        //   (只在内存里维护, 不落盘, 上限天然 5000 台)
        public string LastHealthJson { get; set; }
        public DateTime HealthUpdatedAt { get; set; }
        public DateTime LastErrorAt { get; set; }
        public int ErrorCount24h { get; set; }
    }

    class Program
    {
        // v2.29: 数据根目录缓存 (声明在所有用 DataPath() 初始化的字段之前,
        // 避免静态字段按声明顺序初始化时把先算好的缓存重置回 null)
        private static string _dataRootCache = null;

        private static int _tcpPort = 8889;
        private static int _httpPort = 8888;

        // Concurrent TCP Connection Registry
        private static List<TcpClient> _connectedTcpClients = new List<TcpClient>();
        private static readonly object _tcpLock = new object();
        // v2.26: TCP 长连是阻塞式读, 每条连接占一个 ThreadPool 线程。
        //        5000 台会让服务端线程池直接枯竭。新客户端已改为心跳拉取;
        //        这里只给旧客户端保留最多 200 条兼容连接, 超出立即断开。
        private static int _tcpConnCount = 0;
        private const int MaxTcpConnections = 200;

        // High-concurrency Client Registry
        private static Dictionary<string, ClientInfo> _clientRegistry = new Dictionary<string, ClientInfo>();
        private static readonly ReaderWriterLockSlim _registryLock = new ReaderWriterLockSlim();
        private static volatile bool _registryDirty = false;

        // v2.11 管理员认证: 账户存本地 admins.json (用户名+盐+SHA256), 会话令牌在内存
        private class AdminAccount { public string User; public string Salt; public string Hash; }
        private class AdminSession { public string User; public DateTime ExpiresUtc; }
        private static readonly object _adminLock = new object();
        private static List<AdminAccount> _admins = new List<AdminAccount>();
        private static readonly Dictionary<string, AdminSession> _sessions = new Dictionary<string, AdminSession>();
        private static string _adminsPath = DataPath("admins.json");

        // Zero-Disk-IO In-Memory Policy Cache for High QPS Heartbeats
        private static volatile string _currentConfigJson = "";
        private static volatile byte[] _cachedConfigBytes = new byte[0];
        private static readonly object _configLock = new object();

        // v2.7 策略版本管理: 每次主动下发自增 policyRev 并持久化指纹,
        // 终端心跳回报 appliedRev, 控制台据此计算全网"策略达标率",
        // 彻底消除"改了配置终端无感"的盲区
        private static volatile int _policyRev = 0;
        private static volatile string _policyHash = "";
        private static volatile string _policyUpdatedAt = "";
        private static readonly string PolicyStateFile = DataPath("policy_state.json");

        // Background Batch Persistence Timer
        private static Timer _flushTimer = null;

        // v2.29: 统一数据根目录 —— 服务端所有 json/jsonl/evidence 文件的锚点。
        // 优先 NG_DATA_ROOT 环境变量 (银河麒麟/Linux systemd 部署可把数据放到独立
        // 卷, 如 /var/lib/netguard); 默认取 exe 所在目录的绝对路径。
        // 之前全部用相对路径 (依赖进程当前工作目录), 在麒麟上若直接
        // `mono /opt/netguard/server/WatermarkServer.exe` 而不是经 start_server.sh
        // 启动, 配置/审计会写进错误目录并在"空目录"里重建默认策略。
        private static string DataRootDir()
        {
            if (_dataRootCache != null) return _dataRootCache;
            string root = null;
            try { root = Environment.GetEnvironmentVariable("NG_DATA_ROOT"); } catch { }
            if (string.IsNullOrEmpty(root)) root = AppDomain.CurrentDomain.BaseDirectory;
            try
            {
                root = Path.GetFullPath(root).TrimEnd(
                    Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            }
            catch { }
            try { Directory.CreateDirectory(root); } catch { }
            _dataRootCache = root;
            return _dataRootCache;
        }

        private static string DataPath(string name)
        {
            return Path.Combine(DataRootDir(), name);
        }

        static void Main(string[] args)
        {
            // v2.27: 日志子系统最先初始化（解析 --console / NG_CONSOLE_LOG + 异步写线程 + 启动清理）
            InitServerLogging(ParseConsoleLogMode(args));

            // FIX-B §3: Mono/Linux 下 Console.Title 可能抛异常，不能让它阻断启动
            try { Console.Title = "NetGuard Enterprise High-Concurrency Watermark Policy Server (5000+ Endpoints)"; }
            catch { }
            DisableConsoleQuickEdit(); // FIX C1: 关闭 QuickEdit，防止点选控制台窗口阻塞所有写日志时的控制台输出
            NgInfo("STARTUP", "NetGuard 服务端进程启动", new string[] {
                "version=v3.0", "httpPort=" + _httpPort, "tcpPort=" + _tcpPort,
                "baseDir=" + AppDomain.CurrentDomain.BaseDirectory,
                "os=" + Environment.OSVersion.Platform + "/" + Environment.OSVersion.Version,
                "runtime=" + (Type.GetType("Mono.Runtime") != null ? "Mono" : ".NET"),
                "rootDir=" + DataRootDir(), "logDir=" + ServerLogDir() });

            // v2.18 单实例保护: 旧实现允许重复启动 —— 第二个实例抢不到 8888 端口
            // 却仍在后台跑 (各自维护独立的 fleet/session 内存), 管理员会看到
            // "控制台能开但数据不对/端口时通时断" 的怪象。这里用全局互斥体直接拒绝。
            bool createdNew = false;
            System.Threading.Mutex serverLock = null;
            try
            {
                // Windows named mutexes use the Global namespace; Mono/Linux does not.
                // Keep the single-instance guard effective on both runtime families.
                string mutexName = Environment.OSVersion.Platform == PlatformID.Win32NT
                    ? "Global\\NetGuard_Watermark_Server"
                    : "NetGuard_Watermark_Server";
                serverLock = new System.Threading.Mutex(true, mutexName, out createdNew);
            }
            catch { createdNew = true; } // 互斥体创建异常时不阻断启动
            if (!createdNew)
            {
                NgError("STARTUP", "NetGuard server is ALREADY RUNNING on this machine. Refusing to start a second instance (port/data conflict); close the other console window first.", null, new string[] { "httpPort=" + _httpPort });
                System.Threading.Thread.Sleep(4000);
                return;
            }
            try { GC.KeepAlive(serverLock); } catch { }

            NgBanner("==================================================================");
            NgBanner("   NetGuard Enterprise Policy & Fleet Management Core (v3.0)");
            NgBanner("   High Concurrency Engine: Async IOCP + In-Memory Zero-IO Cache");
            NgBanner("==================================================================");

            // 1. Initialize In-Memory Fast Cache
            LoadOrCreateDefaultConfig();
            LoadUiPolicies();
            LoadTargetedPolicies();   // v2.8: 恢复定向策略库
            LoadGroups();             // v2.21: 恢复终端分组定义
            LoadDeptTags();           // v2.29.2: 恢复终端部门标签 (定向策略 dept: 维度)
            WatchV1OpenPublisher();   // Task 4 (Watch v1): 统一策略发布器 / legacy rebaseline 或崩溃恢复
            WatchV1OpenHttp();         // Task 6 (Watch v1): 认证 watch/version/full-policy 端点 + 异步 registry

            // FIX C1: 审计存储改造 —— 启动时预热内存环形缓冲，并拉起唯一一个后台写线程
            //         (请求线程不再直接写审计文件，也不再每批写控制台)
            InitAuditStore();

            // FIX-B B-7: 启动时先做一次保留期清理（30 天 + 2GB 审计 / 30 天 + 1GB 客户端错误），
            //   之后由 5s 定时器每 6 小时触发一次；不在请求线程做全盘扫描。
            RetentionTick(true);

            // 2. Start Background Periodic Batch Persistence (Every 5 seconds)
            _flushTimer = new Timer(OnFlushTimerTick, null, 5000, 5000);

            // 3. Start TCP Realtime Dispatch Service
            Thread tcpThread = new Thread(new ThreadStart(StartTcpServer));
            tcpThread.IsBackground = true;
            try { tcpThread.Priority = ThreadPriority.AboveNormal; } catch { } // FIX-B §3: Mono/Linux 可能不支持提优先级，不能阻断启动
            tcpThread.Start();

            // 3.5 v2.11 Load admin accounts from local admins.json (create default on first run)
            LoadAdmins();

            // 4. Start Asynchronous HTTP Policy & Web Server (IOCP Event-Driven)
            Thread httpThread = new Thread(new ThreadStart(StartHttpServerAsync));
            httpThread.IsBackground = true;
            try { httpThread.Priority = ThreadPriority.AboveNormal; } catch { } // FIX-B §3: Mono/Linux 兼容
            httpThread.Start();

            NgBanner("");
            NgBanner("[High-Concurrency Ready]:");
            NgBanner("  * Web Console: http://127.0.0.1:" + _httpPort);
            NgBanner("  * TCP Broadcast Port: " + _tcpPort + " (Fast-Fail Timeout Protection)");
            NgBanner("  * Heartbeat Pipeline: Zero-Disk I/O (Cached in memory, QPS > 15,000)");
            NgBanner("  * Client Fleet: Batch Persisted every 5s with ReaderWriterLockSlim");
            NgBanner("------------------------------------------------------------------");

            // Keep main thread alive
            while (true)
            {
                Thread.Sleep(1000);
            }
        }

        private static void UpdateConfigCache(string newJson)
        {
            UpdateConfigCache(newJson, false);
        }

        // bumpRev=true 表示这是一次主动策略下发: 版本号自增并持久化、记录指纹
        private static void UpdateConfigCache(string newJson, bool bumpRev)
        {
            lock (_configLock)
            {
                // v3.0.2: 先更新内存再持久化 —— SavePolicyState 读取 _currentConfigJson
                // 的 screenshotPolicy, 旧顺序导致该字段滞后一次保存
                _currentConfigJson = newJson;
                if (bumpRev)
                {
                    _policyRev++;
                    _policyHash = ComputePolicyHash(newJson);
                    _policyUpdatedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    SavePolicyState();
                }
                RebuildResponseCache();
                // v2.26: 全局策略变了, 让所有"差异覆盖"的定向策略重新继承新全局
                if (bumpRev) RecomputeAllTargetedPolicies();
                // FIX C14: 落盘前自检 —— 注入版本元数据后的响应必须能被解析出 policyRev，
                //          否则跳过写盘（保留上一份好配置），避免损坏配置继续外发/落盘。
                try
                {
                    string check = _cachedConfigBytes == null ? "" : Encoding.UTF8.GetString(_cachedConfigBytes);
                    if (ExtractJsonVal(check, "policyRev").Length > 0)
                        WriteFileAtomic(DataPath("watermark_config.json"), newJson);
                    else
                        NgWarn("POLICY", "watermark_config.json 未写入: 配置投影不是合法 JSON (policyRev 缺失)", new string[] { "code=C14" });
                }
                catch { }
                // FIX-B B-6: 全局策略变化 → 定向/分组结果缓存与 /api/clients 快照整体失效
                BumpPolicyDataVersion();
                BumpRegistryDataVersion();
                // Task 4 (Watch v1): 全网 update / 非 saveOnly 全局保存 / 全局回滚走统一发布器,
                // 只分配一个 R; saveOnly 与启动加载 (bumpRev=false) 不进入发布器。
                if (bumpRev) WatchV1PublishPolicyMutation(WatchV1MutationKind.GlobalUpdate, "policy/global", "");
            }
        }

        // 心跳/拉取响应 = 扁平配置 + policyRev/policyHash 元数据 (内存一次合成, 高QPS零磁盘)
        private static void RebuildResponseCache()
        {
            string merged = InjectPolicyMeta(_currentConfigJson);
            _cachedConfigBytes = Encoding.UTF8.GetBytes(merged);
            // FIX-B B-6c: 同步预生成 /api/policy 的 KV 文本（按策略版本缓存，读路径不再逐请求解析 JSON）
            RebuildGlobalKvCache();
        }

        private static void SavePolicyState()
        {
            try
            {
                string stateJson = "{\"policyRev\":" + _policyRev +
                                   ",\"policyHash\":\"" + (_policyHash == null ? "" : _policyHash) + "\"" +
                                   ",\"screenshotPolicy\":\"" + ExtractJsonString(_currentConfigJson, "screenshotPolicy") + "\"" +
                                   ",\"policyUpdatedAt\":\"" + (_policyUpdatedAt == null ? "" : _policyUpdatedAt) + "\"" +
                                   ",\"savedAt\":\"" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\"}";
                // FIX C14: 策略状态文件改原子写，避免崩溃时留下半截 JSON
                WriteFileAtomic(PolicyStateFile, stateJson);
            }
            catch { }
        }

        private static void LoadPolicyState()
        {
            try
            {
                if (File.Exists(PolicyStateFile))
                {
                    string stateJson = File.ReadAllText(PolicyStateFile, Encoding.UTF8);
                    double rev = ExtractJsonNumber(stateJson, "policyRev");
                    if (!double.IsNaN(rev) && rev > 0) _policyRev = (int)rev;
                    string h = ExtractJsonString(stateJson, "policyHash");
                    if (!string.IsNullOrEmpty(h)) _policyHash = h;
                    string t = ExtractJsonString(stateJson, "policyUpdatedAt");
                    if (!string.IsNullOrEmpty(t)) _policyUpdatedAt = t;
                    NgInfo("STARTUP", "已加载策略状态", new string[] { "policyRev=" + _policyRev });
                }
            }
            catch { }
        }

        // Task 3/4 (Watch v1): internal —— WatermarkServer.PolicyV1.cs 的快照/发布器复用同一份
        //   legacy FNV-1a 指纹 (X16 命名空间), 不另写指纹算法; 除可见性外声明与语义保持不变。
        internal static string ComputePolicyHash(string json)
        {
            // FNV-1a 64bit 指纹: 用于终端比对策略是否真的一致 (毫秒级, 无依赖)
            ulong hash = 14695981039346656037UL;
            byte[] bytes = Encoding.UTF8.GetBytes(json == null ? "" : json);
            for (int i = 0; i < bytes.Length; i++)
            {
                hash ^= bytes[i];
                hash *= 1099511628211UL;
            }
            return hash.ToString("X16");
        }

        // 在扁平配置 JSON 末尾注入策略版本元数据 (仅内存合成, 配置文件保持纯净)
        private static string InjectPolicyMeta(string flatJson)
        {
            string trimmed = string.IsNullOrEmpty(flatJson) ? "{}" : flatJson.Trim();
            string meta = "\"policyRev\":" + _policyRev +
                          ",\"policyHash\":\"" + (_policyHash == null ? "" : _policyHash) + "\"" +
                          ",\"policyUpdatedAt\":\"" + (_policyUpdatedAt == null ? "" : _policyUpdatedAt) + "\"";
            if (trimmed.EndsWith("}"))
            {
                string head = trimmed.Substring(0, trimmed.Length - 1).TrimEnd();
                if (head.EndsWith(",")) head = head.Substring(0, head.Length - 1);
                // FIX C14: 空对象不能输出前导逗号（旧实现生成 {,"policyRev":..} 非法 JSON，终端解析失败）
                if (head.Trim().Length <= 1) return "{" + meta + "}";
                return head + "," + meta + "}";
            }
            // FIX C14: 配置不是合法 JSON 对象时兜底只下发元数据（保证响应始终可解析，客户端保留旧值）
            return "{" + meta + "}";
        }

        // FIX C14: 配置完整性判断（非空、形如 {...}、含已知策略键），用于启动加载时拒绝损坏文件
        private static bool IsUsableConfigJson(string json)
        {
            try
            {
                if (string.IsNullOrEmpty(json)) return false;
                string s = json.Trim();
                if (s.Length < 20 || s[0] != '{' || s[s.Length - 1] != '}') return false;
                if (!HasJsonField(s, "template") && !HasJsonField(s, "dept") && !HasJsonField(s, "opacity")) return false;
                return true;
            }
            catch { return false; }
        }

        private static void LoadOrCreateDefaultConfig()
        {
            string cfgPath = DataPath("watermark_config.json");
            if (File.Exists(cfgPath))
            {
                try
                {
                    string json = File.ReadAllText(cfgPath, Encoding.UTF8).Trim();
                    // FIX C14: 加载前校验完整性；损坏文件改名 .bad 保留证据，绝不静默用默认配置覆盖
                    if (IsUsableConfigJson(json))
                    {
                        LoadPolicyState();
                        UpdateConfigCache(json);
                        NgInfo("STARTUP", "已加载现有水印策略到内存缓存", new string[] { "file=" + cfgPath, "policyRev=" + _policyRev });
                        return;
                    }
                    NgWarn("POLICY", "watermark_config.json 内容不完整/非法: 已改名为 " + cfgPath + ".bad 并回退默认策略", new string[] { "file=" + cfgPath });
                    try { File.Move(cfgPath, cfgPath + ".bad"); } catch { }
                }
                catch { }
            }

            // Default Enterprise Policy
            string defaultJson = "{\n" +
                "  \"template\": \"{username} | {dept} | {ip} | {time}\",\n" +
                "  \"dept\": \"核心业务研发部\",\n" +
                "  \"timeFormat\": \"yyyy-MM-dd HH:mm\",\n" +
                "  \"lineSpacing\": 1.45,\n" +
                "  \"opacity\": 22,\n" +
                "  \"fontSize\": 13,\n" +
                "  \"fontFamily\": \"Microsoft YaHei\",\n" +
                "  \"isBold\": false,\n" +
                "  \"wmOutline\": false,\n" +
                "  \"colorRgb\": \"120,130,145\",\n" +
                "  \"spacingX\": 380,\n" +
                "  \"tileOffsetX\": -100,\n" +
                "  \"tileOffsetY\": 40,\n" +
                "  \"adaptiveStrength\": 80,\n" +
                "  \"adaptiveScope\": \"local\",\n" +
                "  \"adaptivePerf\": \"smart\",\n" +
                "  \"adaptiveIntervalMs\": 6000,\n" +
                "  \"serverEndpoint\": \"\",\n" +
                "  \"spacingY\": 240,\n" +
                "  \"angle\": -22,\n" +
                "  \"antiCapture\": false,\n" +
                "  \"screenshotPolicy\": \"audit\",\n" +
                "  \"adaptiveColor\": true,\n" +
                "  \"watermarkEnabled\": true,\n" +
                "  \"badgeEnabled\": true,\n" +
                "  \"badgeHideOnHover\": true,\n" +
                "  \"badgeHoverAction\": \"hide\",\n" +
                "  \"badgePerMonitor\": true,\n" +
                "  \"badgeText\": \"泄露必究，拍照留痕\",\n" +
                "  \"badgeFontSize\": 17,\n" +
                "  \"badgeColorRgb\": \"178,34,34\",\n" +
                "  \"badgeMarginRight\": 40,\n" +
                "  \"badgeMarginTop\": 14,\n" +
                "  \"badgePosX\": 1000,\n" +
                "  \"badgePosY\": 0,\n" +
                "  \"badgeBgAlpha\": 80,\n" +
                "  \"badgeTextAlpha\": 235,\n" +
                "  \"badgeBgColorRgb\": \"\",\n" +
                "  \"shot_vault\": \"on\",\n" +
                "  \"shot_vault_max_mb\": 512,\n" +
                "  \"shot_vault_days\": 90,\n" +
                "  \"forensic_fetch\": \"on\",\n" +
                "  \"shot_auto_sync\": \"off\",\n" +
                "  \"updatedAt\": \"" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\"\n" +
                "}";

            LoadPolicyState(); // v2.18: 修掉历史上重复调用两次的笔误 (无副作用但白读一次盘)
            UpdateConfigCache(defaultJson);
            NgInfo("STARTUP", "已初始化默认水印策略到内存缓存");
        }

        #region 服务端日志子系统 (v2.27: 异步文件日志 + 控制台过滤 + /api/logs)

        // 目标：请求线程只做 O(1) 入队，唯一后台线程批量写盘；写失败绝不影响业务。
        //   文件: <BaseDirectory>\logs\server_yyyyMMdd.log，10MB 滚动为 server_yyyyMMdd_1.log；
        //   保留 30 天 / 总量约 200MB（启动时清理）；UTF-8 无 BOM；行格式:
        //   2026-10-29 20:00:00.123 [INFO ][POLICY] message | k=v
        private enum NgLogLevel { Debug = 0, Info = 1, Warn = 2, Error = 3 }

        private class ServerLogEntry
        {
            public string Time;
            public string Level;
            public string Category;
            public string Message;
        }

        private static readonly object _logLock = new object();
        private static readonly object _logWriteLock = new object();
        private static readonly Queue<string> _logQueue = new Queue<string>();
        private static Thread _logThread = null;
        private static bool _logThreadStarted = false;
        private static int _logConsoleMode = 1; // 0=off 1=warn(默认) 2=error 3=all
        private static string _logDir = null;
        private static StreamWriter _logWriter = null;
        private static string _logActivePath = null;
        private static int _logActiveDay = 0;
        private static long _logActiveSize = 0;
        private static long _logDropped = 0;
        private static DateTime _logLastErrorUtc = DateTime.MinValue;
        private static int _logExitHooked = 0;
        private static long _hbCounter = 0;
        private static DateTime _hbLastLogUtc = DateTime.MinValue;
        private static readonly Dictionary<string, DateTime> _tamperLogTimes =
            new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private static readonly object _tamperLogLock = new object();
        private static readonly object _logThrottleLock = new object();
        private static DateTime _logThrottleLastUtc = DateTime.MinValue;

        private const int NgLogQueueMax = 20000;
        // v2.29: 只按天一个文件，不设单日大小上限；查询读取尾部最多 32MB（防止单次请求占用过大内存）
        private const int NgLogReadMaxBytes = 32 * 1024 * 1024;
        private const int NgLogKeepDays = 90;      // 保留约 3 个月
        private const int NgLogMessageMaxChars = 2000;
        private const int NgLogStackMaxChars = 900;

        private static readonly string[] NgLogCategoryList = new string[]
        {
            "STARTUP", "HTTP", "AUTH", "ADMIN", "POLICY", "HEARTBEAT",
            "AUDIT", "EVIDENCE", "CLIENT", "MAINT", "TCP", "SECURITY"
        };

        // v2.29: “重点操作”筛选 = 登录/权限/策略/取证/维护/安全，排除心跳、普通 HTTP、TCP 噪声
        private static readonly string[] NgLogOpsCategories = new string[]
        {
            "STARTUP", "AUTH", "ADMIN", "POLICY", "EVIDENCE", "MAINT", "SECURITY"
        };

        private static bool IsOpsLogCategory(string category)
        {
            if (string.IsNullOrEmpty(category)) return false;
            for (int i = 0; i < NgLogOpsCategories.Length; i++)
                if (string.Equals(NgLogOpsCategories[i], category, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        // 脱敏键: password/token/cookie/data/base64 等；比较时忽略 _ - . 空格
        private static readonly string[] NgSensitiveLogKeys = new string[]
        {
            "password", "passwd", "pwd", "token", "cookie", "authorization",
            "secret", "apikey", "salt", "session", "ticket", "base64",
            "data", "blob", "credential", "privatekey", "ng_admin"
        };

        private static string ServerLogDir()
        {
            string dir = _logDir;
            if (!string.IsNullOrEmpty(dir)) return dir;
            // v2.29: NG_LOG_DIR 环境变量最高优先 —— 银河麒麟/Linux systemd 部署可把
            // 日志指向 /var/log/netguard 等独立持久目录; 设了但不可写则告警并继续
            // 走默认回退链 (exe 目录 logs\ → ProgramData → %TEMP%), 保证日志永远可落盘。
            try
            {
                string env = Environment.GetEnvironmentVariable("NG_LOG_DIR");
                if (!string.IsNullOrEmpty(env))
                {
                    if (LogDirWritable(env)) { _logDir = env; return env; }
                    NgWarn("MAINT", "NG_LOG_DIR 目录不可写, 日志回退默认位置", new string[] { "env=" + env });
                }
            }
            catch { }
            string preferred = "logs";
            try { preferred = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "logs"); }
            catch { }
            if (LogDirWritable(preferred)) { _logDir = preferred; return preferred; }
            // 程序目录只读（非管理员运行/Program Files）时，日志必须仍可落盘；
            // 依次回退到 ProgramData 与用户临时目录。
            try
            {
                string common = Path.Combine(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NetGuard"), "logs");
                if (LogDirWritable(common)) { _logDir = common; return common; }
            }
            catch { }
            try
            {
                string temp = Path.Combine(Path.Combine(Path.GetTempPath(), "NetGuard"), "logs");
                if (LogDirWritable(temp)) { _logDir = temp; return temp; }
            }
            catch { }
            _logDir = preferred;
            return preferred;
        }

        private static bool LogDirWritable(string dir)
        {
            try
            {
                if (string.IsNullOrEmpty(dir)) return false;
                if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
                string probe = Path.Combine(dir, ".ng_log_write_probe");
                File.WriteAllText(probe, "ok");
                try { File.Delete(probe); } catch { }
                return true;
            }
            catch { return false; }
        }

        private static string LogDayStamp()
        {
            DateTime n = DateTime.Now;
            return n.Year.ToString("D4") + n.Month.ToString("D2") + n.Day.ToString("D2");
        }

        private static int LogDayStampInt()
        {
            DateTime n = DateTime.Now;
            return n.Year * 10000 + n.Month * 100 + n.Day;
        }

        private static string ConsoleLogModeName()
        {
            if (_logConsoleMode == 0) return "off";
            if (_logConsoleMode == 2) return "error";
            if (_logConsoleMode == 3) return "all";
            return "warn";
        }

        // 命令行 --console=all|warn|error|off 优先；否则环境变量 NG_CONSOLE_LOG；默认 warn
        private static int ParseConsoleLogMode(string[] args)
        {
            string mode = null;
            try
            {
                if (args != null)
                {
                    for (int i = 0; i < args.Length; i++)
                    {
                        string a = args[i] == null ? "" : args[i].Trim();
                        if (a.StartsWith("--console=", StringComparison.OrdinalIgnoreCase))
                            mode = a.Substring("--console=".Length);
                        else if (string.Equals(a, "--console", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                            mode = args[i + 1];
                    }
                }
                if (string.IsNullOrEmpty(mode)) mode = Environment.GetEnvironmentVariable("NG_CONSOLE_LOG");
            }
            catch { }
            if (string.IsNullOrEmpty(mode)) mode = "warn";
            mode = mode.Trim().ToLowerInvariant();
            if (mode == "all") return 3;
            if (mode == "error") return 2;
            if (mode == "off" || mode == "none" || mode == "silent") return 0;
            return 1;
        }

        private static void InitServerLogging(int consoleMode)
        {
            _logConsoleMode = consoleMode;
            try
            {
                string dir = ServerLogDir();
                if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
            }
            catch { }
            int cleaned = 0;
            try { cleaned = CleanupServerLogs(); } catch { }
            try
            {
                if (!_logThreadStarted)
                {
                    _logThreadStarted = true;
                    Thread t = new Thread(new ThreadStart(LogWriterLoop));
                    t.IsBackground = true;
                    t.Name = "NgServerLogWriter";
                    try { t.Priority = ThreadPriority.BelowNormal; } catch { }
                    t.Start();
                    _logThread = t;
                }
            }
            catch { _logThreadStarted = false; }
            if (Interlocked.Exchange(ref _logExitHooked, 1) == 0)
            {
                try
                {
                    AppDomain.CurrentDomain.ProcessExit += delegate(object sender, EventArgs e)
                    {
                        FlushServerLogsOnExit();
                    };
                }
                catch { }
            }
            NgInfo("STARTUP", "服务端日志子系统已初始化", new string[]
            {
                "console=" + ConsoleLogModeName(), "dir=" + ServerLogDir(),
                "keepDays=" + NgLogKeepDays, "dailyFile=1", "cleaned=" + cleaned
            });
        }

        private static void FlushServerLogsOnExit()
        {
            try
            {
                for (int i = 0; i < 20; i++)
                {
                    bool empty;
                    lock (_logLock) { empty = _logQueue.Count == 0; }
                    if (empty) break;
                    Thread.Sleep(50);
                }
                lock (_logWriteLock)
                {
                    try { if (_logWriter != null) _logWriter.Flush(); } catch { }
                }
            }
            catch { }
        }

        private static void NgDebug(string category, string message)
        {
            EmitServerLog(NgLogLevel.Debug, category, message, null, null);
        }

        private static void NgDebug(string category, string message, string[] kv)
        {
            EmitServerLog(NgLogLevel.Debug, category, message, null, kv);
        }

        private static void NgInfo(string category, string message)
        {
            EmitServerLog(NgLogLevel.Info, category, message, null, null);
        }

        private static void NgInfo(string category, string message, string[] kv)
        {
            EmitServerLog(NgLogLevel.Info, category, message, null, kv);
        }

        private static void NgWarn(string category, string message)
        {
            EmitServerLog(NgLogLevel.Warn, category, message, null, null);
        }

        private static void NgWarn(string category, string message, string[] kv)
        {
            EmitServerLog(NgLogLevel.Warn, category, message, null, kv);
        }

        private static void NgWarnEx(string category, string message, Exception ex)
        {
            EmitServerLog(NgLogLevel.Warn, category, message, ex, null);
        }

        private static void NgError(string category, string message)
        {
            EmitServerLog(NgLogLevel.Error, category, message, null, null);
        }

        private static void NgError(string category, string message, Exception ex)
        {
            EmitServerLog(NgLogLevel.Error, category, message, ex, null);
        }

        private static void NgError(string category, string message, Exception ex, string[] kv)
        {
            EmitServerLog(NgLogLevel.Error, category, message, ex, kv);
        }

        // 同类告警节流（例如未授权 401），避免被扫描器刷爆日志文件
        private static void NgWarnThrottled(string category, string message, string[] kv, int seconds)
        {
            try
            {
                lock (_logThrottleLock)
                {
                    if ((DateTime.Now - _logThrottleLastUtc).TotalSeconds < seconds) return;
                    _logThrottleLastUtc = DateTime.Now;
                }
            }
            catch { }
            NgWarn(category, message, kv);
        }

        private static void EmitServerLog(NgLogLevel level, string category, string message, Exception ex, string[] kv)
        {
            try
            {
                string line = BuildLogLine(level, category, message, ex, kv);
                WriteLogToConsole(level, line);
                EnqueueLogLine(line);
            }
            catch { }
        }

        private static void EnqueueLogLine(string line)
        {
            try
            {
                if (string.IsNullOrEmpty(line)) return;
                lock (_logLock)
                {
                    while (_logQueue.Count >= NgLogQueueMax)
                    {
                        _logQueue.Dequeue();
                        _logDropped++;
                    }
                    _logQueue.Enqueue(line);
                    Monitor.Pulse(_logLock);
                }
            }
            catch { }
        }

        private static string BuildLogLine(NgLogLevel level, string category, string message, Exception ex, string[] kv)
        {
            StringBuilder sb = new StringBuilder(256);
            sb.Append(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff"));
            sb.Append(" [").Append(LogLevelTag(level).PadRight(5)).Append("][").Append(NormalizeLogCategory(category)).Append("] ");
            sb.Append(MaskLogText(message));
            if (kv != null)
            {
                for (int i = 0; i < kv.Length; i++)
                {
                    if (string.IsNullOrEmpty(kv[i])) continue;
                    sb.Append(" | ").Append(MaskLogKv(kv[i]));
                }
            }
            if (ex != null)
            {
                sb.Append(" | ex=").Append(MaskLogText(ex.GetType().Name + ": " + ex.Message));
                string stack = ex.StackTrace;
                if (!string.IsNullOrEmpty(stack))
                {
                    stack = stack.Replace("\r", "").Replace("\n", " / ");
                    if (stack.Length > NgLogStackMaxChars) stack = stack.Substring(0, NgLogStackMaxChars) + "...";
                    sb.Append(" | stack=").Append(MaskLogText(stack));
                }
            }
            return sb.ToString();
        }

        private static string LogLevelTag(NgLogLevel level)
        {
            if (level == NgLogLevel.Debug) return "DEBUG";
            if (level == NgLogLevel.Info) return "INFO";
            if (level == NgLogLevel.Warn) return "WARN";
            return "ERROR";
        }

        private static string NormalizeLogCategory(string category)
        {
            string c = string.IsNullOrEmpty(category) ? "MAINT" : category.Trim().ToUpperInvariant();
            for (int i = 0; i < NgLogCategoryList.Length; i++)
                if (NgLogCategoryList[i] == c) return c;
            return "MAINT";
        }

        private static void WriteLogToConsole(NgLogLevel level, string line)
        {
            try
            {
                if (_logConsoleMode == 0) return;
                if (_logConsoleMode == 1 && level < NgLogLevel.Warn) return;
                if (_logConsoleMode == 2 && level < NgLogLevel.Error) return;
                ConsoleColor old = Console.ForegroundColor;
                try
                {
                    if (level == NgLogLevel.Error) Console.ForegroundColor = ConsoleColor.Red;
                    else if (level == NgLogLevel.Warn) Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine(line);
                }
                finally
                {
                    try { Console.ForegroundColor = old; } catch { }
                }
            }
            catch { }
        }

        // 启动横幅: 默认仅横幅 + WARN/ERROR 上控制台；off 时完全静默，但横幅仍写入文件
        private static void NgBanner(string text)
        {
            try
            {
                if (_logConsoleMode != 0)
                {
                    try { Console.WriteLine(text); } catch { }
                }
                EnqueueLogLine(BuildLogLine(NgLogLevel.Info, "STARTUP", "BANNER " + (text == null ? "" : text), null, null));
            }
            catch { }
        }

        private static bool IsSensitiveLogKey(string key)
        {
            if (string.IsNullOrEmpty(key)) return false;
            string k = key.Trim().Trim('"').Trim('\'').ToLowerInvariant();
            StringBuilder compact = new StringBuilder(k.Length);
            for (int i = 0; i < k.Length; i++)
            {
                char ch = k[i];
                if (ch == '_' || ch == '-' || ch == '.' || ch == ' ' || ch == '\t') continue;
                compact.Append(ch);
            }
            string s = compact.ToString();
            if (s.Length == 0) return false;
            for (int i = 0; i < NgSensitiveLogKeys.Length; i++)
            {
                string sk = NgSensitiveLogKeys[i];
                if (s.IndexOf(sk, StringComparison.Ordinal) >= 0) return true;
            }
            return false;
        }

        private static string MaskSensitiveValues(string text)
        {
            if (string.IsNullOrEmpty(text)) return "";
            // 1) JSON 形式 "password":"xxx"
            int scan = 0;
            while (scan < text.Length)
            {
                int q1 = text.IndexOf('"', scan);
                if (q1 < 0) break;
                int q2 = text.IndexOf('"', q1 + 1);
                if (q2 < 0) break;
                string key = text.Substring(q1 + 1, q2 - q1 - 1);
                int p = q2 + 1;
                while (p < text.Length && (text[p] == ' ' || text[p] == '\t')) p++;
                if (p < text.Length && text[p] == ':')
                {
                    p++;
                    while (p < text.Length && (text[p] == ' ' || text[p] == '\t')) p++;
                    if (IsSensitiveLogKey(key))
                    {
                        int end = p;
                        if (end < text.Length && text[end] == '"')
                        {
                            end++;
                            while (end < text.Length && text[end] != '"') end++;
                            if (end < text.Length) end++;
                        }
                        else
                        {
                            while (end < text.Length && text[end] != ',' && text[end] != '}' && text[end] != ' ' && text[end] != ';' && text[end] != '&') end++;
                        }
                        text = text.Substring(0, p) + "***" + text.Substring(end);
                        scan = p + 3;
                        continue;
                    }
                    scan = p;
                    continue;
                }
                scan = q2 + 1;
            }
            // 2) key=value 形式
            int i = 0;
            while (i < text.Length)
            {
                int eq = text.IndexOf('=', i);
                if (eq < 0) break;
                int ks = eq - 1;
                while (ks >= 0)
                {
                    char c = text[ks];
                    if (char.IsLetterOrDigit(c) || c == '_' || c == '-' || c == '.') ks--;
                    else break;
                }
                string key = text.Substring(ks + 1, eq - ks - 1);
                if (IsSensitiveLogKey(key))
                {
                    int vs = eq + 1;
                    while (vs < text.Length && (text[vs] == ' ' || text[vs] == '\t')) vs++;
                    int ve = vs;
                    if (ve < text.Length && text[ve] == '"')
                    {
                        ve++;
                        while (ve < text.Length && text[ve] != '"') ve++;
                        if (ve < text.Length) ve++;
                    }
                    else
                    {
                        while (ve < text.Length)
                        {
                            char c = text[ve];
                            if (c == ' ' || c == ';' || c == '&' || c == '|' || c == ',' || c == '}' || c == ']' || c == '\r' || c == '\n') break;
                            ve++;
                        }
                    }
                    text = text.Substring(0, vs) + "***" + text.Substring(ve);
                    i = vs + 3;
                    continue;
                }
                i = eq + 1;
            }
            return text;
        }

        private static string MaskLogText(string text)
        {
            if (text == null) return "";
            string s = text.Replace("\r", " ").Replace("\n", " ");
            if (s.Length > NgLogMessageMaxChars) s = s.Substring(0, NgLogMessageMaxChars) + "...(truncated)";
            try { s = MaskSensitiveValues(s); } catch { }
            return s;
        }

        private static string MaskLogKv(string entry)
        {
            if (entry == null) return "";
            string e = entry.Trim();
            int eq = e.IndexOf('=');
            if (eq > 0 && IsSensitiveLogKey(e.Substring(0, eq)))
                return e.Substring(0, eq + 1) + "***";
            return MaskLogText(e);
        }

        private static void LogWriterLoop()
        {
            while (true)
            {
                List<string> batch = null;
                try
                {
                    lock (_logLock)
                    {
                        if (_logQueue.Count == 0) Monitor.Wait(_logLock, 1000);
                        if (_logQueue.Count > 0)
                        {
                            batch = new List<string>(_logQueue.Count);
                            while (_logQueue.Count > 0) batch.Add(_logQueue.Dequeue());
                        }
                    }
                }
                catch { }
                if (batch == null || batch.Count == 0) continue;
                try { WriteLogBatch(batch); }
                catch (Exception ex) { LogWriterFailure(ex); }
            }
        }

        private static void WriteLogBatch(List<string> lines)
        {
            if (lines == null || lines.Count == 0) return;
            lock (_logWriteLock)
            {
                try
                {
                    string dir = ServerLogDir();
                    if (string.IsNullOrEmpty(dir)) return;
                    int today = LogDayStampInt();
                    if (_logWriter == null || _logActiveDay != today)
                    {
                        OpenLogWriter(today, dir);
                        if (_logWriter == null) return;
                    }
                    for (int i = 0; i < lines.Count; i++)
                    {
                        string line = lines[i];
                        int bytes = Encoding.UTF8.GetByteCount(line) + 2;
                        _logWriter.WriteLine(line);
                        _logActiveSize += bytes;
                    }
                    _logWriter.Flush();
                }
                catch
                {
                    try { CloseLogWriter(); } catch { }
                    throw;
                }
            }
        }

        private static void OpenLogWriter(int day, string dir)
        {
            CloseLogWriter();
            try
            {
                if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
                string path = Path.Combine(dir, "server_" + day.ToString("D8") + ".log");
                FileStream fs = new FileStream(path, FileMode.Append, FileAccess.Write,
                    FileShare.ReadWrite | FileShare.Delete);
                long len = 0;
                try { len = fs.Length; } catch { }
                StreamWriter sw = new StreamWriter(fs, new UTF8Encoding(false));
                sw.AutoFlush = false;
                _logWriter = sw;
                _logActivePath = path;
                _logActiveDay = day;
                _logActiveSize = len;
            }
            catch
            {
                CloseLogWriter();
                throw;
            }
        }

        private static void CloseLogWriter()
        {
            try
            {
                if (_logWriter != null)
                {
                    _logWriter.Flush();
                    _logWriter.Close();
                }
            }
            catch { }
            _logWriter = null;
            _logActivePath = null;
            _logActiveDay = 0;
            _logActiveSize = 0;
        }

        private static void LogWriterFailure(Exception ex)
        {
            try
            {
                _logDropped++;
                if ((DateTime.Now - _logLastErrorUtc).TotalSeconds < 30) return;
                _logLastErrorUtc = DateTime.Now;
                if (_logConsoleMode != 0)
                {
                    try
                    {
                        ConsoleColor old = Console.ForegroundColor;
                        Console.ForegroundColor = ConsoleColor.Yellow;
                        Console.WriteLine("[WARN ][MAINT] 日志文件写入失败(业务不受影响): " + ex.Message);
                        Console.ForegroundColor = old;
                    }
                    catch { }
                }
            }
            catch { }
        }

        // v2.29: 只按天保留 90 天，不设单日/总量大小上限（不删当天活动文件）
        private static int CleanupServerLogs()
        {
            int deleted = 0;
            try
            {
                string dir = ServerLogDir();
                if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return 0;
                string[] files = Directory.GetFiles(dir, "server_*.log");
                if (files == null || files.Length == 0) return 0;
                string todayPath = Path.Combine(dir, "server_" + LogDayStamp() + ".log");
                DateTime cutoff = DateTime.Now.Date.AddDays(-NgLogKeepDays);
                for (int i = 0; i < files.Length; i++)
                {
                    string f = files[i];
                    if (string.Equals(f, todayPath, StringComparison.OrdinalIgnoreCase)) continue;
                    bool expired = false;
                    try { expired = File.GetLastWriteTime(f) < cutoff; } catch { }
                    if (expired) { try { File.Delete(f); deleted++; } catch { } }
                }
            }
            catch { }
            return deleted;
        }

        // 心跳按分钟聚合为 DEBUG，避免 5000 台终端把日志刷爆
        private static void HeartbeatLogTick()
        {
            try
            {
                Interlocked.Increment(ref _hbCounter);
                if (_hbLastLogUtc != DateTime.MinValue &&
                    (DateTime.Now - _hbLastLogUtc).TotalSeconds < 60) return;
                long n = Interlocked.Exchange(ref _hbCounter, 0);
                _hbLastLogUtc = DateTime.Now;
                if (n > 0) NgDebug("HEARTBEAT", "心跳聚合（约一分钟）", new string[] { "count=" + n });
            }
            catch { }
        }

        // 同一终端 60 秒内只记一条篡改告警，避免持续篡改时刷屏
        private static bool ShouldLogTamper(string deviceKey)
        {
            try
            {
                lock (_tamperLogLock)
                {
                    DateTime last;
                    if (_tamperLogTimes.TryGetValue(deviceKey, out last) &&
                        (DateTime.Now - last).TotalMinutes < 1) return false;
                    if (_tamperLogTimes.Count > 5000) _tamperLogTimes.Clear();
                    _tamperLogTimes[deviceKey] = DateTime.Now;
                    return true;
                }
            }
            catch { return true; }
        }

        private static string NormalizeLogDate(string date)
        {
            string d = date == null ? "" : date.Trim();
            if (d.Length == 8)
            {
                bool digits = true;
                for (int i = 0; i < 8; i++)
                {
                    if (d[i] < '0' || d[i] > '9') { digits = false; break; }
                }
                if (digits) return d;
            }
            return LogDayStamp();
        }

        private static string NormalizeLogLevelFilter(string level)
        {
            string lv = level == null ? "" : level.Trim().ToUpperInvariant();
            if (lv.Length == 0 || lv == "ALL") return "";
            if (lv == "WARNING") return "WARN";
            if (lv == "DEBUG" || lv == "INFO" || lv == "WARN" || lv == "ERROR") return lv;
            return "";
        }

        private static string NormalizeLogCategoryFilter(string category)
        {
            string c = category == null ? "" : category.Trim().ToUpperInvariant();
            if (c.Length == 0 || c == "ALL") return "";
            for (int i = 0; i < NgLogCategoryList.Length; i++)
                if (NgLogCategoryList[i] == c) return c;
            return "";
        }

        private static ServerLogEntry ParseServerLogLine(string line)
        {
            if (line == null || line.Length < 34) return null;
            if (line[4] != '-' || line[7] != '-' || line[10] != ' ' ||
                line[13] != ':' || line[16] != ':' || line[19] != '.') return null;
            ServerLogEntry e = new ServerLogEntry();
            e.Time = line.Substring(0, 23);
            int p = 23;
            while (p < line.Length && line[p] == ' ') p++;
            if (p >= line.Length || line[p] != '[') return null;
            int e1 = line.IndexOf(']', p + 1);
            if (e1 < 0) return null;
            e.Level = line.Substring(p + 1, e1 - p - 1).Trim();
            p = e1 + 1;
            if (p >= line.Length || line[p] != '[') return null;
            int e2 = line.IndexOf(']', p + 1);
            if (e2 < 0) return null;
            e.Category = line.Substring(p + 1, e2 - p - 1).Trim();
            p = e2 + 1;
            while (p < line.Length && line[p] == ' ') p++;
            e.Message = p < line.Length ? line.Substring(p) : "";
            if (e.Level.Length == 0 || e.Category.Length == 0) return null;
            return e;
        }

        // HttpListener 在中文 Windows/.NET 3.5 下可能按系统 ACP 解码 QueryString，
        // 导致 encodeURIComponent 的中文 q 变成乱码。这里从 Url.Query 原始串按 UTF-8 解码。
        private static string GetLogQueryValue(HttpListenerRequest request, string name)
        {
            try
            {
                string query = request == null || request.Url == null ? null : request.Url.Query;
                if (!string.IsNullOrEmpty(query))
                {
                    if (query.Length > 0 && query[0] == '?') query = query.Substring(1);
                    string[] parts = query.Split('&');
                    for (int i = 0; i < parts.Length; i++)
                    {
                        string part = parts[i];
                        if (part == null || part.Length == 0) continue;
                        int eq = part.IndexOf('=');
                        string rawName = eq >= 0 ? part.Substring(0, eq) : part;
                        string decodedName;
                        try { decodedName = Uri.UnescapeDataString(rawName); }
                        catch { decodedName = rawName; }
                        if (!string.Equals(decodedName, name, StringComparison.OrdinalIgnoreCase)) continue;
                        string rawValue = eq >= 0 ? part.Substring(eq + 1) : "";
                        // 兼容 application/x-www-form-urlencoded 的 + 号空格；先把 + 换 %20 再统一解码
                        rawValue = rawValue.Replace("+", "%20");
                        try { return Uri.UnescapeDataString(rawValue); }
                        catch { return rawValue; }
                    }
                }
            }
            catch { }
            try { return request == null || request.QueryString == null ? null : request.QueryString[name]; }
            catch { return null; }
        }

        // 只从文件尾部倒读（最多 8MB），禁止 ReadAllLines 整文件；文件不存在返回空数组
        private static string BuildServerLogsJson(int limit, string level, string category, string q,
            string date, bool opsOnly, out int matchedCount, out int returnedCount)
        {
            matchedCount = 0;
            returnedCount = 0;
            if (limit <= 0) limit = 200;
            if (limit > 2000) limit = 2000;
            string dateStamp = NormalizeLogDate(date);
            string levelFilter = NormalizeLogLevelFilter(level);
            string categoryFilter = NormalizeLogCategoryFilter(category);
            string keyword = q == null ? "" : q.Trim();
            List<ServerLogEntry> picked = new List<ServerLogEntry>();
            int totalCount = 0;
            try
            {
                string dir = ServerLogDir();
                string path = Path.Combine(dir, "server_" + dateStamp + ".log");
                if (File.Exists(path))
                {
                    using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                        FileShare.ReadWrite | FileShare.Delete))
                    {
                        long len = fs.Length;
                        long start = len > NgLogReadMaxBytes ? len - NgLogReadMaxBytes : 0;
                        if (start > 0) fs.Seek(start, SeekOrigin.Begin);
                        int cap = (int)(len - start);
                        if (cap < 0) cap = 0;
                        byte[] buf = new byte[cap];
                        int read = 0;
                        while (read < cap)
                        {
                            int n = fs.Read(buf, read, cap - read);
                            if (n <= 0) break;
                            read += n;
                        }
                        string text = Encoding.UTF8.GetString(buf, 0, read);
                        if (start > 0)
                        {
                            int nl = text.IndexOf('\n');
                            if (nl >= 0) text = text.Substring(nl + 1);
                            else text = "";
                        }
                        string[] lines = text.Split('\n');
                        for (int i = lines.Length - 1; i >= 0; i--)
                        {
                            string line = lines[i];
                            if (line == null || line.Length == 0) continue;
                            if (line[line.Length - 1] == '\r') line = line.Substring(0, line.Length - 1);
                            ServerLogEntry entry = ParseServerLogLine(line);
                            if (entry == null) continue;
                            totalCount++;
                            if (levelFilter.Length > 0 && !string.Equals(entry.Level, levelFilter, StringComparison.OrdinalIgnoreCase)) continue;
                            if (categoryFilter.Length > 0 && !string.Equals(entry.Category, categoryFilter, StringComparison.OrdinalIgnoreCase)) continue;
                            if (opsOnly && !IsOpsLogCategory(entry.Category)) continue;
                            if (keyword.Length > 0 && entry.Message.IndexOf(keyword, StringComparison.OrdinalIgnoreCase) < 0) continue;
                            matchedCount++;
                            if (picked.Count < limit) picked.Add(entry);
                        }
                    }
                }
            }
            catch { }
            StringBuilder sb = new StringBuilder(1024);
            sb.Append("{\"success\":true,\"data\":[");
            for (int i = 0; i < picked.Count; i++)
            {
                if (i > 0) sb.Append(',');
                ServerLogEntry e = picked[i];
                sb.Append("{\"time\":\"").Append(JsonEscape(e.Time))
                  .Append("\",\"level\":\"").Append(JsonEscape(e.Level))
                  .Append("\",\"category\":\"").Append(JsonEscape(e.Category))
                  .Append("\",\"message\":\"").Append(JsonEscape(e.Message)).Append("\"}");
            }
            sb.Append("],\"stats\":{\"lines\":").Append(totalCount)
              .Append(",\"matched\":").Append(matchedCount)
              .Append(",\"date\":\"").Append(dateStamp).Append("\"}");
            sb.Append(",\"lastLines\":").Append(picked.Count).Append('}');
            returnedCount = picked.Count;
            return sb.ToString();
        }

        #endregion

        #region TCP High-Concurrency Server Engine

        private static void StartTcpServer()
        {
            TcpListener listener = null;
            try
            {
                listener = new TcpListener(IPAddress.Any, _tcpPort);
                listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                listener.Start(500); // Set backlog queue to 500 for connection bursts
                NgInfo("TCP", "TCP 实时下发服务已启动", new string[] { "port=" + _tcpPort, "backlog=500" });

                while (true)
                {
                    TcpClient client = listener.AcceptTcpClient();
                    // Configure socket level buffer and keep-alive
                    client.NoDelay = true;
                    client.SendTimeout = 2000;
                    client.ReceiveTimeout = 15000;

                    // v2.26: 超过兼容上限的旧客户端直接拒绝; 它们仍可走心跳拉策略
                    if (Interlocked.Increment(ref _tcpConnCount) > MaxTcpConnections)
                    {
                        Interlocked.Decrement(ref _tcpConnCount);
                        try { client.Close(); } catch { }
                        continue;
                    }
                    lock (_tcpLock)
                    {
                        _connectedTcpClients.Add(client);
                    }
                    ThreadPool.QueueUserWorkItem(HandleTcpClient, client);
                }
            }
            catch (Exception ex)
            {
                NgError("TCP", "TCP 实时下发服务异常退出", ex);
            }
        }

        private static void HandleTcpClient(object obj)
        {
            TcpClient client = (TcpClient)obj;
            string clientEndpoint = "Unknown";
            try
            {
                if (client.Client != null && client.Client.RemoteEndPoint != null)
                {
                    clientEndpoint = client.Client.RemoteEndPoint.ToString();
                }
            }
            catch { }

            try
            {
                NetworkStream stream = client.GetStream();
                byte[] buffer = new byte[4096];

                // Send current policy immediately on initial connection from memory cache
                byte[] initialData = null;
                lock (_configLock)
                {
                    initialData = Encoding.UTF8.GetBytes(InjectPolicyMeta(_currentConfigJson) + "\n");
                }
                stream.Write(initialData, 0, initialData.Length);

                while (client.Connected)
                {
                    int bytesRead = stream.Read(buffer, 0, buffer.Length);
                    if (bytesRead <= 0) break;
                }
            }
            catch { }
            finally
            {
                lock (_tcpLock)
                {
                    _connectedTcpClients.Remove(client);
                }
                try { client.Close(); } catch { }
                Interlocked.Decrement(ref _tcpConnCount);
            }
        }

        private static void BroadcastPolicyToTcpClients(string policyJson)
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                byte[] data = Encoding.UTF8.GetBytes(policyJson + "\n");
                List<TcpClient> snapshot = null;
                lock (_tcpLock)
                {
                    snapshot = new List<TcpClient>(_connectedTcpClients);
                }

                if (snapshot.Count == 0) return;

                List<TcpClient> failedClients = new List<TcpClient>();

                foreach (TcpClient client in snapshot)
                {
                    try
                    {
                        if (client.Connected)
                        {
                            NetworkStream stream = client.GetStream();
                            stream.Write(data, 0, data.Length);
                        }
                        else
                        {
                            failedClients.Add(client);
                        }
                    }
                    catch
                    {
                        failedClients.Add(client);
                    }
                }

                // Clean up disconnected clients
                if (failedClients.Count > 0)
                {
                    lock (_tcpLock)
                    {
                        foreach (TcpClient bad in failedClients)
                        {
                            _connectedTcpClients.Remove(bad);
                            try { bad.Close(); } catch { }
                        }
                    }
                }
            });
        }

        #endregion

        #region 批次A公共辅助 (FIX C1/C6/C7/C8/C14)

        // FIX C1: 关闭控制台 QuickEdit —— 否则管理员在窗口里点选文本会让进程内所有
        //         控制台输出阻塞到按 Esc/回车（WARN/ERROR 镜像与启动横幅会输出）。
        private static void DisableConsoleQuickEdit()
        {
            try
            {
                // FIX-B §3: Mono/Linux 没有 kernel32，先做平台守卫，避免 DllNotFoundException 噪音
                if (Environment.OSVersion.Platform != PlatformID.Win32NT) return;
                IntPtr h = GetStdHandle(-10); // STD_INPUT_HANDLE
                int mode;
                if (h == IntPtr.Zero || !GetConsoleMode(h, out mode)) return;
                mode &= ~0x0040; // ENABLE_QUICK_EDIT_MODE
                mode &= ~0x0020; // ENABLE_INSERT_MODE
                mode |= 0x0080;  // ENABLE_EXTENDED_FLAGS
                SetConsoleMode(h, mode);
            }
            catch { }
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll")]
        private static extern IntPtr GetStdHandle(int nStdHandle);
        [System.Runtime.InteropServices.DllImport("kernel32.dll")]
        private static extern bool GetConsoleMode(IntPtr hConsoleHandle, out int lpMode);
        [System.Runtime.InteropServices.DllImport("kernel32.dll")]
        private static extern bool SetConsoleMode(IntPtr hConsoleHandle, int dwMode);

        // FIX C7: 有上限的 body 读取 —— 超过 limitBytes 返回 null（调用方回 413），
        //         取代原来无上限的 ReadToEnd()，避免大 body / 慢请求打爆内存。
        private static string ReadBodyLimited(Stream input, int limitBytes)
        {
            if (input == null) return "";
            try
            {
                byte[] buf = new byte[8192];
                System.IO.MemoryStream ms = new System.IO.MemoryStream();
                int total = 0, n;
                while ((n = input.Read(buf, 0, buf.Length)) > 0)
                {
                    total += n;
                    if (total > limitBytes) return null;
                    ms.Write(buf, 0, n);
                }
                return Encoding.UTF8.GetString(ms.ToArray());
            }
            catch { return ""; }
        }

        private static byte[] ReadBytesLimited(Stream input, int limitBytes)
        {
            if (input == null) return new byte[0];
            try
            {
                byte[] buf = new byte[64 * 1024];
                using (MemoryStream ms = new MemoryStream())
                {
                    int total = 0, n;
                    while ((n = input.Read(buf, 0, buf.Length)) > 0)
                    {
                        total += n;
                        if (total > limitBytes) return null;
                        ms.Write(buf, 0, n);
                    }
                    return ms.ToArray();
                }
            }
            catch { return null; }
        }

        // FIX C7: 统一的 JSON 错误响应（早退路径必须自己关闭 response）
        private static void ReplyError(HttpListenerContext context, int status, string error)
        {
            try
            {
                HttpListenerResponse r = context.Response;
                r.StatusCode = status;
                r.ContentType = "application/json; charset=utf-8";
                byte[] b = Encoding.UTF8.GetBytes("{\"success\":false,\"error\":\"" + JsonEscape(error) + "\"}");
                r.ContentLength64 = b.Length;
                r.OutputStream.Write(b, 0, b.Length);
                r.Close();
            }
            catch { try { context.Response.Abort(); } catch { } }
        }

        // FIX C6: 静态服务 404（由 ServeStaticOrConsole 返回后统一 Close）
        private static void SetNotFound(HttpListenerResponse response)
        {
            try { response.StatusCode = 404; response.ContentLength64 = 0; } catch { }
        }

        // FIX C14: 原子写 —— 临时文件 + File.Replace；目标不存在或 Replace 失败时回退 Move。
        private static void WriteFileAtomic(string path, string content)
        {
            try
            {
                string tmp = path + ".tmp";
                string bak = path + ".bak";
                File.WriteAllText(tmp, content == null ? "" : content, Encoding.UTF8);
                if (File.Exists(path))
                {
                    try { File.Replace(tmp, path, bak); return; }
                    catch
                    {
                        // 某些文件系统 / 跨卷场景不支持 Replace：保留 tmp，绝不先删原文件
                        try { File.Move(tmp, path); } catch { }
                        return;
                    }
                }
                File.Move(tmp, path);
            }
            catch { }
        }

        // FIX C7: 字节数组 SHA256（取证上传校验客户端上报的 sha256，与字符串版本并存）
        private static string Sha256HexBytes(byte[] data)
        {
            try
            {
                using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
                {
                    byte[] hash = sha.ComputeHash(data == null ? new byte[0] : data);
                    StringBuilder sb = new StringBuilder(hash.Length * 2);
                    foreach (byte b in hash) sb.Append(b.ToString("x2"));
                    return sb.ToString();
                }
            }
            catch { return ""; }
        }

        // 服务端存证清理配置独立于下发给客户端的 shot_vault_* 策略。
        // 配额必须大于 0；保留天数允许为 0（仅禁用按天清理，配额仍然有效）。
        private static int ReadEvidenceEnvironment(string name, int defaultValue, bool allowZero)
        {
            string raw = null;
            try { raw = Environment.GetEnvironmentVariable(name); } catch { }
            int value;
            if (!int.TryParse(raw, out value) || value < 0 || (!allowZero && value == 0)) return defaultValue;
            return value;
        }

        private static int EvidenceRetentionDays
        {
            get
            {
                int days = ReadEvidenceEnvironment("NG_EVIDENCE_DAYS", 90, true);
                return days <= 3650 ? days : 90;
            }
        }

        private static long EvidenceMaxBytes
        {
            get { return 1024L * 1024L * ReadEvidenceEnvironment("NG_EVIDENCE_MAX_MB", 20480, false); }
        }

        private static void TrimEvidenceDir(long maxBytes)
        {
            try { TrimEvidenceDir(EvidencePath(), maxBytes, EvidenceRetentionDays); }
            catch { }
        }

        private static readonly object _evidenceCleanupLock = new object();

        private static void TrimEvidenceDir(string dir, long maxBytes, int keepDays)
        {
            lock (_evidenceCleanupLock) { TrimEvidenceDirLocked(dir, maxBytes, keepDays); }
        }

        private static void TrimEvidenceDirLocked(string dir, long maxBytes, int keepDays)
        {
            if (!Directory.Exists(dir)) return;
            string[] files = Directory.GetFiles(dir, "*.png", SearchOption.TopDirectoryOnly);
            if (files.Length == 0) return;

            List<string> alive = new List<string>(files.Length);
            DateTime cutoff = DateTime.UtcNow.AddDays(-keepDays);
            long total = 0;
            for (int i = 0; i < files.Length; i++)
            {
                long len = 0;
                try { len = new FileInfo(files[i]).Length; } catch { }
                if (keepDays > 0)
                {
                    try
                    {
                        if (File.GetLastWriteTimeUtc(files[i]) < cutoff)
                        {
                            File.Delete(files[i]);
                            try { string sidecar = files[i] + ".meta.json"; if (File.Exists(sidecar)) File.Delete(sidecar); } catch { }
                            continue;
                        }
                    }
                    catch { }
                }
                alive.Add(files[i]);
                total += len;
            }
            if (total <= maxBytes) return;

            string[] ordered = alive.ToArray();
            Array.Sort(ordered, delegate(string a, string b)
            {
                long ta = 0, tb = 0;
                try { ta = File.GetLastWriteTimeUtc(a).Ticks; } catch { }
                try { tb = File.GetLastWriteTimeUtc(b).Ticks; } catch { }
                return ta.CompareTo(tb);
            });
            for (int i = 0; i < ordered.Length && total > maxBytes; i++)
            {
                try
                {
                    long len = new FileInfo(ordered[i]).Length;
                    File.Delete(ordered[i]);
                    try { string sidecar = ordered[i] + ".meta.json"; if (File.Exists(sidecar)) File.Delete(sidecar); } catch { }
                    total -= len;
                }
                catch { }
            }
        }

        // ── FIX C14: 登录失败按源 IP 限速（5 次/5 分钟 → 429，内存字典定时清理）──
        private class LoginFailInfo { public int Count; public DateTime WindowStartUtc; public DateTime BlockedUntilUtc; }
        private static readonly Dictionary<string, LoginFailInfo> _loginFails = new Dictionary<string, LoginFailInfo>();
        private static readonly object _loginFailLock = new object();
        private const int LoginFailLimit = 5;
        private static readonly TimeSpan LoginFailWindow = TimeSpan.FromMinutes(5);

        private static bool IsLoginBlocked(string ip)
        {
            try
            {
                lock (_loginFailLock)
                {
                    LoginFailInfo fi;
                    if (!_loginFails.TryGetValue(ip ?? "", out fi) || fi == null) return false;
                    return fi.BlockedUntilUtc > DateTime.UtcNow;
                }
            }
            catch { return false; }
        }

        private static void ClearLoginFails(string ip)
        {
            try { lock (_loginFailLock) { _loginFails.Remove(ip ?? ""); } } catch { }
        }

        private static void RecordLoginFailure(string ip)
        {
            try
            {
                string key = ip ?? "";
                lock (_loginFailLock)
                {
                    LoginFailInfo fi;
                    if (!_loginFails.TryGetValue(key, out fi) || fi == null)
                    {
                        fi = new LoginFailInfo();
                        fi.WindowStartUtc = DateTime.UtcNow;
                        _loginFails[key] = fi;
                    }
                    if (DateTime.UtcNow - fi.WindowStartUtc > LoginFailWindow)
                    {
                        fi.Count = 0;
                        fi.WindowStartUtc = DateTime.UtcNow;
                    }
                    fi.Count++;
                    if (fi.Count >= LoginFailLimit) fi.BlockedUntilUtc = DateTime.UtcNow.Add(LoginFailWindow);
                }
            }
            catch { }
        }

        // FIX C14: 定时清理过期的登录失败记录（由 5s 刷盘定时器顺带调用）
        private static void CleanupLoginFails()
        {
            try
            {
                lock (_loginFailLock)
                {
                    if (_loginFails.Count == 0) return;
                    List<string> dead = new List<string>();
                    foreach (KeyValuePair<string, LoginFailInfo> kv in _loginFails)
                    {
                        LoginFailInfo fi = kv.Value;
                        if (fi == null) { dead.Add(kv.Key); continue; }
                        bool expired = fi.BlockedUntilUtc > DateTime.MinValue
                                     ? fi.BlockedUntilUtc < DateTime.UtcNow
                                     : (DateTime.UtcNow - fi.WindowStartUtc) > LoginFailWindow;
                        if (expired) dead.Add(kv.Key);
                    }
                    for (int i = 0; i < dead.Count; i++) _loginFails.Remove(dead[i]);
                }
            }
            catch { }
        }

        #endregion

        #region 批次B: 热路径缓存 / 保留期 / 客户端错误上报 (FIX-B B-6 / B-7 / §2.2)

        // ── B-6: 数据版本号 —— 策略/定向/分组/注册表结构性变化时自增，缓存整体失效 ──
        private static int _policyDataVersion = 0;
        private static int _registryDataVersion = 0;
        private static void BumpPolicyDataVersion() { try { Interlocked.Increment(ref _policyDataVersion); } catch { } }
        private static void BumpRegistryDataVersion()
        {
            try { Interlocked.Increment(ref _registryDataVersion); } catch { }
            _registryDirty = true;
        }

        // ── B-6a: /api/clients 全量快照缓存（仅 limit==0；≤2s TTL 或版本变化失效）──
        //   5000 行序列化一次约 0.15~0.5s CPU，控制台每 10s 轮询时复用同一份结果；
        //   gzip 结果一起缓存，避免每次轮询重复压缩 2~3MB。
        private class ClientsSnapshot
        {
            public string Json;
            public byte[] Gzip;
            public int RegistryVer;
            public int PolicyVer;
            public DateTime AtUtc;
        }
        private static ClientsSnapshot _clientsSnapshot = null;
        private static readonly object _clientsSnapshotLock = new object();
        private const int ClientsSnapshotTtlMs = 2000;

        private static byte[] GzipCompressText(string text)
        {
            try
            {
                byte[] raw = Encoding.UTF8.GetBytes(text == null ? "" : text);
                using (MemoryStream ms = new MemoryStream())
                {
                    using (GZipStream gz = new GZipStream(ms, CompressionMode.Compress, true))
                    {
                        gz.Write(raw, 0, raw.Length);
                    }
                    return ms.ToArray();
                }
            }
            catch { return new byte[0]; }
        }

        // 全量快照入口（limit>0 维持原行为，不做缓存；控制台主路径 limit==0）
        private static string GetClientsJson(int limit)
        {
            if (limit > 0) return BuildClientsJson(limit);
            try
            {
                int rv = _registryDataVersion;
                int pv = _policyDataVersion;
                ClientsSnapshot snap;
                lock (_clientsSnapshotLock) { snap = _clientsSnapshot; }
                if (snap != null && snap.RegistryVer == rv && snap.PolicyVer == pv &&
                    (DateTime.UtcNow - snap.AtUtc).TotalMilliseconds <= ClientsSnapshotTtlMs)
                    return snap.Json;
                string json = BuildClientsJson(0);
                lock (_clientsSnapshotLock)
                {
                    _clientsSnapshot = new ClientsSnapshot();
                    _clientsSnapshot.Json = json;
                    _clientsSnapshot.RegistryVer = rv;
                    _clientsSnapshot.PolicyVer = pv;
                    _clientsSnapshot.AtUtc = DateTime.UtcNow;
                }
                return json;
            }
            catch { return BuildClientsJson(0); }
        }

        private static byte[] GetClientsGzipCached(int limit, string json)
        {
            if (limit == 0)
            {
                try
                {
                    lock (_clientsSnapshotLock)
                    {
                        if (_clientsSnapshot != null && object.ReferenceEquals(_clientsSnapshot.Json, json) &&
                            _clientsSnapshot.Gzip != null)
                            return _clientsSnapshot.Gzip;
                    }
                    byte[] packed = GzipCompressText(json);
                    lock (_clientsSnapshotLock)
                    {
                        if (_clientsSnapshot != null && object.ReferenceEquals(_clientsSnapshot.Json, json))
                            _clientsSnapshot.Gzip = packed;
                    }
                    return packed;
                }
                catch { }
            }
            return GzipCompressText(json);
        }

        // ── B-6b: 心跳热路径结果缓存（定向命中 / 分组名；TTL 10s + 版本失效；每类 ≤5000 键）──
        private class ResolveCacheEntry
        {
            public object Value;
            public int PolicyVer;
            public DateTime AtUtc;
        }
        private static readonly Dictionary<string, ResolveCacheEntry> _targetedResolveCache =
            new Dictionary<string, ResolveCacheEntry>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, ResolveCacheEntry> _groupResolveCache =
            new Dictionary<string, ResolveCacheEntry>(StringComparer.OrdinalIgnoreCase);
        private static readonly object _resolveCacheLock = new object();
        private const int ResolveCacheTtlMs = 10000;
        private const int ResolveCacheMax = 5000; // 每类缓存键上限，超限整体清空（有界内存）

        // 终端身份在心跳、KV 拉取、有效策略预览与注册表解析中共用。
        // deviceId 是稳定设备标识，host: 规则只匹配心跳/查询里的 hostname，二者不得混用。
        private sealed class EndpointIdentity
        {
            public string DeviceId;
            public string Hostname;
            public string Username;
            public string ReportedIp;
            public string RemoteIp;
            public string EffectiveIp { get { return string.IsNullOrEmpty(ReportedIp) ? RemoteIp : ReportedIp; } }
        }

        private static string IdentityPart(string value)
        {
            return value == null ? "" : value.Trim();
        }

        private static EndpointIdentity MakeEndpointIdentity(string deviceId, string hostname,
            string username, string reportedIp, string remoteIp)
        {
            EndpointIdentity identity = new EndpointIdentity();
            identity.DeviceId = IdentityPart(deviceId);
            identity.Hostname = IdentityPart(hostname);
            identity.Username = IdentityPart(username);
            identity.ReportedIp = IdentityPart(reportedIp);
            identity.RemoteIp = IdentityPart(remoteIp);
            return identity;
        }

        private static EndpointIdentity EndpointIdentityFromJson(string json, string remoteIp)
        {
            return MakeEndpointIdentity(ExtractJsonVal(json, "deviceId"), ExtractJsonVal(json, "hostname"),
                ExtractJsonVal(json, "username"), ExtractJsonVal(json, "ip"), remoteIp);
        }

        private static EndpointIdentity EndpointIdentityFromRequest(HttpListenerRequest request, string remoteIp)
        {
            return MakeEndpointIdentity(request.QueryString["deviceId"], request.QueryString["hostname"],
                request.QueryString["username"], request.QueryString["ip"], remoteIp);
        }

        private static TargetedPolicy ResolveTargetedPolicyCached(EndpointIdentity identity)
        {
            if (identity == null) identity = MakeEndpointIdentity("", "", "", "", "");
            string key = (identity.DeviceId ?? "") + "|" + (identity.Hostname ?? "") + "|" +
                         (identity.Username ?? "") + "|" + (identity.ReportedIp ?? "") + "|" + (identity.RemoteIp ?? "");
            int ver = _policyDataVersion;
            try
            {
                lock (_resolveCacheLock)
                {
                    ResolveCacheEntry e;
                    if (_targetedResolveCache.TryGetValue(key, out e) && e != null &&
                        e.PolicyVer == ver && (DateTime.UtcNow - e.AtUtc).TotalMilliseconds <= ResolveCacheTtlMs)
                        return (TargetedPolicy)e.Value;
                }
            }
            catch { }
            TargetedPolicy hit = ResolveTargetedPolicy(identity);
            try
            {
                lock (_resolveCacheLock)
                {
                    if (_targetedResolveCache.Count >= ResolveCacheMax) _targetedResolveCache.Clear();
                    ResolveCacheEntry e = new ResolveCacheEntry();
                    e.Value = hit;
                    e.PolicyVer = ver;
                    e.AtUtc = DateTime.UtcNow;
                    _targetedResolveCache[key] = e;
                }
            }
            catch { }
            return hit;
        }

        private static string ResolveGroupNameCached(string ip, string hostname)
        {
            string key = (ip ?? "") + "|" + (hostname ?? "");
            int ver = _policyDataVersion;
            try
            {
                lock (_resolveCacheLock)
                {
                    ResolveCacheEntry e;
                    if (_groupResolveCache.TryGetValue(key, out e) && e != null &&
                        e.PolicyVer == ver && (DateTime.UtcNow - e.AtUtc).TotalMilliseconds <= ResolveCacheTtlMs)
                        return (string)e.Value;
                }
            }
            catch { }
            string name = ResolveGroupName(ip, hostname);
            try
            {
                lock (_resolveCacheLock)
                {
                    if (_groupResolveCache.Count >= ResolveCacheMax) _groupResolveCache.Clear();
                    ResolveCacheEntry e = new ResolveCacheEntry();
                    e.Value = name;
                    e.PolicyVer = ver;
                    e.AtUtc = DateTime.UtcNow;
                    _groupResolveCache[key] = e;
                }
            }
            catch { }
            return name;
        }

        // ── B-6c: /api/policy KV 文本预生成（全局 + 每条定向策略）──
        private static byte[] _globalKvBytes = null;
        private static void RebuildGlobalKvCache()
        {
            try
            {
                string merged = _cachedConfigBytes == null ? "" : Encoding.UTF8.GetString(_cachedConfigBytes);
                _globalKvBytes = Encoding.UTF8.GetBytes(BuildPolicyKvText(merged));
            }
            catch { _globalKvBytes = new byte[0]; }
        }

        // 定向策略有效 flat 变化时同时重建 FlatBytes 与 KV 文本（读路径零解析）
        private static void SetTargetedEffectiveBytes(TargetedPolicy tp, string effective, int rev, string hash)
        {
            if (tp == null) return;
            string merged = InjectPolicyMetaForRev(effective, rev, hash);
            tp.FlatBytes = Encoding.UTF8.GetBytes(merged);
            try { tp.KvBytes = Encoding.UTF8.GetBytes(BuildPolicyKvText(merged)); }
            catch { tp.KvBytes = new byte[0]; }
        }

        // ── B-7: 审计/错误/证据保留清理（启动 + 每 6 小时，不在请求线程做全盘扫描）──
        private static DateTime _lastRetentionUtc = DateTime.MinValue;
        private static void RetentionTick(bool force)
        {
            try
            {
                if (!force && (DateTime.UtcNow - _lastRetentionUtc).TotalHours < 6) return;
                _lastRetentionUtc = DateTime.UtcNow;
                CleanupFileFamily("watermark_audit_", 30, 2L * 1024 * 1024 * 1024, true);
                CleanupFileFamily("watermark_client_errors_", 30, 1L * 1024 * 1024 * 1024, false);
                long evidenceMaxBytes = EvidenceMaxBytes;
                int evidenceRetentionDays = EvidenceRetentionDays;
                TrimEvidenceDir(evidenceMaxBytes);
                NgDebug("MAINT", "保留期清理完成", new string[] {
                    "audit=30d/2GB", "clientErrors=30d/1GB",
                    "evidence=" + evidenceRetentionDays + "d/" + (evidenceMaxBytes / (1024 * 1024)) + "MB" });
            }
            catch { }
        }

        private static void CleanupFileFamily(string prefix, int keepDays, long maxBytes, bool skipActiveAuditFile)
        {
            try
            {
                string[] files = Directory.GetFiles(DataRootDir(), prefix + "*.jsonl");
                if (files == null || files.Length == 0) return;
                // 按最后写入时间升序（最旧在前）
                Array.Sort(files, delegate(string a, string b)
                {
                    long ta = 0, tb = 0;
                    try { ta = File.GetLastWriteTimeUtc(a).Ticks; } catch { }
                    try { tb = File.GetLastWriteTimeUtc(b).Ticks; } catch { }
                    return ta.CompareTo(tb);
                });
                DateTime cutoff = DateTime.Now.AddDays(-keepDays);
                string activeName = Path.GetFileName(AuditFilePath());
                long total = 0;
                List<string> alive = new List<string>();
                for (int i = 0; i < files.Length; i++)
                {
                    bool isActive = skipActiveAuditFile &&
                        string.Equals(Path.GetFileName(files[i]), activeName, StringComparison.Ordinal);
                    long len = 0;
                    try { len = new FileInfo(files[i]).Length; } catch { }
                    DateTime wt = DateTime.MaxValue;
                    try { wt = File.GetLastWriteTime(files[i]); } catch { }
                    if (!isActive && wt < cutoff)
                    {
                        try { File.Delete(files[i]); continue; } catch { }
                    }
                    alive.Add(files[i]);
                    total += len;
                }
                for (int i = 0; i < alive.Count && total > maxBytes; i++)
                {
                    bool isActive = skipActiveAuditFile &&
                        string.Equals(Path.GetFileName(alive[i]), activeName, StringComparison.Ordinal);
                    if (isActive) continue;
                    long len = 0;
                    try { len = new FileInfo(alive[i]).Length; } catch { }
                    try
                    {
                        File.Delete(alive[i]);
                        total -= len;
                    }
                    catch { }
                }
            }
            catch { }
        }

        // ── §2.2: 客户端错误/健康上报（内存环形缓冲 + 统计；同时转审计事件落盘）──
        private static readonly Queue<string> _clientErrorRecent = new Queue<string>();
        private static readonly object _clientErrorLock = new object();
        private static long _clientErrorTotal = 0;
        private static long _clientErrorToday = 0;
        private static DateTime _clientErrorTodayDate = DateTime.MinValue;
        private static string _clientErrorLastTime = "";
        private static readonly HashSet<string> _clientErrorDevices = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private const int ClientErrorRecentMax = 2000;
        private const int ClientErrorDevicesMax = 20000;

        private static void RememberClientError(string line)
        {
            if (string.IsNullOrEmpty(line)) return;
            try
            {
                DateTime today = DateTime.Today;
                lock (_clientErrorLock)
                {
                    if (_clientErrorTodayDate != today) { _clientErrorTodayDate = today; _clientErrorToday = 0; }
                    _clientErrorTotal++;
                    _clientErrorToday++;
                    _clientErrorLastTime = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    _clientErrorRecent.Enqueue(line);
                    while (_clientErrorRecent.Count > ClientErrorRecentMax) _clientErrorRecent.Dequeue();
                    string dev = ExtractJsonVal(line, "deviceId");
                    if (!string.IsNullOrEmpty(dev) && _clientErrorDevices.Count < ClientErrorDevicesMax) _clientErrorDevices.Add(dev);
                }
            }
            catch { }
        }

        private static string ReadClientErrors(int limit)
        {
            StringBuilder sb = new StringBuilder();
            try
            {
                string[] snap;
                long total;
                long today;
                int devices;
                string last;
                lock (_clientErrorLock)
                {
                    snap = _clientErrorRecent.ToArray();
                    total = _clientErrorTotal;
                    today = _clientErrorToday;
                    devices = _clientErrorDevices.Count;
                    last = _clientErrorLastTime;
                }
                sb.Append("{\"success\":true,\"data\":[");
                bool first = true;
                int emitted = 0;
                for (int i = snap.Length - 1; i >= 0 && emitted < limit; i--)
                {
                    if (string.IsNullOrEmpty(snap[i])) continue;
                    if (!first) sb.Append(",");
                    first = false;
                    emitted++;
                    sb.Append(RepairJsonBackslashes(snap[i]));
                }
                sb.Append("],\"stats\":{\"today\":").Append(today)
                  .Append(",\"total\":").Append(total)
                  .Append(",\"devices\":").Append(devices)
                  .Append(",\"lastTime\":\"").Append(JsonEscape(last)).Append("\"}");
                sb.Append(",\"serverTimestamp\":").Append(ToUnixMs(DateTime.Now)).Append("}");
            }
            catch
            {
                sb.Length = 0;
                sb.Append("{\"success\":true,\"data\":[],\"stats\":{\"today\":0,\"total\":0,\"devices\":0,\"lastTime\":\"\"},\"serverTimestamp\":")
                  .Append(ToUnixMs(DateTime.Now)).Append("}");
            }
            return sb.ToString();
        }

        // 双引号是否被转义取决于其前连续反斜杠的奇偶，而不是仅看前一个字符。
        // 例如 JSON 字符串里的 C:\\ 末尾有两个反斜杠，随后的引号应当正常闭合。
        private static bool IsJsonQuoteEscaped(string text, int quotePos)
        {
            int slashes = 0;
            for (int i = quotePos - 1; i >= 0 && text[i] == '\\'; i--) slashes++;
            return (slashes & 1) != 0;
        }

        // 提取 "key": [ ... ] 的原始数组文本（字符串感知的括号配平）
        private static string ExtractRawJsonArray(string json, string key)
        {
            try
            {
                if (string.IsNullOrEmpty(json) || string.IsNullOrEmpty(key)) return null;
                string needle = "\"" + key + "\"";
                int k = json.IndexOf(needle, StringComparison.OrdinalIgnoreCase);
                if (k < 0) return null;
                int colon = json.IndexOf(':', k + needle.Length);
                if (colon < 0) return null;
                int start = colon + 1;
                while (start < json.Length && (json[start] == ' ' || json[start] == '\t' || json[start] == '\r' || json[start] == '\n')) start++;
                if (start >= json.Length || json[start] != '[') return null;
                int depth = 0;
                bool inStr = false;
                char prev = '\0';
                for (int i = start; i < json.Length; i++)
                {
                    char c = json[i];
                    if (inStr) { if (c == '"' && !IsJsonQuoteEscaped(json, i)) inStr = false; }
                    else if (c == '"') inStr = true;
                    else if (c == '[') depth++;
                    else if (c == ']')
                    {
                        depth--;
                        if (depth == 0) return json.Substring(start, i - start + 1);
                    }
                    prev = c;
                }
            }
            catch { }
            return null;
        }

        // 把客户端上报的 health 对象重建成服务端受控 JSON（只保留契约字段）。
        // 这样即使客户端上报畸形/注入内容，也不可能破坏 /api/clients 的 JSON。
        private static string BuildSanitizedHealth(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return null;
            try
            {
                bool overlayRunning = ExtractJsonBool(raw, "overlayRunning");
                double gmb = ExtractJsonNumber(raw, "guardWorkingSetMB");
                if (double.IsNaN(gmb) || gmb < 0 || gmb > 10240) gmb = 0;
                double omb = ExtractJsonNumber(raw, "overlayWorkingSetMB");
                if (double.IsNaN(omb) || omb < 0 || omb > 10240) omb = 0;
                double uptime = ExtractJsonNumber(raw, "uptimeMin");
                if (double.IsNaN(uptime) || uptime < 0 || uptime > 525600000) uptime = 0;
                string shot = ExtractJsonString(raw, "screenshotPolicy");
                if (shot.Length > 32) shot = shot.Substring(0, 32);
                string last = ExtractJsonString(raw, "lastHeartbeatAt");
                if (last.Length > 32) last = last.Substring(0, 32);
                StringBuilder sb = new StringBuilder(192);
                sb.Append("{\"overlayRunning\":").Append(overlayRunning ? "true" : "false");
                sb.Append(",\"guardWorkingSetMB\":").Append((long)Math.Round(gmb));
                sb.Append(",\"overlayWorkingSetMB\":").Append((long)Math.Round(omb));
                sb.Append(",\"uptimeMin\":").Append((long)Math.Round(uptime));
                sb.Append(",\"screenshotPolicy\":\"").Append(JsonEscape(shot)).Append('"');
                sb.Append(",\"lastHeartbeatAt\":\"").Append(JsonEscape(last)).Append('"');
                sb.Append('}');
                return sb.ToString();
            }
            catch { return null; }
        }

        // 把 health / 错误计数更新进对应 ClientInfo（只改内存，不做磁盘放大）
        private static void UpdateClientHealthAndErrors(string deviceId, string healthJson, bool hasError)
        {
            if (string.IsNullOrEmpty(deviceId)) return;
            _registryLock.EnterWriteLock();
            try
            {
                foreach (ClientInfo c in _clientRegistry.Values)
                {
                    if (!string.Equals(c.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!string.IsNullOrEmpty(healthJson))
                    {
                        c.LastHealthJson = healthJson;
                        c.HealthUpdatedAt = DateTime.Now;
                    }
                    if (hasError)
                    {
                        // 24h 计数：超过 24 小时没有新错误则从 0 重新累计（近似滚动窗口，避免每设备存事件队列）
                        if (c.LastErrorAt != DateTime.MinValue && (DateTime.Now - c.LastErrorAt).TotalHours > 24) c.ErrorCount24h = 0;
                        c.LastErrorAt = DateTime.Now;
                        if (c.ErrorCount24h < 1000000) c.ErrorCount24h++;
                    }
                    break;
                }
            }
            finally { _registryLock.ExitWriteLock(); }
            // 注意：这里不 BumpRegistryDataVersion —— 健康/错误字段按快照 TTL(≤2s) 自然可见，
            //       避免 5000 台每 5 分钟一次的健康上报把 /api/clients 快照频繁打穿。
        }

        // 处理 POST /api/client/errors：转审计事件 + 独立环形缓冲 + 更新 health
        private static int AppendClientErrorBatch(string body, out bool tooManyErrors, out string deviceId)
        {
            tooManyErrors = false;
            deviceId = "";
            int stored = 0;
            try
            {
                deviceId = ExtractJsonVal(body, "deviceId");
                string username = ExtractJsonVal(body, "username");
                string hostname = ExtractJsonVal(body, "hostname");
                // FIX-B 2.2: health 只保留契约字段并由服务端重建 JSON（防畸形内容污染 /api/clients）
                string health = BuildSanitizedHealth(ExtractRawJsonObject(body, "health"));
                // errors 数组（≤100 条，超出截断并在响应里标记 truncated）
                List<string> chunks = new List<string>();
                string arr = ExtractRawJsonArray(body, "errors");
                if (!string.IsNullOrEmpty(arr) && arr.Length > 2)
                {
                    // FIX-B Lead 集成修复: SplitTopLevelJsonObjects 期望"完整数组文本"
                    //   (内部自己会去掉首尾方括号); 旧调用先剥了方括号, 导致永远解析出 0 条。
                    chunks = SplitTopLevelJsonObjects(arr);
                }
                if (chunks.Count > 100) { tooManyErrors = true; chunks.RemoveRange(100, chunks.Count - 100); }
                string recv = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                long recvTs = ToUnixMs(DateTime.Now);
                for (int i = 0; i < chunks.Count; i++)
                {
                    string source = ExtractJsonVal(chunks[i], "source");
                    string level = ExtractJsonVal(chunks[i], "level");
                    string message = ExtractJsonVal(chunks[i], "message");
                    string time = ExtractJsonVal(chunks[i], "time");
                    if (message.Length > 2000) message = message.Substring(0, 2000);
                    if (source.Length > 128) source = source.Substring(0, 128);
                    if (level.Length > 32) level = level.Substring(0, 32);
                    if (time.Length > 32) time = time.Substring(0, 32);
                    string line = "{\"deviceId\":\"" + JsonEscape(deviceId) +
                                  "\",\"hostname\":\"" + JsonEscape(hostname) +
                                  "\",\"username\":\"" + JsonEscape(username) +
                                  "\",\"type\":\"client_error\",\"source\":\"" + JsonEscape(source) +
                                  "\",\"level\":\"" + JsonEscape(level) +
                                  "\",\"detail\":\"" + JsonEscape(message) +
                                  "\",\"time\":\"" + JsonEscape(time) +
                                  "\",\"recvTime\":\"" + recv + "\",\"recvTs\":" + recvTs + "}";
                    RememberAuditLine(line);    // 进入 /api/audit/events 可检索
                    EnqueueAuditWrite(line);    // 与审计共用每日文件落盘通道
                    RememberClientError(line);  // 独立环形缓冲 + 统计
                    stored++;
                }
                UpdateClientHealthAndErrors(deviceId, health, stored > 0);
            }
            catch { }
            return stored;
        }

        #endregion

        #region Asynchronous HTTP Policy & Web Server (IOCP)

        private static void StartHttpServerAsync()
        {
            // v2.29.1: HTTP 绑定策略重做 —— 逐级尝试 + 启动后自检真实可达性。
            //
            // 旧逻辑绑 http://*:port/ 一旦抛异常就静默回退 localhost: 服务"启动成功"、
            // 本机 curl 都通, 但远程浏览器/终端永远连不上 —— 现场表现为"服务起来了、
            // 防火墙没开, 就是访问不到"。Windows 非管理员 (http.sys URL ACL 拒绝) 或
            // Linux 上任何绑定异常都会触发该回退, 而旧行只有一行 WARN 极易漏看。
            //
            // 新策略: ① 强通配 +  ② 弱通配 *  ③ 逐网卡显式 IP  ④ 最后才 localhost;
            // 无论绑成哪级, 启动后都对每个本机非回环 IPv4 发真实 HTTP 探测, 并把
            // "仅本机可访问"作为 ERROR + 横幅打到控制台 —— 不可能再被漏看。
            HttpListener listener = null;
            string boundMode = "";

            string[] wildcard = new string[] { "+", "*" };
            for (int i = 0; i < wildcard.Length && listener == null; i++)
            {
                try
                {
                    HttpListener l = new HttpListener();
                    l.Prefixes.Add("http://" + wildcard[i] + ":" + _httpPort + "/");
                    l.Start();
                    listener = l;
                    boundMode = "all-interfaces (" + wildcard[i] + ")";
                }
                catch (Exception ex)
                {
                    NgError("HTTP", "绑定 http://" + wildcard[i] + ":" + _httpPort + "/ 失败", ex, new string[] { "port=" + _httpPort });
                }
            }

            if (listener == null)
            {
                // 逐网卡显式 IP: Linux 托管监听器无 URL ACL 概念, 通配失败时显式 IP
                // 仍有机会 (每块网卡一个前缀, 一个监听器); Windows 非管理员会被
                // http.sys 同样拒绝, 自然落入下一级。
                try
                {
                    System.Collections.Generic.List<string> ips = GetLocalIpv4Addresses();
                    if (ips.Count > 0)
                    {
                        HttpListener l = new HttpListener();
                        int added = 0;
                        for (int i = 0; i < ips.Count; i++)
                        {
                            try { l.Prefixes.Add("http://" + ips[i] + ":" + _httpPort + "/"); added++; }
                            catch { }
                        }
                        if (added > 0)
                        {
                            l.Start();
                            listener = l;
                            boundMode = "explicit-ip (" + added + " nic)";
                        }
                    }
                }
                catch (Exception ex)
                {
                    NgError("HTTP", "逐网卡显式 IP 绑定失败", ex, new string[] { "port=" + _httpPort });
                }
            }

            if (listener == null)
            {
                NgWarn("HTTP", "提示: Windows 请以管理员身份运行; Linux 请检查端口占用与权限 (ss -tlnp | grep " + _httpPort + ")", new string[] { "hint=binding-permission" });
                try
                {
                    HttpListener localOnly = new HttpListener();
                    localOnly.Prefixes.Add(string.Format("http://localhost:{0}/", _httpPort));
                    // v2.26: 测试/一体机常用 127.0.0.1 直连; 只绑 localhost 会被 HTTP.SYS
                    // 以 400 拒绝, 终端心跳全部失败, 表现为"控制台改了策略终端不生效"。
                    try { localOnly.Prefixes.Add(string.Format("http://127.0.0.1:{0}/", _httpPort)); } catch { }
                    localOnly.Start();
                    listener = localOnly;
                    boundMode = "LOCALHOST-ONLY";
                    NgWarn("HTTP", "HTTP 回退到 localhost 监听，仅本机可访问（终端无法拉取策略/上报审计）",
                        new string[] { "url=http://localhost:" + _httpPort + "/", "action=按上一条提示修复后重启服务" });
                }
                catch (Exception ex2)
                {
                    NgError("HTTP", "localhost 回退监听同样失败，HTTP 服务不可用", ex2);
                    return;
                }
            }

            listener.BeginGetContext(OnHttpRequestReceived, listener);
            NgInfo("HTTP", "HTTP 策略服务与 Web 控制台已启动", new string[] { "port=" + _httpPort, "bind=" + boundMode });
            ProbeHttpReachability("HTTP", _httpPort);
        }

        /// <summary>
        /// v2.29.1: 列出本机非回环、非链路本地(169.254.*) 的 IPv4 地址 (最多 4 个,
        /// 适配多网卡服务器)。用于绑定回退与启动后可达性自检。
        /// </summary>
        private static System.Collections.Generic.List<string> GetLocalIpv4Addresses()
        {
            System.Collections.Generic.List<string> list = new System.Collections.Generic.List<string>();
            try
            {
                System.Net.NetworkInformation.NetworkInterface[] nics =
                    System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces();
                for (int i = 0; i < nics.Length && list.Count < 4; i++)
                {
                    try
                    {
                        if (nics[i].OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                        if (nics[i].NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback) continue;
                        System.Net.NetworkInformation.IPInterfaceProperties props = nics[i].GetIPProperties();
                        if (props == null) continue;
                        foreach (System.Net.NetworkInformation.UnicastIPAddressInformation ua in props.UnicastAddresses)
                        {
                            try
                            {
                                if (ua.Address == null) continue;
                                if (ua.Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                                string ip = ua.Address.ToString();
                                if (ip.StartsWith("169.254.")) continue; // APIPA 自配地址, 无路由意义
                                if (!list.Contains(ip)) list.Add(ip);
                                if (list.Count >= 4) break;
                            }
                            catch { }
                        }
                    }
                    catch { }
                }
            }
            catch { }
            return list;
        }

        /// <summary>
        /// v2.29.1: 启动后可达性自检 —— 对每个本机非回环 IPv4 发一次真实 HTTP 请求
        /// (GET /api/version)。这一步把"绑定成功但只有本机能连"从日志角落里的一行
        /// WARN 变成控制台横幅上的明确结论, 现场第一时间就能看出问题。
        /// </summary>
        private static void ProbeHttpReachability(string category, int port)
        {
            try
            {
                System.Collections.Generic.List<string> ips = GetLocalIpv4Addresses();
                if (ips.Count == 0)
                {
                    NgWarn(category, "未检测到非回环网卡 IPv4 地址, 无法自检远程可达性", new string[] { "port=" + port });
                    return;
                }
                int okCount = 0;
                for (int i = 0; i < ips.Count; i++)
                {
                    // v3.0.2: 启动瞬间线程池繁忙时单次 1.5s 探测可能超时误报, 失败后隔 2s 复测一次
                    bool reachable = HttpProbeOne(ips[i], port);
                    if (!reachable)
                    {
                        try { System.Threading.Thread.Sleep(2000); } catch { }
                        reachable = HttpProbeOne(ips[i], port);
                    }
                    if (reachable)
                    {
                        okCount++;
                        NgInfo(category, "网卡自检通过: 该 IP 可访问控制台", new string[] { "url=http://" + ips[i] + ":" + port + "/" });
                    }
                    else
                    {
                        NgWarn(category, "网卡自检失败: 该 IP 无法访问, 经此 IP 的远程浏览器/终端将连不上",
                            new string[] { "ip=" + ips[i], "port=" + port });
                    }
                }
                if (okCount == 0)
                {
                    NgError(category, "HTTP 仅本机可访问 —— 远程浏览器与全部终端都无法连接, 请立即处理 (Windows: 管理员运行; Linux: 查 ss -tlnp 绑定地址与端口占用)", null,
                        new string[] { "port=" + port, "checkedIps=" + ips.Count });
                    NgBanner("[HTTP WARNING] 当前 HTTP 仅本机可访问 (localhost-only), 远程无法连接 " + port + " 端口!");
                }
                else
                {
                    NgBanner("[HTTP Ready] 控制台已可经网卡远程访问, 例如: http://" + ips[0] + ":" + port + "/");
                }
            }
            catch (Exception ex)
            {
                NgWarnEx(category, "可达性自检异常(不影响服务)", ex);
            }
        }

        private static bool HttpProbeOne(string ip, int port)
        {
            System.Net.Sockets.Socket s = null;
            try
            {
                s = new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork,
                    System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp);
                s.SetSocketOption(System.Net.Sockets.SocketOptionLevel.Socket,
                    System.Net.Sockets.SocketOptionName.DontLinger, true);
                IAsyncResult ar = s.BeginConnect(ip, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(1500, false)) return false;
                s.EndConnect(ar);
                byte[] req = Encoding.UTF8.GetBytes(
                    "GET /api/version HTTP/1.0\r\nHost: " + ip + "\r\nConnection: close\r\n\r\n");
                s.Send(req);
                s.ReceiveTimeout = 1500;
                // 必须收到 NetGuard 自己的响应 (含 "build":"v...) 才算该网卡可达。
                // 不能只看 "HTTP/" 开头 —— 同端口若被其它服务占用 (如 http.sys 上的
                // 别的进程), 它的 400 响应同样以 HTTP/ 开头, 会造成"可远程访问"误报。
                byte[] buf = new byte[1024];
                int total = 0;
                while (total < buf.Length)
                {
                    int n = s.Receive(buf, total, buf.Length - total, System.Net.Sockets.SocketFlags.None);
                    if (n <= 0) break;
                    total += n;
                    string part = Encoding.UTF8.GetString(buf, 0, total);
                    if (part.IndexOf("\"build\":\"v") >= 0) return true;
                    if (part.Length > 0 && part[0] != 'H') return false; // 非 HTTP 响应
                }
                return false;
            }
            catch { return false; }
            finally { try { if (s != null) s.Close(); } catch { } }
        }

        private static void OnHttpRequestReceived(IAsyncResult ar)
        {
            HttpListener listener = (HttpListener)ar.AsyncState;
            if (!listener.IsListening) return;

            // Immediately schedule the next async accept to handle high QPS bursts
            try
            {
                listener.BeginGetContext(OnHttpRequestReceived, listener);
            }
            catch { }

            try
            {
                HttpListenerContext context = listener.EndGetContext(ar);
                // Dispatch request processing to ThreadPool
                ThreadPool.QueueUserWorkItem(ProcessHttpRequest, context);
            }
            catch { }
        }

        private static void ProcessHttpRequest(object state)
        {
            HttpListenerContext context = (HttpListenerContext)state;
            try
            {
                HttpListenerRequest request = context.Request;
                HttpListenerResponse response = context.Response;

                // FIX C6: 移除 Access-Control-Allow-Origin:*（控制台与 API 同源，不需要 CORS；
                //         通配符会让内网任意网页脚本直接调用管理 API）
                response.AddHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS, DELETE");
                response.AddHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");

                if (request.HttpMethod == "OPTIONS")
                {
                    response.StatusCode = 200;
                    response.Close();
                    return;
                }

                string path = request.Url.AbsolutePath.ToLowerInvariant(); // v3.0.2: 区域无关小写
                string clientIp = request.RemoteEndPoint != null ? request.RemoteEndPoint.Address.ToString() : "127.0.0.1";

                // Task 6 (Watch v1): 设备 HMAC 认证的 watch/version/full-policy 端点, 在管理员鉴权之外
                // 独立执行。命中 v1 路由时响应生命周期完全归 v1 所有 (pending 由 registry 异步写出,
                // 5 秒写超时 + 35 秒 registry guard), ProcessHttpRequest 必须立即返回, 不进入下方
                // legacy 的同步 Close 路径; 未命中 v1 时一切 legacy 行为保持不变。
                if (WatchV1TryHandleHttpRequest(context, path, request.HttpMethod, clientIp)) return;

                // Task 11 (Watch v1): POST /api/devices/rebind 声明 watchVersion=1 时由设备 HMAC
                // 认证端点独占 (在管理员鉴权之前, 管理员 token 不能替代设备 HMAC); 未声明者落入
                // 下方 /api/* 管理员 401。body 一次性读出: v1 声明判定与管理员路径共用这一次读取。
                if (request.HttpMethod == "POST" && path == "/api/devices/rebind")
                {
                    byte[] rebindBody = request.HasEntityBody ? ReadBytesLimited(request.InputStream, 256 * 1024) : new byte[0];
                    if (rebindBody == null) { ReplyError(context, 413, "body too large"); return; }
                    if (WatchV1TryHandlePostBody(context, path, request.HttpMethod, clientIp, rebindBody)) return;
                }

                // v2.11 管理员认证: 终端心跳/截图上报/版本查询免认证 (无人值守), 其余 /api/* 需会话令牌
                if (path.StartsWith("/api/") && !IsPublicEndpoint(path, request.HttpMethod))
                {
                    if (!CheckAdminToken(request))
                    {
                        NgWarnThrottled("SECURITY", "未授权访问管理接口", new string[] { "path=" + path, "ip=" + clientIp }, 10);
                        response.StatusCode = 401;
                        response.ContentType = "application/json; charset=utf-8";
                        byte[] ub = Encoding.UTF8.GetBytes("{\"error\":\"unauthorized\"}");
                        response.ContentLength64 = ub.Length;
                        response.OutputStream.Write(ub, 0, ub.Length);
                        context.Response.Close();
                        return;
                    }
                }

                // 1. High-Performance Client Heartbeat (Zero-Disk-IO: Pure in-memory cache)
                //    Accepts both POST (JSON body) and GET (query string) so manual curl
                //    smoke-tests from the Web Console can also register a device.
                if (path == "/api/clients/offline" && (request.HttpMethod == "POST" || request.HttpMethod == "GET"))
                {
                    // v2.16k: uninstall.cmd 卸载前主动通知 —— 管理端立即把该终端
                    // 标记为 "uninstalled" (已卸载), 无需等 60s 心跳超时。
                    // 匹配规则: HTTP 源 IP == 心跳登记的 Ip (同一终端同一源地址)。
                    // FIX C7: 卸载通知 body 限 64KB
                    string offBody = request.HasEntityBody ? ReadBodyLimited(request.InputStream, 64 * 1024) : "";
                    if (offBody == null) { ReplyError(context, 413, "body too large"); return; }
                    // 空通知没有任何终端身份，禁止落入 RecordClientOffline 的来源 IP 兜底误标。
                    if (string.IsNullOrEmpty(offBody.Trim()) ||
                        (string.IsNullOrEmpty(ExtractJsonVal(offBody, "hostname").Trim()) &&
                         string.IsNullOrEmpty(ExtractJsonVal(offBody, "deviceId").Trim())))
                    {
                        byte[] offErr = Encoding.UTF8.GetBytes("{\"ok\":false,\"error\":\"hostname required\"}");
                        response.StatusCode = 400;
                        response.ContentType = "application/json; charset=utf-8";
                        response.ContentLength64 = offErr.Length;
                        response.OutputStream.Write(offErr, 0, offErr.Length);
                        try { response.OutputStream.Close(); } catch { }
                        return;
                    }
                    // v3.0.5: 响应回显命中的 deviceId|hostname, 调用端/日志可确认标记到了谁
                    string offMatched = RecordClientOffline(offBody, clientIp);
                    try
                    {
                        byte[] ok2 = Encoding.UTF8.GetBytes("{\"ok\":" + (offMatched.Length > 0 ? "true" : "false") +
                            ",\"matched\":\"" + JsonEscape(offMatched) + "\"}");
                        response.StatusCode = 200;
                        response.ContentType = "application/json";
                        response.ContentLength64 = ok2.Length;
                        response.OutputStream.Write(ok2, 0, ok2.Length);
                    }
                    catch { }
                    try { response.OutputStream.Close(); } catch { }
                    return;
                }
                if (path == "/api/clients/heartbeat" && (request.HttpMethod == "POST" || request.HttpMethod == "GET"))
                {
                    // FIX C7: 心跳 body 限 256KB（正常终端 JSON < 4KB）
                    // Task 11 (Watch v1): POST body 一次性按字节读出 (v1 声明判定与 legacy 心跳共用
                    // 这次读取, HttpListener body 流不可回卷); 声明 watchVersion=1 时认证心跳端点
                    // 独占响应, 未声明者走下方原样 legacy 心跳 (解码与 ReadBodyLimited 逐字节一致)。
                    byte[] heartbeatBody = new byte[0];
                    if (request.HttpMethod == "POST")
                    {
                        heartbeatBody = request.HasEntityBody ? ReadBytesLimited(request.InputStream, 256 * 1024) : new byte[0];
                        if (heartbeatBody == null) { ReplyError(context, 413, "body too large"); return; }
                        if (WatchV1TryHandlePostBody(context, path, request.HttpMethod, clientIp, heartbeatBody)) return;
                    }
                    string body = heartbeatBody.Length > 0 ? Encoding.UTF8.GetString(heartbeatBody) : "";
                    if (string.IsNullOrEmpty(body) && request.QueryString != null && request.QueryString.Count > 0)
                    {
                        // Convert query string into a flat JSON string for ExtractJsonVal
                        StringBuilder qs = new StringBuilder();
                        foreach (string qk in request.QueryString.AllKeys)
                        {
                            if (string.IsNullOrEmpty(qk)) continue;
                            if (qs.Length > 0) qs.Append(",");
                            qs.AppendFormat("\"{0}\":\"{1}\"", qk, request.QueryString[qk]);
                        }
                        body = "{" + qs.ToString() + "}";
                    }
                    EndpointIdentity heartbeatIdentity = EndpointIdentityFromJson(body, clientIp);
                    RecordClientHeartbeat(body, heartbeatIdentity);

                    // v2.8 定向策略: 注册表与本次心跳响应共用同一份身份对象，
                    // 尤其 hostname 不得被 deviceId 顶替。
                    TargetedPolicy hit = ResolveTargetedPolicyCached(heartbeatIdentity);
                    byte[] responseBytes = hit != null ? hit.FlatBytes : _cachedConfigBytes;
                    if (hit != null) hit.Hits++;
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = responseBytes.Length;
                    response.OutputStream.Write(responseBytes, 0, responseBytes.Length);
                }
                // 2b. v2.16 终端策略拉取 (免认证): SYSTEM 服务以本端点为策略唯一来源,
                //     返回 KV 文本 (与旧 policy_cache.txt 同格式) —— 客户端本地不再落任何策略文件,
                //     策略持久层唯一存在形态为 HKLM\\SOFTWARE\\NetGuard\\PolicyCache (普通用户只读)
                // v2.26 有效策略预览 (管理员): 输入 deviceId/username/ip, 返回命中规则与最终字段
                else if (path == "/api/effective" && request.HttpMethod == "GET")
                {
                    EndpointIdentity effectiveIdentity = EndpointIdentityFromRequest(request, clientIp);
                    // FIX-B B-6b: 有效策略预览/管理端查询同样走结果缓存
                    TargetedPolicy etp = ResolveTargetedPolicyCached(effectiveIdentity);
                    string eflat; int erev; string ehash; string esrc; string epid; string epname; string escope;
                    if (etp != null)
                    {
                        etp.Hits++;
                        eflat = BuildEffectiveFlat(etp.FlatJson, _currentConfigJson);
                        erev = etp.Rev; ehash = etp.Hash; esrc = "targeted";
                        epid = etp.Id; epname = etp.Name; escope = etp.Scope;
                    }
                    else
                    {
                        eflat = _currentConfigJson; erev = _policyRev; ehash = _policyHash;
                        esrc = "global"; epid = "pol-default-01"; epname = "全网默认"; escope = "";
                    }
                    string ebody = "{\"success\":true,\"source\":\"" + JsonEscape(esrc) +
                                   "\",\"policyId\":\"" + JsonEscape(epid) +
                                   "\",\"policyName\":\"" + JsonEscape(epname) +
                                   "\",\"scope\":\"" + JsonEscape(escope) +
                                   "\",\"rev\":" + erev +
                                   ",\"hash\":\"" + JsonEscape(ehash) +
                                   "\",\"flat\":" + InjectPolicyMetaForRev(eflat, erev, ehash) + "}";
                    byte[] eb = Encoding.UTF8.GetBytes(ebody);
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = eb.Length;
                    response.OutputStream.Write(eb, 0, eb.Length);
                }
                // v2.26 策略变更历史 / 回滚
                else if (path == "/api/policy/history" && request.HttpMethod == "GET")
                {
                    byte[] hb = Encoding.UTF8.GetBytes(ReadPolicyHistoryJson(200));
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = hb.Length;
                    response.OutputStream.Write(hb, 0, hb.Length);
                }
                else if (path == "/api/policy/rollback" && request.HttpMethod == "POST")
                {
                    // FIX C7: body 限 64KB
                    string rb = request.HasEntityBody ? ReadBodyLimited(request.InputStream, 64 * 1024) : "";
                    if (rb == null) { ReplyError(context, 413, "body too large"); return; }
                    double idxNum = ExtractJsonNumber(rb, "idx");
                    int idx = double.IsNaN(idxNum) ? 0 : (int)idxNum;
                    string rerr;
                    bool rok = RollbackPolicy(idx, CurrentAdminUser(request), out rerr);
                    if (rok) NgInfo("POLICY", "策略已回滚", new string[] { "idx=" + idx, "operator=" + CurrentAdminUser(request) });
                    else NgWarn("POLICY", "策略回滚失败", new string[] { "idx=" + idx, "error=" + rerr, "operator=" + CurrentAdminUser(request) });
                    byte[] rbb = Encoding.UTF8.GetBytes("{\"success\":" + (rok ? "true" : "false") +
                        ",\"error\":\"" + JsonEscape(rerr) + "\"}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = rbb.Length;
                    response.OutputStream.Write(rbb, 0, rbb.Length);
                }
                else if (path == "/api/policy" && request.HttpMethod == "GET")
                {
                    EndpointIdentity policyIdentity = EndpointIdentityFromRequest(request, clientIp);
                    TargetedPolicy hit = ResolveTargetedPolicyCached(policyIdentity);
                    if (hit != null) hit.Hits++;
                    // FIX-B B-6c: KV 文本按策略版本预生成，命中缓存时零 JSON 解析
                    byte[] kvBytes = hit != null ? hit.KvBytes : _globalKvBytes;
                    if (kvBytes == null)
                    {
                        byte[] json = hit != null ? hit.FlatBytes : _cachedConfigBytes;
                        kvBytes = Encoding.UTF8.GetBytes(BuildPolicyKvText(Encoding.UTF8.GetString(json)));
                    }
                    response.ContentType = "text/plain; charset=utf-8";
                    response.ContentLength64 = kvBytes.Length;
                    response.OutputStream.Write(kvBytes, 0, kvBytes.Length);
                }
                // 2. Update Watermark Policy API
                else if (path == "/api/policy/update" && request.HttpMethod == "POST")
                {
                    // FIX C7: 策略 body 限 4MB（禁止无上限 ReadToEnd）
                    string body = request.HasEntityBody ? ReadBodyLimited(request.InputStream, 4 * 1024 * 1024) : "";
                    if (body == null) { ReplyError(context, 413, "body too large"); return; }
                    if (!IsValidJsonObject(body)) { ReplyError(context, 400, "invalid json"); return; }
                    if (!string.IsNullOrEmpty(body))
                    {
                        string updAdmin = CurrentAdminUser(request);
                        // v2.7: 统一走策略投影 (兼容控制台嵌套策略对象与历史扁平 JSON), 并自增版本号
                        string flat = BuildFlatConfigFromPolicy(body, _currentConfigJson);
                        UpdateConfigCache(flat, true);
                        AppendPolicyHistory("global", "pol-default-01", "API 策略更新", "", _policyRev, _policyHash, flat, updAdmin);
                        BroadcastPolicyToTcpClients(InjectPolicyMeta(flat));

                        NgInfo("POLICY", "全网策略已更新并广播", new string[] { "policyRev=" + _policyRev, "operator=" + updAdmin });
                    }

                    byte[] buffer = Encoding.UTF8.GetBytes("{\"success\":true,\"message\":\"Policy updated and cached in memory\"}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = buffer.Length;
                    response.OutputStream.Write(buffer, 0, buffer.Length);
                }
                // 3. Get Current Policy API (Memory Cache)
                else if (path == "/api/policy/get")
                {
                    // 终端/SDK 用: 返回扁平水印配置 (心跳同格式)
                    byte[] responseBytes = _cachedConfigBytes;
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = responseBytes.Length;
                    response.OutputStream.Write(responseBytes, 0, responseBytes.Length);
                }
                else if (path == "/api/policies" && request.HttpMethod == "GET")
                {
                    // Web Console 用: 返回上次保存的策略原件 (含 success 信封)
                    // 无历史保存时返回空数组, 控制台不再展示内置演示部门
                    byte[] buffer = Encoding.UTF8.GetBytes("{\"success\":true,\"data\":" + _uiPoliciesJson + "}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = buffer.Length;
                    response.OutputStream.Write(buffer, 0, buffer.Length);
                }
                else if (path.StartsWith("/api/policies/") && request.HttpMethod == "DELETE")
                {
                    string targetId = Uri.UnescapeDataString(path.Substring("/api/policies/".Length));
                    bool removed = DeleteUiPolicyById(targetId);
                    // v2.8: 同步删除同 id 的定向策略, 避免控制台删除后终端仍被旧定向策略命中
                    DeleteTargetedPolicyById(targetId);
                    NgInfo("POLICY", "控制台策略已删除", new string[] { "id=" + targetId, "removed=" + (removed ? "true" : "false"), "operator=" + CurrentAdminUser(request) });
                    byte[] buffer = Encoding.UTF8.GetBytes("{\"success\":" + (removed ? "true" : "false") + "}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = buffer.Length;
                    response.OutputStream.Write(buffer, 0, buffer.Length);
                }
                else if (path == "/api/policies" && request.HttpMethod == "POST")
                {
                    // FIX C7: 策略 body 限 4MB（禁止无上限 ReadToEnd）
                    string body = request.HasEntityBody ? ReadBodyLimited(request.InputStream, 4 * 1024 * 1024) : "";
                    if (body == null) { ReplyError(context, 413, "body too large"); return; }
                    // 原件回显/落盘和策略投影都假定 body 是对象；先做完整语法校验，
                    // 避免畸形 JSON 被拼进响应或在水印配置/策略原件中留下垃圾。
                    if (!IsValidJsonObject(body)) { ReplyError(context, 400, "invalid json"); return; }
                    // FIX C9 (WEB-03): saveOnly=1 —— 只保存控制台策略原件（刷新不丢），
                    //   不投影、不自增 policyRev、不写历史、不广播，避免"只想保存却全网生效"。
                    if (request.QueryString != null && request.QueryString["saveOnly"] == "1")
                    {
                        if (!string.IsNullOrEmpty(body)) SaveUiPolicies(body);
                        byte[] soBuf = Encoding.UTF8.GetBytes("{\"success\":true,\"savedOnly\":true}");
                        response.ContentType = "application/json; charset=utf-8";
                        response.ContentLength64 = soBuf.Length;
                        response.OutputStream.Write(soBuf, 0, soBuf.Length);
                    }
                    else
                    {
                    if (!string.IsNullOrEmpty(body))
                    {
                        string polAdmin = CurrentAdminUser(request);
                        // v2.8 下发范围分流: body 携带非空 targetScope => 定向策略;
                        // 否则维持原全网默认流程 (TCP 广播秒级生效)
                        string scope = ExtractJsonVal(body, "targetScope");
                        string polName = ExtractJsonVal(body, "name");
                        string polId = ExtractJsonVal(body, "id");
                        if (!string.IsNullOrEmpty(scope))
                        {
                            // 1. 控制台原件持久化照旧 (刷新不丢, "已保存策略"可追溯)
                            SaveUiPolicies(body);
                            // 2. 投影为终端扁平配置, upsert 到定向策略库 (rev 全局单调自增)
                            string flat = BuildFlatConfigFromPolicy(body, _currentConfigJson);
                            if (string.IsNullOrEmpty(polId)) polId = "pol-targeted-" + DateTime.Now.Ticks;
                            UpsertTargetedPolicyFromPolicy(polId, polName, scope, body);
                            AppendPolicyHistory("targeted", polId, polName, scope, _policyRev, ComputePolicyHash(flat), flat, polAdmin);
                            NgInfo("POLICY", "定向策略已保存（按心跳下发）", new string[] { "id=" + polId, "scope=" + scope, "rev=" + _policyRev, "operator=" + polAdmin });
                        }
                        else
                        {
                            // 1. 持久化控制台策略原件 (刷新不丢)
                            SaveUiPolicies(body);
                            // 2. 投影为终端扁平配置并热更新缓存 + 落盘 + 版本自增 + TCP 广播
                            string flat = BuildFlatConfigFromPolicy(body, _currentConfigJson);
                            UpdateConfigCache(flat, true);
                            AppendPolicyHistory("global", "pol-default-01", string.IsNullOrEmpty(polName) ? "全网默认" : polName, "", _policyRev, _policyHash, flat, polAdmin);
                            // v2.26: 截图模式可同时覆盖所有定向策略 (只动截图模式, 不动部门水印字段)
                            if (ExtractJsonBool(body, "applyScreenshotToTargeted"))
                            {
                                ApplyScreenshotToTargeted(ExtractJsonString(flat, "screenshotPolicy"));
                            }
                            BroadcastPolicyToTcpClients(InjectPolicyMeta(flat));
                            NgInfo("POLICY", "全网策略已保存并广播", new string[] { "policyRev=" + _policyRev, "operator=" + polAdmin, "name=" + polName });
                        }
                    }
                    // 关键: 回显 data (前端会用它更新本地状态, 缺失曾导致白屏)
                    byte[] buffer = Encoding.UTF8.GetBytes("{\"success\":true,\"data\":" + (string.IsNullOrEmpty(body) ? "null" : body) + "}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = buffer.Length;
                    response.OutputStream.Write(buffer, 0, buffer.Length);
                    }
                }
                // v2.8: 服务端构建信息 —— 控制台/运维可一眼验证 exe 是否为新版
                else if (path == "/api/login" && request.HttpMethod == "POST")
                {
                    // v2.11 管理员登录: 校验本地账户, 换取 12 小时滑动会话令牌
                    // FIX C14: 同一源 IP 5 次/5 分钟失败后直接 429（不再依赖 Sleep 抑制暴力破解）
                    if (IsLoginBlocked(clientIp))
                    {
                        NgWarn("SECURITY", "登录失败次数过多，已临时封禁该来源 IP", new string[] { "ip=" + clientIp });
                        ReplyError(context, 429, "too_many_attempts");
                        return;
                    }
                    // FIX C7: 登录 body 限 64KB，禁止无上限 ReadToEnd
                    string loginBody = request.HasEntityBody ? ReadBodyLimited(request.InputStream, 64 * 1024) : "";
                    if (loginBody == null) { ReplyError(context, 413, "body too large"); return; }
                    string lu = ExtractJsonString(loginBody, "user").Trim();
                    string lp = ExtractJsonString(loginBody, "password");
                    string token = TryLogin(lu, lp);
                    if (token == null)
                    {
                        RecordLoginFailure(clientIp); // FIX C14
                        NgWarn("AUTH", "管理员登录失败", new string[] { "user=" + lu, "ip=" + clientIp, "reason=bad_credentials" });
                        System.Threading.Thread.Sleep(600); // 失败延时, 抑制暴力尝试
                        response.StatusCode = 401;
                        response.ContentType = "application/json; charset=utf-8";
                        byte[] lb = Encoding.UTF8.GetBytes("{\"error\":\"bad_credentials\"}");
                        response.ContentLength64 = lb.Length;
                        response.OutputStream.Write(lb, 0, lb.Length);
                    }
                    else
                    {
                        ClearLoginFails(clientIp); // FIX C14
                        NgInfo("AUTH", "管理员登录成功", new string[] { "user=" + lu, "ip=" + clientIp });
                        // FIX C8: 同时下发 HttpOnly Cookie，浏览器直接打开 /api/shots/evidence/file 下载直链时也能通过鉴权
                        response.AddHeader("Set-Cookie", "ng_admin=" + token + "; Path=/; HttpOnly; SameSite=Strict");
                        response.ContentType = "application/json; charset=utf-8";
                        byte[] lok = Encoding.UTF8.GetBytes("{\"token\":\"" + token + "\",\"user\":\"" + JsonEscape(lu) + "\"}");
                        response.ContentLength64 = lok.Length;
                        response.OutputStream.Write(lok, 0, lok.Length);
                    }
                }
                else if (path == "/api/logout" && request.HttpMethod == "POST")
                {
                    string logoutToken = ReadAdminToken(request);
                    string logoutAdmin = CurrentAdminUser(request);
                    if (!string.IsNullOrEmpty(logoutToken))
                    {
                        lock (_adminLock) { _sessions.Remove(logoutToken); }
                    }
                    response.AddHeader("Set-Cookie", "ng_admin=; Path=/; HttpOnly; SameSite=Strict; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0");
                    NgInfo("AUTH", "管理员已退出登录", new string[] { "user=" + logoutAdmin, "ip=" + clientIp });
                    byte[] outBuf = Encoding.UTF8.GetBytes("{\"success\":true}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = outBuf.Length;
                    response.OutputStream.Write(outBuf, 0, outBuf.Length);
                }
                else if (path == "/api/admin/list" && request.HttpMethod == "GET")
                {
                    // v2.11 账户列表 (仅返回用户名与登录名, 不含哈希)
                    var names = new List<string>();
                    lock (_adminLock) foreach (AdminAccount a in _admins) names.Add(a.User);
                    System.Text.StringBuilder asb = new System.Text.StringBuilder("{\"users\":[");
                    for (int i = 0; i < names.Count; i++) { if (i > 0) asb.Append(","); asb.Append("\"" + names[i] + "\""); }
                    asb.Append("]}");
                    response.ContentType = "application/json; charset=utf-8";
                    byte[] alb = Encoding.UTF8.GetBytes(asb.ToString());
                    response.ContentLength64 = alb.Length;
                    response.OutputStream.Write(alb, 0, alb.Length);
                }
                else if (path == "/api/admin/save" && request.HttpMethod == "POST")
                {
                    // v2.11 账户管理: 改密(change_pw) / 新增(add) / 删除(del)
                    // FIX C7: body 限 64KB
                    string ab = request.HasEntityBody ? ReadBodyLimited(request.InputStream, 64 * 1024) : "";
                    if (ab == null) { ReplyError(context, 413, "body too large"); return; }
                    string result = HandleAdminSave(ab, CurrentAdminUser(request));
                    string adminAction = ExtractJsonString(ab, "action");
                    string adminTarget = ExtractJsonString(ab, "user");
                    if (result == "OK")
                    {
                        NgInfo("ADMIN", "管理员账户操作成功", new string[] { "action=" + adminAction, "target=" + adminTarget, "operator=" + CurrentAdminUser(request) });
                        response.ContentType = "application/json; charset=utf-8";
                        byte[] aok = Encoding.UTF8.GetBytes("{\"ok\":true}");
                        response.ContentLength64 = aok.Length;
                        response.OutputStream.Write(aok, 0, aok.Length);
                    }
                    else
                    {
                        NgWarn("ADMIN", "管理员账户操作失败", new string[] { "action=" + adminAction, "target=" + adminTarget, "error=" + result, "operator=" + CurrentAdminUser(request) });
                        response.StatusCode = 400;
                        response.ContentType = "application/json; charset=utf-8";
                        byte[] aerr = Encoding.UTF8.GetBytes("{\"error\":\"" + result + "\"}");
                        response.ContentLength64 = aerr.Length;
                        response.OutputStream.Write(aerr, 0, aerr.Length);
                    }
                }
                else if (path == "/api/version" && request.HttpMethod == "GET")
                {
                    byte[] buffer = Encoding.UTF8.GetBytes("{\"success\":true,\"build\":\"v3.0\"," +
                        "\"features\":[\"targetedPolicy\",\"fleetSearch\",\"xpCompatibleClient\",\"screenVault\"]," +
                        "\"serverTime\":\"" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\"}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = buffer.Length;
                    response.OutputStream.Write(buffer, 0, buffer.Length);
                }
                // Task 14 (spec 10.2): v1 capability discovery - EXACTLY policyWatchV1 /
                // policyVersionV1 / effectiveHashSha256, true while the v1 service is open.
                // Public read-only route (no fleet data, no device state, no admin surface).
                else if (path == "/api/version.features" && request.HttpMethod == "GET")
                {
                    byte[] buffer = Encoding.UTF8.GetBytes(WatchV1FeaturesJson());
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = buffer.Length;
                    response.OutputStream.Write(buffer, 0, buffer.Length);
                }
                // Task 14 (spec 13): admin-only read-only Watch ops status. A device HMAC can
                // never read it: the route is not a v1 route (WatchV1IsHttpRoute rejects it) and
                // it is not a public endpoint, so only an admin session passes the gate above.
                else if (path == "/api/watch/status" && request.HttpMethod == "GET")
                {
                    byte[] buffer = Encoding.UTF8.GetBytes(WatchV1StatusJson());
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = buffer.Length;
                    response.OutputStream.Write(buffer, 0, buffer.Length);
                }
                // Task 14 (spec 11.1): admin per-device provisioning - an independent >= 256-bit
                // secret registered out of band (never baked into the public package). The secret
                // bytes are hex-decoded here, validated by the durable store, and NEVER logged.
                else if (path == "/api/watch/devices" && request.HttpMethod == "POST")
                {
                    string pbody = request.HasEntityBody ? ReadBodyLimited(request.InputStream, 64 * 1024) : "";
                    if (pbody == null) { ReplyError(context, 413, "body too large"); return; }
                    if (!IsValidJsonObject(pbody)) { ReplyError(context, 400, "invalid json"); return; }
                    string provisionDevice = ExtractJsonString(pbody, "deviceId");
                    string provisionKey = ExtractJsonString(pbody, "keyId");
                    string provisionSecretHex = ExtractJsonString(pbody, "secretHex");
                    WatchV1HttpService provisionService = _watchV1HttpService;
                    if (provisionService == null)
                    {
                        ReplyError(context, 503, "watch v1 unavailable");
                        return;
                    }
                    byte[] provisionSecret = WatchV1HexToBytes(provisionSecretHex);
                    if (provisionSecret == null)
                    {
                        ReplyError(context, 400, "secretHex must be >= 32 bytes of lowercase or uppercase hex");
                        return;
                    }
                    string provisionError;
                    if (!provisionService.ProvisionDevice(provisionDevice, provisionKey, provisionSecret, out provisionError))
                    {
                        NgWarn("WATCHV1", "Watch 设备配发被拒绝", new string[] {
                            "error=" + provisionError, "operator=" + CurrentAdminUser(request) });   // never the device id or secret
                        byte[] pb = Encoding.UTF8.GetBytes("{\"success\":false,\"error\":\"" + JsonEscape(provisionError) + "\"}");
                        response.StatusCode = 400;
                        response.ContentType = "application/json; charset=utf-8";
                        response.ContentLength64 = pb.Length;
                        response.OutputStream.Write(pb, 0, pb.Length);
                        return;
                    }
                    NgInfo("WATCHV1", "Watch 设备已配发 (>=256bit secret 已入持久凭证库)", new string[] {
                        "operator=" + CurrentAdminUser(request) });   // no deviceId/secret in the log
                    byte[] pok = Encoding.UTF8.GetBytes("{\"success\":true}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = pok.Length;
                    response.OutputStream.Write(pok, 0, pok.Length);
                }
                // Task 14 (spec 11.1): issue ONE one-time re-registration approval - the allowed
                // endpoint expansion (fixed IP or IPv4 CIDR) + TTL, into the DURABLE ledger.
                else if (path == "/api/watch/rebind-approval" && request.HttpMethod == "POST")
                {
                    string abody = request.HasEntityBody ? ReadBodyLimited(request.InputStream, 64 * 1024) : "";
                    if (abody == null) { ReplyError(context, 413, "body too large"); return; }
                    if (!IsValidJsonObject(abody)) { ReplyError(context, 400, "invalid json"); return; }
                    WatchV1HttpService approvalService = _watchV1HttpService;
                    if (approvalService == null)
                    {
                        ReplyError(context, 503, "watch v1 unavailable");
                        return;
                    }
                    double approvalTtl = ExtractJsonNumber(abody, "ttlMs");
                    long approvalTtlMs = double.IsNaN(approvalTtl) ? 60000L : (long)approvalTtl;
                    WatchV1RebindApproval approval = approvalService.IssueRebindApproval(
                        ExtractJsonString(abody, "deviceId"),
                        ExtractJsonString(abody, "allowedEndpoint"),
                        approvalTtlMs);
                    if (approval == null)
                    {
                        // invalid device/endpoint, the observable per-device cap, or an
                        // unusable durable ledger - fail closed, never a silent eviction.
                        ReplyError(context, 400, "approval refused (invalid device/endpoint or the per-device outstanding cap)");
                        return;
                    }
                    byte[] aok = Encoding.UTF8.GetBytes("{\"success\":true,\"expiresAtUnixMs\":" +
                        approval.ExpiresAtUnixMs.ToString(System.Globalization.CultureInfo.InvariantCulture) + "}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = aok.Length;
                    response.OutputStream.Write(aok, 0, aok.Length);
                }
                // Task 14 (Task 12 gate 2): replace the heartbeatV1Enabled canary batch (the
                // per-device set that sees heartbeatIntervalMs). Default empty = omit for all.
                else if (path == "/api/watch/heartbeat/devices" && request.HttpMethod == "POST")
                {
                    string hbody = request.HasEntityBody ? ReadBodyLimited(request.InputStream, 256 * 1024) : "";
                    if (hbody == null) { ReplyError(context, 413, "body too large"); return; }
                    if (!IsValidJsonObject(hbody)) { ReplyError(context, 400, "invalid json"); return; }
                    WatchV1HttpService heartbeatService = _watchV1HttpService;
                    if (heartbeatService == null)
                    {
                        ReplyError(context, 503, "watch v1 unavailable");
                        return;
                    }
                    List<string> canary = ParseHeartbeatV1Devices(ExtractJsonString(hbody, "deviceIds"));
                    heartbeatService.SetHeartbeatV1Devices(canary);
                    SaveHeartbeatV1Devices(canary);
                    NgInfo("WATCHV1", "Watch 心跳 canary 批次已更新", new string[] {
                        "count=" + canary.Count, "operator=" + CurrentAdminUser(request) });
                    byte[] hok = Encoding.UTF8.GetBytes("{\"success\":true,\"count\":" + canary.Count.ToString(System.Globalization.CultureInfo.InvariantCulture) + "}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = hok.Length;
                    response.OutputStream.Write(hok, 0, hok.Length);
                }
                // Final fix wave (spec 5.1 rule 3 / 11.1): the ADMIN-configured restricted
                // endpoint rules per device (fixed IPs or IPv4 CIDRs) - a DHCP/NAT address change
                // inside the configured range rebinds WITHOUT a one-time approval; outside the
                // range stays endpoint_forbidden. Only an admin session can ever set the rules;
                // a normal authenticated Watch/heartbeat/rebind can NEVER expand them, and the
                // rules persist in the data tree.
                else if (path == "/api/watch/endpoint-rules" && request.HttpMethod == "POST")
                {
                    string rbody = request.HasEntityBody ? ReadBodyLimited(request.InputStream, 64 * 1024) : "";
                    if (rbody == null) { ReplyError(context, 413, "body too large"); return; }
                    if (!IsValidJsonObject(rbody)) { ReplyError(context, 400, "invalid json"); return; }
                    WatchV1HttpService rulesService = _watchV1HttpService;
                    if (rulesService == null)
                    {
                        ReplyError(context, 503, "watch v1 unavailable");
                        return;
                    }
                    string rulesDevice = ExtractJsonString(rbody, "deviceId");
                    List<string> rulesList = ParseHeartbeatV1Devices(ExtractJsonString(rbody, "allowedEndpoints"));
                    if (!rulesService.SetEndpointRules(rulesDevice, rulesList.ToArray()))
                    {
                        NgWarn("WATCHV1", "Watch endpoint 规则更新被拒绝 (非法规则或不可用存储)", new string[] {
                            "operator=" + CurrentAdminUser(request) });   // never the device id or rules
                        ReplyError(context, 400, "invalid endpoint rule (a fixed IP or an IPv4 CIDR a.b.c.d/len, len 0..32)");
                        return;
                    }
                    NgInfo("WATCHV1", "Watch endpoint 受限范围已更新", new string[] {
                        "count=" + rulesList.Count, "operator=" + CurrentAdminUser(request) });
                    byte[] rok = Encoding.UTF8.GetBytes("{\"success\":true,\"count\":" + rulesList.Count.ToString(System.Globalization.CultureInfo.InvariantCulture) + "}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = rok.Length;
                    response.OutputStream.Write(rok, 0, rok.Length);
                }
                // v2.8: 定向策略清单 (控制台展示范围/命中/版本)
                else if (path == "/api/targeted" && request.HttpMethod == "GET")
                {
                    byte[] buffer = Encoding.UTF8.GetBytes("{\"success\":true,\"data\":" + GetTargetedPoliciesJson() + "}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = buffer.Length;
                    response.OutputStream.Write(buffer, 0, buffer.Length);
                }
                // 勾选式跨部门下发: 仅管理员; 一次请求原子合并/移出精确 deviceId 范围。
                else if (path == "/api/targeted/dispatch" && request.HttpMethod == "POST")
                {
                    string dispatchBody = request.HasEntityBody ? ReadBodyLimited(request.InputStream, 256 * 1024) : "";
                    if (dispatchBody == null) { ReplyError(context, 413, "body too large"); return; }
                    if (!IsValidJsonObject(dispatchBody)) { ReplyError(context, 400, "invalid json"); return; }
                    int dispatchStatus;
                    string dispatchJson = HandleTargetedDispatch(dispatchBody, CurrentAdminUser(request), out dispatchStatus);
                    byte[] dispatchBytes = Encoding.UTF8.GetBytes(dispatchJson);
                    response.StatusCode = dispatchStatus;
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = dispatchBytes.Length;
                    response.OutputStream.Write(dispatchBytes, 0, dispatchBytes.Length);
                }
                // v2.8: 解除定向 (只删定向条目, 控制台策略原件保留; 终端回落到全网默认策略)
                else if (path.StartsWith("/api/targeted/") && request.HttpMethod == "DELETE")
                {
                    string targetId = Uri.UnescapeDataString(path.Substring("/api/targeted/".Length));
                    bool removed = DeleteTargetedPolicyById(targetId);
                    NgInfo("POLICY", "定向策略已解除", new string[] { "id=" + targetId, "removed=" + (removed ? "true" : "false"), "operator=" + CurrentAdminUser(request) });
                    byte[] buffer = Encoding.UTF8.GetBytes("{\"success\":" + (removed ? "true" : "false") + "}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = buffer.Length;
                    response.OutputStream.Write(buffer, 0, buffer.Length);
                }
                // 4. Fetch Online Client Fleet List (supports ?limit=N; auto-gzip for 5000+ endpoint fleets)
                // v2.21 分组: 列表+实况统计 (需登录) / 保存分组定义
                else if (path == "/api/groups" && request.HttpMethod == "GET")
                {
                    byte[] gb = Encoding.UTF8.GetBytes(GroupsJson());
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = gb.Length;
                    response.OutputStream.Write(gb, 0, gb.Length);
                }
                else if (path == "/api/groups" && request.HttpMethod == "POST")
                {
                    // FIX C7: 分组定义 body 限 1MB
                    string gbody = request.HasEntityBody ? ReadBodyLimited(request.InputStream, 1024 * 1024) : "";
                    if (gbody == null) { ReplyError(context, 413, "body too large"); return; }
                    if (!IsValidJsonObject(gbody)) { ReplyError(context, 400, "invalid json"); return; }
                    string gtext = ExtractJsonString(gbody, "groups");
                    SaveGroupsText(gtext);
                    NgInfo("POLICY", "终端分组定义已保存", new string[] { "groups=" + _groups.Count, "operator=" + CurrentAdminUser(request) });
                    byte[] gok = Encoding.UTF8.GetBytes("{\"success\":true}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = gok.Length;
                    response.OutputStream.Write(gok, 0, gok.Length);
                }
                else if (path == "/api/clients" && request.HttpMethod == "GET")
                {
                    int limit = 0;
                    if (request.QueryString != null && request.QueryString["limit"] != null)
                    {
                        int.TryParse(request.QueryString["limit"], out limit);
                        if (limit < 0) limit = 0;
                        if (limit > 5000) limit = 5000;
                    }
                    string jsonClients = GetClientsJson(limit);
                    response.ContentType = "application/json; charset=utf-8";
                    string acceptEnc = (request.Headers["Accept-Encoding"] ?? "").ToLower();
                    if (acceptEnc.Contains("gzip"))
                    {
                        // FIX-B B-6a: 全量快照的 gzip 结果随快照缓存，避免每次轮询重复压缩 2~3MB
                        byte[] packed = GetClientsGzipCached(limit, jsonClients);
                        response.AddHeader("Content-Encoding", "gzip");
                        response.ContentLength64 = packed.Length;
                        response.OutputStream.Write(packed, 0, packed.Length);
                    }
                    else
                    {
                        byte[] buffer = Encoding.UTF8.GetBytes(jsonClients);
                        response.ContentLength64 = buffer.Length;
                        response.OutputStream.Write(buffer, 0, buffer.Length);
                    }
                }
                // 4b. Per-client policy re-push (Web Console "重新下发策略" button)
                else if (path.StartsWith("/api/clients/") && path.EndsWith("/sync") && request.HttpMethod == "POST")
                {
                    // v2.29.2: 旧实现返回 "queued via TCP realtime channel" 但实际什么都没
                    // 做 —— TCP 通道 v2.26 起仅为旧客户端兼容保留, 新终端全部靠心跳拉取。
                    // 这里如实返回当前策略版本与该终端的应用进度, 管理员不再被"已排队"误导。
                    string syncId = "";
                    try { syncId = Uri.UnescapeDataString(path.Substring("/api/clients/".Length, path.Length - "/api/clients/".Length - "/sync".Length)).Trim(); } catch { }
                    bool found = false; int appliedRev = 0;
                    try
                    {
                        _registryLock.EnterReadLock();
                        try
                        {
                            foreach (ClientInfo c in _clientRegistry.Values)
                            {
                                if (string.Equals(c.DeviceId, syncId, StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(c.Hostname, syncId, StringComparison.OrdinalIgnoreCase))
                                { found = true; appliedRev = c.AppliedRev; break; }
                            }
                        }
                        finally { _registryLock.ExitReadLock(); }
                    }
                    catch { }
                    string syncMsg = found
                        ? "当前策略版本 v" + _policyRev + ", 该终端已应用 v" + appliedRev + "; 终端每 4.5~6 秒心跳自动取走最新策略, 无需手动下发"
                        : "终端当前离线/未注册; 其上线后首次心跳即自动取走最新策略 (当前 v" + _policyRev + ")";
                    byte[] buffer = Encoding.UTF8.GetBytes(
                        "{\"success\":true,\"policyRev\":" + _policyRev + ",\"appliedRev\":" + (found ? appliedRev.ToString() : "null") +
                        ",\"message\":\"" + JsonEscape(syncMsg) + "\"}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = buffer.Length;
                    response.OutputStream.Write(buffer, 0, buffer.Length);
                }
                // 4b2. v2.29.2 设置/清除终端部门标签 (定向策略 dept: 匹配维度)
                else if (path.StartsWith("/api/clients/") && path.EndsWith("/dept") && request.HttpMethod == "POST")
                {
                    string deptId = "";
                    try { deptId = Uri.UnescapeDataString(path.Substring("/api/clients/".Length, path.Length - "/api/clients/".Length - "/dept".Length)).Trim(); } catch { }
                    string dBody = request.HasEntityBody ? ReadBodyLimited(request.InputStream, 16 * 1024) : "";
                    string deptVal = Sanitize(ExtractJsonVal(dBody, "dept"), "");
                    if (deptVal.Length > 32) deptVal = deptVal.Substring(0, 32); // 与标语同级的短文本上限
                    ClientInfo dHit = null;
                    _registryLock.EnterReadLock();
                    try
                    {
                        foreach (ClientInfo c in _clientRegistry.Values)
                        {
                            if (string.Equals(c.DeviceId, deptId, StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(c.Hostname, deptId, StringComparison.OrdinalIgnoreCase))
                            { dHit = c; break; }
                        }
                    }
                    finally { _registryLock.ExitReadLock(); }
                    if (dHit == null)
                    {
                        ReplyError(context, 404, "client_not_found");
                    }
                    else
                    {
                        SetDeptTag(dHit.DeviceId, deptVal);
                        _registryLock.EnterWriteLock();
                        try { dHit.Department = deptVal; }
                        finally { _registryLock.ExitWriteLock(); }
                        _registryDirty = true;
                        BumpRegistryDataVersion();
                        // 命中该终端的定向策略结果缓存随 10s TTL 自然失效
                        NgInfo("ADMIN", "终端部门标签已更新", new string[] {
                            "device=" + dHit.DeviceId,
                            "dept=" + (deptVal.Length == 0 ? "(cleared)" : deptVal),
                            "operator=" + CurrentAdminUser(request) });
                        byte[] dBuffer = Encoding.UTF8.GetBytes(
                            "{\"success\":true,\"deviceId\":\"" + JsonEscape(dHit.DeviceId) +
                            "\",\"dept\":\"" + JsonEscape(deptVal) + "\"}");
                        response.ContentType = "application/json; charset=utf-8";
                        response.ContentLength64 = dBuffer.Length;
                        response.OutputStream.Write(dBuffer, 0, dBuffer.Length);
                    }
                }
                // v3.2 组织架构: CSV 导入 (部门,小组,用户名; 管理员)。整份 fail-closed:
                // 任何非法行拒绝整份导入。请求体 = 裸 CSV 文本 (text/plain)。
                else if (path == "/api/org/import" && request.HttpMethod == "POST")
                {
                    string ob = request.HasEntityBody ? ReadBodyLimited(request.InputStream, 512 * 1024) : "";
                    if (ob == null) { ReplyError(context, 413, "body too large"); return; }
                    int deps, grps, mems;
                    string ierr = ImportOrgCsv(ob, out deps, out grps, out mems);
                    if (ierr != null)
                    {
                        NgWarn("POLICY", "组织架构导入被拒绝", new string[] { "error=" + ierr, "operator=" + CurrentAdminUser(request) });
                        ReplyError(context, 400, ierr);
                    }
                    else
                    {
                        NgInfo("POLICY", "组织架构导入完成", new string[] {
                            "departments=" + deps, "groups=" + grps, "members=" + mems,
                            "operator=" + CurrentAdminUser(request) });
                        byte[] ob2 = Encoding.UTF8.GetBytes("{\"success\":true,\"departments\":" +
                            deps + ",\"groups\":" + grps + ",\"members\":" + mems + "}");
                        response.ContentType = "application/json; charset=utf-8";
                        response.ContentLength64 = ob2.Length;
                        response.OutputStream.Write(ob2, 0, ob2.Length);
                    }
                }
                // v3.2 组织架构: 树查询 (管理员) —— 部门 -> 小组 -> 用户名列表
                else if (path == "/api/org" && request.HttpMethod == "GET")
                {
                    byte[] otb = Encoding.UTF8.GetBytes(OrgTreeJson());
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = otb.Length;
                    response.OutputStream.Write(otb, 0, otb.Length);
                }
                // v3.2 组织架构: 清空名单 (管理员)。已派生的部门标签保留 —— 管理员可
                // 用既有 /api/clients/{id}/dept 逐台清理, 或直接重装覆盖。
                else if (path == "/api/org/clear" && request.HttpMethod == "POST")
                {
                    ClearOrgState();
                    NgInfo("POLICY", "组织架构名单已清空", new string[] { "operator=" + CurrentAdminUser(request) });
                    byte[] ctb = Encoding.UTF8.GetBytes("{\"success\":true}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = ctb.Length;
                    response.OutputStream.Write(ctb, 0, ctb.Length);
                }
                // 4c. Remove a decommissioned endpoint from the live fleet registry
                else if (path.StartsWith("/api/clients/") && request.HttpMethod == "DELETE")
                {
                    string targetId = Uri.UnescapeDataString(path.Substring("/api/clients/".Length));
                    bool removed = RemoveClientById(targetId);
                    NgInfo("CLIENT", "终端已从注册表移除", new string[] { "id=" + targetId, "removed=" + (removed ? "true" : "false"), "operator=" + CurrentAdminUser(request) });
                    byte[] buffer = Encoding.UTF8.GetBytes("{\"success\":" + (removed ? "true" : "false") + ",\"removed\":\"" + targetId.Replace("\"", "") + "\"}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = buffer.Length;
                    response.OutputStream.Write(buffer, 0, buffer.Length);
                }
                // 5b. v2.7 策略状态摘要 (控制台头部 / 策略达标率)
                else if (path == "/api/summary" && request.HttpMethod == "GET")
                {
                    // Task 12 (spec 9.2): the summary counts ride the SAME per-device online
                    // helper as the fleet list and the group summary (CountFleetStatus).
                    int total, online, compliant;
                    CountFleetStatus(out total, out online, out compliant);
                    StringBuilder sum = new StringBuilder();
                    sum.Append("{\"success\":true");
                    sum.Append(",\"policyRev\":").Append(_policyRev);
                    sum.Append(",\"policyHash\":\"").Append(JsonEscape(_policyHash)).Append("\"");
                    sum.Append(",\"policyUpdatedAt\":\"").Append(JsonEscape(_policyUpdatedAt)).Append("\"");
                    sum.Append(",\"screenshotPolicy\":\"").Append(JsonEscape(ExtractJsonString(_currentConfigJson, "screenshotPolicy"))).Append("\"");
                    sum.Append(",\"metrics\":{\"totalManaged\":").Append(total)
                        .Append(",\"onlineGuarded\":").Append(online)
                        .Append(",\"policyCompliant\":").Append(compliant)
                        .Append("}");
                    sum.Append(",\"serverTimestamp\":").Append(ToUnixMs(DateTime.Now));
                    sum.Append("}");
                    byte[] sumBuf = Encoding.UTF8.GetBytes(sum.ToString());
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = sumBuf.Length;
                    response.OutputStream.Write(sumBuf, 0, sumBuf.Length);
                }
                // 5c. v2.7 截图/防篡改审计事件聚合 (终端批量上报 + 控制台拉取)
                // v2.22 控制台: 请求"一键解密" (把取件任务挂在目标设备名下, 等它来拉)
                else if (path == "/api/shots/fetch" && request.HttpMethod == "GET")
                {
                    string fdev = request.QueryString["device"];
                    string fpath = request.QueryString["path"];
                    string fAdmin = CurrentAdminUser(request);
                    bool ok = false;
                    if (!string.IsNullOrEmpty(fdev) && !string.IsNullOrEmpty(fpath))
                    {
                        lock (_fetchLock)
                        {
                            FetchTask t = new FetchTask();
                            t.Path = fpath;
                            t.Created = DateTime.Now;
                            t.RequestedBy = fAdmin;
                            _pendingFetch[fdev] = t;
                            ok = true;
                        }
                        NgInfo("EVIDENCE", "已下发截图存证取件请求", new string[] { "device=" + fdev, "path=" + fpath, "operator=" + fAdmin });
                    }
                    byte[] fb = Encoding.UTF8.GetBytes("{\"success\":" + (ok ? "true" : "false") + "}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = fb.Length;
                    response.OutputStream.Write(fb, 0, fb.Length);
                }
                // v2.22 控制台: 已回传存证清单 (含下载 id) / 下载解密后的 PNG
                else if (path == "/api/shots/evidence" && request.HttpMethod == "GET")
                {
                    int evidenceLimit = 1000;
                    int.TryParse(request.QueryString["limit"], out evidenceLimit);
                    if (evidenceLimit < 1) evidenceLimit = 1000;
                    if (evidenceLimit > 2000) evidenceLimit = 2000;
                    byte[] eb = Encoding.UTF8.GetBytes(EvidenceJson(request.QueryString["device"], request.QueryString["ip"], request.QueryString["category"], evidenceLimit));
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = eb.Length;
                    response.OutputStream.Write(eb, 0, eb.Length);
                }
                else if (path == "/api/shots/evidence/file" && request.HttpMethod == "GET")
                {
                    string eid = SafeName(request.QueryString["id"]);
                    string full = Path.Combine(EvidencePath(), eid);
                    if (File.Exists(full))
                    {
                        long pngLength;
                        using (FileStream png = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read))
                        {
                            pngLength = png.Length;
                            response.ContentType = "image/png";
                            // Evidence is sensitive: preview inline but never keep a browser cache.
                            response.AddHeader("Content-Disposition", "inline; filename=\"" + eid + "\"");
                            response.AddHeader("Cache-Control", "no-store, no-cache, must-revalidate");
                            response.AddHeader("Pragma", "no-cache");
                            response.AddHeader("X-Content-Type-Options", "nosniff");
                            response.ContentLength64 = pngLength;
                            byte[] transferBuffer = new byte[64 * 1024];
                            int read;
                            while ((read = png.Read(transferBuffer, 0, transferBuffer.Length)) > 0)
                                response.OutputStream.Write(transferBuffer, 0, read);
                        }
                        NgInfo("EVIDENCE", "存证图片已下载", new string[] { "id=" + eid, "bytes=" + pngLength, "operator=" + CurrentAdminUser(request), "ip=" + clientIp });
                    }
                    else
                    {
                        NgWarn("EVIDENCE", "存证图片不存在", new string[] { "id=" + eid, "operator=" + CurrentAdminUser(request) });
                        response.StatusCode = 404;
                        response.ContentLength64 = 0;
                    }
                }
                // v2.22 客户端(服务)拉取取件任务: 有多久有效窗口, 过期自动作废
                else if (path == "/api/forensic/pending" && request.HttpMethod == "GET")
                {
                    string pdev = request.QueryString["device"] ?? "";
                    string ppath = "";
                    lock (_fetchLock)
                    {
                        FetchTask t;
                        if (_pendingFetch.TryGetValue(pdev, out t))
                        {
                            if ((DateTime.Now - t.Created).TotalMinutes > 10) { _pendingFetch.Remove(pdev); }
                            else if (!t.Consumed && !t.UploadInProgress)
                            {
                                ppath = t.Path;
                                if (!string.IsNullOrEmpty(ppath))
                                    NgInfo("EVIDENCE", "取件任务已下发给终端", new string[] { "device=" + pdev, "path=" + ppath });
                            }
                        }
                    }
                    // Emit portable separators in JSON. Older XP/Win7 clients used a
                    // minimal JSON string reader that did not decode escaped backslashes;
                    // forward slashes avoid turning Vault\\2026 into a rooted \\2026 path.
                    string clientPath = (ppath ?? "").Replace('\\', '/');
                    byte[] pb = Encoding.UTF8.GetBytes("{\"success\":true,\"path\":\"" + JsonEscape(clientPath) + "\"}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = pb.Length;
                    response.OutputStream.Write(pb, 0, pb.Length);
                }
                // v2.22 客户端(服务)回传密文: 解密成功才落盘, 并记一条审计(谁在何时取走了哪张证)
                else if (path == "/api/forensic/upload" && request.HttpMethod == "POST")
                {
                    // Separate bounded lane: only two image decrypts/base64 bodies at once.
                    if (!_forensicUploadGate.WaitOne(0)) { ReplyError(context, 429, "forensic upload busy"); return; }
                    try
                    {
                    // FIX C7 (SRV-02): 取证回传限额 + 必须有未过期的取件任务 + sha256 校验 + evidence 配额
                    if (request.ContentLength64 > 12L * 1024 * 1024)
                    { ReplyError(context, 413, "body too large"); return; }
                    string ub = ReadBodyLimited(request.InputStream, 12 * 1024 * 1024);
                    if (ub == null) { ReplyError(context, 413, "body too large"); return; }
                    string uDev = ExtractJsonVal(ub, "deviceId");
                    string uPath = ExtractJsonVal(ub, "path");
                    string uSha = ExtractJsonVal(ub, "sha256");
                    string uData = ExtractJsonVal(ub, "data");
                    string uErr = "";
                    bool uOk = false;
                    FetchTask uploadTask = null;
                    if (string.IsNullOrEmpty(uData)) { ReplyError(context, 400, "missing data field"); return; }
                    if (string.IsNullOrEmpty(uSha)) { ReplyError(context, 400, "missing sha256 field"); return; }
                    if (string.IsNullOrEmpty(uPath)) { ReplyError(context, 400, "missing path field"); return; }
                    int taskErrorStatus = 0;
                    string taskError = "";
                    lock (_fetchLock)
                    {
                        FetchTask ftCheck;
                        if (_pendingFetch.TryGetValue(uDev, out ftCheck) && ftCheck != null)
                        {
                            if ((DateTime.Now - ftCheck.Created).TotalMinutes > 10)
                            {
                                _pendingFetch.Remove(uDev);
                                taskErrorStatus = 403; taskError = "no pending fetch task";
                            }
                            else if (ftCheck.Consumed)
                            {
                                taskErrorStatus = 400; taskError = "fetch task already consumed";
                            }
                            else if (ftCheck.UploadInProgress)
                            {
                                taskErrorStatus = 409; taskError = "fetch task upload already in progress";
                            }
                            else if (!FetchPathsEqual(ftCheck.Path, uPath))
                            {
                                taskErrorStatus = 400; taskError = "path does not match pending fetch task";
                            }
                            else
                            {
                                uploadTask = ftCheck;
                                uploadTask.UploadInProgress = true;
                            }
                        }
                        else
                        {
                            taskErrorStatus = 403; taskError = "no pending fetch task";
                        }
                    }
                    if (taskErrorStatus != 0) { ReplyError(context, taskErrorStatus, taskError); return; }
                    try
                    {
                        if (!string.IsNullOrEmpty(uData))
                        {
                            if (uData.Length > 12 * 1024 * 1024) { uErr = "data base64 too large"; }
                            else
                            {
                                byte[] blob = Convert.FromBase64String(uData);
                                if (blob == null || blob.Length > 8 * 1024 * 1024) { uErr = "blob too large (max 8MB)"; }
                                else
                                {
                                    // FIX C7: 取件任务已在上方统一校验（无待取件任务直接 403）
                                    {
                                        byte[] png = DecryptVaultBlob(blob, out uErr);
                                        if (png != null)
                                        {
                                            // FIX C7: 客户端 WatermarkService.FetchTick 上报的是**密文 .ngs** 的 sha256，
                                            //   这里同时接受"解密后 PNG"与"原始密文"两种 sha256，两者都不匹配才拒绝
                                            //   （既满足 C7 完整性校验，又不会让现有 v2.25/2.26 客户端的取件全部失败）
                                            bool shaOk = string.Equals(Sha256HexBytes(png), uSha, StringComparison.OrdinalIgnoreCase)
                                                      || string.Equals(Sha256HexBytes(blob), uSha, StringComparison.OrdinalIgnoreCase);
                                            if (!shaOk) { uErr = "sha256 mismatch"; png = null; }
                                        }
                                        if (png != null)
                                        {
                                            string shotId = EvidenceShotId(uPath, "shot");
                                            if (uDev.Length > 128 || shotId.Length > 128 || uPath.Length > 1024)
                                            {
                                                uErr = "device or shot id too long";
                                            }
                                            else
                                            {
                                                string dest = Path.Combine(EvidencePath(),
                                                    SafeName(uDev) + "__" + SafeName(shotId) + ".png");
                                                string saveError;
                                                if (WriteEvidencePngAtomically(dest, png, out saveError))
                                                {
                                                    TrimEvidenceDir(EvidenceMaxBytes);
                                                    AppendEvidenceUploadMetadata(EvidencePath(), Path.GetFileName(dest),
                                                        uDev, shotId, clientIp, png.Length, blob);
                                                    uOk = true;
                                                    string reqBy = uploadTask != null && !string.IsNullOrEmpty(uploadTask.RequestedBy)
                                                        ? uploadTask.RequestedBy : "admin";
                                                    NgInfo("EVIDENCE", "存证密文已接收并解密落盘", new string[] { "file=" + Path.GetFileName(dest), "bytes=" + png.Length, "device=" + uDev, "clientSha256=" + uSha });
                                                    // 取件留痕: 审计日志记一条, 便于事后核对"谁取走了哪张证"
                                                    try
                                                    {
                                                        bool auditIgnored;
                                                        AppendAuditEvents("[{\"deviceId\":\"" + JsonEscape(uDev) +
                                                            "\",\"username\":\"" + JsonEscape(reqBy) + "\",\"type\":\"shot_fetched\",\"detail\":\"evidence retrieved and decrypted: " +
                                                            JsonEscape(shotId) + "\",\"time\":\"" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\"}]", out auditIgnored);
                                                    }
                                                    catch { }
                                                }
                                                else uErr = saveError;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    catch (Exception ux) { uErr = ux.Message; }
                    lock (_fetchLock)
                    {
                        if (uploadTask != null)
                        {
                            uploadTask.UploadInProgress = false;
                            if (uOk) uploadTask.Consumed = true; // 成功后才一次性消费；失败可由客户端修正后重试
                        }
                    }
                    if (!uOk && !string.IsNullOrEmpty(uErr))
                        NgWarn("EVIDENCE", "存证回传失败", new string[] { "device=" + uDev, "error=" + uErr, "ip=" + clientIp });
                    if (!uOk) response.StatusCode = 400;
                    byte[] ub2 = Encoding.UTF8.GetBytes("{\"success\":" + (uOk ? "true" : "false") +
                        ",\"error\":\"" + JsonEscape(uErr) + "\"}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = ub2.Length;
                    response.OutputStream.Write(ub2, 0, ub2.Length);
                    }
                    finally { _forensicUploadGate.Release(); }
                }
                else if (path == "/api/forensic/sync" && request.HttpMethod == "POST")
                {
                    if (!_forensicUploadGate.WaitOne(0)) { ReplyError(context, 429, "forensic upload busy"); return; }
                    try
                    {
                        if (request.ContentLength64 > 8L * 1024 * 1024) { ReplyError(context, 413, "encrypted image exceeds 8MB"); return; }
                        if (request.ContentType == null || !request.ContentType.StartsWith("application/octet-stream", StringComparison.OrdinalIgnoreCase))
                        { ReplyError(context, 415, "application/octet-stream required"); return; }
                        byte[] encrypted = ReadBytesLimited(request.InputStream, 8 * 1024 * 1024);
                        if (encrypted == null) { ReplyError(context, 413, "encrypted image exceeds 8MB"); return; }
                        string syncDev = request.QueryString["device"] ?? "";
                        string syncPath = request.QueryString["path"] ?? "";
                        string syncSha = request.QueryString["sha256"] ?? "";
                        bool registered = false;
                        _registryLock.EnterReadLock();
                        try
                        {
                            if (!string.IsNullOrEmpty(syncDev))
                            {
                                foreach (ClientInfo registeredClient in _clientRegistry.Values)
                                {
                                    if (registeredClient != null && string.Equals(registeredClient.DeviceId, syncDev, StringComparison.OrdinalIgnoreCase))
                                    {
                                        registered = true;
                                        break;
                                    }
                                }
                            }
                        }
                        finally { _registryLock.ExitReadLock(); }
                        if (!registered) { ReplyError(context, 403, "device is not registered"); return; }
                        if (encrypted.Length == 0 || encrypted.Length > 8 * 1024 * 1024) { ReplyError(context, 413, "encrypted image exceeds 8MB"); return; }
                        if (!string.Equals(Sha256HexBytes(encrypted), syncSha, StringComparison.OrdinalIgnoreCase)) { ReplyError(context, 400, "sha256 mismatch"); return; }
                        string decryptError;
                        byte[] png = DecryptVaultBlob(encrypted, out decryptError);
                        if (png == null) { ReplyError(context, 400, "decrypt failed: " + decryptError); return; }
                        string shotId = EvidenceShotId(syncPath, "shot");
                        if (string.IsNullOrEmpty(shotId) || shotId.Length > 128 || syncDev.Length > 128 || syncPath.Length > 1024 ||
                            shotId.IndexOf("..", StringComparison.Ordinal) >= 0) { ReplyError(context, 400, "invalid shot id"); return; }
                        string fileName = SafeName(syncDev) + "__" + SafeName(shotId) + ".png";
                        string target = Path.Combine(EvidencePath(), fileName);
                        string evidenceSaveError;
                        if (!WriteEvidencePngAtomically(target, png, out evidenceSaveError))
                        { ReplyError(context, 409, evidenceSaveError); return; }
                        TrimEvidenceDir(EvidenceMaxBytes);
                        AppendEvidenceUploadMetadata(EvidencePath(), fileName, syncDev, shotId, clientIp, png.Length, encrypted);
                        byte[] syncReply = Encoding.UTF8.GetBytes("{\"success\":true,\"id\":\"" + JsonEscape(fileName) + "\"}");
                        response.ContentType = "application/json; charset=utf-8";
                        response.ContentLength64 = syncReply.Length;
                        response.OutputStream.Write(syncReply, 0, syncReply.Length);
                        NgInfo("EVIDENCE", "自动截图同步完成", new string[] { "device=" + syncDev, "ip=" + clientIp, "shotId=" + shotId, "bytes=" + png.Length });
                    }
                    catch (Exception ex) { ReplyError(context, 400, "sync failed: " + ex.Message); }
                    finally { _forensicUploadGate.Release(); }
                }
                else if (path == "/api/audit/events" && request.HttpMethod == "POST")
                {
                    // FIX C1/C7: 审计上报 body 限 4MB、事件数 ≤5000，超限返回 413。
                    //   新客户端分段后单批 ≤512KB/≤1000 条；放宽到 4MB/5000 是为兼容现场仍可能存在的
                    //   ≤v2.25 旧客户端（它们整文件上传，积压数小时可达数 MB），避免 413 后无限重试。
                    string body = request.HasEntityBody ? ReadBodyLimited(request.InputStream, 4 * 1024 * 1024) : "";
                    if (body == null) { ReplyError(context, 413, "body too large"); return; }
                    if (!IsValidJsonArrayOrObject(body)) { ReplyError(context, 400, "invalid audit json"); return; }
                    bool tooMany;
                    int stored = AppendAuditEvents(body, out tooMany);
                    // FIX C1（兼容旧客户端）: 事件数超限不再回 413 —— 旧客户端收到 4xx 会把整文件
                    //   回写并每 5 秒重试，形成"审计文件只增不减"的正反馈。这里改为只保留最后 5000 条
                    //   并回 200（旧客户端会删除已上传文件），服务端日志记录截断数量。
                    if (tooMany)
                    {
                        LogAuditTruncated();
                    }
                    byte[] auditBuf = Encoding.UTF8.GetBytes("{\"success\":true,\"stored\":" + stored + (tooMany ? ",\"truncated\":true" : "") + "}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = auditBuf.Length;
                    response.OutputStream.Write(auditBuf, 0, auditBuf.Length);
                }
                else if (path == "/api/audit/events" && request.HttpMethod == "GET")
                {
                    int auditLimit = 300;
                    string auditLimitText = GetLogQueryValue(request, "limit");
                    if (!int.TryParse(auditLimitText, out auditLimit)) auditLimit = 300;
                    if (auditLimit < 1) auditLimit = 1;
                    if (auditLimit > 2000) auditLimit = 2000;
                    string auditDevice = GetLogQueryValue(request, "device");
                    string auditType = GetLogQueryValue(request, "type");
                    string auditQuery = GetLogQueryValue(request, "q");
                    string auditDate = GetLogQueryValue(request, "date");
                    string auditOffsetText = GetLogQueryValue(request, "offset");
                    int auditOffset = 0;
                    int.TryParse(auditOffsetText, out auditOffset);
                    bool auditHistory = !string.IsNullOrEmpty(auditDate)
                        || !string.IsNullOrEmpty(auditDevice)
                        || (!string.IsNullOrEmpty(auditType) && !string.Equals(auditType, "all", StringComparison.OrdinalIgnoreCase))
                        || !string.IsNullOrEmpty(auditQuery) || auditOffset > 0;
                    string auditJson;
                    if (auditHistory)
                    {
                        int am, ar;
                        auditJson = ReadAuditHistory(auditLimit, auditDevice, auditType, auditQuery, auditDate, auditOffset, false, out am, out ar);
                    }
                    else
                    {
                        auditJson = ReadAuditEvents(auditLimit);
                    }
                    byte[] auditGetBuf = Encoding.UTF8.GetBytes(auditJson);
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = auditGetBuf.Length;
                    response.OutputStream.Write(auditGetBuf, 0, auditGetBuf.Length);
                }
                // v2.18 存证查阅: 只回 shot_archived 事件 + 汇总统计, 供控制台"截图存证"
                // 面板直接列表 (服务端只存元数据, 图像密文在终端, 按 shotId 取证解密)
                // FIX-B §2.2: 客户端自检/错误上报（POST 免认证只写；GET 需登录，独立环形缓冲）
                else if (path == "/api/client/errors" && request.HttpMethod == "POST")
                {
                    if (request.ContentLength64 > 256 * 1024)
                    { ReplyError(context, 413, "body too large"); return; }
                    string ceBody = ReadBodyLimited(request.InputStream, 256 * 1024);
                    if (ceBody == null) { ReplyError(context, 413, "body too large"); return; }
                    string ceDev = ExtractJsonVal(ceBody, "deviceId");
                    if (string.IsNullOrEmpty(ceDev)) { ReplyError(context, 400, "deviceId required"); return; }
                    bool ceTooMany;
                    string ceDeviceOut;
                    int ceStored = AppendClientErrorBatch(ceBody, out ceTooMany, out ceDeviceOut);
                    byte[] ceBuf = Encoding.UTF8.GetBytes("{\"success\":true,\"stored\":" + ceStored +
                        (ceTooMany ? ",\"truncated\":true" : "") + "}");
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = ceBuf.Length;
                    response.OutputStream.Write(ceBuf, 0, ceBuf.Length);
                }
                else if (path == "/api/client/errors" && request.HttpMethod == "GET")
                {
                    int ceLimit = 200;
                    if (request.QueryString != null && request.QueryString["limit"] != null)
                    {
                        int.TryParse(request.QueryString["limit"], out ceLimit);
                        if (ceLimit < 1) ceLimit = 1;
                        if (ceLimit > 1000) ceLimit = 1000;
                    }
                    byte[] ceGet = Encoding.UTF8.GetBytes(ReadClientErrors(ceLimit));
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = ceGet.Length;
                    response.OutputStream.Write(ceGet, 0, ceGet.Length);
                }
                else if (path == "/api/shots" && request.HttpMethod == "GET")
                {
                    int shotLimit = 500;
                    string shotLimitText = GetLogQueryValue(request, "limit");
                    if (!int.TryParse(shotLimitText, out shotLimit)) shotLimit = 500;
                    if (shotLimit < 1) shotLimit = 1;
                    if (shotLimit > 5000) shotLimit = 5000;
                    string shotDevice = GetLogQueryValue(request, "device");
                    string shotQuery = GetLogQueryValue(request, "q");
                    string shotDate = GetLogQueryValue(request, "date");
                    string shotOffsetText = GetLogQueryValue(request, "offset");
                    int shotOffset = 0;
                    int.TryParse(shotOffsetText, out shotOffset);
                    bool shotHistory = !string.IsNullOrEmpty(shotDate)
                        || !string.IsNullOrEmpty(shotDevice) || !string.IsNullOrEmpty(shotQuery)
                        || shotOffset > 0;
                    string shotJson;
                    if (shotHistory)
                    {
                        int sm, sr;
                        shotJson = ReadAuditHistory(Math.Min(shotLimit, 2000), shotDevice, "", shotQuery, shotDate, shotOffset, true, out sm, out sr);
                    }
                    else
                    {
                        shotJson = ReadShotEvents(shotLimit);
                    }
                    byte[] shotBuf = Encoding.UTF8.GetBytes(shotJson);
                    response.ContentType = "application/json; charset=utf-8";
                    response.ContentLength64 = shotBuf.Length;
                    response.OutputStream.Write(shotBuf, 0, shotBuf.Length);
                }
                // v2.27: 服务端日志查询（管理员鉴权；只从文件尾部倒读，最多 8MB）
                else if (path == "/api/logs" && request.HttpMethod == "GET")
                {
                    try
                    {
                        int logLimit = 200;
                        string logLimitText = GetLogQueryValue(request, "limit");
                        int parsedLimit;
                        if (int.TryParse(logLimitText, out parsedLimit)) logLimit = parsedLimit;
                        if (logLimit < 1) logLimit = 1;
                        if (logLimit > 2000) logLimit = 2000;
                        string logLevel = GetLogQueryValue(request, "level");
                        string logCategory = GetLogQueryValue(request, "category");
                        string logQuery = GetLogQueryValue(request, "q");
                        string logDate = GetLogQueryValue(request, "date");
                        string logScope = GetLogQueryValue(request, "scope");
                        bool logOpsOnly = string.Equals(logScope, "ops", StringComparison.OrdinalIgnoreCase)
                            || string.Equals(logScope, "key", StringComparison.OrdinalIgnoreCase)
                            || string.Equals(logCategory, "OPS", StringComparison.OrdinalIgnoreCase);
                        if (logOpsOnly && string.Equals(logCategory, "OPS", StringComparison.OrdinalIgnoreCase))
                            logCategory = "";
                        int logMatched;
                        int logReturned;
                        string logJson = BuildServerLogsJson(logLimit, logLevel, logCategory, logQuery, logDate, logOpsOnly, out logMatched, out logReturned);
                        byte[] logBuf = Encoding.UTF8.GetBytes(logJson);
                        response.ContentType = "application/json; charset=utf-8";
                        response.ContentLength64 = logBuf.Length;
                        response.OutputStream.Write(logBuf, 0, logBuf.Length);
                    }
                    catch (Exception logEx)
                    {
                        NgError("HTTP", "/api/logs 读取失败", logEx);
                        ReplyError(context, 500, "logs_unavailable");
                    }
                }
                // 6. Browser UI & Static Asset Serving
                else
                {
                    ServeStaticOrConsole(request, response);
                }

                response.Close();
            }
            catch (Exception exReq)
            {
                try
                {
                    string reqPath = "";
                    string reqMethod = "";
                    string reqIp = "";
                    try
                    {
                        reqPath = context.Request.Url.AbsolutePath;
                        reqMethod = context.Request.HttpMethod;
                        reqIp = context.Request.RemoteEndPoint == null ? "" : context.Request.RemoteEndPoint.Address.ToString();
                    }
                    catch { }
                    NgError("HTTP", "处理 HTTP 请求时发生未处理异常", exReq,
                        new string[] { "path=" + reqPath, "method=" + reqMethod, "ip=" + reqIp });
                }
                catch { }
                // v3.0.2: 中途抛异常时连接未关闭会悬挂占资源, 5000 终端规模下必须回收
                try { context.Response.Abort(); } catch { }
            }
        }

        // ══════════════ v2.11 管理员认证 (本地账户文件 + 内存会话) ══════════════

        private static string Sha256Hex(string input)
        {
            using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(input));
                System.Text.StringBuilder sb = new System.Text.StringBuilder(hash.Length * 2);
                foreach (byte b in hash) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }

        private static string NewSalt()
        {
            byte[] raw = new byte[8];
            // v2.14b: 不用 using —— RNGCryptoServiceProvider 在 .NET 4.0/4.5 (Win7 常见)
            // 中尚未实现 IDisposable, using 会触发 CS1674。本方法仅首次创建 admins.json
            // 时调用一次, 不显式释放无资源压力; .NET 4.6+ 语义不变。
            try
            {
                System.Security.Cryptography.RNGCryptoServiceProvider rng = new System.Security.Cryptography.RNGCryptoServiceProvider();
                rng.GetBytes(raw);
            }
            catch
            {
                // 极端环境 RNG 不可用时: 由 Guid/时钟构成降级熵源, 盐仍具备随机性
                byte[] g = Guid.NewGuid().ToByteArray();
                long t = DateTime.UtcNow.Ticks;
                for (int i = 0; i < raw.Length; i++)
                    raw[i] = (byte)(g[i % g.Length] ^ (t >> ((i % 8) * 8)));
            }
            System.Text.StringBuilder sb = new System.Text.StringBuilder(raw.Length * 2);
            foreach (byte b in raw) sb.Append(b.ToString("x2"));
            return sb.ToString();
        }

        // 首次运行自动创建默认账户 admin / Admin@8888, 并在服务器控制台窗口醒目提示
        private static void LoadAdmins()
        {
            bool fileExists = false;
            try
            {
                _adminsPath = DataPath("admins.json");
                fileExists = File.Exists(_adminsPath);
                if (fileExists)
                {
                    // 解析自写盘格式 [{"user":"u","salt":"s","hash":"h"},...]: 整组正则匹配, 兼容多账户
                    string json = File.ReadAllText(_adminsPath, Encoding.UTF8);
                    lock (_adminLock)
                    {
                        _admins.Clear();
                        foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(
                            json, "\"user\":\"([^\"]*)\",\"salt\":\"([^\"]*)\",\"hash\":\"([^\"]*)\""))
                        {
                            _admins.Add(new AdminAccount { User = m.Groups[1].Value, Salt = m.Groups[2].Value, Hash = m.Groups[3].Value });
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                // FIX C14 (SRV-05): 读取失败时保留原文件，下方只放"内存紧急账户"，绝不覆盖
                NgError("SECURITY", "admins.json 读取/解析失败（保留原文件，稍后启用内存紧急账户）", ex);
            }
            if (!fileExists)
            {
                // 真正的首次运行：创建默认账户并落盘
                string defSalt = NewSalt();
                lock (_adminLock)
                {
                    _admins.Clear();
                    _admins.Add(new AdminAccount { User = "admin", Salt = defSalt, Hash = Sha256Hex(defSalt + ":Admin@8888") });
                }
                SaveAdmins();
                NgWarn("SECURITY", "首次运行已创建默认管理员 admin/Admin@8888，请登录后在 系统设置 → 管理员账户 中立即修改密码", new string[] { "file=" + _adminsPath });
            }
            else if (_admins.Count == 0)
            {
                // FIX C14 (SRV-05): 文件存在但解析失败/为空 —— 不覆盖原文件，只放内存紧急账户并醒目告警
                string defSalt = NewSalt();
                lock (_adminLock)
                {
                    _admins.Add(new AdminAccount { User = "admin", Salt = defSalt, Hash = Sha256Hex(defSalt + ":Admin@8888") });
                }
                NgError("SECURITY", "admins.json 损坏或为空，已启用内存紧急管理员 admin/Admin@8888（原文件未改动）；请立即登录重建管理员账户，然后手工修复 admins.json");
            }
        }

        private static void SaveAdmins()
        {
            try
            {
                System.Text.StringBuilder sb = new System.Text.StringBuilder("[");
                lock (_adminLock)
                {
                    for (int i = 0; i < _admins.Count; i++)
                    {
                        if (i > 0) sb.Append(",");
                        sb.Append("{\"user\":\"").Append(_admins[i].User)
                          .Append("\",\"salt\":\"").Append(_admins[i].Salt)
                          .Append("\",\"hash\":\"").Append(_admins[i].Hash).Append("\"}");
                    }
                }
                sb.Append("]");
                // FIX C14: 原子写（临时文件 + File.Replace），避免 Delete/Move 之间崩溃导致账户文件丢失
                WriteFileAtomic(_adminsPath, sb.ToString());
            }
            catch (Exception ex) { NgError("ADMIN", "管理员账户写入失败", ex); }
        }

        // 登录成功返回会话令牌, 失败返回 null
        private static string TryLogin(string user, string password)
        {
            if (user.Length == 0 || user.Length > 32 || password == null || password.Length == 0) return null;
            AdminAccount hit = null;
            lock (_adminLock)
            {
                foreach (AdminAccount a in _admins)
                    if (a.User == user) { hit = a; break; }
            }
            if (hit == null) return null;
            // 恒定时间比较思路: 无论是否命中都计算一次哈希
            string calc = Sha256Hex(hit.Salt + ":" + password);
            if (calc != hit.Hash) return null;
            string token = Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N").Substring(0, 16);
            lock (_adminLock)
            {
                _sessions[token] = new AdminSession { User = user, ExpiresUtc = DateTime.UtcNow.AddHours(12) };
                // 会话清理: 顺带移除过期令牌
                List<string> dead = new List<string>();
                foreach (KeyValuePair<string, AdminSession> kv in _sessions)
                    if (kv.Value.ExpiresUtc < DateTime.UtcNow) dead.Add(kv.Key);
                foreach (string k in dead) _sessions.Remove(k);
            }
            return token;
        }

        // 管理 API 只信 X-Admin-Token。HttpOnly Cookie 仅用于证据图片 GET 直链，
        // 不能用于 POST/DELETE 或普通管理查询，从分发点压缩 CSRF 与 Cookie 重放面。
        private static string ReadAdminToken(HttpListenerRequest request)
        {
            if (request == null) return null;
            string token = request.Headers["X-Admin-Token"];
            if (!String.IsNullOrEmpty(token)) return token;
            try
            {
                string path = request.Url == null ? "" : request.Url.AbsolutePath.ToLowerInvariant();
                if (request.HttpMethod != "GET" || path != "/api/shots/evidence/file") return null;
                System.Net.Cookie c = request.Cookies["ng_admin"];
                if (c != null && !String.IsNullOrEmpty(c.Value)) return c.Value;
            }
            catch { }
            return null;
        }

        private static bool AdminAccountExistsLocked(string user)
        {
            foreach (AdminAccount a in _admins)
                if (a != null && string.Equals(a.User, user, StringComparison.Ordinal)) return true;
            return false;
        }

        private static bool CheckAdminToken(HttpListenerRequest request)
        {
            string token = ReadAdminToken(request);
            if (String.IsNullOrEmpty(token)) return false;
            lock (_adminLock)
            {
                AdminSession sess;
                if (_sessions.TryGetValue(token, out sess) && sess != null)
                {
                    if (sess.ExpiresUtc <= DateTime.UtcNow || !AdminAccountExistsLocked(sess.User))
                    {
                        _sessions.Remove(token);
                        return false;
                    }
                    sess.ExpiresUtc = DateTime.UtcNow.AddHours(12); // 滑动续期
                    return true;
                }
            }
            return false;
        }

        /// <summary>v2.26: 从令牌解析当前管理员用户名, 用于一键解密取件审计。</summary>
        private static string CurrentAdminUser(HttpListenerRequest request)
        {
            try
            {
                string token = ReadAdminToken(request);
                if (string.IsNullOrEmpty(token)) return "";
                lock (_adminLock)
                {
                    AdminSession sess;
                    if (_sessions.TryGetValue(token, out sess) && sess != null && sess.ExpiresUtc > DateTime.UtcNow &&
                        AdminAccountExistsLocked(sess.User)) return sess.User;
                    if (sess != null) _sessions.Remove(token);
                }
            }
            catch { }
            return "";
        }

        private static void RevokeAdminSessionsLocked(string user)
        {
            List<string> revoked = new List<string>();
            foreach (KeyValuePair<string, AdminSession> kv in _sessions)
                if (kv.Value != null && string.Equals(kv.Value.User, user, StringComparison.Ordinal)) revoked.Add(kv.Key);
            for (int i = 0; i < revoked.Count; i++) _sessions.Remove(revoked[i]);
        }

        // 返回 "OK" 或错误描述
        private static string HandleAdminSave(string body, string operatorUser)
        {
            string action = ExtractJsonString(body, "action").Trim();
            string user = ExtractJsonString(body, "user").Trim();
            if (action == "change_pw")
            {
                string oldPw = ExtractJsonString(body, "oldPassword");
                string newPw = ExtractJsonString(body, "newPassword");
                if (newPw == null || newPw.Length < 6) return "新密码至少 6 位";
                lock (_adminLock)
                {
                    AdminAccount hit = null;
                    foreach (AdminAccount a in _admins) if (a.User == user) { hit = a; break; }
                    if (hit == null) return "账户不存在";
                    if (Sha256Hex(hit.Salt + ":" + oldPw) != hit.Hash) return "旧密码错误";
                    hit.Salt = NewSalt();
                    hit.Hash = Sha256Hex(hit.Salt + ":" + newPw);
                    RevokeAdminSessionsLocked(user);
                }
                SaveAdmins();
                return "OK";
            }
            if (action == "add")
            {
                string pw = ExtractJsonString(body, "password");
                if (user.Length == 0 || user.Length > 32) return "用户名需 1~32 字符";
                // v3.0.2: 拒绝含引号/反斜杠/换行的用户名 —— SaveAdmins 直接拼 JSON,
                // 特殊字符会写坏 admins.json, 下次启动解析失败退化为公开默认口令
                if (user.IndexOf('"') >= 0 || user.IndexOf('\\') >= 0 || user.IndexOf('\n') >= 0 || user.IndexOf('\r') >= 0)
                    return "用户名不能包含 \" \\ 或换行";
                if (pw == null || pw.Length < 6) return "密码至少 6 位";
                lock (_adminLock)
                {
                    foreach (AdminAccount a in _admins) if (a.User == user) return "用户名已存在";
                    string salt = NewSalt();
                    _admins.Add(new AdminAccount { User = user, Salt = salt, Hash = Sha256Hex(salt + ":" + pw) });
                }
                SaveAdmins();
                return "OK";
            }
            if (action == "del")
            {
                lock (_adminLock)
                {
                    if (_admins.Count <= 1) return "至少保留一个管理员账户";
                    if (user == operatorUser) return "不能删除当前登录账户";
                    AdminAccount hit = null;
                    foreach (AdminAccount a in _admins) if (a.User == user) { hit = a; break; }
                    if (hit == null) return "账户不存在";
                    _admins.Remove(hit);
                    RevokeAdminSessionsLocked(user);
                }
                SaveAdmins();
                return "OK";
            }
            return "未知操作";
        }

        // 终端无人值守接口白名单: 心跳 / 截图上报 / 版本查询; 其余管理 API 一律需要令牌
        /// <summary>
        /// v2.16 服务端策略 JSON → KV 行 (与旧 policy_cache.txt 同格式, 终端解析器零改动)。
        /// </summary>
        // Task 3 (Watch v1): internal —— WatermarkServer.PolicyV1.cs 投影器复用同一份 KV
        //   投影逻辑, 不另写 KV 生成; 除可见性外声明与语义保持不变。
        internal static string BuildPolicyKvText(string json)
        {
            try
            {
                if (string.IsNullOrEmpty(json)) return "";
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("# NetGuard server policy (v3.0) - persisted by SYSTEM service into HKLM");
                // KV/HKLM 是单行通道: 真实换行必须转成字面量 \n, 由客户端展开, 避免多行模板被压扁。
                string templateKv = ExtractJsonVal(json, "template").Replace("\r", "").Replace("\n", "\\n");
                KvPut(sb, "template", templateKv);
                KvPut(sb, "dept", ExtractJsonVal(json, "dept"));
                KvPut(sb, "time_format", ExtractJsonVal(json, "timeFormat"));
                double lineSpacingKv;
                if (!double.TryParse(ExtractJsonVal(json, "lineSpacing"),
                    System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out lineSpacingKv))
                    lineSpacingKv = 1.45;
                if (lineSpacingKv < 1.0) lineSpacingKv = 1.0;
                if (lineSpacingKv > 2.5) lineSpacingKv = 2.5;
                sb.AppendLine("line_spacing=" + lineSpacingKv.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture));
                // v3.0.2: emp_id 死键移除 —— flat 投影从不含 empId, 此行恒不输出;
                // 终端工号由 {empId} 占位符本地派生 (心跳上报链路不变)
                int n;
                n = ParseIntRange(ExtractJsonVal(json, "opacity"), 1, 255, -1); if (n >= 0) sb.AppendLine("opacity=" + n);
                n = ParseIntRange(ExtractJsonVal(json, "fontSize"), 8, 60, -1); if (n >= 0) sb.AppendLine("font_size=" + n);
                KvPut(sb, "font_family", ExtractJsonVal(json, "fontFamily"));
                string bold = ExtractJsonVal(json, "isBold");
                if (bold.Length > 0) sb.AppendLine("is_bold=" + ((bold == "1" || bold.ToLower() == "true") ? "1" : "0"));
                KvPut(sb, "color_rgb", ExtractJsonVal(json, "colorRgb"));
                n = ParseIntRange(ExtractJsonVal(json, "spacingX"), 60, 2000, -1); if (n >= 0) sb.AppendLine("spacing_x=" + n);
                n = ParseIntRange(ExtractJsonVal(json, "spacingY"), 40, 2000, -1); if (n >= 0) sb.AppendLine("spacing_y=" + n);
                n = ParseIntRange(ExtractJsonVal(json, "angle"), -90, 90, -1000); if (n != -1000) sb.AppendLine("angle=" + n);
                // v2.29.5: 平铺起始位置与自适应强度
                n = ParseIntRange(ExtractJsonVal(json, "tileOffsetX"), -2000, 2000, -2001); if (n != -2001) sb.AppendLine("tile_offset_x=" + n);
                n = ParseIntRange(ExtractJsonVal(json, "tileOffsetY"), -2000, 2000, -2001); if (n != -2001) sb.AppendLine("tile_offset_y=" + n);
                n = ParseIntRange(ExtractJsonVal(json, "adaptiveStrength"), 0, 100, -1); if (n >= 0) sb.AppendLine("adaptive_strength=" + n);
                // Task 4: 作用域/性能档位必须下行 (即使旧策略缺键也回退规范默认 local/smart,
                // 绝不整行缺失让终端保留旧值)。
                sb.AppendLine("adaptive_scope=" + CanonicalAdaptiveEnumValue(json, "{}", "adaptiveScope"));
                sb.AppendLine("adaptive_perf=" + CanonicalAdaptiveEnumValue(json, "{}", "adaptivePerf"));
                // 办公优先水印 Task 1: smart 采样间隔必须下行 —— 缺键/非法回退规范默认 6000,
                // 绝不整行缺失让终端保留旧间隔 (与 adaptive_scope/perf 同理由)。
                sb.AppendLine("adaptive_interval_ms=" + CanonicalPolicyInt(json, "adaptiveIntervalMs", 6000, 2000, 60000)
                    .ToString(System.Globalization.CultureInfo.InvariantCulture));
                // 空值=不迁移，必须下行；非法地址规范化为空，绝不进入终端 URL 插值。
                sb.AppendLine("server_endpoint=" + CanonicalServerEndpoint(json));
                string adapt = ExtractJsonVal(json, "adaptiveColor");
                if (adapt.Length > 0) sb.AppendLine("adaptive_color=" + ((adapt == "1" || adapt.ToLower() == "true") ? "1" : "0"));
                string wm = ExtractJsonVal(json, "watermarkEnabled");
                if (wm.Length > 0) sb.AppendLine("watermark_enabled=" + ((wm == "1" || wm.ToLower() == "true") ? "1" : "0"));
                n = ParseIntRange(ExtractJsonVal(json, "watermarkRefreshMs"), 1000, 60000, -1); if (n >= 0) sb.AppendLine("watermark_refresh_ms=" + n);
                string wmOutline = ExtractJsonVal(json, "wmOutline");
                if (wmOutline.Length > 0) sb.AppendLine("wm_outline=" + ((wmOutline == "1" || wmOutline.ToLower() == "true") ? "1" : "0"));
                n = ParseIntRange(ExtractJsonVal(json, "wmOutlineWidth"), 0, 8, -1); if (n >= 0) sb.AppendLine("wm_outline_width=" + n);
                n = ParseIntRange(ExtractJsonVal(json, "wmOutlineAlpha"), 0, 255, -1); if (n >= 0) sb.AppendLine("wm_outline_alpha=" + n);
                // 空描边颜色必须下行，明确恢复客户端自动双色描边。
                sb.AppendLine("wm_outline_color_rgb=" + ExtractJsonVal(json, "wmOutlineColorRgb").Replace("\r", "").Replace("\n", ""));
                KvPut(sb, "screenshot_policy", ExtractJsonVal(json, "screenshotPolicy"));
                string anti = ExtractJsonVal(json, "antiCapture");
                if (anti.Length > 0) sb.AppendLine("anti_capture=" + ((anti == "1" || anti.ToLower() == "true") ? "1" : "0"));
                string be = ExtractJsonVal(json, "badgeEnabled");
                if (be.Length > 0) sb.AppendLine("badge_enabled=" + ((be == "1" || be.ToLower() == "true") ? "1" : "0"));
                bool hasBadgeHoverAction = HasJsonField(json, "badgeHoverAction");
                if (hasBadgeHoverAction)
                {
                    string bha = ExtractJsonVal(json, "badgeHoverAction").Trim().ToLowerInvariant();
                    if (bha != "move" && bha != "none") bha = "hide";
                    // 新控制台只发 action；旧客户端只认布尔。none=不隐藏，hide/move=隐藏。
                    sb.AppendLine("badge_hide_on_hover=" + (bha == "none" ? "0" : "1"));
                    sb.AppendLine("badge_hover_action=" + bha);
                }
                else
                {
                    // 旧 flat 没有 action 时不得注入新键，保留旧布尔语义。
                    string bhh = ExtractJsonVal(json, "badgeHideOnHover");
                    if (bhh.Length > 0) sb.AppendLine("badge_hide_on_hover=" + ((bhh == "1" || bhh.ToLower() == "true") ? "1" : "0"));
                }
                string bpm = ExtractJsonVal(json, "badgePerMonitor");
                if (bpm.Length > 0) sb.AppendLine("badge_per_monitor=" + ((bpm == "1" || bpm.ToLower() == "true") ? "1" : "0"));
                KvPut(sb, "badge_text", ExtractJsonVal(json, "badgeText"));
                n = ParseIntRange(ExtractJsonVal(json, "badgeFontSize"), 8, 60, -1); if (n >= 0) sb.AppendLine("badge_font_size=" + n);
                KvPut(sb, "badge_color", ExtractJsonVal(json, "badgeColorRgb"));
                n = ParseIntRange(ExtractJsonVal(json, "badgeMarginRight"), 0, 800, -1); if (n >= 0) sb.AppendLine("badge_margin_right=" + n);
                n = ParseIntRange(ExtractJsonVal(json, "badgeMarginTop"), 0, 400, -1); if (n >= 0) sb.AppendLine("badge_margin_top=" + n);
                n = ParseIntRange(ExtractJsonVal(json, "badgePosX"), 0, 1000, -1); if (n >= 0) sb.AppendLine("badge_pos_x=" + n);
                n = ParseIntRange(ExtractJsonVal(json, "badgePosY"), 0, 1000, -1); if (n >= 0) sb.AppendLine("badge_pos_y=" + n);
                n = ParseIntRange(ExtractJsonVal(json, "badgeBgAlpha"), 0, 255, -1); if (n >= 0) sb.AppendLine("badge_bg_alpha=" + n);
                n = ParseIntRange(ExtractJsonVal(json, "badgeTextAlpha"), 0, 255, -1); if (n >= 0) sb.AppendLine("badge_text_alpha=" + n);
                // 空值必须下行：客户端据此清除 HKLM 自定义底纹并恢复自动反差。
                sb.AppendLine("badge_bg_color=" + ExtractJsonVal(json, "badgeBgColorRgb").Replace("\r", "").Replace("\n", ""));
                // v2.26: 存证/取回策略此前只存在于文档，未进入下发链路；这里补上
                KvPut(sb, "shot_vault", ExtractJsonVal(json, "shot_vault"));
                n = ParseIntRange(ExtractJsonVal(json, "shot_vault_max_mb"), 50, 10240, -1); if (n >= 0) sb.AppendLine("shot_vault_max_mb=" + n);
                n = ParseIntRange(ExtractJsonVal(json, "shot_vault_days"), 0, 3650, -2); if (n != -2) sb.AppendLine("shot_vault_days=" + n);
                KvPut(sb, "forensic_fetch", ExtractJsonVal(json, "forensic_fetch"));
                KvPut(sb, "shot_auto_sync", ExtractJsonVal(json, "shot_auto_sync"));
                n = ParseIntRange(ExtractJsonVal(json, "policyRev"), 0, 2147483647, -1); if (n >= 0) sb.AppendLine("policy_rev=" + n);
                KvPut(sb, "policy_hash", ExtractJsonVal(json, "policyHash"));
                return sb.ToString();
            }
            catch { return ""; }
        }

        private static void KvPut(StringBuilder sb, string key, string val)
        {
            try
            {
                if (string.IsNullOrEmpty(val)) return;
                val = val.Replace("\r", "").Replace("\n", "");
                if (val.Length == 0) return;
                sb.AppendLine(key + "=" + val);
            }
            catch { }
        }

        private static int ParseIntRange(string s, int lo, int hi, int fail)
        {
            int v;
            if (!int.TryParse(s, out v)) return fail;
            if (v < lo || v > hi) return fail;
            return v;
        }

        private static bool IsPublicEndpoint(string path, string method)
        {
            if (path == "/api/login") return true;
            if (path == "/api/version") return true;
            // Task 14 (spec 10.2): v1 capability discovery - a public read-only route.
            if (path == "/api/version.features" && method == "GET") return true;
            // Task 14 (spec 13): the Watch ops status is ADMIN-ONLY - deliberately NOT public:
            // a device HMAC can never read the fleet state through it.
            if (path == "/api/clients/heartbeat") return true;
            if (path == "/api/policy" && method == "GET") return true; // v2.16 终端策略拉取
            if (path == "/api/audit/events" && method == "POST") return true; // 终端上报; GET 查询仍需登录
            // v2.22 终端侧取件任务与回传 (仅暴露"是否有取件任务"/接收密文; 解密与落盘在服务端)
            if (path == "/api/forensic/pending" && method == "GET") return true;
            if (path == "/api/forensic/upload" && method == "POST") return true;
            if (path == "/api/forensic/sync" && method == "POST") return true;
            // FIX-B §2.2: 客户端错误/健康上报（免认证，只允许写入；GET 查询仍需登录）
            if (path == "/api/client/errors" && method == "POST") return true;
            // v2.26: 卸载通知此前不在白名单, Guard 不带 token 调用必然 401,
            //        导致控制台只能等 60 秒心跳超时才显示"已卸载"。
            if (path == "/api/clients/offline" && (method == "POST" || method == "GET")) return true;
            return false;
        }

        // FIX C6 (SRV-01): 静态资源扩展名白名单 —— .json/.jsonl/.txt/.log/.exe/.ngs/.bak 一律不对外提供
        private static bool IsAllowedStaticExt(string ext)
        {
            switch (ext)
            {
                case ".html": case ".htm": case ".css": case ".js": case ".mjs":
                case ".png": case ".jpg": case ".jpeg": case ".gif": case ".ico":
                case ".svg": case ".woff": case ".woff2":
                    return true;
            }
            return false;
        }

        // FIX C6 (SRV-01): 只从 exe 目录提供白名单静态资源。
        //   旧实现从 exe 目录 / 上级目录 / cwd 按文件名直接取文件，且 Path.Combine 接受盘符绝对路径，
        //   导致 /admins.json、/watermark_audit.jsonl、/evidence/*.png（解密后的取证图）可被任意下载。
        //   现在：BaseDirectory + 路径规范化越界校验 + 扩展名白名单，其余一律 404。
        private static void ServeStaticOrConsole(HttpListenerRequest request, HttpListenerResponse response)
        {
            try
            {
                string rootFull = Path.GetFullPath(AppDomain.CurrentDomain.BaseDirectory);
                string rootPrefix = rootFull.EndsWith(Path.DirectorySeparatorChar.ToString())
                    ? rootFull : rootFull + Path.DirectorySeparatorChar;

                string cleanPath = request.Url.AbsolutePath.TrimStart('/');
                if (string.IsNullOrEmpty(cleanPath)) cleanPath = "index.html";
                string rel = cleanPath.Replace('/', Path.DirectorySeparatorChar);

                // 数据目录/数据文件一律不对外提供（evidence/ 下是解密后的取证图）
                string relLower = rel.ToLowerInvariant();
                if (relLower == "evidence" || relLower.StartsWith("evidence" + Path.DirectorySeparatorChar))
                { SetNotFound(response); return; }
                // v2.27: 服务端日志目录（logs/）绝不对外提供，避免泄露账号/IP 等运行信息
                if (relLower == "logs" || relLower.StartsWith("logs" + Path.DirectorySeparatorChar))
                { SetNotFound(response); return; }
                if (Path.IsPathRooted(rel)) { SetNotFound(response); return; }

                string full;
                try { full = Path.GetFullPath(Path.Combine(rootFull, rel)); }
                catch { SetNotFound(response); return; }
                if (!full.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                { SetNotFound(response); return; }

                string ext = Path.GetExtension(full).ToLowerInvariant();
                if (!IsAllowedStaticExt(ext)) { SetNotFound(response); return; }

                if (!File.Exists(full))
                {
                    // 只有控制台入口允许回退到内置页面；其它未知资源直接 404
                    if (!string.Equals(cleanPath, "index.html", StringComparison.OrdinalIgnoreCase))
                    { SetNotFound(response); return; }
                    response.AddHeader("Cache-Control", "no-store, no-cache, must-revalidate");
                    response.AddHeader("Pragma", "no-cache");
                    response.AddHeader("Expires", "-1");
                    byte[] fb = Encoding.UTF8.GetBytes(GetWebConsoleHtml());
                    response.ContentType = "text/html; charset=utf-8";
                    response.ContentLength64 = fb.Length;
                    response.OutputStream.Write(fb, 0, fb.Length);
                    return;
                }

                // 防止浏览器启发式缓存吃到旧版控制台代码: html/js/css 一律协商缓存
                response.AddHeader("Cache-Control", "no-store, no-cache, must-revalidate");
                response.AddHeader("Pragma", "no-cache");
                response.AddHeader("Expires", "-1");

                string mime = "application/octet-stream";
                if (ext == ".html" || ext == ".htm") mime = "text/html; charset=utf-8";
                else if (ext == ".js" || ext == ".mjs") mime = "application/javascript; charset=utf-8";
                else if (ext == ".css") mime = "text/css; charset=utf-8";
                else if (ext == ".svg") mime = "image/svg+xml";
                else if (ext == ".png") mime = "image/png";
                else if (ext == ".jpg" || ext == ".jpeg") mime = "image/jpeg";
                else if (ext == ".gif") mime = "image/gif";
                else if (ext == ".ico") mime = "image/x-icon";
                else if (ext == ".woff" || ext == ".woff2") mime = "font/woff2";

                byte[] fileBytes = File.ReadAllBytes(full);
                response.ContentType = mime;
                response.ContentLength64 = fileBytes.Length;
                response.OutputStream.Write(fileBytes, 0, fileBytes.Length);
            }
            catch { }
        }

        #endregion

        #region Client Heartbeat & Fleet State Management

        /// <summary>
        /// 卸载通知匹配。v3.0.5 修复 E2E 发现的 P1: 旧实现"IP 命中即 break, hostname
        /// 不参与校验", NAT/中继共享出口 IP 的多终端会静默标错机器。现在:
        ///   1. 优先精确 hostname 匹配 (卸载通知本来就带 hostname);
        ///   2. 仅当 hostname 匹配不到时才按 IP 兜底, 且 body 带 hostname 而与该
        ///      记录不一致时拒绝标记 (宁可不标也不标错);
        ///   3. 返回命中描述 (deviceId|hostname 或空), 由调用方回显给调用端。
        /// </summary>
        private static string RecordClientOffline(string json, string clientIp)
        {
            string matched = "";
            try
            {
                string host = ExtractJsonVal(json, "hostname");
                string user = ExtractJsonVal(json, "username");
                _registryLock.EnterWriteLock();
                try
                {
                    ClientInfo hit = null;
                    // 第 1 优先: 精确 hostname
                    if (!string.IsNullOrEmpty(host))
                    {
                        foreach (ClientInfo c in _clientRegistry.Values)
                        {
                            if (string.Equals(c.Hostname, host, StringComparison.OrdinalIgnoreCase)) { hit = c; break; }
                        }
                    }
                    // 第 2 优先: IP 兜底 —— body 带 hostname 但与记录不符时拒绝, 防标错机器
                    if (hit == null && !string.IsNullOrEmpty(clientIp))
                    {
                        foreach (ClientInfo c in _clientRegistry.Values)
                        {
                            if (!string.Equals(c.Ip, clientIp, StringComparison.OrdinalIgnoreCase)) continue;
                            if (!string.IsNullOrEmpty(host) &&
                                !string.Equals(c.Hostname, host, StringComparison.OrdinalIgnoreCase)) continue;
                            hit = c; break;
                        }
                    }
                    if (hit != null)
                    {
                        hit.Status = "uninstalled";
                        hit.LastHeartbeat = DateTime.Now.AddHours(-1); // 立即失活
                        // FIX-B B-6: 终端状态变化 → /api/clients 快照失效
                        BumpRegistryDataVersion();
                        matched = hit.DeviceId + "|" + hit.Hostname;
                        NgInfo("CLIENT", "终端收到卸载通知，已标记为 uninstalled", new string[] { "hostname=" + hit.Hostname, "user=" + hit.Username, "ip=" + clientIp });
                    }
                    else
                    {
                        NgWarn("CLIENT", "收到卸载通知但未匹配到终端记录 (IP/hostname 均无法确认)", new string[] { "ip=" + clientIp, "hostname=" + host });
                    }
                }
                finally { _registryLock.ExitWriteLock(); }
            }
            catch { }
            return matched;
        }

        private static void RecordClientHeartbeat(string json, EndpointIdentity identity)
        {
            try
            {
                if (identity == null) identity = EndpointIdentityFromJson(json, "");
                string devId = identity.DeviceId;
                string hostname = identity.Hostname;
                string ip = identity.EffectiveIp;
                string clientIp = identity.RemoteIp;
                string mac = ExtractJsonVal(json, "mac");
                string username = ExtractJsonVal(json, "username");
                string empId = ExtractJsonVal(json, "empId");
                if (string.IsNullOrEmpty(empId)) empId = ExtractJsonVal(json, "emp_id");
                string department = ExtractJsonVal(json, "department");
                if (string.IsNullOrEmpty(department)) department = ExtractJsonVal(json, "dept");
                string os = ExtractJsonVal(json, "os");
                string osVersion = ExtractJsonVal(json, "osVersion");
                string agentVersion = ExtractJsonVal(json, "agentVersion");
                string status = ExtractJsonVal(json, "status");
                // v2.7: 终端回报的策略版本与生效的截图管控策略
                int appliedRev = 0;
                double appliedRevNum = ExtractJsonNumber(json, "appliedRev");
                if (!double.IsNaN(appliedRevNum) && appliedRevNum >= 0) appliedRev = (int)appliedRevNum;
                string appliedHash = ExtractJsonVal(json, "appliedHash");
                string shotPolicy = ExtractJsonVal(json, "screenshotPolicy");

                string key = string.IsNullOrEmpty(mac) ? (string.IsNullOrEmpty(devId) ? ip : devId) : mac;

                // FIX-B B-6b: 定向/分组解析提前到写锁外，并走 10s 结果缓存（命中语义不变）；
                //   5000 台 × 每 4.5~6s 心跳的热路径不再在 _registryLock 内重复遍历定向策略/分组。
                string sanDev = Sanitize(devId, key);
                string sanHost = Sanitize(hostname, "Windows-Terminal");
                string sanIp = Sanitize(ip, clientIp);
                string sanUser = Sanitize(username, "User");
                // v3.2 组织架构: 心跳自报用户名命中导入名单 -> 自动归组 (部门/小组复合
                // 标签), 变更在本次心跳的定向解析中立即可见; 仅在标签变化时写存储。
                string orgTag = ApplyOrgTag(sanUser, sanDev);
                if (orgTag.Length > 0) department = orgTag;
                string resolvedGroup = ResolveGroupNameCached(sanIp, sanHost);
                string resolvedPolicyId = ResolvePolicyIdFor(identity);
                TargetedPolicy tpNow = ResolveTargetedPolicyCached(identity);
                int resolvedRev = tpNow != null ? tpNow.Rev : _policyRev;

                HeartbeatLogTick();
                bool hbIsNew = false;
                bool hbTampered = false;
                _registryLock.EnterWriteLock();
                try
                {
                    bool isNew = !_clientRegistry.ContainsKey(key);
                    if (isNew) hbIsNew = true;
                    if (isNew)
                    {
                        _clientRegistry[key] = new ClientInfo();
                        _clientRegistry[key].FirstSeen = DateTime.Now;
                    }
                    ClientInfo info = _clientRegistry[key];
                    // v2.26: 5000 台规模下不能每次心跳都把整张注册表写盘
                    //        (5000 条 × 每 5 秒 ≈ 26GB/天)。只有新增/状态/分组/
                    //        策略等"结构性变化"才标脏, LastHeartbeat 不触发落盘。
                    string oldStatus = info.Status;
                    string oldGroup = info.Group;
                    string oldPolicyId = info.PolicyId;
                    int oldAppliedRev = info.AppliedRev;
                    int oldExpectedRev = info.ExpectedRev;
                    int oldTamper = info.TamperCount;
                    string oldDeviceId = info.DeviceId;
                    string oldHostname = info.Hostname;
                    string oldIp = info.Ip;
                    string oldUsername = info.Username;
                    string oldDept = info.Department;
                    info.DeviceId = sanDev;
                    info.Hostname = sanHost;
                    info.Ip = sanIp;
                    info.Mac = Sanitize(mac, "");
                    info.Username = sanUser;
                    if (!string.IsNullOrEmpty(empId)) info.EmpId = Sanitize(empId, "");
                    if (!string.IsNullOrEmpty(department)) info.Department = Sanitize(department, "");
                    // v2.29.2: 管理员维护的部门标签优先 (客户端心跳不上报部门, 一般
                    // 为空; 标签只影响定向策略匹配, 不改变水印文字里的 {dept} 变量)
                    string adminDeptTag = LookupDeptTag(devId != null && devId.Length > 0 ? devId : sanDev);
                    if (adminDeptTag.Length > 0) info.Department = adminDeptTag;
                    if (!string.IsNullOrEmpty(os)) info.Os = Sanitize(os, "");
                    if (!string.IsNullOrEmpty(osVersion)) info.OsVersion = Sanitize(osVersion, "");
                    if (!string.IsNullOrEmpty(agentVersion)) info.AgentVersion = Sanitize(agentVersion, "");
                    if (status == "online" || status == "warning" || status == "tampered" || status == "offline")
                    {
                        info.Status = status;
                    }
                    else
                    {
                        info.Status = "online";
                    }
                    info.LastHeartbeat = DateTime.Now;
                    // v2.21: 按 IP 段/机器名前缀归类 (信息中心/保密部门 ...)；FIX-B B-6b: 走缓存
                    info.Group = resolvedGroup;
                    info.AppliedRev = appliedRev;
                    if (!string.IsNullOrEmpty(appliedHash)) info.AppliedHash = Sanitize(appliedHash, "");
                    if (!string.IsNullOrEmpty(shotPolicy)) info.ScreenshotPolicy = Sanitize(shotPolicy, "");
                    // v2.7: tamperEvent 采用精确布尔判定, 防止普通字符串字段误伤
                    if (HasJsonField(json, "tamperEvent") && ExtractJsonBool(json, "tamperEvent"))
                    {
                        info.TamperCount = info.TamperCount + 1;
                        info.Status = "tampered";
                        hbTampered = true;
                    }
                    // FIX-B B-6b: PolicyId/ExpectedRev 用锁外预计算结果（等价原语义，减少锁内匹配）
                    info.PolicyId = resolvedPolicyId;
                    info.ExpectedRev = resolvedRev;
                    bool structural = isNew
                        || !string.Equals(oldStatus, info.Status, StringComparison.Ordinal)
                        || !string.Equals(oldGroup, info.Group, StringComparison.Ordinal)
                        || !string.Equals(oldPolicyId, info.PolicyId, StringComparison.Ordinal)
                        || oldAppliedRev != info.AppliedRev
                        || oldExpectedRev != info.ExpectedRev
                        || oldTamper != info.TamperCount
                        || !string.Equals(oldDeviceId, info.DeviceId, StringComparison.Ordinal)
                        || !string.Equals(oldHostname, info.Hostname, StringComparison.Ordinal)
                        || !string.Equals(oldIp, info.Ip, StringComparison.Ordinal)
                        || !string.Equals(oldUsername, info.Username, StringComparison.Ordinal)
                        || !string.Equals(oldDept, info.Department, StringComparison.Ordinal); // v2.29.2
                    if (structural) BumpRegistryDataVersion();
                }
                finally
                {
                    _registryLock.ExitWriteLock();
                }
                // Task 4 fix round 1 (C1): legacy heartbeat 是公开免认证通道且 ip 可自报, 不得接入
                // Watch v1 发布器 —— 攻击者可伪造 device/hostname/username/ip 改写任意设备匹配输入。
                // 设备绑定只能由后续任务的认证 v1 watch/rebind 路径建立, 本任务不实现认证端点。
                if (hbIsNew)
                {
                    NgInfo("CLIENT", "终端首次注册", new string[] { "device=" + sanDev, "hostname=" + sanHost, "ip=" + sanIp, "user=" + sanUser, "group=" + resolvedGroup, "policyRev=" + resolvedRev });
                }
                if (hbTampered && ShouldLogTamper(key))
                {
                    NgWarn("SECURITY", "检测到终端篡改事件", new string[] { "device=" + sanDev, "hostname=" + sanHost, "ip=" + sanIp, "user=" + sanUser });
                }
            }
            catch { }
        }

        // Strip characters that would break the JSON payload returned to the Web Console
        private static string Sanitize(string value, string fallback)
        {
            if (string.IsNullOrEmpty(value)) return fallback;
            string clean = value.Replace("\\", "").Replace("\"", "").Replace("\r", "").Replace("\n", "").Trim();
            return string.IsNullOrEmpty(clean) ? fallback : clean;
        }

        // Map a department to the fleet default policy id used by the Web Console
        // ====================================================================
        // v2.8 定向策略库: 不同终端可持有互不相同的水印策略
        //   - 匹配标识: 计算机名(deviceId) / 登录用户名(username) / IP, 逗号或
        //     换行分隔混合填写, 服务端对三种标识做大小写不敏感精确匹配
        //   - 命中优先级: deviceId > username > ip (前端按填写顺序, 服务端按最特异标识优先)
        //   - 客户端零改动: 定向策略只经 HTTP 心跳下发 (下一心跳周期即生效);
        //     TCP 广播通道只承载全网默认策略, 严禁把定向配置广播给全体终端
        //   - 持久化: watermark_policies.json, 重启自动恢复
        // ====================================================================
        private class TargetedPolicy
        {
            public string Id;
            public string Name;
            public string Scope;
            public string[] ScopeArr;
            public string FlatJson;
            public byte[] FlatBytes;
            // FIX-B B-6c: /api/policy 的 KV 文本按版本预生成，读路径零解析
            public byte[] KvBytes;
            public int Rev;
            public string Hash;
            public string UpdatedAt;
            public int Hits;
        }

        private static readonly object _targetedLock = new object();
        private static List<TargetedPolicy> _targetedPolicies = new List<TargetedPolicy>();
        private static readonly string TargetedPoliciesFile = DataPath("watermark_policies.json");

        private static string[] ParseScope(string scope)
        {
            if (string.IsNullOrEmpty(scope)) return new string[0];
            char[] seps = new char[] { ',', ';', '\n', '\r', '|', ' ' };
            string[] parts = scope.Split(seps, StringSplitOptions.RemoveEmptyEntries);
            List<string> outList = new List<string>(parts.Length);
            for (int i = 0; i < parts.Length; i++)
            {
                string p = parts[i].Trim().ToLowerInvariant();
                if (p.Length > 0 && !outList.Contains(p)) outList.Add(p);
            }
            return outList.ToArray();
        }

        // 勾选下发只组合 scope; 内容与受众保持解耦。plan 始终是输入的深拷贝,
        // 冲突/非法输入不会产生任何服务器状态变更。
        private const int MaxSelectionDevices = 1000;
        private const int MaxSelectionExactTokens = 5000;
        private const int MaxSelectionRules = 64;

        private sealed class SelectionScopeRule
        {
            public string Id;
            public string Name;
            public string Scope;
            public string[] ScopeArr;
            public string FlatJson;
        }

        private sealed class SelectionScopeConflict
        {
            public string DeviceId;
            public string RuleId;
        }

        private sealed class SelectionScopeTheft
        {
            public string RuleId;
            public int Count;
        }

        private sealed class SelectionScopePlan
        {
            public string Error;
            public string PolicyId;
            public int OriginalRuleCount;
            public int TargetIndex = -1;
            public int Count;
            public int ScopeCount;
            public List<string> DeviceIds = new List<string>();
            public List<string> InvalidDeviceIds = new List<string>();
            public List<SelectionScopeRule> Rules = new List<SelectionScopeRule>();
            public List<SelectionScopeConflict> Conflicts = new List<SelectionScopeConflict>();
            public List<SelectionScopeTheft> Stolen = new List<SelectionScopeTheft>();
        }

        private static SelectionScopeRule CloneSelectionScopeRule(SelectionScopeRule source)
        {
            SelectionScopeRule clone = new SelectionScopeRule();
            clone.Id = source.Id;
            clone.Name = source.Name;
            clone.Scope = source.Scope ?? "";
            clone.ScopeArr = source.ScopeArr == null ? ParseScope(clone.Scope) : (string[])source.ScopeArr.Clone();
            clone.FlatJson = source.FlatJson;
            return clone;
        }

        private static void StoreSelectionScope(SelectionScopeRule rule, List<string> tokens)
        {
            rule.ScopeArr = tokens.ToArray();
            rule.Scope = string.Join("\n", rule.ScopeArr);
        }

        private static int SelectionExactTokenCount(SelectionScopeRule rule)
        {
            int count = 0;
            if (rule.ScopeArr == null) return 0;
            for (int i = 0; i < rule.ScopeArr.Length; i++)
                if (rule.ScopeArr[i].IndexOf(':') < 0) count++;
            return count;
        }

        private static bool TryNormalizeSelectionDeviceId(string raw, out string normalized)
        {
            normalized = raw == null ? "" : raw.Trim().ToLowerInvariant();
            if (normalized.Length == 0 || normalized.Length > 128) return false;
            for (int i = 0; i < normalized.Length; i++)
            {
                char c = normalized[i];
                if (c == ',' || c == ';' || c == '\n' || c == '\r' || c == '|' || c == ':' ||
                    c == ' ' || c == '\\' || char.IsWhiteSpace(c) || char.IsControl(c)) return false;
            }
            return true;
        }

        private static SelectionScopePlan ComposeSelectionScopes(List<SelectionScopeRule> rules,
            string policyId, IList<string> requestedIds, string mode, bool steal,
            string newPolicyName, string newPolicyFlat)
        {
            SelectionScopePlan plan = new SelectionScopePlan();
            if (mode != "assign" && mode != "unassign") { plan.Error = "invalid_mode"; return plan; }
            plan.PolicyId = mode == "assign" ? (policyId ?? "") : "";
            plan.OriginalRuleCount = rules == null ? 0 : rules.Count;
            if (plan.OriginalRuleCount > MaxSelectionRules || requestedIds == null ||
                requestedIds.Count == 0 || requestedIds.Count > MaxSelectionDevices)
            {
                plan.Error = requestedIds != null && requestedIds.Count > MaxSelectionDevices
                    ? "selection_too_large" : (plan.OriginalRuleCount > MaxSelectionRules ? "selection_too_large" : "invalid_device_id");
                return plan;
            }
            for (int i = 0; i < requestedIds.Count; i++)
            {
                string id;
                if (!TryNormalizeSelectionDeviceId(requestedIds[i], out id))
                {
                    plan.InvalidDeviceIds.Add(requestedIds[i] ?? "");
                    continue;
                }
                if (!plan.DeviceIds.Contains(id)) plan.DeviceIds.Add(id);
            }
            plan.Count = plan.DeviceIds.Count;
            if (plan.InvalidDeviceIds.Count > 0 || plan.DeviceIds.Count == 0)
            {
                plan.Error = "invalid_device_id";
                return plan;
            }
            for (int i = 0; i < plan.OriginalRuleCount; i++) plan.Rules.Add(CloneSelectionScopeRule(rules[i]));

            if (mode == "assign")
            {
                for (int i = 0; i < plan.Rules.Count; i++)
                {
                    if (string.Equals(plan.Rules[i].Id, policyId, StringComparison.OrdinalIgnoreCase))
                    { plan.TargetIndex = i; break; }
                }
                if (plan.TargetIndex < 0)
                {
                    if (newPolicyFlat == null) { plan.Error = "policy_not_found"; return plan; }
                    if (plan.OriginalRuleCount >= MaxSelectionRules) { plan.Error = "selection_too_large"; return plan; }
                    SelectionScopeRule created = new SelectionScopeRule();
                    created.Id = policyId;
                    created.Name = string.IsNullOrEmpty(newPolicyName) ? policyId : newPolicyName;
                    created.Scope = "";
                    created.ScopeArr = new string[0];
                    created.FlatJson = newPolicyFlat;
                    plan.TargetIndex = plan.Rules.Count;
                    plan.Rules.Add(created);
                }
                SelectionScopeRule target = plan.Rules[plan.TargetIndex];
                List<string> merged = new List<string>(target.ScopeArr ?? new string[0]);
                for (int i = 0; i < plan.DeviceIds.Count; i++)
                    if (!merged.Contains(plan.DeviceIds[i])) merged.Add(plan.DeviceIds[i]);
                StoreSelectionScope(target, merged);
                if (SelectionExactTokenCount(target) > MaxSelectionExactTokens)
                { plan.Error = "selection_too_large"; return plan; }

                for (int r = 0; r < plan.Rules.Count; r++)
                {
                    if (r == plan.TargetIndex) continue;
                    SelectionScopeRule other = plan.Rules[r];
                    List<string> kept = new List<string>();
                    int removed = 0;
                    for (int t = 0; t < other.ScopeArr.Length; t++)
                    {
                        string token = other.ScopeArr[t];
                        if (!plan.DeviceIds.Contains(token)) { kept.Add(token); continue; }
                        removed++;
                        if (!steal) plan.Conflicts.Add(new SelectionScopeConflict { DeviceId = token, RuleId = other.Id });
                    }
                    if (steal && removed > 0)
                    {
                        StoreSelectionScope(other, kept);
                        plan.Stolen.Add(new SelectionScopeTheft { RuleId = other.Id, Count = removed });
                    }
                }
                if (plan.Conflicts.Count > 0) { plan.Error = "conflict"; return plan; }
                plan.ScopeCount = target.ScopeArr.Length;
                return plan;
            }

            // unassign 只移除精确 deviceId; dept:/ip:/host: 等默认受众原样保留。
            for (int r = 0; r < plan.Rules.Count; r++)
            {
                SelectionScopeRule rule = plan.Rules[r];
                List<string> kept = new List<string>();
                int removed = 0;
                for (int t = 0; t < rule.ScopeArr.Length; t++)
                {
                    if (plan.DeviceIds.Contains(rule.ScopeArr[t])) { removed++; continue; }
                    kept.Add(rule.ScopeArr[t]);
                }
                if (removed > 0)
                {
                    StoreSelectionScope(rule, kept);
                    plan.Stolen.Add(new SelectionScopeTheft { RuleId = rule.Id, Count = removed });
                }
            }
            return plan;
        }

        // 心跳身份匹配: deviceIds 优先, 其次 username, 最后 ip
        // v2.21: 新增"前缀/网段"匹配 —— 令牌形如 ip:175.16. / ip:175.16.* / host:PC-BM- /
        //        host:PC-BM-* , 用于把"某部门整段 IP / 整批机器名"一次纳入一条策略。
        //        匹配优先级(由特异到宽泛): 精确 deviceId > 精确 username > 精确 ip >
        //        部门标签 (v2.29.2) > ip 前缀 > host 前缀; 同一层级内按策略定义顺序, 先定义先命中。
        private static TargetedPolicy ResolveTargetedPolicy(EndpointIdentity identity)
        {
            if (identity == null) return null;
            string d = (identity.DeviceId ?? "").Trim().ToLowerInvariant();
            string h = (identity.Hostname ?? "").Trim().ToLowerInvariant();
            string u = (identity.Username ?? "").Trim().ToLowerInvariant();
            string i = (identity.EffectiveIp ?? "").Trim().ToLowerInvariant();
            if (d.Length == 0 && h.Length == 0 && u.Length == 0 && i.Length == 0) return null;
            List<TargetedPolicy> snapshot;
            lock (_targetedLock)
            {
                if (_targetedPolicies.Count == 0) return null;
                snapshot = _targetedPolicies;
            }
            // 第 1-3 轮: 精确匹配 (原语义不变, 保证既有定向策略行为完全一致)
            for (int pass = 0; pass < 3; pass++)
            {
                for (int k = 0; k < snapshot.Count; k++)
                {
                    TargetedPolicy tp = snapshot[k];
                    if (tp.ScopeArr == null || tp.ScopeArr.Length == 0) continue;
                    if (pass == 0 && d.Length > 0 && Array.IndexOf(tp.ScopeArr, d) >= 0) return tp;
                    if (pass == 0 && h.Length > 0 && Array.IndexOf(tp.ScopeArr, "host:" + h) >= 0) return tp;
                    if (pass == 1 && u.Length > 0 && Array.IndexOf(tp.ScopeArr, u) >= 0) return tp;
                    if (pass == 2 && i.Length > 0 && Array.IndexOf(tp.ScopeArr, i) >= 0) return tp;
                }
            }
            // 第 3.5 轮 (v2.29.2): 部门标签精确匹配 —— 令牌形如 dept:财务部。
            // 部门标签由管理员在控制台维护 (见 /api/clients/{id}/dept), 优先级高于
            // ip/host 前缀: "某个部门"比"某段 IP"是更强的管理意图。
            if (d.Length > 0)
            {
                string deptTag = LookupDeptTag(identity.DeviceId);
                if (deptTag.Length > 0)
                {
                    string deptToken = "dept:" + deptTag.Trim().ToLowerInvariant();
                    for (int k = 0; k < snapshot.Count; k++)
                    {
                        TargetedPolicy tp = snapshot[k];
                        if (tp.ScopeArr == null) continue;
                        if (Array.IndexOf(tp.ScopeArr, deptToken) >= 0) return tp;
                    }
                }
            }
            // 第 3.6 轮 (v3.2 组织架构): 层级部门匹配 —— 终端标签为组织架构导入的
            // "部门/小组" 复合形时, 令牌 dept:部门 命中该部门全部小组 (复合标签以
            // "dept:部门/" 为前缀)。精确小组匹配已在前一轮完成。
            if (d.Length > 0)
            {
                string deptTagH = LookupDeptTag(identity.DeviceId);
                if (deptTagH.Length > 0 && deptTagH.IndexOf('/') >= 0)
                {
                    string compToken = "dept:" + deptTagH.Trim().ToLowerInvariant();
                    for (int k = 0; k < snapshot.Count; k++)
                    {
                        TargetedPolicy tp = snapshot[k];
                        if (tp.ScopeArr == null) continue;
                        for (int t = 0; t < tp.ScopeArr.Length; t++)
                        {
                            string tok = tp.ScopeArr[t];
                            if (tok.Length > 0 &&
                                compToken.StartsWith(tok + "/", StringComparison.Ordinal))
                                return tp;
                        }
                    }
                }
            }
            // 第 4 轮: ip 前缀 (ip:175.16. 或 ip:175.16.*)
            // v2.26: 多个前缀同时命中时取“最长前缀”, 而不是列表里的第一条,
            //        否则 host:PC- 会盖住更具体的 host:PC-FIN-。
            if (i.Length > 0)
            {
                TargetedPolicy bestIp = null;
                int bestIpLen = -1;
                for (int k = 0; k < snapshot.Count; k++)
                {
                    TargetedPolicy tp = snapshot[k];
                    if (tp.ScopeArr == null) continue;
                    for (int t = 0; t < tp.ScopeArr.Length; t++)
                    {
                        string px = PrefixOf(tp.ScopeArr[t], "ip:");
                        if (px.Length > 0 && px.Length > bestIpLen && i.StartsWith(px, StringComparison.Ordinal))
                        {
                            bestIp = tp;
                            bestIpLen = px.Length;
                        }
                    }
                }
                if (bestIp != null) return bestIp;
            }
            // 第 5 轮: 计算机名前缀 (host:PC-BM- 或 host:PC-BM-*)
            // 只使用 hostname；deviceId 可能是 GUID/MAC，不能冒充主机名。
            string host = h;
            if (host.Length > 0)
            {
                TargetedPolicy bestHost = null;
                int bestHostLen = -1;
                for (int k = 0; k < snapshot.Count; k++)
                {
                    TargetedPolicy tp = snapshot[k];
                    if (tp.ScopeArr == null) continue;
                    for (int t = 0; t < tp.ScopeArr.Length; t++)
                    {
                        string px = PrefixOf(tp.ScopeArr[t], "host:");
                        if (px.Length > 0 && px.Length > bestHostLen && host.StartsWith(px, StringComparison.Ordinal))
                        {
                            bestHost = tp;
                            bestHostLen = px.Length;
                        }
                    }
                }
                if (bestHost != null) return bestHost;
            }
            return null;
        }

        /// <summary>v2.21 从 "ip:175.16.*" / "host:pc-bm-" 这类令牌里取出前缀 (已小写)。非该前缀类型返回空串。</summary>
        private static string PrefixOf(string token, string kind)
        {
            if (string.IsNullOrEmpty(token)) return "";
            if (!token.StartsWith(kind, StringComparison.OrdinalIgnoreCase)) return "";
            string px = token.Substring(kind.Length).Trim().TrimEnd('*').Trim();
            return px; // ScopeArr 已统一小写, ip 匹配用 Ordinal 即可
        }

        // ====================================================================
        // v2.21 分组管理: 按 IP 段 / 计算机名前缀把终端归类 (信息中心 / 保密部门 ...)
        //   - 目的: 5000+ 终端不再"一屏糊在一起", 按分组筛选/统计/批量发策略
        //   - 存储: watermark_groups.json, 每行 "名称|类型|匹配|颜色|备注"
        //     (行式格式而非复杂 JSON —— 服务端解析极简, 也可手工编辑)
        //   - 与定向策略打通: 控制台可一键把"某组"变成一条 ip:/host: 前缀定向策略
        // ====================================================================
        private class ClientGroup
        {
            public string Name;
            public string Type;     // "ip" | "host"
            public string Pattern;  // 前缀, 如 "175.16." 或 "PC-BM-"
            public string Color;
            public string Note;
        }

        private static readonly object _groupsLock = new object();
        private static List<ClientGroup> _groups = new List<ClientGroup>();
        private static readonly string GroupsFile = DataPath("watermark_groups.json");

        // ====================================================================
        // v2.29.2 部门标签: 管理员在控制台给终端打部门标签, 定向策略可用
        //   "dept:部门名" 精确匹配。部门标签由管理端维护并单独持久化 —— 终端注册
        //   表 watermark_clients.json 只写不读(重启靠心跳重建), 不能依赖它保存。
        //   存储: watermark_dept_tags.json, 格式 [{"deviceId":"...","dept":"..."}]。
        // ====================================================================
        private static readonly object _deptLock = new object();
        private static Dictionary<string, string> _deptTags = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private static readonly string DeptTagsFile = DataPath("watermark_dept_tags.json");

        private static void LoadDeptTags()
        {
            try
            {
                lock (_deptLock) _deptTags = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (!File.Exists(DeptTagsFile)) return;
                string json = File.ReadAllText(DeptTagsFile, Encoding.UTF8);
                List<string> objs = SplitTopLevelJsonObjects(json);
                int loaded = 0;
                for (int i = 0; i < objs.Count; i++)
                {
                    string dev = ExtractJsonVal(objs[i], "deviceId");
                    string dep = ExtractJsonVal(objs[i], "dept");
                    if (!string.IsNullOrEmpty(dev) && !string.IsNullOrEmpty(dep))
                    {
                        lock (_deptLock) _deptTags[dev] = dep;
                        loaded++;
                    }
                }
                if (loaded > 0)
                    NgInfo("POLICY", "部门标签已加载", new string[] { "count=" + loaded, "file=" + Path.GetFileName(DeptTagsFile) });
            }
            catch (Exception ex)
            {
                NgWarnEx("POLICY", "部门标签文件读取失败(忽略, 从空开始)", ex);
            }
        }

        private static void SaveDeptTags()
        {
            try
            {
                StringBuilder sb = new StringBuilder(256);
                sb.Append("[");
                lock (_deptLock)
                {
                    foreach (KeyValuePair<string, string> kv in _deptTags)
                    {
                        if (sb.Length > 1) sb.Append(",");
                        sb.Append("{\"deviceId\":\"").Append(JsonEscape(kv.Key))
                          .Append("\",\"dept\":\"").Append(JsonEscape(kv.Value)).Append("\"}");
                    }
                }
                sb.Append("]");
                WriteFileAtomic(DeptTagsFile, sb.ToString());
            }
            catch (Exception ex) { NgWarnEx("POLICY", "部门标签保存失败", ex); }
        }

        private static string LookupDeptTag(string deviceId)
        {
            if (string.IsNullOrEmpty(deviceId)) return "";
            try
            {
                lock (_deptLock)
                {
                    string v;
                    if (_deptTags.TryGetValue(deviceId, out v)) return v == null ? "" : v;
                }
            }
            catch { }
            return "";
        }

        private static void SetDeptTag(string deviceId, string dept)
        {
            if (string.IsNullOrEmpty(deviceId)) return;
            lock (_deptLock)
            {
                if (string.IsNullOrEmpty(dept)) _deptTags.Remove(deviceId);
                else _deptTags[deviceId] = dept;
            }
            SaveDeptTags();
            // Task 4 (Watch v1): 部门标签设置/修改/清除是匹配输入变化, 走统一发布器;
            // 写入相同标签时发布器按定义比较判为 no-op, 不分配 R。
            WatchV1PublishPolicyMutation(WatchV1MutationKind.DepartmentChange, "policy/dept", deviceId);
        }

        // ====================================================================
        // v3.2 组织架构 (CSV 导入): username -> 部门/小组 归属, 驱动终端部门标签自动归组。
        //   存储: watermark_org.json,
        //   格式 {"members":[{"username":"...","dept":"...","group":"..."}]}
        //   派生部门标签 = dept + "/" + group (例 "研发部/一组"):
        //     - 定向策略令牌 dept:研发部/一组 精确覆盖该小组 (既有 3.5 轮)
        //     - 定向策略令牌 dept:研发部  前缀覆盖该部门全部小组 (新增 3.6 轮)
        //   信任模型: 心跳自报 username 与既有定向策略 pass 1 (username 精确匹配)
        //   同一信任级别 —— 只有管理员导入名单内的用户名会生成标签, 未导入用户名
        //   零影响; 攻击者伪报已导入用户名最多让自己的假设备拿到该组水印 (与直接
        //   伪报用户名命中 pass 1 等价), 不产生新能力; 真实设备的心跳会重申自己的
        //   标签, 不会被伪报设备污染。
        // ====================================================================
        private class OrgMember
        {
            public string Username;
            public string Dept;
            public string Group;
        }

        private static readonly object _orgLock = new object();
        private static Dictionary<string, OrgMember> _orgMembers = new Dictionary<string, OrgMember>(StringComparer.OrdinalIgnoreCase);
        private static readonly string OrgStateFile = DataPath("watermark_org.json");
        private static bool _orgLoaded;

        // 部门/小组名令牌: 长度 1-24, 不含路径/列表分隔符与引号 (防标签拼接逃逸)
        private static string SafeOrgToken(string s)
        {
            if (string.IsNullOrEmpty(s)) return null;
            string t = s.Trim();
            if (t.Length == 0 || t.Length > 24) return null;
            foreach (char c in t)
            {
                if (c == '/' || c == '\\' || c == '"' || c == ',' || c == ';' || c == '|' ||
                    c == '<' || c == '>' || c < 0x20 || c == 0x7f) return null;
            }
            return t;
        }

        private static void EnsureOrgLoaded()
        {
            if (_orgLoaded) return;
            lock (_orgLock)
            {
                if (_orgLoaded) return;
                try
                {
                    _orgMembers = new Dictionary<string, OrgMember>(StringComparer.OrdinalIgnoreCase);
                    if (File.Exists(OrgStateFile))
                    {
                        string json = File.ReadAllText(OrgStateFile, Encoding.UTF8);
                        List<string> objs = SplitTopLevelJsonObjects(json);
                        // 兼容两种持久化形态: 数组 [ {...} ] 与对象 {"members":[...]}
                        if (objs.Count == 0 && json.TrimStart().StartsWith("{"))
                        {
                            string inner = ExtractJsonVal(json, "members");
                            if (!string.IsNullOrEmpty(inner)) objs = SplitTopLevelJsonObjects("[" + inner + "]");
                        }
                        for (int i = 0; i < objs.Count; i++)
                        {
                            string u = Sanitize(ExtractJsonVal(objs[i], "username"), "");
                            string d = SafeOrgToken(ExtractJsonVal(objs[i], "dept"));
                            string g = SafeOrgToken(ExtractJsonVal(objs[i], "group"));
                            if (u.Length > 0 && d != null && g != null && u.Length <= 64)
                                _orgMembers[u] = new OrgMember { Username = u, Dept = d, Group = g };
                        }
                    }
                    _orgLoaded = true;
                }
                catch (Exception ex) { NgWarnEx("POLICY", "组织架构文件读取失败(忽略, 从空开始)", ex); }
            }
        }

        private static void SaveOrgState()
        {
            try
            {
                StringBuilder sb = new StringBuilder(256);
                sb.Append("{\"members\":[");
                lock (_orgLock)
                {
                    bool first = true;
                    foreach (KeyValuePair<string, OrgMember> kv in _orgMembers)
                    {
                        if (!first) sb.Append(",");
                        first = false;
                        sb.Append("{\"username\":\"").Append(JsonEscape(kv.Value.Username))
                          .Append("\",\"dept\":\"").Append(JsonEscape(kv.Value.Dept))
                          .Append("\",\"group\":\"").Append(JsonEscape(kv.Value.Group)).Append("\"}");
                    }
                }
                sb.Append("]}");
                WriteFileAtomic(OrgStateFile, sb.ToString());
            }
            catch (Exception ex) { NgWarnEx("POLICY", "组织架构保存失败", ex); }
        }

        private static string OrgTagFor(string username)
        {
            EnsureOrgLoaded();
            OrgMember m;
            lock (_orgLock)
            {
                if (username == null || !_orgMembers.TryGetValue(username, out m)) return "";
            }
            string dept = Sanitize(m.Dept, "");
            string group = Sanitize(m.Group, "");
            if (dept.Length == 0 || group.Length == 0) return "";
            string tag = dept + "/" + group;
            return tag.Length > 32 ? tag.Substring(0, 32) : tag;
        }

        // 心跳路径调用: 用户名命中导入名单 -> 设置复合部门标签 (仅在变化时写存储)。
        // 返回复合标签 (未命中返回空串), 供控制台展示与心跳应答字段使用。
        private static string ApplyOrgTag(string username, string deviceId)
        {
            string tag = OrgTagFor(username);
            if (tag.Length == 0) return "";
            if (!string.IsNullOrEmpty(deviceId) &&
                !string.Equals(LookupDeptTag(deviceId), tag, StringComparison.Ordinal))
            {
                SetDeptTag(deviceId, tag);
            }
            return tag;
        }

        // CSV 导入: 每行 部门,小组,用户名 (首行可为表头)。错误返回人类可读描述 (null=成功)。
        // 任何一个非法行都会拒绝整份导入 (fail-closed), 避免半份名单造成静默错组。
        private static string ImportOrgCsv(string csv, out int departments, out int groups, out int members)
        {
            departments = 0; groups = 0; members = 0;
            if (string.IsNullOrEmpty(csv)) return "empty";
            Dictionary<string, OrgMember> parsed = new Dictionary<string, OrgMember>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> deptSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> groupSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string[] lines = csv.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
            for (int lineNo = 0; lineNo < lines.Length; lineNo++)
            {
                string line = lines[lineNo].Trim();
                if (line.Length == 0) continue;
                int row = lineNo + 1;
                if (row == 1 && (line.StartsWith("部门") || line.ToLowerInvariant().StartsWith("dept"))) continue;
                string[] cols = line.Split(',');
                if (cols.Length < 3) return "第 " + row + " 行: 需要 部门,小组,用户名 三列";
                string dept = SafeOrgToken(cols[0]);
                string group = SafeOrgToken(cols[1]);
                string uname = cols[2].Trim();
                if (dept == null) return "第 " + row + " 行: 部门名非法 (长度 1-24, 不含 / \\ , ; | \" 等字符)";
                if (group == null) return "第 " + row + " 行: 小组名非法 (长度 1-24, 不含分隔符)";
                if (uname.Length == 0 || uname.Length > 64) return "第 " + row + " 行: 用户名长度需 1-64";
                if (parsed.ContainsKey(uname)) return "第 " + row + " 行: 用户名重复 " + uname;
                parsed[uname] = new OrgMember { Username = uname, Dept = dept, Group = group };
                deptSet.Add(dept);
                groupSet.Add(dept + "/" + group);
            }
            if (parsed.Count == 0) return "没有数据行";
            lock (_orgLock)
            {
                _orgMembers = parsed;
                _orgLoaded = true;
            }
            SaveOrgState();
            departments = deptSet.Count;
            groups = groupSet.Count;
            members = parsed.Count;
            return null;
        }

        private static void ClearOrgState()
        {
            lock (_orgLock)
            {
                _orgMembers = new Dictionary<string, OrgMember>(StringComparer.OrdinalIgnoreCase);
                _orgLoaded = true;
            }
            SaveOrgState();
        }

        // 控制台树视图 JSON: {"departments":[{"name":..,"groups":[{"name":..,"members":[..]}]}],"total":N}
        private static string OrgTreeJson()
        {
            EnsureOrgLoaded();
            List<string> deptNames = new List<string>();
            Dictionary<string, Dictionary<string, List<string>>> tree =
                new Dictionary<string, Dictionary<string, List<string>>>(StringComparer.OrdinalIgnoreCase);
            lock (_orgLock)
            {
                foreach (KeyValuePair<string, OrgMember> kv in _orgMembers)
                {
                    Dictionary<string, List<string>> groups;
                    if (!tree.TryGetValue(kv.Value.Dept, out groups))
                    {
                        groups = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                        tree[kv.Value.Dept] = groups;
                        deptNames.Add(kv.Value.Dept);
                    }
                    List<string> members;
                    if (!groups.TryGetValue(kv.Value.Group, out members))
                    {
                        members = new List<string>();
                        groups[kv.Value.Group] = members;
                    }
                    members.Add(kv.Value.Username);
                }
            }
            deptNames.Sort(StringComparer.OrdinalIgnoreCase);
            StringBuilder sb = new StringBuilder(512);
            sb.Append("{\"success\":true,\"total\":").Append(_orgMembers.Count).Append(",\"departments\":[");
            for (int d = 0; d < deptNames.Count; d++)
            {
                if (d > 0) sb.Append(",");
                string dn = deptNames[d];
                sb.Append("{\"name\":\"").Append(JsonEscape(dn)).Append("\",\"groups\":[");
                List<string> groupNames = new List<string>(tree[dn].Keys);
                groupNames.Sort(StringComparer.OrdinalIgnoreCase);
                for (int g = 0; g < groupNames.Count; g++)
                {
                    if (g > 0) sb.Append(",");
                    sb.Append("{\"name\":\"").Append(JsonEscape(groupNames[g])).Append("\",\"members\":[");
                    List<string> members = tree[dn][groupNames[g]];
                    members.Sort(StringComparer.OrdinalIgnoreCase);
                    for (int m = 0; m < members.Count; m++)
                    {
                        if (m > 0) sb.Append(",");
                        sb.Append("\"").Append(JsonEscape(members[m])).Append("\"");
                    }
                    sb.Append("]}");
                }
                sb.Append("]}");
            }
            sb.Append("]}");
            return sb.ToString();
        }

        private static void LoadGroups()
        {
            try
            {
                if (!File.Exists(GroupsFile)) return;
                string[] lines = File.ReadAllLines(GroupsFile, Encoding.UTF8);
                List<ClientGroup> list = new List<ClientGroup>();
                for (int i = 0; i < lines.Length; i++)
                {
                    ClientGroup g = ParseGroupLine(lines[i]);
                    if (g != null) list.Add(g);
                }
                lock (_groupsLock) { _groups = list; }
                NgInfo("STARTUP", "已加载终端分组定义", new string[] { "groups=" + list.Count, "file=" + GroupsFile });
            }
            catch (Exception ex) { NgWarnEx("POLICY", "终端分组定义加载失败", ex); }
        }

        // "名称|类型|匹配|颜色|备注"  -> 对象; 非法行返回 null
        private static ClientGroup ParseGroupLine(string line)
        {
            try
            {
                if (line == null) return null;
                string s = line.Trim();
                if (s.Length == 0 || s.StartsWith("#")) return null;
                string[] p = s.Split('|');
                if (p.Length < 3) return null;
                string name = p[0].Trim();
                string type = p[1].Trim().ToLowerInvariant();
                string pat = p[2].Trim();
                if (name.Length == 0 || pat.Length == 0) return null;
                if (type != "ip" && type != "host") type = "ip";
                ClientGroup g = new ClientGroup();
                g.Name = name;
                g.Type = type;
                g.Pattern = pat;
                g.Color = p.Length > 3 ? p[3].Trim() : "";
                g.Note = p.Length > 4 ? p[4].Trim() : "";
                return g;
            }
            catch { return null; }
        }

        private static string GroupsRawText()
        {
            StringBuilder sb = new StringBuilder();
            lock (_groupsLock)
            {
                for (int i = 0; i < _groups.Count; i++)
                {
                    ClientGroup g = _groups[i];
                    if (i > 0) sb.Append("\n");
                    sb.Append(g.Name).Append("|").Append(g.Type).Append("|").Append(g.Pattern)
                      .Append("|").Append(g.Color).Append("|").Append(g.Note);
                }
            }
            return sb.ToString();
        }

        private static void SaveGroupsText(string text)
        {
            List<ClientGroup> list = new List<ClientGroup>();
            string[] lines = (text ?? "").Replace("\r\n", "\n").Split('\n');
            for (int i = 0; i < lines.Length; i++)
            {
                ClientGroup g = ParseGroupLine(lines[i]);
                if (g != null) list.Add(g);
            }
            lock (_groupsLock) { _groups = list; }
            // FIX-B B-6: 分组定义变化 → 心跳分组缓存与 /api/clients 快照失效
            BumpPolicyDataVersion();
            BumpRegistryDataVersion();
            try { WriteFileAtomic(GroupsFile, GroupsRawText()); } catch { } // FIX C14: 原子写
        }

        /// <summary>v2.21 按分组定义给终端归类; 未命中任何组返回空串 (控制台显示"未分组")。</summary>
        private static string ResolveGroupName(string ip, string hostname)
        {
            try
            {
                string i = (ip ?? "").Trim();
                string h = (hostname ?? "").Trim();
                List<ClientGroup> snap;
                lock (_groupsLock)
                {
                    if (_groups.Count == 0) return "";
                    snap = _groups;
                }
                for (int pass = 0; pass < 2; pass++)
                {
                    for (int k = 0; k < snap.Count; k++)
                    {
                        ClientGroup g = snap[k];
                        if (g.Pattern == null || g.Pattern.Length == 0) continue;
                        if (pass == 0 && g.Type == "ip")
                        {
                            if (i.Length > 0 && i.StartsWith(g.Pattern, StringComparison.OrdinalIgnoreCase)) return g.Name;
                        }
                        else if (pass == 1 && g.Type == "host")
                        {
                            if (h.Length > 0 && h.StartsWith(g.Pattern, StringComparison.OrdinalIgnoreCase)) return g.Name;
                        }
                    }
                }
            }
            catch { }
            return "";
        }

        /// <summary>v2.21 各分组实况统计 (总数/在线/策略未达标), 供控制台分组卡片与筛选下拉使用。</summary>
        private static string GroupsJson()
        {
            StringBuilder sb = new StringBuilder();
            List<ClientGroup> snap;
            lock (_groupsLock) { snap = _groups; }
            // Task 14 (Task 12 gate 4): the v1-only devices join the group counts.
            List<WatchV1OnlyDevice> v1Only = WatchV1OnlyDevices(LegacyRegistryDeviceIds());
            sb.Append("{\"success\":true,\"raw\":\"");
            sb.Append(JsonEscape(GroupsRawText()));
            sb.Append("\",\"data\":[");
            _registryLock.EnterReadLock();
            try
            {
                for (int gi = 0; gi < snap.Count; gi++)
                {
                    ClientGroup g = snap[gi];
                    int total = 0, online = 0, lag = 0;
                    foreach (ClientInfo c in _clientRegistry.Values)
                    {
                        if (!string.Equals(string.IsNullOrEmpty(c.Group) ? "" : c.Group, g.Name, StringComparison.Ordinal)) continue;
                        total++;
                        // Task 12 (spec 9.2): the same unified per-device online decision as the
                        // fleet list and /api/summary (never a per-view window).
                        if (IsClientOnlineNow(c)) online++;
                        if (ExpectedRevOf(c) > 0 && c.AppliedRev < ExpectedRevOf(c)) lag++;
                    }
                    // the v1-only rows merge into their resolved groups
                    for (int i = 0; i < v1Only.Count; i++)
                    {
                        if (!string.Equals(v1Only[i].Group, g.Name, StringComparison.Ordinal)) continue;
                        total++;
                        if (v1Only[i].Online) online++;
                        if (!v1Only[i].Converged) lag++;
                    }
                    if (gi > 0) sb.Append(",");
                    sb.Append("{\"name\":\"").Append(JsonEscape(g.Name)).Append("\",");
                    sb.Append("\"type\":\"").Append(JsonEscape(g.Type)).Append("\",");
                    sb.Append("\"pattern\":\"").Append(JsonEscape(g.Pattern)).Append("\",");
                    sb.Append("\"color\":\"").Append(JsonEscape(g.Color)).Append("\",");
                    sb.Append("\"note\":\"").Append(JsonEscape(g.Note)).Append("\",");
                    sb.Append("\"total\":").Append(total).Append(",\"online\":").Append(online).Append(",\"lag\":").Append(lag).Append("}");
                }
                // 未分组桶
                int uTotal = 0, uOnline = 0, uLag = 0;
                foreach (ClientInfo c in _clientRegistry.Values)
                {
                    if (!string.IsNullOrEmpty(c.Group)) continue;
                    uTotal++;
                    if (IsClientOnlineNow(c)) uOnline++;
                    if (ExpectedRevOf(c) > 0 && c.AppliedRev < ExpectedRevOf(c)) uLag++;
                }
                for (int i = 0; i < v1Only.Count; i++)
                {
                    if (!string.IsNullOrEmpty(v1Only[i].Group)) continue;
                    uTotal++;
                    if (v1Only[i].Online) uOnline++;
                    if (!v1Only[i].Converged) uLag++;
                }
                sb.Append("],\"ungrouped\":{\"total\":").Append(uTotal).Append(",\"online\":").Append(uOnline).Append(",\"lag\":").Append(uLag).Append("}}");
            }
            finally { _registryLock.ExitReadLock(); }
            return sb.ToString();
        }

        // 该终端当前应达到的策略版本 (达标率/policySynced 判定基准)

        // 控制台策略 id -> 命中的定向策略 id (未命中回退全网默认 id)
        private static string ResolvePolicyIdFor(EndpointIdentity identity)
        {
            // FIX-B B-6b: 走 10s 结果缓存，避免心跳写锁内重复遍历定向策略
            TargetedPolicy tp = ResolveTargetedPolicyCached(identity);
            return tp != null ? tp.Id : "pol-default-01";
        }

        // 该终端当前应达到的策略版本 (达标率/policySynced 判定基准)
        private static int ExpectedRevOf(ClientInfo c)
        {
            int er = c == null ? 0 : c.ExpectedRev;
            return er > 0 ? er : _policyRev;
        }

        private static string InjectPolicyMetaForRev(string flatJson, int rev, string hash)
        {
            string trimmed = string.IsNullOrEmpty(flatJson) ? "{}" : flatJson.Trim();
            string meta = "\"policyRev\":" + rev +
                          ",\"policyHash\":\"" + (hash == null ? "" : hash) + "\"" +
                          ",\"policyUpdatedAt\":\"" + (_policyUpdatedAt == null ? "" : _policyUpdatedAt) + "\"";
            if (trimmed.EndsWith("}"))
            {
                string head = trimmed.Substring(0, trimmed.Length - 1).TrimEnd();
                if (head.EndsWith(",")) head = head.Substring(0, head.Length - 1);
                // FIX C14: 空对象不能输出前导逗号（同 InjectPolicyMeta）
                if (head.Trim().Length <= 1) return "{" + meta + "}";
                return head + "," + meta + "}";
            }
            return "{" + meta + "}";
        }

        // 括号配平拆分顶层数组元素 (与 DeleteUiPolicyById 同源算法, 防嵌套误拆)
        private static List<string> SplitTopLevelJsonObjects(string arr)
        {
            List<string> chunks = new List<string>();
            try
            {
                if (arr == null) return chunks;
                string inner = arr.Trim();
                if (!inner.StartsWith("[")) return chunks;
                inner = inner.Substring(1, inner.Length - 2);
                int depth = 0, start = -1;
                bool inStr = false; char prev = '\0';
                for (int i = 0; i < inner.Length; i++)
                {
                    char c = inner[i];
                    if (inStr)
                    {
                        if (c == '"' && !IsJsonQuoteEscaped(inner, i)) inStr = false;
                    }
                    else if (c == '"') { inStr = true; if (depth == 0) start = i; }
                    else if (c == '{')
                    {
                        if (depth == 0) start = i;
                        depth++;
                    }
                    else if (c == '}')
                    {
                        depth--;
                        if (depth == 0 && start >= 0) { chunks.Add(inner.Substring(start, i - start + 1)); start = -1; }
                    }
                    prev = c;
                }
            }
            catch { }
            return chunks;
        }

        // 从 JSON 文本中提取指定 key 的嵌套对象原文 (值必须以 { 开头)
        private static string ExtractRawJsonObject(string json, string key)
        {
            try
            {
                if (string.IsNullOrEmpty(json) || string.IsNullOrEmpty(key)) return null;
                string needle = "\"" + key + "\"";
                int k = json.IndexOf(needle, StringComparison.OrdinalIgnoreCase);
                if (k < 0) return null;
                int colon = json.IndexOf(':', k + needle.Length);
                if (colon < 0) return null;
                int objStart = json.IndexOf('{', colon + 1);
                if (objStart < 0) return null;
                int depth = 0; bool inStr = false; char prev = '\0';
                for (int i = objStart; i < json.Length; i++)
                {
                    char c = json[i];
                    if (inStr) { if (c == '"' && !IsJsonQuoteEscaped(json, i)) inStr = false; }
                    else if (c == '"') inStr = true;
                    else if (c == '{') depth++;
                    else if (c == '}')
                    {
                        depth--;
                        if (depth == 0) return json.Substring(objStart, i - objStart + 1);
                    }
                    prev = c;
                }
            }
            catch { }
            return null;
        }

        private static void LoadTargetedPolicies()
        {
            try
            {
                if (!File.Exists(TargetedPoliciesFile)) return;
                string arr = File.ReadAllText(TargetedPoliciesFile, Encoding.UTF8).Trim();
                if (string.IsNullOrEmpty(arr) || !arr.StartsWith("[")) return;
                List<TargetedPolicy> loaded = new List<TargetedPolicy>();
                List<string> chunks = SplitTopLevelJsonObjects(arr);
                for (int i = 0; i < chunks.Count; i++)
                {
                    string chunk = chunks[i];
                    TargetedPolicy tp = new TargetedPolicy();
                    tp.Id = ExtractJsonString(chunk, "id");
                    tp.Name = ExtractJsonString(chunk, "name");
                    tp.Scope = ExtractJsonString(chunk, "scope");
                    tp.ScopeArr = ParseScope(tp.Scope);
                    tp.FlatJson = ExtractRawJsonObject(chunk, "flat");
                    double revRaw = ExtractJsonNumber(chunk, "rev");
                    tp.Rev = double.IsNaN(revRaw) ? 0 : (int)revRaw;
                    tp.Hash = ExtractJsonString(chunk, "hash");
                    tp.UpdatedAt = ExtractJsonString(chunk, "updatedAt");
                    if (string.IsNullOrEmpty(tp.Id) || string.IsNullOrEmpty(tp.FlatJson)) continue;
                    // v2.26: FlatJson 可能是差异 JSON (新) 或全量 (旧), 统一按当前全局合成有效策略
                    RecomputeTargetedEffective(tp);
                    loaded.Add(tp);
                }
                _targetedPolicies = loaded;
                NgInfo("STARTUP", "已加载定向策略", new string[] { "count=" + loaded.Count, "file=" + TargetedPoliciesFile });
            }
            catch (Exception exLoad)
            {
                NgWarnEx("POLICY", "定向策略加载失败", exLoad);
            }
        }

        private static void SaveTargetedPolicies()
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                sb.Append('[');
                List<TargetedPolicy> snapshot;
                lock (_targetedLock) { snapshot = new List<TargetedPolicy>(_targetedPolicies); }
                for (int i = 0; i < snapshot.Count; i++)
                {
                    TargetedPolicy tp = snapshot[i];
                    if (i > 0) sb.Append(',');
                    sb.Append("{\"id\":\"").Append(JsonEscape(tp.Id)).Append('"');
                    sb.Append(",\"name\":\"").Append(JsonEscape(tp.Name)).Append('"');
                    sb.Append(",\"scope\":\"").Append(JsonEscape(tp.Scope)).Append('"');
                    sb.Append(",\"rev\":").Append(tp.Rev);
                    sb.Append(",\"hash\":\"").Append(JsonEscape(tp.Hash)).Append('"');
                    sb.Append(",\"updatedAt\":\"").Append(JsonEscape(tp.UpdatedAt)).Append('"');
                    sb.Append(",\"flat\":").Append(tp.FlatJson);
                    sb.Append('}');
                }
                sb.Append(']');
                WriteFileAtomic(TargetedPoliciesFile, sb.ToString()); // FIX C14: 原子写
            }
            catch { }
        }

        // 控制台定向下发入口: upsert 一条定向策略 (按 id 幂等)
        private static void UpsertTargetedPolicy(string id, string name, string scope, string flatJson)
        {
            UpsertTargetedPolicyCore(id, name, scope, flatJson, null, "{}");
        }

        private static void UpsertTargetedPolicyFromPolicy(string id, string name,
            string scope, string policyJson)
        {
            string previousOverride = "{}";
            lock (_targetedLock)
            {
                for (int i = 0; i < _targetedPolicies.Count; i++)
                {
                    if (!string.Equals(_targetedPolicies[i].Id, id, StringComparison.OrdinalIgnoreCase)) continue;
                    previousOverride = string.IsNullOrEmpty(_targetedPolicies[i].FlatJson) ? "{}" : _targetedPolicies[i].FlatJson;
                    break;
                }
            }
            UpsertTargetedPolicyCore(id, name, scope, null,
                string.IsNullOrEmpty(policyJson) ? "{}" : policyJson, previousOverride);
        }

        private static void UpsertTargetedPolicyCore(string id, string name, string scope,
            string flatJson, string policyJson, string previousOverride)
        {
            int rev;
            string hash;
            string overrideJson;
            string effective;
            lock (_configLock)
            {
                string current = _currentConfigJson;
                _policyRev++;
                rev = _policyRev;
                // 历史 full-flat 调用保留差异投影；控制台原件走稀疏三态投影，
                // 缺键继承、 malformed 字段只保留自己的上一有效覆盖值。
                overrideJson = policyJson == null
                    ? BuildOverrideFlat(flatJson, current)
                    : BuildTargetedOverrideFromPolicy(policyJson, current, previousOverride);
                effective = BuildEffectiveFlat(overrideJson, current);
                hash = ComputePolicyHash(effective);
                // 全网默认缓存的 hash 必须仍是当前默认配置的 hash,
                // 否则默认终端会全部显示"滞后"。
                _policyHash = ComputePolicyHash(current);
                _policyUpdatedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                SavePolicyState();
                RebuildResponseCache();
            }
            TargetedPolicy tp = new TargetedPolicy();
            tp.Id = id;
            tp.Name = name;
            tp.Scope = scope;
            tp.ScopeArr = ParseScope(scope);
            tp.FlatJson = overrideJson;
            tp.Rev = rev;
            tp.Hash = hash;
            tp.UpdatedAt = _policyUpdatedAt;
            SetTargetedEffectiveBytes(tp, effective, rev, hash); // FIX-B B-6c: 同时重建 KV 缓存
            lock (_targetedLock)
            {
                for (int i = 0; i < _targetedPolicies.Count; i++)
                {
                    if (string.Equals(_targetedPolicies[i].Id, id, StringComparison.OrdinalIgnoreCase))
                    {
                        _targetedPolicies.RemoveAt(i);
                        break;
                    }
                }
                _targetedPolicies.Add(tp);
            }
            // FIX-B B-6: 定向策略变化 → 心跳结果缓存与 /api/clients 快照失效
            BumpPolicyDataVersion();
            BumpRegistryDataVersion();
            SaveTargetedPolicies();
            // Task 4 (Watch v1): 定向 upsert / scope 改窄 / 定向回滚走统一发布器 (一个 R)。
            WatchV1PublishPolicyMutation(WatchV1MutationKind.TargetedUpsert, "policy/targeted", id);
        }

        private static bool DeleteTargetedPolicyById(string id)
        {
            bool removed = false;
            lock (_targetedLock)
            {
                for (int i = 0; i < _targetedPolicies.Count; i++)
                {
                    if (string.Equals(_targetedPolicies[i].Id, id, StringComparison.OrdinalIgnoreCase))
                    {
                        _targetedPolicies.RemoveAt(i);
                        removed = true;
                        break;
                    }
                }
            }
            if (removed)
            {
                // FIX-B B-6: 定向策略删除 → 心跳结果缓存与 /api/clients 快照失效
                BumpPolicyDataVersion();
                BumpRegistryDataVersion();
                SaveTargetedPolicies();
                // Task 4 (Watch v1): 两种定向删除路由 (/api/targeted/{id} 与控制台策略删除)
                // 都汇聚到这里, 走统一发布器; 删除不存在的 id 不会到达此处, 不分配 R。
                WatchV1PublishPolicyMutation(WatchV1MutationKind.TargetedDelete, "policy/targeted", id);
            }
            return removed;
        }

        // 控制台概览用: 定向策略清单 (含命中统计)
        private static string GetTargetedPoliciesJson()
        {
            StringBuilder sb = new StringBuilder();
            sb.Append('[');
            List<TargetedPolicy> snapshot;
            lock (_targetedLock) { snapshot = new List<TargetedPolicy>(_targetedPolicies); }
            for (int i = 0; i < snapshot.Count; i++)
            {
                TargetedPolicy tp = snapshot[i];
                if (i > 0) sb.Append(',');
                sb.Append("{\"id\":\"").Append(JsonEscape(tp.Id)).Append('"');
                sb.Append(",\"name\":\"").Append(JsonEscape(tp.Name)).Append('"');
                sb.Append(",\"scope\":\"").Append(JsonEscape(tp.Scope)).Append('"');
                sb.Append(",\"scopeCount\":").Append(tp.ScopeArr == null ? 0 : tp.ScopeArr.Length);
                sb.Append(",\"rev\":").Append(tp.Rev);
                sb.Append(",\"hits\":").Append(tp.Hits);
                // v2.26: 定向策略的截图模式 (有效值) —— 控制台要能看出它是否覆盖了全网 audit/block
                sb.Append(",\"screenshotPolicy\":\"").Append(JsonEscape(ExtractJsonString(Encoding.UTF8.GetString(tp.FlatBytes), "screenshotPolicy"))).Append('"');
                sb.Append(",\"updatedAt\":\"").Append(JsonEscape(tp.UpdatedAt)).Append('"');
                sb.Append('}');
            }
            sb.Append(']');
            return sb.ToString();
        }

        private static string FindSelectionUiPolicy(string policyId, out string policyName)
        {
            policyName = null;
            List<string> policies = SplitTopLevelJsonObjects(_uiPoliciesJson);
            for (int i = 0; i < policies.Count; i++)
            {
                if (!string.Equals(ExtractJsonString(policies[i], "id"), policyId, StringComparison.OrdinalIgnoreCase)) continue;
                policyName = ExtractJsonString(policies[i], "name");
                return policies[i];
            }
            return null;
        }

        private static string SelectionDispatchErrorJson(SelectionScopePlan plan, out int status)
        {
            status = plan.Error == "conflict" ? 409 : 400;
            StringBuilder json = new StringBuilder();
            json.Append("{\"success\":false,\"error\":\"").Append(JsonEscape(plan.Error)).Append("\"");
            if (plan.Error == "conflict")
            {
                json.Append(",\"conflicts\":[");
                for (int i = 0; i < plan.Conflicts.Count; i++)
                {
                    if (i > 0) json.Append(',');
                    json.Append("{\"deviceId\":\"").Append(JsonEscape(plan.Conflicts[i].DeviceId))
                        .Append("\",\"ruleId\":\"").Append(JsonEscape(plan.Conflicts[i].RuleId)).Append("\"}");
                }
                json.Append(']');
            }
            else if (plan.Error == "invalid_device_id")
            {
                json.Append(",\"invalidDeviceIds\":[");
                for (int i = 0; i < plan.InvalidDeviceIds.Count; i++)
                {
                    if (i > 0) json.Append(',');
                    json.Append('"').Append(JsonEscape(plan.InvalidDeviceIds[i])).Append('"');
                }
                json.Append(']');
            }
            json.Append('}');
            return json.ToString();
        }

        private static string SelectionTheftsJson(SelectionScopePlan plan)
        {
            StringBuilder json = new StringBuilder("[");
            for (int i = 0; i < plan.Stolen.Count; i++)
            {
                if (i > 0) json.Append(',');
                json.Append("{\"ruleId\":\"").Append(JsonEscape(plan.Stolen[i].RuleId))
                    .Append("\",\"count\":").Append(plan.Stolen[i].Count).Append('}');
            }
            return json.Append(']').ToString();
        }

        // 勾选下发的 deviceIds 只接受"每个元素均为 JSON 字符串"的数组。canary 批次用的
        // ParseHeartbeatV1Devices 只扫引号对: 对象键会变成精确令牌、\uXXXX 会留下假 id、
        // 数字元素静默消失且会虚增 <=1000 的计数。这里用既有 SkipJson* 原语逐元素严格
        // 解析并解码转义 (含 \uXXXX), 非字符串元素整批拒绝并在 InvalidDeviceIds 回报。
        private static bool TryDecodeSelectionJsonString(string literal, out string decoded)
        {
            decoded = "";
            if (string.IsNullOrEmpty(literal) || literal.Length < 2 || literal[0] != '"') return false;
            StringBuilder sb = new StringBuilder();
            int i = 1;
            while (i < literal.Length)
            {
                char c = literal[i];
                if (c == '"') { decoded = sb.ToString(); return true; }
                if (c != '\\') { sb.Append(c); i++; continue; }
                if (i + 1 >= literal.Length) return false;
                char esc = literal[i + 1];
                if (esc == 'u')
                {
                    if (i + 6 > literal.Length) return false;
                    int code;
                    if (!int.TryParse(literal.Substring(i + 2, 4),
                        System.Globalization.NumberStyles.HexNumber,
                        System.Globalization.CultureInfo.InvariantCulture, out code)) return false;
                    sb.Append((char)code);
                    i += 6;
                    continue;
                }
                if (esc == 'b') sb.Append('\b');
                else if (esc == 'f') sb.Append('\f');
                else if (esc == 'n') sb.Append('\n');
                else if (esc == 'r') sb.Append('\r');
                else if (esc == 't') sb.Append('\t');
                else if (esc == '"' || esc == '\\' || esc == '/') sb.Append(esc);
                else return false;
                i += 2;
            }
            return false;
        }

        private static List<string> ParseSelectionDeviceIds(string rawArray, out List<string> invalidElements)
        {
            List<string> ids = new List<string>();
            invalidElements = new List<string>();
            if (string.IsNullOrEmpty(rawArray)) return ids;
            int pos = 0;
            SkipJsonWhitespace(rawArray, ref pos);
            if (pos >= rawArray.Length || rawArray[pos] != '[')
            { invalidElements.Add("deviceIds"); return ids; }
            pos++;
            SkipJsonWhitespace(rawArray, ref pos);
            bool closed = false;
            if (pos < rawArray.Length && rawArray[pos] == ']') { pos++; closed = true; }
            while (!closed && pos < rawArray.Length)
            {
                int elementStart = pos;
                if (rawArray[pos] == '"')
                {
                    int strStart = pos;
                    if (!SkipJsonString(rawArray, ref pos))
                    { invalidElements.Add("<invalid_string>"); break; }
                    string decoded;
                    if (!TryDecodeSelectionJsonString(rawArray.Substring(strStart, pos - strStart), out decoded))
                    { invalidElements.Add("<invalid_string>"); break; }
                    ids.Add(decoded);
                }
                else
                {
                    int end = pos;
                    if (!SkipJsonValue(rawArray, ref end, 0))
                    { invalidElements.Add("<invalid_element>"); break; }
                    string raw = rawArray.Substring(elementStart, end - elementStart);
                    invalidElements.Add(raw.Length > 128 ? raw.Substring(0, 128) : raw);
                    pos = end;
                }
                SkipJsonWhitespace(rawArray, ref pos);
                if (pos >= rawArray.Length) { invalidElements.Add("<truncated_array>"); break; }
                if (rawArray[pos] == ']') { pos++; closed = true; break; }
                if (rawArray[pos] != ',') { invalidElements.Add("<invalid_array>"); break; }
                pos++;
                SkipJsonWhitespace(rawArray, ref pos);
                if (pos >= rawArray.Length) { invalidElements.Add("<truncated_array>"); break; }
            }
            if (!closed && invalidElements.Count == 0) invalidElements.Add("<truncated_array>");
            SkipJsonWhitespace(rawArray, ref pos);
            if (pos != rawArray.Length && invalidElements.Count == 0) invalidElements.Add("<trailing_array>");
            return ids;
        }

        // 单次勾选批处理: 先在 configLock -> targetedLock 下算出完整计划,
        // 再就地替换 ScopeArr/Scope 并只提交一次 rev/持久化/发布。
        private static string HandleTargetedDispatch(string body, string admin, out int status)
        {
            status = 400;
            if (!IsValidJsonObject(body)) return "{\"success\":false,\"error\":\"invalid_json\"}";
            string mode = (ExtractJsonVal(body, "mode") ?? "").Trim().ToLowerInvariant();
            if (mode != "assign" && mode != "unassign") return "{\"success\":false,\"error\":\"invalid_mode\"}";
            string policyId = ExtractJsonString(body, "policyId").Trim();
            if (mode == "assign" && policyId.Length == 0) return "{\"success\":false,\"error\":\"policy_not_found\"}";
            List<string> invalidElements;
            List<string> requested = ParseSelectionDeviceIds(ExtractRawJsonArray(body, "deviceIds"), out invalidElements);
            bool steal = ExtractJsonBool(body, "steal");
            SelectionScopePlan plan = null;
            TargetedPolicy historyTarget = null;
            string historyEffective = null;
            string historyHash = null;
            int rev = 0;
            string historyScope = null;

            lock (_configLock)
            {
                string policyJson = null;
                string policyName = null;
                if (mode == "assign")
                {
                    lock (_uiPoliciesLock) { policyJson = FindSelectionUiPolicy(policyId, out policyName); }
                    if (policyJson == null) return "{\"success\":false,\"error\":\"policy_not_found\"}";
                }
                string current = _currentConfigJson;
                lock (_targetedLock)
                {
                    List<SelectionScopeRule> source = new List<SelectionScopeRule>(_targetedPolicies.Count);
                    for (int i = 0; i < _targetedPolicies.Count; i++)
                    {
                        TargetedPolicy tp = _targetedPolicies[i];
                        source.Add(new SelectionScopeRule {
                            Id = tp.Id, Name = tp.Name, Scope = tp.Scope, ScopeArr = tp.ScopeArr, FlatJson = tp.FlatJson
                        });
                    }
                    string newFlat = mode == "assign"
                        ? BuildTargetedOverrideFromPolicy(policyJson, current, "{}") : null;
                    plan = ComposeSelectionScopes(source, policyId, requested, mode, steal, policyName, newFlat);
                    // 非字符串元素/畸形数组不能"消失": 整批按 invalid_device_id 拒绝并回报,
                    // 之后才走与原实现一致的 normalize/merge/steal/unassign。
                    for (int i = 0; i < invalidElements.Count; i++)
                        if (!plan.InvalidDeviceIds.Contains(invalidElements[i])) plan.InvalidDeviceIds.Add(invalidElements[i]);
                    if (invalidElements.Count > 0) plan.Error = "invalid_device_id";
                    if (plan.Error != null) return SelectionDispatchErrorJson(plan, out status);

                    for (int i = 0; i < plan.OriginalRuleCount; i++)
                    {
                        TargetedPolicy tp = _targetedPolicies[i];
                        bool isTarget = i == plan.TargetIndex;
                        bool changed = !string.Equals(tp.Scope ?? "", plan.Rules[i].Scope ?? "", StringComparison.Ordinal);
                        if (!isTarget && !changed) continue;
                        // 不重排 List, 不重投影 FlatJson; ScopeArr 引用替换对锁外心跳读者是原子的。
                        tp.ScopeArr = plan.Rules[i].ScopeArr;
                        tp.Scope = plan.Rules[i].Scope;
                        if (isTarget) historyTarget = tp;
                    }
                    if (plan.TargetIndex == plan.OriginalRuleCount)
                    {
                        SelectionScopeRule created = plan.Rules[plan.TargetIndex];
                        TargetedPolicy tp = new TargetedPolicy();
                        tp.Id = created.Id;
                        tp.Name = created.Name;
                        tp.Scope = created.Scope;
                        tp.ScopeArr = created.ScopeArr;
                        tp.FlatJson = created.FlatJson;
                        // 新建时复制 List 再追加, 已持有旧快照的心跳遍历不会遭遇集合修改。
                        List<TargetedPolicy> expanded = new List<TargetedPolicy>(_targetedPolicies);
                        expanded.Add(tp);
                        _targetedPolicies = expanded;
                        historyTarget = tp;
                    }

                    _policyRev++;
                    rev = _policyRev;
                    _policyHash = ComputePolicyHash(current);
                    _policyUpdatedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    // 聚焦复审修复: 只 bump "scope 字符串发生变化"的规则会让未改 scope 的
                    // dept:/ip:/host: fallback 赢家持有旧 rev/bytes, 回落设备被
                    // ExpectedRevOf/PolicySynced 误判为已达标并继续渲染旧水印。
                    // 一次 _policyRev++ 之后, 对全部 <=64 条规则用各自未改动的 FlatJson
                    // 重建 Rev/Hash/UpdatedAt/FlatBytes/KvBytes; 不重排列表、不重投影 FlatJson。
                    for (int i = 0; i < _targetedPolicies.Count; i++)
                    {
                        TargetedPolicy tp = _targetedPolicies[i];
                        string effective = BuildEffectiveFlat(tp.FlatJson, current);
                        string hash = ComputePolicyHash(effective);
                        tp.Rev = rev;
                        tp.Hash = hash;
                        tp.UpdatedAt = _policyUpdatedAt;
                        SetTargetedEffectiveBytes(tp, effective, rev, hash);
                        if (object.ReferenceEquals(tp, historyTarget)) { historyEffective = effective; historyHash = hash; }
                    }
                    if (historyTarget != null) historyScope = historyTarget.Scope;
                    else historyScope = "unassign:" + string.Join("\n", plan.DeviceIds.ToArray());
                    // 锁内一次性快照落盘, 防止 DELETE 在计算与保存之间穿插出半批状态。
                    SaveTargetedPolicies();
                }
                SavePolicyState();
                RebuildResponseCache();
            }
            BumpPolicyDataVersion();
            BumpRegistryDataVersion();

            string historyName = historyTarget == null ? "勾选取消定向 " + plan.Count + " 台"
                : (historyTarget.Name ?? historyTarget.Id) + " · 勾选 " + plan.Count + " 台";
            if (historyEffective == null)
            {
                historyEffective = _currentConfigJson;
                historyHash = ComputePolicyHash(historyEffective);
            }
            AppendPolicyHistory("targeted", policyId, historyName, historyScope, rev, historyHash, historyEffective, admin);
            WatchV1PublishPolicyMutation(WatchV1MutationKind.TargetedUpsert, "policy/targeted/dispatch", policyId);
            NgInfo("POLICY", "勾选式跨部门定向范围已更新", new string[] {
                "policyId=" + policyId, "mode=" + mode, "count=" + plan.Count,
                "affectedRules=" + plan.Stolen.Count, "rev=" + rev, "operator=" + admin });

            status = 200;
            return "{\"success\":true,\"policyId\":\"" + JsonEscape(policyId) +
                "\",\"count\":" + plan.Count + ",\"scopeCount\":" + plan.ScopeCount +
                ",\"rev\":" + rev + ",\"stolen\":" + SelectionTheftsJson(plan) + "}";
        }

        #region Console Policy Persistence (UI 双存储: 终端扁平配置 + 控制台策略原件)

        private static string _uiPoliciesJson = "[]";
        private static readonly object _uiPoliciesLock = new object();
        private static readonly string UiPoliciesFile = DataPath("watermark_policy_ui.json");

        // 启动时恢复上次控制台保存的策略 (解决"刷新后变回默认配置"问题)
        private static void LoadUiPolicies()
        {
            try
            {
                if (File.Exists(UiPoliciesFile))
                {
                    string json = File.ReadAllText(UiPoliciesFile, Encoding.UTF8).Trim();
                    if (!string.IsNullOrEmpty(json)) _uiPoliciesJson = json;
                    NgInfo("STARTUP", "已加载控制台策略原件", new string[] { "file=" + UiPoliciesFile });
                }
            }
            catch { }
        }

        private static void SaveUiPolicies(string rawPolicyJson)
        {
            // 控制台每次提交一个策略对象：按 id upsert，不能把现有策略库整体覆盖成 [body]。
            string normalized = rawPolicyJson == null ? "" : rawPolicyJson.Trim();
            if (!normalized.StartsWith("{")) return;
            lock (_uiPoliciesLock)
            {
                List<string> policies = SplitTopLevelJsonObjects(
                    string.IsNullOrEmpty(_uiPoliciesJson) ? "[]" : _uiPoliciesJson);
                // 历史版本可能已写入缺 id / 空 id 的半截策略；每次保存时一并清除。
                for (int i = policies.Count - 1; i >= 0; i--)
                {
                    if (string.IsNullOrEmpty(ExtractJsonString(policies[i], "id"))) policies.RemoveAt(i);
                }
                string id = ExtractJsonString(normalized, "id");
                if (!string.IsNullOrEmpty(id))
                {
                    bool replaced = false;
                    for (int i = 0; i < policies.Count; i++)
                    {
                        if (!string.Equals(ExtractJsonString(policies[i], "id"), id, StringComparison.OrdinalIgnoreCase)) continue;
                        policies[i] = normalized;
                        replaced = true;
                        break;
                    }
                    if (!replaced) policies.Add(normalized);
                }
                _uiPoliciesJson = "[" + string.Join(",", policies.ToArray()) + "]";
                try { WriteFileAtomic(UiPoliciesFile, _uiPoliciesJson); } // FIX C14: 原子写
                catch { }
            }
        }

        // 删除路径已经得到完整的新数组，直接替换；普通保存绝不走这个入口。
        private static void ReplaceUiPolicies(string arrayJson)
        {
            string normalized = string.IsNullOrEmpty(arrayJson) ? "[]" : arrayJson.Trim();
            if (!normalized.StartsWith("[")) normalized = "[]";
            lock (_uiPoliciesLock)
            {
                _uiPoliciesJson = normalized;
                try { WriteFileAtomic(UiPoliciesFile, normalized); }
                catch { }
            }
        }

        // 从控制台策略数组中删除指定 id 的策略 (括号配平拆分, 防止嵌套对象误删)
        private static bool DeleteUiPolicyById(string id)
        {
            try
            {
                string arr = _uiPoliciesJson == null ? "[]" : _uiPoliciesJson.Trim();
                if (!arr.StartsWith("[")) return false;
                string inner = arr.Substring(1, arr.Length - 2).Trim();
                if (inner.Length == 0) return false;

                List<string> chunks = new List<string>();
                int depth = 0;
                int start = -1;
                bool inStr = false;
                char prev = default(char);
                for (int i = 0; i < inner.Length; i++)
                {
                    char c = inner[i];
                    if (inStr)
                    {
                        if (c == '"' && !IsJsonQuoteEscaped(inner, i)) inStr = false;
                    }
                    else
                    {
                        if (c == '"') inStr = true;
                        else if (c == '{')
                        {
                            if (depth == 0) start = i;
                            depth++;
                        }
                        else if (c == '}')
                        {
                            depth--;
                            if (depth == 0 && start >= 0)
                            {
                                chunks.Add(inner.Substring(start, i - start + 1));
                                start = -1;
                            }
                        }
                    }
                    prev = c;
                }

                string marker = "\"id\":\"" + id + "\"";
                List<string> kept = new List<string>();
                bool found = false;
                foreach (string chunk in chunks)
                {
                    if (!found && chunk.Contains(marker)) { found = true; continue; }
                    kept.Add(chunk);
                }
                if (!found) return false;

                string rebuilt = "[" + string.Join(",", kept.ToArray()) + "]";
                ReplaceUiPolicies(rebuilt);
                return true;
            }
            catch { return false; }
        }

        private static string PolicyFieldSource(string policyJson,
            string visibleWatermark, string currentFlat, string key)
        {
            if (HasJsonField(visibleWatermark, key)) return visibleWatermark;
            if (HasJsonField(policyJson, key)) return policyJson;
            if (HasJsonField(currentFlat, key)) return currentFlat;
            return "{}";
        }

        private static int CanonicalPolicyInt(string source, string key,
            int defaultValue, int minimum, int maximum)
        {
            double value = ExtractJsonNumber(source, key);
            if (double.IsNaN(value) || double.IsInfinity(value)) return defaultValue;
            if (value < minimum) return minimum;
            if (value > maximum) return maximum;
            return (int)Math.Round(value);
        }

        private static bool TryCanonicalOutlineColor(string source, out string normalized)
        {
            normalized = "";
            int start = FindJsonValueStart(source, "wmOutlineColorRgb");
            if (start < 0 || start >= source.Length || source[start] != '"') return false;
            string raw = ExtractJsonString(source, "wmOutlineColorRgb").Trim();
            if (raw.Length == 0) return true;
            string[] channels = raw.Split(',');
            if (channels.Length != 3) return false;
            int[] values = new int[3];
            for (int i = 0; i < channels.Length; i++)
            {
                if (!int.TryParse(channels[i].Trim(), System.Globalization.NumberStyles.Integer,
                    System.Globalization.CultureInfo.InvariantCulture, out values[i]) || values[i] < 0 || values[i] > 255)
                    return false;
            }
            normalized = values[0].ToString(System.Globalization.CultureInfo.InvariantCulture) + "," +
                values[1].ToString(System.Globalization.CultureInfo.InvariantCulture) + "," +
                values[2].ToString(System.Globalization.CultureInfo.InvariantCulture);
            return true;
        }

        private static bool TryCanonicalServerEndpoint(string source, out string normalized)
        {
            normalized = "";
            int start = FindJsonValueStart(source, "serverEndpoint");
            if (start < 0 || start >= source.Length || source[start] != '"') return false;
            string raw = ExtractJsonString(source, "serverEndpoint");
            if (raw.Length == 0) return true;
            int colon = raw.IndexOf(':');
            if (colon < 0)
            {
                for (int i = 0; i < raw.Length; i++)
                {
                    char bare = raw[i];
                    if (!((bare >= 'A' && bare <= 'Z') || (bare >= 'a' && bare <= 'z') ||
                        (bare >= '0' && bare <= '9') || bare == '.' || bare == '-')) return false;
                }
                normalized = raw; // bare host stays verbatim; each client keeps its OWN baked port
                return true;
            }
            if (colon <= 0 || colon != raw.LastIndexOf(':') || colon == raw.Length - 1) return false;
            string host = raw.Substring(0, colon);
            string portText = raw.Substring(colon + 1);
            for (int i = 0; i < host.Length; i++)
            {
                char c = host[i];
                if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '-')) return false;
            }
            for (int i = 0; i < portText.Length; i++)
                if (portText[i] < '0' || portText[i] > '9') return false;
            int port;
            if (!int.TryParse(portText, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out port) || port < 1 || port > 65535) return false;
            normalized = host + ":" + port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            return true;
        }

        private static string CanonicalServerEndpoint(string source)
        {
            string normalized;
            if (TryCanonicalServerEndpoint(source, out normalized)) return normalized;
            if (HasJsonField(source, "serverEndpoint"))
                NgWarn("POLICY", "serverEndpoint 非法，已规范化为空(不迁移)", new string[] { "field=serverEndpoint" });
            return "";
        }

        private static string CanonicalOutlineColor(string source)
        {
            string normalized;
            return TryCanonicalOutlineColor(source, out normalized) ? normalized : "";
        }

        private static bool TryCanonicalTargetedInt(string source, string key,
            int minimum, int maximum, out int value)
        {
            value = 0;
            if (!HasJsonField(source, key)) return false;
            double raw = ExtractJsonNumber(source, key);
            if (double.IsNaN(raw) || double.IsInfinity(raw)) return false;
            if (raw < minimum) raw = minimum;
            if (raw > maximum) raw = maximum;
            value = (int)Math.Round(raw);
            return true;
        }

        private static bool TryValidStoredPolicyInt(string source, string key,
            int minimum, int maximum, out int value)
        {
            value = 0;
            if (!HasJsonField(source, key)) return false;
            double raw = ExtractJsonNumber(source, key);
            if (double.IsNaN(raw) || double.IsInfinity(raw) || raw < minimum || raw > maximum ||
                raw != Math.Floor(raw)) return false;
            value = (int)raw;
            return true;
        }

        private static bool TryCanonicalTargetedBool(string source, string key, out bool value)
        {
            value = false;
            if (!HasJsonField(source, key)) return false;
            string raw = ExtractJsonVal(source, key).Trim().ToLowerInvariant();
            if (raw == "true" || raw == "1" || raw == "on") { value = true; return true; }
            if (raw == "false" || raw == "0" || raw == "off") { value = false; return true; }
            return false;
        }

        private static bool TryCanonicalFontFamily(string source, out string fontFamily)
        {
            fontFamily = "";
            int start = FindJsonValueStart(source, "fontFamily");
            if (start < 0 || start >= source.Length || source[start] != '"') return false;
            fontFamily = ExtractJsonString(source, "fontFamily");
            return fontFamily.Length > 0;
        }

        // ── Task 4: 自适应作用域/性能档位 (枚举字符串) 的规范化 ──────────────────────
        // adaptiveScope=local|global (默认 local), adaptivePerf=fast|smart|eco (默认 smart)。
        // 枚举值白名单校验: 现值非法一律回退默认, 绝不把任意字符串/空值投进 flat/KV。
        private static bool IsValidAdaptiveScope(string value)
        {
            return value == "local" || value == "global";
        }

        private static bool IsValidAdaptivePerf(string value)
        {
            return value == "fast" || value == "smart" || value == "eco";
        }

        private static bool IsAdaptiveEnumKey(string key)
        {
            return key == "adaptiveScope" || key == "adaptivePerf";
        }

        private static string AdaptiveEnumFallback(string key)
        {
            return key == "adaptiveScope" ? "local" : "smart";
        }

        private static bool TryCanonicalAdaptiveEnum(string source, string key, out string value)
        {
            value = "";
            if (!HasJsonField(source, key)) return false;
            string raw = ExtractJsonVal(source, key).Trim().ToLowerInvariant();
            bool valid = key == "adaptiveScope" ? IsValidAdaptiveScope(raw) : IsValidAdaptivePerf(raw);
            if (!valid) return false;
            value = raw;
            return true;
        }

        // BuildEffectiveFlat 的枚举字段解析: override → base → 默认 (local/smart)。
        // 通用字符串分支不用 DefaultFlatValue, 枚举字段缺键绝不能落成空串。
        private static string CanonicalAdaptiveEnumValue(string overrideJson, string baseFlat, string key)
        {
            string value;
            if (TryCanonicalAdaptiveEnum(overrideJson, key, out value)) return value;
            if (TryCanonicalAdaptiveEnum(baseFlat, key, out value)) return value;
            return AdaptiveEnumFallback(key);
        }

        // 从控制台提交的策略 JSON 中提取终端需要的扁平水印配置 (心跳响应使用)
        private static string PolicyVal(string policyJson, string currentFlat, string key, string fallback)
        {
            string v = ExtractJsonString(policyJson, key);
            if (string.IsNullOrEmpty(v)) v = ExtractJsonString(currentFlat, key);
            if (string.IsNullOrEmpty(v)) v = fallback;
            return v;
        }

        private static double PolicyNum(string policyJson, string currentFlat, string key, double fallback)
        {
            double v = ExtractJsonNumber(policyJson, key);
            if (double.IsNaN(v)) v = ExtractJsonNumber(currentFlat, key);
            if (double.IsNaN(v)) v = fallback;
            return v;
        }

        private static string BuildFlatConfigFromPolicy(string policyJson, string currentFlat)
        {
            if (string.IsNullOrEmpty(policyJson)) policyJson = "{}";
            if (currentFlat == null) currentFlat = "{}";

            string visibleWatermark = ExtractRawJsonObject(policyJson, "visibleWatermark");
            int watermarkRefreshMs = CanonicalPolicyInt(
                PolicyFieldSource(policyJson, visibleWatermark, currentFlat, "watermarkRefreshMs"),
                "watermarkRefreshMs", 1000, 1000, 60000);
            int wmOutlineWidth = CanonicalPolicyInt(
                PolicyFieldSource(policyJson, visibleWatermark, currentFlat, "wmOutlineWidth"),
                "wmOutlineWidth", 0, 0, 8);
            int wmOutlineAlpha = CanonicalPolicyInt(
                PolicyFieldSource(policyJson, visibleWatermark, currentFlat, "wmOutlineAlpha"),
                "wmOutlineAlpha", 0, 0, 255);
            string wmOutlineColorRgb = CanonicalOutlineColor(
                PolicyFieldSource(policyJson, visibleWatermark, currentFlat, "wmOutlineColorRgb"));

            // 1) 文本模板与部门 (字符串 —— 旧逻辑本就支持)
            // 控制台原件使用 visibleWatermark.contentPattern; flat/API 调用使用 template。
            string template = ExtractJsonString(policyJson, "contentPattern");
            if (template.Length == 0) template = ExtractJsonString(policyJson, "template");
            if (template.Length == 0) template = ExtractJsonString(currentFlat, "contentPattern");
            if (template.Length == 0) template = ExtractJsonString(currentFlat, "template");
            if (template.Length == 0) template = "{username} | {empId} | {dept} | {ip} | {time}";
            if (template.Length > 4000) template = template.Substring(0, 4000);
            string dept = PolicyVal(policyJson, currentFlat, "dept", "核心业务研发部");
            // 新字符串键同样在写入 flat 前钳制。
            string timeFormat;
            if (HasJsonField(policyJson, "timeFormat")) timeFormat = ExtractJsonString(policyJson, "timeFormat");
            else if (HasJsonField(currentFlat, "timeFormat")) timeFormat = ExtractJsonString(currentFlat, "timeFormat");
            else timeFormat = "yyyy-MM-dd HH:mm";
            timeFormat = timeFormat.Replace("\r", "").Replace("\n", "").Replace("{", "").Replace("}", "");
            if (timeFormat.Length > 32) timeFormat = timeFormat.Substring(0, 32);
            if (timeFormat.Length == 0) timeFormat = "yyyy-MM-dd HH:mm";
            // v3.0.10: 全局行距 1.0~2.5；策略原件优先，缺失/非法时回退当前 flat，最后默认 1.45。
            double lineSpacing;
            string lineSpacingRaw = ExtractJsonVal(policyJson, "lineSpacing");
            if (!double.TryParse(lineSpacingRaw, System.Globalization.NumberStyles.Float,
                System.Globalization.CultureInfo.InvariantCulture, out lineSpacing))
            {
                lineSpacingRaw = ExtractJsonVal(currentFlat, "lineSpacing");
                if (!double.TryParse(lineSpacingRaw, System.Globalization.NumberStyles.Float,
                    System.Globalization.CultureInfo.InvariantCulture, out lineSpacing)) lineSpacing = 1.45;
            }
            if (lineSpacing < 1.0) lineSpacing = 1.0;
            if (lineSpacing > 2.5) lineSpacing = 2.5;

            // 2) 透明度: 控制台用 0.01~0.50 小数, 终端协议用 1~255 整数 —— 量纲自适应。
            //    旧版 ExtractJsonVal 只认 "key":"value" 字符串形态, 数字字段永远匹配失败
            //    而回退默认值, 这正是"服务端改了配置终端永远默认"的根本原因。
            double opacityRaw = PolicyNum(policyJson, currentFlat, "opacity", 0.12);
            int opacity255;
            if (opacityRaw <= 1.0) opacity255 = (int)Math.Round(opacityRaw * 255.0);
            else opacity255 = (int)Math.Round(opacityRaw);
            if (opacity255 < 5) opacity255 = 5;
            if (opacity255 > 255) opacity255 = 255;

            double fontSizeRaw = PolicyNum(policyJson, currentFlat, "fontSize", 16);
            int fontSize = (int)Math.Round(fontSizeRaw);
            if (fontSize < 8) fontSize = 8;
            if (fontSize > 60) fontSize = 60;

            string fontSource = PolicyFieldSource(policyJson, visibleWatermark, currentFlat, "fontFamily");
            string fontFamily = ExtractJsonString(fontSource, "fontFamily");
            if (fontFamily.Length == 0) fontFamily = "Microsoft YaHei";

            // 3) 加粗: 新字段 fontWeight ("bold"/"normal"), 兼容旧 isBold 布尔
            bool isBold = false;
            if (HasJsonField(policyJson, "fontWeight"))
            {
                isBold = ExtractJsonString(policyJson, "fontWeight").ToLowerInvariant() == "bold";
            }
            else if (HasJsonField(policyJson, "isBold"))
            {
                isBold = ExtractJsonBool(policyJson, "isBold");
            }
            else if (HasJsonField(currentFlat, "isBold"))
            {
                isBold = ExtractJsonBool(currentFlat, "isBold");
            }

            string colorRgb = PolicyVal(policyJson, currentFlat, "colorRgb", "120,130,145");

            // 4) 平铺间距与角度 (数字字段, v2.7 起真正生效)
            double spacingXRaw = PolicyNum(policyJson, currentFlat, "spacingX", 380);
            int spacingX = (int)Math.Round(spacingXRaw);
            if (spacingX < 120) spacingX = 120;
            if (spacingX > 2000) spacingX = 2000;

            double spacingYRaw = PolicyNum(policyJson, currentFlat, "spacingY", 240);
            int spacingY = (int)Math.Round(spacingYRaw);
            if (spacingY < 80) spacingY = 80;
            if (spacingY > 2000) spacingY = 2000;

            double angleRaw = PolicyNum(policyJson, currentFlat, "rotation", double.NaN);
            if (double.IsNaN(angleRaw)) angleRaw = PolicyNum(policyJson, currentFlat, "angle", -22);
            int angle = (int)Math.Round(angleRaw);
            if (angle < -90) angle = -90;
            if (angle > 90) angle = 90;

            // 4b) v2.29.5: 平铺起始位置 (整体平移网格) 与自适应反差强度
            double tileOxRaw = PolicyNum(policyJson, currentFlat, "tileOffsetX", -100);
            int tileOffsetX = (int)Math.Round(tileOxRaw);
            if (tileOffsetX < -2000) tileOffsetX = -2000;
            if (tileOffsetX > 2000) tileOffsetX = 2000;

            double tileOyRaw = PolicyNum(policyJson, currentFlat, "tileOffsetY", 40);
            int tileOffsetY = (int)Math.Round(tileOyRaw);
            if (tileOffsetY < -2000) tileOffsetY = -2000;
            if (tileOffsetY > 2000) tileOffsetY = 2000;

            double adaptiveStrengthRaw = PolicyNum(policyJson, currentFlat, "adaptiveStrength", 80);
            int adaptiveStrength = (int)Math.Round(adaptiveStrengthRaw);
            if (adaptiveStrength < 0) adaptiveStrength = 0;
            if (adaptiveStrength > 100) adaptiveStrength = 100;

            // Task 4: 自适应作用域/性能档位 (枚举)。策略原件 → 当前 flat → 默认 local/smart;
            // 现值非法一律按默认处理 (与其它全局字段一致, 互相独立)。
            string adaptiveScope = AdaptiveEnumFallback("adaptiveScope");
            {
                string parsed;
                if (TryCanonicalAdaptiveEnum(policyJson, "adaptiveScope", out parsed)) adaptiveScope = parsed;
                else if (TryCanonicalAdaptiveEnum(currentFlat, "adaptiveScope", out parsed)) adaptiveScope = parsed;
            }
            string adaptivePerf = AdaptiveEnumFallback("adaptivePerf");
            {
                string parsed;
                if (TryCanonicalAdaptiveEnum(policyJson, "adaptivePerf", out parsed)) adaptivePerf = parsed;
                else if (TryCanonicalAdaptiveEnum(currentFlat, "adaptivePerf", out parsed)) adaptivePerf = parsed;
            }

            // 办公优先水印 Task 1: smart 采样间隔 (整数, 默认 6000, 范围 2000~60000)。
            // 与 watermarkRefreshMs 相同的逐层规则: 策略原件 → 当前 flat → 默认, 现值越界钳回范围,
            // 非数字回默认 —— 1999/60001/非数字绝不以原值进入有效策略。
            int adaptiveIntervalMs = CanonicalPolicyInt(
                PolicyFieldSource(policyJson, visibleWatermark, currentFlat, "adaptiveIntervalMs"),
                "adaptiveIntervalMs", 6000, 2000, 60000);
            string serverEndpoint = CanonicalServerEndpoint(
                PolicyFieldSource(policyJson, visibleWatermark, currentFlat, "serverEndpoint"));

            // 5) 截图管控策略 (四级): block=完全禁止 / audit=允许+水印+审计上报 / watermark=允许+强制水印 / allow=完全放开
            //    兼容旧 antiCapture 布尔与 antiScreenshot 子对象
            string screenshotPolicy;
            if (HasJsonField(policyJson, "screenshotPolicy"))
            {
                screenshotPolicy = ExtractJsonString(policyJson, "screenshotPolicy").Trim().ToLowerInvariant();
            }
            else if (HasJsonField(policyJson, "blockNativeScreenshot"))
            {
                bool blockNative = ExtractJsonBool(policyJson, "blockNativeScreenshot");
                bool clipboardProt = HasJsonField(policyJson, "clipboardProtection") ? ExtractJsonBool(policyJson, "clipboardProtection") : blockNative;
                screenshotPolicy = (blockNative || clipboardProt) ? "block" : "watermark";
            }
            else if (HasJsonField(currentFlat, "screenshotPolicy"))
            {
                screenshotPolicy = ExtractJsonString(currentFlat, "screenshotPolicy").Trim().ToLowerInvariant();
            }
            else
            {
                // v2.26: 缺省策略改为"截图 + 审计", 不再默认禁止截图
                screenshotPolicy = ExtractJsonBool(currentFlat, "antiCapture") ? "block" : "audit";
            }
            if (screenshotPolicy != "block" && screenshotPolicy != "audit" && screenshotPolicy != "watermark" && screenshotPolicy != "allow")
            {
                screenshotPolicy = "audit";
            }

            // 6) 背景自适应变色 (布尔, 同样曾被字符串匹配遗漏)
            bool adaptive;
            if (HasJsonField(policyJson, "adaptiveColor")) adaptive = ExtractJsonBool(policyJson, "adaptiveColor");
            else if (HasJsonField(currentFlat, "adaptiveColor")) adaptive = ExtractJsonBool(currentFlat, "adaptiveColor");
            else adaptive = true;

            bool watermarkEnabled;
            if (HasJsonField(policyJson, "watermarkEnabled")) watermarkEnabled = ExtractJsonBool(policyJson, "watermarkEnabled");
            else if (HasJsonField(policyJson, "watermark_enabled")) watermarkEnabled = ExtractJsonBool(policyJson, "watermark_enabled");
            else if (!string.IsNullOrEmpty(visibleWatermark) && HasJsonField(visibleWatermark, "enabled"))
                watermarkEnabled = ExtractJsonBool(visibleWatermark, "enabled");
            else if (HasJsonField(currentFlat, "watermarkEnabled")) watermarkEnabled = ExtractJsonBool(currentFlat, "watermarkEnabled");
            else watermarkEnabled = true;

            // 平铺文字描边默认关闭: 旧策略缺键时保持细字单遍填充。
            string wmOutlineSource = PolicyFieldSource(policyJson, visibleWatermark, currentFlat, "wmOutline");
            bool wmOutline = HasJsonField(wmOutlineSource, "wmOutline") && ExtractJsonBool(wmOutlineSource, "wmOutline");

            // 7) 右上角标语模块 (v2.9): 与平铺水印相互独立的第二个模块, 字段缺失时回退旧值/默认
            bool badgeEnabled;
            if (HasJsonField(policyJson, "badgeEnabled")) badgeEnabled = ExtractJsonBool(policyJson, "badgeEnabled");
            else if (HasJsonField(currentFlat, "badgeEnabled")) badgeEnabled = ExtractJsonBool(currentFlat, "badgeEnabled");
            else badgeEnabled = true;
            bool policyHasBadgeAction = HasJsonField(policyJson, "badgeHoverAction");
            bool currentHasBadgeAction = HasJsonField(currentFlat, "badgeHoverAction");
            string badgeHoverAction;
            if (policyHasBadgeAction) badgeHoverAction = ExtractJsonString(policyJson, "badgeHoverAction");
            else if (currentHasBadgeAction) badgeHoverAction = ExtractJsonString(currentFlat, "badgeHoverAction");
            else badgeHoverAction = "hide";
            badgeHoverAction = badgeHoverAction.Trim().ToLowerInvariant();
            if (badgeHoverAction.Length > 16) badgeHoverAction = badgeHoverAction.Substring(0, 16);
            if (badgeHoverAction != "move" && badgeHoverAction != "none") badgeHoverAction = "hide";
            bool badgeHideOnHover;
            if (policyHasBadgeAction || currentHasBadgeAction)
            {
                // action 是新控制台真值来源，同时生成旧客户端所需的布尔键。
                badgeHideOnHover = badgeHoverAction != "none";
            }
            else
            {
                // 兼容完全没有 action 的旧 flat：保留旧布尔，不强制改回 hide。
                if (HasJsonField(policyJson, "badgeHideOnHover")) badgeHideOnHover = ExtractJsonBool(policyJson, "badgeHideOnHover");
                else if (HasJsonField(currentFlat, "badgeHideOnHover")) badgeHideOnHover = ExtractJsonBool(currentFlat, "badgeHideOnHover");
                else badgeHideOnHover = true;
                badgeHoverAction = badgeHideOnHover ? "hide" : "none";
            }
            bool badgePerMonitor;
            if (HasJsonField(policyJson, "badgePerMonitor")) badgePerMonitor = ExtractJsonBool(policyJson, "badgePerMonitor");
            else if (HasJsonField(currentFlat, "badgePerMonitor")) badgePerMonitor = ExtractJsonBool(currentFlat, "badgePerMonitor");
            else badgePerMonitor = true;
            string badgeText;
            if (HasJsonField(policyJson, "badgeText")) badgeText = ExtractJsonString(policyJson, "badgeText");
            else if (HasJsonField(currentFlat, "badgeText")) badgeText = ExtractJsonString(currentFlat, "badgeText");
            else badgeText = "泄露必究，拍照留痕";
            if (badgeText.Length == 0) badgeText = "泄露必究，拍照留痕";
            if (badgeText.Length > 64) badgeText = badgeText.Substring(0, 64);
            double bnum = ExtractJsonNumber(policyJson, "badgeFontSize");
            if (double.IsNaN(bnum)) bnum = ExtractJsonNumber(currentFlat, "badgeFontSize");
            int badgeFontSize = double.IsNaN(bnum) ? 17 : (int)Math.Round(bnum);
            if (badgeFontSize < 8) badgeFontSize = 8; if (badgeFontSize > 60) badgeFontSize = 60;
            string badgeColorRgb;
            if (HasJsonField(policyJson, "badgeColorRgb")) badgeColorRgb = ExtractJsonString(policyJson, "badgeColorRgb").Trim();
            else if (HasJsonField(currentFlat, "badgeColorRgb")) badgeColorRgb = ExtractJsonString(currentFlat, "badgeColorRgb").Trim();
            else badgeColorRgb = "178,34,34";
            if (!System.Text.RegularExpressions.Regex.IsMatch(badgeColorRgb, @"^\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}\s*$"))
                badgeColorRgb = "178,34,34";
            bnum = ExtractJsonNumber(policyJson, "badgeMarginRight");
            if (double.IsNaN(bnum)) bnum = ExtractJsonNumber(currentFlat, "badgeMarginRight");
            int badgeMarginRight = double.IsNaN(bnum) ? 40 : (int)Math.Round(bnum);
            if (badgeMarginRight < 0) badgeMarginRight = 0; if (badgeMarginRight > 800) badgeMarginRight = 800;
            bnum = ExtractJsonNumber(policyJson, "badgeMarginTop");
            if (double.IsNaN(bnum)) bnum = ExtractJsonNumber(currentFlat, "badgeMarginTop");
            int badgeMarginTop = double.IsNaN(bnum) ? 14 : (int)Math.Round(bnum);
            if (badgeMarginTop < 0) badgeMarginTop = 0; if (badgeMarginTop > 400) badgeMarginTop = 400;
            bnum = ExtractJsonNumber(policyJson, "badgePosX");
            if (double.IsNaN(bnum)) bnum = ExtractJsonNumber(currentFlat, "badgePosX");
            int badgePosX = double.IsNaN(bnum) ? 1000 : (int)Math.Round(bnum);
            if (badgePosX < 0) badgePosX = 0; if (badgePosX > 1000) badgePosX = 1000;
            bnum = ExtractJsonNumber(policyJson, "badgePosY");
            if (double.IsNaN(bnum)) bnum = ExtractJsonNumber(currentFlat, "badgePosY");
            int badgePosY = double.IsNaN(bnum) ? 0 : (int)Math.Round(bnum);
            if (badgePosY < 0) badgePosY = 0; if (badgePosY > 1000) badgePosY = 1000;
            bnum = ExtractJsonNumber(policyJson, "badgeBgAlpha");
            if (double.IsNaN(bnum)) bnum = ExtractJsonNumber(currentFlat, "badgeBgAlpha");
            int badgeBgAlpha = double.IsNaN(bnum) ? 80 : (int)Math.Round(bnum);
            if (badgeBgAlpha < 0) badgeBgAlpha = 0; if (badgeBgAlpha > 255) badgeBgAlpha = 255;

            // v2.10: 标语文字透明度与底纹颜色 (空串=客户端自动反差)
            bnum = ExtractJsonNumber(policyJson, "badgeTextAlpha");
            if (double.IsNaN(bnum)) bnum = ExtractJsonNumber(currentFlat, "badgeTextAlpha");
            int badgeTextAlpha = double.IsNaN(bnum) ? 235 : (int)Math.Round(bnum);
            if (badgeTextAlpha < 0) badgeTextAlpha = 0; if (badgeTextAlpha > 255) badgeTextAlpha = 255;
            string badgeBgColorRgb;
            if (HasJsonField(policyJson, "badgeBgColorRgb")) badgeBgColorRgb = ExtractJsonString(policyJson, "badgeBgColorRgb").Trim();
            else if (HasJsonField(currentFlat, "badgeBgColorRgb")) badgeBgColorRgb = ExtractJsonString(currentFlat, "badgeBgColorRgb").Trim();
            else badgeBgColorRgb = "";
            if (badgeBgColorRgb.Length > 0 && !System.Text.RegularExpressions.Regex.IsMatch(badgeBgColorRgb, @"^\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}\s*$"))
                badgeBgColorRgb = "";

            // v2.26: 存证/取回策略 (文档承诺但此前未下发)
            string shotVaultRaw = PolicyVal(policyJson, currentFlat, "shot_vault", "on").Trim().ToLowerInvariant();
            bool shotVaultOn = !(shotVaultRaw == "off" || shotVaultRaw == "0" || shotVaultRaw == "false" || shotVaultRaw == "no");
            double svmRaw = PolicyNum(policyJson, currentFlat, "shot_vault_max_mb", 512);
            int shotVaultMaxMb = (int)Math.Round(svmRaw);
            if (shotVaultMaxMb < 50) shotVaultMaxMb = 50;
            if (shotVaultMaxMb > 10240) shotVaultMaxMb = 10240;
            double svdRaw = PolicyNum(policyJson, currentFlat, "shot_vault_days", 90);
            int shotVaultDays = (int)Math.Round(svdRaw);
            if (shotVaultDays < 0) shotVaultDays = 0;
            if (shotVaultDays > 3650) shotVaultDays = 3650;
            string forensicRaw = PolicyVal(policyJson, currentFlat, "forensic_fetch", "on").Trim().ToLowerInvariant();
            bool forensicOn = !(forensicRaw == "off" || forensicRaw == "0" || forensicRaw == "false" || forensicRaw == "no");
            string shotAutoSyncRaw = PolicyVal(policyJson, currentFlat, "shot_auto_sync", "off").Trim().ToLowerInvariant();
            bool shotAutoSyncOn = shotAutoSyncRaw == "on" || shotAutoSyncRaw == "1" || shotAutoSyncRaw == "true";

            StringBuilder sbFlat = new StringBuilder();
            sbFlat.Append("{\n");
            sbFlat.Append("  \"template\": ").Append(JsonQuote(template)).Append(",\n");
            sbFlat.Append("  \"dept\": ").Append(JsonQuote(dept)).Append(",\n");
            sbFlat.Append("  \"timeFormat\": ").Append(JsonQuote(timeFormat)).Append(",\n");
            sbFlat.Append("  \"lineSpacing\": ").Append(lineSpacing.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture)).Append(",\n");
            sbFlat.Append("  \"opacity\": ").Append(opacity255).Append(",\n");
            sbFlat.Append("  \"fontSize\": ").Append(fontSize).Append(",\n");
            sbFlat.Append("  \"fontFamily\": ").Append(JsonQuote(fontFamily)).Append(",\n");
            sbFlat.Append("  \"isBold\": ").Append(isBold ? "true" : "false").Append(",\n");
            sbFlat.Append("  \"colorRgb\": ").Append(JsonQuote(colorRgb)).Append(",\n");
            sbFlat.Append("  \"spacingX\": ").Append(spacingX).Append(",\n");
            sbFlat.Append("  \"tileOffsetX\": ").Append(tileOffsetX).Append(",\n");
            sbFlat.Append("  \"tileOffsetY\": ").Append(tileOffsetY).Append(",\n");
            sbFlat.Append("  \"adaptiveStrength\": ").Append(adaptiveStrength).Append(",\n");
            sbFlat.Append("  \"adaptiveScope\": ").Append(JsonQuote(adaptiveScope)).Append(",\n");
            sbFlat.Append("  \"adaptivePerf\": ").Append(JsonQuote(adaptivePerf)).Append(",\n");
            sbFlat.Append("  \"adaptiveIntervalMs\": ").Append(adaptiveIntervalMs).Append(",\n");
            sbFlat.Append("  \"serverEndpoint\": ").Append(JsonQuote(serverEndpoint)).Append(",\n");
            sbFlat.Append("  \"spacingY\": ").Append(spacingY).Append(",\n");
            sbFlat.Append("  \"angle\": ").Append(angle).Append(",\n");
            sbFlat.Append("  \"antiCapture\": ").Append(screenshotPolicy == "block" ? "true" : "false").Append(",\n");
            sbFlat.Append("  \"screenshotPolicy\": ").Append(JsonQuote(screenshotPolicy)).Append(",\n");
            sbFlat.Append("  \"adaptiveColor\": ").Append(adaptive ? "true" : "false").Append(",\n");
            sbFlat.Append("  \"watermarkEnabled\": ").Append(watermarkEnabled ? "true" : "false").Append(",\n");
            sbFlat.Append("  \"watermarkRefreshMs\": ").Append(watermarkRefreshMs).Append(",\n");
            sbFlat.Append("  \"wmOutline\": ").Append(wmOutline ? "true" : "false").Append(",\n");
            sbFlat.Append("  \"wmOutlineWidth\": ").Append(wmOutlineWidth).Append(",\n");
            sbFlat.Append("  \"wmOutlineColorRgb\": ").Append(JsonQuote(wmOutlineColorRgb)).Append(",\n");
            sbFlat.Append("  \"wmOutlineAlpha\": ").Append(wmOutlineAlpha).Append(",\n");
            sbFlat.Append("  \"badgeEnabled\": ").Append(badgeEnabled ? "true" : "false").Append(",\n");
            sbFlat.Append("  \"badgeHideOnHover\": ").Append(badgeHideOnHover ? "true" : "false").Append(",\n");
            sbFlat.Append("  \"badgeHoverAction\": ").Append(JsonQuote(badgeHoverAction)).Append(",\n");
            sbFlat.Append("  \"badgePerMonitor\": ").Append(badgePerMonitor ? "true" : "false").Append(",\n");
            sbFlat.Append("  \"badgeText\": ").Append(JsonQuote(badgeText)).Append(",\n");
            sbFlat.Append("  \"badgeFontSize\": ").Append(badgeFontSize).Append(",\n");
            sbFlat.Append("  \"badgeColorRgb\": ").Append(JsonQuote(badgeColorRgb)).Append(",\n");
            sbFlat.Append("  \"badgeMarginRight\": ").Append(badgeMarginRight).Append(",\n");
            sbFlat.Append("  \"badgeMarginTop\": ").Append(badgeMarginTop).Append(",\n");
            sbFlat.Append("  \"badgePosX\": ").Append(badgePosX).Append(",\n");
            sbFlat.Append("  \"badgePosY\": ").Append(badgePosY).Append(",\n");
            sbFlat.Append("  \"badgeBgAlpha\": ").Append(badgeBgAlpha).Append(",\n");
            sbFlat.Append("  \"badgeTextAlpha\": ").Append(badgeTextAlpha).Append(",\n");
            sbFlat.Append("  \"badgeBgColorRgb\": ").Append(JsonQuote(badgeBgColorRgb)).Append(",\n");
            sbFlat.Append("  \"shot_vault\": ").Append(JsonQuote(shotVaultOn ? "on" : "off")).Append(",\n");
            sbFlat.Append("  \"shot_vault_max_mb\": ").Append(shotVaultMaxMb).Append(",\n");
            sbFlat.Append("  \"shot_vault_days\": ").Append(shotVaultDays).Append(",\n");
            sbFlat.Append("  \"forensic_fetch\": ").Append(JsonQuote(forensicOn ? "on" : "off")).Append(",\n");
            sbFlat.Append("  \"shot_auto_sync\": ").Append(JsonQuote(shotAutoSyncOn ? "on" : "off")).Append(",\n");
            sbFlat.Append("  \"updatedAt\": ").Append(JsonQuote(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"))).Append("\n");
            sbFlat.Append("}");
            return sbFlat.ToString();
        }

        // ══════════════════════════════════════════════════════════════
        // v2.26 策略模型: 全局 + 定向"差异覆盖"
        //   定向策略保存时只记录与全网当前值不同的字段; 分辨率时用
        //   "当前全局 + 差异" 生成有效策略。这样部门策略只覆盖它关心的
        //   字段, 全局改透明度/字号后部门会自动继承, 不必逐条重发。
        //   旧版全量 flat 仍然兼容: 所有字段都与旧全局不同时, 等价于全量。
        // ══════════════════════════════════════════════════════════════
        // Task 3 (Watch v1): internal —— WatermarkServer.PolicyV1.cs 投影器与单测复用
        //   同一份 flat 字段表, 不复制不漂移; 除可见性外声明保持不变。
        internal static readonly string[] FlatStringFields = new string[] {
            "template", "dept", "timeFormat", "fontFamily", "colorRgb", "screenshotPolicy",
            "wmOutlineColorRgb", "adaptiveScope", "adaptivePerf", "serverEndpoint", "badgeHoverAction", "badgeText",
            "badgeColorRgb", "badgeBgColorRgb",
            "shot_vault", "forensic_fetch", "shot_auto_sync"
        };
        internal static readonly string[] FlatNumberFields = new string[] {
            "opacity", "fontSize", "lineSpacing", "spacingX", "spacingY", "angle",
            "watermarkRefreshMs", "wmOutlineWidth", "wmOutlineAlpha",
            "badgeFontSize", "badgeMarginRight", "badgeMarginTop", "badgePosX", "badgePosY",
            "badgeBgAlpha", "badgeTextAlpha",
            "tileOffsetX", "tileOffsetY", "adaptiveStrength",   // v3.0.2: 补齐——否则定向策略丢失三键
            "adaptiveIntervalMs",                               // 办公优先 Task 1: smart 采样间隔
            "shot_vault_max_mb", "shot_vault_days"
        };
        internal static readonly string[] FlatBoolFields = new string[] {
            "isBold", "antiCapture", "adaptiveColor", "watermarkEnabled", "wmOutline", "badgeEnabled", "badgeHideOnHover", "badgePerMonitor"
        };
        // BuildFlatConfigFromPolicy 的缺省值统一表：历史 flat/差异策略缺键时不能落 0/false。
        private static string DefaultFlatValue(string key)
        {
            switch (key)
            {
                case "wmOutlineColorRgb": return "";
                case "adaptiveScope": return "local";          // Task 4: 新运行时默认局部 4x3 网格
                case "adaptivePerf": return "smart";           // Task 4: 新运行时默认智能档
                case "adaptiveIntervalMs": return "6000";     // 办公优先 Task 1: smart 默认 6 秒采样
                case "serverEndpoint": return "";             // 默认不迁移，保持当前服务器
                case "opacity": return "31";                 // 0.12 * 255，同 BuildFlatConfigFromPolicy
                case "fontSize": return "16";
                case "lineSpacing": return "1.45";
                case "spacingX": return "380";
                case "spacingY": return "240";
                case "angle": return "-22";
                case "tileOffsetX": return "-100";
                case "tileOffsetY": return "40";
                case "adaptiveStrength": return "80";
                case "watermarkRefreshMs": return "1000";
                case "wmOutlineWidth": return "0";
                case "wmOutlineAlpha": return "0";
                case "badgeFontSize": return "17";
                case "badgeMarginRight": return "40";
                case "badgeMarginTop": return "14";
                case "badgePosX": return "1000";
                case "badgePosY": return "0";
                case "badgeBgAlpha": return "80";
                case "badgeTextAlpha": return "235";
                case "shot_vault_max_mb": return "512";
                case "shot_vault_days": return "90";
                case "isBold": return "false";
                case "antiCapture": return "false";         // 默认 screenshotPolicy=audit
                case "adaptiveColor": return "true";
                case "watermarkEnabled": return "true";
                case "wmOutline": return "false";
                case "badgeEnabled": return "true";
                case "badgeHideOnHover": return "true";
                case "badgePerMonitor": return "true";
            }
            return "";
        }

        private static bool FlatBoolValue(string json, string key)
        {
            if (HasJsonField(json, key)) return ExtractJsonBool(json, key);
            string def = DefaultFlatValue(key);
            return def == "true" || def == "1";
        }

        /// <summary>把"差异 JSON"覆盖到当前全局 flat 上, 生成该定向策略的有效 flat。</summary>
        // Task 3 (Watch v1): internal —— WatermarkServer.PolicyV1.cs 单测与后续接线复用
        //   继承后的有效 flat; 除可见性外声明与语义保持不变。
        internal static string BuildEffectiveFlat(string overrideJson, string baseFlat)
        {
            if (string.IsNullOrEmpty(overrideJson)) overrideJson = "{}";
            if (string.IsNullOrEmpty(baseFlat)) baseFlat = "{}";
            StringBuilder sb = new StringBuilder();
            sb.Append("{");
            bool first = true;
            for (int i = 0; i < FlatStringFields.Length; i++)
            {
                string key = FlatStringFields[i];
                if (key == "badgeHoverAction" && !HasJsonField(overrideJson, key) && !HasJsonField(baseFlat, key))
                    continue; // 旧 flat 没有 action 就保持缺键，KV 不注入新行为
                string value;
                if (key == "wmOutlineColorRgb")
                {
                    if (!TryCanonicalOutlineColor(overrideJson, out value) &&
                        !TryCanonicalOutlineColor(baseFlat, out value)) value = "";
                }
                else if (key == "fontFamily")
                {
                    if (!TryCanonicalFontFamily(overrideJson, out value) &&
                        !TryCanonicalFontFamily(baseFlat, out value)) value = "Microsoft YaHei";
                }
                else if (key == "serverEndpoint")
                {
                    if (!TryCanonicalServerEndpoint(overrideJson, out value) &&
                        !TryCanonicalServerEndpoint(baseFlat, out value)) value = "";
                }
                else if (IsAdaptiveEnumKey(key))
                {
                    // Task 4: 枚举字段走 override → base → 默认 (local/smart);
                    // 现值非法回退继承, 缺键绝不落成空串 (通用字符串分支不走 DefaultFlatValue)。
                    value = CanonicalAdaptiveEnumValue(overrideJson, baseFlat, key);
                }
                else
                {
                    string src = HasJsonField(overrideJson, key) ? overrideJson : baseFlat;
                    value = ExtractJsonString(src, key);
                }
                if (!first) sb.Append(",");
                sb.Append("\"").Append(key).Append("\":").Append(JsonQuote(value));
                first = false;
            }
            for (int i = 0; i < FlatNumberFields.Length; i++)
            {
                string key = FlatNumberFields[i];
                double d;
                if (IsSmartWatermarkField(key))
                {
                    // 办公优先 Task 1: adaptiveIntervalMs 与 watermarkRefreshMs 同表驱动 ——
                    // override → base → DefaultFlatValue, 现值越界/非整数一律拒绝继承 (绝不钳入)。
                    int minimum = key == "watermarkRefreshMs" ? 1000 : (key == "adaptiveIntervalMs" ? 2000 : 0);
                    int maximum = key == "watermarkRefreshMs" ? 60000 :
                        (key == "adaptiveIntervalMs" ? 60000 :
                        (key == "wmOutlineWidth" ? 8 : 255));
                    int smartValue;
                    if (!TryValidStoredPolicyInt(overrideJson, key, minimum, maximum, out smartValue) &&
                        !TryValidStoredPolicyInt(baseFlat, key, minimum, maximum, out smartValue) &&
                        !int.TryParse(DefaultFlatValue(key), System.Globalization.NumberStyles.Integer,
                            System.Globalization.CultureInfo.InvariantCulture, out smartValue)) smartValue = 0;
                    d = smartValue;
                }
                else
                {
                    string src = HasJsonField(overrideJson, key) ? overrideJson : baseFlat;
                    d = ExtractJsonNumber(src, key);
                    if (double.IsNaN(d)) d = ExtractJsonNumber(baseFlat, key);
                    if (double.IsNaN(d))
                    {
                        string def = DefaultFlatValue(key);
                        if (!double.TryParse(def, System.Globalization.NumberStyles.Float,
                            System.Globalization.CultureInfo.InvariantCulture, out d)) d = 0;
                    }
                }
                if (!first) sb.Append(",");
                sb.Append("\"").Append(key).Append("\":");
                if (key == "lineSpacing")
                {
                    // 行距是小数协议，不能像其它数值字段一样取整，否则定向有效策略会把 1.45 变成 1。
                    if (double.IsNaN(d)) d = 1.45;
                    if (d < 1.0) d = 1.0;
                    if (d > 2.5) d = 2.5;
                    sb.Append(d.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture));
                }
                else
                {
                    int v = double.IsNaN(d) ? 0 : (int)Math.Round(d);
                    sb.Append(v);
                }
                first = false;
            }
            for (int i = 0; i < FlatBoolFields.Length; i++)
            {
                string key = FlatBoolFields[i];
                string src = HasJsonField(overrideJson, key) ? overrideJson : baseFlat;
                bool b;
                if (key == "wmOutline")
                {
                    if (!TryCanonicalTargetedBool(overrideJson, key, out b) &&
                        !TryCanonicalTargetedBool(baseFlat, key, out b)) b = false;
                }
                else if (key == "badgeHideOnHover")
                {
                    string actionSrc = HasJsonField(overrideJson, "badgeHoverAction") ? overrideJson : baseFlat;
                    if (HasJsonField(actionSrc, "badgeHoverAction"))
                        b = ExtractJsonString(actionSrc, "badgeHoverAction").Trim().ToLowerInvariant() != "none";
                    else b = FlatBoolValue(src, key);
                }
                else b = FlatBoolValue(src, key);
                if (!first) sb.Append(",");
                sb.Append("\"").Append(key).Append("\":").Append(b ? "true" : "false");
                first = false;
            }
            if (!first) sb.Append(",");
            sb.Append("\"updatedAt\":").Append(JsonQuote(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")));
            sb.Append("}");
            return sb.ToString();
        }

        private static bool IsSmartWatermarkField(string key)
        {
            return key == "watermarkRefreshMs" || key == "wmOutline" ||
                key == "wmOutlineWidth" || key == "wmOutlineColorRgb" ||
                key == "wmOutlineAlpha" || key == "fontFamily" ||
                key == "adaptiveScope" || key == "adaptivePerf" ||   // Task 4: 枚举字段走定向三态投影
                key == "adaptiveIntervalMs" || key == "serverEndpoint"; // 间隔与迁移地址同走稀疏三态
        }

        /// <summary>计算 fullFlat 相对 baseFlat 的差异字段; 相同字段不落库, 让它继承全局。</summary>
        private static string BuildOverrideFlat(string fullFlat, string baseFlat)
        {
            return BuildOverrideFlatCore(fullFlat, baseFlat, true);
        }

        private static string BuildOverrideFlatCore(string fullFlat, string baseFlat, bool includeSmartFields)
        {
            if (string.IsNullOrEmpty(fullFlat)) return "{}";
            if (string.IsNullOrEmpty(baseFlat))
            {
                if (includeSmartFields) return fullFlat;
                baseFlat = "{}";
            }
            StringBuilder sb = new StringBuilder();
            sb.Append("{");
            bool first = true;
            for (int i = 0; i < FlatStringFields.Length; i++)
            {
                string key = FlatStringFields[i];
                if (!includeSmartFields && IsSmartWatermarkField(key)) continue;
                // Task 4: 历史 full-flat 差异投影绝不输出空枚举值 —— fullFlat 缺键/现值非法
                // 视为继承 (跳过), 与 base 相同也跳过, 绝不把空串投进定向覆盖。
                if (IsAdaptiveEnumKey(key))
                {
                    string fullEnum;
                    if (!TryCanonicalAdaptiveEnum(fullFlat, key, out fullEnum)) continue;
                    string baseEnum;
                    if (TryCanonicalAdaptiveEnum(baseFlat, key, out baseEnum) && fullEnum == baseEnum) continue;
                    if (!first) sb.Append(",");
                    sb.Append("\"").Append(key).Append("\":").Append(JsonQuote(fullEnum));
                    first = false;
                    continue;
                }
                if (ExtractJsonVal(fullFlat, key) == ExtractJsonVal(baseFlat, key)) continue;
                if (!first) sb.Append(",");
                sb.Append("\"").Append(key).Append("\":").Append(JsonQuote(ExtractJsonString(fullFlat, key)));
                first = false;
            }
            for (int i = 0; i < FlatNumberFields.Length; i++)
            {
                string key = FlatNumberFields[i];
                if (!includeSmartFields && IsSmartWatermarkField(key)) continue;
                if (ExtractJsonVal(fullFlat, key) == ExtractJsonVal(baseFlat, key)) continue;
                string raw = ExtractJsonVal(fullFlat, key);
                if (raw.Length == 0) raw = "0";
                if (!first) sb.Append(",");
                sb.Append("\"").Append(key).Append("\":").Append(raw);
                first = false;
            }
            for (int i = 0; i < FlatBoolFields.Length; i++)
            {
                string key = FlatBoolFields[i];
                if (!includeSmartFields && IsSmartWatermarkField(key)) continue;
                bool bf = FlatBoolValue(fullFlat, key);
                bool bb = FlatBoolValue(baseFlat, key);
                if (bf == bb) continue;
                if (!first) sb.Append(",");
                sb.Append("\"").Append(key).Append("\":").Append(bf ? "true" : "false");
                first = false;
            }
            sb.Append("}");
            return sb.ToString();
        }

        private static string TargetedPolicyFieldSource(string policyJson, string visibleWatermark, string key)
        {
            if (HasJsonField(visibleWatermark, key)) return visibleWatermark;
            if (HasJsonField(policyJson, key)) return policyJson;
            return null;
        }

        private static void AppendTargetedFieldName(StringBuilder sb, ref bool first, string key)
        {
            if (!first) sb.Append(",");
            sb.Append("\"").Append(key).Append("\":");
            first = false;
        }

        private static void AppendTargetedInt(StringBuilder sb, ref bool first, string key,
            string source, string previousOverride, int minimum, int maximum)
        {
            if (source == null) return; // absent means inherit, not a remembered override
            int value;
            if (!TryCanonicalTargetedInt(source, key, minimum, maximum, out value) &&
                !TryValidStoredPolicyInt(previousOverride, key, minimum, maximum, out value)) return;
            AppendTargetedFieldName(sb, ref first, key);
            sb.Append(value.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        private static void AppendTargetedBool(StringBuilder sb, ref bool first, string key,
            string source, string previousOverride)
        {
            if (source == null) return;
            bool value;
            if (!TryCanonicalTargetedBool(source, key, out value) &&
                !TryCanonicalTargetedBool(previousOverride, key, out value)) return;
            AppendTargetedFieldName(sb, ref first, key);
            sb.Append(value ? "true" : "false");
        }

        private static void AppendTargetedColor(StringBuilder sb, ref bool first,
            string source, string previousOverride)
        {
            if (source == null) return;
            string value;
            if (!TryCanonicalOutlineColor(source, out value) &&
                !TryCanonicalOutlineColor(previousOverride, out value)) return;
            AppendTargetedFieldName(sb, ref first, "wmOutlineColorRgb");
            sb.Append(JsonQuote(value)); // present-empty is the explicit automatic-color reset
        }

        private static void AppendTargetedFont(StringBuilder sb, ref bool first,
            string source, string previousOverride)
        {
            if (source == null) return;
            string value;
            if (!TryCanonicalFontFamily(source, out value) &&
                !TryCanonicalFontFamily(previousOverride, out value)) return;
            AppendTargetedFieldName(sb, ref first, "fontFamily");
            sb.Append(JsonQuote(value));
        }

        // Task 4: 定向枚举覆盖 (adaptiveScope/adaptivePerf)。稀疏三态语义与 AppendTargetedInt
        // 一致: 缺键=继承 (不落覆盖); 现值非法只保留自己的上一有效覆盖值, 没有则继承。
        private static void AppendTargetedEnum(StringBuilder sb, ref bool first, string key,
            string source, string previousOverride)
        {
            if (source == null) return;
            string value;
            if (!TryCanonicalAdaptiveEnum(source, key, out value) &&
                !TryCanonicalAdaptiveEnum(previousOverride, key, out value)) return;
            AppendTargetedFieldName(sb, ref first, key);
            sb.Append(JsonQuote(value));
        }

        private static void AppendTargetedServerEndpoint(StringBuilder sb, ref bool first,
            string source, string previousOverride)
        {
            if (source == null) return;
            string value;
            if (!TryCanonicalServerEndpoint(source, out value) &&
                !TryCanonicalServerEndpoint(previousOverride, out value)) return;
            AppendTargetedFieldName(sb, ref first, "serverEndpoint");
            sb.Append(JsonQuote(value)); // present-empty explicitly resets to no migration
        }

        private static string BuildTargetedOverrideFromPolicy(string policyJson,
            string currentFlat, string previousOverride)
        {
            if (string.IsNullOrEmpty(policyJson)) policyJson = "{}";
            if (string.IsNullOrEmpty(currentFlat)) currentFlat = "{}";
            if (string.IsNullOrEmpty(previousOverride)) previousOverride = "{}";
            string visibleWatermark = ExtractRawJsonObject(policyJson, "visibleWatermark");
            string fullFlat = BuildFlatConfigFromPolicy(policyJson, currentFlat);
            string legacyOverride = BuildOverrideFlatCore(fullFlat, currentFlat, false);
            StringBuilder sb = new StringBuilder(legacyOverride);
            if (sb.Length > 0 && sb[sb.Length - 1] == '}') sb.Length--;
            bool first = legacyOverride == "{}";
            AppendTargetedInt(sb, ref first, "watermarkRefreshMs",
                TargetedPolicyFieldSource(policyJson, visibleWatermark, "watermarkRefreshMs"), previousOverride, 1000, 60000);
            AppendTargetedBool(sb, ref first, "wmOutline",
                TargetedPolicyFieldSource(policyJson, visibleWatermark, "wmOutline"), previousOverride);
            AppendTargetedInt(sb, ref first, "wmOutlineWidth",
                TargetedPolicyFieldSource(policyJson, visibleWatermark, "wmOutlineWidth"), previousOverride, 0, 8);
            AppendTargetedColor(sb, ref first,
                TargetedPolicyFieldSource(policyJson, visibleWatermark, "wmOutlineColorRgb"), previousOverride);
            AppendTargetedInt(sb, ref first, "wmOutlineAlpha",
                TargetedPolicyFieldSource(policyJson, visibleWatermark, "wmOutlineAlpha"), previousOverride, 0, 255);
            AppendTargetedFont(sb, ref first,
                TargetedPolicyFieldSource(policyJson, visibleWatermark, "fontFamily"), previousOverride);
            AppendTargetedEnum(sb, ref first, "adaptiveScope",
                TargetedPolicyFieldSource(policyJson, visibleWatermark, "adaptiveScope"), previousOverride);
            AppendTargetedEnum(sb, ref first, "adaptivePerf",
                TargetedPolicyFieldSource(policyJson, visibleWatermark, "adaptivePerf"), previousOverride);
            // 办公优先 Task 1: smart 采样间隔走与 watermarkRefreshMs 相同的稀疏三态语义
            // (缺键=继承; 现值越界按 watermarkRefreshMs 规则钳入范围后记住;
            //  非数字只保留上一有效覆盖, 没有则继承)。
            AppendTargetedInt(sb, ref first, "adaptiveIntervalMs",
                TargetedPolicyFieldSource(policyJson, visibleWatermark, "adaptiveIntervalMs"), previousOverride, 2000, 60000);
            AppendTargetedServerEndpoint(sb, ref first,
                TargetedPolicyFieldSource(policyJson, visibleWatermark, "serverEndpoint"), previousOverride);
            sb.Append("}");
            return sb.ToString();
        }

        /// <summary>用当前全局重新计算一条定向策略的有效 flat / hash / bytes。</summary>
        private static void RecomputeTargetedEffective(TargetedPolicy tp)
        {
            if (tp == null) return;
            string effective = BuildEffectiveFlat(tp.FlatJson, _currentConfigJson);
            tp.Hash = ComputePolicyHash(effective);
            SetTargetedEffectiveBytes(tp, effective, tp.Rev, tp.Hash); // FIX-B B-6c
        }

        /// <summary>全局策略变化后, 所有定向策略重新继承一份新的全局。</summary>
        private static void RecomputeAllTargetedPolicies()
        {
            try
            {
                List<TargetedPolicy> snapshot;
                int rev;
                string current;
                lock (_configLock)
                {
                    current = _currentConfigJson;
                    rev = _policyRev;
                }
                lock (_targetedLock)
                {
                    if (_targetedPolicies.Count == 0) return;
                    snapshot = new List<TargetedPolicy>(_targetedPolicies);
                }
                for (int i = 0; i < snapshot.Count; i++)
                {
                    TargetedPolicy tp = snapshot[i];
                    tp.Rev = rev;
                    string effective = BuildEffectiveFlat(tp.FlatJson, current);
                    tp.Hash = ComputePolicyHash(effective);
                    SetTargetedEffectiveBytes(tp, effective, tp.Rev, tp.Hash); // FIX-B B-6c
                }
                SaveTargetedPolicies();
                // FIX-B B-6: 全局策略变化后所有定向 rev/hash 变了 → 缓存整体失效
                BumpPolicyDataVersion();
                BumpRegistryDataVersion();
            }
            catch { }
        }

        // ── v2.26 策略变更历史 / 回滚 ──
        private static readonly string PolicyHistoryFile = DataPath("watermark_policy_history.jsonl");
        private static readonly object _policyHistoryLock = new object();

        private static string CompactJson(string json)
        {
            if (string.IsNullOrEmpty(json)) return "";
            return json.Replace("\r", " ").Replace("\n", " ").Trim();
        }

        private static void AppendPolicyHistory(string action, string id, string name, string scope,
                                                int rev, string hash, string flatJson, string admin)
        {
            try
            {
                string flat = CompactJson(flatJson);
                string line = "{\"time\":\"" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") +
                              "\",\"admin\":\"" + JsonEscape(admin) +
                              "\",\"action\":\"" + JsonEscape(action) +
                              "\",\"id\":\"" + JsonEscape(id) +
                              "\",\"name\":\"" + JsonEscape(name) +
                              "\",\"scope\":\"" + JsonEscape(scope) +
                              "\",\"rev\":" + rev +
                              ",\"hash\":\"" + JsonEscape(hash) +
                              "\",\"flat\":" + (flat.Length == 0 ? "null" : flat) + "}";
                lock (_policyHistoryLock)
                {
                    try
                    {
                        FileInfo fi = new FileInfo(PolicyHistoryFile);
                        if (fi.Exists && fi.Length > 5 * 1024 * 1024)
                        {
                            string bak = PolicyHistoryFile + ".1";
                            if (File.Exists(bak)) File.Delete(bak);
                            File.Move(PolicyHistoryFile, bak);
                        }
                    }
                    catch { }
                    File.AppendAllText(PolicyHistoryFile, line + "\n", Encoding.UTF8);
                }
            }
            catch { }
        }

        private static string ReadPolicyHistoryJson(int limit)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("{\"success\":true,\"data\":[");
            try
            {
                if (File.Exists(PolicyHistoryFile))
                {
                    string[] lines = File.ReadAllLines(PolicyHistoryFile, Encoding.UTF8);
                    int start = Math.Max(0, lines.Length - limit);
                    bool first = true;
                    for (int i = start; i < lines.Length; i++)
                    {
                        string line = (lines[i] ?? "").Trim();
                        if (line.Length < 5 || !line.StartsWith("{")) continue;
                        if (!first) sb.Append(",");
                        first = false;
                        sb.Append("{\"idx\":").Append(i + 1);
                        sb.Append(",\"time\":\"").Append(JsonEscape(ExtractJsonString(line, "time"))).Append("\"");
                        sb.Append(",\"admin\":\"").Append(JsonEscape(ExtractJsonString(line, "admin"))).Append("\"");
                        sb.Append(",\"action\":\"").Append(JsonEscape(ExtractJsonString(line, "action"))).Append("\"");
                        sb.Append(",\"id\":\"").Append(JsonEscape(ExtractJsonString(line, "id"))).Append("\"");
                        sb.Append(",\"name\":\"").Append(JsonEscape(ExtractJsonString(line, "name"))).Append("\"");
                        sb.Append(",\"scope\":\"").Append(JsonEscape(ExtractJsonString(line, "scope"))).Append("\"");
                        double rv = ExtractJsonNumber(line, "rev");
                        sb.Append(",\"rev\":").Append(double.IsNaN(rv) ? 0 : (int)rv);
                        sb.Append(",\"hash\":\"").Append(JsonEscape(ExtractJsonString(line, "hash"))).Append("\"}");
                    }
                }
            }
            catch { }
            sb.Append("]}");
            return sb.ToString();
        }

        private static bool RollbackPolicy(int idx, string admin, out string err)
        {
            err = "";
            try
            {
                if (!File.Exists(PolicyHistoryFile)) { err = "没有策略历史"; return false; }
                string[] lines = File.ReadAllLines(PolicyHistoryFile, Encoding.UTF8);
                if (idx < 1 || idx > lines.Length) { err = "历史记录不存在"; return false; }
                string line = lines[idx - 1];
                string action = ExtractJsonString(line, "action");
                string id = ExtractJsonString(line, "id");
                string name = ExtractJsonString(line, "name");
                string scope = ExtractJsonString(line, "scope");
                string flat = ExtractRawJsonObject(line, "flat");
                if (string.IsNullOrEmpty(flat)) { err = "该历史记录没有策略内容"; return false; }
                if (action == "global")
                {
                    UpdateConfigCache(flat, true);
                    AppendPolicyHistory("global", "pol-default-01", name, "", _policyRev, _policyHash, flat, admin);
                    return true;
                }
                if (action == "targeted")
                {
                    if (string.IsNullOrEmpty(id)) { err = "定向策略 id 缺失"; return false; }
                    UpsertTargetedPolicy(id, name, scope, flat);
                    AppendPolicyHistory("targeted", id, name, scope, _policyRev, ComputePolicyHash(flat), flat, admin);
                    return true;
                }
                err = "不支持回滚的类型: " + action;
                return false;
            }
            catch (Exception ex)
            {
                err = ex.Message;
                return false;
            }
        }

        // v2.26: 把全网截图模式同步到所有定向策略 (只改截图模式/antiCapture, 其它字段保留)。
        // 用于控制台"同时覆盖定向策略"勾选, 解决"全网切 audit 但定向策略仍 block"的现场问题。
        private static void ApplyScreenshotToTargeted(string mode)
        {
            if (mode != "block" && mode != "audit" && mode != "watermark" && mode != "allow") return;
            lock (_configLock)
            {
                List<TargetedPolicy> snapshot;
                lock (_targetedLock) snapshot = new List<TargetedPolicy>(_targetedPolicies);
                if (snapshot.Count == 0) return;
                foreach (TargetedPolicy tp in snapshot)
                {
                    string eff;
                    try { eff = BuildEffectiveFlat(tp.FlatJson, _currentConfigJson); }
                    catch { continue; }
                    eff = System.Text.RegularExpressions.Regex.Replace(eff,
                        "\"screenshotPolicy\"\\s*:\\s*\"[^\"]*\"",
                        "\"screenshotPolicy\": \"" + mode + "\"");
                    eff = System.Text.RegularExpressions.Regex.Replace(eff,
                        "\"antiCapture\"\\s*:\\s*(true|false)",
                        "\"antiCapture\": " + (mode == "block" ? "true" : "false"));
                    string newOverride = BuildOverrideFlat(eff, _currentConfigJson);
                    tp.FlatJson = newOverride;
                    tp.Rev = _policyRev;
                    tp.Hash = ComputePolicyHash(eff);
                    SetTargetedEffectiveBytes(tp, eff, tp.Rev, tp.Hash); // FIX-B B-6c
                    tp.UpdatedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                }
                SaveTargetedPolicies();
                // FIX-B B-6: 截图策略批量覆盖后定向有效策略变了 → 缓存整体失效
                BumpPolicyDataVersion();
                BumpRegistryDataVersion();
                // Task 4 (Watch v1): 批量截图覆盖走统一发布器; 覆盖结果与现状相同时为 no-op。
                WatchV1PublishPolicyMutation(WatchV1MutationKind.ScreenshotOverride, "policy/screenshot", "");
            }
        }

        // ── Task 4 (Watch v1): 统一策略 mutation publisher 接线 ──────────────────
        // 设计 (spec 5.3/5.4/10.1): 全局/定向/部门/回滚/截图覆盖写路径在完成自身状态提交后
        // 调用 WatchV1PublishPolicyMutation。发布器按 device stripe 顺序重算受影响设备, 只为
        // 实际 mutation 分配一个 R, 并把定义、设备绑定、每设备 effective tuple、legacy 兼容投影、
        // hash 算法版本、checksum 与 manifest 原子持久化后再替换内存并通知 (Task 5 订阅)。
        // 发布器只服务 v1: 任何投影/持久化失败都只记录低基数日志并关闭 v1 admission,
        // 旧 legacy 路径行为完全不变。
        // 边界 (fix round 1 C1): 公开免认证的 legacy 心跳与任何自报身份入口都不接入发布器;
        // 设备绑定 (Rebind/RequiresRebind) 只能由后续任务的认证 v1 watch/rebind 端点调用。
        // ─────────────────────────────────────────────────────────────────────────

        private static WatchV1Publisher _watchPolicyPublisher = null;

        private static int MaxTargetedPolicyRev()
        {
            lock (_targetedLock)
            {
                int max = 0;
                for (int i = 0; i < _targetedPolicies.Count; i++)
                {
                    if (_targetedPolicies[i] != null && _targetedPolicies[i].Rev > max) max = _targetedPolicies[i].Rev;
                }
                return max;
            }
        }

        private static WatchV1Definitions BuildWatchDefinitions()
        {
            // 同一请求线程可重入 _configLock (Monitor); 与 UpsertTargetedPolicyCore 的
            // configLock → targetedLock/deptLock 顺序一致, 无反向取锁路径。
            // Fix round 1 (C1): 严格 projector 要求每个已声明字段都在 flat 里, 而生产
            // 默认/旧配置合法地缺新字段 (wmOutlineColorRgb 等), raw 配置直接进 projector
            // 会让启动迁移与 Recover 永远失败。定义构建点在这里用既有 BuildEffectiveFlat
            // ("{}" 作 override、raw 配置作 base) 标准化 GlobalFlat: 配置已有值原样保留,
            // 缺失字段按 DefaultFlatValue 补齐。legacy 侧 (raw KV 落盘 / /api/policy/
            // _policyRev/_policyHash) 继续使用 raw 配置, 一个字节都不变。
            string globalFlat;
            lock (_configLock) { globalFlat = BuildEffectiveFlat("{}", _currentConfigJson); }
            List<WatchV1TargetedDefinition> targeted = new List<WatchV1TargetedDefinition>();
            lock (_targetedLock)
            {
                for (int i = 0; i < _targetedPolicies.Count; i++)
                {
                    TargetedPolicy tp = _targetedPolicies[i];
                    if (tp == null) continue;
                    WatchV1TargetedDefinition definition = new WatchV1TargetedDefinition();
                    definition.Id = tp.Id;
                    definition.Scope = tp.Scope;
                    definition.Flat = tp.FlatJson;
                    targeted.Add(definition);
                }
            }
            Dictionary<string, string> deptTags = new Dictionary<string, string>(StringComparer.Ordinal);
            lock (_deptLock)
            {
                foreach (KeyValuePair<string, string> pair in _deptTags)
                {
                    deptTags[pair.Key] = pair.Value == null ? "" : pair.Value;
                }
            }
            WatchV1Definitions definitions = new WatchV1Definitions();
            definitions.GlobalFlat = globalFlat;
            definitions.Targeted = targeted;
            definitions.DeptTags = deptTags;
            return definitions;
        }

        private static void WatchV1OpenPublisher()
        {
            // 首次开启 v1 admission 前的一次性 rebaseline: R = max(既有 Watch 高水位, legacy
            // 全局 rev, 所有 legacy 定向 rev) + 1; 已有 manifest 时走崩溃恢复, 重启本身不增加 R。
            // 迁移/恢复失败只关闭 v1 (发布器为 null), 不影响启动与旧路径。
            try
            {
                WatchV1Publisher publisher = new WatchV1Publisher(DataPath("watch-policy"), null);
                if (publisher.HasPersistedState) publisher.Recover(BuildWatchDefinitions());
                else publisher.MigrateFromLegacy(BuildWatchDefinitions(), new WatchV1DeviceIdentity[0],
                    _policyRev, MaxTargetedPolicyRev());
                _watchPolicyPublisher = publisher;
                NgInfo("WATCHV1", "Watch v1 策略发布器已就绪", new string[] {
                    "generation=" + publisher.Generation.Value,
                    "legacyRev=" + publisher.LegacyRev,
                    "devices=" + publisher.DeviceCount });
            }
            catch (WatchV1PublishException ex)
            {
                _watchPolicyPublisher = null;
                WatchV1LogPublishFailure("startup", ex);
            }
            catch (Exception ex)
            {
                _watchPolicyPublisher = null;
                WatchV1LogPublishFailure("startup", ex);
            }
        }

        private static void WatchV1PublishPolicyMutation(WatchV1MutationKind kind, string route, string targetId)
        {
            // 所有策略 mutation 挂钩在 _configLock 内串行, 保证发布器看到的定义顺序与
            // mutation 顺序一致 (UpdateConfigCache / ApplyScreenshotToTargeted 的调用点是
            // 重入, 其余挂钧在此处首次取锁)。
            WatchV1Publisher publisher = _watchPolicyPublisher;
            if (publisher == null || !publisher.IsUsable) return;
            lock (_configLock)
            {
                try
                {
                    publisher.Publish(new WatchV1Mutation(kind, route, targetId), BuildWatchDefinitions());
                }
                catch (WatchV1PublishException ex) { WatchV1LogPublishFailure(route, ex); }
                catch (Exception ex) { WatchV1LogPublishFailure(route, ex); }
            }
        }

        private static void WatchV1LogPublishFailure(string route, Exception ex)
        {
            // 低基数可观测日志: 只记录路由与异常类型/受控原因码 (WatchV1PublishException 的
            // message 是固定词表, 如 persist_failed/definitions_invalid), 不携带设备 secret、
            // 策略明文或敏感正文; WatchV1PublishException 本体继续抛给调用方, 不静默吞掉。
            // 60 秒节流避免 fleet 冷启动身份风暴刷爆日志。
            NgWarnThrottled("WATCHV1", "Watch v1 策略发布失败", new string[] {
                "route=" + route,
                "error=" + (ex == null ? "<null>" : ex.GetType().Name),
                "reason=" + (ex is WatchV1PublishException ? ex.Message : ""),
                "usable=" + (_watchPolicyPublisher != null && _watchPolicyPublisher.IsUsable ? "true" : "false") }, 60);
        }

        // ── Task 6 (Watch v1): 认证 Watch/version/full-policy HTTP 接线 ────────────
        // 设计 (spec 6.1/6.3/7): /api/policy/watch、/api/policy/version 与带 watchVersion=1 的
        // /api/policy 完全绕过管理员鉴权, 独立执行设备 HMAC + durable replay admission +
        // identityGeneration fencing + 认证 rebind, rebind 必须先于 Watch 注册 (发布器分配 R 并
        // 持久化绑定后, registry 才能读到 tuple)。v1 命中时响应生命周期完全归 v1 所有: pending 由
        // registry 通过 5 秒超时的异步 writer 写出, 绝不进入下方 legacy 的 QueueUserWorkItem 同步
        // Close 路径。管理员 token/Cookie 既不能替代设备 HMAC, 也不参与 v1 判定。
        // ─────────────────────────────────────────────────────────────────────────

        private static WatchV1HttpService _watchV1HttpService = null;

        /// <summary>Task 14: the full-bundle capability the client reporter claims (spec 9.1).</summary>
        private const string CapabilityPolicyWatchV1Text = "policyWatchV1";

        /// <summary>测试注入点: 仅测试 harness 使用; 生产实例由 WatchV1OpenHttp 创建。</summary>
        internal static void WatchV1SetHttpServiceForTests(WatchV1HttpService service)
        {
            _watchV1HttpService = service;
        }

        /// <summary>
        /// Watch v1 HTTP 服务级的兜底故障记录 (低基数: 仅异常类型与路由无关计数): 请求处理中的
        /// 任何异常都按连接中止收尾, 绝不击穿 listener; 该日志让兜底可见。
        /// </summary>
        internal static void WatchV1NoteHttpFault(Exception ex)
        {
            NgWarnThrottled("WATCHV1", "Watch v1 HTTP 请求处理异常, 已中止连接", new string[] {
                "error=" + (ex == null ? "<null>" : ex.GetType().Name) }, 60);
        }

        /// <summary>
        /// v1 路由判定 (与 ProcessHttpRequest 的 lowercase path 一致)。GET 之外一律不进 v1;
        /// /api/policy 只有在原始 query 携带 watchVersion 时才转 v1, 否则保留 legacy KV 路径。
        /// </summary>
        internal static bool WatchV1IsHttpRoute(string path, string method, string rawQuery)
        {
            if (method != "GET") return false;
            if (path == "/api/policy/watch") return true;
            if (path == "/api/policy/version") return true;
            if (path == "/api/policy")
            {
                return rawQuery != null &&
                    rawQuery.IndexOf("watchVersion", StringComparison.Ordinal) >= 0;
            }
            return false;
        }

        /// <summary>
        /// Task 11 (Watch v1): POST v1 候选路由 (/api/clients/heartbeat、/api/devices/rebind)。
        /// POST 的公共字段走 query, 报告字段走 JSON body, 因此 v1 声明只能从 body 判定:
        /// body 声明 watchVersion=1 时 v1 独占该请求 (含 v1 服务不可用的无签名 503), 未声明者
        /// 保持 legacy 心跳 / 管理员 401 路径完全不变。body 必须由调用方一次性读出传入
        /// (HttpListener 的 body 流不可回卷, legacy 分支复用同一次读取)。返回 true 表示 v1
        /// 已接管, ProcessHttpRequest 必须立即返回。
        /// </summary>
        internal static bool WatchV1TryHandlePostBody(HttpListenerContext context, string path, string method,
            string clientIp, byte[] body)
        {
            if (method != "POST") return false;
            if (path != "/api/clients/heartbeat" && path != "/api/devices/rebind") return false;
            byte[] actual = body == null ? new byte[0] : body;
            string claim = ExtractJsonVal(Encoding.UTF8.GetString(actual), "watchVersion");
            if (!string.Equals(claim == null ? "" : claim.Trim(), "1", StringComparison.Ordinal)) return false;
            WatchV1HttpService service = _watchV1HttpService;
            if (service == null)
            {
                // v1 已声明但 v1 服务不可用 (启动期发布器/凭证库失败): 无签名 503。
                WatchV1WritePlainStatus(context, 503,
                    "{\"watchVersion\":1,\"errorCode\":\"unavailable\",\"retryAfterMs\":1000}");
                return true;
            }
            service.TryHandlePost(context, path, clientIp, actual);
            return true;
        }

        /// <summary>
        /// v1 统一入口: 返回 true 表示 v1 已接管该请求 (包括 pending 的异步生命周期),
        /// ProcessHttpRequest 必须立即返回, 不得再触碰响应。
        /// </summary>
        internal static bool WatchV1TryHandleHttpRequest(HttpListenerContext context,
            string path, string method, string clientIp)
        {
            string rawQuery = null;
            try
            {
                if (context.Request.Url != null) rawQuery = context.Request.Url.Query;
            }
            catch (Exception) { }
            if (!WatchV1IsHttpRoute(path, method, rawQuery)) return false;
            WatchV1HttpService service = _watchV1HttpService;
            if (service == null)
            {
                // v1 路由已命中但 v1 服务不可用 (启动期发布器/凭证库失败): 无签名 503。
                // 绝不把 legacy KV 当作 watchVersion=1 请求的应答返回。
                WatchV1WritePlainStatus(context, 503,
                    "{\"watchVersion\":1,\"errorCode\":\"unavailable\",\"retryAfterMs\":1000}");
                return true;
            }
            return service.TryHandle(context);
        }

        private static void WatchV1WritePlainStatus(HttpListenerContext context, int status, string bodyText)
        {
            try
            {
                byte[] body = Encoding.UTF8.GetBytes(bodyText);
                HttpListenerResponse response = context.Response;
                response.StatusCode = status;
                response.ContentType = "application/json; charset=utf-8";
                response.ContentLength64 = body.Length;
                response.OutputStream.Write(body, 0, body.Length);
                response.Close();
            }
            catch (Exception)
            {
                try { context.Response.Abort(); } catch (Exception) { }
            }
        }

        private static void WatchV1OpenHttp()
        {
            // Task 4 minor deferred item: 观察者故障接入服务端结构化日志 (非阻塞、低基数:
            // 仅故障计数与异常类型), 不留在 Console.Error。
            WatchV1Publisher.ObserverFaultSink = delegate(int count, string reason)
            {
                NgWarn("WATCHV1", "Watch v1 观察者故障", new string[] {
                    "count=" + count.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    "reason=" + reason });
            };
            if (_watchPolicyPublisher == null || !_watchPolicyPublisher.IsUsable)
            {
                _watchV1HttpService = null;
                NgWarn("WATCHV1", "Watch v1 HTTP 端点未就绪: 策略发布器不可用", new string[] { "admission=closed" });
                return;
            }
            try
            {
                // 无 seed: 真实 provisioning 走 Task 14 的管理员路由 POST /api/watch/devices
                // (每设备独立 >= 256 bit secret 带外配发, 绝不进公共安装包)。
                WatchV1CredentialStore store = new WatchV1CredentialStore(DataPath("watch-credentials"),
                    new WatchV1SystemClock(), null);
                // Task 14: the DURABLE re-registration approval ledger (trusted TTL clock basis =
                // max(wall clock, the ledger's persisted time high-water, the device's persisted
                // auth-time high-water)); v1 admission 关闭时它也保持 fail-closed 可观测。
                WatchV1RebindApprovalLedger rebindLedger = new WatchV1RebindApprovalLedger(
                    DataPath("watch-rebind-approvals"), new WatchV1SystemClock(), null,
                    delegate(string deviceId) { return store.AuthHighWaterUnixMs(deviceId); });
                // Final fix wave: the admin-configured restricted endpoint rules (spec 5.1 rule 3),
                // persisted at watch-endpoint-rules in the data tree; unset devices keep the
                // conservative fallback (only a one-time approval expands the binding).
                WatchV1EndpointRuleStore endpointRules = new WatchV1EndpointRuleStore(
                    DataPath("watch-endpoint-rules"), null);
                WatchV1HttpService service = new WatchV1HttpService(_watchPolicyPublisher, store,
                    new WatchV1DefinitionsProvider(BuildWatchDefinitions),
                    new WatchV1SystemClock(), new WatchV1StopwatchClock(),
                    WatchV1HttpResponseWriter.DefaultWriteTimeoutMs, rebindLedger, endpointRules);
                _watchV1HttpService = service;
                if (!endpointRules.IsUsable)
                {
                    NgWarn("WATCHV1", "Watch endpoint 规则持久化状态不可用, 已按保守回退 (全部对端变化走一次性审批)", new string[] {
                        "endpointRules=usable-false" });
                }
                if (!rebindLedger.IsUsable)
                {
                    NgWarn("WATCHV1", "Watch re-registration 审批台账持久化状态不可用, 全部 rebind 已拒绝直至恢复", new string[] {
                        "approvals=usable-false", "admission=fail-closed" });
                }
                // Task 12 (spec 9.2/12): heartbeatV1Enabled 默认关闭 - 生产由
                // NG_HEARTBEAT_V1_ENABLED=1 显式开启 (spec 12 阶段 5, 全 fleet 完整新 bundle 后);
                // NG_HEARTBEAT_V1_INTERVAL_MS 默认 60000, 允许 15000..120000, 越界钳到边界。
                long configuredIntervalMs = ReadHeartbeatV1IntervalMs();
                long storedIntervalMs = service.SetHeartbeatV1IntervalMs(configuredIntervalMs);
                bool heartbeatV1Enabled = ReadHeartbeatV1Enabled();
                if (heartbeatV1Enabled) service.SetHeartbeatV1Enabled(true);
                // Task 14 (Task 12 gate 2): the PER-DEVICE canary batch - heartbeatV1Enabled is
                // per device, the default (empty batch) omits heartbeatIntervalMs for EVERY
                // device; a global switch can never append the field to a pre-Task-12 client.
                ApplyHeartbeatV1Devices(service, ParseHeartbeatV1Devices(ReadHeartbeatV1DevicesFile()));
                string canaryRaw = null;
                try { canaryRaw = Environment.GetEnvironmentVariable("NG_HEARTBEAT_V1_DEVICES"); } catch { }
                if (!string.IsNullOrEmpty(canaryRaw))
                {
                    List<string> envCanary = new List<string>();
                    string[] tokens = canaryRaw.Split(',');
                    for (int i = 0; i < tokens.Length; i++)
                    {
                        if (tokens[i].Trim().Length > 0) envCanary.Add(tokens[i].Trim());
                    }
                    ApplyHeartbeatV1Devices(service, envCanary);
                }
                if (storedIntervalMs != configuredIntervalMs)
                {
                    NgWarn("WATCHV1", "Watch 心跳协商周期配置越界, 已钳到协议边界", new string[] {
                        "configured=" + configuredIntervalMs.ToString(System.Globalization.CultureInfo.InvariantCulture),
                        "clamped=" + storedIntervalMs.ToString(System.Globalization.CultureInfo.InvariantCulture) });
                }
                NgInfo("WATCHV1", "Watch v1 HTTP 端点已就绪", new string[] {
                    "generation=" + _watchPolicyPublisher.Generation.Value,
                    "writeTimeoutMs=5000",
                    "admission=unknown-key-until-provisioning",
                    "heartbeatV1Enabled=" + (heartbeatV1Enabled ? "true" : "false"),
                    "heartbeatV1DeviceCount=" + service.HeartbeatV1DeviceCount.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    "rebindApprovalsUsable=" + (rebindLedger.IsUsable ? "true" : "false") });
            }
            catch (Exception ex)
            {
                _watchV1HttpService = null;
                NgError("WATCHV1", "Watch v1 HTTP 端点初始化失败", ex, new string[] { "admission=closed" });
            }
        }

        /// <summary>
        /// Task 12 (spec 9.2): NG_HEARTBEAT_V1_ENABLED - 默认关闭 (空/任何非 "1"/"true" 值都
        /// 保持关闭, 绝不猜开)。仅在 spec 12 阶段 5 (该批次全 fleet 完整新 bundle) 显式置 1。
        /// </summary>
        private static bool ReadHeartbeatV1Enabled()
        {
            string raw = null;
            try { raw = Environment.GetEnvironmentVariable("NG_HEARTBEAT_V1_ENABLED"); } catch { }
            if (string.IsNullOrEmpty(raw)) return false;
            string value = raw.Trim();
            return value == "1" || string.Equals(value, "true", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Task 12 (spec 9.2): NG_HEARTBEAT_V1_INTERVAL_MS - 默认 60000; 非数字/负数回退默认,
        /// 越界值由 SetHeartbeatV1IntervalMs 钳到 15000/120000 并记录修正。
        /// </summary>
        private static long ReadHeartbeatV1IntervalMs()
        {
            string raw = null;
            try { raw = Environment.GetEnvironmentVariable("NG_HEARTBEAT_V1_INTERVAL_MS"); } catch { }
            long value;
            if (!long.TryParse(raw, out value)) return WatchV1HeartbeatNegotiation.DefaultIntervalMs;
            return value;
        }

        /// <summary>
        /// Task 14 (Task 12 gate 2): NG_HEARTBEAT_V1_DEVICES - the per-device heartbeatV1Enabled
        /// canary batch (comma-separated deviceIds; empty/unset = NO device sees the field).
        /// The batch is also persisted at DataPath("watch-heartbeat-v1.json") so the admin API
        /// can update it without a restart and a restart keeps it.
        /// </summary>
        private static string ReadHeartbeatV1DevicesFile()
        {
            try
            {
                string path = DataPath("watch-heartbeat-v1.json");
                if (!File.Exists(path)) return null;
                return File.ReadAllText(path, Encoding.UTF8);
            }
            catch (Exception) { return null; }
        }

        /// <summary>Hex-decodes the provisioned device secret (>= 32 bytes = 256 bits; never logged).</summary>
        private static byte[] WatchV1HexToBytes(string hex)
        {
            if (string.IsNullOrEmpty(hex) || hex.Length % 2 != 0) return null;
            byte[] bytes = new byte[hex.Length / 2];
            for (int i = 0; i < bytes.Length; i++)
            {
                int high = WatchV1HexDigit(hex[i * 2]);
                int low = WatchV1HexDigit(hex[i * 2 + 1]);
                if (high < 0 || low < 0) return null;
                bytes[i] = (byte)((high << 4) | low);
            }
            return bytes;
        }

        private static int WatchV1HexDigit(char value)
        {
            if (value >= '0' && value <= '9') return value - '0';
            if (value >= 'a' && value <= 'f') return value - 'a' + 10;
            if (value >= 'A' && value <= 'F') return value - 'A' + 10;
            return -1;
        }

        /// <summary>Parses the persisted canary batch: {"deviceIds":["PC-001","PC-002"]}</summary>
        private static List<string> ParseHeartbeatV1Devices(string json)
        {
            List<string> devices = new List<string>();
            if (string.IsNullOrEmpty(json)) return devices;
            int at = 0;
            while (at < json.Length)
            {
                int idStart = json.IndexOf('"', at);
                if (idStart < 0) break;
                int idEnd = json.IndexOf('"', idStart + 1);
                if (idEnd < 0) break;
                string deviceId = json.Substring(idStart + 1, idEnd - idStart - 1);
                if (deviceId.Length > 0 && deviceId.IndexOf('"') < 0) devices.Add(deviceId);
                at = idEnd + 1;
            }
            return devices;
        }

        private static void ApplyHeartbeatV1Devices(WatchV1HttpService service, List<string> devices)
        {
            if (service == null || devices == null) return;
            service.SetHeartbeatV1Devices(devices);
        }

        private static void SaveHeartbeatV1Devices(List<string> devices)
        {
            try
            {
                StringBuilder json = new StringBuilder(128);
                json.Append("{\"deviceIds\":[");
                for (int i = 0; i < devices.Count; i++)
                {
                    if (i > 0) json.Append(',');
                    json.Append('"').Append(JsonEscape(devices[i])).Append('"');
                }
                json.Append("]}");
                WriteFileAtomic(DataPath("watch-heartbeat-v1.json"), json.ToString());
            }
            catch (Exception ex)
            {
                NgWarnEx("WATCHV1", "Watch 心跳 canary 批次持久化失败", ex);
            }
        }

        /// <summary>
        /// Task 14 (spec 10.2): the /api/version.features capability JSON - EXACTLY the three v1
        /// capabilities, declared while the v1 service is open and denied while it is closed.
        /// The route is PUBLIC capability discovery (no fleet data, no device state).
        /// </summary>
        internal static string WatchV1FeaturesJson()
        {
            bool open = _watchV1HttpService != null;
            StringBuilder text = new StringBuilder(160);
            text.Append("{\"success\":true,\"features\":{")
                .Append("\"policyWatchV1\":").Append(open ? "true" : "false")
                .Append(",\"policyVersionV1\":").Append(open ? "true" : "false")
                .Append(",\"effectiveHashSha256\":").Append(open ? "true" : "false")
                .Append("}}");
            return text.ToString();
        }

        /// <summary>
        /// Task 14 (spec 13): the admin-only /api/watch/status ops JSON. Everything here is
        /// READ-ONLY and LOW-CARDINALITY - no deviceId, no username, no secret; device details
        /// stay in the (admin-gated) fleet list. Covers the effective tuple, the Watch
        /// pending/lag counters, publish/replay/heartbeat/approval state and process resources.
        /// </summary>
        internal static string WatchV1StatusJson()
        {
            StringBuilder sb = new StringBuilder(1024);
            // Task 15 pre-check found this emitted {"success":true"effective":... - an
            // INVALID JSON document (missing comma) no client could parse since 064874d.
            sb.Append("{\"success\":true,");

            // The global DEFAULT policy's effective tuple: the current publish generation and
            // the SHA-256 recomputed from the live default flat (read-only; never served as a
            // device snapshot).
            sb.Append("\"effective\":{");
            WatchV1HttpService service = _watchV1HttpService;
            if (service == null || _watchPolicyPublisher == null || !_watchPolicyPublisher.IsUsable)
            {
                sb.Append("\"policyId\":\"pol-default-01\",\"effectiveRev\":0,\"effectiveHash\":\"\"");
            }
            else
            {
                long generation = _watchPolicyPublisher.Generation.Value;
                string effectiveHash = "";
                try
                {
                    WatchV1Definitions defs = BuildWatchDefinitions();
                    EffectivePolicyV1Snapshot snapshot = EffectivePolicyV1Projector.Project(
                        "pol-default-01", generation, defs.GlobalFlat, _policyRev,
                        string.IsNullOrEmpty(_policyHash) ? "" : _policyHash,
                        new WatchV1IdentityBinding("pol-default-01", "", "", 0, 0, 0));
                    effectiveHash = snapshot.EffectiveHash;
                }
                catch (Exception ex)
                {
                    NgWarnThrottled("WATCHV1", "Watch 状态视图默认策略投影失败", new string[] {
                        "error=" + (ex == null ? "<null>" : ex.GetType().Name) }, 300);
                }
                sb.Append("\"policyId\":\"pol-default-01\",\"effectiveRev\":")
                    .Append(generation.ToString(System.Globalization.CultureInfo.InvariantCulture))
                    .Append(",\"effectiveHash\":").Append(JsonQuote(effectiveHash));
            }
            sb.Append("}");

            // Watch registry counters (all low-cardinality).
            sb.Append(",\"watch\":{");
            if (service == null)
            {
                sb.Append("\"v1Open\":false,\"pendingDevices\":0,\"pendingOldestAgeMs\":0");
            }
            else
            {
                WatchV1RegistryMetrics metrics = service.Registry.Metrics();
                sb.Append("\"v1Open\":true")
                    .Append(",\"heartbeatV1Enabled\":").Append(service.HeartbeatV1Enabled ? "true" : "false")
                    .Append(",\"heartbeatV1IntervalMs\":").Append(service.HeartbeatV1IntervalMs.ToString(System.Globalization.CultureInfo.InvariantCulture))
                    .Append(",\"heartbeatV1DeviceCount\":").Append(service.HeartbeatV1DeviceCount.ToString(System.Globalization.CultureInfo.InvariantCulture))
                    .Append(",\"pendingDevices\":").Append(metrics.PendingDevices)
                    // Final fix wave (spec 13): the age of the OLDEST parked pending - a pending
                    // leak becomes visible WITHOUT any device detail (0 when no pending at all).
                    .Append(",\"pendingOldestAgeMs\":").Append(metrics.PendingOldestAgeMs.ToString(System.Globalization.CultureInfo.InvariantCulture))
                    .Append(",\"inFlightWrites\":").Append(metrics.InFlightWrites)
                    .Append(",\"registered\":").Append(metrics.Registered)
                    .Append(",\"immediateChanged\":").Append(metrics.ImmediateChanged)
                    .Append(",\"updateCompletions\":").Append(metrics.UpdateCompletions)
                    .Append(",\"timeoutCompletions\":").Append(metrics.TimeoutCompletions)
                    .Append(",\"replacedCompletions\":").Append(metrics.ReplacedCompletions)
                    .Append(",\"identityReplacedCompletions\":").Append(metrics.IdentityReplacedCompletions)
                    .Append(",\"cancelCompletions\":").Append(metrics.CancelCompletions)
                    .Append(",\"writeFailures\":").Append(metrics.WriteFailures)
                    .Append(",\"forceClosedWrites\":").Append(metrics.ForceClosedWrites)
                    .Append(",\"abnormalReplacements\":").Append(metrics.AbnormalReplacements)
                    .Append(",\"schedulerLagLastMs\":").Append(metrics.SchedulerLagLastMs)
                    .Append(",\"schedulerLagMaxMs\":").Append(metrics.SchedulerLagMaxMs);
            }
            sb.Append("}");

            // Publish / replay / heartbeat state.
            sb.Append(",\"publish\":{");
            if (_watchPolicyPublisher == null)
            {
                sb.Append("\"generation\":0,\"observerFaults\":0");
            }
            else
            {
                sb.Append("\"generation\":").Append(_watchPolicyPublisher.Generation.Value.ToString(System.Globalization.CultureInfo.InvariantCulture))
                    .Append(",\"observerFaults\":").Append(_watchPolicyPublisher.ObserverFaults);
            }
            sb.Append("}");

            bool admissionUsable = _watchV1HttpService != null;   // a null service means v1 was never opened
            sb.Append(",\"replay\":{")
                .Append("\"admissionUsable\":").Append(admissionUsable ? "true" : "false")
                .Append("}");

            sb.Append(",\"heartbeat\":{");
            if (service == null)
            {
                sb.Append("\"reportsAccepted\":0,\"appliedUpdates\":0,\"reportsFenced\":0,\"intervalCorrections\":0");
            }
            else
            {
                WatchV1HeartbeatCounters counters = service.HeartbeatCounters();
                sb.Append("\"reportsAccepted\":").Append(counters.ReportsAccepted)
                    .Append(",\"appliedUpdates\":").Append(counters.AppliedUpdates)
                    .Append(",\"reportsFenced\":").Append(counters.ReportsFenced)
                    .Append(",\"intervalCorrections\":").Append(service.HeartbeatIntervalCorrections());
            }
            sb.Append("}");

            // The v1 fleet counters: ONLY counts, never ids. A partial bundle (a v1-capable
            // Service with old Guard/Overlay) never claims single cache - watchBundles counts
            // only devices whose ACCEPTED authenticated report claims policyWatchV1.
            int v1Reported = 0, watchBundles = 0, identityPending = 0, notConverged = 0;
            if (service != null)
            {
                IList<string> reported = service.ReportedDeviceIds();
                for (int i = 0; i < reported.Count; i++)
                {
                    WatchV1HeartbeatDiagnostic diag = service.HeartbeatDiagnostics(reported[i]);
                    if (diag == null) continue;
                    v1Reported++;
                    if (diag.AgentCapabilities != null
                        && diag.AgentCapabilities.IndexOf(CapabilityPolicyWatchV1Text, StringComparison.Ordinal) >= 0)
                    {
                        watchBundles++;
                    }
                    if (string.Equals(diag.LastIdentityState, "identity-pending", StringComparison.Ordinal)) identityPending++;
                    if (!diag.Converged) notConverged++;
                }
            }
            sb.Append(",\"fleet\":{")
                .Append("\"v1ReportedDevices\":").Append(v1Reported)
                .Append(",\"watchBundles\":").Append(watchBundles)
                .Append(",\"identityPendingDevices\":").Append(identityPending)
                .Append(",\"notConvergedDevices\":").Append(notConverged)
                .Append("}");

            // The durable re-registration approvals.
            sb.Append(",\"approvals\":{");
            if (service == null || service.RebindApprovals == null)
            {
                sb.Append("\"usable\":false,\"issued\":0,\"consumed\":0,\"activeCount\":0,\"refusals\":0,"
                    + "\"capRejections\":0,\"mutationReleases\":0,\"commitMisses\":0");
            }
            else
            {
                WatchV1RebindApprovalLedger ledger = service.RebindApprovals;
                sb.Append("\"usable\":").Append(ledger.IsUsable ? "true" : "false")
                    .Append(",\"issued\":").Append(ledger.IssuedCount)
                    .Append(",\"consumed\":").Append(ledger.ConsumedCount)
                    .Append(",\"activeCount\":").Append(ledger.ActiveCount)
                    .Append(",\"refusals\":").Append(ledger.Refusals)
                    .Append(",\"capRejections\":").Append(ledger.CapRejections)
                    .Append(",\"mutationReleases\":").Append(ledger.MutationReleases)
                    .Append(",\"commitMisses\":").Append(ledger.CommitMisses);
            }
            sb.Append("}");

            // Process resources (low-cardinality scalars; LimitNOFILE etc. stays Task 15's
            // on-site evidence - this never substitutes a capacity measurement).
            int workerThreads, completionPorts;
            ThreadPool.GetAvailableThreads(out workerThreads, out completionPorts);
            int threadCount = 0;
            long workingSet = 0;
            try
            {
                using (Process self = Process.GetCurrentProcess())
                {
                    threadCount = self.Threads.Count;
                    workingSet = self.WorkingSet64;
                }
            }
            catch { }
            sb.Append(",\"resources\":{")
                .Append("\"threads\":").Append(threadCount.ToString(System.Globalization.CultureInfo.InvariantCulture))
                .Append(",\"threadPoolAvailable\":").Append(workerThreads.ToString(System.Globalization.CultureInfo.InvariantCulture))
                .Append(",\"workingSetBytes\":").Append(workingSet.ToString(System.Globalization.CultureInfo.InvariantCulture))
                .Append(",\"gcCollections\":").Append(
                    (GC.CollectionCount(0) + GC.CollectionCount(1) + GC.CollectionCount(2)).ToString(System.Globalization.CultureInfo.InvariantCulture))
                .Append("}");
            sb.Append("}");
            return sb.ToString();
        }

        private static string JsonQuote(string value)
        {
            return "\"" + JsonEscape(value) + "\"";
        }

        // ---------- v2.7 稳健 JSON 提取器 ----------
        // 策略原件在文本投影/回显前的严格语法闸门：只接受一个完整 JSON object，
        // 不允许空 body、标量/数组顶层或尾随垃圾。递归深度限 128，防止恶意嵌套耗栈。
        private static bool IsValidJsonObject(string json)
        {
            if (string.IsNullOrEmpty(json)) return false;
            int pos = 0;
            SkipJsonWhitespace(json, ref pos);
            if (pos >= json.Length || json[pos] != '{') return false;
            if (!SkipJsonValue(json, ref pos, 0)) return false;
            SkipJsonWhitespace(json, ref pos);
            return pos == json.Length;
        }

        // 审计上报只接受一个事件对象，或“每个元素均为事件对象”的完整数组。
        // 不接受标量、混合数组、残缺对象或尾随垃圾，避免污染查询响应。
        private static bool IsValidJsonArrayOrObject(string json)
        {
            if (string.IsNullOrEmpty(json)) return false;
            int pos = 0;
            SkipJsonWhitespace(json, ref pos);
            if (pos >= json.Length) return false;
            if (json[pos] == '{') return IsValidJsonObject(json);
            if (json[pos] != '[') return false;
            pos++;
            SkipJsonWhitespace(json, ref pos);
            if (pos < json.Length && json[pos] == ']')
            {
                pos++;
                SkipJsonWhitespace(json, ref pos);
                return pos == json.Length;
            }
            while (pos < json.Length)
            {
                if (json[pos] != '{') return false;
                if (!SkipJsonValue(json, ref pos, 0)) return false;
                SkipJsonWhitespace(json, ref pos);
                if (pos >= json.Length) return false;
                if (json[pos] == ']')
                {
                    pos++;
                    SkipJsonWhitespace(json, ref pos);
                    return pos == json.Length;
                }
                if (json[pos] != ',') return false;
                pos++;
                SkipJsonWhitespace(json, ref pos);
            }
            return false;
        }

        private static void SkipJsonWhitespace(string json, ref int pos)
        {
            while (pos < json.Length)
            {
                char c = json[pos];
                if (c != ' ' && c != '\t' && c != '\r' && c != '\n') break;
                pos++;
            }
        }

        private static bool SkipJsonString(string json, ref int pos)
        {
            if (pos >= json.Length || json[pos] != '"') return false;
            pos++;
            while (pos < json.Length)
            {
                char c = json[pos++];
                if (c == '"') return true;
                if (c < ' ') return false;
                if (c != '\\') continue;
                if (pos >= json.Length) return false;
                char esc = json[pos++];
                if (esc == 'u')
                {
                    if (pos + 4 > json.Length) return false;
                    for (int i = 0; i < 4; i++)
                    {
                        char h = json[pos + i];
                        if (!((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') ||
                              (h >= 'A' && h <= 'F'))) return false;
                    }
                    pos += 4;
                }
                else if ("\"\\/bfnrt".IndexOf(esc) < 0) return false;
            }
            return false;
        }

        private static bool SkipJsonNumber(string json, ref int pos)
        {
            if (pos < json.Length && json[pos] == '-') pos++;
            if (pos >= json.Length) return false;
            if (json[pos] == '0')
            {
                pos++;
                if (pos < json.Length && json[pos] >= '0' && json[pos] <= '9') return false;
            }
            else
            {
                if (json[pos] < '1' || json[pos] > '9') return false;
                while (pos < json.Length && json[pos] >= '0' && json[pos] <= '9') pos++;
            }
            if (pos < json.Length && json[pos] == '.')
            {
                pos++;
                if (pos >= json.Length || json[pos] < '0' || json[pos] > '9') return false;
                while (pos < json.Length && json[pos] >= '0' && json[pos] <= '9') pos++;
            }
            if (pos < json.Length && (json[pos] == 'e' || json[pos] == 'E'))
            {
                pos++;
                if (pos < json.Length && (json[pos] == '+' || json[pos] == '-')) pos++;
                if (pos >= json.Length || json[pos] < '0' || json[pos] > '9') return false;
                while (pos < json.Length && json[pos] >= '0' && json[pos] <= '9') pos++;
            }
            return true;
        }

        private static bool SkipJsonValue(string json, ref int pos, int depth)
        {
            SkipJsonWhitespace(json, ref pos);
            if (pos >= json.Length || depth > 128) return false;
            char c = json[pos];
            if (c == '"') return SkipJsonString(json, ref pos);
            if (c == '-' || (c >= '0' && c <= '9')) return SkipJsonNumber(json, ref pos);
            if (c == 't')
            {
                if (pos + 4 > json.Length || string.CompareOrdinal(json, pos, "true", 0, 4) != 0) return false;
                pos += 4;
                return true;
            }
            if (c == 'f')
            {
                if (pos + 5 > json.Length || string.CompareOrdinal(json, pos, "false", 0, 5) != 0) return false;
                pos += 5;
                return true;
            }
            if (c == 'n')
            {
                if (pos + 4 > json.Length || string.CompareOrdinal(json, pos, "null", 0, 4) != 0) return false;
                pos += 4;
                return true;
            }
            if (c == '{')
            {
                pos++;
                SkipJsonWhitespace(json, ref pos);
                if (pos < json.Length && json[pos] == '}') { pos++; return true; }
                while (pos < json.Length)
                {
                    if (!SkipJsonString(json, ref pos)) return false;
                    SkipJsonWhitespace(json, ref pos);
                    if (pos >= json.Length || json[pos] != ':') return false;
                    pos++;
                    if (!SkipJsonValue(json, ref pos, depth + 1)) return false;
                    SkipJsonWhitespace(json, ref pos);
                    if (pos >= json.Length) return false;
                    if (json[pos] == '}') { pos++; return true; }
                    if (json[pos] != ',') return false;
                    pos++;
                    SkipJsonWhitespace(json, ref pos);
                }
                return false;
            }
            if (c == '[')
            {
                pos++;
                SkipJsonWhitespace(json, ref pos);
                if (pos < json.Length && json[pos] == ']') { pos++; return true; }
                while (pos < json.Length)
                {
                    if (!SkipJsonValue(json, ref pos, depth + 1)) return false;
                    SkipJsonWhitespace(json, ref pos);
                    if (pos >= json.Length) return false;
                    if (json[pos] == ']') { pos++; return true; }
                    if (json[pos] != ',') return false;
                    pos++;
                }
                return false;
            }
            return false;
        }

        // 定位 "key": 之后值的起点 (容忍空白/换行), 供字符串/数字/布尔提取共用
        private static int FindJsonValueStart(string json, string key)
        {
            if (string.IsNullOrEmpty(json) || string.IsNullOrEmpty(key)) return -1;
            string needle = "\"" + key + "\"";
            int searchFrom = 0;
            while (true)
            {
                int idx = json.IndexOf(needle, searchFrom, StringComparison.Ordinal);
                if (idx < 0) return -1;
                int cursor = idx + needle.Length;
                while (cursor < json.Length && (json[cursor] == ' ' || json[cursor] == '\t' || json[cursor] == '\r' || json[cursor] == '\n')) cursor++;
                if (cursor >= json.Length || json[cursor] != ':')
                {
                    searchFrom = idx + 1;
                    continue;
                }
                cursor++;
                while (cursor < json.Length && (json[cursor] == ' ' || json[cursor] == '\t' || json[cursor] == '\r' || json[cursor] == '\n')) cursor++;
                if (cursor >= json.Length) return -1;
                return cursor;
            }
        }

        // 字符串值提取: 完整支持 \" \\ \n \t \uXXXX 转义
        private static string ExtractJsonString(string json, string key)
        {
            try
            {
                int start = FindJsonValueStart(json, key);
                if (start < 0 || json[start] != '"') return "";
                StringBuilder sb = new StringBuilder();
                int i = start + 1;
                while (i < json.Length)
                {
                    char c = json[i];
                    if (c == '\\')
                    {
                        if (i + 1 >= json.Length) break;
                        char n = json[i + 1];
                        if (n == 'n') sb.Append('\n');
                        else if (n == 'r') sb.Append('\r');
                        else if (n == 't') sb.Append('\t');
                        else if (n == 'u' && i + 5 < json.Length)
                        {
                            int code;
                            if (int.TryParse(json.Substring(i + 2, 4), System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out code))
                            {
                                sb.Append((char)code);
                                i += 6;
                                continue;
                            }
                            else sb.Append(n);
                        }
                        else sb.Append(n);
                        i += 2;
                        continue;
                    }
                    if (c == '"') break;
                    sb.Append(c);
                    i++;
                }
                return sb.ToString();
            }
            catch { return ""; }
        }

        // 数字值提取: 修复旧版只匹配 "key":"123" 带引号形态导致数字字段永远默认的缺陷
        private static double ExtractJsonNumber(string json, string key)
        {
            try
            {
                int start = FindJsonValueStart(json, key);
                if (start < 0) return double.NaN;
                if (json[start] == '"')
                {
                    string sv = ExtractJsonString(json, key);
                    double dv;
                    if (double.TryParse(sv, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out dv)) return dv;
                    return double.NaN;
                }
                int end = start;
                while (end < json.Length && "-+.eE0123456789".IndexOf(json[end]) >= 0) end++;
                string numText = json.Substring(start, end - start);
                double val;
                if (double.TryParse(numText, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out val)) return val;
                return double.NaN;
            }
            catch { return double.NaN; }
        }

        private static bool ExtractJsonBool(string json, string key)
        {
            try
            {
                int start = FindJsonValueStart(json, key);
                if (start < 0) return false;
                if (json[start] == '"')
                {
                    string sv = ExtractJsonString(json, key).ToLowerInvariant();
                    return sv == "true" || sv == "1" || sv == "on";
                }
                int remain = json.Length - start;
                if (remain >= 4)
                {
                    return string.Compare(json, start, "true", 0, 4, StringComparison.OrdinalIgnoreCase) == 0;
                }
                return false;
            }
            catch { return false; }
        }

        private static bool HasJsonField(string json, string key)
        {
            return FindJsonValueStart(json, key) >= 0;
        }

        // 兼容旧调用点 (心跳字段解析), 委托到稳健字符串提取器
        private static string ExtractJsonVal(string json, string key)
        {
            // v2.26: 旧实现直接复用 ExtractJsonString, 只能取到带引号的字符串。
            //        结果 BuildPolicyKvText 里 opacity/fontSize/spacing/angle/
            //        adaptiveColor/badge 数值全部丢失 -> 客户端重启后回默认值。
            //        这里补上数字/布尔/裸值的提取。
            try
            {
                int start = FindJsonValueStart(json, key);
                if (start < 0 || start >= json.Length) return "";
                if (json[start] == (char)34) return ExtractJsonString(json, key);
                int end = start;
                while (end < json.Length && json[end] != ',' && json[end] != '}' &&
                       json[end] != '\r' && json[end] != '\n' && json[end] != ' ' && json[end] != '\t')
                    end++;
                return json.Substring(start, end - start).Trim();
            }
            catch { return ""; }
        }

        #endregion

        #region Audit Event Store (截图/防篡改审计事件聚合)

        // FIX C1 (SRV-04): 审计存储改造 —— 每日文件 + 内存环形缓冲 + 单后台写线程。
        //   旧实现：请求线程直接 File.AppendAllText（每批一次 open/flush）+ 每批写控制台；
        //   读接口在全局锁下 File.ReadAllLines 整个 5MB；事件风暴时会把服务端线程池/磁盘拖死。
        //   现在：写请求只入内存队列（≤50000 行，满则丢最旧并计数），唯一写线程每 200ms（或 ≥64KB）
        //   批量追加到 watermark_audit_yyyyMMdd.jsonl；读接口只读内存环形缓冲、不碰磁盘。
        private const string AuditFilePrefix = "watermark_audit";
        private const int AuditRecentMax = 20000;   // 审计事件内存环形缓冲上限
        private const int ShotRecentMax = 5000;     // shot_archived 环形缓冲上限
        private const int AuditWriteQueueMax = 50000;
        private static readonly Queue<string> _auditRecent = new Queue<string>();
        private static readonly Queue<string> _shotRecent = new Queue<string>();
        private static readonly Queue<string> _auditWriteQueue = new Queue<string>();
        private static readonly object _auditMemLock = new object();
        private static readonly object _auditWriteLock = new object();
        private static long _shotEventCount = 0;
        private static long _shotTotalBytes = 0;
        private static long _auditWrittenEvents = 0;
        private static int _auditDroppedEvents = 0;
        private static DateTime _auditLastLogUtc = DateTime.MinValue;
        private static string _auditStreamDay = "";
        private static FileStream _auditStream = null;

        private static string AuditFilePath()
        {
            // v2.29: 锚定数据根目录绝对路径, 不随进程当前工作目录漂移
            return DataPath(AuditFilePrefix + "_" + DateTime.Now.ToString("yyyyMMdd") + ".jsonl");
        }

        // 启动预热：尽力从当天文件尾部读最多 5MB 灌入内存环形缓冲（失败忽略），随后拉起写线程
        private static void InitAuditStore()
        {
            try
            {
                string path = AuditFilePath();
                if (File.Exists(path))
                {
                    long len = new FileInfo(path).Length;
                    long start = len > 5L * 1024 * 1024 ? len - 5L * 1024 * 1024 : 0;
                    using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    {
                        fs.Seek(start, SeekOrigin.Begin);
                        byte[] buf = new byte[fs.Length - start];
                        int read = 0;
                        while (read < buf.Length)
                        {
                            int n = fs.Read(buf, read, buf.Length - read);
                            if (n <= 0) break;
                            read += n;
                        }
                        string text = Encoding.UTF8.GetString(buf, 0, read);
                        if (start > 0)
                        {
                            int nl = text.IndexOf('\n');
                            if (nl >= 0) text = text.Substring(nl + 1); // 丢弃首行残余
                        }
                        string[] lines = text.Replace("\r", "").Split('\n');
                        int added = 0;
                        for (int i = 0; i < lines.Length; i++)
                        {
                            string t = lines[i].Trim();
                            if (t.Length < 5 || t[0] != '{') continue;
                            RememberAuditLine(t);
                            added++;
                        }
                        NgInfo("AUDIT", "审计内存缓冲已预热", new string[] { "lines=" + added, "file=" + Path.GetFileName(path) });
                    }
                }
            }
            catch (Exception ex) { NgWarnEx("AUDIT", "审计内存缓冲预热失败", ex); }
            try
            {
                Thread writer = new Thread(new ThreadStart(AuditWriterLoop));
                writer.IsBackground = true;
                try { writer.Priority = ThreadPriority.BelowNormal; } catch { } // FIX-B §3: Mono/Linux 兼容
                writer.Start();
            }
            catch (Exception ex2) { NgError("AUDIT", "审计后台写线程启动失败", ex2); }
        }

        // 更新内存环形缓冲（实时写入与启动预热共用）
        private static void RememberAuditLine(string line)
        {
            if (string.IsNullOrEmpty(line)) return;
            bool isShot = line.IndexOf("\"type\":\"shot_archived\"", StringComparison.Ordinal) >= 0;
            long shotBytes = isShot ? ExtractJsonLong(line, "\"shotBytes\":") : 0;
            lock (_auditMemLock)
            {
                _auditRecent.Enqueue(line);
                while (_auditRecent.Count > AuditRecentMax) _auditRecent.Dequeue();
                if (isShot)
                {
                    _shotRecent.Enqueue(line);
                    while (_shotRecent.Count > ShotRecentMax) _shotRecent.Dequeue();
                    _shotEventCount++;
                    _shotTotalBytes += shotBytes;
                }
            }
        }

        // 写请求只入队（不落盘、不输出控制台），由后台线程批量写
        private static void EnqueueAuditWrite(string line)
        {
            if (string.IsNullOrEmpty(line)) return;
            lock (_auditWriteLock)
            {
                if (_auditWriteQueue.Count >= AuditWriteQueueMax)
                {
                    _auditWriteQueue.Dequeue();
                    _auditDroppedEvents++;
                }
                _auditWriteQueue.Enqueue(line);
            }
        }

        // 唯一后台写线程：每 200ms 或 ≥64KB 批量追加到当天文件；控制台日志聚合为每分钟一行
        private static void AuditWriterLoop()
        {
            while (true)
            {
                int n = 0;
                try { n = FlushAuditBatch(); }
                catch { n = 0; }
                try { AuditLogTick(); } catch { }
                if (n <= 0) Thread.Sleep(200);
                else if (n >= 2000) Thread.Sleep(10);
            }
        }

        private static int FlushAuditBatch()
        {
            // 跨天时先关旧文件再开新文件
            if (_auditStream != null && _auditStreamDay != AuditFilePath())
            {
                try { _auditStream.Flush(); _auditStream.Close(); } catch { }
                _auditStream = null;
                _auditStreamDay = "";
            }
            List<string> batch = new List<string>();
            lock (_auditWriteLock)
            {
                if (_auditWriteQueue.Count == 0) return 0;
                int chars = 0;
                while (_auditWriteQueue.Count > 0 && batch.Count < 2000)
                {
                    string peek = _auditWriteQueue.Peek();
                    if (batch.Count > 0 && chars + peek.Length + 1 > 64 * 1024) break;
                    _auditWriteQueue.Dequeue();
                    batch.Add(peek);
                    chars += peek.Length + 1;
                }
            }
            if (batch.Count == 0) return 0;
            StringBuilder sb = new StringBuilder(batch.Count * 256);
            for (int i = 0; i < batch.Count; i++)
            {
                sb.Append(batch[i]);
                sb.Append("\n");
            }
            byte[] data = Encoding.UTF8.GetBytes(sb.ToString());
            try
            {
                string path = AuditFilePath();
                if (_auditStream == null || _auditStreamDay != path)
                {
                    if (_auditStream != null) { try { _auditStream.Flush(); _auditStream.Close(); } catch { } }
                    _auditStream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                    _auditStreamDay = path;
                }
                _auditStream.Write(data, 0, data.Length);
                _auditStream.Flush();
                _auditWrittenEvents += batch.Count;
            }
            catch
            {
                // 写失败：把本批放回队尾，由下一轮重试（队列已满则计入丢弃，避免死循环）
                lock (_auditWriteLock)
                {
                    if (_auditWriteQueue.Count + batch.Count <= AuditWriteQueueMax)
                    {
                        for (int i = 0; i < batch.Count; i++) _auditWriteQueue.Enqueue(batch[i]);
                    }
                    else _auditDroppedEvents += batch.Count;
                }
                return 0;
            }
            return batch.Count;
        }

        // FIX C1: 控制台输出聚合 —— 每分钟最多一行，不再每次审计上报都写控制台
        private static void AuditLogTick()
        {
            if ((DateTime.UtcNow - _auditLastLogUtc).TotalSeconds < 60) return;
            long written = _auditWrittenEvents;
            long queue;
            int dropped;
            lock (_auditWriteLock)
            {
                dropped = _auditDroppedEvents;
                _auditDroppedEvents = 0;
                queue = _auditWriteQueue.Count;
            }
            _auditLastLogUtc = DateTime.UtcNow;
            if (written > 0 || dropped > 0 || queue > 0)
                NgDebug("AUDIT", "审计写入统计", new string[] { "written=" + written, "dropped=" + dropped, "queue=" + queue });
        }

        // ══════════════════════════════════════════════════════════════
        // v2.22 存证"一键解密": 服务端发起取件 -> 客户端(服务)回传密文 ->
        //   服务端用同一把烘焙密钥解密 -> 控制台直接下载 PNG。
        //   走客户端出站通道, 无需给 5000 台客户端开任何入站端口/防火墙规则。
        // ══════════════════════════════════════════════════════════════
        private class FetchTask
        {
            public string Path;
            public DateTime Created;
            public string RequestedBy;
            public bool UploadInProgress;
            public bool Consumed;
        }
        private static readonly Dictionary<string, FetchTask> _pendingFetch =
            new Dictionary<string, FetchTask>(StringComparer.OrdinalIgnoreCase);
        private static readonly object _fetchLock = new object();
        private static readonly Semaphore _forensicUploadGate = new Semaphore(2, 2);
        private static readonly string EvidenceDir = "evidence";
        private static readonly object _evidencePermissionLock = new object();
        private static readonly object _evidenceSaveLock = new object();
        private static bool _evidencePermissionsApplied = false;
        private static bool _evidencePermissionWarned = false;

        [System.Runtime.InteropServices.DllImport("libc", EntryPoint = "chmod", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Ansi)]
        private static extern int ChmodUnix(string path, uint mode);

        private static string EvidencePath()
        {
            string d = DataPath(EvidenceDir);
            if (!Directory.Exists(d)) Directory.CreateDirectory(d);
            if (!EnsureEvidencePermissions(d))
                throw new UnauthorizedAccessException("Screenshot evidence directory could not be restricted to administrators");
            return d;
        }

        private static bool EnsureEvidencePermissions(string dir)
        {
            lock (_evidencePermissionLock)
            {
                if (_evidencePermissionsApplied) return true;
                try
                {
                    if (Environment.OSVersion.Platform == PlatformID.Win32NT)
                    {
                        System.Security.Principal.SecurityIdentifier sidSystem =
                            new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null);
                        System.Security.Principal.SecurityIdentifier sidAdmins =
                            new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null);
                        System.Security.AccessControl.InheritanceFlags inherit =
                            System.Security.AccessControl.InheritanceFlags.ContainerInherit |
                            System.Security.AccessControl.InheritanceFlags.ObjectInherit;

                        // v2.29: DirectoryInfo.GetAccessControl() 实例方法在 .NET 3.5 与 .NET 8
                        // 双端可用 (静态 Directory.GetAccessControl 仅 .NET Framework 提供)
                        System.Security.AccessControl.DirectorySecurity directorySecurity = new System.IO.DirectoryInfo(dir).GetAccessControl();
                        directorySecurity.SetAccessRuleProtection(true, false);
                        ClearEvidenceRules(directorySecurity);
                        directorySecurity.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                            sidSystem, System.Security.AccessControl.FileSystemRights.FullControl, inherit,
                            System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
                        directorySecurity.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                            sidAdmins, System.Security.AccessControl.FileSystemRights.FullControl, inherit,
                            System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
                        directorySecurity.SetOwner(sidAdmins);
                        new System.IO.DirectoryInfo(dir).SetAccessControl(directorySecurity);

                        string[] existing = Directory.GetFiles(dir);
                        for (int i = 0; i < existing.Length; i++)
                        {
                            System.Security.AccessControl.FileSecurity fileSecurity = new System.IO.FileInfo(existing[i]).GetAccessControl();
                            fileSecurity.SetAccessRuleProtection(true, false);
                            ClearEvidenceRules(fileSecurity);
                            fileSecurity.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                                sidSystem, System.Security.AccessControl.FileSystemRights.FullControl,
                                System.Security.AccessControl.AccessControlType.Allow));
                            fileSecurity.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                                sidAdmins, System.Security.AccessControl.FileSystemRights.FullControl,
                                System.Security.AccessControl.AccessControlType.Allow));
                            fileSecurity.SetOwner(sidAdmins);
                            new System.IO.FileInfo(existing[i]).SetAccessControl(fileSecurity);
                            if (existing[i].EndsWith(".tmp", StringComparison.OrdinalIgnoreCase))
                            {
                                try { File.Delete(existing[i]); } catch { }
                            }
                        }
                    }
                    else if (Environment.OSVersion.Platform == PlatformID.Unix ||
                             Environment.OSVersion.Platform == PlatformID.MacOSX)
                    {
                        // Evidence is plaintext after server-side decryption. Keep the directory
                        // private and also tighten any files already present from older runs.
                        if (ChmodUnix(dir, 448U) != 0) // 0700
                            throw new IOException("chmod evidence directory failed, errno=" + System.Runtime.InteropServices.Marshal.GetLastWin32Error());
                        string[] existing = Directory.GetFiles(dir);
                        for (int i = 0; i < existing.Length; i++)
                        {
                            if (existing[i].EndsWith(".tmp", StringComparison.OrdinalIgnoreCase))
                            {
                                // On Unix the private directory controls deletion, so remove
                                // crash leftovers even if an older service account owned them.
                                try { File.Delete(existing[i]); continue; } catch { }
                            }
                            if (ChmodUnix(existing[i], 384U) != 0) // 0600
                                throw new IOException("chmod evidence file failed, errno=" + System.Runtime.InteropServices.Marshal.GetLastWin32Error());
                            if (existing[i].EndsWith(".tmp", StringComparison.OrdinalIgnoreCase))
                            {
                                try { File.Delete(existing[i]); } catch { }
                            }
                        }
                    }
                    else
                    {
                        throw new PlatformNotSupportedException("Unsupported evidence filesystem platform");
                    }

                    _evidencePermissionsApplied = true;
                    NgInfo("EVIDENCE", "截图原图目录已限制为系统/管理员可访问", new string[] { "path=" + dir });
                    return true;
                }
                catch (Exception ex)
                {
                    if (!_evidencePermissionWarned)
                    {
                        _evidencePermissionWarned = true;
                        NgError("EVIDENCE", "无法限制截图原图目录权限，已拒绝读写存证", ex, new string[] { "path=" + dir });
                    }
                    return false;
                }
            }
        }

        private static void ClearEvidenceRules(System.Security.AccessControl.DirectorySecurity security)
        {
            System.Collections.Generic.List<System.Security.AccessControl.FileSystemAccessRule> old =
                new System.Collections.Generic.List<System.Security.AccessControl.FileSystemAccessRule>();
            foreach (System.Security.AccessControl.FileSystemAccessRule rule in
                     security.GetAccessRules(true, false, typeof(System.Security.Principal.SecurityIdentifier))) old.Add(rule);
            foreach (System.Security.AccessControl.FileSystemAccessRule rule in old) security.RemoveAccessRule(rule);
        }

        private static void ClearEvidenceRules(System.Security.AccessControl.FileSecurity security)
        {
            System.Collections.Generic.List<System.Security.AccessControl.FileSystemAccessRule> old =
                new System.Collections.Generic.List<System.Security.AccessControl.FileSystemAccessRule>();
            foreach (System.Security.AccessControl.FileSystemAccessRule rule in
                     security.GetAccessRules(true, false, typeof(System.Security.Principal.SecurityIdentifier))) old.Add(rule);
            foreach (System.Security.AccessControl.FileSystemAccessRule rule in old) security.RemoveAccessRule(rule);
        }

        /// <summary>
        /// Commit a decrypted PNG atomically. A retry is idempotent only when the complete
        /// existing file matches; a retry refreshes its retention timestamp. A truncated or
        /// conflicting file must never be indexed.
        /// </summary>
        private static bool WriteEvidencePngAtomically(string target, byte[] png, out string error)
        {
            error = "";
            string temp = target + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                if (File.Exists(target))
                {
                    if (EvidenceFileMatches(target, png)) { File.SetLastWriteTimeUtc(target, DateTime.UtcNow); return true; }
                    error = "evidence id already exists with different or incomplete content";
                    return false;
                }

                using (FileStream fs = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.Write(png, 0, png.Length);
                    fs.Flush();
                }

                lock (_evidenceSaveLock)
                {
                    if (File.Exists(target))
                    {
                        if (EvidenceFileMatches(target, png)) { File.SetLastWriteTimeUtc(target, DateTime.UtcNow); return true; }
                        error = "evidence id already exists with different or incomplete content";
                        return false;
                    }
                    // Same-directory rename is atomic on the target filesystem. The short
                    // commit lock prevents two ThreadPool workers from replacing the same id.
                    File.Move(temp, target);
                    return true;
                }
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
            finally
            {
                try { if (File.Exists(temp)) File.Delete(temp); } catch { }
            }
        }

        private static bool EvidenceFileMatches(string path, byte[] expected)
        {
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    if (fs.Length != expected.Length) return false;
                    byte[] buffer = new byte[64 * 1024];
                    int offset = 0;
                    while (offset < expected.Length)
                    {
                        int wanted = Math.Min(buffer.Length, expected.Length - offset);
                        int read = fs.Read(buffer, 0, wanted);
                        if (read <= 0) return false;
                        for (int i = 0; i < read; i++)
                            if (buffer[i] != expected[offset + i]) return false;
                        offset += read;
                    }
                    return true;
                }
            }
            catch { return false; }
        }

        private static void AppendEvidenceUploadMetadata(string dir, string fileName, string device, string shotId,
            string connectionIp, int pngBytes, byte[] encrypted)
        {
            try
            {
                string ip = connectionIp;
                _registryLock.EnterReadLock();
                try
                {
                    foreach (ClientInfo registeredClient in _clientRegistry.Values)
                    {
                        if (registeredClient != null && string.Equals(registeredClient.DeviceId, device, StringComparison.OrdinalIgnoreCase))
                        {
                            if (!string.IsNullOrEmpty(registeredClient.Ip)) ip = registeredClient.Ip;
                            break;
                        }
                    }
                }
                finally { _registryLock.ExitReadLock(); }
                AppendEvidenceIndexAtPath(dir, fileName, device, ip,
                    FindEvidenceCategory(device, shotId), pngBytes, Sha256HexBytes(encrypted));
            }
            catch { }
        }

        private static void AppendEvidenceIndexAtPath(string dir, string fileName, string device, string ip, string category, int bytes, string sha)
        {
            string metadataPath = Path.Combine(dir, fileName + ".meta.json");
            string json = "{\"id\":\"" + JsonEscape(fileName) + "\",\"device\":\"" + JsonEscape(device) +
                "\",\"ip\":\"" + JsonEscape(ip) + "\",\"category\":\"" + JsonEscape(category) +
                "\",\"bytes\":" + bytes + ",\"sha256\":\"" + JsonEscape(sha) +
                "\",\"time\":\"" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\"}";
            File.WriteAllText(metadataPath, json, Encoding.UTF8);
        }

        private static string FindEvidenceCategory(string device, string shotId)
        {
            try
            {
                string[] events;
                lock (_auditMemLock) events = _shotRecent.ToArray();
                string shotToken = "\"shotId\":\"" + shotId + "\"";
                string deviceToken = "\"deviceId\":\"" + device + "\"";
                for (int i = events.Length - 1; i >= 0; i--)
                {
                    string line = events[i];
                    if (line.IndexOf(shotToken, StringComparison.OrdinalIgnoreCase) < 0 ||
                        line.IndexOf(deviceToken, StringComparison.OrdinalIgnoreCase) < 0) continue;
                    string detail = ExtractJsonVal(line, "detail");
                    int at = detail.IndexOf("source=", StringComparison.OrdinalIgnoreCase);
                    if (at >= 0)
                    {
                        string source = detail.Substring(at + 7).Trim();
                        int end = source.IndexOfAny(new char[] { ',', ';', ' ', '\\' });
                        if (end >= 0) source = source.Substring(0, end);
                        if (source.Length > 0) return source;
                    }
                }
            }
            catch { }
            return "clipboard";
        }

        private static string NormalizeFetchPath(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path)) return "";
                string local = path.Trim().Replace('\\', Path.DirectorySeparatorChar).Replace('/', Path.DirectorySeparatorChar);
                if (local.Length == 0) return "";
                return Path.GetFullPath(local).Replace('\\', '/').TrimEnd('/');
            }
            catch { return ""; }
        }

        private static bool FetchPathsEqual(string left, string right)
        {
            string a = NormalizeFetchPath(left);
            string b = NormalizeFetchPath(right);
            return a.Length > 0 && b.Length > 0 && string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }

        private static string EvidenceShotId(string path, string fallback)
        {
            string normalized = string.IsNullOrEmpty(path) ? fallback : path.Replace('\\', '/');
            return Path.GetFileNameWithoutExtension(normalized);
        }

        private static string SafeName(string s)
        {
            if (string.IsNullOrEmpty(s)) return "unknown";
            StringBuilder sb = new StringBuilder(s.Length);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (char.IsLetterOrDigit(c) || c == '-' || c == '_' || c == '.') sb.Append(c);
                else sb.Append('_');
            }
            return sb.ToString();
        }

        /// <summary>
        /// v2.22 解密客户端 .ngs 存证 (与服务端同源烘焙密钥):
        ///   格式 = "NGSV1"(5) + IV(16) + AES-256-CBC(PKCS7)( GZip(PNG) )
        ///   密钥 = SHA256(卸载密码哈希 + "|NetGuardScreenVault|v1")
        /// 失败返回 null 并给出原因 (密文损坏/密钥不符/格式不对)。
        /// </summary>
        private static byte[] DecryptVaultBlob(byte[] all, out string err)
        {
            err = "";
            try
            {
                if (all == null || all.Length < 22) { err = "文件过小, 不是 .ngs 存证"; return null; }
                if (Encoding.ASCII.GetString(all, 0, 5) != "NGSV1") { err = "magic 不匹配, 不是 NGSV1 存证"; return null; }
                byte[] iv = new byte[16];
                Array.Copy(all, 5, iv, 0, 16);
                byte[] cipher = new byte[all.Length - 21];
                Array.Copy(all, 21, cipher, 0, cipher.Length);

                byte[] key;
                using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
                    key = sha.ComputeHash(Encoding.UTF8.GetBytes(
                        (BakedConfig.UninstallKeyHash == null ? "" : BakedConfig.UninstallKeyHash) + "|NetGuardScreenVault|v1"));

                byte[] zipped;
                using (System.Security.Cryptography.RijndaelManaged aes = new System.Security.Cryptography.RijndaelManaged())
                {
                    aes.KeySize = 256; aes.BlockSize = 128;
                    aes.Mode = System.Security.Cryptography.CipherMode.CBC;
                    aes.Padding = System.Security.Cryptography.PaddingMode.PKCS7;
                    aes.Key = key; aes.IV = iv;
                    using (System.Security.Cryptography.ICryptoTransform dec = aes.CreateDecryptor())
                        zipped = dec.TransformFinalBlock(cipher, 0, cipher.Length);
                }

                using (MemoryStream zs = new MemoryStream(zipped))
                using (System.IO.Compression.GZipStream gz = new System.IO.Compression.GZipStream(zs, System.IO.Compression.CompressionMode.Decompress))
                using (MemoryStream outMs = new MemoryStream())
                {
                    byte[] buf = new byte[8192];
                    int n;
                    // FIX C7 (SRV-02): gzip 解压输出上限 32MB，防解压炸弹把服务端内存打爆
                    long total = 0;
                    while ((n = gz.Read(buf, 0, buf.Length)) > 0)
                    {
                        total += n;
                        if (total > 32L * 1024 * 1024) { err = "解压后超过 32MB 上限"; return null; }
                        outMs.Write(buf, 0, n);
                    }
                    return outMs.ToArray();
                }
            }
            catch (Exception ex) { err = ex.Message; return null; }
        }

        /// <summary>v2.22 已回传并解密的存证清单 (按设备过滤), 供控制台轮询后给下载链接。</summary>
        private static string EvidenceJson(string device, string ipFilter, string categoryFilter, int limit)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("{\"success\":true,\"data\":[");
            try
            {
                string dir = EvidencePath();
                string[] files = Directory.GetFiles(dir, "*.png");
                Array.Sort(files, delegate(string a, string b)
                {
                    long ta = 0, tb = 0;
                    try { ta = File.GetLastWriteTimeUtc(a).Ticks; } catch { }
                    try { tb = File.GetLastWriteTimeUtc(b).Ticks; } catch { }
                    return tb.CompareTo(ta);
                });
                bool first = true;
                int returned = 0;
                for (int i = 0; i < files.Length; i++)
                {
                    if (returned >= limit) break;
                    string fn = Path.GetFileName(files[i]);
                    if (!string.IsNullOrEmpty(device))
                    {
                        string prefix = SafeName(device) + "__";
                        if (!fn.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
                    }
                    string metaPath = files[i] + ".meta.json";
                    string meta = "";
                    try { if (File.Exists(metaPath)) meta = File.ReadAllText(metaPath, Encoding.UTF8); } catch { }
                    string ip = ExtractJsonVal(meta, "ip");
                    string category = ExtractJsonVal(meta, "category");
                    if (!string.IsNullOrEmpty(ipFilter) && ip.IndexOf(ipFilter, StringComparison.OrdinalIgnoreCase) < 0) continue;
                    if (!string.IsNullOrEmpty(categoryFilter) && category.IndexOf(categoryFilter, StringComparison.OrdinalIgnoreCase) < 0) continue;
                    if (!first) sb.Append(",");
                    first = false;
                    returned++;
                    sb.Append("{\"id\":\"").Append(JsonEscape(fn)).Append("\",");
                    sb.Append("\"shotId\":\"").Append(JsonEscape(fn.Replace(".png", ""))).Append("\",");
                    sb.Append("\"device\":\"").Append(JsonEscape(ExtractJsonVal(meta, "device"))).Append("\",");
                    sb.Append("\"ip\":\"").Append(JsonEscape(ip)).Append("\",");
                    sb.Append("\"category\":\"").Append(JsonEscape(category)).Append("\",");
                    sb.Append("\"bytes\":").Append(new FileInfo(files[i]).Length).Append(",");
                    sb.Append("\"time\":\"").Append(File.GetLastWriteTime(files[i]).ToString("yyyy-MM-dd HH:mm:ss")).Append("\"}");
                }
            }
            catch { }
            sb.Append("],\"serverTimestamp\":").Append(ToUnixMs(DateTime.Now)).Append("}");
            return sb.ToString();
        }
        // FIX C1 (SRV-04): 事件体: 客户端批量上报的 JSON 数组或单对象; 服务端补录接收时间后
        //   只更新内存环形缓冲 + 写入队列，不在请求线程碰磁盘、不再每批打印控制台。
        //   tooMany=true 表示单请求事件数超过 5000（调用方回 413）。
        private static int AppendAuditEvents(string body, out bool tooMany)
        {
            tooMany = false;
            int stored = 0;
            try
            {
                if (string.IsNullOrEmpty(body)) return 0;
                string trimmed = body.Trim();
                List<string> chunks = new List<string>();
                if (trimmed.StartsWith("["))
                {
                    if (trimmed.Length > 2)
                    {
                        string inner = trimmed.Substring(1, trimmed.Length - 2).Trim();
                        if (inner.Length > 0) chunks = SplitTopLevelObjects(inner);
                    }
                }
                else if (trimmed.StartsWith("{"))
                {
                    chunks.Add(trimmed);
                }

                if (chunks.Count == 0) return 0;
                // FIX C1（兼容旧客户端）: 超过 5000 条时保留最后 5000 条而不是整批丢弃，
                //   既避免回 413 让旧客户端无限重试，也尽量保留较新的审计证据。
                if (chunks.Count > 5000)
                {
                    tooMany = true;
                    chunks.RemoveRange(0, chunks.Count - 5000);
                }
                long ts = ToUnixMs(DateTime.Now);
                for (int i = 0; i < chunks.Count; i++)
                {
                    string one = InjectAuditMeta(chunks[i], ts);
                    if (one == null) continue;
                    RememberAuditLine(one);
                    EnqueueAuditWrite(one);
                    stored++;
                }
            }
            catch { }
            return stored;
        }

        // FIX C1（兼容旧客户端）: 截断日志每分钟最多一条，避免旧客户端反复上报时刷屏
        private static DateTime _lastAuditTruncLog = DateTime.MinValue;
        private static void LogAuditTruncated()
        {
            try
            {
                if ((DateTime.Now - _lastAuditTruncLog).TotalMinutes < 1) return;
                _lastAuditTruncLog = DateTime.Now;
                NgWarn("AUDIT", "旧客户端单批审计事件超过 5000 条，已截断保留最后 5000 条", new string[] { "kept=5000" });
            }
            catch { }
        }

        private static string InjectAuditMeta(string eventChunk, long ts)
        {
            string trimmed = eventChunk == null ? "" : eventChunk.Trim();
            if (!trimmed.StartsWith("{") || !trimmed.EndsWith("}")) return null;
            string meta = "\"recvTime\":\"" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\",\"recvTs\":" + ts;
            string head = trimmed.Substring(0, trimmed.Length - 1).TrimEnd();
            if (head.EndsWith(",")) head = head.Substring(0, head.Length - 1);
            // FIX C14: 空对象时不能输出前导逗号（旧实现写出 {,"recvTime":...} 会让整份审计响应非法）
            if (head.Trim().Length <= 1) return "{" + meta + "}";
            return head + "," + meta + "}";
        }

        // 顶层对象切分 (括号配平 + 字符串感知), 与 DeleteUiPolicyById 同源思路
        private static List<string> SplitTopLevelObjects(string inner)
        {
            List<string> chunks = new List<string>();
            int depth = 0;
            int start = -1;
            bool inStr = false;
            char prev = default(char);
            for (int i = 0; i < inner.Length; i++)
            {
                char c = inner[i];
                if (inStr)
                {
                    if (c == '"' && !IsJsonQuoteEscaped(inner, i)) inStr = false;
                }
                else
                {
                    if (c == '"') inStr = true;
                    else if (c == '{')
                    {
                        if (depth == 0) start = i;
                        depth++;
                    }
                    else if (c == '}')
                    {
                        depth--;
                        if (depth == 0 && start >= 0)
                        {
                            chunks.Add(inner.Substring(start, i - start + 1));
                            start = -1;
                        }
                    }
                }
                prev = c;
            }
            return chunks;
        }

        // FIX C1 (SRV-04): 读路径只读内存环形缓冲（不再 File.ReadAllLines 整个审计文件），最新在前
        private static string ReadAuditEvents(int limit)
        {
            StringBuilder outSb = new StringBuilder();
            try
            {
                string[] snap;
                lock (_auditMemLock) { snap = _auditRecent.ToArray(); }
                outSb.Append("{\"success\":true,\"data\":[");
                bool first = true;
                int emitted = 0;
                for (int i = snap.Length - 1; i >= 0 && emitted < limit; i--)
                {
                    string line = snap[i];
                    if (string.IsNullOrEmpty(line)) continue;
                    if (!first) outSb.Append(",");
                    first = false;
                    emitted++;
                    outSb.Append(RepairJsonBackslashes(line));
                }
                outSb.Append("],\"serverTimestamp\":");
                outSb.Append(ToUnixMs(DateTime.Now));
                outSb.Append("}");
            }
            catch
            {
                outSb.Length = 0;
                outSb.Append("{\"success\":true,\"data\":[],\"serverTimestamp\":");
                outSb.Append(ToUnixMs(DateTime.Now));
                outSb.Append("}");
            }
            return outSb.ToString();
        }

        // v2.29: 历史查询 —— 指定日期时从当日 JSONL 尾部最多 32MB 扫描，支持终端/类型/关键字/分页。
        // 无任何筛选时仍走上面的内存环形快路径，避免控制台 10 秒轮询反复扫盘。
        private static string ReadAuditHistory(int limit, string device, string type, string q,
            string date, int offset, bool shotsOnly, out int matchedCount, out int returnedCount)
        {
            matchedCount = 0;
            returnedCount = 0;
            if (limit <= 0) limit = 200;
            if (limit > 2000) limit = 2000;
            if (offset < 0) offset = 0;
            if (offset > 100000) offset = 100000;
            int requestedOffset = offset;
            string stamp = NormalizeLogDate(date);
            string path = DataPath(AuditFilePrefix + "_" + stamp + ".jsonl");
            List<string> matched = new List<string>();
            long totalShotBytes = 0;
            int scanned = 0;
            bool truncated = false;
            try
            {
                if (File.Exists(path))
                {
                    long len = new FileInfo(path).Length;
                    long start = len > 32L * 1024 * 1024 ? len - 32L * 1024 * 1024 : 0;
                    truncated = start > 0;
                    using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                        FileShare.ReadWrite | FileShare.Delete))
                    {
                        if (start > 0) fs.Seek(start, SeekOrigin.Begin);
                        byte[] buf = new byte[(int)(len - start)];
                        int read = 0;
                        while (read < buf.Length)
                        {
                            int n = fs.Read(buf, read, buf.Length - read);
                            if (n <= 0) break;
                            read += n;
                        }
                        string text = Encoding.UTF8.GetString(buf, 0, read);
                        if (start > 0)
                        {
                            int nl = text.IndexOf('\n');
                            text = nl >= 0 ? text.Substring(nl + 1) : "";
                        }
                        string[] lines = text.Replace("\r", "").Split('\n');
                        string deviceToken = string.IsNullOrEmpty(device) ? null : "\"deviceId\":\"" + device.Trim() + "\"";
                        string typeToken = shotsOnly ? "\"type\":\"shot_archived\""
                            : (string.IsNullOrEmpty(type) || type == "all" ? null : "\"type\":\"" + type.Trim() + "\"");
                        string keyword = q == null ? "" : q.Trim();
                        for (int i = 0; i < lines.Length; i++)
                        {
                            string line = lines[i];
                            if (string.IsNullOrEmpty(line) || line[0] != '{') continue;
                            scanned++;
                            if (deviceToken != null && line.IndexOf(deviceToken, StringComparison.OrdinalIgnoreCase) < 0) continue;
                            if (typeToken != null && line.IndexOf(typeToken, StringComparison.OrdinalIgnoreCase) < 0) continue;
                            if (keyword.Length > 0 && line.IndexOf(keyword, StringComparison.OrdinalIgnoreCase) < 0) continue;
                            matched.Add(line);
                            if (shotsOnly) totalShotBytes += ExtractJsonLong(line, "\"shotBytes\":");
                        }
                    }
                }
            }
            catch { }
            matchedCount = matched.Count;
            StringBuilder sb = new StringBuilder(1024);
            sb.Append("{\"success\":true,\"data\":[");
            int emitted = 0;
            for (int i = matched.Count - 1; i >= 0 && emitted < limit; i--)
            {
                if (offset > 0) { offset--; continue; }
                if (emitted > 0) sb.Append(',');
                sb.Append(RepairJsonBackslashes(matched[i]));
                emitted++;
            }
            returnedCount = emitted;
            bool hasMore = (requestedOffset + returnedCount) < matchedCount;
            sb.Append("],\"stats\":{\"total\":").Append(matchedCount)
              .Append(",\"scanned\":").Append(scanned)
              .Append(",\"returned\":").Append(returnedCount)
              .Append(",\"date\":\"").Append(stamp).Append("\"")
              .Append(",\"truncated\":").Append(truncated ? "true" : "false")
              .Append(",\"hasMore\":").Append(hasMore ? "true" : "false");
            if (shotsOnly)
                sb.Append(",\"count\":").Append(matchedCount)
                  .Append(",\"totalBytes\":").Append(totalShotBytes);
            sb.Append("},\"serverTimestamp\":").Append(ToUnixMs(DateTime.Now)).Append('}');
            return sb.ToString();
        }

        #endregion

        /// <summary>
        /// v2.18 事件行 JSON 反斜杠修复: 服务端按文本透传终端上报的事件行, 若
        /// 某行含"孤立反斜杠"(非法 JSON 转义, 如 Windows 路径被未转义写入), 整个
        /// /api/shots 响应都会成为非法 JSON —— 控制台解析失败, 结果是一条坏事件
        /// 让管理员"什么都看不到"。这里把非法反斜杠补成 \\, 保证响应始终可解析。
        /// 事件本体内容不受影响 (只改转义), 控制台显示与搜索照常。
        /// </summary>
        private static string RepairJsonBackslashes(string line)
        {
            if (string.IsNullOrEmpty(line) || line.IndexOf('\\') < 0) return line;
            StringBuilder sb = new StringBuilder(line.Length + 8);
            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                if (c != '\\') { sb.Append(c); continue; }
                char n = (i + 1 < line.Length) ? line[i + 1] : '\0';
                if (n == '"' || n == '\\' || n == '/' || n == 'b' || n == 'f' || n == 'n' || n == 'r' || n == 't')
                {
                    sb.Append(c); sb.Append(n); i++;
                    continue;
                }
                if (n == 'u' && i + 5 < line.Length && IsHex4(line, i + 2))
                {
                    sb.Append(line, i, 6); i += 5;
                    continue;
                }
                sb.Append("\\\\"); // 孤立/非法反斜杠 => 补成合法转义
            }
            return sb.ToString();
        }

        private static bool IsHex4(string s, int start)
        {
            for (int i = start; i < start + 4 && i < s.Length; i++)
            {
                char c = s[i];
                bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!hex) return false;
            }
            return true;
        }

        /// <summary>
        /// v2.18 存证事件查询: 从审计 JSONL 里筛出 shot_archived (截图已加密存证本机),
        /// 连同汇总统计 (张数 + 合计密文字节) 一起返回。控制台"截图存证"面板据此
        /// 列出 shotId/设备/用户/时间/大小, 管理员按 shotId 到终端 /exportshot 解密。
        /// 图像本体不在服务端, 因此这里永远只有元数据 (符合"服务端只留查找方式")。
        /// </summary>
        // FIX C1 (SRV-04): 存证事件查询改读内存环形缓冲 + 累计计数器
        //   （旧实现每次请求 File.ReadAllLines 整个 5MB 并逐行扫描，limit=1 也全量扫）
        private static string ReadShotEvents(int limit)
        {
            StringBuilder outSb = new StringBuilder();
            try
            {
                string[] snap;
                long count;
                long totalBytes;
                lock (_auditMemLock)
                {
                    snap = _shotRecent.ToArray();
                    count = _shotEventCount;
                    totalBytes = _shotTotalBytes;
                }
                outSb.Append("{\"success\":true,\"data\":[");
                bool first = true;
                int emitted = 0;
                for (int i = snap.Length - 1; i >= 0 && emitted < limit; i--)
                {
                    string line = snap[i];
                    if (string.IsNullOrEmpty(line)) continue;
                    if (!first) outSb.Append(",");
                    first = false;
                    emitted++;
                    outSb.Append(RepairJsonBackslashes(line));
                }
                outSb.Append("],\"stats\":{\"count\":");
                outSb.Append(count);
                outSb.Append(",\"totalBytes\":");
                outSb.Append(totalBytes);
                outSb.Append("},\"serverTimestamp\":");
                outSb.Append(ToUnixMs(DateTime.Now));
                outSb.Append("}");
            }
            catch
            {
                outSb.Length = 0;
                outSb.Append("{\"success\":true,\"data\":[],\"stats\":{\"count\":0,\"totalBytes\":0},\"serverTimestamp\":");
                outSb.Append(ToUnixMs(DateTime.Now));
                outSb.Append("}");
            }
            return outSb.ToString();
        }

        // 从 JSON 行里取一个整数型字段 (容错: 找不到/非法返回 0)
        private static long ExtractJsonLong(string json, string key)
        {
            try
            {
                int i = json.IndexOf(key, StringComparison.Ordinal);
                if (i < 0) return 0;
                i += key.Length;
                int end = i;
                while (end < json.Length && (char.IsDigit(json[end]) || json[end] == '-')) end++;
                long v;
                if (end > i && long.TryParse(json.Substring(i, end - i), out v)) return v;
            }
            catch { }
            return 0;
        }

        // ── Task 12 (spec 9.2): 统一 per-device online 判定 ─────────────────────────
        // fleet list (/api/clients)、分组 summary (GroupsJson) 与统计 (/api/summary) 共用
        // 同一 helper: legacy 心跳窗口固定 60 s, v1 认证心跳报告窗口随协商基础周期放大为
        // onlineTimeoutMs = max(60000, 3.3 * I)。online 与 applied/converged 是两个独立状态:
        // v1 心跳只维持 online, 绝不写 legacy ClientInfo 的 appliedRev/appliedHash, legacy 心跳
        // 也进不了 v1 的 applied 高水位 (Task 11 的命名空间隔离不变)。

        /// <summary>
        /// Task 12 (spec 9.2): onlineTimeoutMs = max(60000, 3.3 * intervalMs) - I = 15/60/120 s
        /// 分别 60/198/396 s, legacy (4500..6000 ms) 同样是 60 s。intervalMs 非正时保持 60 s
        /// (从未协商过的设备), 绝不允许一个坏值把窗口清零。
        /// </summary>
        internal static long OnlineTimeoutMs(long intervalMs)
        {
            if (intervalMs <= 0) return 60000L;
            long scaled = (long)Math.Round(3.3 * intervalMs);
            return scaled > 60000L ? scaled : 60000L;
        }

        /// <summary>
        /// Task 12 (spec 9.2): the unified per-device online decision. The LEGACY heartbeat
        /// window stays the fixed 60 s (the legacy overlay heartbeat never stops flowing while a
        /// device runs an old Overlay); the authenticated v1 heartbeat report window scales with
        /// the device's LAST REPORTED adopted base interval. Either source keeps the device
        /// online; neither source ever touches the other namespace's applied/converged state.
        /// </summary>
        internal static bool IsClientOnlineNow(ClientInfo client)
        {
            if (client == null) return false;
            DateTime now = DateTime.Now;
            // legacy namespace: the fixed 60 s window (spec 9.2: legacy 也 60 秒).
            if ((now - client.LastHeartbeat).TotalMilliseconds < 60000.0) return true;
            // v1 namespace: the authenticated heartbeat report scales the window with the
            // negotiated base (onlineTimeoutMs), never touching applied/converged.
            WatchV1HttpService service = _watchV1HttpService;
            if (service == null) return false;
            WatchV1HeartbeatDiagnostic diag = service.HeartbeatDiagnostics(client.DeviceId);
            if (diag == null) return false;
            return ToUnixMs(now) - diag.LastReportUnixMs < OnlineTimeoutMs(diag.HeartbeatIntervalMs);
        }

        /// <summary>
        /// Task 12 (spec 9.2): the /api/summary counts over the SAME per-device helper as the
        /// fleet list and the group summary (total / online / policyCompliant).
        /// Task 14 (Task 12 gate 4): the v1-only devices join the counts - a legacy-subset count
        /// must never stand for the fleet total.
        /// </summary>
        internal static void CountFleetStatus(out int total, out int online, out int compliant)
        {
            total = 0;
            online = 0;
            compliant = 0;
            _registryLock.EnterReadLock();
            try
            {
                foreach (ClientInfo c in _clientRegistry.Values)
                {
                    total++;
                    bool live = IsClientOnlineNow(c);
                    if (live) online++;
                    if (live && (ExpectedRevOf(c) <= 0 || c.AppliedRev >= ExpectedRevOf(c))) compliant++;
                }
            }
            finally
            {
                _registryLock.ExitReadLock();
            }
            List<WatchV1OnlyDevice> v1Only = WatchV1OnlyDevices(LegacyRegistryDeviceIds());
            for (int i = 0; i < v1Only.Count; i++)
            {
                total++;
                if (v1Only[i].Online)
                {
                    online++;
                    if (v1Only[i].Converged) compliant++;
                }
            }
        }

        // ── Task 14 (Task 12 gate 4): the v1-only merged fleet view ───────────────────────────
        //
        // A v1 device WITHOUT a legacy ClientInfo (a full new bundle never sends a legacy
        // heartbeat) still appears in the fleet list, the summary and the group summary through
        // a READ-ONLY merge: the row carries its v1 tuple in the clearly-namespaced watch*
        // fields, NEVER in the legacy appliedRev/appliedHash/policySynced (a device with no
        // legacy state keeps the no-legacy defaults 0/false), and the v1 namespace NEVER
        // overwrites a legacy device's own fields (a device WITH a legacy row stays ONE row -
        // its v1 report feeds the unified online decision only). The summary/total counts are
        // therefore full-fleet counts, never a legacy subset standing for the fleet.

        /// <summary>One v1-only merged row (a read-only snapshot of the v1 namespace).</summary>
        private sealed class WatchV1OnlyDevice
        {
            internal string DeviceId;
            internal string Hostname;
            internal string Ip;
            internal bool Online;
            internal bool Converged;
            internal string PolicyId;
            internal long AppliedRev;
            internal string AppliedHash;
            internal string IdentityState;
            internal long HeartbeatIntervalMs;
            internal string Group;
        }

        /// <summary>
        /// The v1-only devices: devices with an accepted authenticated v1 report but NO legacy
        /// ClientInfo row. Devices that also have a legacy row are skipped (the legacy row plus
        /// the unified IsClientOnlineNow decision already represents them; the v1 applied state
        /// stays in the v1 diagnostics namespace).
        /// </summary>
        private static List<WatchV1OnlyDevice> WatchV1OnlyDevices(HashSet<string> legacyDeviceIds)
        {
            List<WatchV1OnlyDevice> devices = new List<WatchV1OnlyDevice>();
            WatchV1HttpService service = _watchV1HttpService;
            if (service == null) return devices;
            IList<string> reported = service.ReportedDeviceIds();
            long nowUnixMs = ToUnixMs(DateTime.Now);
            for (int i = 0; i < reported.Count; i++)
            {
                string deviceId = reported[i];
                if (string.IsNullOrEmpty(deviceId)) continue;
                if (legacyDeviceIds != null && legacyDeviceIds.Contains(deviceId)) continue;
                WatchV1HeartbeatDiagnostic diag = service.HeartbeatDiagnostics(deviceId);
                if (diag == null) continue;
                WatchV1DeviceIdentity binding = service.LookupBinding(deviceId);
                if (binding == null) continue;
                WatchV1OnlyDevice device = new WatchV1OnlyDevice();
                device.DeviceId = deviceId;
                device.Hostname = binding.Hostname == null ? "" : binding.Hostname;
                device.Ip = binding.Ip == null ? "" : binding.Ip;
                device.Converged = diag.Converged;
                device.PolicyId = diag.AppliedPolicyId == null ? "" : diag.AppliedPolicyId;
                device.AppliedRev = diag.AppliedRev;
                device.AppliedHash = diag.AppliedHash == null ? "" : diag.AppliedHash;
                device.IdentityState = diag.LastIdentityState == null ? "" : diag.LastIdentityState;
                device.HeartbeatIntervalMs = diag.HeartbeatIntervalMs;
                device.Group = ResolveGroupNameCached(device.Ip, device.Hostname);
                device.Online = nowUnixMs - diag.LastReportUnixMs < OnlineTimeoutMs(diag.HeartbeatIntervalMs);
                devices.Add(device);
            }
            return devices;
        }

        /// <summary>The set of deviceIds the legacy registry already represents (merge de-dup key).</summary>
        private static HashSet<string> LegacyRegistryDeviceIds()
        {
            HashSet<string> ids = new HashSet<string>(StringComparer.Ordinal);
            _registryLock.EnterReadLock();
            try
            {
                foreach (KeyValuePair<string, ClientInfo> kvp in _clientRegistry)
                {
                    if (!string.IsNullOrEmpty(kvp.Value.DeviceId)) ids.Add(kvp.Value.DeviceId);
                    ids.Add(kvp.Key);
                }
            }
            finally
            {
                _registryLock.ExitReadLock();
            }
            return ids;
        }

        private static string BuildClientsJson(int limit)
        {
            StringBuilder sb = new StringBuilder();
            int onlineCount = 0;
            int alertCount = 0;
            int emitted = 0;
            sb.Append("[");

            _registryLock.EnterReadLock();
            try
            {
                bool first = true;
                foreach (ClientInfo kvp in _clientRegistry.Values)
                {
                    if (limit > 0 && emitted >= limit) break;
                    if (!first) sb.Append(",");
                    first = false;
                    emitted++;

                    // Task 12 (spec 9.2): the unified per-device online decision (legacy 60 s window
                    // OR the v1 report window scaled with the negotiated base interval).
                    bool isLive = IsClientOnlineNow(kvp);
                    string status = isLive ? (string.IsNullOrEmpty(kvp.Status) ? "online" : kvp.Status) : (kvp.Status == "uninstalled" ? "uninstalled" : "offline"); // v2.16k

                    // Escape strings defensively (they were sanitized on ingest, double-check on output)
                    string devId = JsonEscape(kvp.DeviceId);
                    string host = JsonEscape(kvp.Hostname);
                    string ip = JsonEscape(kvp.Ip);
                    string mac = JsonEscape(kvp.Mac);
                    string user = JsonEscape(kvp.Username);
                    string empId = JsonEscape(kvp.EmpId);
                    string dept = JsonEscape(kvp.Department);
                    string os = JsonEscape(kvp.Os);
                    string osVer = JsonEscape(kvp.OsVersion);
                    string agentVer = JsonEscape(kvp.AgentVersion);

                    string stableId = "cli-real-" + devId;

                    sb.Append("{");
                    sb.AppendFormat("\"id\":\"{0}\",", stableId);
                    sb.AppendFormat("\"deviceId\":\"{0}\",", devId);
                    sb.AppendFormat("\"hostname\":\"{0}\",", host);
                    sb.AppendFormat("\"os\":\"{0}\",", os);
                    sb.AppendFormat("\"osVersion\":\"{0}\",", osVer);
                    sb.AppendFormat("\"ip\":\"{0}\",", ip);
                    sb.AppendFormat("\"mac\":\"{0}\",", mac);
                    sb.AppendFormat("\"username\":\"{0}\",", user);
                    sb.AppendFormat("\"empId\":\"{0}\",", empId);
                    sb.AppendFormat("\"department\":\"{0}\",", dept);
                    sb.AppendFormat("\"group\":\"{0}\",", JsonEscape(kvp.Group));
                    sb.AppendFormat("\"agentVersion\":\"{0}\",", agentVer);
                    sb.AppendFormat("\"status\":\"{0}\",", status);
                    sb.AppendFormat("\"policyId\":\"{0}\",", JsonEscape(string.IsNullOrEmpty(kvp.PolicyId) ? "pol-default-01" : kvp.PolicyId));
                    // v2.8: 策略版本达标判定 —— 终端回报 appliedRev 达到其**应得**版本
                    // (全网默认 _policyRev 或命中的定向策略 rev) 即视为已同步
                    bool policyMatched = (ExpectedRevOf(kvp) <= 0) || (kvp.AppliedRev >= ExpectedRevOf(kvp));
                    sb.Append("\"policySynced\":");
                    sb.Append(policyMatched ? "true" : "false");
                    sb.Append(",");
                    sb.AppendFormat("\"expectedRev\":{0},", ExpectedRevOf(kvp));
                    sb.AppendFormat("\"appliedRev\":{0},", kvp.AppliedRev);
                    sb.AppendFormat("\"screenshotPolicy\":\"{0}\",", JsonEscape(kvp.ScreenshotPolicy));
                    // FIX-B 2.2: 客户端自检/健康与错误信息（health 已由服务端按契约字段重建，保证 JSON 合法）
                    sb.Append("\"health\":").Append(string.IsNullOrEmpty(kvp.LastHealthJson) ? "{}" : kvp.LastHealthJson).Append(",");
                    sb.AppendFormat("\"healthUpdatedAt\":\"{0}\",", kvp.HealthUpdatedAt == DateTime.MinValue ? "" : kvp.HealthUpdatedAt.ToString("yyyy-MM-dd HH:mm:ss"));
                    sb.AppendFormat("\"lastErrorAt\":\"{0}\",", kvp.LastErrorAt == DateTime.MinValue ? "" : kvp.LastErrorAt.ToString("yyyy-MM-dd HH:mm:ss"));
                    sb.AppendFormat("\"errorCount24h\":{0},", kvp.ErrorCount24h);
                    // The Web Console renders a live relative time from lastHeartbeatTimestamp (unix ms)
                    sb.AppendFormat("\"lastHeartbeatTimestamp\":{0},", ToUnixMs(kvp.LastHeartbeat));
                    sb.AppendFormat("\"lastHeartbeat\":\"{0:yyyy-MM-dd HH:mm:ss}\",", kvp.LastHeartbeat);
                    sb.AppendFormat("\"tamperCount\":{0},", kvp.TamperCount);
                    sb.Append("\"isRealDevice\":true,");
                    sb.Append("\"source\":\"real_agent\"");
                    sb.Append("}");
                }
            }
            finally
            {
                _registryLock.ExitReadLock();
            }

            // Task 14 (Task 12 gate 4): the v1-ONLY rows - devices with an authenticated v1
            // report but NO legacy ClientInfo. The v1 tuple rides the clearly-namespaced
            // watch* fields; the legacy fields keep their no-legacy defaults (appliedRev 0,
            // policySynced false) - the v1 namespace NEVER fakes a legacy sync state.
            List<WatchV1OnlyDevice> v1Only = WatchV1OnlyDevices(LegacyRegistryDeviceIds());
            for (int i = 0; i < v1Only.Count; i++)
            {
                if (limit > 0 && emitted >= limit) break;
                WatchV1OnlyDevice device = v1Only[i];
                if (emitted > 0 || _clientRegistry.Count > 0) sb.Append(",");
                string v1DevId = JsonEscape(device.DeviceId);
                sb.Append("{");
                sb.AppendFormat("\"id\":\"cli-real-{0}\",", v1DevId);
                sb.AppendFormat("\"deviceId\":\"{0}\",", v1DevId);
                sb.AppendFormat("\"hostname\":\"{0}\",", JsonEscape(device.Hostname));
                sb.Append("\"os\":\"\",");
                sb.Append("\"osVersion\":\"\",");
                sb.AppendFormat("\"ip\":\"{0}\",", JsonEscape(device.Ip));
                sb.Append("\"mac\":\"\",");
                sb.Append("\"username\":\"\",");
                sb.Append("\"empId\":\"\",");
                sb.AppendFormat("\"department\":\"{0}\",", JsonEscape(device.Group));
                sb.AppendFormat("\"group\":\"{0}\",", JsonEscape(device.Group));
                sb.Append("\"agentVersion\":\"\",");
                sb.AppendFormat("\"status\":\"{0}\",", device.Online ? "online" : "offline");
                sb.AppendFormat("\"policyId\":\"{0}\",", JsonEscape(device.PolicyId));
                sb.Append("\"policySynced\":false,");       // no LEGACY sync claim for a v1-only device
                sb.Append("\"expectedRev\":0,");
                sb.Append("\"appliedRev\":0,");             // the legacy fields keep their no-legacy defaults
                sb.Append("\"screenshotPolicy\":\"\",");
                sb.Append("\"health\":{},");
                sb.Append("\"healthUpdatedAt\":\"\",");
                sb.Append("\"lastErrorAt\":\"\",");
                sb.Append("\"errorCount24h\":0,");
                sb.Append("\"lastHeartbeatTimestamp\":0,");
                sb.Append("\"lastHeartbeat\":\"\",");
                sb.Append("\"tamperCount\":0,");
                sb.Append("\"isRealDevice\":true,");
                sb.Append("\"source\":\"watch_v1\",");
                sb.Append("\"watchBundle\":true,");
                sb.AppendFormat("\"watchPolicyId\":\"{0}\",", JsonEscape(device.PolicyId));
                sb.AppendFormat("\"watchAppliedRev\":{0},", device.AppliedRev.ToString(System.Globalization.CultureInfo.InvariantCulture));
                sb.AppendFormat("\"watchAppliedHash\":\"{0}\",", JsonEscape(device.AppliedHash));
                sb.AppendFormat("\"watchIdentityState\":\"{0}\",", JsonEscape(device.IdentityState));
                sb.Append("\"watchConverged\":").Append(device.Converged ? "true" : "false").Append(",");
                sb.AppendFormat("\"watchHeartbeatIntervalMs\":{0}", device.HeartbeatIntervalMs.ToString(System.Globalization.CultureInfo.InvariantCulture));
                sb.Append("}");
                emitted++;
            }

            sb.Append("]");

            // Wrap in the envelope the Web Console expects: { success, data, metrics }
            // metrics 始终基于全量注册表统计 (即使 limit 截断了 data 列表)
            int totalCount = 0;
            int compliantCount = 0;
            _registryLock.EnterReadLock();
            try
            {
                foreach (ClientInfo kvp in _clientRegistry.Values)
                {
                    totalCount++;
                    // Task 12 (spec 9.2): the same unified per-device online decision.
                    bool live = IsClientOnlineNow(kvp);
                    string st = live ? (string.IsNullOrEmpty(kvp.Status) ? "online" : kvp.Status) : (kvp.Status == "uninstalled" ? "uninstalled" : "offline"); // v2.16k
                    if (st == "online") onlineCount++;
                    if (st == "tampered" || st == "warning") alertCount++;
                    if (live && (ExpectedRevOf(kvp) <= 0 || (kvp.AppliedRev >= ExpectedRevOf(kvp)))) compliantCount++;
                }
            }
            finally
            {
                _registryLock.ExitReadLock();
            }
            // Task 14 (Task 12 gate 4): the v1-only devices join the FULL-fleet metrics - a
            // legacy-subset count must never stand for the fleet total.
            for (int i = 0; i < v1Only.Count; i++)
            {
                totalCount++;
                if (v1Only[i].Online)
                {
                    onlineCount++;
                    if (v1Only[i].Converged) compliantCount++;
                }
            }

            StringBuilder wrapped = new StringBuilder();
            wrapped.Append("{\"success\":true,\"data\":");
            wrapped.Append(sb.ToString());
            wrapped.Append(",\"serverTimestamp\":");
            wrapped.Append(ToUnixMs(DateTime.Now));
            wrapped.Append(",\"metrics\":{\"totalManaged\":");
            wrapped.Append(totalCount);
            wrapped.Append(",\"onlineGuarded\":");
            wrapped.Append(onlineCount);
            wrapped.Append(",\"alerts\":");
            wrapped.Append(alertCount);
            wrapped.Append(",\"policyCompliant\":");
            wrapped.Append(compliantCount);
            wrapped.Append("}}");
            return wrapped.ToString();
        }

        private static long ToUnixMs(DateTime time)
        {
            return (long)(time.ToUniversalTime() - new DateTime(1970, 1, 1)).TotalMilliseconds;
        }

        private static string JsonEscape(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            // v2.21: 补上控制字符转义 —— 旧实现只转义反斜杠与双引号, 一旦字段含
            // 换行 (例如分组定义原文) 就会产出非法 JSON, 整个响应解析失败。
            return value.Replace("\\", "\\\\").Replace("\"", "\\\"")
                        .Replace(((char)13).ToString(), "\\r")
                        .Replace(((char)10).ToString(), "\\n")
                        .Replace(((char)9).ToString(), "\\t");
        }

        private static void OnFlushTimerTick(object state)
        {
            // FIX C14: 顺带清理过期的登录失败记录（内存字典，5s 一次）
            CleanupLoginFails();
            // FIX-B B-7: 审计/错误文件保留期清理（30 天 + 2GB/1GB），内部按 6 小时节流
            RetentionTick(false);
            // ── 僵尸终端回收 (每 5 分钟巡检): 移除超过 24 小时无心跳的注册项,
            //    防止 5000+ 规模长期运行时内存注册表与持久化文件无界膨胀 ──
            if ((DateTime.Now - _lastGcTime).TotalMinutes >= 5)
            {
                _lastGcTime = DateTime.Now;
                try
                {
                    List<string> staleKeys = new List<string>();
                    _registryLock.EnterReadLock();
                    try
                    {
                        foreach (KeyValuePair<string, ClientInfo> kvp in _clientRegistry)
                        {
                            if ((DateTime.Now - kvp.Value.LastHeartbeat).TotalHours >= 24)
                            {
                                staleKeys.Add(kvp.Key);
                            }
                        }
                    }
                    finally
                    {
                        _registryLock.ExitReadLock();
                    }
                    if (staleKeys.Count > 0)
                    {
                        _registryLock.EnterWriteLock();
                        try
                        {
                            foreach (string k in staleKeys)
                            {
                                _clientRegistry.Remove(k);
                            }
                        }
                        finally
                        {
                            _registryLock.ExitWriteLock();
                        }
                        BumpRegistryDataVersion(); // FIX-B B-6: GC 移除后快照失效
                        NgInfo("MAINT", "已回收僵尸终端注册项", new string[] { "removed=" + staleKeys.Count, "reason=no heartbeat > 24h" });
                    }
                }
                catch { }
            }

            if (!_registryDirty) return;
            _registryDirty = false;

            try
            {
                string json = GetClientsJson(0);
                // v2.29.2: 改原子写 —— 5 秒一次的非原子覆写在进程崩溃瞬间可能留下
                // 半截文件 (与全局 WriteFileAtomic 原则对齐)
                WriteFileAtomic(DataPath("watermark_clients.json"), json);
            }
            catch { }
        }

        private static DateTime _lastGcTime = DateTime.MinValue;

        // 按 id (cli-real-XXX) / deviceId / 注册键 移除终端
        private static bool RemoveClientById(string targetId)
        {
            if (string.IsNullOrEmpty(targetId)) return false;
            bool removed = false;
            _registryLock.EnterWriteLock();
            try
            {
                List<string> hits = new List<string>();
                foreach (KeyValuePair<string, ClientInfo> kvp in _clientRegistry)
                {
                    string stableId = "cli-real-" + kvp.Value.DeviceId;
                    if (string.Equals(kvp.Key, targetId, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(kvp.Value.DeviceId, targetId, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(stableId, targetId, StringComparison.OrdinalIgnoreCase))
                    {
                        hits.Add(kvp.Key);
                    }
                }
                foreach (string k in hits)
                {
                    _clientRegistry.Remove(k);
                    removed = true;
                }
            }
            finally
            {
                _registryLock.ExitWriteLock();
            }
            if (removed) BumpRegistryDataVersion(); // FIX-B B-6: /api/clients 快照失效
            return removed;
        }

        private static string GetWebConsoleHtml()
        {
            // 控制台页面始终以磁盘 index.html 为准 (由 build_all.bat 从 console\index.html
            // 部署到 release\server\index.html, 构建脚本自带 v2.8 版本校验)。
            string[] possiblePaths = new string[] {
                "index.html",
                Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "index.html"),
                Path.Combine(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ".."), "index.html") // FIX-B §3: 用两级 Path.Combine（.NET 3.5 无三参重载），兼容 Linux 分隔符
            };

            foreach (string p in possiblePaths)
            {
                if (File.Exists(p))
                {
                    try
                    {
                        return File.ReadAllText(p, Encoding.UTF8);
                    }
                    catch { }
                }
            }

            return "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>NetGuard Console</title></head>" +
                   "<body style=\"background:#060b13;color:#fff;font-family:sans-serif;text-align:center;padding-top:100px;\">" +
                   "<h2>NetGuard Watermark Enterprise Fleet Management Server</h2>" +
                   "<p>High-concurrency async dual-engine is running normally (Support 5000+ endpoints).</p>" +
                   "<p>Web Console: <code>http://127.0.0.1:8888</code> | TCP Engine: <code>Port 8889</code></p>" +
                   "</body></html>";
        }

        #endregion
    }

    // ════════════════════════════════════════════════════════════════════════
    // Task 6 (Watch v1): 认证 Watch/version/full-policy HTTP 服务
    //
    // Shared source contract: 与 WatermarkServer.cs 其余部分一致, 必须同时通过
    // .NET Framework 3.5 csc (build_all.bat server target) 与 .NET 8 服务端工程。
    // 无 Task/async/await、无 System.Text.Json、无 3.5 之后的 API; 一切纯 ASCII 注释。
    //
    // 设计 (spec 6.1/6.3/6.4/7):
    //   - WatchV1HttpResponseWriter: 每个 v1 请求一个 writer。BeginWrite 渲染签名
    //     NGRSP1 线上响应并恰好启动一次异步写 (APM), 固定写超时 (默认 5000 ms);
    //     Abort/Dispose 幂等; BeginWrite 后被 Abort、Dispose 后迟到回调都不得崩溃、
    //     double-close 或二次回调 (Interlocked 状态机)。无 secret 时无签名响应不携带
    //     任何 X-NetGuard-* 头与时间/修订/身份指令 (按不可信网络失败处理)。
    //   - WatchV1SignedResponseSource: 构建全部终态响应 (200/204/错误)。200 从当前
    //     tuple 的 policyId 重新投影同一 canonical model, 复算 effectiveHash 与 tuple
    //     不一致、或线上完整 body (KV+flat+envelope UTF-8 字节) 超 4 MiB 时绝不返回 200,
    //     而是签名 500 unavailable / 413 too_large。
    //   - WatchV1IdentityFence: 每设备 (16 stripe) 的已接受绑定 + identityGeneration
    //     fence。stale (409) / conflict (409) / 合法更高 generation rebind / 首次注册
    //     在设备 stripe 锁内串行决定; rebind (发布器分配 R 并持久化) 必须先于 Watch
    //     注册。同 generation 的 endpoint 变化无 CIDR 能力, fail-closed (403
    //     endpoint_forbidden); fence 冷 (服务重启后) 按 durable binding 的只读投影
    //     (publisher.LookupBinding) 分类 stale/conflict/合法 rebind, 不再有永久 403。
    //   - WatchV1HttpService: 传输校验 (严格原始 query, GET body 为 0, URI <= 4096,
    //     timeoutMs 显式仅 25000~30000 / 省略物化 28000) -> key 解析 -> 设备 HMAC
    //     constant-time 验签 -> durable replay admission -> shutdown 检查 ->
    //     identity fence + rebind -> 端点分发 (version/full-policy 直写, watch 交
    //     registry 异步生命周期)。
    // ════════════════════════════════════════════════════════════════════════

    /// <summary>当前策略定义的惰性读取 (production: BuildWatchDefinitions)。</summary>
    public delegate WatchV1Definitions WatchV1DefinitionsProvider();

    /// <summary>
    /// The asynchronous HTTP response writer every Watch v1 request owns (spec 6.3/7.4).
    /// One instance per request: BeginWrite renders the signed NGRSP1 wire response and
    /// starts exactly one asynchronous write with the fixed write timeout; Abort closes the
    /// transport without a response; Dispose releases it. Abort after a started BeginWrite
    /// and a late OS callback after Dispose are both tolerated - never a crash, never a
    /// double close, never a second callback.
    /// </summary>
    public sealed class WatchV1HttpResponseWriter : IWatchV1ResponseWriter
    {
        /// <summary>Spec 7.4: the asynchronous response write budget.</summary>
        public const long DefaultWriteTimeoutMs = 5000L;

        private const int StateOpen = 0;
        private const int StateWriting = 1;
        private const int StateClosed = 2;

        private readonly HttpListenerResponse _response;
        private readonly byte[] _signingSecret; // null: unsigned (untrusted network failure)
        private readonly long _writeTimeoutMs;
        private int _state;
        private Timer _writeTimer;
        private WatchV1WriteCallback _pendingCallback;

        public WatchV1HttpResponseWriter(HttpListenerResponse response, byte[] signingSecret, long writeTimeoutMs)
        {
            if (response == null) throw new ArgumentNullException("response");
            _response = response;
            _signingSecret = signingSecret;
            _writeTimeoutMs = writeTimeoutMs > 0 ? writeTimeoutMs : DefaultWriteTimeoutMs;
        }

        public void BeginWrite(WatchV1Response response, WatchV1WriteCallback callback)
        {
            if (response == null) throw new ArgumentNullException("response");
            if (callback == null) throw new ArgumentNullException("callback");
            if (Interlocked.CompareExchange(ref _state, StateWriting, StateOpen) != StateOpen)
                throw new InvalidOperationException("watch response writer already used");
            byte[] wire;
            try
            {
                wire = Render(response);
            }
            catch (Exception renderError)
            {
                FinishWrite(renderError);
                return;
            }
            _pendingCallback = callback;
            if (_writeTimeoutMs > 0)
            {
                _writeTimer = new Timer(
                    delegate(object state) { FinishWrite(new IOException("watch_v1_write_timeout")); },
                    null, _writeTimeoutMs, Timeout.Infinite);
            }
            try
            {
                _response.OutputStream.BeginWrite(wire, 0, wire.Length, delegate(IAsyncResult ar)
                {
                    Exception error = null;
                    try { _response.OutputStream.EndWrite(ar); }
                    catch (Exception endError) { error = endError; }
                    FinishWrite(error);
                }, null);
            }
            catch (Exception beginError)
            {
                FinishWrite(beginError);
            }
        }

        /// <summary>Close the transport without any response (idempotent, never a second callback).</summary>
        public void Abort()
        {
            CloseTerminal();
        }

        /// <summary>Release the transport context: exactly once per writer (idempotent).</summary>
        public void Dispose()
        {
            CloseTerminal();
        }

        private void CloseTerminal()
        {
            int prior = Interlocked.Exchange(ref _state, StateClosed);
            DisposeWriteTimer();
            WatchV1WriteCallback callback = _pendingCallback;
            _pendingCallback = null;
            try { _response.Abort(); }
            catch (Exception) { }
            if (prior == StateWriting && callback != null)
            {
                // The write was in flight when the context was force-closed: report the
                // outcome once so the owner learns the write never landed.
                try { callback(new IOException("watch_v1_response_closed")); }
                catch (Exception) { }
            }
        }

        private void FinishWrite(Exception error)
        {
            if (Interlocked.CompareExchange(ref _state, StateClosed, StateWriting) != StateWriting) return;
            DisposeWriteTimer();
            WatchV1WriteCallback callback = _pendingCallback;
            _pendingCallback = null;
            if (error == null)
            {
                try { _response.Close(); }
                catch (Exception closeError) { error = closeError; }
            }
            else
            {
                try { _response.Abort(); }
                catch (Exception) { }
            }
            if (callback != null)
            {
                try { callback(error); }
                catch (Exception) { }
            }
        }

        private void DisposeWriteTimer()
        {
            Timer timer = _writeTimer;
            _writeTimer = null;
            if (timer != null)
            {
                try { timer.Dispose(); }
                catch (Exception) { }
            }
        }

        private byte[] Render(WatchV1Response response)
        {
            HttpListenerResponse wire = _response;
            wire.StatusCode = response.Status;
            if (response.Body != null && response.Body.Length > 0)
            {
                wire.ContentType = "application/json; charset=utf-8";
            }
            if (_signingSecret != null)
            {
                wire.AddHeader("X-NetGuard-Signature",
                    WatchV1Crypto.HmacBase64(_signingSecret, WatchV1Canonical.ResponseBytes(response)));
                wire.AddHeader("X-NetGuard-Request-Id", response.RequestId ?? "");
                wire.AddHeader("X-NetGuard-Nonce", response.Nonce ?? "");
                wire.AddHeader("X-NetGuard-Client-Watch-Id", response.ClientWatchId ?? "");
                wire.AddHeader("X-NetGuard-Identity-Generation",
                    response.IdentityGeneration.ToString(System.Globalization.CultureInfo.InvariantCulture));
                wire.AddHeader("X-NetGuard-Server-Time", response.ServerTimeUtc ?? "");
                wire.AddHeader("X-NetGuard-Policy-Id", response.Tuple != null ? response.Tuple.PolicyId : "");
                wire.AddHeader("X-NetGuard-Effective-Rev",
                    (response.Tuple != null ? response.Tuple.EffectiveRev : 0L)
                        .ToString(System.Globalization.CultureInfo.InvariantCulture));
                wire.AddHeader("X-NetGuard-Effective-Hash",
                    response.Tuple != null ? response.Tuple.EffectiveHash : "");
                if (response.RetryAfterMs >= 1000L)
                {
                    wire.AddHeader("Retry-After", (response.RetryAfterMs / 1000L)
                        .ToString(System.Globalization.CultureInfo.InvariantCulture));
                }
            }
            byte[] body = response.Body ?? new byte[0];
            wire.ContentLength64 = body.Length;
            return body;
        }
    }

    /// <summary>
    /// The accepted identity binding per device (spec 5.1): the identityGeneration fence
    /// state and the source of the 200 body identity. Every decision runs under the
    /// device's stripe lock so the fence decision, the rebind, and the fence update are
    /// atomic per device; a stale request can never interleave a rebind after a newer one.
    /// </summary>
    public sealed class WatchV1IdentityFence
    {
        private const int StripeCount = 16;

        private readonly object[] _stripes;
        private readonly Dictionary<string, WatchV1DeviceIdentity> _accepted =
            new Dictionary<string, WatchV1DeviceIdentity>(StringComparer.Ordinal);

        public WatchV1IdentityFence()
        {
            _stripes = new object[StripeCount];
            for (int i = 0; i < _stripes.Length; i++) _stripes[i] = new object();
        }

        /// <summary>The per-device stripe lock: fence decision + rebind + accept run under it.</summary>
        internal object StripeOf(string deviceId)
        {
            return _stripes[WatchV1Fnv.Hash32(deviceId) % StripeCount];
        }

        /// <summary>The last accepted identity of the device (null when none).</summary>
        public WatchV1DeviceIdentity Current(string deviceId)
        {
            if (deviceId == null) return null;
            lock (_stripes[WatchV1Fnv.Hash32(deviceId) % StripeCount])
            {
                WatchV1DeviceIdentity identity;
                _accepted.TryGetValue(deviceId, out identity);
                return identity;
            }
        }

        internal void TryGet(string deviceId, out WatchV1DeviceIdentity identity)
        {
            identity = null;
            if (deviceId == null) return;
            lock (_stripes[WatchV1Fnv.Hash32(deviceId) % StripeCount])
            {
                _accepted.TryGetValue(deviceId, out identity);
            }
        }

        /// <summary>
        /// Record the accepted identity. Never lowers the recorded generation: an
        /// out-of-order concurrent rebind must not move the fence backwards.
        /// </summary>
        internal void Accept(WatchV1DeviceIdentity identity)
        {
            if (identity == null) throw new ArgumentNullException("identity");
            lock (_stripes[WatchV1Fnv.Hash32(identity.DeviceId) % StripeCount])
            {
                WatchV1DeviceIdentity existing;
                if (_accepted.TryGetValue(identity.DeviceId, out existing) && existing != null &&
                    existing.IdentityGeneration > identity.IdentityGeneration) return;
                _accepted[identity.DeviceId] = identity;
            }
        }
    }

    /// <summary>
    /// Builds every terminal Watch v1 response (spec 7.1/6.3). Thread-safe, called by the
    /// registry outside its lock and by the HTTP service; the response is signed on the
    /// wire by the request's writer. The 200 body is re-projected from the current tuple's
    /// policyId through the same projector the publisher used: any hash mismatch, any
    /// projection failure, or a combined wire body (KV + flat + envelope) over 4 MiB
    /// refuses the 200 and returns the signed 500 unavailable / 413 too_large instead.
    /// </summary>
    public sealed class WatchV1SignedResponseSource : IWatchV1ResponseSource
    {
        private readonly WatchV1IdentityFence _fence;
        private readonly WatchV1DefinitionsProvider _definitions;
        private readonly IWatchV1Clock _wallClock;
        private long _failedBodies;
        private long _oversizeBodies;
        // Task 12 (spec 9.2): the negotiated heartbeat interval carried by the full-snapshot 200
        // and the heartbeat ack while heartbeatV1Enabled is on; 0 = omit (the switch is off).
        // long writes stay atomic through Interlocked (C# 3 / .NET 3.5 and net8 share this file).
        private long _heartbeatIntervalMs;
        // Task 14 (Task 12 gate 2 / spec 9.2): heartbeatV1Enabled is PER DEVICE. The resolver
        // returns the interval to emit for ONE device (0 = omit); the service installs it so the
        // canary batch alone decides who sees the field - a global switch can never append an
        // unknown field to a pre-Task-12 client.
        private Func<string, long> _heartbeatIntervalResolver;

        private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);

        public WatchV1SignedResponseSource(WatchV1IdentityFence fence,
            WatchV1DefinitionsProvider definitions, IWatchV1Clock wallClock)
        {
            if (fence == null) throw new ArgumentNullException("fence");
            if (definitions == null) throw new ArgumentNullException("definitions");
            if (wallClock == null) throw new ArgumentNullException("wallClock");
            _fence = fence;
            _definitions = definitions;
            _wallClock = wallClock;
        }

        /// <summary>200 responses refused because the reprojection diverged from the tuple (low-cardinality).</summary>
        public long FailedBodies { get { return Interlocked.Read(ref _failedBodies); } }

        /// <summary>200 responses refused because the combined wire body exceeded 4 MiB (low-cardinality).</summary>
        public long OversizeBodies { get { return Interlocked.Read(ref _oversizeBodies); } }

        /// <summary>
        /// Task 12 (spec 9.2): the negotiated interval carried by the 200s. 0 omits the optional
        /// field everywhere (heartbeatV1Enabled off); a positive value is written verbatim into the
        /// signed bodies (the caller has already clamped it into 15000..120000).
        /// </summary>
        internal void SetHeartbeatIntervalMs(long intervalMs)
        {
            Interlocked.Exchange(ref _heartbeatIntervalMs, intervalMs);
        }

        /// <summary>
        /// Task 14: install the PER-DEVICE interval resolver (the heartbeatV1Enabled canary
        /// batch). Once installed, the resolver's answer for a device is FINAL: a device outside
        /// the batch never sees the field even while the configured global value is positive.
        /// </summary>
        internal void SetHeartbeatIntervalResolver(Func<string, long> resolver)
        {
            _heartbeatIntervalResolver = resolver;
        }

        /// <summary>
        /// The interval to emit for one device: the per-device resolver decides when installed
        /// (Task 14), otherwise the configured global value (0 = omit).
        /// </summary>
        private long HeartbeatIntervalFor(string deviceId)
        {
            Func<string, long> resolver = _heartbeatIntervalResolver;
            long configured = Interlocked.Read(ref _heartbeatIntervalMs);
            if (resolver != null)
            {
                try
                {
                    return resolver(deviceId);
                }
                catch (Exception)
                {
                    return 0;
                }
            }
            return configured;
        }

        public WatchV1Response BuildChanged(WatchV1Request request, WatchV1EffectiveTuple current)
        {
            if (request == null) throw new ArgumentNullException("request");
            if (current == null) return ErrorOf(request, 503, "unavailable", 0L);
            try
            {
                WatchV1DeviceIdentity identity = _fence.Current(request.DeviceId);
                if (identity == null) return ErrorOf(request, 500, "unavailable", 0L);
                string effectiveFlat = ResolveEffectiveFlat(current.PolicyId);
                EffectivePolicyV1Snapshot snapshot = EffectivePolicyV1Projector.Project(current.PolicyId,
                    current.EffectiveRev, effectiveFlat, current.LegacyRev, current.LegacyHash,
                    new WatchV1IdentityBinding(identity.DeviceId, identity.Hostname, identity.Username,
                        identity.SessionId, identity.LogonId, identity.IdentityGeneration));
                if (snapshot.EffectiveHash != current.EffectiveHash)
                {
                    // The live definitions no longer reproject to the stored tuple hash: the
                    // snapshot is not servable, never a 200 with an inequivalent body.
                    Interlocked.Increment(ref _failedBodies);
                    return ErrorOf(request, 500, "unavailable", 0L);
                }
                byte[] body = ChangedBody(request, current, identity, snapshot, ServerTimeOf(),
                    HeartbeatIntervalFor(request.DeviceId));
                if (body.Length > EffectivePolicyV1Projector.MaxResponseBytes)
                {
                    // Spec 6.1/7.1: the combined wire body (KV + flat + envelope), not the two
                    // content projections separately, is bounded by 4 MiB.
                    Interlocked.Increment(ref _oversizeBodies);
                    return ErrorOf(request, 413, "too_large", 0L);
                }
                WatchV1Response response = BaseOf(request, 200);
                response.Tuple = TupleOf(current);
                response.Body = body;
                return response;
            }
            catch (Exception)
            {
                Interlocked.Increment(ref _failedBodies);
                return ErrorOf(request, 500, "unavailable", 0L);
            }
        }

        public WatchV1Response BuildUnchanged(WatchV1Request request, WatchV1EffectiveTuple current)
        {
            if (request == null) throw new ArgumentNullException("request");
            if (current == null) return ErrorOf(request, 503, "unavailable", 0L);
            WatchV1Response response = BaseOf(request, 204);
            response.Tuple = TupleOf(current);
            response.Body = new byte[0];
            return response;
        }

        /// <summary>
        /// Task 12 (spec 9.2): the heartbeatV1Enabled ack - a signed 200 carrying ONLY protocol
        /// metadata (the VersionBody field set) plus the negotiated heartbeatIntervalMs. Never
        /// business policy: no kv/flat projections, no hash recomputation. The current tuple rides
        /// the signed headers and the body exactly like the disabled-path 204.
        /// </summary>
        public WatchV1Response BuildHeartbeatAck(WatchV1Request request, WatchV1EffectiveTuple current)
        {
            if (request == null) throw new ArgumentNullException("request");
            if (current == null) return ErrorOf(request, 503, "unavailable", 0L);
            WatchV1DeviceIdentity identity = _fence.Current(request.DeviceId);
            if (identity == null) return ErrorOf(request, 500, "unavailable", 0L);
            // Task 14: the per-device resolver decides (a device outside the heartbeatV1Enabled
            // canary batch keeps the signed 204 ack even while the switch is on).
            long intervalMs = HeartbeatIntervalFor(request.DeviceId);
            if (intervalMs <= 0) return BuildUnchanged(request, current);
            WatchV1Response response = BaseOf(request, 200);
            response.Tuple = TupleOf(current);
            response.Body = HeartbeatAckBody(request, current, identity, response.ServerTimeUtc, intervalMs);
            return response;
        }

        public WatchV1Response BuildError(WatchV1Request request, int status, string errorCode, long retryAfterMs)
        {
            if (request == null) throw new ArgumentNullException("request");
            return ErrorOf(request, status, errorCode, retryAfterMs);
        }

        /// <summary>/api/policy/version: the current tuple, the binding identity and the server time only.</summary>
        public WatchV1Response BuildVersion(WatchV1Request request, WatchV1EffectiveTuple current)
        {
            if (request == null) throw new ArgumentNullException("request");
            if (current == null) return ErrorOf(request, 503, "unavailable", 0L);
            WatchV1DeviceIdentity identity = _fence.Current(request.DeviceId);
            if (identity == null) return ErrorOf(request, 500, "unavailable", 0L);
            WatchV1Response response = BaseOf(request, 200);
            response.Tuple = TupleOf(current);
            response.Body = VersionBody(request, current, identity, response.ServerTimeUtc);
            return response;
        }

        /// <summary>
        /// Resolve the effective flat of a policyId from the current definitions. The
        /// tuple's policyId names the matched policy, so the targeted definition with that
        /// id is the content; pol-default-01 without a targeted definition of that id is
        /// the global flat - exactly the publisher's ComputeTuple semantics.
        /// </summary>
        private string ResolveEffectiveFlat(string policyId)
        {
            WatchV1Definitions defs = _definitions();
            if (defs == null || string.IsNullOrEmpty(defs.GlobalFlat))
                throw new WatchV1PublishException("definitions_unavailable");
            if (defs.Targeted != null)
            {
                for (int i = 0; i < defs.Targeted.Count; i++)
                {
                    WatchV1TargetedDefinition definition = defs.Targeted[i];
                    if (definition != null && definition.Id == policyId)
                    {
                        return NetGuard.Server.Program.BuildEffectiveFlat(definition.Flat, defs.GlobalFlat);
                    }
                }
            }
            if (policyId == "pol-default-01") return defs.GlobalFlat;
            throw new WatchV1PublishException("policy_not_resolvable");
        }

        private WatchV1Response BaseOf(WatchV1Request request, int status)
        {
            WatchV1Response response = new WatchV1Response();
            response.Status = status;
            response.Path = request.Path;
            response.RequestId = request.RequestId;
            response.Nonce = request.Nonce;
            response.ClientWatchId = request.ClientWatchId;
            response.IdentityGeneration = request.IdentityGeneration;
            response.ServerTimeUtc = WatchV1Time.FormatTimestampUnixMs(_wallClock.UtcNowUnixMs);
            response.Tuple = new WatchV1Tuple();
            response.ErrorCode = "";
            response.RetryAfterMs = 0L;
            response.Body = new byte[0];
            return response;
        }

        private WatchV1Response ErrorOf(WatchV1Request request, int status, string errorCode, long retryAfterMs)
        {
            WatchV1Response response = BaseOf(request, status);
            response.ErrorCode = errorCode;
            response.RetryAfterMs = retryAfterMs;
            response.ServerTimeUtc = WatchV1Time.FormatTimestampUnixMs(_wallClock.UtcNowUnixMs);
            response.Body = ErrorBody(request.WatchVersion, request.RequestId, errorCode,
                response.ServerTimeUtc, retryAfterMs);
            return response;
        }

        private static WatchV1Tuple TupleOf(WatchV1EffectiveTuple current)
        {
            WatchV1Tuple tuple = new WatchV1Tuple();
            tuple.PolicyId = current.PolicyId;
            tuple.EffectiveRev = current.EffectiveRev;
            tuple.EffectiveHash = current.EffectiveHash;
            return tuple;
        }

        private static byte[] ErrorBody(int watchVersion, string requestId, string errorCode,
            string serverTimeUtc, long retryAfterMs)
        {
            StringBuilder text = new StringBuilder(192);
            text.Append("{\"watchVersion\":").Append(watchVersion.ToString(System.Globalization.CultureInfo.InvariantCulture))
                .Append(",\"requestId\":").Append(JsonString(requestId))
                .Append(",\"errorCode\":").Append(JsonString(errorCode))
                .Append(",\"serverTimeUtc\":").Append(JsonString(serverTimeUtc))
                .Append(",\"retryAfterMs\":").Append(retryAfterMs.ToString(System.Globalization.CultureInfo.InvariantCulture))
                .Append('}');
            return StrictUtf8.GetBytes(text.ToString());
        }

        /// <summary>
        /// The complete 200 body (spec 7.1): the correlation values, the full identity with
        /// the server-observed remote endpoint IP, the top-level tuple, and the full KV and
        /// flat projections of the same immutable snapshot. The optional negotiated
        /// heartbeatIntervalMs (Task 12/spec 9.2) rides the signed body ONLY while
        /// heartbeatIntervalMs &gt; 0 (the switch is on); the body hash inside NGRSP1
        /// protects it exactly like every other field.
        /// </summary>
        private static byte[] ChangedBody(WatchV1Request request, WatchV1EffectiveTuple current,
            WatchV1DeviceIdentity identity, EffectivePolicyV1Snapshot snapshot, string serverTimeUtc,
            long heartbeatIntervalMs)
        {
            StringBuilder text = new StringBuilder(256 + snapshot.FlatJson.Length + snapshot.Kv.Length);
            text.Append("{\"watchVersion\":1");
            text.Append(",\"requestId\":").Append(JsonString(request.RequestId));
            text.Append(",\"nonce\":").Append(JsonString(request.Nonce));
            text.Append(",\"clientWatchId\":").Append(JsonString(request.ClientWatchId));
            text.Append(",\"requestSeq\":").Append(request.RequestSeq.ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"deviceId\":").Append(JsonString(identity.DeviceId));
            text.Append(",\"hostname\":").Append(JsonString(identity.Hostname));
            text.Append(",\"username\":").Append(JsonString(identity.Username));
            text.Append(",\"sessionId\":").Append(identity.SessionId.ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"logonId\":").Append(identity.LogonId.ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"identityGeneration\":").Append(identity.IdentityGeneration.ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"remoteEndpointIp\":").Append(JsonString(identity.Ip));
            text.Append(",\"policyId\":").Append(JsonString(current.PolicyId));
            text.Append(",\"effectiveRev\":").Append(current.EffectiveRev.ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"effectiveHash\":").Append(JsonString(current.EffectiveHash));
            text.Append(",\"kv\":").Append(JsonString(snapshot.Kv));
            text.Append(",\"flat\":").Append(JsonString(snapshot.FlatJson));
            if (heartbeatIntervalMs > 0)
            {
                text.Append(",\"heartbeatIntervalMs\":").Append(heartbeatIntervalMs
                    .ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
            text.Append(",\"serverTimeUtc\":").Append(JsonString(serverTimeUtc));
            text.Append('}');
            return StrictUtf8.GetBytes(text.ToString());
        }

        /// <summary>
        /// Task 12 (spec 9.2): the heartbeatV1Enabled ack body - ONLY protocol metadata: the
        /// VersionBody field set (correlation, identity, the server-observed endpoint, the
        /// current tuple, the server time) plus the negotiated heartbeatIntervalMs. Never
        /// business policy - no kv/flat projections.
        /// </summary>
        private static byte[] HeartbeatAckBody(WatchV1Request request, WatchV1EffectiveTuple current,
            WatchV1DeviceIdentity identity, string serverTimeUtc, long heartbeatIntervalMs)
        {
            StringBuilder text = new StringBuilder(384);
            text.Append("{\"watchVersion\":1");
            text.Append(",\"requestId\":").Append(JsonString(request.RequestId));
            text.Append(",\"nonce\":").Append(JsonString(request.Nonce));
            text.Append(",\"clientWatchId\":").Append(JsonString(request.ClientWatchId));
            text.Append(",\"requestSeq\":").Append(request.RequestSeq.ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"deviceId\":").Append(JsonString(identity.DeviceId));
            text.Append(",\"hostname\":").Append(JsonString(identity.Hostname));
            text.Append(",\"username\":").Append(JsonString(identity.Username));
            text.Append(",\"sessionId\":").Append(identity.SessionId.ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"logonId\":").Append(identity.LogonId.ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"identityGeneration\":").Append(identity.IdentityGeneration.ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"remoteEndpointIp\":").Append(JsonString(identity.Ip));
            text.Append(",\"policyId\":").Append(JsonString(current.PolicyId));
            text.Append(",\"effectiveRev\":").Append(current.EffectiveRev.ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"effectiveHash\":").Append(JsonString(current.EffectiveHash));
            text.Append(",\"heartbeatIntervalMs\":").Append(heartbeatIntervalMs
                .ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"serverTimeUtc\":").Append(JsonString(serverTimeUtc));
            text.Append('}');
            return StrictUtf8.GetBytes(text.ToString());
        }

        private string ServerTimeOf()
        {
            return WatchV1Time.FormatTimestampUnixMs(_wallClock.UtcNowUnixMs);
        }

        private static byte[] VersionBody(WatchV1Request request, WatchV1EffectiveTuple current,
            WatchV1DeviceIdentity identity, string serverTimeUtc)
        {
            StringBuilder text = new StringBuilder(320);
            text.Append("{\"watchVersion\":1");
            text.Append(",\"requestId\":").Append(JsonString(request.RequestId));
            text.Append(",\"nonce\":").Append(JsonString(request.Nonce));
            text.Append(",\"clientWatchId\":").Append(JsonString(request.ClientWatchId));
            text.Append(",\"requestSeq\":").Append(request.RequestSeq.ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"deviceId\":").Append(JsonString(identity.DeviceId));
            text.Append(",\"hostname\":").Append(JsonString(identity.Hostname));
            text.Append(",\"username\":").Append(JsonString(identity.Username));
            text.Append(",\"sessionId\":").Append(identity.SessionId.ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"logonId\":").Append(identity.LogonId.ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"identityGeneration\":").Append(identity.IdentityGeneration.ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"remoteEndpointIp\":").Append(JsonString(identity.Ip));
            text.Append(",\"policyId\":").Append(JsonString(current.PolicyId));
            text.Append(",\"effectiveRev\":").Append(current.EffectiveRev.ToString(System.Globalization.CultureInfo.InvariantCulture));
            text.Append(",\"effectiveHash\":").Append(JsonString(current.EffectiveHash));
            text.Append(",\"serverTimeUtc\":").Append(JsonString(serverTimeUtc));
            text.Append('}');
            return StrictUtf8.GetBytes(text.ToString());
        }

        private static string JsonString(string value)
        {
            StringBuilder text = new StringBuilder((value ?? "").Length + 2);
            text.Append('"');
            if (value != null)
            {
                for (int i = 0; i < value.Length; i++)
                {
                    char c = value[i];
                    if (c == '"' || c == '\\')
                    {
                        text.Append('\\').Append(c);
                        continue;
                    }
                    if (c < 0x20)
                    {
                        text.Append("\\u").Append(((int)c).ToString("x4", System.Globalization.CultureInfo.InvariantCulture));
                        continue;
                    }
                    text.Append(c);
                }
            }
            text.Append('"');
            return text.ToString();
        }
    }

    /// <summary>
    /// The authenticated Watch v1 HTTP service (spec 6/7): /api/policy/watch,
    /// /api/policy/version and /api/policy?watchVersion=1. Device HMAC is executed
    /// independently of any admin token or cookie; the strict raw query is parsed without
    /// the lenient NameValueCollection merge; a GET body must be empty; the URI is bounded
    /// by 4096 bytes; an explicit timeoutMs accepts 25000..30000 and the omitted value
    /// materializes as 28000. The authenticated rebind (spec 5.1/5.3) runs before any
    /// watch registration; the watch endpoint hands the response lifecycle to the Task 5
    /// registry (never the legacy synchronous close path).
    /// </summary>
    public sealed class WatchV1HttpService
    {
        /// <summary>Spec 6.1: the fixed ASCII v1 paths.</summary>
        public const string PathWatch = "/api/policy/watch";
        public const string PathVersion = "/api/policy/version";
        public const string PathFullPolicy = "/api/policy";
        /// <summary>Spec 6.1/9.1: the authenticated heartbeat path (Task 11).</summary>
        public const string PathHeartbeat = "/api/clients/heartbeat";
        /// <summary>Spec 6.1/11.1: the approval-gated re-registration path (Task 11).</summary>
        public const string PathRebind = "/api/devices/rebind";

        /// <summary>Spec 6.1: the Watch URI bound.</summary>
        public const int MaxUriBytes = 4096;

        /// <summary>Spec 6.1: the POST body bound (the POST common fields travel in the query).</summary>
        public const int MaxPostBodyBytes = 64 * 1024;

        /// <summary>Spec 6.1: the transport timeout window (the registry keeps its wider internal range).</summary>
        public const long MinWatchTimeoutMs = 25000L;
        public const long MaxWatchTimeoutMs = 30000L;
        public const long DefaultWatchTimeoutMs = 28000L;

        private static readonly string[] WatchQueryFields = new string[] {
            "watchVersion", "deviceId", "hostname", "username", "sessionId", "logonId",
            "identityGeneration", "policyId", "effectiveRev", "effectiveHash", "timeoutMs",
            "clientWatchId", "requestId", "requestSeq" };
        private static readonly string[] FixedPolicyQueryFields = new string[] {
            "watchVersion", "deviceId", "hostname", "username", "sessionId", "logonId",
            "identityGeneration", "policyId", "effectiveRev", "effectiveHash",
            "clientWatchId", "requestId", "requestSeq" };
        // Task 11 fix round 1 (C1/spec 6.1): a POST carries ALL common fields - including the
        // attempt-derived correlation triple - in the JSON top level; the URL is ONLY the
        // base+path and a non-empty query is rejected (no dual protocol). The heartbeat body
        // materializes the canonical policyId/effectiveRev/effectiveHash from its
        // policyId/appliedRev/appliedHash; the rebind body carries the tuple under its own names.
        private static readonly string[] HeartbeatBodyFields = new string[] {
            "watchVersion", "deviceId", "hostname", "username", "sessionId", "logonId",
            "identityGeneration", "policyId", "appliedRev", "appliedHash", "policyProtocol",
            "cacheSeq", "identityState", "identityHash", "agentCapabilities", "heartbeatIntervalMs",
            "clientWatchId", "requestId", "requestSeq" };
        private static readonly string[] RebindBodyFields = new string[] {
            "watchVersion", "deviceId", "hostname", "username", "sessionId", "logonId",
            "identityGeneration", "policyId", "effectiveRev", "effectiveHash",
            "clientWatchId", "requestId", "requestSeq" };
        private const string ProtocolWatchV1 = "watch-v1";
        private const string ProtocolLegacy = "legacy";
        private const string StateReady = "ready";
        private const string StateIdentityPending = "identity-pending";
        private const string StateRevoked = "revoked";
        private const string CapabilityPolicyWatchV1 = "policyWatchV1";

        private readonly WatchV1Publisher _publisher;
        private readonly WatchV1CredentialStore _store;
        private readonly WatchV1DefinitionsProvider _definitions;
        private readonly IWatchV1Clock _wallClock;
        private readonly long _writeTimeoutMs;
        private readonly WatchV1IdentityFence _fence = new WatchV1IdentityFence();
        private readonly WatchV1SignedResponseSource _responses;
        private readonly WatchV1Registry _registry;
        private readonly WatchV1HeartbeatReports _reports = new WatchV1HeartbeatReports();
        // Task 14: the DURABLE one-time re-registration approval ledger (moved from the Task 11
        // in-memory class into WatermarkServer.WatchV1Store.cs with the trusted TTL clock, the
        // observable cap and the mutation-first commit/release flow).
        private readonly WatchV1RebindApprovalLedger _approvals;
        // Final fix wave: the admin-configured restricted endpoint rules (null = conservative).
        private readonly WatchV1EndpointRuleStore _endpointRules;
        private int _shutdown;
        // Task 12 (spec 9.2): heartbeatV1Enabled 默认关闭 - while off the heartbeat answers the
        // signed 204 and every 200 omits heartbeatIntervalMs. The interval is pre-clamped into
        // the 15000..120000 protocol range before it is stored.
        private int _heartbeatV1Enabled;
        private long _heartbeatV1IntervalMs = WatchV1HeartbeatNegotiation.DefaultIntervalMs;
        // Task 14 (Task 12 gate 2 / spec 9.2): heartbeatV1Enabled is PER DEVICE - the enabled
        // canary batch decides which devices receive heartbeatIntervalMs; the default (an empty
        // set) omits the field for EVERY device, so a global switch can never append an unknown
        // field to a pre-Task-12 client.
        private readonly HashSet<string> _heartbeatV1Devices = new HashSet<string>(StringComparer.Ordinal);
        private long _heartbeatIntervalCorrections;

        public WatchV1HttpService(WatchV1Publisher publisher, WatchV1CredentialStore store,
            WatchV1DefinitionsProvider definitions, IWatchV1Clock wallClock,
            IWatchV1MonotonicClock monotonicClock, long writeTimeoutMs)
            : this(publisher, store, definitions, wallClock, monotonicClock, writeTimeoutMs, null, null)
        {
        }

        public WatchV1HttpService(WatchV1Publisher publisher, WatchV1CredentialStore store,
            WatchV1DefinitionsProvider definitions, IWatchV1Clock wallClock,
            IWatchV1MonotonicClock monotonicClock, long writeTimeoutMs,
            WatchV1RebindApprovalLedger rebindLedger)
            : this(publisher, store, definitions, wallClock, monotonicClock, writeTimeoutMs, rebindLedger, null)
        {
        }

        public WatchV1HttpService(WatchV1Publisher publisher, WatchV1CredentialStore store,
            WatchV1DefinitionsProvider definitions, IWatchV1Clock wallClock,
            IWatchV1MonotonicClock monotonicClock, long writeTimeoutMs,
            WatchV1RebindApprovalLedger rebindLedger,
            WatchV1EndpointRuleStore endpointRules)
        {
            if (publisher == null) throw new ArgumentNullException("publisher");
            if (store == null) throw new ArgumentNullException("store");
            if (definitions == null) throw new ArgumentNullException("definitions");
            if (wallClock == null) throw new ArgumentNullException("wallClock");
            if (monotonicClock == null) throw new ArgumentNullException("monotonicClock");
            _publisher = publisher;
            _store = store;
            _definitions = definitions;
            _wallClock = wallClock;
            _writeTimeoutMs = writeTimeoutMs > 0 ? writeTimeoutMs : WatchV1HttpResponseWriter.DefaultWriteTimeoutMs;
            // Task 14: a null ledger creates a THROWAWAY ledger under a unique temp root - the
            // approvals work for THIS process but are lost on restart (the Task 11 in-memory
            // behavior). Production ALWAYS passes a durable ledger rooted with the data tree;
            // /api/watch/status shows the ledger state so the difference is visible.
            _approvals = rebindLedger != null
                ? rebindLedger
                : new WatchV1RebindApprovalLedger(
                    Path.Combine(Path.GetTempPath(), "netguard-watch-v1-rebind-throwaway-" + Guid.NewGuid().ToString("N")),
                    wallClock, null, null);
            // Final fix wave: the admin-configured restricted endpoint rules (null = the
            // conservative fallback: every observed peer change stays endpoint_forbidden and
            // only a one-time approval can expand the binding).
            _endpointRules = endpointRules;
            _responses = new WatchV1SignedResponseSource(_fence, definitions, wallClock);
            // Task 14: the per-device heartbeatV1Enabled resolver - the canary batch alone
            // decides which device sees heartbeatIntervalMs (Task 12 gate 2).
            _responses.SetHeartbeatIntervalResolver(delegate(string deviceId)
            {
                return HeartbeatV1Enabled && HeartbeatV1DeviceEnabled(deviceId) ? HeartbeatV1IntervalMs : 0;
            });
            _registry = new WatchV1Registry(publisher, _responses, monotonicClock, true);
        }

        public WatchV1Registry Registry { get { return _registry; } }

        public WatchV1IdentityFence Fence { get { return _fence; } }

        public bool IsShutdown { get { return Thread.VolatileRead(ref _shutdown) != 0; } }

        /// <summary>Task 12 (spec 9.2): heartbeatV1Enabled - OFF by default (a rollout gate).</summary>
        public bool HeartbeatV1Enabled { get { return Thread.VolatileRead(ref _heartbeatV1Enabled) != 0; } }

        /// <summary>
        /// Task 12 (spec 9.2): the configured negotiated base interval (already clamped into
        /// 15000..120000, default 60000). Meaningful only while HeartbeatV1Enabled is on.
        /// </summary>
        public long HeartbeatV1IntervalMs { get { return Interlocked.Read(ref _heartbeatV1IntervalMs); } }

        /// <summary>
        /// Task 12 (spec 9.2): set the configured negotiated base interval. A non-positive or
        /// out-of-range value is clamped into 15000..120000 (a non-positive value falls back to
        /// the 60000 default); the CLAMPED value is stored and returned so the caller can record
        /// the signed configuration correction. Changing the value while enabled takes effect on
        /// every LATER response (in-flight writers keep their already-rendered bytes).
        /// </summary>
        public long SetHeartbeatV1IntervalMs(long intervalMs)
        {
            long clamped = WatchV1HeartbeatNegotiation.ClampIntervalMs(intervalMs);
            Interlocked.Exchange(ref _heartbeatV1IntervalMs, clamped);
            if (HeartbeatV1Enabled) _responses.SetHeartbeatIntervalMs(clamped);
            return clamped;
        }

        /// <summary>
        /// Task 12 (spec 9.2): the rollout gate. OFF: the authenticated heartbeat answers the
        /// signed 204 (empty body) and every 200 omits heartbeatIntervalMs - old clients are
        /// byte-identical with the pre-gate wire. ON: the heartbeat answers the metadata-only
        /// signed 200 ack and the full-snapshot 200s carry the configured interval.
        /// Task 14: ON alone is still not a global append - only the PER-DEVICE canary batch
        /// (SetHeartbeatV1Devices) sees the field.
        /// </summary>
        public void SetHeartbeatV1Enabled(bool enabled)
        {
            Interlocked.Exchange(ref _heartbeatV1Enabled, enabled ? 1 : 0);
            _responses.SetHeartbeatIntervalMs(enabled ? HeartbeatV1IntervalMs : 0);
        }

        /// <summary>
        /// Task 14 (Task 12 gate 2 / spec 9.2): replace the heartbeatV1Enabled canary batch -
        /// the deviceIds whose 200s/acks carry heartbeatIntervalMs. The DEFAULT (empty) omits
        /// the field for EVERY device; the resolver wires the set into every 200/ack build.
        /// </summary>
        public void SetHeartbeatV1Devices(IEnumerable<string> deviceIds)
        {
            lock (_heartbeatV1Devices)
            {
                _heartbeatV1Devices.Clear();
                if (deviceIds != null)
                {
                    foreach (string deviceId in deviceIds)
                    {
                        if (WatchV1Ids.ValidIdentifier(deviceId)) _heartbeatV1Devices.Add(deviceId);
                    }
                }
            }
        }

        /// <summary>True when the device is inside the heartbeatV1Enabled canary batch.</summary>
        public bool HeartbeatV1DeviceEnabled(string deviceId)
        {
            if (string.IsNullOrEmpty(deviceId)) return false;
            lock (_heartbeatV1Devices)
            {
                return _heartbeatV1Devices.Contains(deviceId);
            }
        }

        /// <summary>The heartbeatV1Enabled canary batch size (a count only - never device ids).</summary>
        public int HeartbeatV1DeviceCount
        {
            get { lock (_heartbeatV1Devices) { return _heartbeatV1Devices.Count; } }
        }

        /// <summary>
        /// Task 14 (Task 12 gate 3): REPORTED heartbeatIntervalMs values clamped into
        /// 15000..120000 before they entered the report state (a low-cardinality correction
        /// counter; the report body's schema has already rejected non-positive values).
        /// </summary>
        public long HeartbeatIntervalCorrections()
        {
            return Interlocked.Read(ref _heartbeatIntervalCorrections);
        }

        /// <summary>The durable re-registration approval ledger (admin status/tests).</summary>
        public WatchV1RebindApprovalLedger RebindApprovals
        {
            get { return _approvals; }
        }

        /// <summary>
        /// Task 14 (spec 11.1): provision one device credential through the DURABLE credential
        /// store (the admin route's entry): an independent >= 256-bit secret, keyId and deviceId,
        /// durably persisted before the device can authenticate. The secret never enters any log.
        /// </summary>
        public bool ProvisionDevice(string deviceId, string keyId, byte[] secret, out string error)
        {
            return _store.Provision(deviceId, keyId, secret, out error);
        }

        /// <summary>
        /// Final fix wave (spec 5.1 rule 3 / 11.1): replace ONE device's ADMIN-CONFIGURED
        /// restricted endpoint rules through the admin route. Only the admin session can ever
        /// set rules - a normal authenticated Watch/heartbeat/rebind can NEVER expand them. The
        /// rules persist durably; invalid rules refuse the whole update.
        /// </summary>
        public bool SetEndpointRules(string deviceId, string[] allowedEndpoints)
        {
            if (_endpointRules == null) return false;   // no rules store wired: fail closed
            return _endpointRules.Set(deviceId, allowedEndpoints);
        }

        /// <summary>
        /// Final fix wave: the device's configured endpoint rules (empty when unset/unwired).
        /// Read-only accessor for the ops/tests; never expands anything.
        /// </summary>
        public string[] EndpointRulesOf(string deviceId)
        {
            if (_endpointRules == null) return new string[0];
            return _endpointRules.Get(deviceId);
        }

        /// <summary>
        /// Final fix wave: true when the OBSERVED socket peer falls within the device's EXISTING
        /// exact binding IP or the admin-configured restricted rules (fixed IP or IPv4 CIDR).
        /// Only the observed RemoteEndPoint is ever passed here - a self-reported IP or an
        /// X-Forwarded-For value is never read anywhere on this path (spec 11.1).
        /// </summary>
        private bool EndpointRulesCover(WatchV1DeviceIdentity accepted, string deviceId, string observedIp)
        {
            if (string.IsNullOrEmpty(observedIp)) return false;
            // The EXISTING binding's exact IP is always in range (a same-IP rebind is not an
            // expansion at all).
            if (accepted != null && string.Equals(accepted.Ip, observedIp, StringComparison.Ordinal)) return true;
            if (_endpointRules == null) return false;
            return WatchV1EndpointRule.AnyCovers(_endpointRules.Get(deviceId), observedIp);
        }

        /// <summary>
        /// Final fix wave: the binding the endpoint rules are measured against - the fence's
        /// current accepted binding, falling back to the durable stored binding (the cold-fence
        /// restart window). Never null-safe by itself: callers handle a null binding.
        /// </summary>
        private WatchV1DeviceIdentity AcceptedBindingOf(string deviceId)
        {
            WatchV1DeviceIdentity accepted = _fence.Current(deviceId);
            if (accepted == null) accepted = _publisher.LookupBinding(deviceId);
            return accepted;
        }

        /// <summary>
        /// Stop v1 admission immediately, then the bounded drain: every parked pending is
        /// aborted and released by the registry sweep, and in-flight writes are bounded by
        /// the writer's own write timeout plus the registry's 35 s guard. Idempotent.
        /// </summary>
        public void Shutdown()
        {
            Interlocked.Exchange(ref _shutdown, 1);
            _registry.Shutdown();
        }

        /// <summary>
        /// Revoke a device (fix round 1 I3, spec 5.3: 吊销先于新 200 写回). The order is fixed:
        /// 1. registry.BeginRevoke raises the per-device REVOKING flag - from that moment no new
        ///    200/204 write may start for the device (new registrations are rejected 503
        ///    maintenance, parked pendings are held, the direct endpoints answer maintenance);
        /// 2. the durable tombstone commits (Task 2);
        /// 3. every pending of the device is cancelled with the signed 403 device_revoked through
        ///    its own writer;
        /// 4. EndRevoke clears the flag - the admission-level device_revoked owns every later
        ///    request. A FAILED tombstone KEEPS the flag set (conservative: the device stays
        ///    closed until the process restarts); a concurrent duplicate revoke fails closed.
        /// </summary>
        public bool RevokeDevice(string deviceId, out string error)
        {
            if (!_registry.BeginRevoke(deviceId))
            {
                error = "unavailable";   // another revocation is already in flight for the device
                return false;
            }
            if (!_store.Revoke(deviceId, out error))
            {
                return false;   // the revoking flag STAYS SET: fail closed
            }
            _registry.CancelDeviceRevoked(deviceId);
            _registry.EndRevoke(deviceId);
            return true;
        }

        /// <summary>
        /// Task 11 (spec 9.1): one device's Watch v1 heartbeat report diagnostics - online evidence
        /// (LastReportUnixMs) kept separate from the applied high-water tuple and the converged view.
        /// Null when the device never delivered an accepted report.
        /// </summary>
        public WatchV1HeartbeatDiagnostic HeartbeatDiagnostics(string deviceId)
        {
            if (deviceId == null) return null;
            WatchV1HeartbeatReports.ReportEntry entry = _reports.SnapshotOf(deviceId);
            if (entry == null) return null;
            WatchV1EffectiveTuple current = _publisher.LookupEffective(deviceId);
            bool converged = entry.LastIdentityState == StateReady
                && entry.LastPolicyProtocol == ProtocolWatchV1
                && current != null
                && current.PolicyId == entry.AppliedPolicyId
                && current.EffectiveRev == entry.AppliedRev
                && current.EffectiveHash == entry.AppliedHash;
            return new WatchV1HeartbeatDiagnostic(entry.LastReportUnixMs,
                entry.AppliedPolicyId, entry.AppliedRev, entry.AppliedHash,
                entry.AppliedIdentityGeneration, entry.AppliedCacheSeq,
                entry.LastIdentityState, entry.LastPolicyProtocol, entry.AgentCapabilities,
                entry.HeartbeatIntervalMs, converged);
        }

        /// <summary>
        /// Task 14: every deviceId that delivered at least one ACCEPTED authenticated heartbeat
        /// report (the v1 namespace's device set - the read-only merged fleet view and the ops
        /// counters enumerate these; the ids never enter metrics labels, only the fleet list).
        /// </summary>
        public IList<string> ReportedDeviceIds()
        {
            return _reports.DeviceIds();
        }

        /// <summary>Task 14: the device's durable identity binding (the merged fleet view reads it).</summary>
        public WatchV1DeviceIdentity LookupBinding(string deviceId)
        {
            if (string.IsNullOrEmpty(deviceId)) return null;
            return _publisher.LookupBinding(deviceId);
        }

        /// <summary>Task 14: the device's current effective tuple (the merged fleet view reads it).</summary>
        public WatchV1EffectiveTuple LookupEffective(string deviceId)
        {
            if (string.IsNullOrEmpty(deviceId)) return null;
            return _publisher.LookupEffective(deviceId);
        }

        /// <summary>Task 11: the service-level heartbeat counters (all low-cardinality).</summary>
        public WatchV1HeartbeatCounters HeartbeatCounters()
        {
            return new WatchV1HeartbeatCounters(_reports.ReportsAccepted, _reports.AppliedUpdates,
                _reports.ReportsFenced, _approvals != null ? _approvals.Refusals : 0);
        }

        /// <summary>
        /// Task 11 (spec 11.1) / Task 14: issue ONE one-time re-registration approval for a
        /// device - the allowed endpoint expansion (a fixed IP or an IPv4 CIDR) the device's
        /// next rebind may bind, consumed exactly once and bounded by the TTL on the durable
        /// ledger's TRUSTED clock basis (max(wall clock, the ledger's persisted time high-water,
        /// the device's persisted auth-time high-water)). The approval content is never logged.
        /// The 9th outstanding approval per device is REJECTED observably (never evicted).
        /// </summary>
        public WatchV1RebindApproval IssueRebindApproval(string deviceId, string allowedEndpoint, long ttlMs)
        {
            return _approvals.Issue(deviceId, allowedEndpoint, ttlMs);
        }

        /// <summary>
        /// Task 11: handle one detected v1 POST (heartbeat/rebind). Always owns the response
        /// lifecycle end to end. Never throws.
        /// </summary>
        public bool TryHandlePost(HttpListenerContext context, string path, string remoteIp, byte[] body)
        {
            try
            {
                HandlePost(context, path, remoteIp, body);
            }
            catch (Exception ex)
            {
                try { context.Response.Abort(); }
                catch (Exception) { }
                NetGuard.Server.Program.WatchV1NoteHttpFault(ex);
            }
            return true;
        }

        private void HandlePost(HttpListenerContext context, string path, string remoteIp, byte[] body)
        {
            HttpListenerRequest request = context.Request;
            bool isHeartbeat = path == PathHeartbeat;
            WatchV1Request v1 = new WatchV1Request();
            v1.Method = "POST";
            v1.Path = path;
            v1.Body = body == null ? new byte[0] : body;

            ParsedHeartbeat parsed;
            string parseError = ParsePostRequest(request, v1, isHeartbeat, out parsed);
            WatchV1SigningKey key = null;
            if (WatchV1Ids.ValidIdentifier(v1.DeviceId) && WatchV1Ids.ValidIdentifier(v1.KeyId))
            {
                // The signing key is resolved whenever the identifiers are parseable, so a
                // transport/schema failure for a known device still gets a signed error.
                key = _store.ReadSigningKey(v1.DeviceId, v1.KeyId);
            }
            WatchV1HttpResponseWriter writer = new WatchV1HttpResponseWriter(context.Response,
                key != null ? key.Secret : null, _writeTimeoutMs);

            if (parseError != null)
            {
                int parseStatus = parseError == "too_large" ? 413 : 400;
                WriteTerminal(writer, key != null
                    ? _responses.BuildError(v1, parseStatus, parseError, 0L)
                    : UnsignedError(v1, parseStatus, parseError));
                return;
            }

            if (key == null)
            {
                // Unknown key: unsigned 401, an untrusted network failure.
                WriteTerminal(writer, UnsignedError(v1, 401, "unknown_key"));
                return;
            }

            // Device HMAC over the canonical request: the complete body hash participates in NGREQ1
            // (bodySha256), executed independently of any admin token or cookie.
            byte[] signature = DecodeSignatureHeader(request);
            byte[] computed;
            using (System.Security.Cryptography.HMACSHA256 hmac =
                new System.Security.Cryptography.HMACSHA256(key.Secret))
            {
                computed = hmac.ComputeHash(WatchV1Canonical.RequestBytes(v1));
            }
            if (signature == null || !WatchV1Crypto.FixedTimeEquals(signature, computed))
            {
                WriteTerminal(writer, _responses.BuildError(v1, 401, "signature_invalid", 0L));
                return;
            }

            // Durable replay admission (Task 2): nonce/requestId, clock skew, revocation, body match.
            WatchV1Admission admission = _store.TryAdmit(v1, remoteIp, v1.Body);
            if (!admission.Accepted)
            {
                WriteTerminal(writer, admission.SignedError != null
                    ? admission.SignedError.Response
                    : UnsignedError(v1, admission.Status == 0 ? 503 : admission.Status,
                        admission.ErrorCode == null ? "unavailable" : admission.ErrorCode));
                return;
            }

            if (IsShutdown)
            {
                WriteTerminal(writer, _responses.BuildError(v1, 503, "maintenance", 1000L));
                return;
            }

            // Task 11: the pre-dispatch revocation check closes the admitted-before-revocation
            // window - a request admitted before the tombstone committed must never produce a
            // 200/204 write after it (spec 5.3: 吊销开始后不得启动新 200 写回).
            if (_store.IsRevoked(v1.DeviceId))
            {
                WriteTerminal(writer, _responses.BuildError(v1, 403, "device_revoked", 0L));
                return;
            }

            // Task 11 fix round 1 (I3): the REVOKING window - no new 200/204 write may start while
            // the durable tombstone is committing.
            if (_registry.IsRevoking(v1.DeviceId))
            {
                WriteTerminal(writer, _responses.BuildError(v1, 503, "maintenance", 1000L));
                return;
            }

            WatchV1DeviceIdentity identity = IdentityOf(v1, remoteIp);
            if (isHeartbeat)
            {
                // The generic identity fence applies to the heartbeat (a higher generation with a
                // dynamic identity change rebinds exactly like a watch; an endpoint change fails
                // closed - the approval-gated rebind endpoint owns the expansion).
                int fenceStatus;
                string fenceError;
                if (!ApplyIdentityFence(identity, out fenceStatus, out fenceError))
                {
                    WriteTerminal(writer, _responses.BuildError(v1, fenceStatus, fenceError, 0L));
                    return;
                }
                HandleHeartbeat(v1, parsed, writer, remoteIp);
                return;
            }
            HandleRebindPost(v1, writer, identity, remoteIp);
        }

        /// <summary>
        /// The authenticated heartbeat (spec 9.1): update the per-device report state under the
        /// identityGeneration/cacheSeq fencing, then answer the ack. While heartbeatV1Enabled is
        /// OFF (the default, Task 12's rollout gate) the ack is the signed 204 carrying the
        /// current tuple headers with an empty body; while ON it is the metadata-only signed 200
        /// ack carrying the negotiated heartbeatIntervalMs (never business policy - the client
        /// validates it with the dedicated heartbeat-path schema).
        /// </summary>
        private void HandleHeartbeat(WatchV1Request v1, ParsedHeartbeat parsed,
            WatchV1HttpResponseWriter writer, string remoteIp)
        {
            WatchV1EffectiveTuple current = _publisher.LookupEffective(v1.DeviceId);
            if (current == null)
            {
                WriteTerminal(writer, _responses.BuildError(v1, 503, "unavailable", 0L));
                return;
            }
            // Task 14 (Task 12 gate 3): clamp the REPORTED interval into 15000..120000 BEFORE it
            // enters the report state and the online-window computation - a provisioned client
            // cannot stretch its own online window; the correction is observable.
            long reportedInterval = parsed.HeartbeatIntervalMs;
            long clampedInterval = WatchV1HeartbeatNegotiation.ClampIntervalMs(reportedInterval);
            if (clampedInterval != reportedInterval)
            {
                parsed.HeartbeatIntervalMs = clampedInterval;
                Interlocked.Increment(ref _heartbeatIntervalCorrections);
            }
            _reports.ApplyReport(v1.DeviceId, v1.IdentityGeneration, parsed, _wallClock.UtcNowUnixMs);
            WriteTerminal(writer, HeartbeatV1Enabled
                ? _responses.BuildHeartbeatAck(v1, current)
                : _responses.BuildUnchanged(v1, current));
        }

        /// <summary>
        /// The approval-gated rebind (spec 11.1): a strictly higher identityGeneration plus ONE
        /// reserved one-time approval whose allowed endpoint covers the OBSERVED socket
        /// RemoteEndPoint (never a self-reported or forwarded value), then the rebind mutation (R)
        /// strictly before the response, then the FULL effective snapshot 200. Task 11 fix round
        /// 1 I2 / Task 14: the consumption commits AFTER the mutation - a FAILED mutation
        /// RELEASES the reservation (observable MutationReleases), never a silently burnt
        /// approval.
        /// Final fix wave (spec 5.1 rule 3 / final review): (a) an OBSERVED peer inside the
        /// EXISTING exact IP or the ADMIN-configured restricted rules needs NO one-time approval -
        /// the rebind proceeds directly (a DHCP/NAT address change inside the admin range is not
        /// an expansion); (b) the old identity's pending is cancelled FIRST (spec 5.3) with a
        /// signed 409 stale_identity built from the PENDING'S OWN request/path/correlation
        /// (never this rebind's) so the pending's client can verify its own cancellation.
        /// </summary>
        private void HandleRebindPost(WatchV1Request v1, WatchV1HttpResponseWriter writer,
            WatchV1DeviceIdentity identity, string remoteIp)
        {
            int fenceStatus;
            string fenceError;
            if (!ApplyRebindFence(identity, out fenceStatus, out fenceError))
            {
                WriteTerminal(writer, _responses.BuildError(v1, fenceStatus, fenceError, 0L));
                return;
            }
            // An observed peer inside the EXISTING exact IP or the ADMIN-configured restricted
            // rules needs no one-time approval (the rule check happens BEFORE the mutation, so a
            // refused request never burns an approval).
            WatchV1RebindReservation reservation = null;
            if (!EndpointRulesCover(AcceptedBindingOf(v1.DeviceId), v1.DeviceId, remoteIp))
            {
                string consumeReason;
                reservation = _approvals.TryReserve(v1.DeviceId, remoteIp, out consumeReason);
                if (reservation == null)
                {
                    // The approval is missing, expired, consumed, issued for another device, or does
                    // not cover the observed socket peer: fail closed, binding untouched, approval NOT
                    // consumed (the reserve happens BEFORE the mutation).
                    WriteTerminal(writer, _responses.BuildError(v1, 403, "endpoint_forbidden", 0L));
                    return;
                }
            }
            // Cancel the old identity's pending FIRST (spec 5.3) with the pending's OWN
            // correlation: the pending's client validates the 409 against its own
            // requestId/nonce/clientWatchId/path, so it can verify and drop its request instead
            // of failing its own verification on a rebind-correlated response.
            _registry.CancelDeviceStale(v1.DeviceId);
            int rebindStatus;
            string rebindError;
            if (!RebindLocked(identity, out rebindStatus, out rebindError))
            {
                // The mutation failed: RELEASE the reservation explicitly - the approval is NOT
                // consumed and stays usable for the retry (never a silent burn). A rules-covered
                // rebind has no reservation to release.
                if (reservation != null) _approvals.Release(reservation, rebindError);
                WriteTerminal(writer, _responses.BuildError(v1, rebindStatus, rebindError, 0L));
                return;
            }
            // The mutation committed: consume the reserved approval NOW (the commit may only
            // miss after a crash - an observable CommitMiss in that corner, never a burnt
            // approval on the mutation path).
            if (reservation != null && !_approvals.Commit(reservation))
            {
                NetGuard.Server.Program.WatchV1NoteHttpFault(
                    new InvalidOperationException("rebind approval commit missed after a committed mutation"));
            }
            WatchV1EffectiveTuple current = _publisher.LookupEffective(v1.DeviceId);
            WriteTerminal(writer, current == null
                ? _responses.BuildError(v1, 503, "unavailable", 0L)
                : _responses.BuildChanged(v1, current));
        }

        /// <summary>
        /// The rebind-mode identity fence: a strictly HIGHER identityGeneration is required (equal:
        /// 409 identity_conflict, lower: 409 stale_identity); the approval and the mutation - not
        /// the fence - decide the binding below. A cold fence classifies against the durable
        /// binding; an unbound device takes its first registration through this approval-gated flow.
        /// </summary>
        private bool ApplyRebindFence(WatchV1DeviceIdentity identity, out int status, out string errorCode)
        {
            status = 0;
            errorCode = "";
            if (!_publisher.IsUsable)
            {
                status = 503;
                errorCode = "unavailable";
                return false;
            }
            lock (_fence.StripeOf(identity.DeviceId))
            {
                WatchV1DeviceIdentity accepted;
                _fence.TryGet(identity.DeviceId, out accepted);
                if (accepted == null)
                {
                    bool bound = _publisher.LookupEffective(identity.DeviceId) != null;
                    if (!bound)
                    {
                        // First registration through the approval-gated rebind flow.
                        return true;
                    }
                    // Cold fence: classify against the durable binding generation.
                    accepted = _publisher.LookupBinding(identity.DeviceId);
                    if (accepted == null)
                    {
                        // A tuple without a binding is inconsistent durable state: fail closed.
                        status = 503;
                        errorCode = "unavailable";
                        return false;
                    }
                }
                if (identity.IdentityGeneration < accepted.IdentityGeneration)
                {
                    status = 409;
                    errorCode = "stale_identity";
                    return false;
                }
                if (identity.IdentityGeneration == accepted.IdentityGeneration)
                {
                    // Spec 11.1: a rebind requires a higher identityGeneration.
                    status = 409;
                    errorCode = "identity_conflict";
                    return false;
                }
                return true;
            }
        }

        /// <summary>
        /// Task 11: strict POST transport/schema validation. The common correlation fields travel
        /// in the query (the transport's uniform URL; the correlation triple is attempt-derived and
        /// cannot be pre-built into the body); the endpoint-specific report fields travel in the
        /// strict JSON body. The body's report fields must agree with the query's tuple values.
        /// Returns null on success or the error code.
        /// </summary>
        /// <summary>
        /// Task 11 fix round 1 (C1/spec 6.1): strict POST transport/schema validation. A POST
        /// carries ALL common fields - including the attempt-derived correlation triple - in the
        /// JSON top level; the URL is ONLY the base+path and a NON-EMPTY QUERY IS REJECTED (the
        /// old query-carried shape is gone, there is no dual protocol). The heartbeat body
        /// materializes the canonical policyId/effectiveRev/effectiveHash from its
        /// policyId/appliedRev/appliedHash; the rebind body carries the tuple under its own names.
        /// Returns null on success or the error code.
        /// </summary>
        private string ParsePostRequest(HttpListenerRequest request, WatchV1Request v1,
            bool isHeartbeat, out ParsedHeartbeat parsed)
        {
            parsed = null;
            // A best-effort single-decoded identity FROM THE BODY so a rejected request still
            // resolves the signing key and echoes its correlation fields (spec 6.3) - this runs
            // BEFORE the query check so even the rejected old query-carried shape gets its
            // signed 400.
            string bodyText = Encoding.UTF8.GetString(v1.Body);
            v1.KeyId = Header(request, "X-NetGuard-Key-Id");
            if (v1.KeyId != null && !WatchV1Ids.ValidIdentifier(v1.KeyId)) v1.KeyId = null;
            string lenientDevice = LenientBodyValue(bodyText, "deviceId");
            if (lenientDevice != null && WatchV1Ids.ValidIdentifier(lenientDevice)) v1.DeviceId = lenientDevice;
            string lenientRequest = LenientBodyValue(bodyText, "requestId");
            if (lenientRequest != null && WatchV1Ids.ValidHex32(lenientRequest)) v1.RequestId = lenientRequest;
            string lenientWatch = LenientBodyValue(bodyText, "clientWatchId");
            if (lenientWatch != null && WatchV1Ids.ValidHex32(lenientWatch)) v1.ClientWatchId = lenientWatch;
            string lenientNonce = Header(request, "X-NetGuard-Nonce");
            if (lenientNonce != null && WatchV1Ids.ValidHex32(lenientNonce)) v1.Nonce = lenientNonce;
            string lenientGeneration = LenientBodyValue(bodyText, "identityGeneration");
            if (lenientGeneration != null)
            {
                try
                {
                    long generation = WatchV1StrictJson.Int64(lenientGeneration);
                    if (generation >= 0L) v1.IdentityGeneration = generation;
                }
                catch (Exception) { }
            }
            string query;
            try { query = request.Url != null ? request.Url.Query : null; }
            catch (Exception) { return "bad_request"; }
            if (query != null && query.Length > 0) return "bad_request";
            // Transport bounds (spec 6.1): URI <= 4096 bytes, POST body <= 64 KiB, JSON content type.
            if (UriByteLength(request) > MaxUriBytes) return "too_large";
            if (v1.Body.Length == 0) return "bad_request";
            if (v1.Body.Length > MaxPostBodyBytes) return "too_large";
            if (!IsPostJsonContentType(request.ContentType)) return "bad_request";
            // Authentication headers (spec 6.1).
            string keyId = Header(request, "X-NetGuard-Key-Id");
            if (keyId == null || !WatchV1Ids.ValidIdentifier(keyId)) return "bad_request";
            v1.KeyId = keyId;
            string timestamp = Header(request, "X-NetGuard-Timestamp");
            if (timestamp == null) return "bad_request";
            try { WatchV1Time.ParseTimestampUnixMs(timestamp); }
            catch (Exception) { return "bad_request"; }
            v1.Timestamp = timestamp;
            string nonce = Header(request, "X-NetGuard-Nonce");
            if (nonce == null || !WatchV1Ids.ValidHex32(nonce)) return "bad_request";
            v1.Nonce = nonce;
            string signature = Header(request, "X-NetGuard-Signature");
            if (signature == null || signature.Trim().Length == 0) return "bad_request";
            // The strict body schema: ALL common and endpoint fields from the JSON top level.
            IDictionary<string, object> bodyValues;
            try
            {
                bodyValues = WatchV1StrictJson.ParseObject(v1.Body,
                    isHeartbeat ? HeartbeatBodyFields : RebindBodyFields);
            }
            catch (Exception)
            {
                return "bad_request";
            }
            try
            {
                if (!BodyInt64Equals(bodyValues, "watchVersion", 1L)) return "bad_request";
                v1.WatchVersion = 1;
                string parsedDeviceId = BodyTextOf(bodyValues, "deviceId");
                if (!WatchV1Ids.ValidIdentifier(parsedDeviceId)) return "bad_request";
                v1.DeviceId = parsedDeviceId;
                string parsedHostname = BodyTextOf(bodyValues, "hostname");
                if (!ValidText(parsedHostname, 256)) return "bad_request";
                v1.Hostname = parsedHostname;
                string parsedUsername = BodyTextOf(bodyValues, "username");
                if (!ValidText(parsedUsername, 256)) return "bad_request";
                v1.Username = parsedUsername;
                long sessionIdValue;
                if (!TryBodyInt64Of(bodyValues, "sessionId", 0L, out sessionIdValue)) return "bad_request";
                v1.SessionId = sessionIdValue;
                long logonIdValue;
                if (!TryBodyInt64Of(bodyValues, "logonId", 0L, out logonIdValue)) return "bad_request";
                v1.LogonId = logonIdValue;
                long generationValue;
                if (!TryBodyInt64Of(bodyValues, "identityGeneration", 1L, out generationValue)) return "bad_request";
                v1.IdentityGeneration = generationValue;
                v1.TimeoutMs = 0;
                string parsedClientWatchId = BodyTextOf(bodyValues, "clientWatchId");
                if (!WatchV1Ids.ValidHex32(parsedClientWatchId)) return "bad_request";
                v1.ClientWatchId = parsedClientWatchId;
                string parsedRequestId = BodyTextOf(bodyValues, "requestId");
                if (!WatchV1Ids.ValidHex32(parsedRequestId)) return "bad_request";
                v1.RequestId = parsedRequestId;
                long requestSeqValue;
                if (!TryBodyInt64Of(bodyValues, "requestSeq", 1L, out requestSeqValue)) return "bad_request";
                v1.RequestSeq = requestSeqValue;
                string parsedPolicyId = BodyTextOf(bodyValues, "policyId");
                if (!ValidPolicyId(parsedPolicyId)) return "bad_request";
                v1.Tuple.PolicyId = parsedPolicyId;
                if (!isHeartbeat)
                {
                    // The rebind body carries the tuple under its own same-name fields.
                    long effectiveRevValue;
                    if (!TryBodyInt64Of(bodyValues, "effectiveRev", 0L, out effectiveRevValue)) return "bad_request";
                    v1.Tuple.EffectiveRev = effectiveRevValue;
                    string parsedEffectiveHash = BodyTextOf(bodyValues, "effectiveHash");
                    if (!ValidEffectiveHash(parsedEffectiveHash)) return "bad_request";
                    v1.Tuple.EffectiveHash = parsedEffectiveHash;
                    return null;
                }
                // The heartbeat report (spec 9.1): the canonical policyId/effectiveRev/effectiveHash
                // materialize from the body's policyId/appliedRev/appliedHash.
                ParsedHeartbeat report = new ParsedHeartbeat();
                report.PolicyId = parsedPolicyId;
                long appliedRevValue;
                if (!TryBodyInt64Of(bodyValues, "appliedRev", 0L, out appliedRevValue)) return "bad_request";
                v1.Tuple.EffectiveRev = appliedRevValue;
                report.AppliedRev = appliedRevValue;
                string parsedAppliedHash = BodyTextOf(bodyValues, "appliedHash");
                if (parsedAppliedHash == null) return "bad_request";
                report.AppliedHash = parsedAppliedHash;
                v1.Tuple.EffectiveHash = parsedAppliedHash;
                object protocol;
                if (!bodyValues.TryGetValue("policyProtocol", out protocol) || !(protocol is string)) return "bad_request";
                report.PolicyProtocol = (string)protocol;
                if (report.PolicyProtocol != ProtocolWatchV1 && report.PolicyProtocol != ProtocolLegacy) return "bad_request";
                object state;
                if (!bodyValues.TryGetValue("identityState", out state) || !(state is string)) return "bad_request";
                report.IdentityState = (string)state;
                if (report.IdentityState != StateReady && report.IdentityState != StateIdentityPending
                    && report.IdentityState != StateRevoked) return "bad_request";
                long cacheSeq;
                if (!TryBodyInt64Of(bodyValues, "cacheSeq", 1L, out cacheSeq)) return "bad_request";
                report.CacheSeq = cacheSeq;
                long intervalMs;
                if (!TryBodyInt64Of(bodyValues, "heartbeatIntervalMs", 1L, out intervalMs)) return "bad_request";
                report.HeartbeatIntervalMs = intervalMs;
                object identityHash;
                if (!bodyValues.TryGetValue("identityHash", out identityHash) || !(identityHash is string)) return "bad_request";
                report.IdentityHash = (string)identityHash;
                if (report.IdentityHash.Length != 64) return "bad_request";
                for (int i = 0; i < report.IdentityHash.Length; i++)
                {
                    char c = report.IdentityHash[i];
                    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return "bad_request";
                }
                object capabilities;
                if (!bodyValues.TryGetValue("agentCapabilities", out capabilities) || !(capabilities is string)) return "bad_request";
                report.AgentCapabilities = (string)capabilities;
                if (!ValidCapabilities(report.AgentCapabilities)) return "bad_request";
                // The ready/pending tuple rules (spec 9.1, fix round 1 I1): the protocol decides
                // the hash namespace (禁止混用). A watch-v1 READY report carries the exact applied
                // sha256 tuple; pending and revoked carry 0/empty. A LEGACY READY report carries
                // either the EMPTY v1 tuple (the Task 8 wire rules pin a legacy cache's watch_
                // tuple empty) or a LEGAL legacy pair (a legacy policyId, an int32 rev, an empty
                // or 16-char UPPERCASE FNV hash) - diagnostics only, never the v1 applied state;
                // a SHA-256 hash NEVER mixes into the legacy namespace.
                if (report.PolicyProtocol == ProtocolWatchV1 && report.IdentityState == StateReady)
                {
                    if (report.PolicyId.Length == 0 || report.AppliedRev < 1L || report.AppliedHash.Length != 71
                        || !ValidEffectiveHash(report.AppliedHash)) return "bad_request";
                }
                else if (report.IdentityState != StateReady)
                {
                    if (report.PolicyId.Length != 0 || report.AppliedRev != 0L || report.AppliedHash.Length != 0) return "bad_request";
                }
                else if (report.PolicyProtocol == ProtocolLegacy)
                {
                    bool emptyTuple = report.PolicyId.Length == 0 && report.AppliedRev == 0L
                        && report.AppliedHash.Length == 0;
                    bool legacyPair = report.PolicyId.Length > 0 && report.AppliedRev >= 1L
                        && report.AppliedRev <= int.MaxValue && IsValidLegacyAppliedHash(report.AppliedHash);
                    if (!emptyTuple && !legacyPair) return "bad_request";
                }
                else
                {
                    return "bad_request";
                }
                parsed = report;
                return null;
            }
            catch (Exception)
            {
                return "bad_request";
            }
        }

        /// <summary>A strict JSON body string field (typed string, never a number or bool).</summary>
        private static string BodyTextOf(IDictionary<string, object> bodyValues, string key)
        {
            object value;
            if (!bodyValues.TryGetValue(key, out value) || !(value is string)) return null;
            return (string)value;
        }

        /// <summary>
        /// Fix round 1 (I1): the legal legacy applied-hash form - empty or the 16-char UPPERCASE
        /// FNV X16 pair the legacy ComputePolicyHash produces; a SHA-256 form never matches.
        /// </summary>
        private static bool IsValidLegacyAppliedHash(string value)
        {
            if (value == null) return false;
            if (value.Length == 0) return true;
            if (value.Length != 16) return false;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) return false;
            }
            return true;
        }

        /// <summary>A strict JSON body integer: typed long (never a string), exactly the expected value.</summary>
        private static bool BodyInt64Equals(IDictionary<string, object> bodyValues, string key, long expected)
        {
            object value;
            if (!bodyValues.TryGetValue(key, out value) || !(value is long)) return false;
            return (long)value == expected;
        }

        /// <summary>A strict JSON body integer: typed long (never a string), at least the minimum.</summary>
        private static bool TryBodyInt64Of(IDictionary<string, object> bodyValues, string key, long minimum, out long result)
        {
            result = 0L;
            object value;
            if (!bodyValues.TryGetValue(key, out value) || !(value is long)) return false;
            result = (long)value;
            return result >= minimum;
        }

        /// <summary>Spec 9.1: agentCapabilities is a comma-separated token list containing policyWatchV1.</summary>
        private static bool ValidCapabilities(string capabilities)
        {
            if (capabilities == null || capabilities.Length == 0 || capabilities.Length > 512) return false;
            string[] tokens = capabilities.Split(',');
            if (tokens.Length > 16) return false;
            bool hasWatchV1 = false;
            for (int i = 0; i < tokens.Length; i++)
            {
                string token = tokens[i].Trim();
                if (token.Length == 0 || token.Length > 64) return false;
                for (int c = 0; c < token.Length; c++)
                {
                    char ch = token[c];
                    bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
                        || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.';
                    if (!ok) return false;
                }
                if (string.Equals(token, CapabilityPolicyWatchV1, StringComparison.Ordinal)) hasWatchV1 = true;
            }
            return hasWatchV1;
        }

        private static bool IsPostJsonContentType(string contentType)
        {
            if (contentType == null) return false;
            int separator = contentType.IndexOf(';');
            string mediaType = (separator < 0 ? contentType : contentType.Substring(0, separator)).Trim();
            return string.Equals(mediaType, "application/json", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>The validated heartbeat report fields (spec 9.1).</summary>
        internal sealed class ParsedHeartbeat
        {
            internal string PolicyId = "";
            internal long AppliedRev;
            internal string AppliedHash = "";
            internal string PolicyProtocol = "";
            internal long CacheSeq;
            internal string IdentityState = "";
            internal string IdentityHash = "";
            internal string AgentCapabilities = "";
            internal long HeartbeatIntervalMs;
        }

        /// <summary>
        /// Handle one detected v1 request. Always owns the response lifecycle end to end:
        /// a parked pending belongs to the registry from TryRegister on, and every other
        /// outcome is written through the request's own async writer. Never throws.
        /// </summary>
        public bool TryHandle(HttpListenerContext context)
        {
            try
            {
                Handle(context);
            }
            catch (Exception ex)
            {
                try { context.Response.Abort(); }
                catch (Exception) { }
                NetGuard.Server.Program.WatchV1NoteHttpFault(ex);
            }
            return true;
        }

        private void Handle(HttpListenerContext context)
        {
            HttpListenerRequest request = context.Request;
            string path;
            try { path = request.Url.AbsolutePath.ToLowerInvariant(); }
            catch (Exception) { path = ""; }
            string remoteIp = request.RemoteEndPoint != null
                ? request.RemoteEndPoint.Address.ToString() : "";

            WatchV1Request v1 = new WatchV1Request();
            v1.Method = "GET";
            v1.Path = CanonicalPathOf(path);

            string parseError = ParseRequest(request, v1);
            WatchV1SigningKey key = null;
            if (WatchV1Ids.ValidIdentifier(v1.DeviceId) && WatchV1Ids.ValidIdentifier(v1.KeyId))
            {
                // The signing key is resolved whenever the identifiers are parseable, so a
                // transport/schema failure for a known device still gets a signed error.
                key = _store.ReadSigningKey(v1.DeviceId, v1.KeyId);
            }
            WatchV1HttpResponseWriter writer = new WatchV1HttpResponseWriter(context.Response,
                key != null ? key.Secret : null, _writeTimeoutMs);

            if (parseError != null)
            {
                // Transport/schema failure. Signed only when the keyId resolves to a
                // device-reserved key; otherwise the unsigned untrusted-network shape.
                int parseStatus = parseError == "too_large" ? 413 : 400;
                WriteTerminal(writer, key != null
                    ? _responses.BuildError(v1, parseStatus, parseError, 0L)
                    : UnsignedError(v1, parseStatus, parseError));
                return;
            }

            if (key == null)
            {
                // Unknown key: unsigned 401, an untrusted network failure - no time, no
                // revision, no identity instruction, no credential change.
                WriteTerminal(writer, UnsignedError(v1, 401, "unknown_key"));
                return;
            }

            // Device HMAC, executed independently of any admin token/cookie.
            byte[] signature = DecodeSignatureHeader(request);
            byte[] computed;
            using (System.Security.Cryptography.HMACSHA256 hmac =
                new System.Security.Cryptography.HMACSHA256(key.Secret))
            {
                computed = hmac.ComputeHash(WatchV1Canonical.RequestBytes(v1));
            }
            if (signature == null || !WatchV1Crypto.FixedTimeEquals(signature, computed))
            {
                WriteTerminal(writer, _responses.BuildError(v1, 401, "signature_invalid", 0L));
                return;
            }

            // Durable replay admission (Task 2): nonce/requestId, clock skew, revocation.
            WatchV1Admission admission = _store.TryAdmit(v1, remoteIp, new byte[0]);
            if (!admission.Accepted)
            {
                WriteTerminal(writer, admission.SignedError != null
                    ? admission.SignedError.Response
                    : UnsignedError(v1, admission.Status == 0 ? 503 : admission.Status,
                        admission.ErrorCode == null ? "unavailable" : admission.ErrorCode));
                return;
            }

            if (IsShutdown)
            {
                WriteTerminal(writer, _responses.BuildError(v1, 503, "maintenance", 1000L));
                return;
            }

            // Task 11: the pre-dispatch revocation check closes the admitted-before-revocation
            // window for the GET endpoints too (a revoked device must not start a new 200 write).
            if (_store.IsRevoked(v1.DeviceId))
            {
                WriteTerminal(writer, _responses.BuildError(v1, 403, "device_revoked", 0L));
                return;
            }

            // Task 11 fix round 1 (I3): the REVOKING window - BeginRevoke went up but the durable
            // tombstone has not committed: every endpoint answers the signed 503 maintenance, no
            // new 200/204 write may start for the device.
            if (_registry.IsRevoking(v1.DeviceId))
            {
                WriteTerminal(writer, _responses.BuildError(v1, 503, "maintenance", 1000L));
                return;
            }

            // Identity fence + authenticated rebind, strictly before watch registration.
            WatchV1DeviceIdentity identity = IdentityOf(v1, remoteIp);
            int fenceStatus;
            string fenceError;
            if (!ApplyIdentityFence(identity, out fenceStatus, out fenceError))
            {
                WriteTerminal(writer, _responses.BuildError(v1, fenceStatus, fenceError, 0L));
                return;
            }

            if (v1.Path == PathVersion)
            {
                WatchV1EffectiveTuple current = _publisher.LookupEffective(v1.DeviceId);
                WriteTerminal(writer, current == null
                    ? _responses.BuildError(v1, 503, "unavailable", 0L)
                    : _responses.BuildVersion(v1, current));
                return;
            }
            if (v1.Path == PathFullPolicy)
            {
                WatchV1EffectiveTuple current = _publisher.LookupEffective(v1.DeviceId);
                WriteTerminal(writer, current == null
                    ? _responses.BuildError(v1, 503, "unavailable", 0L)
                    : _responses.BuildChanged(v1, current));
                return;
            }

            // Watch: from here the registry owns the writer (parked pending, immediate 200,
            // or a written rejection) - never the legacy synchronous close path.
            _registry.TryRegister(v1, writer);
        }

        private static void WriteTerminal(WatchV1HttpResponseWriter writer, WatchV1Response response)
        {
            try
            {
                writer.BeginWrite(response, delegate(Exception error)
                {
                    try { writer.Dispose(); }
                    catch (Exception) { }
                });
            }
            catch (Exception)
            {
                try { writer.Dispose(); }
                catch (Exception) { }
            }
        }

        /// <summary>
        /// The unsigned error shape (spec 6.4): no serverTimeUtc, no tuple, no signed
        /// headers - the client treats it as an untrusted network failure.
        /// </summary>
        private static WatchV1Response UnsignedError(WatchV1Request request, int status, string errorCode)
        {
            WatchV1Response response = new WatchV1Response();
            response.Status = status;
            response.Path = request.Path;
            response.RequestId = request.RequestId;
            response.Nonce = request.Nonce;
            response.ClientWatchId = request.ClientWatchId;
            response.IdentityGeneration = request.IdentityGeneration;
            response.ServerTimeUtc = "";
            response.Tuple = new WatchV1Tuple();
            response.ErrorCode = errorCode;
            response.RetryAfterMs = 0L;
            StringBuilder text = new StringBuilder(128);
            text.Append("{\"watchVersion\":").Append(request.WatchVersion.ToString(System.Globalization.CultureInfo.InvariantCulture))
                .Append(",\"requestId\":").Append(WatchJsonString(request.RequestId))
                .Append(",\"errorCode\":").Append(WatchJsonString(errorCode))
                .Append(",\"retryAfterMs\":0}");
            response.Body = new UTF8Encoding(false, true).GetBytes(text.ToString());
            return response;
        }

        private static string WatchJsonString(string value)
        {
            StringBuilder text = new StringBuilder((value ?? "").Length + 2);
            text.Append('"');
            if (value != null)
            {
                for (int i = 0; i < value.Length; i++)
                {
                    char c = value[i];
                    if (c == '"' || c == '\\') { text.Append('\\').Append(c); continue; }
                    if (c < 0x20)
                    {
                        text.Append("\\u").Append(((int)c).ToString("x4", System.Globalization.CultureInfo.InvariantCulture));
                        continue;
                    }
                    text.Append(c);
                }
            }
            text.Append('"');
            return text.ToString();
        }

        private static byte[] DecodeSignatureHeader(HttpListenerRequest request)
        {
            string header;
            try { header = request.Headers["X-NetGuard-Signature"]; }
            catch (Exception) { return null; }
            if (header == null || header.Trim().Length == 0) return null;
            try
            {
                byte[] signature = Convert.FromBase64String(header.Trim());
                return signature.Length == 32 ? signature : null;
            }
            catch (Exception)
            {
                return null;
            }
        }

        private static string CanonicalPathOf(string loweredPath)
        {
            if (loweredPath == PathWatch) return PathWatch;
            if (loweredPath == PathVersion) return PathVersion;
            return PathFullPolicy;
        }

        /// <summary>
        /// Strict transport validation: the transport bounds first (GET body empty, URI
        /// bounded by 4096 bytes), then the raw query (no lenient merge, one percent-decode,
        /// unknown and duplicate fields rejected), then the required headers. A best-effort
        /// single-decoded identity is extracted before the strict parse so a rejected request
        /// still resolves the signing key and echoes its correlation fields (spec 6.3).
        /// Returns null on success or the error code.
        /// </summary>
        private string ParseRequest(HttpListenerRequest request, WatchV1Request v1)
        {
            string query;
            try { query = request.Url != null ? request.Url.Query : null; }
            catch (Exception) { return "bad_request"; }
            if (query == null) query = "";
            bool isWatch = v1.Path == PathWatch;
            // A query the strict parser rejects can still resolve the signing key so the
            // 400/413 is signed (spec 6.1: unknown or duplicate fields return a signed 400)
            // and echo whatever correlation fields a single decode can extract safely.
            v1.KeyId = Header(request, "X-NetGuard-Key-Id");
            if (v1.KeyId != null && !WatchV1Ids.ValidIdentifier(v1.KeyId)) v1.KeyId = null;
            string lenientDevice = LenientQueryValue(query, "deviceId");
            if (lenientDevice != null && WatchV1Ids.ValidIdentifier(lenientDevice)) v1.DeviceId = lenientDevice;
            string lenientRequest = LenientQueryValue(query, "requestId");
            if (lenientRequest != null && WatchV1Ids.ValidHex32(lenientRequest)) v1.RequestId = lenientRequest;
            string lenientWatch = LenientQueryValue(query, "clientWatchId");
            if (lenientWatch != null && WatchV1Ids.ValidHex32(lenientWatch)) v1.ClientWatchId = lenientWatch;
            string lenientNonce = Header(request, "X-NetGuard-Nonce");
            if (lenientNonce != null && WatchV1Ids.ValidHex32(lenientNonce)) v1.Nonce = lenientNonce;
            string lenientGeneration = LenientQueryValue(query, "identityGeneration");
            if (lenientGeneration != null)
            {
                try
                {
                    long generation = WatchV1StrictJson.Int64(lenientGeneration);
                    if (generation >= 0L) v1.IdentityGeneration = generation;
                }
                catch (Exception) { }
            }
            // Transport bounds (spec 6.1), enforced for any request shape before the strict
            // parse: a GET body must be empty and the URI is bounded by 4096 bytes. The
            // lenient identity above resolves the signing key so the 400/413 is signed.
            if (request.HasEntityBody || request.ContentLength64 > 0) return "bad_request";
            if (UriByteLength(request) > MaxUriBytes) return "too_large";
            IDictionary<string, string> values;
            try
            {
                values = WatchV1StrictJson.ParseQuery(query, isWatch ? WatchQueryFields : FixedPolicyQueryFields);
            }
            catch (Exception)
            {
                return "bad_request";
            }
            string timeoutError = null;
            try
            {
                if (WatchV1StrictJson.Int64(Value(values, "watchVersion")) != 1L) return "bad_request";
                v1.WatchVersion = 1;
                v1.DeviceId = Value(values, "deviceId");
                if (!WatchV1Ids.ValidIdentifier(v1.DeviceId)) return "bad_request";
                v1.Hostname = Value(values, "hostname");
                if (!ValidText(v1.Hostname, 256)) return "bad_request";
                v1.Username = Value(values, "username");
                if (!ValidText(v1.Username, 256)) return "bad_request";
                v1.SessionId = WatchV1StrictJson.Int64(Value(values, "sessionId"));
                if (v1.SessionId < 0L) return "bad_request";
                v1.LogonId = WatchV1StrictJson.Int64(Value(values, "logonId"));
                if (v1.LogonId < 0L) return "bad_request";
                v1.IdentityGeneration = WatchV1StrictJson.Int64(Value(values, "identityGeneration"));
                if (v1.IdentityGeneration < 1L) return "bad_request";
                v1.Tuple.PolicyId = Value(values, "policyId");
                if (!ValidPolicyId(v1.Tuple.PolicyId)) return "bad_request";
                v1.Tuple.EffectiveRev = WatchV1StrictJson.Int64(Value(values, "effectiveRev"));
                if (v1.Tuple.EffectiveRev < 0L) return "bad_request";
                v1.Tuple.EffectiveHash = Value(values, "effectiveHash");
                if (!ValidEffectiveHash(v1.Tuple.EffectiveHash)) return "bad_request";
                if (isWatch)
                {
                    string timeout;
                    if (values.TryGetValue("timeoutMs", out timeout))
                    {
                        long timeoutMs = WatchV1StrictJson.Int64(timeout);
                        if (timeoutMs < MinWatchTimeoutMs || timeoutMs > MaxWatchTimeoutMs)
                        {
                            // Recorded, not returned: the rest of the request is still parsed so
                            // the signed 400 can echo a fully materialized identity.
                            timeoutError = "timeout_out_of_range";
                        }
                        else
                        {
                            v1.TimeoutMs = (int)timeoutMs;
                        }
                    }
                    else
                    {
                        v1.TimeoutMs = (int)DefaultWatchTimeoutMs;
                    }
                }
                else
                {
                    v1.TimeoutMs = 0;
                }
                v1.ClientWatchId = Value(values, "clientWatchId");
                if (!WatchV1Ids.ValidHex32(v1.ClientWatchId)) return "bad_request";
                v1.RequestId = Value(values, "requestId");
                if (!WatchV1Ids.ValidHex32(v1.RequestId)) return "bad_request";
                v1.RequestSeq = WatchV1StrictJson.Int64(Value(values, "requestSeq"));
                if (v1.RequestSeq < 1L) return "bad_request";
            }
            catch (Exception)
            {
                return "bad_request";
            }
            // Authentication headers (spec 6.1).
            string keyId = Header(request, "X-NetGuard-Key-Id");
            if (keyId == null || !WatchV1Ids.ValidIdentifier(keyId)) return "bad_request";
            v1.KeyId = keyId;
            string timestamp = Header(request, "X-NetGuard-Timestamp");
            if (timestamp == null) return "bad_request";
            try { WatchV1Time.ParseTimestampUnixMs(timestamp); }
            catch (Exception) { return "bad_request"; }
            v1.Timestamp = timestamp;
            string nonce = Header(request, "X-NetGuard-Nonce");
            if (nonce == null || !WatchV1Ids.ValidHex32(nonce)) return "bad_request";
            v1.Nonce = nonce;
            string signature = Header(request, "X-NetGuard-Signature");
            if (signature == null || signature.Trim().Length == 0) return "bad_request";
            v1.Body = new byte[0];
            return timeoutError;
        }

        private static string Value(IDictionary<string, string> values, string key)
        {
            string value;
            if (!values.TryGetValue(key, out value)) throw new FormatException("missing query field: " + key);
            return value;
        }

        /// <summary>
        /// Best-effort single percent-decoded query value for signing a rejected query's
        /// error (spec 6.3): first occurrence only, never used for business processing.
        /// </summary>
        private static string LenientQueryValue(string query, string key)
        {
            try
            {
                if (query == null || query.Length == 0) return null;
                if (query[0] == '?') query = query.Substring(1);
                string[] parts = query.Split('&');
                for (int i = 0; i < parts.Length; i++)
                {
                    int equals = parts[i].IndexOf('=');
                    if (equals <= 0) continue;
                    string name = LenientPercentDecode(parts[i].Substring(0, equals));
                    if (name != key) continue;
                    string value = LenientPercentDecode(parts[i].Substring(equals + 1));
                    return value != null && value.Length <= 128 ? value : null;
                }
                return null;
            }
            catch (Exception)
            {
                return null;
            }
        }

        /// <summary>
        /// Best-effort lenient JSON value extraction FROM A POST BODY for signing a rejected
        /// request's error (spec 6.3): first occurrence only, never used for business processing
        /// (the strict body parse decides everything after it).
        /// </summary>
        private static string LenientBodyValue(string json, string key)
        {
            try
            {
                if (json == null || json.Length == 0) return null;
                int index = json.IndexOf("\"" + key + "\":", StringComparison.Ordinal);
                if (index < 0) return null;
                index += key.Length + 3;
                while (index < json.Length && (json[index] == ' ' || json[index] == '\t')) index++;
                if (index >= json.Length) return null;
                if (json[index] == '"')
                {
                    index++;
                    int end = json.IndexOf('"', index);
                    if (end < 0) return null;
                    string text = json.Substring(index, end - index);
                    return text.Length <= 128 ? text : null;
                }
                int stop = index;
                while (stop < json.Length && json[stop] != ',' && json[stop] != '}'
                    && json[stop] != '\n' && json[stop] != '\r' && json[stop] != ' ')
                {
                    stop++;
                }
                string raw = json.Substring(index, stop - index).Trim();
                return raw.Length <= 128 ? raw : null;
            }
            catch (Exception)
            {
                return null;
            }
        }

        private static string LenientPercentDecode(string value)
        {
            if (value == null || value.IndexOf('%') < 0) return value;
            byte[] bytes = Encoding.UTF8.GetBytes(value);
            MemoryStream decoded = new MemoryStream();
            for (int i = 0; i < bytes.Length; i++)
            {
                if (bytes[i] == '%' && i + 2 < bytes.Length)
                {
                    int high = HexDigit(bytes[i + 1]);
                    int low = HexDigit(bytes[i + 2]);
                    if (high >= 0 && low >= 0)
                    {
                        decoded.WriteByte((byte)((high << 4) | low));
                        i += 2;
                        continue;
                    }
                }
                decoded.WriteByte(bytes[i]);
            }
            return Encoding.UTF8.GetString(decoded.ToArray());
        }

        private static int HexDigit(byte value)
        {
            if (value >= (byte)'0' && value <= (byte)'9') return value - (byte)'0';
            if (value >= (byte)'a' && value <= (byte)'f') return value - (byte)'a' + 10;
            if (value >= (byte)'A' && value <= (byte)'F') return value - (byte)'A' + 10;
            return -1;
        }

        private static string Header(HttpListenerRequest request, string name)
        {
            try { return request.Headers[name]; }
            catch (Exception) { return null; }
        }

        private static int UriByteLength(HttpListenerRequest request)
        {
            try
            {
                string raw = request.RawUrl;
                if (raw == null && request.Url != null) raw = request.Url.AbsoluteUri;
                if (raw == null) return 0;
                return Encoding.UTF8.GetByteCount(raw);
            }
            catch (Exception)
            {
                return 0;
            }
        }

        private static bool ValidText(string value, int maxLength)
        {
            if (value == null || value.Length > maxLength) return false;
            for (int i = 0; i < value.Length; i++)
            {
                if (value[i] < 0x20) return false;
            }
            return true;
        }

        private static bool ValidPolicyId(string value)
        {
            if (value == null || value.Length > 128) return false;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (c < 0x20 || c == 0x7f || c == '"' || c == '\\' || (c >= 0xD800 && c <= 0xDFFF)) return false;
            }
            return true;
        }

        private static bool ValidEffectiveHash(string value)
        {
            if (value == null) return false;
            if (value.Length == 0) return true;
            if (value.Length != 71 || !value.StartsWith("sha256:", StringComparison.Ordinal)) return false;
            for (int i = 7; i < value.Length; i++)
            {
                char c = value[i];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
            }
            return true;
        }

        /// <summary>
        /// The device identity of a request (spec 5.1): hostname/username use the canonical
        /// case-fold, the endpoint is the socket RemoteEndPoint (never a self-reported or
        /// forwarded value - the v1 wire carries no IP field at all).
        /// </summary>
        private static WatchV1DeviceIdentity IdentityOf(WatchV1Request request, string remoteIp)
        {
            return new WatchV1DeviceIdentity(request.DeviceId, CaseFold(request.Hostname),
                CaseFold(request.Username), remoteIp, request.SessionId, request.LogonId,
                request.IdentityGeneration);
        }

        private static string CaseFold(string value)
        {
            return (value ?? "").Normalize(System.Text.NormalizationForm.FormC)
                .ToLowerInvariant().Normalize(System.Text.NormalizationForm.FormC);
        }

        /// <summary>
        /// The identityGeneration fence + authenticated rebind (spec 5.1), atomic per device
        /// stripe. Returns false with a signed error status/code; on success the binding is
        /// the claimed identity and the tuple is readable, so the caller may register.
        /// </summary>
        private bool ApplyIdentityFence(WatchV1DeviceIdentity identity, out int status, out string errorCode)
        {
            status = 0;
            errorCode = "";
            if (!_publisher.IsUsable)
            {
                status = 503;
                errorCode = "unavailable";
                return false;
            }
            lock (_fence.StripeOf(identity.DeviceId))
            {
                bool bound = _publisher.LookupEffective(identity.DeviceId) != null;
                WatchV1DeviceIdentity accepted;
                _fence.TryGet(identity.DeviceId, out accepted);
                if (accepted == null)
                {
                    if (!bound)
                    {
                        // First registration through an authenticated v1 request (spec 10.1
                        // ruling: never seeded from the unauthenticated legacy heartbeat).
                        return RebindLocked(identity, out status, out errorCode);
                    }
                    // Fix round 1 (I1): the fence is cold (server restart) but the durable
                    // binding is readable (publisher LookupBinding), so the changed identity is
                    // classified against the STORED binding generation exactly like the warm
                    // path - never the old fail-closed 403.
                    WatchV1DeviceIdentity stored = _publisher.LookupBinding(identity.DeviceId);
                    if (stored == null)
                    {
                        // A tuple without a binding is inconsistent durable state: fail closed.
                        status = 503;
                        errorCode = "unavailable";
                        return false;
                    }
                    if (stored.IdentityGeneration < identity.IdentityGeneration)
                    {
                        // A higher generation with a legal dynamic identity change rebinds - but
                        // Task 11 (spec 5.1 rule 5) never expands the ENDPOINT binding through the
                        // watch/version/full-policy/heartbeat paths: a changed socket peer must go
                        // through the approval-gated /api/devices/rebind registration flow.
                        // Final fix wave: an OBSERVED peer inside the EXISTING exact IP or the
                        // ADMIN-configured restricted rules is NOT an expansion - the rebind
                        // mutation rides the request (no one-time approval consumed); outside the
                        // rules stays endpoint_forbidden (the approval flow owns it).
                        if (stored.Ip != identity.Ip && !EndpointRulesCover(stored, identity.DeviceId, identity.Ip))
                        {
                            status = 403;
                            errorCode = "endpoint_forbidden";
                            return false;
                        }
                        return RebindLocked(identity, out status, out errorCode);
                    }
                    if (stored.IdentityGeneration > identity.IdentityGeneration)
                    {
                        status = 409;
                        errorCode = "stale_identity";
                        return false;
                    }
                    if (SameIdentity(stored, identity))
                    {
                        // The durable binding equals the declared identity exactly (the steady
                        // state after a server restart): seed the fence, idempotent continue.
                        _fence.Accept(stored);
                        if (_publisher.RequiresRebind(identity))
                        {
                            status = 409;
                            errorCode = "stale_identity";
                            return false;
                        }
                        return true;
                    }
                    if (SameIdentityExceptIp(stored, identity))
                    {
                        // Same generation, same declared identity, different observed peer after
                        // a restart (spec 5.1 rule 3): inside the EXISTING exact IP or the
                        // ADMIN-configured restricted rules -> the signed 409
                        // endpoint_rebind_required; outside -> fail closed (final fix wave).
                        if (EndpointRulesCover(stored, identity.DeviceId, identity.Ip))
                        {
                            status = 409;
                            errorCode = "endpoint_rebind_required";
                            return false;
                        }
                        status = 403;
                        errorCode = "endpoint_forbidden";
                        return false;
                    }
                    status = 409;
                    errorCode = "identity_conflict";
                    return false;
                }
                if (identity.IdentityGeneration < accepted.IdentityGeneration)
                {
                    status = 409;
                    errorCode = "stale_identity";
                    return false;
                }
                if (identity.IdentityGeneration > accepted.IdentityGeneration)
                {
                    // Legal dynamic console identity change: one rebind mutation (R) even
                    // with identical business content, strictly before watch registration.
                    // Task 11 (spec 5.1 rule 5): a changed socket RemoteEndPoint may NOT ride
                    // the higher generation here - the endpoint expansion belongs to the
                    // approval-gated /api/devices/rebind registration flow (普通 Watch 不能扩大绑定).
                    // Final fix wave: an OBSERVED peer inside the EXISTING exact IP or the
                    // ADMIN-configured restricted rules is not an expansion - the rebind rides
                    // the request; outside the rules stays endpoint_forbidden.
                    if (accepted.Ip != identity.Ip && !EndpointRulesCover(accepted, identity.DeviceId, identity.Ip))
                    {
                        status = 403;
                        errorCode = "endpoint_forbidden";
                        return false;
                    }
                    return RebindLocked(identity, out status, out errorCode);
                }
                if (SameIdentity(accepted, identity))
                {
                    if (_publisher.RequiresRebind(identity))
                    {
                        // The fence matches the claim but the durable binding moved ahead
                        // (a newer rebind completed): this request is stale.
                        status = 409;
                        errorCode = "stale_identity";
                        return false;
                    }
                    return true;
                }
                if (SameIdentityExceptIp(accepted, identity))
                {
                    // Same generation, same declared identity, different socket
                    // RemoteEndPoint (spec 5.1 rule 3): an OBSERVED peer inside the EXISTING
                    // exact IP or the ADMIN-configured restricted rules answers the signed 409
                    // endpoint_rebind_required (the client advances its generation and rebinds
                    // WITHOUT a one-time approval); outside the rules the change cannot be
                    // confirmed within any existing rule - fail closed with endpoint_forbidden.
                    if (EndpointRulesCover(accepted, identity.DeviceId, identity.Ip))
                    {
                        status = 409;
                        errorCode = "endpoint_rebind_required";
                        return false;
                    }
                    status = 403;
                    errorCode = "endpoint_forbidden";
                    return false;
                }
                status = 409;
                errorCode = "identity_conflict";
                return false;
            }
        }

        /// <summary>The rebind under the device stripe lock (called by ApplyIdentityFence only).</summary>
        private bool RebindLocked(WatchV1DeviceIdentity identity, out int status, out string errorCode)
        {
            status = 0;
            errorCode = "";
            try
            {
                // Spec 5.3: the publisher allocates the R, persists the binding and the
                // tuple, swaps memory, and notifies - before any watch registration reads
                // the tuple. An identical identity is a no-op (no R).
                _publisher.Rebind(identity, _definitions());
            }
            catch (Exception)
            {
                status = 503;
                errorCode = "unavailable";
                return false;
            }
            if (_publisher.LookupEffective(identity.DeviceId) == null)
            {
                status = 503;
                errorCode = "unavailable";
                return false;
            }
            _fence.Accept(identity);
            return true;
        }

        private static bool SameIdentity(WatchV1DeviceIdentity accepted, WatchV1DeviceIdentity identity)
        {
            return accepted.Hostname == identity.Hostname && accepted.Username == identity.Username &&
                accepted.Ip == identity.Ip && accepted.SessionId == identity.SessionId &&
                accepted.LogonId == identity.LogonId &&
                accepted.IdentityGeneration == identity.IdentityGeneration;
        }

        private static bool SameIdentityExceptIp(WatchV1DeviceIdentity accepted, WatchV1DeviceIdentity identity)
        {
            return accepted.Hostname == identity.Hostname && accepted.Username == identity.Username &&
                accepted.SessionId == identity.SessionId && accepted.LogonId == identity.LogonId &&
                accepted.Ip != identity.Ip;
        }
    }

    // ════════════════════════════════════════════════════════════════════════
    // Task 11 (Watch v1): the per-device heartbeat report state (spec 9.1) and the
    // one-time re-registration approvals (spec 11.1).
    //
    // Shared source contract: C# 3 / .NET Framework 3.5 and .NET 8. No
    // Task/async/await, no System.Text.Json, no post-.NET 3.5 APIs.
    // ════════════════════════════════════════════════════════════════════════

    /// <summary>
    /// One device's Watch v1 heartbeat report diagnostics (spec 9.1): the online evidence
    /// (LastReportUnixMs) is kept strictly separate from the applied high-water tuple and the
    /// converged view (a pending report advances online but is never counted converged).
    /// </summary>
    public sealed class WatchV1HeartbeatDiagnostic
    {
        internal WatchV1HeartbeatDiagnostic(long lastReportUnixMs, string appliedPolicyId, long appliedRev,
            string appliedHash, long appliedIdentityGeneration, long appliedCacheSeq,
            string lastIdentityState, string lastPolicyProtocol, string agentCapabilities,
            long heartbeatIntervalMs, bool converged)
        {
            LastReportUnixMs = lastReportUnixMs;
            AppliedPolicyId = appliedPolicyId;
            AppliedRev = appliedRev;
            AppliedHash = appliedHash;
            AppliedIdentityGeneration = appliedIdentityGeneration;
            AppliedCacheSeq = appliedCacheSeq;
            LastIdentityState = lastIdentityState;
            LastPolicyProtocol = lastPolicyProtocol;
            AgentCapabilities = agentCapabilities;
            HeartbeatIntervalMs = heartbeatIntervalMs;
            Converged = converged;
        }

        /// <summary>The last ACCEPTED signed report time (unix ms) - the online evidence.</summary>
        public long LastReportUnixMs { get; private set; }
        /// <summary>The applied high-water policyId (empty before the first ready report).</summary>
        public string AppliedPolicyId { get; private set; }
        public long AppliedRev { get; private set; }
        public string AppliedHash { get; private set; }
        /// <summary>The identityGeneration whose ready report raised the applied tuple.</summary>
        public long AppliedIdentityGeneration { get; private set; }
        /// <summary>The last ACCEPTED ready report's cacheSeq for that identity.</summary>
        public long AppliedCacheSeq { get; private set; }
        /// <summary>The last report's local state (ready/identity-pending/revoked) - diagnostics only.</summary>
        public string LastIdentityState { get; private set; }
        public string LastPolicyProtocol { get; private set; }
        public string AgentCapabilities { get; private set; }
        /// <summary>The client's actually adopted base interval (heartbeatV1Enabled is Task 12's gate).</summary>
        public long HeartbeatIntervalMs { get; private set; }
        /// <summary>
        /// True only when the LAST report was a watch-v1 READY report whose applied tuple equals the
        /// device's CURRENT effective tuple: online and converged are two independent states.
        /// </summary>
        public bool Converged { get; private set; }
    }

    /// <summary>The service-level heartbeat counters (all low-cardinality).</summary>
    public sealed class WatchV1HeartbeatCounters
    {
        internal WatchV1HeartbeatCounters(long reportsAccepted, long appliedUpdates, long reportsFenced, long rebindRefused)
        {
            ReportsAccepted = reportsAccepted;
            AppliedUpdates = appliedUpdates;
            ReportsFenced = reportsFenced;
            RebindRefused = rebindRefused;
        }

        /// <summary>Accepted signed heartbeat reports that reached the report state.</summary>
        public long ReportsAccepted { get; private set; }
        /// <summary>Reports that updated the applied tuple (identityGeneration + cacheSeq fenced).</summary>
        public long AppliedUpdates { get; private set; }
        /// <summary>Reports that only updated diagnostics (old cacheSeq / pending / legacy protocol).</summary>
        public long ReportsFenced { get; private set; }
        /// <summary>Rebind requests refused by the approval ledger.</summary>
        public long RebindRefused { get; private set; }
    }

    /// <summary>
    /// The per-device Watch v1 heartbeat report state (spec 9.1), 16 stripes like the fence.
    /// The applied tuple only moves for a READY watch-v1 report whose identityGeneration equals the
    /// accepted binding and whose cacheSeq exceeds the last accepted ready report OF THAT IDENTITY;
    /// every other report (older cacheSeq, pending/revoked, legacy protocol) updates the online
    /// diagnostics only - the applied high-water tuple is never lowered.
    /// The unsigned/legacy heartbeat never reaches this state (it is isolated in the legacy
    /// ClientInfo namespace by the route detection).
    /// </summary>
    internal sealed class WatchV1HeartbeatReports
    {
        private const int StripeCount = 16;

        private readonly object[] _stripes;
        private readonly Dictionary<string, ReportEntry>[] _devices;
        private long _reportsAccepted;
        private long _appliedUpdates;
        private long _reportsFenced;

        internal WatchV1HeartbeatReports()
        {
            _stripes = new object[StripeCount];
            _devices = new Dictionary<string, ReportEntry>[StripeCount];
            for (int i = 0; i < StripeCount; i++)
            {
                _stripes[i] = new object();
                _devices[i] = new Dictionary<string, ReportEntry>(StringComparer.Ordinal);
            }
        }

        internal long ReportsAccepted { get { return Interlocked.Read(ref _reportsAccepted); } }
        internal long AppliedUpdates { get { return Interlocked.Read(ref _appliedUpdates); } }
        internal long ReportsFenced { get { return Interlocked.Read(ref _reportsFenced); } }

        /// <summary>Task 14: every deviceId with an accepted report (the merged fleet view).</summary>
        internal List<string> DeviceIds()
        {
            List<string> ids = new List<string>();
            for (int i = 0; i < StripeCount; i++)
            {
                lock (_stripes[i])
                {
                    foreach (string deviceId in _devices[i].Keys) ids.Add(deviceId);
                }
            }
            return ids;
        }

        internal ReportEntry SnapshotOf(string deviceId)
        {
            if (deviceId == null) return null;
            int stripe = WatchV1Fnv.Hash32(deviceId) % StripeCount;
            lock (_stripes[stripe])
            {
                ReportEntry entry;
                if (!_devices[stripe].TryGetValue(deviceId, out entry) || entry == null) return null;
                return entry.Clone();
            }
        }

        /// <summary>Apply one accepted (admitted + fence-accepted) heartbeat report (spec 9.1).</summary>
        internal void ApplyReport(string deviceId, long identityGeneration, WatchV1HttpService.ParsedHeartbeat report, long nowUnixMs)
        {
            int stripe = WatchV1Fnv.Hash32(deviceId) % StripeCount;
            lock (_stripes[stripe])
            {
                ReportEntry entry;
                if (!_devices[stripe].TryGetValue(deviceId, out entry) || entry == null)
                {
                    entry = new ReportEntry(deviceId);
                    _devices[stripe][deviceId] = entry;
                }
                // Online evidence: ANY accepted report from the device maintains it.
                entry.LastReportUnixMs = nowUnixMs;
                entry.LastIdentityState = report.IdentityState;
                entry.LastPolicyProtocol = report.PolicyProtocol;
                entry.AgentCapabilities = report.AgentCapabilities;
                entry.HeartbeatIntervalMs = report.HeartbeatIntervalMs;
                // The applied tuple fencing: only a READY watch-v1 report of the CURRENT accepted
                // identityGeneration with a cacheSeq above that identity's last ready report moves it.
                bool applied = report.IdentityState == "ready"
                    && report.PolicyProtocol == "watch-v1"
                    && (identityGeneration != entry.AppliedIdentityGeneration || report.CacheSeq > entry.AppliedCacheSeq);
                if (applied)
                {
                    entry.AppliedPolicyId = report.PolicyId;
                    entry.AppliedRev = report.AppliedRev;
                    entry.AppliedHash = report.AppliedHash;
                    entry.AppliedIdentityGeneration = identityGeneration;
                    entry.AppliedCacheSeq = report.CacheSeq;
                    Interlocked.Increment(ref _appliedUpdates);
                }
                else
                {
                    Interlocked.Increment(ref _reportsFenced);
                }
                Interlocked.Increment(ref _reportsAccepted);
            }
        }

        internal sealed class ReportEntry
        {
            internal readonly string DeviceId;
            internal long LastReportUnixMs;
            internal string AppliedPolicyId = "";
            internal long AppliedRev;
            internal string AppliedHash = "";
            internal long AppliedIdentityGeneration;
            internal long AppliedCacheSeq;
            internal string LastIdentityState = "";
            internal string LastPolicyProtocol = "";
            internal string AgentCapabilities = "";
            internal long HeartbeatIntervalMs;

            internal ReportEntry(string deviceId)
            {
                DeviceId = deviceId;
            }

            internal ReportEntry Clone()
            {
                ReportEntry copy = new ReportEntry(DeviceId);
                copy.LastReportUnixMs = LastReportUnixMs;
                copy.AppliedPolicyId = AppliedPolicyId;
                copy.AppliedRev = AppliedRev;
                copy.AppliedHash = AppliedHash;
                copy.AppliedIdentityGeneration = AppliedIdentityGeneration;
                copy.AppliedCacheSeq = AppliedCacheSeq;
                copy.LastIdentityState = LastIdentityState;
                copy.LastPolicyProtocol = LastPolicyProtocol;
                copy.AgentCapabilities = AgentCapabilities;
                copy.HeartbeatIntervalMs = HeartbeatIntervalMs;
                return copy;
            }
        }
    }
}
