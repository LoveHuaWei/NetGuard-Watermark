// ============================================================================
// NetGuard v2.20 截图取证保险库 (ScreenVault.cs)
// 编译进 WatermarkGuard.exe (与 GuardProgram 同命名空间)
//
// 职责:
//   1. 剪贴板位图取证留痕: 检测到截图 (或任何位图写入剪贴板) 时, 将图像
//      内容 PNG 编码 → GZip 压缩 → AES-256-CBC 加密后落盘:
//          <当前用户 LocalAppData>\NetGuard\Evidence\Staging\yyyy\MM\dd\NG_yyyyMMdd_HHmmss_xxxx.ngs
//      本地磁盘只存密文, 明文图像绝不落盘。
//   2. 磁盘配额: 默认 512MB (策略键 shot_vault_max_mb, 50~10240 可调),
//      超限按日期目录从旧到新滚动清理 (优先保留近期证据)。
//   3. 元数据经 Guard 既有审计通道上报服务端 —— 服务端只保存
//      shotId / 相对路径 / 字节数 / sha256, 绝不传输图像本身。
//   4. 管理员解密导出:
//        WatermarkGuard.exe /exportshot  <file.ngs>  <out.png>
//        WatermarkGuard.exe /exportshots <srcDir>    <outDir>
//      密钥由构建期固化的卸载密码哈希派生, 同一构建产出的 exe 均可解密
//      (管理员手里的同一份 Guard.exe 即取证工具, 无需额外密钥管理)。
//
// 密文格式 (.ngs):
//   [0..4]  ASCII magic "NGSV1"
//   [5..20] 16 字节随机 IV (每文件独立)
//   [21..]  AES-256-CBC( GZip( PNG ) ), PKCS7 填充
//
// 兼容性: RijndaelManaged / GZipStream / PNG 均为 .NET 2.0/3.5 原生,
//         Windows XP SP3 + .NET 3.5 完整可用, 无新增系统依赖。
// ============================================================================

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace NetGuard.Guard
{
    static class ScreenVault
    {
        // ── 配置 (Guard 策略解析线程写入, 采集线程只读) ──
        public static volatile bool Enabled = true;
        public static volatile int MaxMb = 512;
        // v2.21: 保留天数 (0 = 只按容量配额)。暂存区通常 3 秒内被服务搬走,
        // 但服务若长时间未运行, 这里也按同样策略兜底清理, 避免占盘。
        public static volatile int RetainDays = 90;

        // 存证结果回调: Guard 注册后经审计事件上报 (shotId/路径/字节数/sha256)
        internal delegate void ShotStoredHandler(string shotId, string relPath, long sizeBytes,
                                                 string sha256Hex, string source, Exception error);
        internal static ShotStoredHandler OnShotStored;

        // ── 内部状态 ──
        private const string Magic = "NGSV1";
        private static string _root = "";
        private static readonly object _lock = new object();
        private static readonly Queue<ShotJob> _jobs = new Queue<ShotJob>();
        // v2.25 队列上限: 每个任务持有一张"整屏位图"(1080p 约 9MB, 4K 约 33MB)。
        // 旧实现无上限 —— 用户连续复制/截图时, PNG 编码跟不上就会堆积N张整屏位图,
        // 内存瞬间飙到几百 MB。这里最多排 4 个, 超出丢最旧并释放其位图。
        private const int MaxQueued = 4;
        private static int _droppedJobs = 0;
        private static readonly AutoResetEvent _signal = new AutoResetEvent(false);
        private static Thread _worker;
        private static string _lastSha = "";
        private static DateTime _lastShaAt = DateTime.MinValue;
        private static DateTime _lastPruneAt = DateTime.MinValue;
        private static long _writtenSincePrune = 0;

        // ── Final review seams (user legacy merge): production leaves them null; Guard
        //    tests inject the user-mode decision, the legacy roots, the staging dir, the
        //    marker clear and the clock so no real HKCU/production data is touched. ──
        internal delegate bool UserModeCheckDelegate();
        internal static UserModeCheckDelegate UserModeInstallOverride = null;
        internal delegate string[] UserLegacyRootsDelegate();
        internal static UserLegacyRootsDelegate UserLegacyRootsOverride = null;
        internal delegate void UserLegacyMarkerClearedDelegate();
        internal static UserLegacyMarkerClearedDelegate UserLegacyMarkerClearOverride = null;
        internal delegate string StagingDirDelegate();
        internal static StagingDirDelegate StagingDirOverride = null;
        internal delegate DateTime NowDelegate();
        internal static NowDelegate NowOverride = null;
        internal delegate string HkcuValueDelegate(string name);
        internal static HkcuValueDelegate HkcuNetGuardValueOverride = null;
        private static bool _userLegacyMerged = false;
        private static DateTime _nextUserLegacyAttempt = DateTime.MinValue;
        internal static int UserLegacyMergeScans = 0;

        private sealed class ShotJob
        {
            public Image Img;
            public string Source;
            public DateTime Time;
        }

        private static string RootDir()
        {
            if (_root.Length == 0)
            {
                // 暂存目录位于当前用户 LocalApplicationData，Guard 以普通用户
                // 身份即可写入；长期 Vault 永不放到普通用户 home。
                // Final review (export-fallback round): tests redirect the resolved staging
                // through StagingDirOverride (production stays null => NgStorage.StagingDir()).
                _root = StagingDirOverride != null ? StagingDirOverride() : NgStorage.StagingDir();
                if (string.IsNullOrEmpty(_root))
                    _root = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "screens");
            }
            return _root;
        }

        /// <summary>
        /// v2.19 暂存目录 (用户可写): Guard 以用户身份把加密文件先写到这里。
        /// 该目录本身不防删 —— 真正的防删保护在保管库 (见 VaultPath)。
        /// 默认 &lt;当前用户 LocalAppData&gt;\NetGuard\Evidence\Staging。
        /// </summary>
        public static string StagingDir()
        {
            return RootDir();
        }

        /// <summary>
        /// 管理员模式使用 CommonApplicationData\NetGuard\Vault；若新目录尚不存在，
        /// 依次回退到旧的 install\data\Vault 与既有 LegacyVaultDir。用户模式没有
        /// SYSTEM 服务搬运证据，导出直接返回该用户的暂存目录，避免查找机器 Vault。
        /// Final review Important: 用户模式暂存目录尚未生成时 (升级后 Guard 首次
        /// 运行前的窗口) 回退到旧用户安装根的 data\screens / data\Vault，让
        /// /exportshots、/exportshotv 与 export_shots.cmd 仍能到达旧证据 (用户模式
        /// 合并把旧根并入暂存后即回到暂存目录)。
        /// </summary>
        public static string VaultPath()
        {
            try
            {
                bool userMode = IsUserModeInstall();
                string[] userRoots = null;
                if (userMode)
                {
                    // Final review (multi-root round): the root list resolution runs its REAL
                    // branch (NG_INSTALL_ROOT/InstallRoot first, then the HKCU
                    // MigrationSourcePath read intercepted only at the registry boundary by
                    // tests); UserLegacyRootsOverride is NOT consulted on the public path.
                    userRoots = UserLegacyRootList().ToArray();
                }
                return VaultPath(userMode, RootDir(), NgStorage.VaultDir(),
                    NgStorage.LegacyInstallVaultDir(NgStorage.InstallRoot()), NgStorage.LegacyVaultDir(),
                    userRoots);
            }
            catch { return ""; }
        }

        /// <summary>
        /// Final review (multi-root round): the user-mode legacy evidence ROOTS (not the
        /// per-root data subdirs) in priority order - the current install root first, then
        /// the HKCU MigrationSourcePath root recorded before a change-root upgrade. Trailing
        /// backslashes trimmed, case-insensitively deduped. The HKCU read runs its real
        /// branch (tests intercept at HkcuNetGuardValue; UserLegacyRootsOverride stays a
        /// merge-only seam).
        /// </summary>
        private static List<string> UserLegacyRootList()
        {
            List<string> roots = new List<string>();
            CollectLegacyRoot(NgStorage.InstallRoot(), roots);
            CollectLegacyRoot(HkcuNetGuardValue("MigrationSourcePath"), roots);
            return roots;
        }

        /// <summary>
        /// Final review (multi-root round): 用户模式当前全部有效证据根 —— staging 优先,
        /// 再按当前 InstallRoot、HKCU MigrationSourcePath 顺序各取 data\screens 与
        /// data\Vault (仅存在的目录, 大小写去重)。管理员模式保持单一机器保管库根。
        /// </summary>
        public static string[] VaultPaths()
        {
            List<string> paths = new List<string>();
            try
            {
                if (!IsUserModeInstall())
                {
                    string adminRoot = VaultPath();
                    if (!string.IsNullOrEmpty(adminRoot)) paths.Add(adminRoot);
                    return paths.ToArray();
                }
                string staging = RootDir();
                if (!string.IsNullOrEmpty(staging) && Directory.Exists(staging)) paths.Add(staging);
                List<string> roots = UserLegacyRootList();
                for (int i = 0; i < roots.Count; i++)
                {
                    string screens = Path.Combine(roots[i], "data\\screens");
                    if (Directory.Exists(screens) && !ContainsPath(paths, screens)) paths.Add(screens);
                    string legacyVault = Path.Combine(roots[i], "data\\Vault");
                    if (Directory.Exists(legacyVault) && !ContainsPath(paths, legacyVault)) paths.Add(legacyVault);
                }
            }
            catch { }
            return paths.ToArray();
        }

        private static bool ContainsPath(List<string> list, string path)
        {
            for (int i = 0; i < list.Count; i++)
                if (string.Equals(list[i], path, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        /// <summary>
        /// Final review (multi-root round): 按保管库相对路径在全部有效根中定位第一个实际
        /// 存在的文件。用户模式从 staging (新证据) 逐根向下找 —— 合并被永久冲突/锁阻塞时
        /// 旧独有文件仍可命中, 同名文件由先根 (staging) 胜出, 不牺牲新证据。管理员模式保持
        /// 单一机器根拼路径语义 (缺失文件交由 ExportShot 报错, 与既有行为一致)。
        /// </summary>
        public static string ResolveEvidencePath(string relative)
        {
            try
            {
                string rel = relative == null ? "" : relative.Replace('/', '\\').TrimStart('\\');
                if (rel.StartsWith("Vault\\", StringComparison.OrdinalIgnoreCase)) rel = rel.Substring(6);
                if (rel.Length == 0) return "";
                if (!IsUserModeInstall())
                {
                    return Path.Combine(VaultPath(), rel);
                }
                string[] roots = VaultPaths();
                for (int i = 0; i < roots.Length; i++)
                {
                    string candidate = Path.Combine(roots[i], rel);
                    if (File.Exists(candidate)) return candidate;
                }
                return "";
            }
            catch { return ""; }
        }

        internal static string VaultPath(bool userMode, string stagingDir, string vaultDir,
            string legacyInstallVaultDir, string legacyVaultDir, string[] userLegacyRoots)
        {
            if (userMode)
            {
                if (!string.IsNullOrEmpty(stagingDir) && Directory.Exists(stagingDir)) return stagingDir;
                if (userLegacyRoots != null)
                {
                    for (int i = 0; i < userLegacyRoots.Length; i++)
                    {
                        string root = userLegacyRoots[i] == null ? "" : userLegacyRoots[i].Trim();
                        while (root.Length > 3 && root.EndsWith("\\")) root = root.Substring(0, root.Length - 1);
                        if (root.Length < 3) continue;
                        string screens = Path.Combine(root, "data\\screens");
                        if (Directory.Exists(screens)) return screens;
                        string legacyVault = Path.Combine(root, "data\\Vault");
                        if (Directory.Exists(legacyVault)) return legacyVault;
                    }
                }
                return stagingDir;
            }
            if (!string.IsNullOrEmpty(vaultDir) && Directory.Exists(vaultDir)) return vaultDir;
            if (!string.IsNullOrEmpty(legacyInstallVaultDir) && Directory.Exists(legacyInstallVaultDir))
                return legacyInstallVaultDir;
            if (!string.IsNullOrEmpty(legacyVaultDir) && Directory.Exists(legacyVaultDir)) return legacyVaultDir;
            return vaultDir;
        }

        /// <summary>Guard Main 调用: 启动后台加密落盘线程 (幂等)。</summary>
        public static void Start()
        {
            try
            {
                if (_worker != null && _worker.IsAlive) return;
                _worker = new Thread(VaultLoop);
                _worker.IsBackground = true;
                _worker.Start();
            }
            catch { }
        }

        // ════════════════ 采集入口 (调用方: STA 剪贴板线程) ════════════════

        /// <summary>
        /// 把剪贴板当前位图取入内存并入队异步加密落盘。必须运行在 STA 线程
        /// (Clipboard.GetImage 的 OLE 剪贴板要求)。取图后立即返回, PNG 编码 /
        /// 加密 / 写盘全部交给后台线程 —— block 策略下调用方随即清空剪贴板,
        /// 本函数时延直接决定"取证留痕"与"防泄密清空"两不误。
        /// </summary>
        public static bool CaptureClipboard(string source)
        {
            try
            {
                if (!Enabled) return false;
                Image img = GetClipboardImage();
                if (img == null) return false;
                ShotJob job = new ShotJob();
                job.Img = img;
                job.Source = source == null ? "" : source;
                job.Time = DateTime.Now;
                ShotJob dropped = null;
                lock (_lock)
                {
                    while (_jobs.Count >= MaxQueued)
                    {
                        dropped = _jobs.Dequeue();   // 丢最旧, 保证新证据优先
                        _droppedJobs++;
                    }
                    _jobs.Enqueue(job);
                }
                if (dropped != null)
                {
                    try { if (dropped.Img != null) dropped.Img.Dispose(); } catch { }
                }
                try { _signal.Set(); } catch { }
                return true;
            }
            catch { return false; }
        }

        private static Image GetClipboardImage()
        {
            for (int attempt = 0; attempt < 3; attempt++)
            {
                try
                {
                    Image img = System.Windows.Forms.Clipboard.GetImage();
                    return img; // 无位图返回 null; 剪贴板被占用抛异常重试
                }
                catch { try { Thread.Sleep(40); } catch { } }
            }
            return null;
        }

        // ════════════════ 后台加密落盘 ════════════════

        private static void VaultLoop()
        {
            while (true)
            {
                try { _signal.WaitOne(15000); } catch { }
                while (true)
                {
                    ShotJob job = null;
                    lock (_lock)
                    {
                        if (_jobs.Count > 0) job = _jobs.Dequeue();
                    }
                    if (job == null) break;
                    ProcessJob(job); // 内部全包 try/catch, 异常不丢任务不杀线程
                }
                try { PruneIfDue(); } catch { } // 空闲兜底配额巡检
                try { RunUserLegacyMigration(); } catch { }
                // Final review Important: 用户模式旧证据合并 (幂等, 后台线程内执行)
            }
        }

        // ══════════════ Final review Important: 用户模式旧证据合并到当前用户暂存 ══════════════
        // 用户模式没有 SYSTEM 服务: 旧安装根 (HKCU InstallPath) 与升级换盘根
        // (HKCU MigrationSourcePath) 下的 data\screens / data\Vault 加密证据由 Guard
        // 的落盘线程用与 SYSTEM 服务同一套校验复制算法 (NgStorage.CopyVerifiedFile)
        // 合并进当前用户暂存目录; 完整成功才清 HKCU 标记, 失败保留源并 >= 60s 退避
        // 重试, 绝不重复、绝不覆盖异哈希、绝不递归删除旧根。管理员模式的旧根迁移仍
        // 由 SYSTEM 服务独占 (本合并只在用户模式执行)。

        private static bool IsUserModeInstall()
        {
            try { if (UserModeInstallOverride != null) return UserModeInstallOverride(); } catch { }
            return NgStorage.IsUserModeInstall();
        }

        private static string MigrationStagingDir()
        {
            try { if (StagingDirOverride != null) return StagingDirOverride(); } catch { }
            return NgStorage.StagingDir();
        }

        private static DateTime VaultNow()
        {
            try { if (NowOverride != null) return NowOverride(); } catch { }
            return DateTime.Now;
        }

        private static string HkcuNetGuardValue(string name)
        {
            // Final review (multi-root round): tests intercept the registry read here so
            // the REAL HKCU-reading branch of the public path runs without touching the
            // real registry (UserLegacyRootsOverride stays null for public-path tests).
            try { if (HkcuNetGuardValueOverride != null) return HkcuNetGuardValueOverride(name); } catch { }
            try
            {
                using (Microsoft.Win32.RegistryKey k =
                    Microsoft.Win32.Registry.CurrentUser.OpenSubKey("SOFTWARE\\NetGuard", false))
                {
                    if (k == null) return "";
                    object v = k.GetValue(name);
                    return v == null ? "" : v.ToString().Trim();
                }
            }
            catch { return ""; }
        }

        private static void ClearUserMigrationMarker()
        {
            if (UserLegacyMarkerClearOverride != null) { UserLegacyMarkerClearOverride(); return; }
            try
            {
                using (Microsoft.Win32.RegistryKey k =
                    Microsoft.Win32.Registry.CurrentUser.OpenSubKey("SOFTWARE\\NetGuard", true))
                {
                    if (k != null) k.DeleteValue("MigrationSourcePath", false);
                }
            }
            catch { }
        }

        private static void CollectLegacyRoot(string value, List<string> into)
        {
            if (string.IsNullOrEmpty(value)) return;
            string v = value.Trim();
            while (v.Length > 3 && v.EndsWith("\\")) v = v.Substring(0, v.Length - 1);
            if (v.Length < 3) return;
            for (int i = 0; i < into.Count; i++)
                if (string.Equals(into[i], v, StringComparison.OrdinalIgnoreCase)) return;
            into.Add(v);
        }

        /// <summary>合并旧根下的合法证据; 完整成功才返回 true (标记由调用方清除)。</summary>
        internal static bool TryMergeUserLegacyEvidence()
        {
            // 仅用户模式执行: 管理员模式的旧根迁移由 SYSTEM 服务独占。
            if (!IsUserModeInstall()) return true;
            string[] roots;
            if (UserLegacyRootsOverride != null)
            {
                roots = UserLegacyRootsOverride();
            }
            else
            {
                List<string> read = new List<string>();
                CollectLegacyRoot(HkcuNetGuardValue("MigrationSourcePath"), read);
                CollectLegacyRoot(HkcuNetGuardValue("InstallPath"), read);
                roots = read.ToArray();
            }
            string staging = MigrationStagingDir();
            if (string.IsNullOrEmpty(staging)) return false;
            bool all = true;
            List<string> seen = new List<string>();
            for (int i = 0; i < roots.Length; i++)
            {
                string rootPath = roots[i] == null ? "" : roots[i].Trim();
                while (rootPath.Length > 3 && rootPath.EndsWith("\\")) rootPath = rootPath.Substring(0, rootPath.Length - 1);
                if (rootPath.Length < 3) continue;
                bool duplicate = false;
                for (int s = 0; s < seen.Count; s++)
                    if (string.Equals(seen[s], rootPath, StringComparison.OrdinalIgnoreCase)) { duplicate = true; break; }
                if (duplicate) continue;
                seen.Add(rootPath);
                all = MoveLegacyTreeIntoStaging(Path.Combine(rootPath, "data\\screens"), staging) && all;
                all = MoveLegacyTreeIntoStaging(Path.Combine(rootPath, "data\\Vault"), staging) && all;
            }
            // 不得删除"死标记": 仅在完整成功后才清 HKCU 标记。
            if (all) ClearUserMigrationMarker();
            return all;
        }

        private static bool IsReparseDir(string path)
        {
            try { return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0; }
            catch { return false; }
        }

        /// <summary>
        /// 走一棵旧证据树 (绝不跟随联接), 只接受合法 yyyy\MM\dd\*.ngs 相对名, 经
        /// 共享校验复制并入暂存; 非证据留在原地, 读失败的目录保留为未完成待重试。
        /// </summary>
        private static bool MoveLegacyTreeIntoStaging(string legacyRoot, string stagingRoot)
        {
            try
            {
                if (string.IsNullOrEmpty(legacyRoot) || !Directory.Exists(legacyRoot) || IsReparseDir(legacyRoot)) return true;
                string fullLegacy = Path.GetFullPath(legacyRoot).TrimEnd('\\', '/');
                string fullStaging = Path.GetFullPath(stagingRoot).TrimEnd('\\', '/');
                if (string.Equals(fullLegacy, fullStaging, StringComparison.OrdinalIgnoreCase)) return true;
                NgStorage.ReparsePointCheck reparseCheck = IsReparseDir;
                NgStorage.PathChainStableCheck chainStable = delegate(string root, string candidate)
                {
                    return NgStorage.IsPathChainStable(root, candidate, IsReparseDir);
                };
                bool all = true;
                Stack<string> pending = new Stack<string>();
                pending.Push(fullLegacy);
                while (pending.Count > 0)
                {
                    string dir = pending.Pop();
                    string[] files = new string[0];
                    try { files = Directory.GetFiles(dir); }
                    catch { all = false; continue; }
                    for (int i = 0; i < files.Length; i++)
                    {
                        string file = files[i];
                        string rel = "";
                        try { rel = file.Substring(fullLegacy.Length).TrimStart('\\', '/'); }
                        catch { continue; }
                        if (!NgStorage.IsEvidenceRelativePath(rel)) continue;   // 非证据留在原地
                        string destination = Path.Combine(fullStaging, rel.Replace('/', '\\'));
                        if (!NgStorage.CopyVerifiedFile(file, destination, fullLegacy,
                            reparseCheck, chainStable, null, null, null))
                            all = false;
                    }
                    string[] dirs = new string[0];
                    try { dirs = Directory.GetDirectories(dir); }
                    catch { all = false; continue; }
                    for (int i = 0; i < dirs.Length; i++)
                        if (!IsReparseDir(dirs[i])) pending.Push(dirs[i]);
                }
                return all;
            }
            catch { return false; }
        }

        /// <summary>
        /// 落盘线程每轮调用的幂等入口: 用户模式才扫描, 失败 >= 60s 退避 (与 SYSTEM
        /// 服务端一致), 成功立即闩锁。UserLegacyMergeScans 只统计真实扫描轮数,
        /// 供测试观察退避跳过。
        /// </summary>
        private static void RunUserLegacyMigration()
        {
            try
            {
                if (_userLegacyMerged) return;
                if (!IsUserModeInstall()) { _userLegacyMerged = true; return; }   // 管理员模式: SYSTEM 服务负责迁移
                if (VaultNow() < _nextUserLegacyAttempt) return;
                UserLegacyMergeScans++;
                if (TryMergeUserLegacyEvidence()) _userLegacyMerged = true;
                else _nextUserLegacyAttempt = VaultNow().AddSeconds(90);
            }
            catch { }
        }

        private static void ProcessJob(ShotJob job)
        {
            string shotId = "";
            string relPath = "";
            long size = 0;
            string sha = "";
            try
            {
                using (job.Img)
                {
                    byte[] png;
                    using (MemoryStream ms = new MemoryStream())
                    {
                        job.Img.Save(ms, ImageFormat.Png);
                        png = ms.ToArray();
                    }

                    byte[] shaBytes;
                    using (SHA256 h = SHA256.Create()) { shaBytes = h.ComputeHash(png); }
                    sha = ToHex(shaBytes);

                    // 30 秒内同图去重: 防止反复复制同一图片刷满磁盘
                    if (sha == _lastSha && (DateTime.Now - _lastShaAt).TotalSeconds < 30)
                    {
                        Notify("", "", 0, sha, job.Source, null);
                        return;
                    }
                    _lastSha = sha;
                    _lastShaAt = DateTime.Now;

                    DateTime t = job.Time;
                    shotId = "NG_" + t.ToString("yyyyMMdd_HHmmss") + "_" + ToHex(RandomBytes(2));
                    string sub = t.ToString("yyyy") + "\\" + t.ToString("MM") + "\\" + t.ToString("dd");
                    // v2.19: 上报给服务端的路径是"保管库相对路径"(确定性映射) ——
                    // 文件先落暂存, SYSTEM 服务 3 秒内搬入保管库同名同结构位置,
                    // 管理员按此路径到保管库取证即可命中。
                    relPath = "Vault\\" + sub + "\\" + shotId + ".ngs";
                    string dir = Path.Combine(RootDir(), sub);
                    try { Directory.CreateDirectory(dir); } catch { }

                    byte[] blob = Encrypt(png);
                    size = blob.Length;
                    File.WriteAllBytes(Path.Combine(dir, shotId + ".ngs"), blob);
                    Interlocked.Increment(ref _writtenSincePrune);
                }
                Notify(shotId, relPath, size, sha, job.Source, null);
            }
            catch (Exception ex)
            {
                Notify(shotId, relPath, size, sha, job.Source, ex);
            }
        }

        private static void Notify(string shotId, string relPath, long size, string sha, string source, Exception error)
        {
            try
            {
                ShotStoredHandler h = OnShotStored;
                if (h != null) h(shotId, relPath, size, sha, source == null ? "" : source, error);
            }
            catch { }
        }

        // ════════════════ 加密 / 解密 ════════════════

        private static byte[] VaultKey()
        {
            // 密钥与策略缓存 HMAC 同源派生 (构建期固化的卸载密码哈希),
            // 无需密钥管理: 同一构建的管理员工具即可解密全部取证文件
            string material = (BakedConfig.UninstallKeyHash == null ? "" : BakedConfig.UninstallKeyHash) + "|NetGuardScreenVault|v1";
            using (SHA256 sha = SHA256.Create())
                return sha.ComputeHash(Encoding.UTF8.GetBytes(material));
        }

        private static byte[] Encrypt(byte[] plain)
        {
            // 1) GZip 压缩 (截图 PNG 冗余大, 通常压至 20%~40%)
            byte[] zipped;
            using (MemoryStream zs = new MemoryStream())
            {
                using (GZipStream gz = new GZipStream(zs, CompressionMode.Compress, true))
                {
                    gz.Write(plain, 0, plain.Length);
                }
                zipped = zs.ToArray();
            }
            // 2) AES-256-CBC (RijndaelManaged: .NET 2.0 起原生, 兼容 XP)
            using (RijndaelManaged aes = new RijndaelManaged())
            {
                aes.KeySize = 256;
                aes.BlockSize = 128;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = VaultKey();
                aes.GenerateIV();
                using (ICryptoTransform enc = aes.CreateEncryptor())
                {
                    byte[] cipher = enc.TransformFinalBlock(zipped, 0, zipped.Length);
                    byte[] outb = new byte[21 + cipher.Length];
                    Encoding.ASCII.GetBytes(Magic).CopyTo(outb, 0);
                    Array.Copy(aes.IV, 0, outb, 5, 16);
                    Array.Copy(cipher, 0, outb, 21, cipher.Length);
                    return outb;
                }
            }
        }

        /// <summary>解密 .ngs 取证文件; 返回 PNG 字节, out shaHex 为明文校验值。失败返回 null。</summary>
        public static byte[] DecryptFile(string file, out string shaHex, out string err)
        {
            shaHex = "";
            err = "";
            try
            {
                byte[] all = File.ReadAllBytes(file);
                if (all.Length < 22) { err = "file too small, not a .ngs vault file"; return null; }
                if (Encoding.ASCII.GetString(all, 0, 5) != Magic) { err = "bad magic, not NGSV1 format"; return null; }
                byte[] iv = new byte[16];
                Array.Copy(all, 5, iv, 0, 16);
                byte[] cipher = new byte[all.Length - 21];
                Array.Copy(all, 21, cipher, 0, cipher.Length);

                byte[] zipped;
                using (RijndaelManaged aes = new RijndaelManaged())
                {
                    aes.KeySize = 256;
                    aes.BlockSize = 128;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    aes.Key = VaultKey();
                    aes.IV = iv;
                    using (ICryptoTransform dec = aes.CreateDecryptor())
                        zipped = dec.TransformFinalBlock(cipher, 0, cipher.Length);
                }

                using (MemoryStream zs = new MemoryStream(zipped))
                using (GZipStream gz = new GZipStream(zs, CompressionMode.Decompress))
                using (MemoryStream outMs = new MemoryStream())
                {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = gz.Read(buf, 0, buf.Length)) > 0) outMs.Write(buf, 0, n);
                    byte[] png = outMs.ToArray();
                    using (SHA256 h = SHA256.Create()) shaHex = ToHex(h.ComputeHash(png));
                    return png;
                }
            }
            catch (Exception ex) { err = ex.Message; return null; }
        }

        // ════════════════ 管理员导出 (命令行模式) ════════════════

        public static int ExportShot(string inFile, string outFile)
        {
            try
            {
                Console.WriteLine("source: " + inFile);
                if (!File.Exists(inFile))
                {
                    Console.WriteLine("[FAIL] file not found: " + inFile);
                    Console.WriteLine("       提示: 截图存证在受保护保管库中, 需以【管理员】运行才能读取;");
                    Console.WriteLine("       若服务把暂存搬入了保管库, 请用控制台给出的完整保管库路径。");
                    return 1;
                }
                string sha, err;
                byte[] png = DecryptFile(inFile, out sha, out err);
                if (png == null) { Console.WriteLine("[FAIL] " + err); return 1; }
                File.WriteAllBytes(outFile, png);
                Console.WriteLine("[OK] " + outFile + "  sha256=" + sha);
                return 0;
            }
            catch (UnauthorizedAccessException)
            {
                Console.WriteLine("[FAIL] 访问被拒绝: " + inFile);
                Console.WriteLine("       保管库为 SYSTEM 独占 —— 请以【管理员身份】运行本命令");
                Console.WriteLine("       (或直接右键以管理员运行 export_shots.cmd)。");
                return 1;
            }
            catch (Exception ex) { Console.WriteLine("[FAIL] " + ex.Message); return 1; }
        }

        public static int ExportShots(string srcDir, string outDir)
        {
            try
            {
                Console.WriteLine("source: " + srcDir);
                if (!Directory.Exists(srcDir)) { Console.WriteLine("[FAIL] src dir not found: " + srcDir); return 1; }
                string[] files = Directory.GetFiles(srcDir, "*.ngs", SearchOption.AllDirectories);
                if (files.Length == 0) { Console.WriteLine("no .ngs files under: " + srcDir); return 0; }
                string root = srcDir.TrimEnd('\\', '/');
                int ok = 0, fail = 0;
                for (int i = 0; i < files.Length; i++)
                {
                    string rel = files[i].Substring(root.Length).TrimStart('\\', '/');
                    // v2.18: 输出改用 .png 扩展名 —— 内容是 PNG, 双击即可用系统
                    // 图片查看器打开 (保留 .ngs 会让管理员以为打不开)
                    string dest = Path.Combine(outDir, Path.ChangeExtension(rel, ".png"));
                    try { Directory.CreateDirectory(Path.GetDirectoryName(dest)); } catch { }
                    string sha, err;
                    byte[] png = DecryptFile(files[i], out sha, out err);
                    if (png == null) { fail++; Console.WriteLine("[FAIL] " + rel + ": " + err); continue; }
                    File.WriteAllBytes(dest, png);
                    ok++;
                    Console.WriteLine("[OK]   " + rel + "  sha256=" + sha);
                }
                Console.WriteLine("");
                Console.WriteLine("total=" + files.Length + "  ok=" + ok + "  fail=" + fail + "  -> " + outDir);
                Console.WriteLine("每张 PNG 即一次截图取证; sha256 可用于比对图像未被篡改。");
                return fail == 0 ? 0 : 1;
            }
            catch (UnauthorizedAccessException)
            {
                Console.WriteLine("[FAIL] 访问被拒绝: " + srcDir);
                Console.WriteLine("       保管库为 SYSTEM 独占 —— 请以【管理员身份】运行");
                Console.WriteLine("       (或直接右键以管理员运行 export_shots.cmd)。");
                return 1;
            }
            catch (Exception ex) { Console.WriteLine("[FAIL] " + ex.Message); return 1; }
        }

        /// <summary>
        /// Final review (multi-root round): 默认 /exportshots 的多根合并导出 —— 聚合全部
        /// 有效根到同一输出树 (保留 年\月\日 结构与 .png 扩展名): 同名相对路径由先根
        /// (staging) 胜出, 旧根独有文件照常导出; 一个根的访问失败不影响其余根。
        /// 显式 srcDir 仍走 ExportShots 单根语义; 管理员模式只有一个根, 行为不变。
        /// </summary>
        public static int ExportShotsAllRoots(string outDir)
        {
            try
            {
                string[] roots = VaultPaths();
                List<string> merged = new List<string>();
                List<string> mergedRoots = new List<string>();
                List<string> seen = new List<string>();
                for (int r = 0; r < roots.Length; r++)
                {
                    if (!Directory.Exists(roots[r])) continue;
                    string root = roots[r].TrimEnd('\\', '/');
                    string[] files = new string[0];
                    try { files = Directory.GetFiles(root, "*.ngs", SearchOption.AllDirectories); }
                    catch { continue; }   // one unreadable root never blocks the others
                    for (int i = 0; i < files.Length; i++)
                    {
                        string rel = files[i].Substring(root.Length).TrimStart('\\', '/');
                        bool duplicate = false;
                        for (int s = 0; s < seen.Count; s++)
                            if (string.Equals(seen[s], rel, StringComparison.OrdinalIgnoreCase)) { duplicate = true; break; }
                        if (duplicate) continue;   // the earlier root (staging) wins the name
                        seen.Add(rel);
                        merged.Add(files[i]);
                        mergedRoots.Add(root);
                    }
                }
                Console.WriteLine("active roots: " + roots.Length + "  merged shots: " + merged.Count);
                if (roots.Length == 0)
                {
                    // 终审(兼容补丁): 保管库/根不可解析时保持原单根语义的退出码 1,
                    // 多根聚合默认导出绝不静默成功。
                    Console.WriteLine("[FAIL] 没有可用的证据根: 保管库/暂存目录不存在或未找到。");
                    Console.WriteLine("       保管库为 SYSTEM 独占 —— 请以【管理员身份】运行");
                    Console.WriteLine("       (或直接右键以管理员运行 export_shots.cmd)。");
                    return 1;
                }
                if (merged.Count == 0)
                {
                    Console.WriteLine("[FAIL] 活动证据根中没有可读的 .ngs 存证。");
                    Console.WriteLine("       三种可能: 还没有截图 / 水印服务未运行 / 当前不是管理员 —— 保管库为 SYSTEM 独占, 需以【管理员身份】运行。");
                    return 1;
                }
                int ok = 0, fail = 0;
                for (int i = 0; i < merged.Count; i++)
                {
                    string rel = merged[i].Substring(mergedRoots[i].Length).TrimStart('\\', '/');
                    string dest = Path.Combine(outDir, Path.ChangeExtension(rel, ".png"));
                    try { Directory.CreateDirectory(Path.GetDirectoryName(dest)); } catch { }
                    string sha, err;
                    byte[] png = DecryptFile(merged[i], out sha, out err);
                    if (png == null) { fail++; Console.WriteLine("[FAIL] " + rel + ": " + err); continue; }
                    File.WriteAllBytes(dest, png);
                    ok++;
                    Console.WriteLine("[OK]   " + rel + "  sha256=" + sha);
                }
                Console.WriteLine("");
                Console.WriteLine("total=" + merged.Count + "  ok=" + ok + "  fail=" + fail + "  -> " + outDir);
                Console.WriteLine("每张 PNG 即一次截图取证; sha256 可用于比对图像未被篡改。");
                return fail == 0 ? 0 : 1;
            }
            catch (Exception ex) { Console.WriteLine("[FAIL] " + ex.Message); return 1; }
        }

        // ════════════════ 磁盘配额 ════════════════

        private static void PruneIfDue()
        {
            long budget = (long)MaxMb * 1024 * 1024;
            if (budget <= 0) return;
            if ((DateTime.Now - _lastPruneAt).TotalMinutes < 5 && _writtenSincePrune < 100) return;
            _lastPruneAt = DateTime.Now;
            _writtenSincePrune = 0;
            try
            {
                string root = RootDir();
                if (!Directory.Exists(root)) return;
                string[] files = Directory.GetFiles(root, "*.ngs", SearchOption.AllDirectories);

                // v2.21: 先删超期文件 (与服务端下发的 shot_vault_days 保持一致)
                int retainD = RetainDays;
                if (retainD > 0)
                {
                    DateTime cutoff = DateTime.Now.AddDays(-retainD);
                    for (int i = 0; i < files.Length; i++)
                    {
                        try { if (File.GetLastWriteTime(files[i]) < cutoff) File.Delete(files[i]); } catch { }
                    }
                    files = Directory.GetFiles(root, "*.ngs", SearchOption.AllDirectories);
                }

                long total = 0;
                for (int i = 0; i < files.Length; i++)
                {
                    try { total += new FileInfo(files[i]).Length; } catch { }
                }
                if (total <= budget) return;
                // 定宽 yyyy\MM\dd\NG_yyyyMMdd_HHmmss 路径: 字典序即时间序, 从最旧删起
                Array.Sort(files, StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < files.Length && total > budget; i++)
                {
                    try
                    {
                        long sz = new FileInfo(files[i]).Length;
                        File.Delete(files[i]);
                        total -= sz;
                    }
                    catch { }
                }
                // 清理清空后的日期目录
                try
                {
                    string[] years = Directory.GetDirectories(root);
                    foreach (string y in years)
                    {
                        string[] months = Directory.GetDirectories(y);
                        foreach (string m in months)
                        {
                            string[] days = Directory.GetDirectories(m);
                            foreach (string d in days)
                            {
                                if (Directory.GetFiles(d).Length == 0 && Directory.GetDirectories(d).Length == 0)
                                { try { Directory.Delete(d); } catch { } }
                            }
                            if (Directory.GetFiles(m).Length == 0 && Directory.GetDirectories(m).Length == 0)
                            { try { Directory.Delete(m); } catch { } }
                        }
                        if (Directory.GetFiles(y).Length == 0 && Directory.GetDirectories(y).Length == 0)
                        { try { Directory.Delete(y); } catch { } }
                    }
                }
                catch { }
            }
            catch { }
        }

        // ════════════════ 工具 ════════════════

        private static string ToHex(byte[] b)
        {
            StringBuilder sb = new StringBuilder(b.Length * 2);
            for (int i = 0; i < b.Length; i++) sb.Append(b[i].ToString("x2"));
            return sb.ToString();
        }

        private static byte[] RandomBytes(int n)
        {
            byte[] b = new byte[n];
            // 注: .NET 3.5 的 RNGCryptoServiceProvider 未实现 IDisposable, 不能用 using
            try { new RNGCryptoServiceProvider().GetBytes(b); }
            catch { try { new Random().NextBytes(b); } catch { } }
            return b;
        }
    }
}
