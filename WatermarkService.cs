// ============================================================================
// NetGuard 企业级 SYSTEM 跨 Session 穿透服务 (WatermarkService.cs)
// 参考历史代码架构融合：
// 1. 作为 Windows 服务以 SYSTEM 权限运行，普通用户/任务管理器无法杀掉
// 2. 利用 SessionHelper (WTSQueryUserToken + CreateProcessAsUser) 穿透 Session 0
// 3. 在所有登录用户的真实活动桌面会话中静默拉起 WatermarkOverlay.exe 并看门狗保活
// ============================================================================

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.ServiceProcess;
using System.Threading;

namespace NetGuard.Service
{
    public class WatermarkWindowsService : ServiceBase
    {
        private Thread _workerThread;
        // v2.26: 策略拉取/保管库/自愈/取件单独一个线程, 不再阻塞 2 秒会话巡检
        private Thread _maintenanceThread;
        private volatile bool _isRunning = false;
        // FIX SVC-02: 登录/解锁/唤醒事件强制清空拉活退避, 保证用户回到桌面后水印立即补齐
        // (预登录阶段会话可能已存在但取不到用户 token, 退避会被推到 300s, 不能让它压住登录后的首次拉起)
        private volatile bool _forceRetry = false;
        // v2.7c: 复活后存活校验 (-1=无需校验; N=已复活 N 次, 等待下一轮巡检确认是否真的活着)
        private int _clientVerify = -1;

        public WatermarkWindowsService()
        {
            // v2.20: 服务名可配置 (构建时烧入, 见 build_all.bat 的 NG_SVCNAME)。
            // install.cmd 用同一个名字注册, 二者同源, 不存在对不上的可能。
            string sn = null;
            try { sn = BakedConfig.ServiceName; } catch { }
            this.ServiceName = string.IsNullOrEmpty(sn) ? "NetGuardWatermarkService" : sn;
            this.CanStop = true;
            this.CanShutdown = true;
            this.CanPauseAndContinue = false;
            // v2.7d (借鉴 win7watermark 参考实现): 订阅会话切换 + 电源事件
            this.CanHandleSessionChangeEvent = true;
            this.CanHandlePowerEvent = true;
        }

        // v2.20: 进程/可执行文件名统一从构建期烧入的配置取 (缺省回退原名)
        private static string OverlayExeName()
        {
            try { if (!string.IsNullOrEmpty(BakedConfig.OverlayExe)) return BakedConfig.OverlayExe; } catch { }
            return "WatermarkOverlay.exe";
        }
        private static string GuardExeName()
        {
            try { if (!string.IsNullOrEmpty(BakedConfig.GuardExe)) return BakedConfig.GuardExe; } catch { }
            return "WatermarkGuard.exe";
        }
        private static string ServiceExeName()
        {
            try { if (!string.IsNullOrEmpty(BakedConfig.ServiceExe)) return BakedConfig.ServiceExe; } catch { }
            return "WatermarkService.exe";
        }
        private static string ClientExeName()
        {
            return "WatermarkClient.exe";
        }
        private static string ClientProcName()
        {
            return "WatermarkClient";
        }

        // v2.7d: 唤醒信号 —— 会话/电源事件触发 WorkerLoop 立即巡检 (不等 2 秒轮询)。
        // 真实缺口: Win7 睡眠唤醒/快速用户切换后, overlay 进程可能仍在但图层已失效
        // (DWM 重置 / 桌面切换丢失 z-order), 仅靠"进程存在"巡检发现不了; 参考程序
        // 在 SessionUnlock / ResumeSuspend 时主动拉起, 互斥锁保证不产生双图层。
        private static System.Threading.AutoResetEvent _wakeSignal =
            new System.Threading.AutoResetEvent(false);

        /// <summary>
        /// v2.14 启动时自注册构建期固化的卸载密码 (MD5) 到 HKLM。
        /// v2.16k.3: 打开可写的 HKLM\SOFTWARE\NetGuard 键, 不存在则自动创建。
        /// 旧行为 OpenSubKey(...,true) 在键不存在时返回 null, 服务首次拉取的
        /// 策略会被静默丢弃 (键由 Overlay 稍后才创建), 造成策略短暂/持续缺失。
        private Microsoft.Win32.RegistryKey OpenNetGuardKeyWritable()
        {
            try
            {
                // v2.17: v2.16k.3 accidentally made this method call ITSELF (infinite
                // recursion -> StackOverflowException, uncatchable) so the service
                // crashed on first successful policy pull / uninstall-key register.
                // Correct semantics: open writable, auto-create when missing.
                Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey("SOFTWARE\\NetGuard", true);
                if (k == null) k = Microsoft.Win32.Registry.LocalMachine.CreateSubKey("SOFTWARE\\NetGuard");
                return k;
            }
            catch { return null; }
        }

        /// <summary>
        /// 服务以 SYSTEM 运行, 写入必然成功, 兜底覆盖用户态权限不足场景。
        /// </summary>
        private void TryRegisterUninstallKey()
        {
            try
            {
                string hash = BakedConfig.UninstallKeyHash;
                if (string.IsNullOrEmpty(hash) || hash.Length < 16) return;
                using (Microsoft.Win32.RegistryKey k = OpenNetGuardKeyWritable())
                {
                    if (k != null && k.GetValue("UninstallKey") == null) k.SetValue("UninstallKey", hash);
                }
            }
            catch { }
        }

        private void WakeWorker()
        {
            try { _wakeSignal.Set(); } catch { }
        }

        // 登录/解锁: 用户会话重建或桌面切换, 立即巡检补齐该会话的 overlay/guard
        protected override void OnSessionChange(SessionChangeDescription changeDescription)
        {
            base.OnSessionChange(changeDescription);
            if (changeDescription.Reason == SessionChangeReason.SessionLogon ||
                changeDescription.Reason == SessionChangeReason.SessionUnlock ||
                changeDescription.Reason == SessionChangeReason.RemoteConnect)
            {
                ServiceLog.Write("SessionEvent: " + changeDescription.Reason + " (session " + changeDescription.SessionId + ") -> immediate patrol");
                _forceRetry = true;   // FIX SVC-02: 会话状态变化后强制重试 (不受退避限制)
                WakeWorker();
            }
            // v3.5 Task 10 (Watch v1): 每个会话变化都通知 Watch supervisor 重新解析身份。
            // 默认休眠: supervisor 未 Start 时这里是空调用, legacy 30 秒拉取行为不变。
            WatchV1ServiceWatch.NotifySessionChange();
        }

        // 睡眠唤醒 (S3/S4): Win7 唤醒后 overlay 图层大概率失效, 立即巡检复活
        protected override bool OnPowerEvent(PowerBroadcastStatus powerStatus)
        {
            if (powerStatus == PowerBroadcastStatus.ResumeSuspend ||
                powerStatus == PowerBroadcastStatus.ResumeAutomatic ||
                powerStatus == PowerBroadcastStatus.ResumeCritical)
            {
                ServiceLog.Write("PowerEvent: " + powerStatus + " -> immediate patrol");
                _forceRetry = true;   // FIX SVC-02: 唤醒后强制重试 (不受退避限制)
                WakeWorker();
            }
            return base.OnPowerEvent(powerStatus);
        }

        protected override void OnStart(string[] args)
        {
            TryRegisterUninstallKey(); // v2.14: SYSTEM 权限下注册构建期固化卸载密钥
            EnsureDataDirs();          // 机器 Vault/日志/备份；用户暂存由 Guard 自行创建
            ServiceLog.Write("=== NetGuardWatermarkService started (PID " + Process.GetCurrentProcess().Id + ") ===");
            _isRunning = true;
            // v3.5 Task 13 (spec 10.2): 立即评估一次 full-bundle 门控 (默认 Legacy;
            // 之后 MaintenanceLoop 的 PolicyPullTick 每 30 秒复查一次)。
            try { WatchBundleGateTick(); } catch { }
            _workerThread = new Thread(new ThreadStart(WorkerLoop));
            _workerThread.IsBackground = true;
            _workerThread.Start();
            _maintenanceThread = new Thread(new ThreadStart(MaintenanceLoop));
            _maintenanceThread.IsBackground = true;
            _maintenanceThread.Start();
        }

        protected override void OnStop()
        {
            ServiceLog.Write("=== NetGuardWatermarkService stopping (CLEAN stop) ===");
            _isRunning = false;
            // v3.5 Task 10/13 (Watch v1): 默认休眠的 Stop 入口 (supervisor 未 Start 时为空调用);
            // full-bundle 门控开启时, 服务停止必须一并停止 Watch supervisor 并复位门控闩锁。
            WatchV1ServiceWatch.StopSupervisor();
            _watchBundleOn = false;
            // v2.18: 用信号 + Join 优雅停机, 不再 Thread.Abort() —— Abort 会把
            // 工作线程从 WaitOne/内核调用中硬撕裂, 注册表句柄/令牌可能停在
            // 不一致状态; 且 .NET 2.0+ 已弃用。工作线程每轮都检查 _isRunning
            // 且最多等 2 秒唤醒信号, Join(5s) 足够, 永不残留线程。
            try { WakeWorker(); } catch { }
            try
            {
                if (_workerThread != null && _workerThread.IsAlive)
                    _workerThread.Join(5000);
                if (_maintenanceThread != null && _maintenanceThread.IsAlive)
                    _maintenanceThread.Join(5000);
            }
            catch { }
        }

        private DateTime _lastPolicyPull = DateTime.MinValue;
        internal Func<string, string> PolicyGetOverride = null;

        // ── v3.5 Task 13 (spec 10.2): the Service-side full-bundle Watch gate ──
        // One-way latch: once the bundle gate passes, the supervisor owns the
        // policy network until the service stops (no flapping between pulls);
        // default Legacy, re-evaluated at most every 30 s.
        private static bool _watchBundleOn = false;
        private static DateTime _lastWatchGateEval = DateTime.MinValue;

        /// <summary>
        /// v3.5 Task 13 (spec 10.2): the full-bundle Watch gate tick. True while the
        /// Watch bundle owns the policy network (the supervisor runs; the legacy
        /// 30-second PolicyPullTick stays off). Default Legacy; the gate re-evaluates
        /// at most every 30 s (both consumer markers only exist after Guard/Overlay
        /// once ran with the Watch consumer) and latches Watch ON until the service
        /// stops. NEVER sets the enablement flag itself: Task 14 provisioning owns
        /// the controlled enablement.
        /// </summary>
        private static bool WatchBundleGateTick()
        {
            if (_watchBundleOn) return true;
            if ((DateTime.Now - _lastWatchGateEval).TotalSeconds < 30) return false;
            _lastWatchGateEval = DateTime.Now;
            try
            {
                if (!WatchV1ServiceBundleGate.EvaluateFromMachine(AppDomain.CurrentDomain.BaseDirectory)) return false;
            }
            catch { return false; }
            // 启动失败不闩锁: 门控 30 秒后重试; 闩锁只在 supervisor 真正运行后生效。
            if (!WatchV1ServiceWatch.StartSupervisor()) return false;
            _watchBundleOn = true;
            ServiceLog.Write("[WatchV1] full-bundle gate passed: supervisor owns the policy network; the legacy 30 s pull is disabled");
            return true;
        }

        // ── v2.19 截图存证保管库 (SYSTEM 独占) ──
        private DateTime _lastVaultMove = DateTime.MinValue;
        private DateTime _lastVaultPrune = DateTime.MinValue;
        private static int _vaultMaxMb = 512;
        private static int _vaultRetainDays = 90;   // v2.21: 保留天数, 超期自动删除
        private static bool _vaultAclOk = false;
        // v2.22 取证取件 + 安装目录自愈
        private DateTime _lastFetchPoll = DateTime.MinValue;
        private static DateTime _nextAutoShotSync = DateTime.MinValue;
        private DateTime _lastSelfHeal = DateTime.MinValue;
        private static bool _legacyDataMigrated = false;   // 旧暂存/Vault 一次性迁入机器 Vault
        private static bool _forensicFetchOn = true;
        private static bool _shotAutoSyncOn = false;
        private static bool _backupAclOk = false;

        // Explicit OS-boundary seams for the .NET 3.5 Guard test bundle. Production
        // leaves these null; tests never call WTS, SHGetFolderPath or real evidence.
        internal static Func<uint, IntPtr> QueryUserTokenOverride;
        internal static Func<IntPtr, string> UserLocalAppDataOverride;
        internal static Action<IntPtr> CloseUserTokenOverride;
        internal static Func<uint[]> EnumerateUserSessionsOverride;
        internal static Action<string, string> CopyFileOverride;
        internal static Func<string, FileAttributes> FileAttributesOverride;
        internal static Func<string, bool> EnsureVaultSecuredOverride;
        internal static Action<string> DeleteSourceFileOverride;
        // Task 3: fires while the delete-on-close source pin is HELD (before the
        // disposal that performs the handle-based deletion).
        internal static Action<string> SourcePinnedForDeleteOverride;
        // Task 3: installer's PREV_INSTALL record; cleared only after the whole
        // legacy migration fully succeeded.
        internal static Action ClearMigrationSourcePathOverride;
        // Final review seams (vault security re-check + migration backoff): production
        // leaves them null; tests inject the vault owner/DACL read-back, the vault path
        // and the migration clock. The delegate types live here so Guard tests compile
        // against one shared source.
        internal delegate bool VaultAclCheckDelegate(string path);
        internal static VaultAclCheckDelegate VaultAclReadbackOverride = null;
        internal delegate void VaultHardenDelegate(string directory);
        internal static VaultHardenDelegate VaultHardenOverride = null;
        internal delegate string VaultDirDelegate();
        internal static VaultDirDelegate VaultDirPathOverride = null;
        internal delegate DateTime NowDelegate();
        internal static NowDelegate LegacyMigrationNowOverride = null;
        private static DateTime _nextLegacyMigrationAttempt = DateTime.MinValue;

        private const int CsidlLocalAppData = 0x001c;
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern int SHGetFolderPath(IntPtr hwndOwner, int nFolder,
            IntPtr hToken, uint dwFlags, StringBuilder pszPath);

        /// <summary>
        /// v2.16 策略获取与持久化 (SYSTEM 服务专属职责):
        ///   每 30 秒 GET /api/policy (免认证 KV 文本), 以 HMAC-SHA256 签名后写入
        ///   HKLM\SOFTWARE\NetGuard\PolicyCache (普通用户只读)。
        /// Overlay/Guard 启动与运行期只读注册表, 策略文件彻底退役。
        /// v3.5 Task 13 (spec 10.2): Watch bundle 模式下本拉取彻底让位 —— Service 的
        /// Watch supervisor 独占策略网络与 HKLM\SOFTWARE\NetGuard\PolicyCache, 旧 30 秒
        /// 拉取不再写同一个值 (两条通道并发写同一单值会互相覆盖 cacheSeq/防回滚)。
        /// </summary>
        private void PolicyPullTick()
        {
            try
            {
                if (WatchBundleGateTick()) return;   // Task 13: Watch bundle owns the policy network exclusively
                if ((DateTime.Now - _lastPolicyPull).TotalSeconds < 30) return;
                _lastPolicyPull = DateTime.Now;

                string url = ServiceServerEndpoint.CurrentUrlBase() + "/api/policy?deviceId=" + Uri.EscapeDataString(Environment.MachineName);
                // FIX C4: 追加活动控制台会话用户名, 降低 HKLM 缓存与心跳/Guard 有效策略的口径不一致
                string activeUser = ActiveConsoleUserName();
                if (activeUser.Length > 0) url += "&username=" + Uri.EscapeDataString(activeUser);
                string kv = PolicyGetOverride == null ? HttpGetString(url, 5000) : PolicyGetOverride(url);
                if (string.IsNullOrEmpty(kv) || kv.IndexOf("=", StringComparison.Ordinal) < 0)
                    return; // 未拉到/非策略响应: 保留 HKLM 与当前迁移地址

                kv = kv.TrimEnd() + Environment.NewLine;
                ServiceServerEndpoint.ApplyPolicyKv(kv);
                ParseVaultPolicy(kv); // v2.19: 从服务端策略里取保管库配额
                string signed = kv + "#hmac=" + HmacHexSv(kv);
                // v3.0.2 修复(P0): 去重依据改为注册表现值。旧实现比较内存 _lastPulledKv,
                // 若 HKLM 的 PolicyCache 被外部删除 (清理脚本/误操作/优化工具), 内容未变
                // 就永不重写 → 新拉起的 Overlay/Guard 读不到策略、静默回落默认。
                // 现在注册表缺失或值不同都会重写; 内容真没变且注册表完好时零写入。
                using (Microsoft.Win32.RegistryKey k = OpenNetGuardKeyWritable())
                {
                    if (k == null) return;
                    object cur = k.GetValue("PolicyCache");
                    if (cur != null && (cur is string) && string.Equals((string)cur, signed, StringComparison.Ordinal)) return;
                    k.SetValue("PolicyCache", signed);
                }
            }
            catch (System.Net.WebException wex)
            {
                if (wex.Response == null && ServiceServerEndpoint.TransportFailed())
                    _lastPolicyPull = DateTime.MinValue; // 下一轮立即回连烘焙旧服务器
            }
            catch { } // 本地注册表/IO/解析异常不是传输失败，绝不清除有效迁移
        }

        /// <summary>
        /// FIX C4: 取"活动控制台会话"的登录用户名 (WTSQuerySessionInformation/WTSUserName),
        /// 取不到 (Session 0 / 登录界面 / 无会话) 返回空串 —— 调用方省略 username 参数。
        /// </summary>
        private static string ActiveConsoleUserName()
        {
            IntPtr buf = IntPtr.Zero;
            try
            {
                uint sid = SessionHelper.WTSGetActiveConsoleSessionId();
                if (sid == 0xFFFFFFFF) return "";
                int bytes = 0;
                // WTSUserName = 5 (WTS_INFO_CLASS)
                if (!SessionHelper.WTSQuerySessionInformation(IntPtr.Zero, sid, 5, out buf, out bytes)) return "";
                if (buf == IntPtr.Zero || bytes <= 1) return "";
                string name = Marshal.PtrToStringUni(buf);
                return name == null ? "" : name.Trim();
            }
            catch { return ""; }
            finally
            {
                if (buf != IntPtr.Zero) { try { SessionHelper.WTSFreeMemory(buf); } catch { } }
            }
        }

        private static string HmacHexSv(string content)
        {
            try
            {
                System.Security.Cryptography.HMACSHA256 h = new System.Security.Cryptography.HMACSHA256(PolicyHmacKeySv());
                byte[] code = h.ComputeHash(Encoding.UTF8.GetBytes(content == null ? "" : content));
                h.Clear();
                StringBuilder sb = new StringBuilder(code.Length * 2);
                foreach (byte b in code) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
            catch { return ""; }
        }

        /// <summary>
        /// v2.16 轻量 HTTP GET。WebException 由调用方按真实传输失败分类；非 OK 返回空串。
        /// </summary>
        private static string HttpGetString(string url, int timeoutMs)
        {
            System.Net.HttpWebRequest req = (System.Net.HttpWebRequest)System.Net.WebRequest.Create(url);
            req.Method = "GET";
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.KeepAlive = false;
            using (System.Net.HttpWebResponse resp = (System.Net.HttpWebResponse)req.GetResponse())
            {
                if (resp.StatusCode != System.Net.HttpStatusCode.OK) return "";
                using (System.IO.StreamReader reader = new System.IO.StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                    return reader.ReadToEnd();
            }
        }


        private static byte[] PolicyHmacKeySv()
        {
            // v3.5 Task 8: 单一密钥派生来源 —— 旧 30 秒拉取路径与 Watch v1 签名缓存
            // (WatchV1ServicePolicyCache) 必须永远使用同一把本地 HMAC 密钥, 否则旧
            // Guard/Overlay 将无法验证新签名。派生表达式保持逐字节不变。
            return WatchV1ServicePolicyCache.LocalPolicyHmacKey();
        }

        // ══════════════ v2.19 截图存证保管库 (SYSTEM 独占, 用户不可读/不可删) ══════════════

        private static void EnsureDataDirs()
        {
            EnsureDataDirs(NgStorage.InstallRoot(), NgStorage.VaultDir(), NgStorage.LogDir(), NgStorage.BackupDir());
        }

        internal static void EnsureDataDirs(string installRoot, string vaultDir, string logDir, string backupDir)
        {
            try
            {
                if (string.IsNullOrEmpty(installRoot)) return;
                Directory.CreateDirectory(Path.Combine(installRoot, "data"));
                // Never create the process-local staging API result here: under SYSTEM
                // that is systemprofile, not an interactive user's evidence directory.
                // Task 3 (review Minor): the machine vault is ALSO never created here.
                // TryEnsureVaultSecured creates it AND hardens it (SYSTEM owner, no
                // inheritance, SYSTEM+Administrators only) AND reads it back in the
                // same call; evidence only moves in after that read-back succeeds.
                // Creating an unprotected directory first would open a first-start
                // window in which a user could replace it with a junction.
                Directory.CreateDirectory(logDir);
                Directory.CreateDirectory(backupDir);
            }
            catch (Exception ex) { try { ServiceLog.Write("[Storage] EnsureDataDirs: " + ex.Message); } catch { } }
        }

        private static string VaultDirPath()
        {
            try
            {
                if (VaultDirPathOverride != null)
                {
                    string overridden = VaultDirPathOverride();
                    if (!string.IsNullOrEmpty(overridden)) return overridden;
                }
            }
            catch { }
            try
            {
                // 机器保管库固定在 CommonApplicationData\NetGuard\Vault。
                string v = NgStorage.VaultDir();
                if (!string.IsNullOrEmpty(v)) return v;
            }
            catch { }
            try
            {
                string appData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                return Path.Combine(Path.Combine(appData, "NetGuard"), "Vault");
            }
            catch { return ""; }
        }

        internal static string GetUserStagingDir(uint sessionId)
        {
            IntPtr token = IntPtr.Zero;
            try
            {
                if (QueryUserTokenOverride != null)
                {
                    token = QueryUserTokenOverride(sessionId);
                }
                else if (!SessionHelper.WTSQueryUserToken(sessionId, out token))
                {
                    return "";
                }
                if (token == IntPtr.Zero) return "";

                string localAppData;
                if (UserLocalAppDataOverride != null)
                {
                    localAppData = UserLocalAppDataOverride(token);
                }
                else
                {
                    StringBuilder path = new StringBuilder(260);
                    int hr = SHGetFolderPath(IntPtr.Zero, CsidlLocalAppData, token, 0, path);
                    localAppData = hr >= 0 ? path.ToString() : "";
                }
                if (string.IsNullOrEmpty(localAppData)) return "";
                return NgStorage.StagingDirForUser(localAppData);
            }
            catch { return ""; }
            finally
            {
                if (token != IntPtr.Zero)
                {
                    try
                    {
                        if (CloseUserTokenOverride != null) CloseUserTokenOverride(token);
                        else SessionHelper.CloseHandle(token);
                    }
                    catch { }
                }
            }
        }

        internal static string[] EnumerateUserStagingDirs()
        {
            List<string> dirs = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            uint[] sessions;
            try
            {
                sessions = EnumerateUserSessionsOverride != null
                    ? EnumerateUserSessionsOverride() : EnumerateUserSessions();
            }
            catch { return new string[0]; }
            if (sessions == null) return new string[0];
            for (int i = 0; i < sessions.Length; i++)
            {
                try
                {
                    string dir = GetUserStagingDir(sessions[i]);
                    if (string.IsNullOrEmpty(dir)) continue;
                    string full = Path.GetFullPath(dir).TrimEnd('\\', '/');
                    if (seen.Add(full)) dirs.Add(full);
                }
                catch { /* a session without a resolvable profile is skipped */ }
            }
            return dirs.ToArray();
        }

        /// <summary>
        /// 一次性把旧版安装目录暂存/Vault 与既有 ProgramData Vault 迁入机器 Vault。
        /// 旧暂存已经是加密证据，不再经过 SERVICE 账户或任何用户暂存目录。
        /// 失败只记日志, 不阻塞服务；ACL 未确认前保持迁移标记以便下轮重试。
        /// Task 3: 全部旧根 (当前安装 + 安装器记录的 PREV_INSTALL + 旧 exe\screens +
        /// 旧 ProgramData Vault) 完整成功才置 _legacyDataMigrated 并清除
        /// MigrationSourcePath；瞬时失败下一轮幂等重试, 绝不丢源、不重复。
        /// </summary>
        private static void MigrateLegacyDataOnce()
        {
            if (_legacyDataMigrated) return;
            string previousInstall = ReadMigrationSourcePath();
            if (!TryCompleteLegacyMigrationWithBackoff(NgStorage.VaultDir(), NgStorage.LegacyStagingDir(),
                NgStorage.InstallRoot(), previousInstall, NgStorage.LegacyVaultDir()))
                return;
            MigrateLegacyBackupArtifacts();
        }

        /// <summary>
        /// Final review Minor: a permanently conflicting/locked legacy root is not
        /// rescanned on every 2s maintenance tick (full tree walk + re-hash + log
        /// line). A failed round arms a >= 60s backoff; the skip produces no scan, no
        /// log line and no marker touch. Full success still latches immediately.
        /// </summary>
        private const int LegacyMigrationRetrySeconds = 90;

        private static DateTime LegacyMigrationNow()
        {
            try { if (LegacyMigrationNowOverride != null) return LegacyMigrationNowOverride(); } catch { }
            return DateTime.Now;
        }

        internal static bool TryCompleteLegacyMigrationWithBackoff(string vaultDir, string legacyExeScreens,
            string installRoot, string previousInstallRoot, string legacyProgramDataVault)
        {
            if (_legacyDataMigrated) return true;
            if (LegacyMigrationNow() < _nextLegacyMigrationAttempt) return false;
            bool complete = TryCompleteLegacyMigration(vaultDir, legacyExeScreens, installRoot,
                previousInstallRoot, legacyProgramDataVault);
            if (!complete)
            {
                _nextLegacyMigrationAttempt = LegacyMigrationNow().AddSeconds(LegacyMigrationRetrySeconds);
                try
                {
                    ServiceLog.Write("[Migrate] legacy migration incomplete, next full retry in "
                        + LegacyMigrationRetrySeconds.ToString() + "s (conflicts/locks preserved as-is)");
                }
                catch { }
            }
            return complete;
        }

        /// <summary>
        /// Task 3: owns the migrated latch and the MigrationSourcePath clearing. All
        /// legacy roots are explicit parameters so the guard tests drive the exact
        /// production state machine without touching real HKLM, install roots or the
        /// real ProgramData vault. True only when every root fully migrated.
        /// </summary>
        internal static bool TryCompleteLegacyMigration(string vaultDir, string legacyExeScreens,
            string installRoot, string previousInstallRoot, string legacyProgramDataVault)
        {
            if (_legacyDataMigrated) return true;
            if (!MigrateLegacyData(vaultDir, legacyExeScreens, installRoot,
                previousInstallRoot, legacyProgramDataVault))
                return false;
            _legacyDataMigrated = true;
            if (!string.IsNullOrEmpty(previousInstallRoot)) ClearMigrationSourcePath();
            return true;
        }

        /// <summary>
        /// Task 3: migrates every legacy evidence root into the machine vault. The
        /// vault must be secured (created + hardened + read-back OK) BEFORE any
        /// evidence moves; an ACL failure leaves every source untouched for retry.
        /// 自迁移 (旧根 == 新 Vault) 与缺失旧根都算成功; 每个文件走 CopyNgsVerified
        /// 的校验复制语义, 空目录仅安全清理, 旧数据根绝不递归删除。
        /// </summary>
        private static bool MigrateLegacyData(string vaultDir, string legacyExeScreens,
            string installRoot, string previousInstallRoot, string legacyProgramDataVault)
        {
            try
            {
                if (string.IsNullOrEmpty(vaultDir)) return false;
                if (!TryEnsureVaultSecured(vaultDir)) return false;   // ACL first: no move before hardening
                bool all = true;
                all = MoveNgsTree(legacyExeScreens, vaultDir, "[Migrate] screens") && all;           // 旧 exe\screens
                all = MoveNgsTree(NgStorage.LegacyInstallStagingDir(installRoot),
                    vaultDir, "[Migrate] install screens") && all;                                   // 当前 data\screens
                all = MoveNgsTree(NgStorage.LegacyInstallVaultDir(installRoot),
                    vaultDir, "[Migrate] install vault") && all;                                     // 当前 data\Vault
                if (!string.IsNullOrEmpty(previousInstallRoot))
                {
                    all = MoveNgsTree(NgStorage.LegacyInstallStagingDir(previousInstallRoot),
                        vaultDir, "[Migrate] prev screens") && all;                                  // PREV_INSTALL data\screens
                    all = MoveNgsTree(NgStorage.LegacyInstallVaultDir(previousInstallRoot),
                        vaultDir, "[Migrate] prev vault") && all;                                    // PREV_INSTALL data\Vault
                }
                all = MoveNgsTree(legacyProgramDataVault, vaultDir, "[Migrate] vault") && all;        // 旧 ProgramData Vault
                return all;
            }
            catch (Exception ex)
            {
                try { ServiceLog.Write("[Migrate] legacy data: " + ex.Message); } catch { }
                return false;
            }
        }

        /// <summary>安装器在覆盖 InstallPath 前记录的 PREV_INSTALL (Task 4 写入)。</summary>
        private static string ReadMigrationSourcePath()
        {
            try
            {
                using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey("SOFTWARE\\NetGuard", false))
                {
                    if (k == null) return "";
                    object v = k.GetValue("MigrationSourcePath");
                    return v == null ? "" : v.ToString().Trim();
                }
            }
            catch { return ""; }
        }

        /// <summary>仅在整个迁移完整成功后由 TryCompleteLegacyMigration 调用。</summary>
        private static void ClearMigrationSourcePath()
        {
            if (ClearMigrationSourcePathOverride != null) { ClearMigrationSourcePathOverride(); return; }
            try
            {
                using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey("SOFTWARE\\NetGuard", true))
                {
                    if (k != null) k.DeleteValue("MigrationSourcePath", false);
                }
            }
            catch { }
        }

        /// <summary>旧 ProgramData 自愈备份清单/二进制迁入新备份目录 (尽力而为, 非证据)。</summary>
        private static void MigrateLegacyBackupArtifacts()
        {
            try
            {
                string oldBak = "";
                try
                {
                    oldBak = Path.Combine(Path.Combine(
                        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NetGuard"), "backup");
                }
                catch { }
                string newBak = NgStorage.BackupDir();
                if (!string.IsNullOrEmpty(oldBak) && !string.IsNullOrEmpty(newBak) &&
                    Directory.Exists(oldBak) && !PathEquals(oldBak, newBak))
                {
                    Directory.CreateDirectory(newBak);
                    string[] names = new string[] { "manifest.txt", BakedConfig.OverlayExe, BakedConfig.GuardExe, BakedConfig.ServiceExe,
                        BakedConfig.OverlayExe + ".config", BakedConfig.GuardExe + ".config", BakedConfig.ServiceExe + ".config" };
                    for (int i = 0; i < names.Length; i++)
                    {
                        string src = Path.Combine(oldBak, names[i]);
                        string dst = Path.Combine(newBak, names[i]);
                        try { if (File.Exists(src) && !File.Exists(dst)) File.Copy(src, dst, false); }
                        catch { }
                    }
                }
            }
            catch { }
        }

        private static bool PathEquals(string a, string b)
        {
            try
            {
                return string.Equals(Path.GetFullPath(a).TrimEnd('\\'), Path.GetFullPath(b).TrimEnd('\\'),
                    StringComparison.OrdinalIgnoreCase);
            }
            catch { return string.Equals(a, b, StringComparison.OrdinalIgnoreCase); }
        }

        /// <summary>Task 3: per-file outcome counters of one evidence-tree walk.</summary>
        private sealed class EvidenceWalkResult
        {
            internal int Copied;    // fresh verified copy or verified duplicate cleanup
            internal int Conflicts; // same name, different hash: BOTH kept for inspection
            internal int Retries;   // verified bytes safe in the vault, source cleanup pending
            internal int Rejected;  // non-evidence names (bad date/device name/extension): left in place
            internal bool Aborted;   // vault preparation or an unsafe root: nothing more to do
        }

        /// <summary>
        /// Task 3: walks one evidence tree WITHOUT following reparse points
        /// (never SearchOption.AllDirectories), validates every relative path
        /// (real yyyy\MM\dd date layout, no rooted/../links, legal .ngs names, no
        /// Windows reserved device names) and moves each file with CopyNgsVerified.
        /// Missing roots and self-migrations are no-ops (nothing to count).
        /// </summary>
        private static EvidenceWalkResult MoveEvidenceTree(string oldRoot, string newRoot)
        {
            EvidenceWalkResult result = new EvidenceWalkResult();
            try
            {
                if (string.IsNullOrEmpty(oldRoot) || string.IsNullOrEmpty(newRoot)) return result;
                if (PathEquals(oldRoot, newRoot)) return result;   // self-migration: nothing to do
                if (!Directory.Exists(oldRoot)) return result;     // missing root: nothing to do
                if (IsReparsePoint(oldRoot)) { result.Aborted = true; return result; }
                string root = Path.GetFullPath(oldRoot).TrimEnd('\\', '/');
                string vault = Path.GetFullPath(newRoot).TrimEnd('\\', '/');
                if (!TryPrepareVaultDirectory(vault, vault)) { result.Aborted = true; return result; }

                Stack<string> pending = new Stack<string>();
                pending.Push(root);
                while (pending.Count > 0)
                {
                    string directory = pending.Pop();
                    if (IsReparsePoint(directory)) continue;
                    string[] files;
                    try { files = Directory.GetFiles(directory, "*.ngs", SearchOption.TopDirectoryOnly); }
                    catch { continue; }
                    for (int i = 0; i < files.Length; i++)
                    {
                        try
                        {
                            if (IsReparsePoint(files[i])) continue;
                            string source = Path.GetFullPath(files[i]);
                            if (!IsPathWithinRoot(root, source)) continue;
                            string relative = source.Substring(root.Length).TrimStart('\\', '/');
                            string normalized;
                            if (!TryNormalizeEvidenceRelativePath(relative, out normalized))
                            {
                                result.Rejected++;
                                continue;
                            }
                            string canonical = Path.GetFullPath(Path.Combine(root, normalized));
                            if (!string.Equals(source, canonical, StringComparison.OrdinalIgnoreCase)) continue;
                            string destination = Path.GetFullPath(Path.Combine(vault, normalized));
                            if (!IsPathWithinRoot(vault, destination)) continue;
                            if (!TryPrepareVaultDirectory(vault, Path.GetDirectoryName(destination))) { result.Aborted = true; continue; }
                            if (!IsPathChainStable(root, source)) continue;
                            if (CopyNgsVerified(source, destination, root))
                            {
                                result.Copied++;
                            }
                            else if (File.Exists(destination))
                            {
                                if (SameFileContent(source, destination)) result.Retries++;
                                else result.Conflicts++;
                            }
                            else result.Retries++;
                        }
                        catch { /* one busy/invalid file stays for the next pass */ }
                    }

                    string[] children;
                    try { children = Directory.GetDirectories(directory, "*", SearchOption.TopDirectoryOnly); }
                    catch { children = new string[0]; }
                    for (int i = 0; i < children.Length; i++)
                        if (!IsReparsePoint(children[i])) pending.Push(children[i]);
                }
                if (result.Copied > 0) CleanEmptyDirs(root);
            }
            catch { }
            return result;
        }

        /// <summary>
        /// Task 3: verified migration of one legacy root. True only when every valid
        /// .ngs file was Copied (fresh or duplicate cleanup) - conflicts and pending
        /// source cleanups keep the old root for the next idempotent round. Rejected
        /// non-evidence names never block: they stay where they are for inspection.
        /// Missing roots and self-migrations are a full success.
        /// </summary>
        private static bool MoveNgsTree(string oldRoot, string newRoot, string tag)
        {
            try
            {
                EvidenceWalkResult result = MoveEvidenceTree(oldRoot, newRoot);
                if (result.Aborted)
                {
                    ServiceLog.Write(tag + ": aborted (vault preparation / unsafe reparse root) -> " + newRoot);
                    return false;
                }
                if (result.Copied + result.Rejected > 0 || result.Conflicts > 0 || result.Retries > 0)
                    ServiceLog.Write(tag + ": copied=" + result.Copied + " conflicts=" + result.Conflicts
                        + " pending=" + result.Retries + " rejected=" + result.Rejected + " -> " + newRoot);
                return result.Conflicts == 0 && result.Retries == 0;
            }
            catch (Exception ex)
            {
                try { ServiceLog.Write(tag + " failed: " + ex.Message); } catch { }
                return false;
            }
        }

        /// <summary>
        /// v2.19 保管库落地与加固:
        ///   1) 目录不存在则创建 (SYSTEM 创建 => 属主 SYSTEM);
        ///   2) 明确 SetOwner(SYSTEM) —— 实测证明: 若属主是某个普通用户 (例如用户
        ///      抢先建了该目录), 他能凭"属主可改 DACL"的规则夺回权限并删除, 加固
        ///      就形同虚设。SYSTEM 持有属主后, 普通用户再无任何抓手;
        ///   3) 机器 Vault: 断开继承, 仅 SYSTEM + Administrators 完全控制
        ///      => 普通用户不可读、不可写、不可删 (实测三项全部被拒);
        ///   4) 设置后回读 owner/DACL/继承保护，全部确认才允许证据搬入；
        ///      服务不再给 systemprofile 或用户暂存目录授予 Users=Modify。
        /// 失败不阻断服务 (仅记录), 下一轮继续重试。
        /// </summary>
        private static void EnsureVaultSecured()
        {
            TryEnsureVaultSecured(VaultDirPath());
        }

        private static bool TryEnsureVaultSecured(string vault)
        {
            bool previouslyOk = _vaultAclOk;
            try
            {
                if (EnsureVaultSecuredOverride != null) return EnsureVaultSecuredOverride(vault);
                if (string.IsNullOrEmpty(vault)) return false;
                // Final review Critical: NO one-shot latch. Every entry re-verifies the
                // whole path chain, the parent takeover, the vault existence and the
                // owner/DACL read-back; a failing verification re-hardens, a failing
                // hardening refuses collection/pruning/upload for this round.
                _vaultAclOk = false;
                // Task 4 (Task 3 review Minor follow-up): EVERY component of the vault
                // path - the drive root, every ancestor directory and the leaf itself -
                // is reparse-checked BEFORE anything is created or hardened. A junction
                // planted at ANY ancestor (for example C:\ProgramData\NetGuard) would
                // otherwise receive both the hardening and every evidence copy inside
                // its junction target; checking only the leaf is not enough.
                if (!IsPathChainReparseFree(vault))
                {
                    LogVaultRefusal("[Vault] vault path chain contains a reparse point, refusing to secure or move evidence: " + vault);
                    return false;
                }
                // Final review Critical: the vault PARENT (C:\ProgramData\NetGuard) is
                // taken over FIRST - owner=SYSTEM, inheritance cut, SYSTEM+Administrators
                // only. A user-pre-created parent keeps WRITE_DAC (as owner) and could
                // rename+replace the vault with a junction even after the vault itself
                // was hardened; the takeover removes that handle from the attacker.
                if (!TrySecureVaultParent(vault))
                {
                    LogVaultRefusal("[Vault] vault parent takeover failed, refusing to secure or move evidence: " + vault);
                    return false;
                }
                if (!Directory.Exists(vault)) Directory.CreateDirectory(vault);
                // Task 3 (review Minor): a vault path that is itself a reparse point
                // must never be hardened or receive evidence - the owner/DACL would
                // land on the junction TARGET and every copy would write outside the
                // vault. Fail (and retry) until an administrator removes it.
                if (IsReparsePoint(vault))
                {
                    LogVaultRefusal("[Vault] vault path is a reparse point, refusing to secure or move evidence: " + vault);
                    return false;
                }

                // Final review Critical: verify the owner/DACL by read-back EVERY round;
                // only a failing verification re-hardens (no repeated ACL writes when
                // the directory is already correct). A changed owner or a weakened DACL
                // between rounds therefore re-harden instead of passing through.
                if (!VaultAclReadbackOk(vault)) TryHardenDirectoryOwnerAndDacl(vault);

                // Re-verify the whole chain AFTER hardening: a mid-flight ancestor swap
                // must never leave a hardened-looking junction target behind as the
                // destination for the next evidence move.
                if (!IsPathChainReparseFree(vault)) return false;
                if (!VaultAclReadbackOk(vault)) return false;
                _vaultAclOk = true;
                if (!previouslyOk)
                {
                    ServiceLog.Write("[Vault] protected store secured and verified (owner=SYSTEM): " + vault +
                                     " -- users cannot read, write or delete; administrators can export.");
                }
                return true;
            }
            catch (Exception ex)
            {
                _vaultAclOk = false;
                LogVaultRefusal("[Vault] ACL setup/verification FAILED (will retry; collection paused): " + ex.Message);
                return false;
            }
        }

        private static readonly System.Security.Principal.SecurityIdentifier SidSystem =
            new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null);
        private static readonly System.Security.Principal.SecurityIdentifier SidAdmins =
            new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null);
        private static readonly System.Security.AccessControl.InheritanceFlags VaultInheritanceFlags =
            System.Security.AccessControl.InheritanceFlags.ContainerInherit |
            System.Security.AccessControl.InheritanceFlags.ObjectInherit;
        private static DateTime _lastVaultRefusalLog = DateTime.MinValue;

        /// <summary>
        /// Refusal log throttle: at most one line per 60s. A junction-replaced vault
        /// would otherwise be logged on every 2s maintenance tick from every gated path
        /// (collection, prune, sync, fetch).
        /// </summary>
        private static void LogVaultRefusal(string message)
        {
            try
            {
                if ((DateTime.Now - _lastVaultRefusalLog).TotalSeconds < 60) return;
                _lastVaultRefusalLog = DateTime.Now;
                ServiceLog.Write(message);
            }
            catch { }
        }

        /// <summary>
        /// Final review Critical: the owner/DACL read-back (vault AND its parent).
        /// True only when inheritance is protected, the owner is SYSTEM and the
        /// explicit allow set is exactly SYSTEM+Administrators FullControl. Tests may
        /// inject the result via VaultAclReadbackOverride.
        /// </summary>
        private static bool VaultAclReadbackOk(string directory)
        {
            if (VaultAclReadbackOverride != null) return VaultAclReadbackOverride(directory);
            try
            {
                System.Security.AccessControl.DirectorySecurity verify = Directory.GetAccessControl(directory);
                if (!verify.AreAccessRulesProtected) return false;
                System.Security.Principal.SecurityIdentifier owner = verify.GetOwner(
                    typeof(System.Security.Principal.SecurityIdentifier)) as System.Security.Principal.SecurityIdentifier;
                if (owner == null || owner.Value != SidSystem.Value) return false;
                int rules = 0;
                foreach (System.Security.AccessControl.FileSystemAccessRule rule in
                    verify.GetAccessRules(true, false, typeof(System.Security.Principal.SecurityIdentifier)))
                {
                    if (rule.AccessControlType != System.Security.AccessControl.AccessControlType.Allow
                        || rule.FileSystemRights != System.Security.AccessControl.FileSystemRights.FullControl)
                        return false;
                    System.Security.Principal.SecurityIdentifier id = rule.IdentityReference
                        as System.Security.Principal.SecurityIdentifier;
                    if (id == null || (id.Value != SidSystem.Value && id.Value != SidAdmins.Value)) return false;
                    rules++;
                }
                return rules == 2;
            }
            catch { return false; }
        }

        /// <summary>
        /// Final review Critical: (re)assert owner=SYSTEM + protected inheritance +
        /// SYSTEM/Administrators-only FullControl on the vault or its parent. Tests may
        /// delegate the write via VaultHardenOverride (a non-privileged process cannot
        /// set owner=SYSTEM; a real partial write would lock the fixture away).
        /// </summary>
        private static void TryHardenDirectoryOwnerAndDacl(string directory)
        {
            if (VaultHardenOverride != null) { VaultHardenOverride(directory); return; }
            System.Security.AccessControl.DirectorySecurity sec = Directory.GetAccessControl(directory);
            sec.SetAccessRuleProtection(true, false);
            ClearExplicitRules(sec);
            sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                SidSystem, System.Security.AccessControl.FileSystemRights.FullControl, VaultInheritanceFlags,
                System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
            sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                SidAdmins, System.Security.AccessControl.FileSystemRights.FullControl, VaultInheritanceFlags,
                System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
            sec.SetOwner(SidSystem);
            Directory.SetAccessControl(directory, sec);
        }

        /// <summary>
        /// Final review Critical: the vault PARENT (%ALLUSERSPROFILE%\NetGuard) is taken
        /// over (owner=SYSTEM, inheritance cut, SYSTEM+Administrators FullControl only)
        /// BEFORE the vault is created inside it, so a user-pre-created parent can never
        /// keep owner rights and rename/replace the vault afterwards.
        /// </summary>
        private static bool TrySecureVaultParent(string vault)
        {
            try
            {
                string full = Path.GetFullPath(vault).TrimEnd('\\', '/');
                string parent = Path.GetDirectoryName(full);
                if (string.IsNullOrEmpty(parent)) return false;
                if (!Directory.Exists(parent)) Directory.CreateDirectory(parent);
                if (!VaultAclReadbackOk(parent)) TryHardenDirectoryOwnerAndDacl(parent);
                return VaultAclReadbackOk(parent);
            }
            catch { return false; }
        }

        /// <summary>清空对象的显式 ACE (先收集再删, 避免边枚举边改)。</summary>
        private static void ClearExplicitRules(System.Security.AccessControl.DirectorySecurity sec)
        {
            System.Collections.Generic.List<System.Security.AccessControl.FileSystemAccessRule> old =
                new System.Collections.Generic.List<System.Security.AccessControl.FileSystemAccessRule>();
            foreach (System.Security.AccessControl.FileSystemAccessRule r in
                     sec.GetAccessRules(true, false, typeof(System.Security.Principal.SecurityIdentifier)))
                old.Add(r);
            foreach (System.Security.AccessControl.FileSystemAccessRule r in old)
                sec.RemoveAccessRule(r);
        }

        internal static bool IsEvidenceRelativePath(string relativePath)
        {
            string normalized;
            return TryNormalizeEvidenceRelativePath(relativePath, out normalized);
        }

        // Final review Important: the evidence-relative-path validator (yyyy\MM\dd\*.ngs,
        // no traversal, no reserved device names) now lives in NgStorage so the SYSTEM
        // service legacy migration and the ScreenVault user-mode merge share one algorithm.
        private static bool TryNormalizeEvidenceRelativePath(string relativePath, out string normalized)
        {
            return NgStorage.TryNormalizeEvidenceRelativePath(relativePath, out normalized);
        }

        private static FileAttributes ReadFileAttributes(string path)
        {
            return FileAttributesOverride != null ? FileAttributesOverride(path) : File.GetAttributes(path);
        }

        private static bool IsReparsePoint(string path)
        {
            try { return (ReadFileAttributes(path) & FileAttributes.ReparsePoint) != 0; }
            catch { return false; }
        }

        /// <summary>
        /// Task 4 (Task 3 review Minor follow-up): true only when NO existing component
        /// of the vault path - the drive root, every ancestor and the leaf itself - is a
        /// reparse point. Missing components pass (nothing hijacked yet; the leaf is
        /// re-checked after creation by the caller). A junction at ANY ancestor would
        /// otherwise redirect both the ACL hardening and every evidence copy into its
        /// target, so the whole chain from the drive root down is verified.
        /// </summary>
        private static bool IsPathChainReparseFree(string vault)
        {
            try
            {
                string full = Path.GetFullPath(vault).TrimEnd('\\', '/');
                string root = Path.GetPathRoot(full);
                if (string.IsNullOrEmpty(root)) return false;
                string relative = full.Substring(root.Length).TrimStart('\\', '/');
                if (relative.Length == 0) return false;
                string[] parts = relative.Split('\\');
                string current = root.TrimEnd('\\', '/');
                for (int i = 0; i < parts.Length; i++)
                {
                    if (parts[i].Length == 0 || parts[i] == "." || parts[i] == "..") return false;
                    current = Path.Combine(current, parts[i]);
                    if (IsReparsePoint(current)) return false;
                }
                return true;
            }
            catch { return false; }
        }

        private static bool IsPathChainStable(string root, string candidate)
        {
            // Final review Important: the chain-stability walk is shared (NgStorage);
            // this wrapper keeps the service's FileAttributesOverride reparse seam in
            // charge so the Guard tests keep driving the exact service decisions.
            return NgStorage.IsPathChainStable(root, candidate, IsReparsePoint);
        }

        private static bool IsPathWithinRoot(string root, string candidate)
        {
            try
            {
                string fullRoot = Path.GetFullPath(root).TrimEnd('\\', '/');
                string fullCandidate = Path.GetFullPath(candidate);
                string prefix = fullRoot + "\\";
                return fullCandidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        private static bool TryFileDigest(string path, out long length, out string sha256)
        {
            length = 0;
            sha256 = "";
            try
            {
                using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    length = stream.Length;
                    using (System.Security.Cryptography.SHA256 sha =
                        System.Security.Cryptography.SHA256.Create())
                    {
                        byte[] hash = sha.ComputeHash(stream);
                        StringBuilder text = new StringBuilder(hash.Length * 2);
                        for (int i = 0; i < hash.Length; i++) text.Append(hash[i].ToString("x2"));
                        sha256 = text.ToString();
                    }
                }
                return true;
            }
            catch { length = 0; sha256 = ""; return false; }
        }

        private static bool SameFileContent(string left, string right)
        {
            long leftLength, rightLength;
            string leftSha, rightSha;
            return TryFileDigest(left, out leftLength, out leftSha)
                && TryFileDigest(right, out rightLength, out rightSha)
                && leftLength == rightLength
                && string.Equals(leftSha, rightSha, StringComparison.Ordinal);
        }

        internal static bool CopyNgsVerified(string source, string destination)
        {
            return CopyNgsVerified(source, destination, null);
        }

        private static bool CopyNgsVerified(string source, string destination, string sourceRoot)
        {
            // Final review Important: the verified-copy algorithm (temporary copy,
            // SHA-256 verify, atomic rename, handle-based delete-on-close source
            // removal) lives in NgStorage.CopyVerifiedFile so the SYSTEM service legacy
            // migration and the ScreenVault user-mode merge share EXACTLY one
            // implementation. This wrapper injects the service's own reparse/chain
            // decisions (FileAttributesOverride seam) and its IO test seams.
            NgStorage.VerifiedCopyFileDelegate copyFile =
                CopyFileOverride == null ? null : new NgStorage.VerifiedCopyFileDelegate(CopyFileOverride);
            NgStorage.VerifiedDeleteFileDelegate deleteFile =
                DeleteSourceFileOverride == null ? null : new NgStorage.VerifiedDeleteFileDelegate(DeleteSourceFileOverride);
            NgStorage.SourcePinnedForDeleteDelegate sourcePinned =
                SourcePinnedForDeleteOverride == null ? null : new NgStorage.SourcePinnedForDeleteDelegate(SourcePinnedForDeleteOverride);
            return NgStorage.CopyVerifiedFile(source, destination, sourceRoot,
                new NgStorage.ReparsePointCheck(IsReparsePoint),
                new NgStorage.PathChainStableCheck(IsPathChainStable),
                copyFile, deleteFile, sourcePinned);
        }

        /// <summary>
        /// v2.19 把暂存目录 (用户可写) 里的 .ngs 搬入受保护保管库, 保持 年\月\日
        /// 结构。搬入后文件属主即 SYSTEM 且位于 Users 无权限的目录 —— 从此刻起
        /// 普通用户无法删除或查看。暂存期只是几秒的过渡窗口。
        /// </summary>
        private static bool TryPrepareVaultDirectory(string vaultRoot, string directory)
        {
            try
            {
                string root = Path.GetFullPath(vaultRoot).TrimEnd('\\', '/');
                string target = Path.GetFullPath(directory).TrimEnd('\\', '/');
                if (IsReparsePoint(root)) return false;
                if (!PathEquals(root, target) && !IsPathWithinRoot(root, target)) return false;
                Directory.CreateDirectory(root);
                if (PathEquals(root, target)) return true;
                string relative = target.Substring(root.Length).TrimStart('\\', '/');
                string[] parts = relative.Split('\\');
                string current = root;
                for (int i = 0; i < parts.Length; i++)
                {
                    if (parts[i].Length == 0 || parts[i] == "." || parts[i] == "..") return false;
                    current = Path.Combine(current, parts[i]);
                    if (Directory.Exists(current))
                    {
                        if (IsReparsePoint(current)) return false;
                    }
                    else
                    {
                        Directory.CreateDirectory(current);
                        if (IsReparsePoint(current)) return false;
                    }
                }
                return true;
            }
            catch { return false; }
        }

        private static void MoveStagedShots()
        {
            try
            {
                string vault = VaultDirPath();
                if (string.IsNullOrEmpty(vault)) return;
                int moved = MoveStagedShots(vault);
                if (moved > 0)
                    ServiceLog.Write("[Vault] moved " + moved + " encrypted screenshot(s) from per-user staging into protected store.");
            }
            catch (Exception ex) { ServiceLog.Write("[Vault] move failed: " + ex.Message); }
        }

        internal static int MoveStagedShots(string vaultDir)
        {
            if (string.IsNullOrEmpty(vaultDir)) return 0;
            if (!TryEnsureVaultSecured(vaultDir)) return 0;
            string[] stagingDirs = EnumerateUserStagingDirs();
            int moved = 0;
            for (int i = 0; i < stagingDirs.Length; i++)
                moved += MoveStagedShotsFrom(stagingDirs[i], vaultDir);
            return moved;
        }

        internal static int MoveStagedShotsFrom(string stagingDir, string vaultDir)
        {
            // Task 3: the same reparse-safe walker + verified-copy semantics as the
            // legacy migration (one algorithm, two callers); staging collection
            // counts only fully completed moves (fresh copy or duplicate cleanup).
            EvidenceWalkResult result = MoveEvidenceTree(stagingDir, vaultDir);
            return result.Copied;
        }

        /// <summary>删除空目录 (暂存区搬空后残留的 年/月/日 结构)。</summary>
        private static void CleanEmptyDirs(string root)
        {
            try
            {
                if (string.IsNullOrEmpty(root) || !Directory.Exists(root) || IsReparsePoint(root)) return;
                string fullRoot = Path.GetFullPath(root).TrimEnd('\\', '/');
                List<string> visited = new List<string>();
                Stack<string> pending = new Stack<string>();
                pending.Push(fullRoot);
                while (pending.Count > 0)
                {
                    string directory = pending.Pop();
                    if (!IsPathChainStable(fullRoot, directory)) continue;
                    visited.Add(directory);
                    string[] children;
                    try { children = Directory.GetDirectories(directory, "*", SearchOption.TopDirectoryOnly); }
                    catch { continue; }
                    for (int i = 0; i < children.Length; i++)
                        if (!IsReparsePoint(children[i])) pending.Push(children[i]);
                }
                for (int i = visited.Count - 1; i >= 0; i--)
                {
                    try
                    {
                        string directory = visited[i];
                        if (PathEquals(fullRoot, directory) || !IsPathChainStable(fullRoot, directory)) continue;
                        if (Directory.GetFiles(directory).Length == 0 && Directory.GetDirectories(directory).Length == 0)
                            Directory.Delete(directory);
                    }
                    catch { }
                }
            }
            catch { }
        }

        /// <summary>v2.19 保管库配额清理: 超限按日期从旧到新删 (SYSTEM 有权限, 用户没有)。</summary>
        private static void PruneVault()
        {
            try
            {
                string vault = VaultDirPath();
                if (string.IsNullOrEmpty(vault) || !Directory.Exists(vault)) return;
                // Final review Critical: pruning (DELETING!) never runs against a vault
                // the per-round security check refuses - a junction-replaced vault would
                // delete attacker-chosen files at the junction target.
                if (!TryEnsureVaultSecured(vault)) return;
                long budget = (long)_vaultMaxMb * 1024 * 1024;
                if (budget <= 0) return;
                string[] files = Directory.GetFiles(vault, "*.ngs", SearchOption.AllDirectories);

                // v2.21 先按保留期删除超期存证 (默认 90 天; 0 = 关闭按时间删)
                int aged = 0;
                if (_vaultRetainDays > 0)
                {
                    DateTime cutoff = DateTime.Now.AddDays(-_vaultRetainDays);
                    for (int i = 0; i < files.Length; i++)
                    {
                        try
                        {
                            if (File.GetLastWriteTime(files[i]) < cutoff) { File.Delete(files[i]); DeleteShotSyncMarker(files[i]); aged++; }
                        }
                        catch { }
                    }
                    if (aged > 0)
                    {
                        ServiceLog.Write("[Vault] retention " + _vaultRetainDays + "d: removed " + aged + " expired screenshot(s).");
                        files = Directory.GetFiles(vault, "*.ngs", SearchOption.AllDirectories);
                        CleanEmptyDirs(vault);
                    }
                }

                long total = 0;
                for (int i = 0; i < files.Length; i++)
                {
                    try { total += new FileInfo(files[i]).Length; } catch { }
                }
                if (total <= budget) return;
                Array.Sort(files, StringComparer.OrdinalIgnoreCase); // yyyy\MM\dd = 时间序
                int removed = 0;
                for (int i = 0; i < files.Length && total > budget; i++)
                {
                    try
                    {
                        long sz = new FileInfo(files[i]).Length;
                        File.Delete(files[i]);
                        DeleteShotSyncMarker(files[i]);
                        total -= sz;
                        removed++;
                    }
                    catch { }
                }
                if (removed > 0)
                {
                    ServiceLog.Write("[Vault] quota " + _vaultMaxMb + "MB exceeded: pruned " + removed + " oldest screenshot(s).");
                    CleanEmptyDirs(vault);
                }
            }
            catch { }
        }

        private static void DeleteShotSyncMarker(string vaultFile)
        {
            try
            {
                string shotId = Path.GetFileNameWithoutExtension(vaultFile);
                string marker = Path.Combine(Path.Combine(NgStorage.DataRoot(), "syncstate"), shotId + ".sent");
                if (File.Exists(marker)) File.Delete(marker);
            }
            catch { }
        }

        // ==============================================================
        // v2.22 存证"一键解密": 服务端在控制台点一下 -> 这里把密文回传 ->
        //   服务端用同源烘焙密钥解密 -> 浏览器直接下载 PNG。
        //   全程走本机【出站】HTTP, 不需要给客户端开任何入站端口或防火墙规则。
        // ==============================================================
        private void ForensicFetchTick()
        {
            try
            {
                if (!_forensicFetchOn) return;
                if ((DateTime.Now - _lastFetchPoll).TotalSeconds < 15) return;
                _lastFetchPoll = DateTime.Now;

                string baseUrl = ServiceServerEndpoint.CurrentUrlBase();
                string me = Environment.MachineName;
                string resp = HttpGetString(baseUrl + "/api/forensic/pending?device=" + Uri.EscapeDataString(me), 5000);
                if (string.IsNullOrEmpty(resp) || resp.IndexOf("\"path\"", StringComparison.Ordinal) < 0) return;

                string want = ExtractJsonStringLocal(resp, "path");
                if (string.IsNullOrEmpty(want)) return;

                string rel = want.Replace('/', '\\').TrimStart('\\');
                if (rel.StartsWith("Vault\\", StringComparison.OrdinalIgnoreCase)) rel = rel.Substring(6);
                // FIX SVC-04: 拒绝盘符/UNC 等 rooted 路径 (Path.Combine 遇到 rooted 第二参数会丢弃保管库前缀)
                if (Path.IsPathRooted(rel)) { ServiceLog.Write("[Fetch] rejected rooted path: " + want); return; }
                if (rel.IndexOf("..", StringComparison.Ordinal) >= 0) { ServiceLog.Write("[Fetch] rejected suspicious path: " + want); return; }
                if (!rel.ToLowerInvariant().EndsWith(".ngs")) { ServiceLog.Write("[Fetch] rejected non-.ngs: " + want); return; }

                // FIX SVC-04: 规范化后必须仍位于保管库根目录之内
                string vaultRoot = VaultDirPath();
                if (string.IsNullOrEmpty(vaultRoot)) { ServiceLog.Write("[Fetch] vault path unavailable, skipped."); return; }
                // Final review Critical: uploading vault files requires the per-round
                // security check - a junction-replaced vault must never be uploaded from.
                if (!TryEnsureVaultSecured(vaultRoot)) return;
                string rootFull = Path.GetFullPath(vaultRoot);
                string rootWithSep = rootFull.EndsWith("\\", StringComparison.Ordinal) ? rootFull : rootFull + "\\";
                string full = Path.GetFullPath(Path.Combine(rootFull, rel));
                if (!full.StartsWith(rootWithSep, StringComparison.OrdinalIgnoreCase))
                {
                    ServiceLog.Write("[Fetch] rejected outside vault: " + want);
                    return;
                }
                if (!File.Exists(full)) { ServiceLog.Write("[Fetch] file not found: " + full); return; }

                byte[] blob = File.ReadAllBytes(full);
                if (blob.Length == 0 || blob.Length > 8 * 1024 * 1024) { ServiceLog.Write("[Fetch] abnormal size, skipped."); return; }

                string sha;
                using (System.Security.Cryptography.SHA256 sh = System.Security.Cryptography.SHA256.Create())
                {
                    byte[] hb = sh.ComputeHash(blob);
                    StringBuilder ssb = new StringBuilder(hb.Length * 2);
                    foreach (byte b in hb) ssb.Append(b.ToString("x2"));
                    sha = ssb.ToString();
                }

                string body = "{\"deviceId\":\"" + JsonEscLocal(me) +
                              "\",\"path\":\"" + JsonEscLocal(want) +
                              "\",\"sha256\":\"" + sha +
                              "\",\"data\":\"" + Convert.ToBase64String(blob) + "\"}";

                string up = HttpPostJson(baseUrl + "/api/forensic/upload", body, 20000);
                ServiceLog.Write("[Fetch] uploaded " + rel + " (" + blob.Length + "B) -> server said: " +
                                 (string.IsNullOrEmpty(up) ? "(no response)" : up));
            }
            catch (Exception ex)
            {
                // Keep an ASCII diagnostic even when the local Windows code page cannot
                // represent the localized exception message (which otherwise becomes ???).
                int exceptionHr = System.Runtime.InteropServices.Marshal.GetHRForException(ex);
                string detail = ex.GetType().FullName + " HResult=0x" + exceptionHr.ToString("X8");
                System.Net.WebException webEx = ex as System.Net.WebException;
                if (webEx != null) detail += " WebExceptionStatus=" + webEx.Status.ToString();
                ServiceLog.Write("[Fetch] exception: " + detail + " | " + ex.Message);
            }
        }

        // Background auto-sync: one encrypted vault item per interval, always off the
        // clipboard/Guard path. Per-device jitter spreads fleet reconnects over minutes.
        // Avoid Directory.GetFiles(..., AllDirectories) here: that materializes every
        // vault path and sorts it even though this worker uploads at most one image.
        // Walk one directory at a time and stop as soon as an eligible item is found.
        private static string FindNextUnsyncedShot(string vault, string stateDir)
        {
            try
            {
                Stack<string> pending = new Stack<string>();
                pending.Push(vault);
                while (pending.Count > 0)
                {
                    string dir = pending.Pop();
                    string[] files = new string[0];
                    try { files = Directory.GetFiles(dir, "*.ngs", SearchOption.TopDirectoryOnly); }
                    catch { }
                    Array.Sort(files, StringComparer.OrdinalIgnoreCase);
                    for (int i = 0; i < files.Length; i++)
                    {
                        string shotId = Path.GetFileNameWithoutExtension(files[i]);
                        if (File.Exists(Path.Combine(stateDir, shotId + ".sent"))) continue;
                        try
                        {
                            long length = new FileInfo(files[i]).Length;
                            if (length > 0 && length <= 8L * 1024 * 1024) return files[i];
                        }
                        catch { }
                    }

                    string[] dirs = new string[0];
                    try { dirs = Directory.GetDirectories(dir); }
                    catch { }
                    Array.Sort(dirs, StringComparer.OrdinalIgnoreCase);
                    // Stack is LIFO; reverse push preserves the prior ordinal path order.
                    for (int i = dirs.Length - 1; i >= 0; i--) pending.Push(dirs[i]);
                }
            }
            catch { }
            return null;
        }

        private void AutoShotSyncTick()
        {
            try
            {
                if (!_shotAutoSyncOn || !_isRunning) return;
                if (_nextAutoShotSync == DateTime.MinValue)
                {
                    int seed = Environment.MachineName.GetHashCode() ^ Environment.TickCount;
                    Random jitter = new Random(seed);
                    _nextAutoShotSync = DateTime.Now.AddSeconds(jitter.Next(300, 3601));
                    return;
                }
                if (DateTime.Now < _nextAutoShotSync) return;
                _nextAutoShotSync = DateTime.Now.AddMinutes(15);

                string vault = VaultDirPath();
                if (string.IsNullOrEmpty(vault) || !Directory.Exists(vault)) return;
                // Final review Critical: uploading vault files requires the per-round
                // security check - a junction-replaced vault must never be uploaded from.
                if (!TryEnsureVaultSecured(vault)) return;
                string stateDir = Path.Combine(NgStorage.DataRoot(), "syncstate");
                Directory.CreateDirectory(stateDir);
                string shotFile = FindNextUnsyncedShot(vault, stateDir);
                if (!string.IsNullOrEmpty(shotFile))
                {
                    string shotId = Path.GetFileNameWithoutExtension(shotFile);
                    string marker = Path.Combine(stateDir, shotId + ".sent");
                    FileInfo fi = new FileInfo(shotFile);
                    string sha;
                    byte[] hash;
                    using (System.Security.Cryptography.SHA256 h = System.Security.Cryptography.SHA256.Create())
                    using (FileStream hashStream = new FileStream(shotFile, FileMode.Open, FileAccess.Read, FileShare.Read))
                    {
                        hash = h.ComputeHash(hashStream);
                        StringBuilder hs = new StringBuilder(hash.Length * 2);
                        for (int j = 0; j < hash.Length; j++) hs.Append(hash[j].ToString("x2"));
                        sha = hs.ToString();
                    }
                    string rel = shotFile.Substring(vault.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Length)
                        .TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Replace('\\', '/');
                    string url = ServiceServerEndpoint.CurrentUrlBase() + "/api/forensic/sync?device=" + Uri.EscapeDataString(Environment.MachineName) +
                        "&path=" + Uri.EscapeDataString(rel) + "&sha256=" + Uri.EscapeDataString(sha);
                    string response = HttpPostFile(url, shotFile, 30000);
                    if (!string.IsNullOrEmpty(response) && response.IndexOf("\"success\":true", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        File.WriteAllText(marker, DateTime.UtcNow.ToString("o"), Encoding.UTF8);
                        ServiceLog.Write("[ShotSync] uploaded " + shotId + " bytes=" + fi.Length);
                        Random successJitter = new Random(Environment.TickCount ^ shotId.GetHashCode());
                        _nextAutoShotSync = DateTime.Now.AddSeconds(successJitter.Next(900, 2701));
                    }
                    else
                    {
                        ServiceLog.Write("[ShotSync] server rejected " + shotId + ": " + (response ?? "no response"));
                        Random retryJitter = new Random(Environment.TickCount ^ shotId.GetHashCode());
                        _nextAutoShotSync = DateTime.Now.AddSeconds(retryJitter.Next(900, 3601));
                    }
                    return; // At most one image per tick.
                }
            }
            catch (Exception ex) { try { ServiceLog.Write("[ShotSync] " + ex.Message); } catch { } }
        }

        private static string JsonEscLocal(string v)
        {
            if (string.IsNullOrEmpty(v)) return "";
            return v.Replace("\\", "\\\\").Replace("\"", "\\\"");
        }

        private static string ExtractJsonStringLocal(string json, string key)
        {
            try
            {
                int i = json.IndexOf("\"" + key + "\":", StringComparison.Ordinal);
                if (i < 0) return "";
                i = json.IndexOf('"', i + key.Length + 3);
                if (i < 0) return "";
                StringBuilder value = new StringBuilder();
                for (int j = i + 1; j < json.Length; j++)
                {
                    char c = json[j];
                    if (c == '"') return value.ToString();
                    if (c != '\\') { value.Append(c); continue; }
                    if (++j >= json.Length) return "";
                    c = json[j];
                    if (c == '"' || c == '\\' || c == '/') value.Append(c);
                    else if (c == 'b') value.Append('\b');
                    else if (c == 'f') value.Append('\f');
                    else if (c == 'n') value.Append('\n');
                    else if (c == 'r') value.Append('\r');
                    else if (c == 't') value.Append('\t');
                    else if (c == 'u')
                    {
                        if (j + 4 >= json.Length) return "";
                        int code;
                        if (!int.TryParse(json.Substring(j + 1, 4),
                            System.Globalization.NumberStyles.HexNumber,
                            System.Globalization.CultureInfo.InvariantCulture, out code)) return "";
                        value.Append((char)code);
                        j += 4;
                    }
                    else return "";
                }
                return "";
            }
            catch { return ""; }
        }

        private static string HttpPostJson(string url, string json, int timeoutMs)
        {
            try
            {
                System.Net.HttpWebRequest req = (System.Net.HttpWebRequest)System.Net.WebRequest.Create(url);
                req.Method = "POST";
                req.ContentType = "application/json; charset=utf-8";
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                req.KeepAlive = false;
                byte[] data = Encoding.UTF8.GetBytes(json == null ? "" : json);
                req.ContentLength = data.Length;
                using (Stream st = req.GetRequestStream()) st.Write(data, 0, data.Length);
                using (System.Net.HttpWebResponse resp = (System.Net.HttpWebResponse)req.GetResponse())
                using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                    return sr.ReadToEnd();
            }
            catch (Exception ex) { return "ERR:" + ex.Message; }
        }

        // Stream ciphertext directly; avoid a second full-size Base64/JSON copy on low-memory clients.
        private static string HttpPostFile(string url, string filePath, int timeoutMs)
        {
            try
            {
                FileInfo fi = new FileInfo(filePath);
                System.Net.HttpWebRequest req = (System.Net.HttpWebRequest)System.Net.WebRequest.Create(url);
                req.Method = "POST";
                req.ContentType = "application/octet-stream";
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                req.KeepAlive = false;
                req.ContentLength = fi.Length;
                byte[] buffer = new byte[64 * 1024];
                using (FileStream input = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (Stream output = req.GetRequestStream())
                {
                    int n;
                    while ((n = input.Read(buffer, 0, buffer.Length)) > 0) output.Write(buffer, 0, n);
                }
                using (System.Net.HttpWebResponse resp = (System.Net.HttpWebResponse)req.GetResponse())
                using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) return sr.ReadToEnd();
            }
            catch (Exception ex) { return "ERR:" + ex.Message; }
        }

        // ==============================================================
        // v2.22 安装目录自愈: 普通用户已无权改安装目录, 但若文件被删/被替换
        //   (管理员误删、杀软误杀、磁盘错误), 服务会从 SYSTEM 独占的备份目录
        //   把缺失或被改动的 exe/config 自动还原, 水印因此不会因缺文件而失效。
        // ==============================================================
        private static string BackupDirPath()
        {
            try
            {
                // v2.28: 自愈备份放在安装目录下 (D: 非系统盘优先),
                // 不再写 C:\ProgramData\NetGuard\backup。
                string b = NgStorage.BackupDir();
                if (!string.IsNullOrEmpty(b)) return b;
            }
            catch { }
            try
            {
                string appData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                return Path.Combine(Path.Combine(appData, "NetGuard"), "backup");
            }
            catch { return ""; }
        }

        private static string Sha256OfFile(string path)
        {
            try
            {
                byte[] blob = File.ReadAllBytes(path);
                using (System.Security.Cryptography.SHA256 sh = System.Security.Cryptography.SHA256.Create())
                {
                    byte[] hb = sh.ComputeHash(blob);
                    StringBuilder sb = new StringBuilder(hb.Length * 2);
                    foreach (byte b in hb) sb.Append(b.ToString("x2"));
                    return sb.ToString();
                }
            }
            catch { return ""; }
        }

        private void SelfHealTick()
        {
            try
            {
                if ((DateTime.Now - _lastSelfHeal).TotalMinutes < 10) return;
                _lastSelfHeal = DateTime.Now;

                string appDir = AppDomain.CurrentDomain.BaseDirectory;
                string bak = BackupDirPath();
                if (string.IsNullOrEmpty(bak)) return;
                if (!Directory.Exists(bak)) Directory.CreateDirectory(bak);
                if (!_backupAclOk) SecureBackupDir(bak);

                string[] files = new string[] {
                    ClientExeName(), ClientExeName() + ".config"
                };
                // The merged executable hosts both roles, so one live/backup pair protects
                // the service and every supervised session without reviving dropped exes.
                // FIX SVC-03: 升级安全 —— 备份带版本清单 manifest.txt, 版本/内容变化时以 live 为准
                // 重新播种, 只有 live 缺失或 0 字节才从备份恢复, 绝不覆盖新版本。
                string version = InstalledVersionText();
                bool reseed = false;
                string manifestVersion;
                System.Collections.Generic.Dictionary<string, string> manifest = ReadBackupManifest(bak, out manifestVersion);
                if (manifest == null) reseed = true;
                else if (!string.Equals(manifestVersion, version, StringComparison.OrdinalIgnoreCase)) reseed = true;
                else
                {
                    for (int i = 0; i < files.Length; i++)
                    {
                        string live = Path.Combine(appDir, files[i]);
                        string copy = Path.Combine(bak, files[i]);
                        bool liveUsable = File.Exists(live) && new FileInfo(live).Length > 0;
                        string entry;
                        if (!manifest.TryGetValue(files[i], out entry))
                        {
                            // 清单无条目: 只有 live/备份至少一侧存在时才需要重新播种 (两侧都缺则不反复播种)
                            if (liveUsable || File.Exists(copy)) { reseed = true; break; }
                            continue;
                        }
                        if (liveUsable && !string.Equals(Sha256OfFile(live), entry, StringComparison.OrdinalIgnoreCase)) { reseed = true; break; }
                        if (File.Exists(copy))
                        {
                            if (new FileInfo(copy).Length == 0) { reseed = true; break; }
                            if (!string.Equals(Sha256OfFile(copy), entry, StringComparison.OrdinalIgnoreCase)) { reseed = true; break; }
                        }
                        else if (liveUsable) { reseed = true; break; }   // 备份丢失但 live 正常 → 重新播种
                    }
                }
                if (reseed)
                {
                    for (int i = 0; i < files.Length; i++)
                    {
                        try
                        {
                            string live = Path.Combine(appDir, files[i]);
                            string copy = Path.Combine(bak, files[i]);
                            // 只以"存在且非空"的 live 播种; live 缺失时保留旧备份供恢复
                            if (File.Exists(live) && new FileInfo(live).Length > 0) File.Copy(live, copy, true);
                        }
                        catch (Exception rx) { ServiceLog.Write("[SelfHeal] reseed copy FAILED for " + files[i] + ": " + rx.Message); }
                    }
                    WriteBackupManifest(bak, version, files);
                    ServiceLog.Write("[SelfHeal] reseeded backup (version " + version + ")");
                    return;   // 本轮不恢复
                }

                for (int i = 0; i < files.Length; i++)
                {
                    string live = Path.Combine(appDir, files[i]);
                    string copy = Path.Combine(bak, files[i]);
                    if (!File.Exists(copy)) continue;
                    bool liveMissing = !File.Exists(live) || new FileInfo(live).Length == 0;
                    if (liveMissing)
                    {
                        if (new FileInfo(copy).Length == 0) continue;
                        try
                        {
                            File.Copy(copy, live, true);
                            ServiceLog.Write("[SelfHeal] restored " + files[i] + " from protected backup.");
                        }
                        catch (Exception rx) { ServiceLog.Write("[SelfHeal] restore FAILED for " + files[i] + ": " + rx.Message); }
                        continue;
                    }
                    // FIX SVC-03: live 非空但内容与备份不同 —— 说明 live 被升级/替换过,
                    // 用 live 重新播种备份, 绝不拿旧备份覆盖新版本。
                    if (!string.Equals(Sha256OfFile(live), Sha256OfFile(copy), StringComparison.OrdinalIgnoreCase))
                    {
                        try
                        {
                            File.Copy(live, copy, true);
                            WriteBackupManifest(bak, version, files);
                            ServiceLog.Write("[SelfHeal] live hash differs, reseeded " + files[i] + " (never overwrite a newer live file)");
                        }
                        catch (Exception rx) { ServiceLog.Write("[SelfHeal] reseed FAILED for " + files[i] + ": " + rx.Message); }
                    }
                }
            }
            catch (Exception ex) { ServiceLog.Write("[SelfHeal] exception: " + ex.Message); }
        }

        /// <summary>FIX SVC-03: 备份清单路径 (backup\manifest.txt)。</summary>
        private static string BackupManifestPath(string bak)
        {
            return Path.Combine(bak, "manifest.txt");
        }

        /// <summary>FIX SVC-03: 当前安装版本, 优先 HKLM\SOFTWARE\NetGuard\Version (install.cmd 写入), 缺失为 unknown。</summary>
        private static string InstalledVersionText()
        {
            try
            {
                using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey("SOFTWARE\\NetGuard"))
                {
                    if (k != null)
                    {
                        object v = k.GetValue("Version");
                        if (v != null)
                        {
                            string s = v.ToString().Trim();
                            if (s.Length > 0) return s;
                        }
                    }
                }
            }
            catch { }
            return "unknown";
        }

        /// <summary>
        /// FIX SVC-03: 读备份清单 —— 首行 "#version=版本", 其余每行 "文件名|sha256|version|seededAt"。
        /// 清单不存在/读取失败返回 null (调用方据此重新播种)。
        /// </summary>
        private static System.Collections.Generic.Dictionary<string, string> ReadBackupManifest(string bak, out string version)
        {
            version = "";
            try
            {
                string p = BackupManifestPath(bak);
                if (!File.Exists(p)) return null;
                System.Collections.Generic.Dictionary<string, string> map =
                    new System.Collections.Generic.Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                string[] lines = File.ReadAllLines(p, Encoding.UTF8);
                for (int i = 0; i < lines.Length; i++)
                {
                    string t = lines[i] == null ? "" : lines[i].Trim();
                    if (t.Length == 0) continue;
                    if (t.StartsWith("#version=", StringComparison.OrdinalIgnoreCase)) { version = t.Substring(9).Trim(); continue; }
                    string[] parts = t.Split('|');
                    if (parts.Length < 2) continue;
                    string name = parts[0].Trim();
                    string sha = parts[1].Trim().ToLowerInvariant();
                    if (name.Length > 0 && sha.Length > 0) map[name] = sha;
                }
                return map;
            }
            catch { return null; }
        }

        /// <summary>FIX SVC-03: 按当前备份目录内容重写清单 (sha256 取备份文件真实值)。</summary>
        private static void WriteBackupManifest(string bak, string version, string[] names)
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("#version=" + version);
                string seededAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                for (int i = 0; i < names.Length; i++)
                {
                    string copy = Path.Combine(bak, names[i]);
                    if (!File.Exists(copy) || new FileInfo(copy).Length == 0) continue;
                    sb.AppendLine(names[i] + "|" + Sha256OfFile(copy) + "|" + version + "|" + seededAt);
                }
                File.WriteAllText(BackupManifestPath(bak), sb.ToString(), Encoding.UTF8);
            }
            catch (Exception ex) { ServiceLog.Write("[SelfHeal] manifest write failed: " + ex.Message); }
        }

        /// <summary>备份目录同样设为 SYSTEM/管理员独占, 防止普通用户连备份一起删掉。</summary>
        private static void SecureBackupDir(string bak)
        {
            try
            {
                System.Security.Principal.SecurityIdentifier sidSystem =
                    new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null);
                System.Security.Principal.SecurityIdentifier sidAdmins =
                    new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null);
                System.Security.AccessControl.InheritanceFlags inh =
                    System.Security.AccessControl.InheritanceFlags.ContainerInherit |
                    System.Security.AccessControl.InheritanceFlags.ObjectInherit;

                System.Security.AccessControl.DirectorySecurity sec = Directory.GetAccessControl(bak);
                sec.SetAccessRuleProtection(true, false);
                System.Collections.Generic.List<System.Security.AccessControl.FileSystemAccessRule> old =
                    new System.Collections.Generic.List<System.Security.AccessControl.FileSystemAccessRule>();
                foreach (System.Security.AccessControl.FileSystemAccessRule r in
                         sec.GetAccessRules(true, false, typeof(System.Security.Principal.SecurityIdentifier)))
                    old.Add(r);
                foreach (System.Security.AccessControl.FileSystemAccessRule r in old) sec.RemoveAccessRule(r);

                sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    sidSystem, System.Security.AccessControl.FileSystemRights.FullControl, inh,
                    System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
                sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    sidAdmins, System.Security.AccessControl.FileSystemRights.FullControl, inh,
                    System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
                sec.SetOwner(sidSystem);
                Directory.SetAccessControl(bak, sec);
                _backupAclOk = true;
                ServiceLog.Write("[SelfHeal] backup dir secured: " + bak);
            }
            catch (Exception ex) { ServiceLog.Write("[SelfHeal] backup ACL failed (retry later): " + ex.Message); }
        }

        private void VaultMaintenance()
        {
            try
            {
                // Final review Critical: re-verify EVERY tick (the latch inside
                // TryEnsureVaultSecured is no longer a fast-pass, so a junction/owner
                // swap between ticks re-hardens or refuses here immediately).
                EnsureVaultSecured();
                if ((DateTime.Now - _lastVaultMove).TotalSeconds >= 3)
                {
                    _lastVaultMove = DateTime.Now;
                    MoveStagedShots();
                }
                if ((DateTime.Now - _lastVaultPrune).TotalMinutes >= 5)
                {
                    _lastVaultPrune = DateTime.Now;
                    PruneVault();
                }
            }
            catch { }
        }

        /// <summary>v2.19 从服务端策略 KV 文本提取保管库配额 (shot_vault_max_mb)。</summary>
        private static void ParseVaultPolicy(string kv)
        {
            try
            {
                if (string.IsNullOrEmpty(kv)) return;
                string[] lines = kv.Replace("\r\n", "\n").Split('\n');
                for (int i = 0; i < lines.Length; i++)
                {
                    string t = lines[i].Trim();
                    int eq = t.IndexOf('=');
                    if (eq <= 0) continue;
                    string k = t.Substring(0, eq).Trim().ToLower();
                    string v = t.Substring(eq + 1).Trim();
                    if (k == "shot_vault_max_mb")
                    {
                        int mb;
                        if (int.TryParse(v, out mb) && mb >= 50 && mb <= 10240)
                            _vaultMaxMb = mb;
                    }
                    else if (k == "forensic_fetch")
                    {
                        // v2.22 是否允许服务端"一键解密"取回存证 (默认开; off 可完全关闭该通道)
                        _forensicFetchOn = !(v == "off" || v == "0" || v == "false");
                    }
                    else if (k == "shot_auto_sync")
                    {
                        _shotAutoSyncOn = (v == "on" || v == "1" || v == "true");
                        if (!_shotAutoSyncOn) _nextAutoShotSync = DateTime.MinValue;
                    }
                    else if (k == "shot_vault_days")
                    {
                        // v2.21 保留天数 (0 = 只按容量配额, 不按时间删)
                        int d;
                        if (int.TryParse(v, out d) && d >= 0 && d <= 3650)
                            _vaultRetainDays = d;
                    }
                }
            }
            catch { }
        }

        private void WorkerLoop()
        {            // v2.14b: 服务循环外壳 —— 任何异常不逃逸线程 (服务崩溃会导致
            // sc failure 反复重启, Win7 下表现为服务抖动); 记录后继续巡检
            while (true)
            {
                try
                {
                    WorkerLoopInner();
                }
                catch (Exception ex)
                {
                    try { ServiceLog.Write("[v2.14b] WorkerLoop exception: " + ex.ToString()); } catch { }
                    try { System.Threading.Thread.Sleep(3000); } catch { }
                }
                if (!_isRunning) break; // 服务已停止: 不再重入 (OnStop 后立即归位)
            }
        }

        /// <summary>
        /// v2.26 维护线程: 策略拉取 (HTTP 5s)、保管库搬移/清理、安装目录自愈、
        /// 一键解密取件回传 (HTTP 20s) 全部放这里。旧实现把这些同步 I/O 放在
        /// 巡检线程里, 服务端不可达时会把"2 秒复活"拖到几十秒。
        /// <summary>
        /// v3.0: Register the merged client (and legacy names during upgrades) in the
        /// Windows Error Reporting (WER) exclusion list (idempotent, once).
        /// 现场 0xc06d007e 弹窗 = CLR 在 Main 之前延迟加载 DLL 偶发失败(首次开机/.NET
        /// 刚装完的窗口期)——进程必死无疑, 但守护 2 秒内拉起的第二次即恢复正常;
        /// 唯一问题是那个吓人的系统错误弹窗。WER 排除清单只压弹窗, 不影响自愈。
        /// 安装脚本会写同样键; 这里兜底升级后未重跑安装脚本的机器。
        /// </summary>
        private static bool _werExclusionDone = false;
        private static void EnsureWerExclusion()
        {
            if (_werExclusionDone) return;
            try
            {
                using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(
                    "SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\Excluded Applications"))
                {
                    if (k != null)
                    {
                        string[] names = new string[] { "WatermarkClient.exe",
                                                        BakedConfig.OverlayExe, BakedConfig.GuardExe,
                                                        "WatermarkOverlay.exe", "WatermarkGuard.exe", "WatermarkService.exe" };
                        for (int i = 0; i < names.Length; i++)
                        {
                            string n = names[i];
                            if (string.IsNullOrEmpty(n)) continue;
                            try { k.SetValue(n, 1, Microsoft.Win32.RegistryValueKind.DWord); } catch { }
                        }
                    }
                }
                _werExclusionDone = true; // v3.0.2: 成功后才置位, 失败下一轮重试
                ServiceLog.Write("[Maint] WER exclusion registered for client + legacy process names (0xc06d007e first-boot popup suppression)");
            }
            catch (Exception ex)
            {
                ServiceLog.Write("[Maint] WER exclusion failed (popup may still show): " + ex.Message);
            }
        }

        private void MaintenanceLoop()
        {
            while (_isRunning)
            {
                try
                {
                    EnsureWerExclusion();
                    MigrateLegacyDataOnce();
                    PolicyPullTick();
                    VaultMaintenance();
                    SelfHealTick();
                    ForensicFetchTick();
                    AutoShotSyncTick();
                }
                catch (Exception ex)
                {
                    try { ServiceLog.Write("[v2.26] MaintenanceLoop: " + ex.Message); } catch { }
                }
                try { Thread.Sleep(2000); } catch { }
            }
        }

        // ── FIX SVC-02: 拉活指数退避状态 (按 sessionId) ──
        private sealed class LaunchFailState
        {
            public int Fail;
            public DateTime NextTry;
            public int AliveStreak;
            public int UnverifiableStreak;
        }

        /// <summary>
        /// FIX SVC-02: 判定本轮是否应尝试拉起 (指数退避), 返回 true 表示应尝试。
        /// 间隔 = min(2 &lt;&lt; 已失败次数, 300) 秒; 日志只在首次失败/达到上限时写,
        /// 恢复由 ResetLaunchBackoff 记录 (状态变化才写, 避免每 2 秒刷屏)。
        /// </summary>
        private static bool BeginLaunchAttempt(System.Collections.Generic.Dictionary<uint, LaunchFailState> map,
            uint sessionId, string what, out int attemptNo)
        {
            attemptNo = 0;
            try
            {
                LaunchFailState st;
                if (!map.TryGetValue(sessionId, out st)) { st = new LaunchFailState(); map[sessionId] = st; }
                DateTime now = DateTime.Now;
                if (now < st.NextTry) return false;
                st.Fail++;
                if (st.Fail > 20) st.Fail = 20;   // 防止长跑后移位溢出, 300s 上限已足够
                attemptNo = st.Fail;
                int delay = 2 << st.Fail;
                if (delay > 300) delay = 300;
                st.NextTry = now.AddSeconds(delay);
                if (st.Fail == 1)
                    ServiceLog.Write("[" + what + "] session " + sessionId + " missing, relaunching (backoff start, next try <= " + delay + "s)");
                else if (st.Fail == 8)
                    ServiceLog.Write("[" + what + "] session " + sessionId + " still missing after " + (st.Fail - 1) + " attempt(s), backing off to 300s");
                return true;
            }
            catch { return true; }
        }

        /// <summary>FIX SVC-02: 进程恢复正常 —— 复位退避, 只在曾经失败时写一条恢复日志。</summary>
        private static void ResetLaunchBackoff(System.Collections.Generic.Dictionary<uint, LaunchFailState> map,
            uint sessionId, string what)
        {
            try
            {
                LaunchFailState st;
                if (map.TryGetValue(sessionId, out st) && st.Fail > 0)
                {
                    ServiceLog.Write("[" + what + "] session " + sessionId + " running again after " + st.Fail + " relaunch attempt(s).");
                    st.Fail = 0;
                    st.NextTry = DateTime.MinValue;
                }
            }
            catch { }
        }

        /// <summary>
        /// 更新每会话监督计数: 只有连续 15 轮 Verified (约 30 秒) 才允许复位退避;
        /// 命令行不可验证时保持 aliveStreak, 前 29 轮抑制重拉, 第 30 轮按 Absent 恢复重拉。
        /// </summary>
        private static void UpdateClientSupervisionState(
            System.Collections.Generic.Dictionary<uint, LaunchFailState> map,
            uint sessionId, ProcessProbeResult probe, out bool relaunchAllowed, out bool resetBackoff)
        {
            relaunchAllowed = true;
            resetBackoff = false;
            try
            {
                LaunchFailState st;
                if (!map.TryGetValue(sessionId, out st)) { st = new LaunchFailState(); map[sessionId] = st; }
                if (probe == ProcessProbeResult.Verified)
                {
                    st.UnverifiableStreak = 0;
                    if (st.AliveStreak < 15) st.AliveStreak++;
                    relaunchAllowed = false;
                    resetBackoff = st.AliveStreak >= 15;
                }
                else if (probe == ProcessProbeResult.PresentUnverifiable)
                {
                    if (st.UnverifiableStreak < 30) st.UnverifiableStreak++;
                    if (st.UnverifiableStreak >= 30)
                    {
                        // 真僵尸进程不能永远挡住复活: 连续约 60 秒不可验证后按 Absent 处理。
                        st.AliveStreak = 0;
                    }
                    else
                    {
                        // 不可验证既不算健康存活, 也不清零已经确认过的存活轮数。
                        relaunchAllowed = false;
                    }
                }
                else
                {
                    st.AliveStreak = 0;
                    st.UnverifiableStreak = 0;
                }
            }
            catch { relaunchAllowed = true; resetBackoff = false; }
        }

        /// <summary>FIX SVC-02: 会话消失时清理每会话状态, 避免 sessionId 复用继承旧状态。</summary>
        private static void PruneLaunchStates<T>(System.Collections.Generic.Dictionary<uint, T> map, uint[] sessions)
        {
            try
            {
                if (map.Count == 0) return;
                System.Collections.Generic.List<uint> dead = new System.Collections.Generic.List<uint>();
                foreach (uint k in map.Keys)
                {
                    if (Array.IndexOf(sessions, k) < 0) dead.Add(k);
                }
                for (int i = 0; i < dead.Count; i++) map.Remove(dead[i]);
            }
            catch { }
        }

        // ── FIX-B B-5: 每轮一次进程快照 + (ProcessName, SessionId) 索引 ──
        // 旧实现每个会话都调用 Process.GetProcessesByName, N 个会话就要重复 N 次全进程枚举;
        // 现在每轮只做一次 Process.GetProcesses(), 按 (进程名, 会话ID) 建索引后各会话复用。
        private sealed class ProcSnapshotIndex
        {
            private readonly System.Collections.Generic.Dictionary<string,
                System.Collections.Generic.Dictionary<uint, System.Collections.Generic.List<Process>>> _byName =
                new System.Collections.Generic.Dictionary<string,
                    System.Collections.Generic.Dictionary<uint, System.Collections.Generic.List<Process>>>(StringComparer.OrdinalIgnoreCase);

            public void Add(string procName, uint sessionId, Process p)
            {
                System.Collections.Generic.Dictionary<uint, System.Collections.Generic.List<Process>> bySession;
                if (!_byName.TryGetValue(procName, out bySession))
                {
                    bySession = new System.Collections.Generic.Dictionary<uint, System.Collections.Generic.List<Process>>();
                    _byName[procName] = bySession;
                }
                System.Collections.Generic.List<Process> list;
                if (!bySession.TryGetValue(sessionId, out list))
                {
                    list = new System.Collections.Generic.List<Process>();
                    bySession[sessionId] = list;
                }
                list.Add(p);
            }

            public System.Collections.Generic.List<Process> Get(string procName, uint sessionId)
            {
                System.Collections.Generic.Dictionary<uint, System.Collections.Generic.List<Process>> bySession;
                if (!_byName.TryGetValue(procName, out bySession)) return null;
                System.Collections.Generic.List<Process> list;
                return bySession.TryGetValue(sessionId, out list) ? list : null;
            }
        }

        /// <summary>
        /// FIX-B B-5: 构建进程索引 —— Process.GetProcesses() 返回的 ProcessInfo 已带进程名,
        /// 读 ProcessName 不会为每个进程额外开句柄; 只有名字命中 WatermarkClient 的进程才取
        /// SessionId 并入库, 其余进程直接跳过。
        /// </summary>
        private static ProcSnapshotIndex BuildProcSnapshotIndex(Process[] procs)
        {
            ProcSnapshotIndex index = new ProcSnapshotIndex();
            if (procs == null) return index;
            string clientName = ClientProcName();
            int serviceProcessId = Process.GetCurrentProcess().Id;
            for (int i = 0; i < procs.Length; i++)
            {
                Process p = procs[i];
                try
                {
                    // WatermarkClient.exe also hosts the --service role. On XP session 0
                    // that role has the same name/path/session as the interactive child;
                    // never let this service process satisfy its own session-child probe.
                    if (p.Id == serviceProcessId) continue;
                    string pn = p.ProcessName;
                    if (string.IsNullOrEmpty(pn) ||
                        !string.Equals(pn, clientName, StringComparison.OrdinalIgnoreCase)) continue;
                    uint sid = (uint)p.SessionId;
                    index.Add(clientName, sid, p);
                }
                catch { }
            }
            return index;
        }

        /// <summary>FIX-B B-5: 一轮巡检结束释放快照中的所有 Process 句柄 (索引随快照一起丢弃)。</summary>
        private static void DisposeProcSnapshot(Process[] procs)
        {
            if (procs == null) return;
            for (int i = 0; i < procs.Length; i++) { try { procs[i].Dispose(); } catch { } }
        }

        private void WorkerLoopInner()
        {
            string appDir = AppDomain.CurrentDomain.BaseDirectory;
            string clientExe = Path.Combine(appDir, ClientExeName());
            // v2.18: 每个会话独立的"曾经见过"标记 (多用户/快速用户切换场景下
            // 不能共用一个 bool, 否则 A 会话的 client 会让 B 会话被误判为已见过)
            System.Collections.Generic.Dictionary<uint, bool> clientSeen =
                new System.Collections.Generic.Dictionary<uint, bool>();
            // FIX SVC-02: 每会话独立拉活退避状态 (单 Client 子进程)
            System.Collections.Generic.Dictionary<uint, LaunchFailState> clientFails =
                new System.Collections.Generic.Dictionary<uint, LaunchFailState>();
            // FIX 5: 成功加载过 hive 的会话不再随每次 relaunch 重挂 profile。
            System.Collections.Generic.Dictionary<uint, bool> clientProfiles =
                new System.Collections.Generic.Dictionary<uint, bool>();

            while (_isRunning)
            {
                Process[] procSnapshot = null;   // FIX-B B-5: 每轮只取一次全量进程快照
                try
                {
                    // FIX SVC-02: 会话/电源事件后清空退避 —— 登录/解锁/唤醒必须立即拉起, 不能被预登录阶段的退避压住
                    if (_forceRetry)
                    {
                        _forceRetry = false;
                        clientFails.Clear();
                    }
                    // v2.18: 遍历所有"有登录用户"的会话 —— 旧实现只盯活动控制台会话,
                    // 快速用户切换 / 多用户共用机上, 非活动会话里的 client 被
                    // 杀掉后永不复活 (水印在那台机器上就消失了)。此处枚举全部
                    // 活动/已连接/已断开(仍有用户)会话, 逐个补齐; 枚举失败时回退到
                    // 单活动会话的旧行为, 保证任何环境都不会"一个都不巡检"。
                    uint[] sessions = EnumerateUserSessions();
                    if (sessions.Length == 0)
                    {
                        uint active = SessionHelper.WTSGetActiveConsoleSessionId();
                        if (active != 0xFFFFFFFF) sessions = new uint[] { active };
                    }

                    // FIX-B B-5: 一次全量快照 + (ProcessName, SessionId) 索引, 所有会话复用;
                    // 只有命中目标名的进程才读 SessionId / MainModule, 不再按会话重复枚举全进程。
                    ProcSnapshotIndex procIndex = null;
                    if (sessions.Length > 0)
                    {
                        procSnapshot = Process.GetProcesses();
                        procIndex = BuildProcSnapshotIndex(procSnapshot);
                    }

                    for (int si = 0; si < sessions.Length; si++)
                    {
                        uint sid = sessions[si];
                        bool seen = clientSeen.ContainsKey(sid) && clientSeen[sid];

                        // ── 单 Client 会话子进程守护 ──
                        ProcessProbeResult clientProbe = IsProcessRunningInIndex(procIndex, ClientProcName(), sid, clientExe, ref seen);
                        clientSeen[sid] = seen;
                        bool relaunchAllowed;
                        bool resetBackoff;
                        UpdateClientSupervisionState(clientFails, sid, clientProbe, out relaunchAllowed, out resetBackoff);
                        if (clientProbe == ProcessProbeResult.Verified)
                        {
                            // FIX SVC-02: 活过 15 轮 (约 30 秒) 才算恢复, 防止 2-4 秒崩溃风暴反复清零退避。
                            if (resetBackoff) ResetLaunchBackoff(clientFails, sid, "Client");
                            if (seen && _clientVerify > 0 && sid == SessionHelper.WTSGetActiveConsoleSessionId())
                            {
                                ServiceLog.Write("[VERIFY] Client started SUCCESSFULLY - confirmed running after " + _clientVerify + " relaunch attempt(s).");
                                _clientVerify = -1;
                            }
                        }
                        else if (!relaunchAllowed)
                        {
                            // 路径已核实但 WMI 命令行不可读: 本轮按 PRESENT 抑制重拉, 30 轮安全阀由状态计数控制。
                            LogUnverifiablePresentOnce(ClientProcName(), sid, "command line unreadable");
                        }
                        else if (File.Exists(clientExe))
                        {
                            int attempt;   // FIX SVC-02: 指数退避, 未到 nextTry 时本轮不尝试拉起
                            if (BeginLaunchAttempt(clientFails, sid, "Client", out attempt))
                            {
                                if (sid == SessionHelper.WTSGetActiveConsoleSessionId())
                                {
                                    if (_clientVerify < 0) _clientVerify = 0;
                                    _clientVerify++;
                                }
                                string clientArgs = "--session" + (seen ? " --respawn" : "");
                                // 仅首次或上次加载失败时调用 LoadUserProfile; CreateEnvironmentBlock 每次仍执行。
                                bool loadUserProfile = !clientProfiles.ContainsKey(sid) || !clientProfiles[sid];
                                bool profileLoadSucceeded;
                                bool ok = SessionHelper.LaunchProcessInSession(clientExe, sid, clientArgs, loadUserProfile, out profileLoadSucceeded);
                                if (profileLoadSucceeded) clientProfiles[sid] = true;
                                // FIX SVC-02: 只有首次尝试才输出拉起结果, 后续失败由退避日志承载
                                if (attempt == 1)
                                    ServiceLog.Write(ok ? "[OK] Client relaunched in session " + sid + (seen ? " (tamper respawn)" : "") + "."
                                                         : "[FAIL] Client relaunch FAILED for session " + sid + " (details above; retries back off).");
                            }
                        }
                    }
                    // FIX SVC-02: 会话消失后清理退避/profile 状态 (sessionId 会被复用)
                    PruneLaunchStates(clientFails, sessions);
                    PruneLaunchStates(clientProfiles, sessions);
                }
                catch (Exception exLoop)
                {
                    ServiceLog.Write("WorkerLoop exception: " + exLoop.Message);
                }
                finally
                {
                    DisposeProcSnapshot(procSnapshot);   // FIX-B B-5: 释放本轮快照的 Process 句柄
                }

                // v2.17: 2 秒轮询 + 事件唤醒双驱动 —— 登录/解锁/唤醒事件立即触发巡检,
                // 平时仍按 2 秒兜底; WaitOne 超时返回 false 即普通轮询, Set() 即事件驱动
                try { _wakeSignal.WaitOne(2000); } catch { try { Thread.Sleep(2000); } catch { } }
            }
        }

        /// <summary>
        /// v2.18 枚举所有需要守护的用户会话 (活动/已连接/已断开会话; 断开但仍有
        /// 登录用户的会话, 其 overlay 被杀后在旧实现下永不复活)。会话 0 在 XP 上
        /// 就是控制台会话, 因此不做 sessionId 过滤, 只按连接状态过滤。
        /// 任何失败返回空数组, 调用方回退到活动控制台会话。
        /// </summary>
        private static uint[] EnumerateUserSessions()
        {
            System.Collections.Generic.List<uint> list = new System.Collections.Generic.List<uint>();
            IntPtr ppSessionInfo = IntPtr.Zero;
            int count = 0;
            try
            {
                if (!SessionHelper.WTSEnumerateSessions(IntPtr.Zero, 0, 1, out ppSessionInfo, out count))
                    return new uint[0];
                int structSize = Marshal.SizeOf(typeof(SessionHelper.WTS_SESSION_INFO));
                IntPtr cur = ppSessionInfo;
                for (int i = 0; i < count; i++)
                {
                    SessionHelper.WTS_SESSION_INFO info =
                        (SessionHelper.WTS_SESSION_INFO)Marshal.PtrToStructure(cur, typeof(SessionHelper.WTS_SESSION_INFO));
                    cur = new IntPtr(cur.ToInt64() + structSize); // v2.26: x64 指针不能用 (int) 截断
                    // WTSActive=0, WTSConnected=1, WTSDisconnected=4 (仍有登录用户)
                    int st = (int)info.State;
                    if (st != 0 && st != 1 && st != 4) continue;
                    // v2.26: Vista/Win7+ 的 Session 0 是服务会话(无交互桌面),
                    // WTSQueryUserToken(0) 永远失败, 旧代码每 2 秒刷一条 FAIL:
                    // "Overlay missing in session 0 ... Win32Error=1008".
                    // XP 的 Session 0 才是控制台会话, 必须保留。
                    if (info.SessionID == 0 && Environment.OSVersion.Version.Major >= 6) continue;
                    list.Add((uint)info.SessionID);
                }
            }
            catch { }
            finally
            {
                if (ppSessionInfo != IntPtr.Zero)
                {
                    try { SessionHelper.WTSFreeMemory(ppSessionInfo); } catch { }
                }
            }
            return list.ToArray();
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr CommandLineToArgvW(string lpCmdLine, out int pNumArgs);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr hMem);

        /// <summary>
        /// Reads another process's command line through WMI. MainModule failure remains
        /// fail-closed; after a path match, a WMI failure is returned to the caller so it can
        /// classify the process as present but unverifiable instead of immediately relaunching.
        /// </summary>
        private static bool TryReadProcessCommandLine(int processId, out string commandLine)
        {
            commandLine = null;
            try
            {
                string query = "SELECT CommandLine FROM Win32_Process WHERE ProcessId = " +
                    processId.ToString(System.Globalization.CultureInfo.InvariantCulture);
                using (System.Management.ManagementObjectSearcher searcher =
                    new System.Management.ManagementObjectSearcher(query))
                using (System.Management.ManagementObjectCollection results = searcher.Get())
                {
                    foreach (System.Management.ManagementBaseObject result in results)
                    {
                        using (result)
                        {
                            commandLine = result["CommandLine"] as string;
                            return !string.IsNullOrEmpty(commandLine);
                        }
                    }
                }
            }
            catch { }
            commandLine = null;
            return false;
        }

        /// <summary>
        /// Only ClientMain's first argument selects the role. Requiring exactly --session
        /// there rejects --service and every Guard-compatible tool mode; a tool argument
        /// or quoted path that merely contains "--session" cannot satisfy the probe.
        /// </summary>
        private static bool IsSessionRoleCommandLine(string commandLine)
        {
            if (string.IsNullOrEmpty(commandLine)) return false;
            IntPtr argv = IntPtr.Zero;
            try
            {
                int argc;
                argv = CommandLineToArgvW(commandLine, out argc);
                if (argv == IntPtr.Zero || argc < 2) return false;
                IntPtr firstArg = Marshal.ReadIntPtr(argv, IntPtr.Size);
                return string.Equals(Marshal.PtrToStringUni(firstArg), "--session", StringComparison.Ordinal);
            }
            catch { return false; }
            finally
            {
                if (argv != IntPtr.Zero) LocalFree(argv);
            }
        }

        private enum ProcessProbeResult
        {
            Absent,
            Verified,
            PresentUnverifiable
        }

        private static ProcessProbeResult ClassifyProcessProbe(bool pathOk, bool commandLineRead, bool sessionRole)
        {
            if (!pathOk) return ProcessProbeResult.Absent;
            if (!commandLineRead) return ProcessProbeResult.PresentUnverifiable;
            return sessionRole ? ProcessProbeResult.Verified : ProcessProbeResult.Absent;
        }

        // 检查指定进程是否运行在目标会话; seenOnce 记录"曾经存在"用于区分首次拉起与篡改复活。
        // v2.18: 增加可执行文件路径校验 —— 旧实现只看进程名, 普通用户放一个同名的空
        // 壳进程 (WatermarkOverlay.exe) 就能骗过服务, 真水印被杀后永不复活。
        // FIX SVC-01: MainModule 路径校验保持 fail-closed; 路径匹配但 WMI 命令行读不到时
        // 返回 PresentUnverifiable, 由巡检循环短暂抑制重拉 (30 轮安全阀), 避免 churn 风暴。
        // 命令行可读但首参不是 --session 的工具/服务角色仍返回 Absent, 不 latch seenOnce。
        // FIX-B B-5: 改为在"每轮一次进程快照"的 (ProcessName, SessionId) 索引上查找,
        // 只有命中的目标进程才读 MainModule, 不再按会话重复 Process.GetProcessesByName。
        private static ProcessProbeResult IsProcessRunningInIndex(ProcSnapshotIndex index, string name, uint sessionId,
            string expectedExePath, ref bool seenOnce)
        {
            ProcessProbeResult result = ProcessProbeResult.Absent;
            try
            {
                System.Collections.Generic.List<Process> list = index == null ? null : index.Get(name, sessionId);
                if (list == null || list.Count == 0) return ProcessProbeResult.Absent;
                string want = null;
                try { want = Path.GetFullPath(expectedExePath); } catch { }
                for (int i = 0; i < list.Count; i++)
                {
                    Process p = list[i];
                    try
                    {
                        // MainModule 读不到仍按 Absent; 只有路径已核实后的命令行读取失败才 fail-open。
                        bool pathOk = false;
                        if (want == null)
                        {
                            LogPathRejectOnce(name, sessionId, "expected path unresolved");
                        }
                        else
                        {
                            try
                            {
                                string actual = p.MainModule == null ? null : p.MainModule.FileName;
                                if (string.IsNullOrEmpty(actual))
                                    LogPathRejectOnce(name, sessionId, "MainModule unreadable (cross-bitness?)");
                                else
                                    pathOk = string.Equals(Path.GetFullPath(actual), want, StringComparison.OrdinalIgnoreCase);
                            }
                            catch { LogPathRejectOnce(name, sessionId, "MainModule read failed"); }
                        }
                        bool commandLineRead = false;
                        bool sessionRole = false;
                        if (pathOk)
                        {
                            string commandLine;
                            commandLineRead = TryReadProcessCommandLine(p.Id, out commandLine);
                            if (commandLineRead)
                            {
                                if (!IsSessionRoleCommandLine(commandLine))
                                {
                                    // Same-name tool and service processes are not session children.
                                    pathOk = false;
                                }
                                else
                                {
                                    sessionRole = true;
                                }
                            }
                        }
                        ProcessProbeResult candidate = ClassifyProcessProbe(pathOk, commandLineRead, sessionRole);
                        if (candidate == ProcessProbeResult.Verified)
                        {
                            result = ProcessProbeResult.Verified;
                            seenOnce = true;
                            break;
                        }
                        if (candidate == ProcessProbeResult.PresentUnverifiable)
                            result = ProcessProbeResult.PresentUnverifiable;
                    }
                    catch { }
                }
            }
            catch { }
            return result;
        }

        // FIX SVC-01: 路径不可读/无法校验的拒绝日志限流 (1 次/10 分钟, 避免每 2 秒刷屏)
        private static DateTime _lastPathRejectLog = DateTime.MinValue;
        private static readonly object _pathRejectLogSync = new object();
        private static void LogPathRejectOnce(string name, uint sessionId, string reason)
        {
            try
            {
                bool write = false;
                lock (_pathRejectLogSync)
                {
                    if ((DateTime.Now - _lastPathRejectLog).TotalMinutes >= 10)
                    {
                        _lastPathRejectLog = DateTime.Now;
                        write = true;
                    }
                }
                if (write)
                {
                    ServiceLog.Write("[WATCHDOG] " + name + " in session " + sessionId + " path not verifiable (" +
                        reason + ") -> treated as NOT running (fail-closed). Further messages suppressed 10 min.");
                }
            }
            catch { }
        }

        // 路径已核实但命令行不可读时使用独立限流日志, 不与 MainModule 的 fail-closed 文案混淆。
        private static DateTime _lastUnverifiablePresentLog = DateTime.MinValue;
        private static readonly object _unverifiablePresentLogSync = new object();
        private static void LogUnverifiablePresentOnce(string name, uint sessionId, string reason)
        {
            try
            {
                bool write = false;
                lock (_unverifiablePresentLogSync)
                {
                    if ((DateTime.Now - _lastUnverifiablePresentLog).TotalMinutes >= 10)
                    {
                        _lastUnverifiablePresentLog = DateTime.Now;
                        write = true;
                    }
                }
                if (write)
                {
                    ServiceLog.Write("[WATCHDOG] " + name + " in session " + sessionId + " present but not verifiable (" +
                        reason + ") -> treated as PRESENT (fail-open), relaunch suppressed. Further messages suppressed 10 min.");
                }
            }
            catch { }
        }
    }

    // ── v2.7b 服务端诊断日志: 过去所有静默失败改为落盘可见, 这是"水印消失却查不到原因"的根因之一 ──
    // v2.28 位置: <安装目录>\data\logs\service_log.txt (超 128KB 自动轮转, ASCII 英文避免编码问题);
    //            安装目录优先在 D: 非系统盘, 不再默认写 C:\ProgramData。
    // 诊断口诀: 日志里 OnStart 出现但没有 relaunch 记录 = 服务起来但没巡检到缺口;
    //           出现 [FAIL] = 按上一行 Win32Error 定位; 日志只有 stop 没有 start = 服务没被拉起(查 sc qfailure)。
    public static class ServiceLog
    {
        private static object _sync = new object();
        public static void Write(string msg)
        {
            try
            {
                lock (_sync)
                {
                    // v2.28: 服务日志随安装目录下沉到 <安装目录>\data\logs,
                    // 与截图/保管库一起离开 C:; 旧 C:\ProgramData 日志仅作历史保留。
                    string dir = NgStorage.LogDir();
                    if (string.IsNullOrEmpty(dir))
                        dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NetGuard");
                    if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
                    string file = Path.Combine(dir, "service_log.txt");
                    FileInfo fi = new FileInfo(file);
                    // v2.18: 轮转改为改名备份 (.1), 不再直接删除 —— 排查"昨天还好好的,
                    // 今天水印没了"时最需要的恰恰是上一段历史, 全删等于断案无据。
                    if (fi.Exists && fi.Length > 131072)
                    {
                        try
                        {
                            string bak = file + ".1";
                            if (File.Exists(bak)) File.Delete(bak);
                            File.Move(file, bak);
                        }
                        catch { }
                    }
                    File.AppendAllText(file, string.Format("[{0:yyyy-MM-dd HH:mm:ss}] {1}\r\n", DateTime.Now, msg), System.Text.Encoding.ASCII);
                }
            }
            catch { }
        }
    }

    public static class SessionHelper
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint WTSGetActiveConsoleSessionId();

        // v2.18: 多会话枚举 (XP SP3 起 wtsapi32 提供), 用于守护所有登录用户的会话
        [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        public static extern bool WTSEnumerateSessions(IntPtr hServer, int Reserved, int Version,
            out IntPtr ppSessionInfo, out int pCount);

        // FIX C4: 查询指定会话的用户名等会话信息 (wtsInfoClass: 5 = WTSUserName)
        [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        public static extern bool WTSQuerySessionInformation(IntPtr hServer, uint sessionId, int wtsInfoClass,
            out IntPtr ppBuffer, out int pBytesReturned);

        [DllImport("wtsapi32.dll")]
        public static extern void WTSFreeMemory(IntPtr pMemory);

        [StructLayout(LayoutKind.Sequential)]
        public struct WTS_SESSION_INFO
        {
            public int SessionID;
            [MarshalAs(UnmanagedType.LPTStr)]
            public string pWinStationName;
            public int State; // WTS_CONNECTSTATE_CLASS: 0=Active 1=Connected 4=Disconnected
        }

        [DllImport("wtsapi32.dll", SetLastError = true)]
        public static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        public static extern bool CreateProcessAsUser(
            IntPtr hToken,
            string lpApplicationName,
            string lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool DuplicateTokenEx(
            IntPtr hExistingToken,
            uint dwDesiredAccess,
            IntPtr lpTokenAttributes,
            int ImpersonationLevel,
            int TokenType,
            out IntPtr phNewToken);

        // Win7 live fix: a service->session child needs the TARGET user's profile and
        // environment block. Passing lpEnvironment=NULL made the .NET 3.5 client inherit
        // the SERVICE's SYSTEM environment (USERPROFILE/LOCALAPPDATA -> systemprofile)
        // and die within seconds before any managed logging, while the very same exe
        // started by the logged-on user ran normally.
        // Field order is fixed by userenv.h - do not reorder or trim these fields.
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct PROFILEINFO
        {
            public int dwSize;
            public int dwFlags;
            [MarshalAs(UnmanagedType.LPTStr)]
            public string lpUserName;
            [MarshalAs(UnmanagedType.LPTStr)]
            public string lpProfilePath;
            [MarshalAs(UnmanagedType.LPTStr)]
            public string lpDefaultPath;
            [MarshalAs(UnmanagedType.LPTStr)]
            public string lpServerName;
            [MarshalAs(UnmanagedType.LPTStr)]
            public string lpPolicyPath;
            public IntPtr hProfile;
        }

        [DllImport("userenv.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool LoadUserProfileW(IntPtr hToken, ref PROFILEINFO lpProfileInfo);

        [DllImport("userenv.dll", SetLastError = true)]
        public static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, bool bInherit);

        [DllImport("userenv.dll", SetLastError = true)]
        public static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

        // v2.7c (0xC06D007E root fix): this struct MUST declare CharSet.Unicode. Without
        // it the three string fields marshal as ANSI (LPSTR), while CreateProcessAsUser
        // (CharSet.Auto -> the W entry point) reads lpDesktop as UTF-16: the ANSI buffer
        // has no UTF-16 terminator, so the child's PEB DesktopInfo ends up filled with
        // heap garbage past "winsta0\default". The child then dies inside the mscoree
        // shim (delay-load of SHLWAPI fails with ERROR_DLL_INIT_FAILED -> 0xC06D007E)
        // before mscorwks ever loads - exactly the service-launch-only crash. Field
        // order/sizes are unchanged; only the string marshaling moves LPSTR -> LPWSTR.
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        // LoadUserProfileW documents lpUserName as required, so take the session's own
        // WTSUserName (class 5) instead of the service account. Lookup failure is not fatal:
        // the profile may already be loaded and CreateEnvironmentBlock can still succeed.
        private static string SessionUserName(uint sessionId)
        {
            IntPtr buf = IntPtr.Zero;
            try
            {
                int bytes = 0;
                if (!WTSQuerySessionInformation(IntPtr.Zero, sessionId, 5, out buf, out bytes)) return null;
                if (buf == IntPtr.Zero || bytes <= 1) return null;
                string name = Marshal.PtrToStringUni(buf);
                return string.IsNullOrEmpty(name) ? null : name.Trim();
            }
            catch { return null; }
            finally { if (buf != IntPtr.Zero) WTSFreeMemory(buf); }
        }

        private static string ReadLaunchEnvironmentValue(IntPtr envBlock, string name)
        {
            if (envBlock == IntPtr.Zero) return "<null>";
            try
            {
                int offset = 0;
                string prefix = name + "=";
                while (offset <= 524288)
                {
                    string entry = Marshal.PtrToStringUni(new IntPtr(envBlock.ToInt64() + offset));
                    if (string.IsNullOrEmpty(entry)) return "<missing>";
                    offset += (entry.Length + 1) * 2;
                    if (entry.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        string value = entry.Substring(prefix.Length);
                        return value.Length > 120 ? value.Substring(0, 120) : value;
                    }
                }
            }
            catch { }
            return "<unreadable>";
        }

        private static string FormatLaunchEnvironment(IntPtr envBlock)
        {
            return "[LaunchEnv] PATH=" + ReadLaunchEnvironmentValue(envBlock, "PATH") +
                " | SystemRoot=" + ReadLaunchEnvironmentValue(envBlock, "SystemRoot") +
                " | TEMP=" + ReadLaunchEnvironmentValue(envBlock, "TEMP") +
                " | USERPROFILE=" + ReadLaunchEnvironmentValue(envBlock, "USERPROFILE");
        }

        public static bool LaunchProcessInSession(string appPath, uint sessionId, string arguments,
            bool loadUserProfile, out bool profileLoadSucceeded)
        {
            profileLoadSucceeded = false;
            IntPtr userToken = IntPtr.Zero;
            IntPtr primaryToken = IntPtr.Zero;
            IntPtr envBlock = IntPtr.Zero;
            try
            {
                if (!WTSQueryUserToken(sessionId, out userToken))
                {
                    ServiceLog.Write("Launch: WTSQueryUserToken(session=" + sessionId + ") failed, Win32Error=" + Marshal.GetLastWin32Error() + " (no logged-on user in this session?)");
                    return false;
                }

                if (!DuplicateTokenEx(userToken, 0x10000000 /* MAXIMUM_ALLOWED */, IntPtr.Zero, 2, 1, out primaryToken))
                {
                    ServiceLog.Write("Launch: DuplicateTokenEx failed, Win32Error=" + Marshal.GetLastWin32Error());
                    return false;
                }

                // LoadUserProfile makes the target user's hive/profile available to the
                // environment builder; PI_NOUI (0x1) keeps it silent in a service context.
                // Failure is NOT fatal (the interactive profile is usually already loaded).
                // The supervisor calls this only until the first success for each session.
                // There is deliberately NO UnloadUserProfile: the hive belongs to the
                // logged-on user and must stay loaded for the whole session, not the spawn.
                if (loadUserProfile)
                {
                    PROFILEINFO profile = new PROFILEINFO();
                    profile.dwSize = Marshal.SizeOf(typeof(PROFILEINFO));
                    profile.dwFlags = 0x1; // PI_NOUI
                    profile.lpUserName = SessionUserName(sessionId);
                    if (LoadUserProfileW(primaryToken, ref profile))
                    {
                        profileLoadSucceeded = true;
                    }
                    else
                    {
                        ServiceLog.Write("Launch: LoadUserProfile failed, Win32Error=" + Marshal.GetLastWin32Error());
                    }
                }

                // bInherit=false builds the target user's environment instead of merging the
                // service's SYSTEM block. On failure envBlock stays NULL, which preserves the
                // previous inherit-parent behavior instead of failing the launch outright.
                if (!CreateEnvironmentBlock(out envBlock, primaryToken, false))
                {
                    ServiceLog.Write("Launch: CreateEnvironmentBlock failed, Win32Error=" + Marshal.GetLastWin32Error());
                    envBlock = IntPtr.Zero;
                }

                STARTUPINFO si = new STARTUPINFO();
                si.cb = Marshal.SizeOf(si);
                si.lpDesktop = @"winsta0\default"; // 关键：指向交互式桌面

                PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
                string workDir = Path.GetDirectoryName(appPath);

                // v2.7b: 始终显式传入完整命令行 —— lpCommandLine=null 在部分 Windows 版本上会直接导致启动失败,
                //         且旧代码失败后完全静默, 这正是"水印消失却查不到原因"的第二个根因。
                string cmdline = "\"" + appPath + "\"" + (string.IsNullOrEmpty(arguments) ? "" : (" " + arguments));
                bool success = CreateProcessAsUser(
                    primaryToken,
                    appPath,
                    cmdline,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    false,
                    // CreateEnvironmentBlock returns a Unicode block; without
                    // CREATE_UNICODE_ENVIRONMENT the child would parse it as ANSI.
                    0x00000020 /* NORMAL_PRIORITY_CLASS */ |
                    0x00000400 /* CREATE_UNICODE_ENVIRONMENT */,
                    envBlock,
                    workDir,
                    ref si,
                    out pi);

                if (success)
                {
                    ServiceLog.Write("Launch: " + Path.GetFileName(appPath) + " started in session " + sessionId + ", PID=" + pi.dwProcessId);
                    ServiceLog.Write(FormatLaunchEnvironment(envBlock));
                    CloseHandle(pi.hProcess);
                    CloseHandle(pi.hThread);
                }
                else
                {
                    ServiceLog.Write("Launch: CreateProcessAsUser FAILED for " + Path.GetFileName(appPath) + ", Win32Error=" + Marshal.GetLastWin32Error());
                }
                return success;
            }
            catch (Exception exLaunch)
            {
                ServiceLog.Write("Launch exception: " + exLaunch.Message);
                return false;
            }
            finally
            {
                if (envBlock != IntPtr.Zero) DestroyEnvironmentBlock(envBlock);
                if (userToken != IntPtr.Zero) CloseHandle(userToken);
                if (primaryToken != IntPtr.Zero) CloseHandle(primaryToken);
            }
        }
    }

    static class ServiceRunner
    {
        static void Main(string[] args)
        {
            ServiceBase[] ServicesToRun = new ServiceBase[]
            {
                new WatermarkWindowsService()
            };
            ServiceBase.Run(ServicesToRun);
        }
    }

    /// <summary>
    /// Task 8 (Watch v1): HKLM 签名策略缓存的注册表持久层 —— Task 13 移动到共享源
    /// WatermarkClient.PolicyCacheV1.cs (WatchV1RegistryPolicyCacheStore), Guard/
    /// Overlay 与 Service 共用同一实现; 语义逐字节不变 (单值原子读写, 崩溃不可能
    /// 撕裂 wire, 普通用户对 HKLM 只读, Fix I2 读失败传播不静默 rebase)。
    /// 真实 HKLM ACL 的现场验证在 Task 15。
    /// </summary>

    /// <summary>
    /// Task 8 (Watch v1): SYSTEM 服务的签名本地策略缓存接线 —— 本任务默认休眠,
    /// Task 10 的 Watch supervisor 才真正接线; 在此之前 legacy 30 秒
    /// PolicyPullTick 继续独占 HKLM\SOFTWARE\NetGuard\PolicyCache, 本类不参与
    /// 任何循环。
    ///
    /// 本地 HMAC 密钥与网络设备密钥严格分离 (spec 11.4): LocalPolicyHmacKey 是
    /// 旧 v2.16 拉取路径与所有旧 Guard/Overlay 验签方使用的同一派生
    /// (SHA-256("&lt;UninstallKeyHash&gt;|NetGuardPolicyCache|v2.16")), PolicyHmacKeySv
    /// 委托到这里保持单一来源; 绝不读取 HKLM\SOFTWARE\NetGuard\WatchV1Credentials
    /// 的网络 secret 来签本地缓存。
    /// </summary>
    internal static class WatchV1ServicePolicyCache
    {
        /// <summary>本地策略缓存 HMAC 密钥 (与旧拉取路径逐字节同源)。</summary>
        internal static byte[] LocalPolicyHmacKey()
        {
            string material = (BakedConfig.UninstallKeyHash == null ? "" : BakedConfig.UninstallKeyHash) + "|NetGuardPolicyCache|v2.16";
            using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
                return sha.ComputeHash(Encoding.UTF8.GetBytes(material));
        }

        /// <summary>休眠接线点 (Task 10): 签名缓存写入器。</summary>
        internal static WatchV1CacheWriter CreateWriter()
        {
            return new WatchV1CacheWriter(new WatchV1RegistryPolicyCacheStore(), LocalPolicyHmacKey(), null);
        }

        /// <summary>
        /// 休眠接线点 (Task 10): 带 Global\NetGuardPolicyCacheChanged 提示事件的签名缓存写入器
        /// (真实写入 set/reset 一次, 消费者只等待并重读验签)。
        /// </summary>
        internal static WatchV1CacheWriter CreateWriter(WatchV1PolicyEvent signalEvent)
        {
            return new WatchV1CacheWriter(new WatchV1RegistryPolicyCacheStore(), LocalPolicyHmacKey(), signalEvent);
        }

        /// <summary>休眠接线点 (Task 10): 签名缓存验签读取器。</summary>
        internal static WatchV1CacheReader CreateReader()
        {
            return new WatchV1CacheReader(new WatchV1RegistryPolicyCacheStore(), LocalPolicyHmacKey());
        }

        /// <summary>
        /// 休眠接线点 (Task 10): Global\NetGuardPolicyCacheChanged 提示事件,
        /// 受限 DACL (SYSTEM/Admin set+reset, 交互用户仅等待/读)。返回 null
        /// 表示事件创建失败 (调用方记日志并退化为 2 秒轮询)。
        /// </summary>
        internal static WatchV1PolicyEvent CreateServicePolicyEvent()
        {
            return WatchV1PolicyEvent.CreateServiceEvent(
                WatchV1PolicyEvent.ProductionName, WatchV1PolicyEvent.ServiceEventSddl);
        }
    }

    /// <summary>
    /// v3.5 Task 10/13 (Watch v1): the DORMANT supervisor wiring. NOTHING in
    /// OnStart/MaintenanceLoop/OnSessionChange starts the supervisor until the
    /// Task 13 full-bundle gate (WatchV1ServiceBundleGate + WatchBundleGateTick)
    /// passes: the controlled enablement flag AND BOTH consumer markers. Until
    /// then the legacy 30-second PolicyPullTick keeps exclusively owning
    /// HKLM\SOFTWARE\NetGuard\PolicyCache. Real provisioning (Task 14) must
    /// exist before that gate can ever turn on.
    /// </summary>
    internal static class WatchV1ServiceWatch
    {
        private static volatile WatchV1Supervisor _supervisor;
        private static readonly object _startGate = new object();

        /// <summary>
        /// The dormant session-change hook (called from OnSessionChange for every
        /// reason): a null-guarded no-op until the bundle gate starts the supervisor.
        /// </summary>
        internal static void NotifySessionChange()
        {
            WatchV1Supervisor supervisor = _supervisor;
            if (supervisor != null)
            {
                try { supervisor.OnIdentityChanged(); } catch (Exception) { }
            }
        }

        /// <summary>
        /// The full-bundle production composition (spec 5.1/8.1; Task 11 fix round 1 I2):
        /// exactly ONE WatchV1ProcessIdentity for the whole Service process, threaded
        /// through the ONE production transport factory into the supervisor (the policy
        /// channel), the heartbeat reporter and every later authenticated channel (the
        /// audit upload) - one clientWatchId, one globally increasing requestSeq
        /// (requestId/nonce stay per attempt), while each channel keeps its OWN single
        /// in-flight attempt and its OWN AbortCurrent (the channels never abort each
        /// other). CreateBundle NEVER Start()s anything: no HKLM write happens here,
        /// so the Task 13 bundle test can drive the REAL construction path.
        /// The identity source's deviceId comes from the CURRENT provisioned credential
        /// ("" while unprovisioned - the supervisor never fabricates a v1 request then);
        /// reprovisioning that changes the deviceId is Task 14's flow.
        /// </summary>
        internal static WatchV1ServiceBundle CreateBundle()
        {
            string deviceId = "";
            try
            {
                WatchV1Credential credential = new WatchV1CredentialProvider().TryRead();
                if (credential != null) deviceId = credential.DeviceId;
            }
            catch (Exception) { }
            WatchV1SupervisorConfig config = new WatchV1SupervisorConfig();
            config.UrlBase = ServiceServerEndpoint.CurrentUrlBase();
            config.WatchTimeoutMs = 28000;   // spec 6.1: the watch long-poll timeout, default 28000
            config.AllowLegacyInitial = false;   // Task 13/14 own the allowLegacy migration decision
            config.ExplicitLegacy = false;      // Task 13's bundle gate owns the explicit legacy mode

            // exactly ONE process identity + ONE production transport factory for the
            // whole Service process (Task 11 fix round 1 I2 / review N1)
            WatchV1ProcessIdentity process = new WatchV1ProcessIdentity();
            WatchV1UptimeClock uptime = new WatchV1UptimeClock();
            WatchV1TimeRecovery time = new WatchV1TimeRecovery(uptime, new WatchV1RegistryTimeStore());
            WatchV1ServiceTransportFactory factory =
                new WatchV1ServiceTransportFactory(new WatchV1UtcWallClock(), time, process);

            WatchV1PolicyEvent policyEvent = WatchV1ServicePolicyCache.CreateServicePolicyEvent();
            WatchV1CacheWriter writer = policyEvent != null
                ? WatchV1ServicePolicyCache.CreateWriter(policyEvent)
                : WatchV1ServicePolicyCache.CreateWriter();   // no event: consumers poll every 2 s
            IWatchV1CredentialProvider credentials = new WatchV1CredentialProvider();
            WatchV1ServiceSupervisorLog log = new WatchV1ServiceSupervisorLog();

            WatchV1Supervisor supervisor = new WatchV1Supervisor(
                config,
                new WatchV1ConsoleIdentitySource(deviceId),
                new WatchV1RegistryIdentityStore(),
                credentials,
                factory,
                writer,
                WatchV1ServicePolicyCache.CreateReader(),
                uptime,
                new WatchV1SystemRandomSource(),
                new WatchV1TimerSchedulerFactory(),
                log);
            supervisor.UrlBaseOverride = new Func<string>(ServiceServerEndpoint.CurrentUrlBase);

            // the reporter shares the SAME factory/identity and its OWN scheduler;
            // attached BEFORE Start so the Task 13 gate wires supervisor + reporter
            // together (the first engaged push arms the startup beat)
            WatchV1HeartbeatReporter reporter = new WatchV1HeartbeatReporter(
                supervisor,
                config.UrlBase,
                factory,
                credentials,
                WatchV1ServicePolicyCache.CreateReader(),
                uptime,
                new WatchV1SystemRandomSource(),
                new WatchV1TimerSchedulerFactory(),
                log);
            reporter.UrlBaseOverride = new Func<string>(ServiceServerEndpoint.CurrentUrlBase);
            supervisor.AttachHeartbeatReporter(reporter);

            return new WatchV1ServiceBundle(process, factory, supervisor, reporter);
        }

        /// <summary>The Task 13 full-bundle gate entry: starts the supervisor (idempotent).
        /// Returns true only when a supervisor is actually running (a Start failure is
        /// logged here and retried by the gate's next evaluation).</summary>
        internal static bool StartSupervisor()
        {
            lock (_startGate)
            {
                if (_supervisor != null) return true;
                try
                {
                    WatchV1ServiceBundle bundle = CreateBundle();
                    bundle.Supervisor.Start();
                    _supervisor = bundle.Supervisor;
                    ServiceLog.Write("[WatchV1] supervisor started (full-bundle gate)");
                    return true;
                }
                catch (Exception ex)
                {
                    ServiceLog.Write("[WatchV1] supervisor start failed: " + ex.Message);
                    return false;
                }
            }
        }

        /// <summary>The Task 13 full-bundle gate entry: stops the supervisor (idempotent).</summary>
        internal static void StopSupervisor()
        {
            lock (_startGate)
            {
                WatchV1Supervisor supervisor = _supervisor;
                if (supervisor == null) return;
                _supervisor = null;
                try { supervisor.Stop(); } catch (Exception) { }
                ServiceLog.Write("[WatchV1] supervisor stopped (full-bundle gate)");
            }
        }
    }

    /// <summary>
    /// The full-bundle production composition (Task 13): ONE process identity and
    /// ONE production transport factory threaded through the supervisor (policy),
    /// the heartbeat reporter and the later audit channel. Internal so the guard
    /// test bundle can drive the REAL construction path (never a Start).
    /// </summary>
    internal sealed class WatchV1ServiceBundle
    {
        internal readonly WatchV1ProcessIdentity Process;
        internal readonly WatchV1ServiceTransportFactory TransportFactory;
        internal readonly WatchV1Supervisor Supervisor;
        internal readonly WatchV1HeartbeatReporter HeartbeatReporter;

        internal WatchV1ServiceBundle(WatchV1ProcessIdentity process,
            WatchV1ServiceTransportFactory transportFactory, WatchV1Supervisor supervisor,
            WatchV1HeartbeatReporter heartbeatReporter)
        {
            if (process == null) throw new ArgumentNullException("process");
            if (transportFactory == null) throw new ArgumentNullException("transportFactory");
            if (supervisor == null) throw new ArgumentNullException("supervisor");
            if (heartbeatReporter == null) throw new ArgumentNullException("heartbeatReporter");
            Process = process;
            TransportFactory = transportFactory;
            Supervisor = supervisor;
            HeartbeatReporter = heartbeatReporter;
        }
    }

    /// <summary>
    /// The Service-side single-client Watch gate. Watch mode requires BOTH:
    ///   1. the controlled enablement flag HKLM\SOFTWARE\NetGuard\
    ///      WatchV1BundleEnabled == "1" (REG_SZ; SYSTEM/Administrators write;
    ///      provisioning owns setting it - NEVER this code);
    ///   2. the merged client's Watch-consumer capability marker in the shared
    ///      per-install audit directory.
    /// ANY miss keeps Legacy: the 30-second PolicyPullTick keeps exclusively
    /// owning the policy network and HKLM\SOFTWARE\NetGuard\PolicyCache, and the
    /// session client keeps consuming the legacy policy channel.
    /// </summary>
    internal static class WatchV1ServiceBundleGate
    {
        public const string EnableValueName = "WatchV1BundleEnabled";

        /// <summary>True only when the single client marker proves a capable session consumer.</summary>
        public static bool Evaluate(bool enableFlagSet, string auditDir)
        {
            if (!enableFlagSet) return false;
            return WatchV1ConsumerCapability.TryReadMarker(auditDir, WatchV1ConsumerCapability.ClientComponent);
        }

        /// <summary>Reads the controlled enablement flag (read-only HKLM open; default off).</summary>
        public static bool IsEnableFlagSet()
        {
            try
            {
                using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(NgStorage.RegistryKeyPath, false))
                {
                    if (k == null) return false;
                    return string.Equals(k.GetValue(EnableValueName) as string, "1", StringComparison.Ordinal);
                }
            }
            catch { return false; }
        }

        /// <summary>True when the machine's markers + the enable flag allow Watch mode.</summary>
        public static bool EvaluateFromMachine(string baseDirectory)
        {
            string auditDir = null;
            try
            {
                if (!string.IsNullOrEmpty(baseDirectory)) auditDir = Path.Combine(baseDirectory, "audit");
            }
            catch (Exception) { auditDir = null; }
            return Evaluate(IsEnableFlagSet(), auditDir);
        }
    }

    /// <summary>
    /// v3.5 Task 10/13 (Watch v1): builds the real .NET 3.5 APM transport for a
    /// credential. All transports share ONE wall clock and ONE trusted-time
    /// recovery (identity/key rotation never resets the trusted-time high-water).
    /// Task 13 (Task 11 fix round 1 I2 / review N1): the ONE production
    /// WatchV1ProcessIdentity of the Service process is threaded through here -
    /// the supervisor (policy), the heartbeat reporter and the later audit
    /// channel all create their transports through the SAME factory, so the
    /// whole Service process carries ONE clientWatchId and ONE globally
    /// increasing requestSeq while each channel keeps its own single in-flight
    /// attempt (the server's single-device owner fencing never sees two owners).
    /// </summary>
    internal sealed class WatchV1ServiceTransportFactory : IWatchV1TransportFactory
    {
        private readonly IWatchV1WallClock _wall;
        private readonly WatchV1TimeRecovery _time;
        private readonly WatchV1ProcessIdentity _process;

        internal WatchV1ServiceTransportFactory(IWatchV1WallClock wall, WatchV1TimeRecovery time,
            WatchV1ProcessIdentity process)
        {
            if (wall == null) throw new ArgumentNullException("wall");
            if (time == null) throw new ArgumentNullException("time");
            if (process == null) throw new ArgumentNullException("process");
            _wall = wall;
            _time = time;
            _process = process;
        }

        public IWatchV1Transport Create(WatchV1Credential credential)
        {
            return new WatchV1ApmTransport(
                new WatchV1HttpWebRequestWire(), credential.KeyId, credential.Secret, _wall, _time, _process);
        }
    }

    /// <summary>
    /// v3.5 Task 10 (Watch v1): the supervisor log adapter over ServiceLog.
    /// Low-cardinality fixed messages only (never identity values or secrets).
    /// </summary>
    internal sealed class WatchV1ServiceSupervisorLog : IWatchV1SupervisorLog
    {
        public void Info(string message)
        {
            try { ServiceLog.Write("[WatchV1] " + message); } catch (Exception) { }
        }

        public void Alarm(string message)
        {
            try { ServiceLog.Write("[WatchV1][ALARM] " + message); } catch (Exception) { }
        }
    }
}
